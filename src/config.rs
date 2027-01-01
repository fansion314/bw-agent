use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub const APP_ID: &str = "world.fansionia.bw-agent";

#[derive(Clone)]
pub struct Paths {
    pub data: PathBuf,
    pub config: PathBuf,
    pub runtime: PathBuf,
}

impl Paths {
    pub fn new(root: Option<&Path>) -> Result<Self> {
        if let Some(root) = root {
            let root = std::path::absolute(root)?;
            return Ok(Self {
                data: root.join("data"),
                config: root.join("config.toml"),
                runtime: root.join("run"),
            });
        }
        let dirs = directories::ProjectDirs::from("world", "fansionia", "bw-agent")
            .context("Cannot determine the current user's application directories")?;
        let runtime = if cfg!(target_os = "linux") {
            dirs.runtime_dir()
                .map(Path::to_path_buf)
                .unwrap_or_else(default_runtime)
        } else {
            default_runtime()
        };
        Ok(Self {
            data: dirs.data_local_dir().to_path_buf(),
            config: dirs.config_dir().join("config.toml"),
            runtime,
        })
    }
    pub fn prepare(&self) -> Result<()> {
        private_directory(&self.data)?;
        private_directory(self.config.parent().context("Invalid config directory")?)?;
        private_directory(&self.runtime)?;
        for path in [self.control_socket(), self.ssh_socket()] {
            if path.as_os_str().as_encoded_bytes().len() > 100 {
                bail!("Socket path is too long; choose a shorter --data-dir");
            }
        }
        Ok(())
    }
    pub fn control_socket(&self) -> PathBuf {
        self.runtime.join("control.sock")
    }
    pub fn ssh_socket(&self) -> PathBuf {
        self.runtime.join("agent.sock")
    }
}

fn default_runtime() -> PathBuf {
    // SAFETY: geteuid has no preconditions.
    PathBuf::from(format!("/tmp/bw-agent-{}", unsafe { libc::geteuid() }))
}

pub fn private_directory(path: &Path) -> Result<()> {
    if !path.exists() {
        fs::create_dir_all(path)?;
    }
    let metadata = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_dir() || metadata.file_type().is_symlink() || metadata.uid() != uid {
        bail!("Refusing an unsafe directory: {}", path.display());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub fn atomic_private_write(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    let temporary = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        fs::File::open(path.parent().context("Missing parent directory")?)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum UnlockMode {
    #[default]
    Manual,
    System,
    Auto,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalMode {
    #[default]
    Cached,
    Always,
    Automatic,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub unlock_mode: UnlockMode,
    pub lock_on_screen_lock: bool,
    pub approval_mode: ApprovalMode,
    pub system_approval: bool,
    pub approval_ttl_seconds: u64,
    pub approval_timeout_seconds: u64,
    pub sync_interval_seconds: u64,
    pub manual_lock: bool,
    pub keyring_enrolled: bool,
    pub enabled_keys: BTreeSet<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            unlock_mode: UnlockMode::Manual,
            lock_on_screen_lock: true,
            approval_mode: ApprovalMode::Cached,
            system_approval: true,
            approval_ttl_seconds: 600,
            approval_timeout_seconds: 60,
            sync_interval_seconds: 300,
            manual_lock: false,
            keyring_enrolled: false,
            enabled_keys: BTreeSet::new(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(contents) => {
                let config: Self = toml::from_str(&contents).context("Invalid configuration")?;
                config.validate()?;
                Ok(config)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }
    pub fn validate(&self) -> Result<()> {
        if !(1..=3600).contains(&self.approval_timeout_seconds) {
            bail!("approval_timeout_seconds must be between 1 and 3600");
        }
        if self.approval_ttl_seconds > 86400 {
            bail!("approval_ttl_seconds must not exceed 86400");
        }
        if self.sync_interval_seconds < 30 {
            bail!("sync_interval_seconds must be at least 30");
        }
        Ok(())
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        atomic_private_write(path, toml::to_string_pretty(self)?.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn screen_lock_policy_defaults_to_locking_for_existing_configs() {
        let config: Config = toml::from_str("unlock_mode = 'auto'").unwrap();
        assert!(config.lock_on_screen_lock);
    }

    #[test]
    fn manual_lock_and_selection_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut config = Config {
            manual_lock: true,
            ..Default::default()
        };
        config.enabled_keys.insert("cipher-id".into());
        config.save(&path).unwrap();
        let loaded = Config::load(&path).unwrap();
        assert!(loaded.manual_lock);
        assert!(loaded.enabled_keys.contains("cipher-id"));
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    #[test]
    fn rejects_symlink_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        assert!(private_directory(&link).is_err());
    }
}
