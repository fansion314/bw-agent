use super::{APP_ID, blocking, home_path};
use anyhow::{Context, Result};
use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(any(target_os = "macos", test))]
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(any(target_os = "linux", test))]
fn systemd_escape(value: &str) -> String {
    // % is systemd specifier syntax even inside quoted arguments.
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$")
}

#[cfg(any(target_os = "macos", test))]
fn homebrew_prefix(executable: &Path) -> Option<&Path> {
    if !executable.ends_with("bin/bw-agent") {
        return None;
    }
    // A keg is <prefix>/Cellar/bw-agent/<version>; derive the prefix from the
    // running binary so PATH and Homebrew environment variables cannot select it.
    executable
        .ancestors()
        .nth(3)
        .filter(|path| path.ends_with("Cellar/bw-agent"))
        .and_then(|rack| rack.ancestors().nth(2))
}

#[cfg(any(target_os = "macos", test))]
fn homebrew_opt_executable(executable: &Path) -> Result<Option<PathBuf>> {
    let resolved = executable.canonicalize();
    let Some(prefix) = resolved
        .as_deref()
        .ok()
        .and_then(homebrew_prefix)
        .or_else(|| homebrew_prefix(executable))
    else {
        return Ok(None);
    };
    let stable = prefix.join("opt/bw-agent/bin/bw-agent");
    let resolved = resolved.with_context(|| {
        format!(
            "cannot resolve Homebrew executable {}",
            executable.display()
        )
    })?;
    anyhow::ensure!(
        stable.canonicalize().is_ok_and(|target| target == resolved) && resolved.is_file(),
        "Homebrew path {} does not point to {}; run service install with the linked Homebrew executable",
        stable.display(),
        resolved.display()
    );
    Ok(Some(stable))
}

pub fn definition(executable: &Path) -> Result<String> {
    anyhow::ensure!(
        executable.is_absolute(),
        "service executable must be absolute"
    );
    #[cfg(target_os = "macos")]
    let stable = homebrew_opt_executable(executable)?;
    #[cfg(target_os = "macos")]
    let executable = stable.as_deref().unwrap_or(executable);
    let executable = executable
        .to_str()
        .context("service executable must be UTF-8")?;
    anyhow::ensure!(
        !executable.chars().any(char::is_control),
        "service executable cannot contain control characters"
    );
    #[cfg(target_os = "macos")]
    return Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{APP_ID}</string>\n<key>ProgramArguments</key><array><string>{}</string><string>daemon</string><string>run</string></array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>ProcessType</key><string>Interactive</string>\n<key>LimitLoadToSessionType</key><string>Aqua</string>\n<key>Umask</key><integer>63</integer>\n</dict></plist>\n",
        xml_escape(executable)
    ));
    #[cfg(target_os = "linux")]
    return Ok(format!(
        "[Unit]\nDescription=Bitwarden SSH agent\nAfter=graphical-session.target\n\n[Service]\nType=simple\nExecStart=\"{}\" daemon run\nRestart=on-failure\nRestartSec=2\nUMask=0077\nNoNewPrivileges=true\n\n[Install]\nWantedBy=default.target\n",
        systemd_escape(executable)
    ));
}

pub async fn install(executable: &Path, home: &Path) -> Result<PathBuf> {
    let executable = executable.to_owned();
    let path = service_path(home)?;
    let path = blocking(move || {
        let contents = definition(&executable)?;
        let parent = path.parent().context("invalid service path")?;
        fs::create_dir_all(parent)?;
        if let Ok(metadata) = fs::symlink_metadata(&path) {
            anyhow::ensure!(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "refusing to replace a non-regular service definition"
            );
        }
        let temporary = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        if let Err(error) = (|| -> Result<()> {
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temporary, &path)?;
            Ok(())
        })() {
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
        Ok(path)
    })
    .await?;
    #[cfg(target_os = "macos")]
    let activation_path = path.clone();
    let activation = blocking(move || {
        #[cfg(target_os = "macos")]
        let path = activation_path;
        #[cfg(target_os = "linux")]
        {
            checked(Command::new("systemctl").args(["--user", "daemon-reload"]))?;
            checked(Command::new("systemctl").args([
                "--user",
                "enable",
                &format!("{APP_ID}.service"),
            ]))?;
            checked(Command::new("systemctl").args([
                "--user",
                "restart",
                &format!("{APP_ID}.service"),
            ]))?;
        }
        #[cfg(target_os = "macos")]
        {
            let domain = gui_domain()?;
            let service = format!("{domain}/{APP_ID}");
            if Command::new("launchctl")
                .args(["print", &service])
                .output()?
                .status
                .success()
            {
                checked(Command::new("launchctl").args(["bootout", &service]))?;
                wait_for_launchagent_removal(&service)?;
            }
            checked(
                Command::new("launchctl")
                    .args(["bootstrap", &domain])
                    .arg(&path),
            )?;
        }
        Ok(())
    })
    .await;
    if let Err(error) = activation {
        if let Err(cleanup) = uninstall(home).await {
            anyhow::bail!("{error:#}; could not remove failed service: {cleanup:#}");
        }
        return Err(error);
    }
    Ok(path)
}

pub async fn validate(executable: &Path, home: &Path) -> Result<()> {
    let executable = executable.to_owned();
    let path = service_path(home)?;
    blocking(move || {
        definition(&executable)?;
        if let Ok(metadata) = fs::symlink_metadata(&path) {
            anyhow::ensure!(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "refusing to replace a non-regular service definition"
            );
        }
        Ok(())
    })
    .await
}

pub async fn uninstall(home: &Path) -> Result<()> {
    let path = service_path(home)?;
    blocking(move || {
        if !path.exists() {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        checked(Command::new("systemctl").args([
            "--user",
            "disable",
            "--now",
            &format!("{APP_ID}.service"),
        ]))?;
        #[cfg(target_os = "macos")]
        {
            let service = format!("{}/{APP_ID}", gui_domain()?);
            if Command::new("launchctl")
                .args(["print", &service])
                .output()?
                .status
                .success()
            {
                checked(Command::new("launchctl").args(["bootout", &service]))?;
                wait_for_launchagent_removal(&service)?;
            }
        }
        fs::remove_file(path)?;
        #[cfg(target_os = "linux")]
        checked(Command::new("systemctl").args(["--user", "daemon-reload"]))?;
        Ok(())
    })
    .await
}

pub async fn pid() -> Result<Option<u32>> {
    blocking(|| {
        #[cfg(target_os = "linux")]
        let output = Command::new("systemctl")
            .args([
                "--user",
                "show",
                "--property=MainPID",
                "--value",
                &format!("{APP_ID}.service"),
            ])
            .output()?;
        #[cfg(target_os = "macos")]
        let output = Command::new("launchctl")
            .args(["print", &format!("{}/{APP_ID}", gui_domain()?)])
            .output()?;
        if !output.status.success() {
            return Ok(None);
        }
        let text = String::from_utf8(output.stdout)?;
        #[cfg(target_os = "linux")]
        let value = text.trim();
        #[cfg(target_os = "macos")]
        let value = text
            .lines()
            .find_map(|line| line.trim().strip_prefix("pid = "))
            .unwrap_or("");
        Ok(value.parse::<u32>().ok().filter(|pid| *pid > 0))
    })
    .await
}

fn service_path(home: &Path) -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    return home_path(home, &format!("Library/LaunchAgents/{APP_ID}.plist"));
    #[cfg(target_os = "linux")]
    return home_path(home, &format!(".config/systemd/user/{APP_ID}.service"));
}

fn checked(command: &mut Command) -> Result<()> {
    let result = command.output().context("start service manager")?;
    anyhow::ensure!(
        result.status.success(),
        "service manager failed: {}",
        String::from_utf8_lossy(&result.stderr).trim()
    );
    Ok(())
}

#[cfg(target_os = "macos")]
fn gui_domain() -> Result<String> {
    let result = Command::new("/usr/bin/id").arg("-u").output()?;
    anyhow::ensure!(result.status.success(), "cannot determine user ID");
    let uid = String::from_utf8(result.stdout)?;
    let uid: u32 = uid.trim().parse()?;
    Ok(format!("gui/{uid}"))
}

#[cfg(target_os = "macos")]
fn wait_for_launchagent_removal(service: &str) -> Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let state = Command::new("launchctl")
            .args(["print", service])
            .output()?;
        if !state.status.success() {
            return Ok(());
        }
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "LaunchAgent is still stopping; retry after it exits"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn executable_in(keg: &Path) -> PathBuf {
        let executable = keg.join("bin/bw-agent");
        fs::create_dir_all(executable.parent().unwrap()).unwrap();
        fs::write(&executable, b"bw-agent").unwrap();
        executable
    }

    #[test]
    fn homebrew_service_uses_the_matching_opt_path() {
        let temp = tempfile::tempdir().unwrap();
        let prefix = temp.path().canonicalize().unwrap().join("Homebrew & tools");
        let keg = prefix.join("Cellar/bw-agent/0.1.0");
        let executable = executable_in(&keg);
        let opt = prefix.join("opt/bw-agent");
        fs::create_dir_all(opt.parent().unwrap()).unwrap();
        symlink("../Cellar/bw-agent/0.1.0", &opt).unwrap();
        let stable = opt.join("bin/bw-agent");
        assert_eq!(
            homebrew_opt_executable(&executable).unwrap().as_deref(),
            Some(stable.as_path())
        );
        let linked = prefix.join("bin/bw-agent");
        fs::create_dir_all(linked.parent().unwrap()).unwrap();
        symlink("../Cellar/bw-agent/0.1.0/bin/bw-agent", &linked).unwrap();
        assert_eq!(
            homebrew_opt_executable(&linked).unwrap(),
            Some(stable.clone())
        );
        #[cfg(target_os = "macos")]
        {
            let plist = definition(&executable).unwrap();
            let escaped = xml_escape(stable.to_str().unwrap());
            assert!(plist.contains(&format!("<string>{escaped}</string>")));
            assert!(!plist.contains("/Cellar/"));
        }

        let standalone = executable_in(&prefix.join("manual"));
        assert!(homebrew_opt_executable(&standalone).unwrap().is_none());
        let standalone_definition = definition(&standalone).unwrap();
        let standalone = standalone.to_str().unwrap();
        #[cfg(target_os = "macos")]
        assert!(standalone_definition.contains(&xml_escape(standalone)));
        #[cfg(target_os = "linux")]
        assert!(standalone_definition.contains(&systemd_escape(standalone)));
    }

    #[test]
    fn homebrew_service_rejects_absent_broken_and_mismatched_opt_paths() {
        let temp = tempfile::tempdir().unwrap();
        let executable = executable_in(&temp.path().join("Cellar/bw-agent/0.1.0"));
        let opt = temp.path().join("opt/bw-agent");
        fs::create_dir_all(opt.parent().unwrap()).unwrap();
        assert!(homebrew_opt_executable(&executable).is_err());

        symlink("../Cellar/bw-agent/0.2.0", &opt).unwrap();
        assert!(homebrew_opt_executable(&executable).is_err());
        let linked_executable = executable_in(&temp.path().join("Cellar/bw-agent/0.2.0"));
        assert!(homebrew_opt_executable(&executable).is_err());
        #[cfg(target_os = "macos")]
        assert!(definition(&executable).is_err());
        assert_eq!(
            homebrew_opt_executable(&linked_executable).unwrap(),
            Some(
                temp.path()
                    .canonicalize()
                    .unwrap()
                    .join("opt/bw-agent/bin/bw-agent")
            )
        );
        fs::remove_file(&executable).unwrap();
        assert!(homebrew_opt_executable(&executable).is_err());
    }

    #[tokio::test]
    async fn rejected_definition_is_preserved_without_service_activation() {
        let home = tempfile::tempdir().unwrap();
        let path = service_path(home.path()).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let retained = home.path().join("retained-definition");
        fs::write(&retained, "retain this file").unwrap();
        symlink(&retained, &path).unwrap();
        assert!(
            validate(Path::new("/example/bw-agent"), home.path())
                .await
                .is_err()
        );
        assert!(
            install(Path::new("/example/bw-agent"), home.path())
                .await
                .is_err()
        );
        assert!(
            fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(retained).unwrap(), "retain this file");
    }

    #[test]
    fn escape_service_arguments() {
        assert_eq!(xml_escape("/a&b/<c>\""), "/a&amp;b/&lt;c&gt;&quot;");
        assert_eq!(systemd_escape("/a%b/\"c"), "/a%%b/\\\"c");
        assert_eq!(systemd_escape("/a$HOME"), "/a$$HOME");
        assert!(definition(Path::new("relative")).is_err());
        assert!(definition(Path::new("/executable\nwith-newline")).is_err());
    }
}
