//! Explicit native-user service smoke test. The service file, wrapper, vault and
//! sockets are isolated in a private temporary directory, and the job is removed.
#![cfg(target_os = "macos")]

use anyhow::{Context, Result, ensure};
use bw_agent::{
    config::{APP_ID, Paths},
    ipc, platform, service,
};
use serde_json::json;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};

struct Cleanup {
    label: String,
}

struct Standalone(std::process::Child);
impl Drop for Standalone {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = Command::new("launchctl")
            .args(["bootout", &self.label])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a real macOS user GUI launchd domain; creates and removes a temporary user job"]
async fn native_launchagent_starts_isolated_daemon_and_uninstalls() -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let label = format!("gui/{uid}/{APP_ID}");
    let existing = Command::new("launchctl").args(["print", &label]).output()?;
    ensure!(
        !existing.status.success(),
        "An existing bw-agent user service is loaded; leave it untouched and run this smoke test separately"
    );
    let temp = tempfile::Builder::new()
        .prefix("bwa-service-")
        .tempdir_in("/tmp")?;
    let root = temp.path().join("isolated vault");
    let home = temp.path().join("temporary home");
    fs::create_dir(&home)?;
    let binary = std::env::var_os("BW_AGENT_TEST_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_bw-agent")));
    let wrapper = temp.path().join("service executable");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nexport BW_AGENT_DATA_DIR={}\nexec {} \"$@\"\n",
            quote(root.to_str().context("invalid root")?),
            quote(binary.to_str().context("invalid binary")?)
        ),
    )?;
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700))?;
    let _cleanup = Cleanup {
        label: label.clone(),
    };
    // Reproduce the normal login -> service install flow: a standalone instance
    // already owns the sockets and vault before the service manager takes over.
    let paths = Paths::new(Some(&root))?;
    let mut standalone = Standalone(
        Command::new(&binary)
            .arg("--data-dir")
            .arg(&root)
            .args(["daemon", "run"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let mut standalone_ready = false;
    for _ in 0..100 {
        if ipc::call(&paths, "status", json!({})).await.is_ok() {
            standalone_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ensure!(standalone_ready, "Standalone daemon did not start");
    let old_pid = standalone.0.id();
    let definition = service::install(&paths, &wrapper, &home).await?;
    ensure!(definition.is_file(), "service definition was not created");
    ensure!(
        standalone.0.wait()?.success(),
        "Standalone daemon did not shut down cleanly"
    );
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(status) = ipc::call(&paths, "status", json!({})).await {
            ensure!(status["vault"]["unlocked"] == false);
            ensure!(status["pid"].as_u64() != Some(u64::from(old_pid)));
            ensure!(
                status["pid"].as_u64() == platform::service_pid().await?.map(u64::from),
                "Responsive daemon is not owned by the service manager"
            );
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ensure!(ready, "LaunchAgent did not start the isolated daemon");
    // Reinstallation must replace the job and still report the managed instance.
    service::install(&paths, &wrapper, &home).await?;
    platform::service_uninstall(&home).await?;
    ensure!(
        !definition.exists(),
        "service definition remained after uninstall"
    );
    ensure!(
        !Command::new("launchctl")
            .args(["print", &label])
            .output()?
            .status
            .success(),
        "LaunchAgent remained loaded after uninstall"
    );
    Ok(())
}
