//! Transfer the existing daemon to the native user service manager.
use crate::{config::Paths, ipc, platform};
use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use serde_json::json;
use std::{
    fs::OpenOptions,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

pub async fn install(paths: &Paths, executable: &Path, home: &Path) -> Result<PathBuf> {
    platform::service_validate(executable, home).await?;
    paths.prepare()?;
    // A login starts a standalone daemon. It must release its exclusive lock before
    // launchd/systemd starts the replacement, otherwise the managed job crash loops.
    if let Ok(Ok(status)) = tokio::time::timeout(
        Duration::from_secs(2),
        ipc::call(paths, "status", json!({})),
    )
    .await
    {
        ensure!(status["pid"].as_u64().is_some(), "Invalid daemon status");
        ipc::call(paths, "stop", json!({})).await?;
    }
    wait_for_exit(paths).await?;
    // The native installer cleans up only after its own definition was written.
    // A rejected pre-existing file must never be removed by failure handling.
    let definition = platform::service_install(executable, home).await?;
    let result = async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(managed_pid) = platform::service_pid().await?
                && let Ok(Ok(status)) = tokio::time::timeout(
                    Duration::from_secs(1),
                    ipc::call(paths, "status", json!({})),
                )
                .await
                && status["pid"].as_u64() == Some(u64::from(managed_pid))
            {
                return Ok(definition);
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "Service did not start a responsive managed daemon"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    .await;
    if let Err(error) = result {
        // Do not leave a job repeatedly restarting after a failed installation.
        if let Err(cleanup) = platform::service_uninstall(home).await {
            bail!("{error:#}; could not remove failed service: {cleanup:#}");
        }
        return Err(error).context("Service installation failed; existing daemon was stopped");
    }
    result
}

async fn wait_for_exit(paths: &Paths) -> Result<()> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(paths.runtime.join("daemon.lock"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        match lock.try_lock_exclusive() {
            Ok(()) => {
                FileExt::unlock(&lock)?;
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error).context("Cannot inspect daemon lock"),
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "Existing daemon has not exited; retry service installation after it stops"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
