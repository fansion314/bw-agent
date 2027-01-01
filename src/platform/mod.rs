//! OS integration. Secret reads are explicit; diagnostics never read credentials.
use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
mod service;
#[cfg(target_os = "linux")]
use linux as native;
#[cfg(target_os = "macos")]
use macos as native;

pub const APP_ID: &str = "world.fansionia.bw-agent";
pub const POLKIT_ACTION: &str = "world.fansionia.bw-agent.unlock";

/// Stable, opaque keyring account. Account names are deliberately case sensitive.
pub fn credential_id(server: &str, account: &str) -> String {
    let mut digest = Sha256::new();
    for part in [server.trim_end_matches('/'), account] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    hex::encode(digest.finalize())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadMode {
    /// Fail if the wallet is locked; never open a wallet-unlock dialog.
    Automatic,
    /// Require explicit OS authorization before accessing the credential.
    Authenticate,
}

pub async fn keyring_available() -> Result<bool> {
    native::keyring_available().await
}

pub async fn keyring_read(
    server: &str,
    account: &str,
    mode: ReadMode,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if mode == ReadMode::Authenticate && !authenticate("Unlock the Bitwarden vault").await? {
        anyhow::bail!("system authentication was cancelled or denied");
    }
    native::keyring_read(&credential_id(server, account), mode).await
}

pub async fn keyring_write(server: &str, account: &str, secret: &[u8]) -> Result<()> {
    native::keyring_write(&credential_id(server, account), secret).await
}

pub async fn keyring_delete(server: &str, account: &str) -> Result<()> {
    native::keyring_delete(&credential_id(server, account)).await
}

/// Authorization only. This function never retrieves a login or master password.
pub async fn authenticate(reason: &str) -> Result<bool> {
    native::authenticate(reason).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    Locked,
    /// The desktop session was switched out.
    Inactive,
    Unlocked,
    Sleeping,
    /// Resume alone grants no access. Wait for a fresh console state.
    Awake,
    /// A monitor disconnected. Consumers must lock and disable automatic resume.
    MonitorUnavailable,
}

/// Subscribers receive initial state when available. Monitor failure is fail-closed.
pub async fn session_events() -> Result<mpsc::UnboundedReceiver<SessionEvent>> {
    native::session_events().await
}

/// Run a macOS daemon future while its process main thread services native
/// notifications. Call this from synchronous main, before starting Tokio.
#[cfg(target_os = "macos")]
pub fn run_with_main_loop<F>(future: F) -> Result<()>
where
    F: std::future::Future<Output = Result<()>> + Send + 'static,
{
    macos::run_with_main_loop(future)
}

#[derive(Debug, Serialize)]
pub struct Diagnostics {
    pub platform: &'static str,
    pub keyring_available: bool,
    pub system_authentication_available: bool,
    pub session_monitor_available: bool,
    pub notes: Vec<String>,
}

pub async fn doctor() -> Diagnostics {
    native::doctor().await
}

/// Explicit user action: write only a user-level service definition, then load it.
pub async fn service_install(executable: &Path, home: &Path) -> Result<PathBuf> {
    service::install(executable, home).await
}

pub async fn service_validate(executable: &Path, home: &Path) -> Result<()> {
    service::validate(executable, home).await
}

pub async fn service_uninstall(home: &Path) -> Result<()> {
    service::uninstall(home).await
}

/// PID reported by the user service manager, used to verify daemon ownership.
pub async fn service_pid() -> Result<Option<u32>> {
    service::pid().await
}

fn home_path(home: &Path, relative: &str) -> Result<PathBuf> {
    anyhow::ensure!(home.is_absolute(), "home directory must be absolute");
    Ok(home.join(relative))
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .context("OS integration worker failed")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_separates_account_and_server_without_ambiguous_concatenation() {
        assert_ne!(credential_id("ab", "c"), credential_id("a", "bc"));
        assert_ne!(
            credential_id("https://a", "x"),
            credential_id("https://b", "x")
        );
        assert_eq!(
            credential_id("https://a/", "x"),
            credential_id("https://a", "x")
        );
    }
}
