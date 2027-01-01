use crate::{
    approvals::Broker,
    config::{Config, Paths, UnlockMode, atomic_private_write},
    ipc::{self, Request, Response},
    platform::{self, SessionEvent},
    ssh::{KeyPayload, SshAgent},
    vault::Vault,
};
use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{Mutex, RwLock, Semaphore},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// Screen lock and system sleep are independent event streams. Keep sleep as a
/// separate bit so an early/stale screen-unlock notice cannot undo suspension.
#[derive(Default)]
struct SessionState(AtomicU8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionChange {
    None,
    Suspend,
    ScreenLocked,
    Unlocked,
}

impl SessionState {
    const UNAVAILABLE: u8 = 0;
    const UNLOCKED: u8 = 1;
    const LOCKED: u8 = 2;
    const LOST: u8 = 3;
    const SLEEPING: u8 = 4;
    const INACTIVE: u8 = 8;
    // The screen is locked, but explicit password access and SSH are allowed.
    const PASSWORD_ONLY: u8 = 16;
    const AWAITING_SCREEN: u8 = 32;

    fn blocks_unlock(&self) -> bool {
        !matches!(
            self.0.load(Ordering::SeqCst),
            Self::UNAVAILABLE | Self::UNLOCKED | Self::PASSWORD_ONLY
        )
    }

    fn is_unlocked(&self) -> bool {
        self.0.load(Ordering::SeqCst) == Self::UNLOCKED
    }

    fn screen_locked(&self) -> bool {
        matches!(
            self.0.load(Ordering::SeqCst),
            Self::LOCKED | Self::PASSWORD_ONLY
        )
    }

    fn description(&self) -> &'static str {
        match self.0.load(Ordering::SeqCst) {
            Self::UNAVAILABLE => "unavailable",
            Self::UNLOCKED => "unlocked",
            Self::LOCKED | Self::PASSWORD_ONLY | Self::AWAITING_SCREEN => "locked",
            Self::INACTIVE => "inactive",
            state if state & Self::SLEEPING != 0 => "sleeping",
            _ => "lost",
        }
    }

    /// The daemon holds the transition gate for every state change.
    fn observe(&self, event: SessionEvent, lock_on_screen_lock: bool) -> SessionChange {
        let previous = self.0.load(Ordering::SeqCst);
        let sleeping = previous & Self::SLEEPING;
        let (next, change) = match event {
            SessionEvent::Sleeping => (
                Self::AWAITING_SCREEN | Self::SLEEPING,
                SessionChange::Suspend,
            ),
            SessionEvent::Locked if sleeping != 0 => (previous, SessionChange::Suspend),
            SessionEvent::Locked if !lock_on_screen_lock => {
                (Self::PASSWORD_ONLY, SessionChange::ScreenLocked)
            }
            SessionEvent::Locked => (Self::LOCKED, SessionChange::Suspend),
            SessionEvent::Inactive => (Self::INACTIVE | sleeping, SessionChange::Suspend),
            SessionEvent::Unlocked if sleeping != 0 => (previous, SessionChange::None),
            SessionEvent::Unlocked => (Self::UNLOCKED, SessionChange::Unlocked),
            // Wake alone grants no access. Wait for the provider's fresh
            // console state, which may still require a password.
            SessionEvent::Awake => (previous & !Self::SLEEPING, SessionChange::None),
            SessionEvent::MonitorUnavailable if previous == Self::UNAVAILABLE => {
                (previous, SessionChange::None)
            }
            SessionEvent::MonitorUnavailable => (Self::LOST | sleeping, SessionChange::Suspend),
        };
        self.0.store(next, Ordering::SeqCst);
        change
    }
}

struct Runtime {
    paths: Paths,
    config: Arc<RwLock<Config>>,
    vault: Arc<Mutex<Vault>>,
    broker: Arc<Broker>,
    agent: Arc<SshAgent>,
    session: SessionState,
    transition: StdMutex<()>,
    operation: Mutex<()>,
    shutdown: CancellationToken,
}

impl Runtime {
    fn epoch(&self) -> u64 {
        self.broker.epoch.load(Ordering::SeqCst)
    }
    fn can_unlock(&self, require_desktop: bool) -> Result<()> {
        ensure!(
            !self.session.blocks_unlock(),
            "Vault access blocked by desktop session state: {}",
            self.session.description()
        );
        ensure!(
            !require_desktop || self.session.is_unlocked(),
            "System unlocking requires a known, unlocked desktop session; use terminal password unlock"
        );
        Ok(())
    }
    fn revoke_now(&self) {
        let _gate = self.transition.lock().unwrap_or_else(|p| p.into_inner());
        self.revoke_keys();
    }
    /// The caller holds the transition gate.
    fn revoke_keys(&self) {
        self.broker.revoke();
        self.agent.clear();
    }
    async fn observe_session(&self, event: SessionEvent) -> SessionChange {
        let change = {
            let config = self.config.read().await;
            let _gate = self.transition.lock().unwrap_or_else(|p| p.into_inner());
            let change = self.session.observe(event, config.lock_on_screen_lock);
            if change != SessionChange::None {
                self.broker
                    .system_auth_available
                    .store(change == SessionChange::Unlocked, Ordering::SeqCst);
            }
            if change == SessionChange::Suspend {
                self.revoke_keys();
            }
            change
        };
        if change == SessionChange::Suspend {
            self.vault.lock().await.lock();
        }
        change
    }
    async fn suspend(&self, manual: bool) -> Result<()> {
        self.revoke_now();
        let persistence = if manual {
            let mut config = self.config.write().await;
            config.manual_lock = true;
            config.save(&self.paths.config)
        } else {
            Ok(())
        };
        self.vault.lock().await.lock();
        persistence
    }
    async fn clear_manual_lock(&self, epoch: u64, require_desktop: bool) -> Result<()> {
        let mut config = self.config.write().await;
        let _gate = self.transition.lock().unwrap_or_else(|p| p.into_inner());
        ensure!(
            self.epoch() == epoch,
            "Unlock was cancelled by a concurrent lock"
        );
        self.can_unlock(require_desktop)?;
        let previous = config.manual_lock;
        config.manual_lock = false;
        if let Err(error) = config.save(&self.paths.config) {
            config.manual_lock = previous;
            return Err(error);
        }
        Ok(())
    }
    async fn publish_keys(&self, epoch: u64, require_desktop: bool) -> Result<()> {
        let config = self.config.read().await.clone();
        let mut vault = self.vault.lock().await;
        ensure!(vault.is_unlocked(), "Vault is locked");
        let mut keys = Vec::new();
        for id in &config.enabled_keys {
            let Ok(mut item) = vault.get(id) else {
                continue;
            };
            if !item.get("deletedDate").unwrap_or(&Value::Null).is_null() {
                ipc::wipe_value(&mut item);
                continue;
            }
            if item.get("type").and_then(Value::as_u64) == Some(5)
                && item.get("reprompt").and_then(Value::as_u64).unwrap_or(0) == 0
                && let Some(pem) = item.pointer("/sshKey/privateKey").and_then(Value::as_str)
            {
                keys.push(KeyPayload {
                    private_key_pem: pem.into(),
                    name: item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("SSH key")
                        .into(),
                    vault_id: id.clone(),
                });
            }
            ipc::wipe_value(&mut item);
        }
        let _gate = self.transition.lock().unwrap_or_else(|p| p.into_inner());
        if self.epoch() != epoch || self.can_unlock(require_desktop).is_err() || config.manual_lock
        {
            vault.lock();
            bail!("Vault was locked while the operation was running");
        }
        self.replace_agent_keys(keys)?;
        self.broker.active.store(true, Ordering::SeqCst);
        Ok(())
    }
    /// The caller holds the transition gate. A malformed newly synced key must
    /// never leave an old, remotely deleted key available for signing.
    fn replace_agent_keys(&self, keys: Vec<KeyPayload>) -> Result<()> {
        if let Err(error) = self.agent.replace_keys(keys) {
            self.broker.revoke();
            self.agent.clear();
            return Err(error);
        }
        Ok(())
    }
    async fn unlock(&self, password: Option<String>, automatic: bool) -> Result<()> {
        let epoch = self.epoch();
        let require_desktop = password.is_none();
        self.can_unlock(require_desktop)?;
        let config = self.config.read().await.clone();
        if automatic {
            ensure!(
                !config.manual_lock,
                "Automatic unlocking is paused by a manual lock"
            );
        }
        if let Some(password) = password {
            let vault = self.vault.clone();
            tokio::task::spawn_blocking(move || {
                vault
                    .blocking_lock()
                    .unlock_password(Zeroizing::new(password))
            })
            .await??;
        } else {
            ensure!(
                config.unlock_mode != UnlockMode::Manual,
                "Supply the master password, or enroll a system keyring unlock method"
            );
            let status = self.vault.lock().await.status()?;
            let server = status.server.context("Not logged in")?;
            let email = status.email.context("Not logged in")?;
            let mode = if config.unlock_mode == UnlockMode::Auto {
                platform::ReadMode::Automatic
            } else {
                platform::ReadMode::Authenticate
            };
            let key = platform::keyring_read(&server, &email, mode)
                .await?
                .context("No saved unlock key; run `bw-agent keyring enroll`")?;
            self.vault.lock().await.unlock_key(&key)?;
        }
        if !automatic {
            self.finish_manual_unlock(epoch, require_desktop).await?;
        }
        self.publish_keys(epoch, require_desktop).await
    }
    async fn finish_manual_unlock(&self, epoch: u64, require_desktop: bool) -> Result<()> {
        if let Err(error) = self.clear_manual_lock(epoch, require_desktop).await {
            self.suspend(false).await?;
            return Err(error);
        }
        Ok(())
    }
    async fn auto_unlock(&self) {
        if !self.session.is_unlocked() {
            return;
        }
        let config = self.config.read().await.clone();
        if config.unlock_mode != UnlockMode::Auto || config.manual_lock {
            return;
        }
        let _operation = self.operation.lock().await;
        if self.broker.active.load(Ordering::SeqCst) {
            return;
        }
        if let Err(error) = self.unlock(None, true).await {
            tracing::debug!("Automatic unlock unavailable: {error}");
        }
    }
    async fn handle(&self, request: &Request) -> Result<Value> {
        ensure!(
            request.version == ipc::VERSION,
            "Unsupported management protocol version"
        );
        let params = &request.params;
        // These operations must remain available while another request waits on HTTP or KDF.
        match request.method.as_str() {
            "approvals.list" => return Ok(serde_json::to_value(self.broker.list())?),
            "approvals.decide" => {
                self.broker.decide(
                    text(params, "id")?,
                    params
                        .get("allow")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                )?;
                return Ok(json!({"decided":true}));
            }
            "lock" => {
                self.suspend(true).await?;
                return Ok(json!({"locked":true}));
            }
            "stop" => {
                self.revoke_now();
                self.shutdown.cancel();
                return Ok(json!({"stopping":true}));
            }
            _ => {}
        }
        let _operation = self.operation.lock().await;
        let epoch = self.epoch();
        let result = match request.method.as_str() {
            "status" => {
                let status = self.vault.lock().await.status()?;
                let config = self.config.read().await;
                return Ok(
                    json!({"vault":status,"pid":std::process::id(),"ssh_socket":self.paths.ssh_socket(),"session_monitor":self.session.description(),"manual_lock":config.manual_lock,"unlock_mode":config.unlock_mode,"approval_mode":config.approval_mode,"enabled_keys":config.enabled_keys.len()}),
                );
            }
            "login" => {
                self.can_unlock(false)?;
                self.vault
                    .lock()
                    .await
                    .login(
                        params.get("server").and_then(Value::as_str).unwrap_or("us"),
                        text(params, "email")?,
                        Zeroizing::new(text(params, "password")?.into()),
                        params.get("totp").and_then(Value::as_str),
                        params.get("new_device_otp").and_then(Value::as_str),
                    )
                    .await?;
                self.finish_manual_unlock(epoch, false).await?;
                let sync = self.vault.lock().await.sync().await;
                self.publish_keys(epoch, false).await?;
                match sync {
                    Ok(count) => json!({"logged_in":true,"synced_items":count}),
                    Err(e) => json!({"logged_in":true,"sync_error":e.to_string()}),
                }
            }
            "unlock" => {
                self.unlock(
                    params
                        .get("password")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    false,
                )
                .await?;
                json!({"unlocked":true})
            }
            "logout" => {
                self.revoke_now();
                let status = {
                    let mut vault = self.vault.lock().await;
                    vault.lock();
                    vault.status()?
                };
                if self.config.read().await.keyring_enrolled
                    && let (Some(server), Some(email)) = (status.server, status.email)
                {
                    platform::keyring_delete(&server,&email).await.context("Could not remove saved unlock key; unlock the system wallet and retry logout")?;
                }
                self.vault.lock().await.logout()?;
                let mut config = self.config.write().await;
                config.manual_lock = false;
                config.enabled_keys.clear();
                config.keyring_enrolled = false;
                config.unlock_mode = UnlockMode::Manual;
                config.save(&self.paths.config)?;
                return Ok(json!({"logged_out":true}));
            }
            "sync" => {
                let count = self.vault.lock().await.sync().await;
                if !self.vault.lock().await.is_unlocked() {
                    self.revoke_now();
                }
                let count = count?;
                self.publish_keys(epoch, false).await?;
                json!({"synced_items":count})
            }
            "item.list" => serde_json::to_value(
                self.vault.lock().await.list(
                    params.get("query").and_then(Value::as_str),
                    params
                        .get("deleted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                )?,
            )?,
            "item.get" => {
                let mut item = self.vault.lock().await.get(text(params, "id")?)?;
                if !params
                    .get("reveal")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    redact(&mut item);
                }
                item
            }
            "item.create" => {
                let mut item = self
                    .vault
                    .lock()
                    .await
                    .create(params.get("item").cloned().context("Missing item JSON")?)
                    .await?;
                self.publish_keys(epoch, false).await?;
                redact(&mut item);
                item
            }
            "item.edit" => {
                let mut item = self
                    .vault
                    .lock()
                    .await
                    .edit(
                        text(params, "id")?,
                        params.get("patch").cloned().context("Missing patch JSON")?,
                    )
                    .await?;
                self.revoke_now();
                let publish_epoch = self.epoch();
                self.publish_keys(publish_epoch, false).await?;
                redact(&mut item);
                return Ok(item);
            }
            "item.delete" | "item.restore" => {
                let id = text(params, "id")?;
                // Revoke before a remote mutation so no pending approval can use the item.
                self.revoke_now();
                let mutation_epoch = self.epoch();
                let result = if request.method == "item.delete" {
                    self.vault.lock().await.delete(id).await
                } else {
                    self.vault.lock().await.restore(id).await
                };
                self.publish_keys(mutation_epoch, false).await?;
                result?;
                return Ok(json!({"id":id,"updated":true}));
            }
            "agent.keys" => {
                let enabled = self.config.read().await.enabled_keys.clone();
                let mut keys = Vec::new();
                for item in self.vault.lock().await.list(None, false)? {
                    if item.item_type == 5 {
                        keys.push(json!({"id":item.id,"name":item.name,"enabled":enabled.contains(&item.id)}));
                    }
                }
                json!(keys)
            }
            "agent.enable" | "agent.disable" => {
                let id = text(params, "id")?;
                let enable = request.method == "agent.enable";
                if enable {
                    let mut item = self.vault.lock().await.get(id)?;
                    let eligible = item.get("type").and_then(Value::as_u64) == Some(5)
                        && item.get("deletedDate").unwrap_or(&Value::Null).is_null()
                        && item.get("reprompt").and_then(Value::as_u64).unwrap_or(0) == 0;
                    ipc::wipe_value(&mut item);
                    ensure!(
                        eligible,
                        "Only active personal SSH keys without master-password reprompt can be enabled"
                    );
                }
                self.revoke_now();
                {
                    let mut config = self.config.write().await;
                    if enable {
                        config.enabled_keys.insert(id.into());
                    } else {
                        config.enabled_keys.remove(id);
                    }
                    config.save(&self.paths.config)?;
                }
                if self.vault.lock().await.is_unlocked() {
                    let epoch = self.epoch();
                    self.publish_keys(epoch, false).await?;
                }
                return Ok(json!({"id":id,"enabled":enable}));
            }
            "keyring.enroll" => {
                let mode = match params
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("system")
                {
                    "auto" => UnlockMode::Auto,
                    "system" => UnlockMode::System,
                    _ => bail!("Keyring mode must be system or auto"),
                };
                ensure!(
                    platform::keyring_available().await?,
                    "The supported system keyring is unavailable"
                );
                let (status, key) = {
                    let vault = self.vault.lock().await;
                    (vault.status()?, vault.export_key()?)
                };
                // Record that cleanup may be needed before any OS write can partially succeed.
                {
                    let mut config = self.config.write().await;
                    config.keyring_enrolled = true;
                    config.save(&self.paths.config)?;
                }
                platform::keyring_write(
                    status.server.as_deref().context("Not logged in")?,
                    status.email.as_deref().context("Not logged in")?,
                    &key,
                )
                .await?;
                let mut config = self.config.write().await;
                let _gate = self.transition.lock().unwrap_or_else(|p| p.into_inner());
                ensure!(
                    self.epoch() == epoch,
                    "Enrollment completed in the keyring, but activating it was cancelled by a vault lock"
                );
                config.unlock_mode = mode;
                config.save(&self.paths.config)?;
                json!({"enrolled":true,"unlock_mode":mode})
            }
            "keyring.remove" => {
                if self.config.read().await.keyring_enrolled {
                    let status = self.vault.lock().await.status()?;
                    platform::keyring_delete(
                        status.server.as_deref().context("Not logged in")?,
                        status.email.as_deref().context("Not logged in")?,
                    )
                    .await?;
                }
                let mut config = self.config.write().await;
                config.keyring_enrolled = false;
                config.unlock_mode = UnlockMode::Manual;
                config.save(&self.paths.config)?;
                json!({"removed":true})
            }
            "config.get" => return Ok(serde_json::to_value(self.config.read().await.clone())?),
            "config.set" => {
                let mut value = serde_json::to_value(self.config.read().await.clone())?;
                let key = text(params, "key")?;
                ensure!(
                    !matches!(key, "enabled_keys" | "manual_lock" | "keyring_enrolled"),
                    "Use the dedicated key/lock commands for this setting"
                );
                ensure!(value.get(key).is_some(), "Unknown configuration key");
                value[key] = params
                    .get("value")
                    .cloned()
                    .context("Missing configuration value")?;
                let mut config: Config = serde_json::from_value(value)?;
                let lock_retained_vault = {
                    let mut current = self.config.write().await;
                    let _gate = self.transition.lock().unwrap_or_else(|p| p.into_inner());
                    ensure!(
                        self.epoch() == epoch,
                        "Configuration update was cancelled by a vault lock"
                    );
                    config.manual_lock = current.manual_lock;
                    config.keyring_enrolled = current.keyring_enrolled;
                    config.enabled_keys = current.enabled_keys.clone();
                    config.save(&self.paths.config)?;
                    // Apply either direction immediately, even if the daemon
                    // started while locked. Never synthesize an unlock on wake.
                    let policy_changed = config.lock_on_screen_lock != current.lock_on_screen_lock;
                    let lock_retained_vault = if policy_changed && self.session.screen_locked() {
                        self.session
                            .observe(SessionEvent::Locked, config.lock_on_screen_lock);
                        if config.lock_on_screen_lock {
                            self.revoke_keys();
                        }
                        config.lock_on_screen_lock
                    } else {
                        false
                    };
                    *current = config;
                    lock_retained_vault
                };
                if lock_retained_vault {
                    self.vault.lock().await.lock();
                    return Ok(json!({"updated":true}));
                }
                if key == "lock_on_screen_lock" {
                    return Ok(json!({"updated":true}));
                }
                self.revoke_now();
                if self.vault.lock().await.is_unlocked() {
                    self.publish_keys(self.epoch(), false).await?;
                }
                return Ok(json!({"updated":true}));
            }
            _ => bail!("Unknown management method"),
        };
        let mut result = result;
        if self.epoch() != epoch {
            ipc::wipe_value(&mut result);
            bail!("Operation was cancelled by a vault lock or security-state change");
        }
        Ok(result)
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("Missing string field: {key}"))
}

/// Secret fields are revealed only by an explicit `item get --reveal` request.
pub fn redact(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            for (name, value) in fields.iter_mut() {
                if matches!(
                    name.as_str(),
                    "password"
                        | "totp"
                        | "privateKey"
                        | "keyValue"
                        | "number"
                        | "code"
                        | "pin"
                        | "ssn"
                        | "nationalIdentificationNumber"
                        | "iban"
                        | "licenseNumber"
                        | "passportNumber"
                        | "accountNumber"
                        | "routingNumber"
                        | "notes"
                ) {
                    if !value.is_null() {
                        ipc::wipe_value(value);
                        *value = Value::String("[hidden]".into());
                    }
                } else if name == "fields" {
                    if let Some(custom) = value.as_array_mut() {
                        for field in custom {
                            if field.get("type").and_then(Value::as_u64) == Some(1)
                                && let Some(secret) = field.get_mut("value")
                            {
                                ipc::wipe_value(secret);
                                *secret = Value::String("[hidden]".into());
                            }
                        }
                    }
                } else {
                    redact(value);
                }
            }
        }
        Value::Array(values) => values.iter_mut().for_each(redact),
        _ => {}
    }
}

pub async fn run(paths: Paths) -> Result<()> {
    paths.prepare()?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(paths.runtime.join("daemon.lock"))?;
    lock.try_lock_exclusive()
        .context("Another bw-agent daemon is already running")?;
    let socket = paths.control_socket();
    if let Ok(metadata) = fs::symlink_metadata(&socket) {
        ensure!(
            metadata.file_type().is_socket(),
            "Refusing to remove a non-socket at the control socket path"
        );
        if UnixStream::connect(&socket).await.is_ok() {
            bail!("Management socket is already active");
        }
        fs::remove_file(&socket)?;
    }
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    let config = Arc::new(RwLock::new(Config::load(&paths.config)?));
    let broker = Arc::new(Broker::new(config.clone()));
    let agent = Arc::new(SshAgent::start(&paths.ssh_socket(), broker.clone())?);
    let vault = Arc::new(Mutex::new(Vault::open(&paths.data)?));
    atomic_private_write(
        &paths.runtime.join("daemon.pid"),
        std::process::id().to_string().as_bytes(),
    )?;
    let runtime = Arc::new(Runtime {
        paths: paths.clone(),
        config,
        vault,
        broker,
        agent,
        session: SessionState::default(),
        transition: StdMutex::new(()),
        operation: Mutex::new(()),
        shutdown: CancellationToken::new(),
    });
    // Establish initial desktop state before accepting login/unlock requests. Otherwise a
    // delayed first MonitorUnavailable event can revoke a legitimate in-flight login.
    let mut events = platform::session_events().await.ok();
    if let Some(receiver) = &mut events
        && let Ok(Some(initial)) =
            tokio::time::timeout(Duration::from_secs(5), receiver.recv()).await
    {
        runtime.observe_session(initial).await;
    }
    let initial_auto = runtime.clone();
    tokio::spawn(async move {
        initial_auto.auto_unlock().await;
    });
    let monitor_runtime = runtime.clone();
    let monitor = tokio::spawn(async move {
        let Some(mut events) = events else { return };
        while let Some(event) = events.recv().await {
            if monitor_runtime.observe_session(event).await == SessionChange::Unlocked {
                let auto_runtime = monitor_runtime.clone();
                tokio::spawn(async move {
                    auto_runtime.auto_unlock().await;
                });
            }
        }
        monitor_runtime
            .observe_session(SessionEvent::MonitorUnavailable)
            .await;
    });
    let sync_runtime = runtime.clone();
    let sync = tokio::spawn(async move {
        loop {
            let interval = sync_runtime.config.read().await.sync_interval_seconds;
            tokio::select! {_ = sync_runtime.shutdown.cancelled()=>break,_=tokio::time::sleep(Duration::from_secs(interval))=>{}}
            let _operation = sync_runtime.operation.lock().await;
            if !sync_runtime.broker.active.load(Ordering::SeqCst) {
                continue;
            }
            let epoch = sync_runtime.epoch();
            let sync_result = sync_runtime.vault.lock().await.sync().await;
            match sync_result {
                Ok(_) => {
                    if let Err(e) = sync_runtime.publish_keys(epoch, false).await {
                        tracing::debug!("SSH refresh failed: {e}");
                    }
                }
                Err(e) => {
                    tracing::debug!("Background sync failed: {e}");
                    if !sync_runtime.vault.lock().await.is_unlocked() {
                        sync_runtime.revoke_now();
                    }
                }
            }
        }
    });
    let limit = Arc::new(Semaphore::new(32));
    let mut signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        let incoming = tokio::select! {_ = runtime.shutdown.cancelled()=>break,_=tokio::signal::ctrl_c()=>break,_=signal.recv()=>break,incoming=listener.accept()=>incoming};
        let (mut stream, _) = incoming?;
        let credentials = stream.peer_cred()?;
        // SAFETY: geteuid has no preconditions.
        if credentials.uid() != unsafe { libc::geteuid() } {
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let runtime = runtime.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let request: Request =
                match tokio::time::timeout(Duration::from_secs(10), ipc::read_frame(&mut stream))
                    .await
                {
                    Ok(Ok(request)) => request,
                    _ => return,
                };
            let result = runtime.handle(&request).await;
            if result.is_err() && matches!(request.method.as_str(), "login" | "unlock") {
                let _ = runtime.suspend(false).await;
            }
            // A rejected refresh/API response can revoke the vault from inside the backend.
            if runtime.broker.active.load(Ordering::SeqCst)
                && !runtime.vault.lock().await.is_unlocked()
            {
                runtime.revoke_now();
            }
            let response = Response::result(&request, result);
            let _ = ipc::write_frame(&mut stream, &response).await;
        });
    }
    runtime.shutdown.cancel();
    runtime.revoke_now();
    monitor.abort();
    sync.abort();
    runtime.vault.lock().await.lock();
    drop(listener);
    let _ = fs::remove_file(socket);
    let _ = fs::remove_file(paths.runtime.join("daemon.pid"));
    FileExt::unlock(&lock)?;
    Ok(())
}

pub async fn start(paths: &Paths, root: Option<&Path>) -> Result<Value> {
    if let Ok(status) = ipc::call(paths, "status", json!({})).await {
        return Ok(status);
    }
    paths.prepare()?;
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(paths.runtime.join("daemon.log"))?;
    let mut command = std::process::Command::new(std::env::current_exe()?);
    if let Some(root) = root {
        command.arg("--data-dir").arg(std::path::absolute(root)?);
    }
    command
        .args(["daemon", "run"])
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    // SAFETY: the post-fork callback calls only async-signal-safe setsid and creates no
    // threads, locks, or heap allocations. No borrowed state crosses the exec boundary.
    unsafe {
        use std::os::unix::process::CommandExt;
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    for _ in 0..100 {
        if let Some(status) = child.try_wait()? {
            bail!(
                "Daemon exited with {status}; inspect {}",
                paths.runtime.join("daemon.log").display()
            );
        }
        if let Ok(status) = ipc::call(paths, "status", json!({})).await {
            return Ok(status);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    bail!(
        "Daemon did not become ready; inspect {}",
        paths.runtime.join("daemon.log").display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_latch_rejects_screen_unlock_until_wake_and_fresh_verification() {
        let session = SessionState::default();
        assert_eq!(
            session.observe(SessionEvent::Unlocked, true),
            SessionChange::Unlocked
        );
        assert!(session.is_unlocked());
        assert_eq!(
            session.observe(SessionEvent::Sleeping, true),
            SessionChange::Suspend
        );
        assert!(session.blocks_unlock());
        assert_eq!(session.description(), "sleeping");

        // The independent screensaver stream may deliver a queued unlock or
        // even a lock/unlock pair after PrepareForSleep(true). Neither clears
        // the sleep latch or permits password/system automatic unlocking.
        assert_eq!(
            session.observe(SessionEvent::Unlocked, true),
            SessionChange::None
        );
        assert!(!session.is_unlocked());
        assert_eq!(
            session.observe(SessionEvent::Locked, true),
            SessionChange::Suspend
        );
        assert_eq!(
            session.observe(SessionEvent::Unlocked, true),
            SessionChange::None
        );
        assert!(session.blocks_unlock());
        assert_eq!(session.description(), "sleeping");

        assert_eq!(
            session.observe(SessionEvent::Awake, true),
            SessionChange::None
        );
        assert_eq!(session.description(), "locked");
        assert!(session.blocks_unlock());
        assert!(!session.is_unlocked());
        assert_eq!(
            session.observe(SessionEvent::Unlocked, true),
            SessionChange::Unlocked
        );
        assert!(!session.blocks_unlock());
        assert!(session.is_unlocked());
    }

    #[test]
    fn unavailable_monitor_preserves_terminal_mode_but_lost_monitor_stays_locked_on_wake() {
        let session = SessionState::default();
        assert_eq!(
            session.observe(SessionEvent::MonitorUnavailable, true),
            SessionChange::None
        );
        assert!(!session.blocks_unlock());
        assert!(!session.is_unlocked());
        assert_eq!(session.description(), "unavailable");

        session.observe(SessionEvent::Unlocked, true);
        session.observe(SessionEvent::Sleeping, true);
        assert_eq!(
            session.observe(SessionEvent::MonitorUnavailable, true),
            SessionChange::Suspend
        );
        session.observe(SessionEvent::Awake, true);
        assert_eq!(session.description(), "lost");
        assert!(session.blocks_unlock());
        assert!(!session.is_unlocked());
    }

    #[test]
    fn reconnected_monitor_requires_fresh_awake_and_screen_state() {
        let session = SessionState::default();
        session.observe(SessionEvent::Unlocked, true);
        session.observe(SessionEvent::Sleeping, true);
        session.observe(SessionEvent::MonitorUnavailable, true);
        session.observe(SessionEvent::Unlocked, true);
        assert!(session.blocks_unlock());

        // Linux reconnects query logind, then publish the current screen state.
        session.observe(SessionEvent::Awake, true);
        assert!(session.blocks_unlock());
        session.observe(SessionEvent::Locked, true);
        assert!(session.blocks_unlock());
        session.observe(SessionEvent::Unlocked, true);
        assert!(session.is_unlocked());
    }

    #[test]
    fn password_access_while_locked_includes_startup_and_verified_wake() {
        let session = SessionState::default();
        for initial in [None, Some(SessionEvent::Unlocked)] {
            if let Some(event) = initial {
                session.observe(event, false);
            }
            for _ in 0..2 {
                assert_eq!(
                    session.observe(SessionEvent::Locked, false),
                    SessionChange::ScreenLocked
                );
                assert_eq!(session.description(), "locked");
                assert!(!session.blocks_unlock());
                assert!(!session.is_unlocked());
            }
        }
        assert_eq!(
            session.observe(SessionEvent::Sleeping, false),
            SessionChange::Suspend
        );
        for event in [SessionEvent::Locked, SessionEvent::Unlocked] {
            session.observe(event, false);
            assert_eq!(session.description(), "sleeping");
            assert!(session.blocks_unlock());
            assert!(!session.screen_locked());
        }
        session.observe(SessionEvent::Awake, false);
        assert!(session.blocks_unlock());
        assert!(!session.screen_locked());
        session.observe(SessionEvent::Locked, false);
        assert!(!session.blocks_unlock());
        assert!(!session.is_unlocked());
    }

    #[test]
    fn session_switch_monitor_loss_and_strict_screen_lock_revoke_access() {
        for (event, strict) in [
            (SessionEvent::Inactive, false),
            (SessionEvent::MonitorUnavailable, false),
            (SessionEvent::Locked, true),
        ] {
            let session = SessionState::default();
            session.observe(SessionEvent::Locked, false);
            assert_eq!(session.observe(event, strict), SessionChange::Suspend);
            assert!(session.blocks_unlock());
            assert_eq!(session.screen_locked(), strict);
        }
    }

    fn runtime_with_signing_key() -> (tempfile::TempDir, Runtime) {
        let temp = tempfile::Builder::new()
            .prefix("bwa-refresh-")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = Paths::new(Some(temp.path())).unwrap();
        paths.prepare().unwrap();
        let config = Arc::new(RwLock::new(Config::default()));
        let broker = Arc::new(Broker::new(config.clone()));
        let agent = Arc::new(SshAgent::start(&paths.ssh_socket(), broker.clone()).unwrap());
        let key = crate::ssh::generate_key("ed25519").unwrap();
        agent
            .replace_keys(vec![KeyPayload {
                private_key_pem: key["sshKey"]["privateKey"].as_str().unwrap().into(),
                name: "previous key".into(),
                vault_id: "previous".into(),
            }])
            .unwrap();
        broker.active.store(true, Ordering::SeqCst);
        let runtime = Runtime {
            paths: paths.clone(),
            config,
            vault: Arc::new(Mutex::new(Vault::open(&paths.data).unwrap())),
            broker,
            agent,
            session: SessionState::default(),
            transition: StdMutex::new(()),
            operation: Mutex::new(()),
            shutdown: CancellationToken::new(),
        };
        (temp, runtime)
    }

    async fn assert_no_identities(runtime: &Runtime) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        assert!(!runtime.broker.active.load(Ordering::SeqCst));
        let mut stream = UnixStream::connect(runtime.paths.ssh_socket())
            .await
            .unwrap();
        stream.write_all(&[0, 0, 0, 1, 11]).await.unwrap();
        assert_eq!(stream.read_u32().await.unwrap(), 5);
        assert_eq!(stream.read_u8().await.unwrap(), 12);
        assert_eq!(stream.read_u32().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn sleep_revokes_signing_and_cancels_in_flight_password_unlock() {
        let (_temp, runtime) = runtime_with_signing_key();
        runtime.config.write().await.lock_on_screen_lock = false;
        runtime.observe_session(SessionEvent::Unlocked).await;
        let epoch = runtime.epoch();
        runtime.observe_session(SessionEvent::Locked).await;
        assert_eq!(runtime.epoch(), epoch);
        assert!(runtime.broker.active.load(Ordering::SeqCst));
        assert!(runtime.can_unlock(false).is_ok());
        assert!(runtime.can_unlock(true).is_err());
        runtime.observe_session(SessionEvent::Sleeping).await;
        assert_no_identities(&runtime).await;
        assert!(runtime.can_unlock(false).is_err());
        runtime.observe_session(SessionEvent::Awake).await;
        runtime.observe_session(SessionEvent::Locked).await;
        assert!(runtime.clear_manual_lock(epoch, false).await.is_err());
        assert!(runtime.can_unlock(false).is_ok());
        assert_no_identities(&runtime).await;
    }

    #[tokio::test]
    async fn malformed_refresh_cannot_keep_previous_signing_keys() {
        let (_temp, runtime) = runtime_with_signing_key();
        assert!(
            runtime
                .replace_agent_keys(vec![KeyPayload {
                    private_key_pem: "invalid private key".into(),
                    name: "broken new key".into(),
                    vault_id: "new".into()
                }])
                .is_err()
        );
        assert_no_identities(&runtime).await;
    }
    #[test]
    fn redaction_covers_nested_secrets_and_hidden_custom_fields() {
        let mut item = json!({"login":{"username":"visible","password":"secret","totp":"secret","fido2Credentials":[{"keyValue":"secret"}]},"sshKey":{"privateKey":"secret","publicKey":"public"},"bankAccount":{"pin":"secret"},"passport":{"nationalIdentificationNumber":"secret"},"notes":"secret","fields":[{"type":1,"value":"secret"},{"type":0,"value":"visible"}]});
        redact(&mut item);
        let encoded = item.to_string();
        assert!(!encoded.contains("secret"));
        assert!(encoded.contains("visible"));
        assert!(encoded.contains("public"));
    }
}
