//! KDE KWallet and polkit integration over their native D-Bus interfaces.
use super::{APP_ID, Diagnostics, POLKIT_ACTION, ReadMode, SessionEvent};
use anyhow::{Context, Result, bail, ensure};
use futures_util::StreamExt;
use std::{collections::HashMap, time::Duration};
use tokio::sync::mpsc;
use zbus::{Connection, OwnedObjectPath, Proxy, Variant};
use zeroize::Zeroizing;

const FOLDER: &str = APP_ID;
type PolkitActionDescription = (
    String,
    String,
    String,
    String,
    String,
    String,
    u32,
    u32,
    u32,
    HashMap<String, String>,
);
const WALLET_ENDPOINTS: [(&str, &str); 2] = [
    ("org.kde.kwalletd6", "/modules/kwalletd6"),
    ("org.kde.kwalletd5", "/modules/kwalletd5"),
];

async fn wallet_endpoint(connection: &Connection) -> Result<(&'static str, &'static str)> {
    let bus = zbus::fdo::DBusProxy::new(connection).await?;
    for (name, path) in WALLET_ENDPOINTS {
        if bus.name_has_owner(name.try_into()?).await? {
            return Ok((name, path));
        }
    }
    bail!("KDE KWallet is not running in this user session")
}

async fn wallet(connection: &Connection) -> Result<Proxy<'_>> {
    let (name, path) = wallet_endpoint(connection).await?;
    Ok(Proxy::new(connection, name, path, "org.kde.KWallet").await?)
}

async fn wallet_unlocked(connection: &Connection, proxy: &Proxy<'_>, name: &str) -> Result<bool> {
    const KDE_SECRETS: &str = "org.kde.secretservicecompat";
    let bus = zbus::fdo::DBusProxy::new(connection).await?;
    if bus.name_has_owner(KDE_SECRETS.try_into()?).await? {
        // KDE 6.30's compatibility wrapper reports isOpen only after an
        // application has obtained a handle. PAM can already have unlocked the
        // backend while isOpen is false. Query KDE's own service, never an
        // arbitrary org.freedesktop.secrets provider or an activating method.
        let service = Proxy::new(
            connection,
            KDE_SECRETS,
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
        )
        .await?;
        let path: OwnedObjectPath = service.call("ReadAlias", &("default",)).await?;
        ensure!(path.as_str() != "/", "KDE default wallet does not exist");
        let collection = Proxy::new(
            connection,
            KDE_SECRETS,
            path.as_str(),
            "org.freedesktop.Secret.Collection",
        )
        .await?;
        let label: String = collection.get_property("Label").await?;
        ensure!(
            label == name,
            "KDE default collection does not match KWallet"
        );
        let locked: bool = collection.get_property("Locked").await?;
        return Ok(!locked);
    }
    Ok(proxy.call("isOpen", &(name,)).await?)
}

async fn open_wallet(connection: &Connection, proxy: &Proxy<'_>, interactive: bool) -> Result<i32> {
    let name: String = proxy.call("networkWallet", &()).await?;
    if !interactive {
        ensure!(
            wallet_unlocked(connection, proxy, &name).await?,
            "KWallet is locked; unlock the KDE wallet or run `unlock --system`"
        );
    }
    let handle: i32 = proxy.call("open", &(name.as_str(), 0_i64, APP_ID)).await?;
    ensure!(handle >= 0, "KWallet access was denied or cancelled");
    Ok(handle)
}

pub async fn keyring_available() -> Result<bool> {
    let connection = Connection::session().await?;
    Ok(wallet_endpoint(&connection).await.is_ok())
}

pub async fn keyring_read(id: &str, mode: ReadMode) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let connection = Connection::session().await?;
    let proxy = wallet(&connection).await?;
    let handle = open_wallet(&connection, &proxy, mode == ReadMode::Authenticate).await?;
    let exists: bool = proxy
        .call("hasEntry", &(handle, FOLDER, id, APP_ID))
        .await?;
    if !exists {
        return Ok(None);
    }
    let value: Vec<u8> = proxy
        .call("readEntry", &(handle, FOLDER, id, APP_ID))
        .await?;
    ensure!(
        !value.is_empty(),
        "KWallet returned an empty unlock credential"
    );
    Ok(Some(Zeroizing::new(value)))
}

pub async fn keyring_write(id: &str, secret: &[u8]) -> Result<()> {
    ensure!(
        !secret.is_empty(),
        "refusing to store an empty unlock credential"
    );
    let connection = Connection::session().await?;
    let proxy = wallet(&connection).await?;
    let handle = open_wallet(&connection, &proxy, true).await?;
    let exists: bool = proxy.call("hasFolder", &(handle, FOLDER, APP_ID)).await?;
    if !exists {
        let created: bool = proxy
            .call("createFolder", &(handle, FOLDER, APP_ID))
            .await?;
        ensure!(created, "could not create bw-agent KWallet folder");
    }
    let result: i32 = proxy
        .call("writeEntry", &(handle, FOLDER, id, secret, APP_ID))
        .await?;
    ensure!(result == 0, "KWallet failed to save unlock credential");
    Ok(())
}

pub async fn keyring_delete(id: &str) -> Result<()> {
    let connection = Connection::session().await?;
    let proxy = wallet(&connection).await?;
    let handle = open_wallet(&connection, &proxy, false).await?;
    let exists: bool = proxy
        .call("hasEntry", &(handle, FOLDER, id, APP_ID))
        .await?;
    if exists {
        let result: i32 = proxy
            .call("removeEntry", &(handle, FOLDER, id, APP_ID))
            .await?;
        ensure!(result == 0, "KWallet failed to delete unlock credential");
    }
    Ok(())
}

pub async fn authenticate(_reason: &str) -> Result<bool> {
    let connection = zbus::connection::Builder::system()
        .method_timeout(Duration::from_secs(65))
        .build()
        .await?;
    authenticate_on(&connection).await
}

async fn authenticate_on(connection: &Connection) -> Result<bool> {
    let proxy = Proxy::new(
        connection,
        "org.freedesktop.PolicyKit1",
        "/org/freedesktop/PolicyKit1/Authority",
        "org.freedesktop.PolicyKit1.Authority",
    )
    .await?;
    let name = connection
        .unique_name()
        .context("system D-Bus did not assign an identity")?
        .as_str();
    let subject = (
        "system-bus-name",
        HashMap::from([("name", Variant::from(name))]),
    );
    // Unprivileged callers may check their own identity, but cannot supply
    // details (including polkit.message). Use the installed policy's message.
    let details = HashMap::<&str, &str>::new();
    let cancellation = uuid::Uuid::new_v4().to_string();
    let (authorized, challenge, details): (bool, bool, HashMap<String, String>) = proxy.call("CheckAuthorization", &(subject, POLKIT_ACTION, details, 1_u32, cancellation.as_str())).await.context("polkit authorization failed; install the bw-agent policy and run a user authentication agent, or use terminal approval")?;
    authorization_result(authorized, challenge, &details)
}

fn authorization_result(
    authorized: bool,
    challenge: bool,
    details: &HashMap<String, String>,
) -> Result<bool> {
    if authorized {
        return Ok(true);
    }
    if details
        .get("polkit.dismissed")
        .is_some_and(|value| !value.is_empty())
    {
        return Ok(false);
    }
    ensure!(
        !challenge,
        "System authentication did not obtain an interactive authorization; use terminal approval"
    );
    Ok(false)
}

async fn screen_proxy(connection: &Connection) -> Result<Proxy<'_>> {
    for (destination, path, interface) in [
        (
            "org.freedesktop.ScreenSaver",
            "/ScreenSaver",
            "org.freedesktop.ScreenSaver",
        ),
        (
            "org.freedesktop.ScreenSaver",
            "/org/freedesktop/ScreenSaver",
            "org.freedesktop.ScreenSaver",
        ),
        (
            "org.gnome.ScreenSaver",
            "/org/gnome/ScreenSaver",
            "org.gnome.ScreenSaver",
        ),
    ] {
        let proxy = Proxy::new(connection, destination, path, interface).await?;
        if proxy.call::<_, _, bool>("GetActive", &()).await.is_ok() {
            return Ok(proxy);
        }
    }
    bail!("no supported screensaver lock monitor is available")
}

async fn session_path(connection: &Connection) -> Result<OwnedObjectPath> {
    let manager = Proxy::new(
        connection,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;
    Ok(manager
        .call("GetSessionByPID", &(std::process::id(),))
        .await?)
}

pub async fn session_events() -> Result<mpsc::UnboundedReceiver<SessionEvent>> {
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(supervise_session(tx, || async {
        let session = zbus::connection::Builder::session()
            .method_timeout(Duration::from_secs(5))
            .build()
            .await?;
        let system = zbus::connection::Builder::system()
            .method_timeout(Duration::from_secs(5))
            .build()
            .await?;
        Ok((session, system))
    }));
    Ok(rx)
}

async fn supervise_session<F, Fut>(tx: mpsc::UnboundedSender<SessionEvent>, mut connect: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(Connection, Connection)>>,
{
    let mut reported = false;
    let mut reconnecting = false;
    loop {
        let attempt = async {
            let (session, system) = connect().await?;
            monitor_session(&tx, &session, &system, reconnecting).await
        };
        let result = tokio::select! {
            _ = tx.closed() => return,
            result = attempt => result,
        };
        if let Err(error) = result {
            if !reported {
                tracing::warn!("Desktop session monitor unavailable; retrying: {error:#}");
                reported = true;
            } else {
                tracing::debug!("Desktop session monitor retry failed: {error:#}");
            }
        }
        if tx.send(SessionEvent::MonitorUnavailable).is_err() {
            return;
        }
        reconnecting = true;
        tokio::select! {
            _ = tx.closed() => return,
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
    }
}

async fn monitor_session(
    tx: &mpsc::UnboundedSender<SessionEvent>,
    session: &Connection,
    system: &Connection,
    reconnecting: bool,
) -> Result<()> {
    let screen = screen_proxy(session).await?;
    let screen_name = screen.destination().as_str().to_owned();
    let manager = Proxy::new(
        system,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;
    // Subscribe before reading initial state, so a transition cannot disappear
    // between the GetActive reply and installation of the match rules.
    let mut active_changes = screen.receive_signal("ActiveChanged").await?;
    let mut sleep_changes = manager.receive_signal("PrepareForSleep").await?;
    let session_bus = Proxy::new(
        session,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )
    .await?;
    let system_bus = Proxy::new(
        system,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )
    .await?;
    let mut session_owners = session_bus.receive_signal("NameOwnerChanged").await?;
    let mut system_owners = system_bus.receive_signal("NameOwnerChanged").await?;
    let path = session_path(system).await.ok();
    let login_session = match path.as_ref() {
        Some(path) => Some(
            Proxy::new(
                system,
                "org.freedesktop.login1",
                path.as_str(),
                "org.freedesktop.login1.Session",
            )
            .await?,
        ),
        None => None,
    };
    let mut lock_requests = match login_session.as_ref() {
        Some(proxy) => Some(proxy.receive_signal("Lock").await?),
        None => None,
    };
    let locked: bool = screen.call("GetActive", &()).await?;
    let sleeping: bool = manager.get_property("PreparingForSleep").await?;
    // Reconnection may have missed the resume signal. Only this fresh logind
    // query can clear a previous sleep latch, before the verified screen state.
    if reconnecting && !sleeping {
        let _ = tx.send(SessionEvent::Awake);
    }
    let _ = tx.send(if sleeping {
        SessionEvent::Sleeping
    } else if locked {
        SessionEvent::Locked
    } else {
        SessionEvent::Unlocked
    });
    loop {
        tokio::select! {
            _ = tx.closed() => return Ok(()),
            message = active_changes.next() => {
                let message = message.context("screensaver monitor disconnected")?;
                let (active,): (bool,) = message.body().deserialize()?;
                let _ = tx.send(if active { SessionEvent::Locked } else { SessionEvent::Unlocked });
            }
            message = sleep_changes.next() => {
                let message = message.context("sleep monitor disconnected")?;
                let (sleeping,): (bool,) = message.body().deserialize()?;
                let _ = tx.send(if sleeping { SessionEvent::Sleeping } else { SessionEvent::Awake });
                // Waking alone never enables signing. Only an actual unlocked
                // screensaver state, queried after wake, can produce Unlocked.
                if !sleeping {
                    let active: bool = screen.call("GetActive", &()).await?;
                    let _ = tx.send(if active { SessionEvent::Locked } else { SessionEvent::Unlocked });
                }
            }
            message = session_owners.next() => {
                let message = message.context("session bus monitor disconnected")?;
                let (name, previous, next): (String, String, String) = message.body().deserialize()?;
                ensure!(name != screen_name || previous.is_empty() || previous == next, "screensaver owner changed");
            }
            message = system_owners.next() => {
                let message = message.context("system bus monitor disconnected")?;
                let (name, previous, next): (String, String, String) = message.body().deserialize()?;
                ensure!(name != "org.freedesktop.login1" || previous.is_empty() || previous == next, "logind owner changed");
            }
            message = async {
                match lock_requests.as_mut() {
                    Some(stream) => stream.next().await,
                    None => std::future::pending().await,
                }
            } => {
                message.context("logind session monitor disconnected")?;
                let _ = tx.send(SessionEvent::Locked);
            }
        }
    }
}

pub async fn doctor() -> Diagnostics {
    let keyring_available = keyring_available().await.unwrap_or(false);
    let session_monitor_available = async {
        let session = Connection::session().await?;
        let system = Connection::system().await?;
        let screen = screen_proxy(&session).await?;
        let _: bool = screen.call("GetActive", &()).await?;
        let manager = Proxy::new(
            &system,
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        )
        .await?;
        let _: bool = manager.get_property("PreparingForSleep").await?;
        Ok::<bool, anyhow::Error>(true)
    }
    .await
    .unwrap_or(false);
    let system_authentication_available = match Connection::system().await {
        Ok(connection) => {
            let result = async {
                let proxy = Proxy::new(
                    &connection,
                    "org.freedesktop.PolicyKit1",
                    "/org/freedesktop/PolicyKit1/Authority",
                    "org.freedesktop.PolicyKit1.Authority",
                )
                .await?;
                let actions: Vec<PolkitActionDescription> =
                    proxy.call("EnumerateActions", &("",)).await?;
                Ok::<bool, anyhow::Error>(actions.iter().any(|a| a.0 == POLKIT_ACTION))
            }
            .await;
            result.unwrap_or(false)
        }
        Err(_) => false,
    };
    Diagnostics {
        platform: "linux", keyring_available, system_authentication_available, session_monitor_available,
        notes: vec!["Only KDE KWallet is supported; no fallback to a different Secret Service provider is used.".into(), "Install packaging/world.fansionia.bw-agent.policy under /usr/share/polkit-1/actions with administrator approval. The daemon always runs as the user.".into(), "KWallet PAM/SDDM configuration is managed by the user; bw-agent does not modify it.".into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires scripts/test-isolated-kwallet.py with a fresh real KDE provider"]
    async fn preunlocked_kwallet_allows_automatic_read_without_existing_handle() {
        assert_eq!(
            std::env::var("BW_AGENT_ISOLATED_KWALLET_TEST").as_deref(),
            Ok("1"),
            "Run only through scripts/test-isolated-kwallet.py"
        );
        let connection = Connection::session().await.unwrap();
        let proxy = wallet(&connection).await.unwrap();
        let name: String = proxy.call("networkWallet", &()).await.unwrap();
        let wrapper_open: bool = proxy.call("isOpen", &(name.as_str(),)).await.unwrap();
        assert!(
            !wrapper_open,
            "Test requires a fresh wrapper without handles"
        );
        assert!(wallet_unlocked(&connection, &proxy, &name).await.unwrap());
        let absent = format!("isolated-keyring-test-{}", uuid::Uuid::new_v4());
        assert!(
            keyring_read(&absent, ReadMode::Automatic)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    #[ignore = "requires scripts/test-isolated-kwallet.py with a locked real KDE provider"]
    async fn locked_kwallet_denies_automatic_read() {
        assert_eq!(
            std::env::var("BW_AGENT_ISOLATED_KWALLET_TEST").as_deref(),
            Ok("1"),
            "Run only through scripts/test-isolated-kwallet.py"
        );
        let connection = Connection::session().await.unwrap();
        let proxy = wallet(&connection).await.unwrap();
        let name: String = proxy.call("networkWallet", &()).await.unwrap();
        assert!(!wallet_unlocked(&connection, &proxy, &name).await.unwrap());
        let absent = format!("isolated-keyring-test-{}", uuid::Uuid::new_v4());
        let error = keyring_read(&absent, ReadMode::Automatic)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("KWallet is locked"));
    }

    #[test]
    fn missing_authentication_agent_allows_terminal_fallback_but_cancellation_denies() {
        let empty = HashMap::new();
        assert!(authorization_result(true, false, &empty).unwrap());
        assert!(!authorization_result(false, false, &empty).unwrap());
        assert!(authorization_result(false, true, &empty).is_err());
        assert!(
            !authorization_result(
                false,
                true,
                &HashMap::from([("polkit.dismissed".into(), "true".into())])
            )
            .unwrap()
        );
    }
}

#[cfg(test)]
#[path = "linux_dbus_tests.rs"]
mod dbus_tests;
