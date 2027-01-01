//! Private buses only: never register test services on the user's desktop bus.
use super::*;
use std::{
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use zbus::OwnedVariant;

struct Bus {
    process: Child,
    address: String,
    _directory: tempfile::TempDir,
}

impl Bus {
    async fn start() -> Self {
        let directory = tempfile::Builder::new()
            .prefix("bwa-dbus-")
            .tempdir_in("/tmp")
            .unwrap();
        let address = format!("unix:path={}/bus", directory.path().display());
        let process = Command::new("dbus-daemon")
            .args([
                "--session",
                "--nofork",
                "--nopidfile",
                "--address",
                &address,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("Linux D-Bus regression tests require dbus-daemon");
        let mut bus = Self {
            process,
            address,
            _directory: directory,
        };
        for _ in 0..100 {
            assert!(bus.process.try_wait().unwrap().is_none());
            if bus.connect().await.is_ok() {
                return bus;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("private test bus did not start");
    }

    async fn connect(&self) -> Result<Connection> {
        Ok(zbus::connection::Builder::address(self.address.as_str())
            .method_timeout(Duration::from_secs(2))
            .build()
            .await?)
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

struct Screen(Arc<AtomicBool>);

#[zbus::interface(name = "org.freedesktop.ScreenSaver")]
impl Screen {
    fn get_active(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

struct Manager(Arc<AtomicBool>);

#[zbus::interface(name = "org.freedesktop.login1.Manager")]
impl Manager {
    #[zbus(property)]
    fn preparing_for_sleep(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

async fn screen_service(bus: &Bus, active: Arc<AtomicBool>) -> Connection {
    zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.ScreenSaver")
        .serve_at("/ScreenSaver", Screen(active))
        .build()
        .await
        .unwrap()
}

async fn event(events: &mut mpsc::UnboundedReceiver<SessionEvent>) -> SessionEvent {
    tokio::time::timeout(Duration::from_secs(8), events.recv())
        .await
        .expect("monitor did not publish the expected event")
        .expect("monitor terminated instead of reconnecting")
}

#[tokio::test]
async fn reconnects_when_desktop_starts_and_recovers_after_screen_service_restart() {
    let bus = Bus::start().await;
    let sleeping = Arc::new(AtomicBool::new(false));
    let manager = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.login1")
        .serve_at("/org/freedesktop/login1", Manager(sleeping.clone()))
        .build()
        .await
        .unwrap();
    let address = bus.address.clone();
    let (tx, mut events) = mpsc::unbounded_channel();
    let monitor = tokio::spawn(supervise_session(tx, move || {
        let address = address.clone();
        async move {
            let connection = zbus::connection::Builder::address(address.as_str())
                .method_timeout(Duration::from_secs(2))
                .build()
                .await?;
            Ok((connection.clone(), connection))
        }
    }));
    assert_eq!(event(&mut events).await, SessionEvent::MonitorUnavailable);

    // A login-started daemon must recover when the desktop appears later.
    let active = Arc::new(AtomicBool::new(false));
    let screen = screen_service(&bus, active.clone()).await;
    assert_eq!(event(&mut events).await, SessionEvent::Awake);
    assert_eq!(event(&mut events).await, SessionEvent::Unlocked);
    active.store(true, Ordering::SeqCst);
    screen
        .emit_signal(
            None::<&str>,
            "/ScreenSaver",
            "org.freedesktop.ScreenSaver",
            "ActiveChanged",
            &(true,),
        )
        .await
        .unwrap();
    assert_eq!(event(&mut events).await, SessionEvent::Locked);
    screen
        .release_name("org.freedesktop.ScreenSaver")
        .await
        .unwrap();
    assert_eq!(event(&mut events).await, SessionEvent::MonitorUnavailable);

    // Reconnection must not treat an inactive screensaver as unlocked while
    // logind still reports sleep; a subsequent verified wake can recover.
    sleeping.store(true, Ordering::SeqCst);
    let _screen = screen_service(&bus, Arc::new(AtomicBool::new(false))).await;
    assert_eq!(event(&mut events).await, SessionEvent::Sleeping);
    sleeping.store(false, Ordering::SeqCst);
    manager
        .emit_signal(
            None::<&str>,
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            "PrepareForSleep",
            &(false,),
        )
        .await
        .unwrap();
    assert_eq!(event(&mut events).await, SessionEvent::Awake);
    assert_eq!(event(&mut events).await, SessionEvent::Unlocked);
    drop(events);
    tokio::time::timeout(Duration::from_secs(2), monitor)
        .await
        .unwrap()
        .unwrap();
}

struct Authority {
    caller: String,
    allowed: bool,
}

#[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl Authority {
    fn check_authorization(
        &self,
        subject: (String, HashMap<String, OwnedVariant>),
        action: String,
        details: HashMap<String, String>,
        flags: u32,
        cancellation: String,
    ) -> zbus::fdo::Result<(bool, bool, HashMap<String, String>)> {
        if !details.is_empty() {
            return Err(zbus::fdo::Error::AccessDenied(
                "Only trusted callers can pass details".into(),
            ));
        }
        assert_eq!(subject.0, "system-bus-name");
        assert_eq!(subject.1.len(), 1);
        assert_eq!(<&str>::try_from(&subject.1["name"]).unwrap(), self.caller);
        assert_eq!(action, POLKIT_ACTION);
        assert_eq!(flags, 1, "user interaction must be allowed");
        assert!(!cancellation.is_empty());
        Ok((self.allowed, false, HashMap::new()))
    }
}

#[tokio::test]
async fn polkit_checks_own_identity_without_privileged_details_and_honors_denial() {
    let bus = Bus::start().await;
    let caller = bus.connect().await.unwrap();
    for allowed in [true, false] {
        let authority = zbus::connection::Builder::address(bus.address.as_str())
            .name("org.freedesktop.PolicyKit1")
            .serve_at(
                "/org/freedesktop/PolicyKit1/Authority",
                Authority {
                    caller: caller.unique_name().unwrap().to_string(),
                    allowed,
                },
            )
            .build()
            .await
            .unwrap();
        assert_eq!(authenticate_on(&caller).await.unwrap(), allowed);
        authority
            .release_name("org.freedesktop.PolicyKit1")
            .await
            .unwrap();
    }
}
