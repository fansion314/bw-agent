//! The legacy login Keychain needs no restricted entitlement. Touch ID is an
//! application authorization gate; it is intentionally not a Keychain ACL.
use super::{APP_ID, Diagnostics, ReadMode, SessionEvent, blocking};
use anyhow::{Context, Result, bail, ensure};
use block2::RcBlock;
use objc2::{
    class, msg_send,
    rc::Retained,
    runtime::{AnyObject, Bool},
};
#[cfg(test)]
use objc2_foundation::NSDefaultRunLoopMode;
use objc2_foundation::NSString;
use security_framework::{os::macos::keychain::SecKeychain, passwords};
use std::{ffi::c_void, ptr, sync::mpsc as std_mpsc, time::Duration};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {}
#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {}
#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    fn CGSessionCopyCurrentDictionary() -> *mut AnyObject;
}
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFDictionaryCreate(
        allocator: *const c_void,
        keys: *const *const c_void,
        values: *const *const c_void,
        count: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> *const c_void;
    fn CFDataGetLength(data: *const c_void) -> isize;
    fn CFDataGetBytePtr(data: *const c_void) -> *const u8;
    fn CFRelease(value: *const c_void);
    static kCFBooleanTrue: *const c_void;
    fn CFRunLoopGetMain() -> *mut c_void;
    fn CFRunLoopGetCurrent() -> *mut c_void;
    fn CFRunLoopRun();
    fn CFRunLoopStop(run_loop: *mut c_void);
    fn CFRunLoopWakeUp(run_loop: *mut c_void);
    fn CFRunLoopSourceCreate(
        allocator: *const c_void,
        order: isize,
        context: *mut RunLoopSourceContext,
    ) -> *mut c_void;
    fn CFRunLoopSourceSignal(source: *mut c_void);
    fn CFRunLoopAddSource(run_loop: *mut c_void, source: *mut c_void, mode: *const c_void);
    fn CFRunLoopRemoveSource(run_loop: *mut c_void, source: *mut c_void, mode: *const c_void);
    static kCFRunLoopCommonModes: *const c_void;
}

/// ABI from CoreFoundation/CFRunLoop.h, version-zero source context.
#[repr(C)]
struct RunLoopSourceContext {
    version: isize,
    info: *mut c_void,
    retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    release: Option<unsafe extern "C" fn(*const c_void)>,
    copy_description: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    equal: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> u8>,
    hash: Option<unsafe extern "C" fn(*const c_void) -> usize>,
    schedule: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void)>,
    cancel: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void)>,
    perform: Option<unsafe extern "C" fn(*mut c_void)>,
}

unsafe extern "C" fn stop_completion_loop(_info: *mut c_void) {
    // SAFETY: CoreFoundation invokes this on the run loop owning our source.
    unsafe {
        CFRunLoopStop(CFRunLoopGetCurrent());
    }
}

pub fn run_with_main_loop<F>(future: F) -> Result<()>
where
    F: std::future::Future<Output = Result<()>> + Send + 'static,
{
    // SAFETY: NSThread.isMainThread has no arguments and returns an ObjC BOOL.
    let is_main: Bool = unsafe { msg_send![class!(NSThread), isMainThread] };
    ensure!(
        is_main.as_bool(),
        "the macOS notification loop must run on the process main thread"
    );
    // This manually signalled source both keeps CFRunLoopRun alive without
    // polling and prevents a lost-wakeup race when the worker finishes before
    // the main thread enters its loop.
    let mut context = RunLoopSourceContext {
        version: 0,
        info: ptr::null_mut(),
        retain: None,
        release: None,
        copy_description: None,
        equal: None,
        hash: None,
        schedule: None,
        cancel: None,
        perform: Some(stop_completion_loop),
    };
    // SAFETY: CoreFoundation copies the initialized context. The source has no
    // info pointer and is kept retained until the worker has finished using it.
    let (run_loop, source) = unsafe {
        let run_loop = CFRunLoopGetMain();
        let source = CFRunLoopSourceCreate(ptr::null(), 0, &mut context);
        ensure!(
            !source.is_null(),
            "cannot create the native completion source"
        );
        CFRunLoopAddSource(run_loop, source, kCFRunLoopCommonModes);
        (run_loop, source)
    };
    let source_address = source as usize;
    let loop_address = run_loop as usize;
    let worker = std::thread::Builder::new()
        .name("bw-agent-runtime".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()?
                    .block_on(future)
            }));
            // SAFETY: The main thread retains the CF source until after join. Both
            // signalling and waking a run loop are explicitly thread-safe CF APIs.
            unsafe {
                CFRunLoopSourceSignal(source_address as *mut c_void);
                CFRunLoopWakeUp(loop_address as *mut c_void);
            }
            result
        });
    let result = match worker {
        Ok(worker) => {
            // SAFETY: We checked that this is the process main thread. The
            // completion source will stop it even if signalled before entry.
            unsafe {
                CFRunLoopRun();
            }
            match worker.join() {
                Ok(Ok(result)) => result,
                _ => Err(anyhow::anyhow!("the background daemon runtime panicked")),
            }
        }
        Err(error) => Err(error.into()),
    };
    // SAFETY: The worker has joined (or could not start), so no thread can use
    // the source after its final retained reference is released here.
    unsafe {
        CFRunLoopRemoveSource(run_loop, source, kCFRunLoopCommonModes);
        CFRelease(source);
    }
    result
}
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecItemCopyMatching(query: *const c_void, result: *mut *const c_void) -> i32;
    static kSecClass: *const c_void;
    static kSecClassGenericPassword: *const c_void;
    static kSecAttrService: *const c_void;
    static kSecAttrAccount: *const c_void;
    static kSecReturnData: *const c_void;
    static kSecUseAuthenticationUI: *const c_void;
    static kSecUseAuthenticationUIFail: *const c_void;
}

pub async fn keyring_available() -> Result<bool> {
    blocking(|| Ok(SecKeychain::default().is_ok())).await
}

pub async fn keyring_read(id: &str, mode: ReadMode) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let id = id.to_owned();
    blocking(move || {
        if mode == ReadMode::Automatic {
            return read_without_interaction(&id);
        }
        match passwords::get_generic_password(APP_ID, &id) {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(e) if e.code() == -25300 => Ok(None),
            Err(e) => Err(e).context("read login Keychain item"),
        }
    })
    .await
}

fn read_without_interaction(id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let service = NSString::from_str(APP_ID);
    let account = NSString::from_str(id);
    // SAFETY: All query keys and static values are framework-owned CF objects.
    // NSString and CFString are toll-free bridged; service/account stay alive
    // through the synchronous SecItem call. Null callbacks do not retain them.
    unsafe {
        let keys = [
            kSecClass,
            kSecAttrService,
            kSecAttrAccount,
            kSecReturnData,
            kSecUseAuthenticationUI,
        ];
        let values = [
            kSecClassGenericPassword,
            (&*service as *const NSString).cast(),
            (&*account as *const NSString).cast(),
            kCFBooleanTrue,
            kSecUseAuthenticationUIFail,
        ];
        let query = CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            keys.len() as isize,
            ptr::null(),
            ptr::null(),
        );
        ensure!(!query.is_null(), "cannot allocate Keychain query");
        let mut data = ptr::null();
        let status = SecItemCopyMatching(query, &mut data);
        CFRelease(query);
        if status == -25300 {
            return Ok(None);
        }
        ensure!(
            status == 0,
            "login Keychain item is not accessible without interaction (OSStatus {status}); run `unlock --system` to authorize it"
        );
        ensure!(!data.is_null(), "Keychain returned no secret data");
        let length = CFDataGetLength(data);
        if length < 0 {
            CFRelease(data);
            bail!("invalid Keychain data length");
        }
        if length == 0 {
            CFRelease(data);
            bail!("Keychain returned an empty unlock credential");
        }
        let bytes = CFDataGetBytePtr(data);
        if bytes.is_null() {
            CFRelease(data);
            bail!("Keychain returned invalid secret data");
        }
        let result = Zeroizing::new(std::slice::from_raw_parts(bytes, length as usize).to_vec());
        CFRelease(data);
        Ok(Some(result))
    }
}

pub async fn keyring_write(id: &str, secret: &[u8]) -> Result<()> {
    let id = id.to_owned();
    let secret = Zeroizing::new(secret.to_vec());
    blocking(move || {
        passwords::set_generic_password(APP_ID, &id, &secret).context("write login Keychain item")
    })
    .await
}

pub async fn keyring_delete(id: &str) -> Result<()> {
    let id = id.to_owned();
    blocking(
        move || match passwords::delete_generic_password(APP_ID, &id) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == -25300 => Ok(()),
            Err(e) => Err(e).context("delete login Keychain item"),
        },
    )
    .await
}

fn authentication_available() -> bool {
    // SAFETY: LAContext is linked above and these are its documented methods;
    // policy 1 is deviceOwnerAuthenticationWithBiometrics. No UI is requested.
    unsafe {
        let context: Retained<AnyObject> = msg_send![class!(LAContext), new];
        let mut error: *mut AnyObject = ptr::null_mut();
        let available: Bool = msg_send![&*context, canEvaluatePolicy: 1_isize, error: &mut error];
        available.as_bool()
    }
}

pub async fn authenticate(reason: &str) -> Result<bool> {
    let reason = reason.to_owned();
    let cancellation = CancellationToken::new();
    struct CancelOnDrop(CancellationToken);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.cancel();
        }
    }
    let _cancel_on_drop = CancelOnDrop(cancellation.clone());
    blocking(move || {
        if cancellation.is_cancelled(){return Ok(false);}
        // SAFETY: LAContext method and completion block signatures match Apple's
        // API. The context and block stay alive until the reply or cancellation.
        unsafe {
            let context: Retained<AnyObject> = msg_send![class!(LAContext), new];
            let mut error: *mut AnyObject = ptr::null_mut();
            let available: Bool = msg_send![&*context, canEvaluatePolicy: 1_isize, error: &mut error];
            ensure!(available.as_bool(), "Touch ID is not available in this user session; use terminal approval or master-password unlock");
            let (tx, rx) = std_mpsc::sync_channel(1);
            let reply = RcBlock::new(move |success: Bool, _error: *mut AnyObject| { let _ = tx.send(success.as_bool()); });
            let reason = NSString::from_str(&reason);
            let _: () = msg_send![&*context, evaluatePolicy: 1_isize, localizedReason: &*reason, reply: &*reply];
            let result = wait_authentication_reply(&rx,&cancellation,Duration::from_secs(60));
            let _: () = msg_send![&*context, invalidate];
            Ok(result)
        }
    }).await
}

fn wait_authentication_reply(
    receiver: &std_mpsc::Receiver<bool>,
    cancellation: &CancellationToken,
    timeout: Duration,
) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if cancellation.is_cancelled() {
            return false;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return false;
        }
        match receiver.recv_timeout(remaining.min(Duration::from_millis(50))) {
            Ok(authorized) => return authorized && !cancellation.is_cancelled(),
            Err(std_mpsc::RecvTimeoutError::Disconnected) => return false,
            Err(std_mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Query the console-session dictionary. A non-console/background user must not
/// be considered an unlocked graphical session for automatic vault unlock.
fn initial_session_state() -> Result<SessionEvent> {
    // SAFETY: CGSessionCopyCurrentDictionary returns an owned CFDictionary,
    // toll-free bridged to NSDictionary. NSNumber values are inspected only
    // while their dictionary is retained; Retained releases its +1 reference.
    unsafe {
        let dictionary =
            Retained::from_raw(CGSessionCopyCurrentDictionary()).context("no console session")?;
        // CGSession.h's public kCGSessionOnConsoleKey macro expands to this
        // spelling (including the extra S in CGS).
        let console_key = NSString::from_str("kCGSSessionOnConsoleKey");
        let on_console: *mut AnyObject = msg_send![&*dictionary, objectForKey: &*console_key];
        ensure!(
            !on_console.is_null(),
            "console-session state is unavailable"
        );
        let on_console: Bool = msg_send![on_console, boolValue];
        if !on_console.as_bool() {
            return Ok(SessionEvent::Inactive);
        }
        let user_key = NSString::from_str("kCGSSessionUserIDKey");
        let user: *mut AnyObject = msg_send![&*dictionary, objectForKey: &*user_key];
        ensure!(!user.is_null(), "console-session user is unavailable");
        let user_id: u32 = msg_send![user, unsignedIntValue];
        // SAFETY: geteuid has no preconditions. A privileged/background process
        // must never borrow a different console user's unlocked session state.
        if user_id != libc::geteuid() {
            return Ok(SessionEvent::Inactive);
        }
        let locked_key = NSString::from_str("CGSSessionScreenIsLocked");
        let locked: *mut AnyObject = msg_send![&*dictionary, objectForKey: &*locked_key];
        let is_locked = if locked.is_null() {
            false
        } else {
            let value: Bool = msg_send![locked, boolValue];
            value.as_bool()
        };
        Ok(if is_locked {
            SessionEvent::Locked
        } else {
            SessionEvent::Unlocked
        })
    }
}

pub async fn session_events() -> Result<mpsc::UnboundedReceiver<SessionEvent>> {
    let (tx, rx) = mpsc::unbounded_channel();
    let runtime = tokio::runtime::Handle::current();
    std::thread::Builder::new()
        .name("bw-agent-session".into())
        .spawn(move || {
            let outcome = notification_loop(&tx, &runtime);
            if outcome.is_err() {
                let _ = tx.send(SessionEvent::MonitorUnavailable);
            }
        })?;
    Ok(rx)
}

fn notification_loop(
    tx: &mpsc::UnboundedSender<SessionEvent>,
    runtime: &tokio::runtime::Handle,
) -> Result<()> {
    // SAFETY: The selected Objective-C classes and methods are provided by
    // Foundation/AppKit. Observer tokens and blocks are kept on this thread;
    // callbacks only send a thread-safe channel message and never access UI.
    unsafe {
        let distributed: Retained<AnyObject> =
            msg_send![class!(NSDistributedNotificationCenter), defaultCenter];
        let workspace: Retained<AnyObject> = msg_send![class!(NSWorkspace), sharedWorkspace];
        let local: Retained<AnyObject> = msg_send![&*workspace, notificationCenter];
        let mut observers: Vec<(Retained<AnyObject>, Retained<AnyObject>)> = Vec::new();
        for (center, name, event) in [
            (
                &distributed,
                "com.apple.screenIsLocked",
                SessionEvent::Locked,
            ),
            (
                &distributed,
                "com.apple.screenIsUnlocked",
                SessionEvent::Unlocked,
            ),
            (
                &local,
                "NSWorkspaceWillSleepNotification",
                SessionEvent::Sleeping,
            ),
            (
                &local,
                "NSWorkspaceDidWakeNotification",
                SessionEvent::Awake,
            ),
            (
                &local,
                "NSWorkspaceSessionDidResignActiveNotification",
                SessionEvent::Inactive,
            ),
            (
                &local,
                "NSWorkspaceSessionDidBecomeActiveNotification",
                SessionEvent::Unlocked,
            ),
        ] {
            let tx = tx.clone();
            let block = RcBlock::new(move |_notification: *mut AnyObject| {
                objc2::rc::autoreleasepool(|_| {
                    for state in notification_events(event, initial_session_state) {
                        let _ = tx.send(state);
                    }
                });
            });
            let name = NSString::from_str(name);
            let observer: Retained<AnyObject> = msg_send![&**center, addObserverForName: &*name, object: ptr::null::<AnyObject>(), queue: ptr::null::<AnyObject>(), usingBlock: &*block];
            observers.push((center.clone(), observer));
        }
        let _ = tx.send(initial_session_state().unwrap_or(SessionEvent::MonitorUnavailable));
        // The process main thread pumps CFRunLoop in run_with_main_loop.
        // A secondary NSRunLoop without input sources returns immediately and
        // would spin at 100% CPU. Park this owner thread until its receiver is
        // dropped, keeping observer tokens alive without polling.
        runtime.block_on(tx.closed());
        for (center, observer) in observers {
            let _: () = msg_send![&*center, removeObserver: &*observer];
        }
        Ok(())
    }
}

fn notification_events(
    notice: SessionEvent,
    current: impl FnOnce() -> Result<SessionEvent>,
) -> Vec<SessionEvent> {
    match notice {
        // A lock can now permit password access. Do not let a distributed
        // notification turn a switched-out user into an active console user.
        // A lock can arrive before the dictionary's screen bit changes.
        SessionEvent::Locked => vec![match current() {
            Ok(SessionEvent::Locked | SessionEvent::Unlocked) => SessionEvent::Locked,
            Ok(SessionEvent::Inactive) => SessionEvent::Inactive,
            _ => SessionEvent::MonitorUnavailable,
        }],
        // A distributed unlock notice is untrusted, and waking does not imply
        // unlock. Re-query the current console state before enabling secrets.
        SessionEvent::Unlocked => vec![current().unwrap_or(SessionEvent::MonitorUnavailable)],
        SessionEvent::Awake => vec![
            SessionEvent::Awake,
            current().unwrap_or(SessionEvent::MonitorUnavailable),
        ],
        event => vec![event],
    }
}

pub async fn doctor() -> Diagnostics {
    Diagnostics {
        platform: "macos",
        keyring_available: keyring_available().await.unwrap_or(false),
        system_authentication_available: blocking(|| Ok(authentication_available())).await.unwrap_or(false),
        session_monitor_available: blocking(|| Ok(initial_session_state().is_ok())).await.unwrap_or(false),
        notes: vec!["Touch ID is an application authorization gate over the ordinary login Keychain; no paid developer identity is required.".into(), "Ad-hoc binary upgrades can require granting Keychain access again. Touch ID and LaunchAgent behavior require validation in the user's graphical session.".into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancelled_system_request_does_not_wait_for_user_or_accept_late_success() {
        let (sender, receiver) = std_mpsc::sync_channel(1);
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        sender.send(true).unwrap();
        assert!(!wait_authentication_reply(
            &receiver,
            &cancellation,
            Duration::from_secs(60)
        ));
    }
    #[test]
    fn lock_notice_cannot_restore_an_inactive_or_unknown_console() {
        for state in [SessionEvent::Inactive, SessionEvent::Locked] {
            assert_eq!(
                notification_events(SessionEvent::Locked, || Ok(state)),
                vec![state]
            );
        }
        assert_eq!(
            notification_events(SessionEvent::Locked, || Ok(SessionEvent::Unlocked)),
            vec![SessionEvent::Locked]
        );
        assert_eq!(
            notification_events(SessionEvent::Locked, || Err(anyhow::anyhow!("unavailable"))),
            vec![SessionEvent::MonitorUnavailable]
        );
    }
    #[test]
    fn resume_requires_verified_unlocked_session() {
        assert_eq!(
            notification_events(SessionEvent::Awake, || Ok(SessionEvent::Locked)),
            vec![SessionEvent::Awake, SessionEvent::Locked]
        );
        assert_eq!(
            notification_events(SessionEvent::Awake, || Ok(SessionEvent::Unlocked)),
            vec![SessionEvent::Awake, SessionEvent::Unlocked]
        );
        assert_eq!(
            notification_events(SessionEvent::Unlocked, || Ok(SessionEvent::Locked)),
            vec![SessionEvent::Locked]
        );
        assert_eq!(
            notification_events(SessionEvent::Unlocked, || Err(anyhow::anyhow!(
                "unavailable"
            ))),
            vec![SessionEvent::MonitorUnavailable]
        );
    }
    #[test]
    fn default_runloop_mode_matches_platform_constant() {
        // SAFETY: Foundation owns this process-lifetime constant.
        let mode = unsafe { NSDefaultRunLoopMode };
        assert_eq!(mode.to_string(), "kCFRunLoopDefaultMode");
    }
}
