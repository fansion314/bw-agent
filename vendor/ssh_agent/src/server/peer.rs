use anyhow::{Context, Result, bail};
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use tokio::net::UnixStream;

/// Kernel-verified UID and process identity. `start_time` is an opaque boot/session token.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ClientIdentity {
    pub uid: u32,
    pub pid: Option<u32>,
    pub start_time: Option<u64>,
    pub executable: Option<String>,
}

impl ClientIdentity {
    pub(super) fn from_stream(stream: &UnixStream) -> Result<Self> {
        let cred = stream.peer_cred().context("reading SSH peer credentials")?;
        // SAFETY: geteuid takes no arguments and has no preconditions.
        if cred.uid() != unsafe { libc::geteuid() } {
            bail!("SSH client UID differs from agent UID");
        }
        #[cfg(target_os = "linux")]
        let pid = cred.pid().and_then(|pid| u32::try_from(pid).ok());
        #[cfg(target_os = "macos")]
        let pid = {
            let mut pid: libc::pid_t = 0;
            let mut len = std::mem::size_of_val(&pid) as libc::socklen_t;
            // SAFETY: pointers reference live, correctly sized writable values.
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    0,
                    libc::LOCAL_PEERPID,
                    (&mut pid as *mut libc::pid_t).cast(),
                    &mut len,
                )
            };
            if rc == 0 {
                u32::try_from(pid).ok()
            } else {
                None
            }
        };
        let (start_time, executable) = pid.map(process_identity).unwrap_or_default();
        Ok(Self {
            uid: cred.uid(),
            pid,
            start_time,
            executable,
        })
    }

    pub(super) fn still_current(&self) -> bool {
        let Some(pid) = self.pid else { return false };
        let (start, exe) = process_identity(pid);
        self.start_time.is_some()
            && self.executable.is_some()
            && start == self.start_time
            && exe == self.executable
    }
}

#[cfg(target_os = "linux")]
fn process_identity(pid: u32) -> (Option<u64>, Option<String>) {
    // Read just this process, never scan the system process table.
    let path = PathBuf::from(format!("/proc/{pid}"));
    let start = std::fs::read_to_string(path.join("stat"))
        .ok()
        .and_then(|s| {
            // comm can contain whitespace and parentheses. Fields after its final ')' begin at #3.
            s.rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().nth(19)?.parse().ok())
        });
    let exe = std::fs::read_link(path.join("exe"))
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok());
    (start, exe)
}

#[cfg(target_os = "macos")]
fn process_identity(pid: u32) -> (Option<u64>, Option<String>) {
    let Ok(pid) = i32::try_from(pid) else {
        return (None, None);
    };
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    // SAFETY: proc_pidinfo is passed a buffer sized for the requested proc_bsdinfo flavor.
    let read = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            std::mem::size_of::<libc::proc_bsdinfo>() as i32,
        )
    };
    let start = if read as usize == std::mem::size_of::<libc::proc_bsdinfo>() {
        // SAFETY: the successful call wrote the entire structure.
        let info = unsafe { info.assume_init() };
        Some(
            info.pbi_start_tvsec
                .saturating_mul(1_000_000)
                .saturating_add(info.pbi_start_tvusec),
        )
    } else {
        None
    };
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: proc_pidpath writes at most the supplied buffer length.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    let exe = if n > 0 {
        buf.truncate(n as usize);
        if let Some(nul) = buf.iter().position(|b| *b == 0) {
            buf.truncate(nul);
        }
        String::from_utf8(buf).ok()
    } else {
        None
    };
    (start, exe)
}
