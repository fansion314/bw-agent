use anyhow::{Context, Result, bail};
use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

/// Owns a nonblocking advisory lock before touching a socket pathname.
/// It unlinks only its own inode, so shutdown cannot unlink a replacement server.
pub(super) struct SocketGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
    _lock: File,
}
impl SocketGuard {
    pub(super) fn bind(path: &Path) -> Result<(tokio::net::UnixListener, Self)> {
        let parent = path
            .parent()
            .context("SSH socket needs a parent directory")?;
        let dir = fs::symlink_metadata(parent).context("SSH socket directory must exist")?;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        if !dir.is_dir() || dir.uid() != uid || dir.mode() & 0o077 != 0 {
            bail!("SSH socket directory must be owned by this user with mode 0700");
        }
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(lock_path)?;
        let meta = lock.metadata()?;
        if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            bail!("unsafe SSH socket lock file");
        }
        // SAFETY: fd is live; LOCK_NB prevents blocking daemon startup.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            bail!("SSH agent is already running (socket lock held)");
        }
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() || meta.uid() != uid {
                    bail!("refusing to replace a non-socket or foreign SSH socket");
                }
                match std::os::unix::net::UnixStream::connect(path) {
                    Ok(_) => bail!("SSH socket already accepts connections"),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                        ) =>
                    {
                        fs::remove_file(path)?
                    }
                    Err(e) => return Err(e).context("checking existing SSH socket"),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        let listener = tokio::net::UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let meta = fs::symlink_metadata(path)?;
        Ok((
            listener,
            Self {
                path: path.to_owned(),
                dev: meta.dev(),
                ino: meta.ino(),
                _lock: lock,
            },
        ))
    }
}
impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.dev() == self.dev
            && meta.ino() == self.ino
            && meta.file_type().is_socket()
        {
            let _ = fs::remove_file(&self.path);
        }
        // A concurrently spawned child can briefly inherit this open-file description
        // before exec closes CLOEXEC descriptors. Explicit unlock prevents that
        // transient inheritance from keeping a stopped agent's lease alive.
        // SAFETY: this guard owns the live descriptor and its exclusive flock.
        unsafe {
            libc::flock(self._lock.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
