//! Bounded Unix transport around Bitwarden's protocol, crypto and encrypted store.
mod peer;
mod protocol;
mod session_bind;
mod socket;

use crate::{
    crypto::{PublicKey, QueryableKeyData, SignablePrivateKey},
    storage::{
        keydata::SSHKeyData,
        keystore::{InMemoryEncryptedKeyStore, KeyStore},
    },
};
use anyhow::{Result, bail};
pub use peer::ClientIdentity;
use protocol::{
    AgentMessage, build_identities_answer, build_sign_response, detect_namespace, failure, frame,
    parse_message, read_ssh_string, success,
};
pub use protocol::{SIGNamespace, SignFlags};
use session_bind::SessionBindState;
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::Semaphore,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

/// Only explicitly enabled personal vault keys are supplied by the daemon.
/// The PEM is zeroed when this value is dropped, including error paths.
pub struct KeyPayload {
    pub private_key_pem: String,
    pub name: String,
    pub vault_id: String,
}
impl Drop for KeyPayload {
    fn drop(&mut self) {
        self.private_key_pem.zeroize();
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct ApprovalRequest {
    pub vault_id: String,
    pub key_fingerprint: String,
    pub client: ClientIdentity,
    /// `ssh`, `git`, `file`, or `unsupported`.
    pub purpose: String,
    pub host_fingerprint: Option<String>,
}

#[async_trait::async_trait]
pub trait Approval: Send + Sync {
    async fn approve(&self, request: ApprovalRequest) -> Result<bool>;
}

struct State {
    generation: u64,
    keys: InMemoryEncryptedKeyStore,
    metadata: BTreeMap<PublicKey, (String, String)>,
}
struct Shared {
    state: RwLock<State>,
    approver: Arc<dyn Approval>,
}

/// One user-owned SSH agent listener. Dropping it cancels all operations and clears keys.
pub struct SshAgent {
    shared: Arc<Shared>,
    cancel: CancellationToken,
    accept: JoinHandle<()>,
    _socket: socket::SocketGuard,
}
impl SshAgent {
    pub fn start(path: &Path, approver: Arc<dyn Approval>) -> Result<Self> {
        let (listener, socket) = socket::SocketGuard::bind(path)?;
        let shared = Arc::new(Shared {
            state: RwLock::new(State {
                generation: 0,
                keys: InMemoryEncryptedKeyStore::new(),
                metadata: BTreeMap::new(),
            }),
            approver,
        });
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let service = shared.clone();
        let accept = tokio::spawn(async move {
            let limit = Arc::new(Semaphore::new(64));
            loop {
                let incoming = tokio::select! { _ = token.cancelled() => break, incoming = listener.accept() => incoming };
                let Ok((stream, _)) = incoming else { break };
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    continue;
                };
                let Ok(client) = ClientIdentity::from_stream(&stream) else {
                    continue;
                };
                let shared = service.clone();
                let cancel = token.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    tokio::select! { _ = cancel.cancelled() => (), _ = serve(stream, client, shared) => () }
                });
            }
        });
        Ok(Self {
            shared,
            cancel,
            accept,
            _socket: socket,
        })
    }

    /// Parse every key before replacing the store. One invalid key rejects the entire update.
    pub fn replace_keys(&self, keys: Vec<KeyPayload>) -> Result<()> {
        let keys = keys
            .into_iter()
            .map(|k| {
                SSHKeyData::from_private_key_pem(
                    &k.private_key_pem,
                    k.name.clone(),
                    k.vault_id.clone(),
                )
            })
            .collect::<Result<Vec<_>>>()?;
        let mut metadata = BTreeMap::new();
        for key in &keys {
            if metadata
                .insert(
                    key.public_key().clone(),
                    (key.name().clone(), key.cipher_id().clone()),
                )
                .is_some()
            {
                bail!("the same SSH public key appears in more than one enabled vault item");
            }
        }
        let mut state = self.shared.state.write().unwrap_or_else(|p| p.into_inner());
        state.keys.replace(keys)?;
        state.metadata = metadata;
        state.generation = state.generation.wrapping_add(1);
        Ok(())
    }
    /// Clearing is synchronized with signing: no pending approval can sign an old key afterwards.
    pub fn clear(&self) {
        let mut state = self.shared.state.write().unwrap_or_else(|p| p.into_inner());
        state.generation = state.generation.wrapping_add(1);
        state.keys = InMemoryEncryptedKeyStore::new();
        state.metadata.clear();
    }
    pub fn stop(&self) {
        self.cancel.cancel();
        self.accept.abort();
        self.clear();
    }
}
impl Drop for SshAgent {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn serve(mut stream: UnixStream, client: ClientIdentity, shared: Arc<Shared>) {
    let mut session = SessionBindState::default();
    loop {
        let Ok(len) = stream.read_u32().await else {
            return;
        };
        if len == 0 || len > 256 * 1024 {
            return;
        }
        let mut msg = Zeroizing::new(vec![0; len as usize]);
        if stream.read_exact(&mut msg).await.is_err() {
            return;
        }
        let response = if msg[0] == protocol::EXTENSION {
            match read_ssh_string(&msg[1..]) {
                Some((b"session-bind@openssh.com", rest)) if session.parse_and_verify(rest) => {
                    if session.is_forwarding {
                        failure()
                    } else {
                        success()
                    }
                }
                _ => failure(),
            }
        } else if session.is_forwarding {
            failure()
        } else {
            tokio::select! {
                result = dispatch(&msg, &client, &session, &shared) => result.unwrap_or_else(|_| failure()),
                _ = disconnected(&stream) => return,
            }
        };
        if stream.write_all(&frame(response)).await.is_err() {
            return;
        }
    }
}

async fn disconnected(stream: &UnixStream) {
    use std::os::fd::AsRawFd;
    loop {
        let mut byte = 0u8;
        // SAFETY: the stream owns this live socket; MSG_PEEK never consumes protocol bytes.
        let n = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                (&mut byte as *mut u8).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if n == 0 {
            return;
        }
        if n < 0 {
            let error = std::io::Error::last_os_error();
            if !matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) {
                return;
            }
        }
        // Only runs while a request is pending, never as a daemon idle poll.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn dispatch(
    msg: &[u8],
    client: &ClientIdentity,
    session: &SessionBindState,
    shared: &Shared,
) -> Result<Vec<u8>> {
    match parse_message(msg) {
        Some(AgentMessage::RequestIdentities) if msg.len() == 1 => {
            let state = shared.state.read().unwrap_or_else(|p| p.into_inner());
            // Enumerating public identities must not decrypt private keys.
            Ok(build_identities_answer(
                state
                    .metadata
                    .iter()
                    .map(|(key, (name, _))| (key.clone(), name.clone()))
                    .collect(),
            ))
        }
        Some(AgentMessage::SignRequest {
            public_key,
            data,
            flags,
        }) => {
            let data = Zeroizing::new(data);
            let (generation, vault_id) = {
                let state = shared.state.read().unwrap_or_else(|p| p.into_inner());
                let (_, vault_id) = state
                    .metadata
                    .get(&public_key)
                    .ok_or_else(|| anyhow::anyhow!("key unavailable"))?;
                (state.generation, vault_id.clone())
            };
            if !client.still_current() {
                bail!("SSH peer process identity unavailable or changed")
            }
            let purpose = match detect_namespace(&data) {
                None => "ssh",
                Some(SIGNamespace::Git) => "git",
                Some(SIGNamespace::File) => "file",
                Some(SIGNamespace::Unsupported) => "unsupported",
            }
            .to_owned();
            if purpose == "unsupported" {
                bail!("unsupported SSHSIG purpose")
            }
            let key = ssh_key::PublicKey::from_bytes(public_key.blob())?;
            let request = ApprovalRequest {
                vault_id,
                key_fingerprint: key.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
                client: client.clone(),
                purpose,
                host_fingerprint: if session.host_fingerprint.is_empty() {
                    None
                } else {
                    Some(session.host_fingerprint.clone())
                },
            };
            // The host implements its configured (default 60s) approval deadline;
            // this upper bound also protects standalone embedders.
            let approved =
                tokio::time::timeout(Duration::from_secs(3600), shared.approver.approve(request))
                    .await??;
            if !approved || !client.still_current() {
                return Ok(failure());
            }
            // No await after this read lock: clear/replace obtains a write lock, making the
            // generation check and actual signing indivisible with respect to revocation.
            let state = shared.state.read().unwrap_or_else(|p| p.into_inner());
            if state.generation != generation {
                return Ok(failure());
            }
            let Some(private) = state.keys.get_private_key(&public_key)? else {
                return Ok(failure());
            };
            let key = SignablePrivateKey::try_from((private, flags))?;
            Ok(build_sign_response(&key.try_sign(&data)?))
        }
        Some(AgentMessage::Unknown(message_type)) => {
            tracing::debug!(message_type, "Unsupported SSH agent message");
            Ok(failure())
        }
        // add/remove/lock and all other agent protocol writes are deliberately unsupported.
        _ => Ok(failure()),
    }
}

#[cfg(test)]
pub(crate) mod test_common {
    use signature::{SignatureEncoding as _, Signer as _};
    use ssh_key::private::{Ed25519Keypair, KeypairData, RsaKeypair};
    pub(crate) fn write_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
        buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        buf.extend_from_slice(data);
    }
    pub(crate) fn make_minimal_ed25519_blob() -> Vec<u8> {
        let mut blob = Vec::new();
        write_ssh_string(&mut blob, b"ssh-ed25519");
        write_ssh_string(&mut blob, &[0x42; 32]);
        blob
    }
    pub(crate) fn make_sign_request_msg(blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
        let mut msg = vec![super::protocol::SIGN_REQUEST];
        write_ssh_string(&mut msg, blob);
        write_ssh_string(&mut msg, data);
        msg.extend_from_slice(&flags.to_be_bytes());
        msg
    }
    pub(crate) fn make_session_bind_payload_ed25519(
        key: &Ed25519Keypair,
        session: &[u8],
        forwarding: bool,
    ) -> Vec<u8> {
        let private = ssh_key::PrivateKey::new(KeypairData::Ed25519(key.clone()), "").unwrap();
        let sig: ssh_key::Signature = key.sign(session);
        let mut sig_outer = vec![];
        write_ssh_string(&mut sig_outer, sig.algorithm().to_string().as_bytes());
        write_ssh_string(&mut sig_outer, sig.as_bytes());
        let mut payload = vec![];
        write_ssh_string(&mut payload, &private.public_key().to_bytes().unwrap());
        write_ssh_string(&mut payload, session);
        write_ssh_string(&mut payload, &sig_outer);
        payload.push(u8::from(forwarding));
        payload
    }
    pub(crate) fn make_session_bind_payload_rsa(
        key: &RsaKeypair,
        alg: &str,
        session: &[u8],
        forwarding: bool,
    ) -> Vec<u8> {
        let private = ssh_key::PrivateKey::new(KeypairData::Rsa(key.clone()), "").unwrap();
        let sig = match alg {
            "rsa-sha2-256" => rsa::pkcs1v15::SigningKey::<sha2::Sha256>::try_from(key)
                .unwrap()
                .sign(session)
                .to_vec(),
            "rsa-sha2-512" => rsa::pkcs1v15::SigningKey::<sha2::Sha512>::try_from(key)
                .unwrap()
                .sign(session)
                .to_vec(),
            _ => vec![0; 16],
        };
        let mut sig_outer = vec![];
        write_ssh_string(&mut sig_outer, alg.as_bytes());
        write_ssh_string(&mut sig_outer, &sig);
        let mut payload = vec![];
        write_ssh_string(&mut payload, &private.public_key().to_bytes().unwrap());
        write_ssh_string(&mut payload, session);
        write_ssh_string(&mut payload, &sig_outer);
        payload.push(u8::from(forwarding));
        payload
    }
}
