use anyhow::Result;
use signature::Signer;
use ssh_agent::{Approval, ApprovalRequest, KeyPayload, SshAgent};
use ssh_key::{Algorithm, EcdsaCurve, LineEnding, PrivateKey, rand_core::OsRng};
use std::{os::unix::fs::PermissionsExt, path::Path, process::Stdio, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    process::Command,
    sync::Notify,
};

fn private_directory() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

struct Accept;
#[async_trait::async_trait]
impl Approval for Accept {
    async fn approve(&self, _: ApprovalRequest) -> Result<bool> {
        Ok(true)
    }
}

fn ssh_string(buffer: &mut Vec<u8>, bytes: &[u8]) {
    buffer.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buffer.extend_from_slice(bytes);
}

async fn write(stream: &mut UnixStream, bytes: &[u8]) {
    stream.write_u32(bytes.len() as u32).await.unwrap();
    stream.write_all(bytes).await.unwrap();
}

async fn read(stream: &mut UnixStream) -> Vec<u8> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let length = stream.read_u32().await.unwrap() as usize;
        assert!(length < 1024 * 1024);
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).await.unwrap();
        bytes
    })
    .await
    .unwrap()
}

fn payload(key: &PrivateKey) -> KeyPayload {
    KeyPayload {
        private_key_pem: key.to_openssh(LineEnding::LF).unwrap().to_string(),
        name: "test key".into(),
        vault_id: "vault-test-id".into(),
    }
}

fn sign_request(key: &PrivateKey) -> Vec<u8> {
    let mut message = vec![13];
    ssh_string(&mut message, &key.public_key().to_bytes().unwrap());
    ssh_string(&mut message, b"SSH authentication test payload");
    message.extend_from_slice(&0u32.to_be_bytes());
    message
}

#[tokio::test]
async fn live_socket_is_not_unlinked_and_writes_are_rejected() {
    let dir = private_directory();
    let socket = dir.path().join("agent.sock");
    let agent = SshAgent::start(&socket, Arc::new(Accept)).unwrap();
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    agent.replace_keys(vec![payload(&key)]).unwrap();
    assert!(SshAgent::start(&socket, Arc::new(Accept)).is_err());
    assert_eq!(
        std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mut stream = UnixStream::connect(&socket).await.unwrap();
    write(&mut stream, &[11]).await;
    let identities = read(&mut stream).await;
    assert_eq!(identities[0], 12);
    assert_eq!(u32::from_be_bytes(identities[1..5].try_into().unwrap()), 1);
    for unsupported in [17, 18, 19, 22, 23] {
        write(&mut stream, &[unsupported]).await;
        assert_eq!(read(&mut stream).await, vec![5]);
    }
    agent.clear();
    write(&mut stream, &[11]).await;
    assert_eq!(read(&mut stream).await, vec![12, 0, 0, 0, 0]);
    drop(stream);
    drop(agent);
    assert!(!socket.exists());
    let _replacement = SshAgent::start(&socket, Arc::new(Accept)).unwrap();
}

struct HeldApproval {
    started: Notify,
    release: Notify,
    cancelled: Arc<Notify>,
}
struct CancellationNotice(Arc<Notify>);
impl Drop for CancellationNotice {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}
#[async_trait::async_trait]
impl Approval for HeldApproval {
    async fn approve(&self, request: ApprovalRequest) -> Result<bool> {
        assert_eq!(request.vault_id, "vault-test-id");
        assert!(request.client.pid.is_some());
        assert!(request.client.start_time.is_some());
        assert!(request.client.executable.is_some());
        let _notice = CancellationNotice(self.cancelled.clone());
        self.started.notify_one();
        self.release.notified().await;
        Ok(true)
    }
}

fn held() -> Arc<HeldApproval> {
    Arc::new(HeldApproval {
        started: Notify::new(),
        release: Notify::new(),
        cancelled: Arc::new(Notify::new()),
    })
}

#[tokio::test]
async fn lock_or_key_replacement_revokes_a_pending_signature() {
    for replace in [false, true] {
        let dir = private_directory();
        let socket = dir.path().join("agent.sock");
        let approval = held();
        let agent = SshAgent::start(&socket, approval.clone()).unwrap();
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        agent.replace_keys(vec![payload(&key)]).unwrap();
        let mut stream = UnixStream::connect(&socket).await.unwrap();
        write(&mut stream, &sign_request(&key)).await;
        approval.started.notified().await;
        if replace {
            agent.replace_keys(vec![payload(&key)]).unwrap();
        } else {
            agent.clear();
        }
        approval.release.notify_one();
        assert_eq!(read(&mut stream).await, vec![5]);
    }
}

#[tokio::test]
async fn disconnected_client_cancels_a_pending_approval() {
    let dir = private_directory();
    let socket = dir.path().join("agent.sock");
    let approval = held();
    let agent = SshAgent::start(&socket, approval.clone()).unwrap();
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    agent.replace_keys(vec![payload(&key)]).unwrap();
    let mut stream = UnixStream::connect(&socket).await.unwrap();
    write(&mut stream, &sign_request(&key)).await;
    approval.started.notified().await;
    drop(stream);
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        approval.cancelled.notified(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn verified_forwarding_is_latched_and_denied() {
    let dir = private_directory();
    let socket = dir.path().join("agent.sock");
    let agent = SshAgent::start(&socket, Arc::new(Accept)).unwrap();
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    agent.replace_keys(vec![payload(&key)]).unwrap();
    let session = [42; 32];
    let signature: ssh_key::Signature = key.key_data().ed25519().unwrap().sign(&session);
    let mut encoded_signature = vec![];
    ssh_string(
        &mut encoded_signature,
        signature.algorithm().to_string().as_bytes(),
    );
    ssh_string(&mut encoded_signature, signature.as_bytes());
    let mut extension = vec![27];
    ssh_string(&mut extension, b"session-bind@openssh.com");
    ssh_string(&mut extension, &key.public_key().to_bytes().unwrap());
    ssh_string(&mut extension, &session);
    ssh_string(&mut extension, &encoded_signature);
    extension.push(1);
    let mut stream = UnixStream::connect(&socket).await.unwrap();
    write(&mut stream, &extension).await;
    assert_eq!(read(&mut stream).await, vec![5]);
    write(&mut stream, &[11]).await;
    assert_eq!(read(&mut stream).await, vec![5]);
    write(&mut stream, &sign_request(&key)).await;
    assert_eq!(read(&mut stream).await, vec![5]);
}

async fn command_ok(command: &mut Command) -> std::process::Output {
    let output = command
        .output()
        .await
        .expect("OpenSSH binaries are required for interoperability tests");
    assert!(
        output.status.success(),
        "OpenSSH failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

async fn verify_signature(path: &Path, allowed: &Path, namespace: &str) {
    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-I", "test-principal", "-f"])
        .arg(allowed)
        .args(["-n", namespace, "-s"])
        .arg(path.with_extension("sig"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&std::fs::read(path).unwrap())
        .await
        .unwrap();
    let output = child.wait_with_output().await.unwrap();
    assert!(
        output.status.success(),
        "verification failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_openssh_enumerates_and_signs_git_and_file_namespaces() {
    let dir = private_directory();
    let socket = dir.path().join("agent.sock");
    let agent = SshAgent::start(&socket, Arc::new(Accept)).unwrap();
    let message = dir.path().join("message");
    std::fs::write(&message, b"message signed through bw-agent\n").unwrap();
    let algorithms = [
        Algorithm::Ed25519,
        Algorithm::Rsa { hash: None },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        },
    ];
    for algorithm in algorithms {
        let key = if matches!(algorithm, Algorithm::Rsa { .. }) {
            PrivateKey::new(
                ssh_key::private::KeypairData::Rsa(
                    ssh_key::private::RsaKeypair::random(&mut OsRng, 2048).unwrap(),
                ),
                "",
            )
            .unwrap()
        } else {
            PrivateKey::random(&mut OsRng, algorithm).unwrap()
        };
        agent.replace_keys(vec![payload(&key)]).unwrap();
        let public = dir.path().join("key.pub");
        let allowed = dir.path().join("allowed_signers");
        std::fs::write(&public, key.public_key().to_openssh().unwrap()).unwrap();
        std::fs::write(
            &allowed,
            format!(
                "test-principal {}\n",
                key.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();
        let list = command_ok(
            Command::new("ssh-add")
                .arg("-L")
                .env("SSH_AUTH_SOCK", &socket),
        )
        .await;
        assert!(
            String::from_utf8_lossy(&list.stdout).contains(key.public_key().algorithm().as_str())
        );
        for namespace in ["git", "file"] {
            command_ok(
                Command::new("ssh-keygen")
                    .args(["-Y", "sign", "-f"])
                    .arg(&public)
                    .args(["-n", namespace])
                    .arg(&message)
                    .env("SSH_AUTH_SOCK", &socket),
            )
            .await;
            verify_signature(&message, &allowed, namespace).await;
            std::fs::remove_file(message.with_extension("sig")).unwrap();
        }
    }
}

/// Run explicitly on a native host with openssh-server available. This starts only
/// a temporary loopback listener, never the machine's configured SSH service.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an installed sshd and permission to run its authentication sandbox"]
async fn real_ssh_login_authenticates_through_the_agent() {
    let dir = private_directory();
    let socket = dir.path().join("agent.sock");
    let agent = SshAgent::start(&socket, Arc::new(Accept)).unwrap();
    let host = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let host_path = dir.path().join("host_key");
    std::fs::write(
        &host_path,
        host.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    std::fs::set_permissions(&host_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let authorized = dir.path().join("authorized_keys");
    let config = dir.path().join("sshd_config");
    std::fs::write(&config, format!("Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nAuthorizedKeysFile {}\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nPermitRootLogin yes\nLogLevel ERROR\n", host_path.display(), dir.path().join("sshd.pid").display(), authorized.display())).unwrap();
    let username = command_ok(Command::new("id").arg("-un")).await;
    let username = String::from_utf8(username.stdout).unwrap();
    let sshd = std::env::var("BW_AGENT_TEST_SSHD").unwrap_or_else(|_| "/usr/sbin/sshd".into());
    let mut server = Command::new(sshd)
        .args(["-D", "-e", "-f"])
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut ready = false;
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            ready = true;
            break;
        }
        if let Some(status) = server.try_wait().unwrap() {
            panic!("temporary sshd exited before accepting connections: {status}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(ready, "temporary sshd did not become ready");
    for algorithm in [
        Algorithm::Ed25519,
        Algorithm::Rsa { hash: None },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    ] {
        let key = if matches!(algorithm, Algorithm::Rsa { .. }) {
            PrivateKey::new(
                ssh_key::private::KeypairData::Rsa(
                    ssh_key::private::RsaKeypair::random(&mut OsRng, 2048).unwrap(),
                ),
                "",
            )
            .unwrap()
        } else {
            PrivateKey::random(&mut OsRng, algorithm).unwrap()
        };
        agent.replace_keys(vec![payload(&key)]).unwrap();
        let public = dir.path().join("key.pub");
        let text = key.public_key().to_openssh().unwrap();
        std::fs::write(&public, &text).unwrap();
        std::fs::write(&authorized, &text).unwrap();
        let output = command_ok(
            Command::new("ssh")
                .args(["-F", "/dev/null", "-p"])
                .arg(port.to_string())
                .args([
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "PasswordAuthentication=no",
                    "-o",
                    "StrictHostKeyChecking=accept-new",
                    "-o",
                    "ConnectTimeout=5",
                    "-o",
                    "LogLevel=ERROR",
                ])
                .arg("-o")
                .arg(format!(
                    "UserKnownHostsFile={}",
                    dir.path().join("known_hosts").display()
                ))
                .arg("-i")
                .arg(&public)
                .arg(format!("{}@127.0.0.1", username.trim()))
                .arg("printf bw-agent-authenticated")
                .env("SSH_AUTH_SOCK", &socket),
        )
        .await;
        assert_eq!(output.stdout, b"bw-agent-authenticated");
    }
    server.kill().await.unwrap();
    server.wait().await.unwrap();
}
