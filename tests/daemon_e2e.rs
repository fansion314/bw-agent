//! Full binary / encrypted mock server / OpenSSH integration. Test credentials,
//! generated keys and daemon state live only in a private temporary directory.
use std::{
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use bitwarden_crypto::{
    EncString, HashPurpose, Kdf, KeyEncryptable, MasterKey, SymmetricCryptoKey,
};
use bw_agent::{config::Paths, ipc};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixStream},
};

const PASSWORD: &str = "isolated-e2e-master-password";
const EMAIL: &str = "integration@example.test";
const LOGIN_ID: &str = "e784dcd8-1e7e-4860-84e6-d055b8f8d60f";
const SSH_ID: &str = "8a032fd6-0528-45e4-9847-c4d3059793af";
const BINARY: &str = env!("CARGO_BIN_EXE_bw-agent");

fn binary() -> PathBuf {
    std::env::var_os("BW_AGENT_TEST_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(BINARY))
}

struct Daemon {
    child: Option<Child>,
    log: PathBuf,
}

impl Daemon {
    async fn start(root: &Path) -> Result<Self> {
        let log = root.join("test-daemon.log");
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)?;
        let child = Command::new(binary())
            .arg("--data-dir")
            .arg(root)
            .args(["daemon", "run"])
            .stdin(Stdio::null())
            .stdout(log_file.try_clone()?)
            .stderr(log_file)
            .spawn()?;
        let mut owned = Self {
            child: Some(child),
            log,
        };
        let paths = Paths::new(Some(root))?;
        for _ in 0..100 {
            if let Some(status) = owned.child.as_mut().unwrap().try_wait()? {
                bail!("daemon exited during startup: {status}\n{}", owned.logs());
            }
            if ipc::call(&paths, "status", json!({})).await.is_ok() {
                return Ok(owned);
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        bail!("daemon was not ready\n{}", owned.logs())
    }

    fn logs(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    async fn stop(&mut self, paths: &Paths) -> Result<()> {
        ipc::call(paths, "stop", json!({})).await?;
        for _ in 0..100 {
            if let Some(status) = self.child.as_mut().unwrap().try_wait()? {
                ensure!(
                    status.success(),
                    "daemon exited unsuccessfully: {status}\n{}",
                    self.logs()
                );
                self.child.take();
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        bail!("daemon did not stop\n{}", self.logs())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Only the exact child this test spawned is terminated/reaped.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct MockServer {
    address: String,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockServer {
    async fn new(
        user_key: SymmetricCryptoKey,
        protected_key: String,
        public_item: &Value,
    ) -> Result<Self> {
        let encrypt = |text: &str| -> String {
            let encrypted: EncString = text.encrypt_with_key(&user_key).unwrap();
            encrypted.to_string()
        };
        let mut items = json!([
            {"id":LOGIN_ID,"type":1,"organizationId":null,"name":encrypt("Integration login"),"notes":encrypt("private note"),"favorite":false,"reprompt":0,"deletedDate":null,"revisionDate":"2026-10-22T00:00:00Z","login":{"username":encrypt("visible-user"),"password":encrypt("stored-login-password"),"totp":null,"uris":[]}},
            {"id":SSH_ID,"type":5,"organizationId":null,"name":encrypt("Integration SSH key"),"notes":null,"favorite":false,"reprompt":0,"deletedDate":null,"revisionDate":"2026-10-22T00:00:00Z","sshKey":{"privateKey":encrypt(public_item["sshKey"]["privateKey"].as_str().unwrap()),"publicKey":encrypt(public_item["sshKey"]["publicKey"].as_str().unwrap()),"keyFingerprint":encrypt(public_item["sshKey"]["keyFingerprint"].as_str().unwrap())}}
        ]);
        // Real sync responses can include legacy CipherData as well as the
        // expanded encrypted fields. `data` does not necessarily mean a blob.
        for item in items.as_array_mut().unwrap() {
            item["data"] = json!(json!({"Name":item["name"],"Notes":item["notes"]}).to_string());
        }
        Self::from_items(protected_key, items, 5000).await
    }

    async fn from_items(protected_key: String, items: Value, iterations: u32) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = format!("http://{}", listener.local_addr()?);
        let master = MasterKey::derive(
            PASSWORD,
            EMAIL,
            &Kdf::PBKDF2 {
                iterations: NonZeroU32::new(iterations).unwrap(),
            },
        )?;
        let password_hash = master
            .derive_master_key_hash(PASSWORD.as_bytes(), HashPurpose::ServerAuthorization)
            .to_string();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 4096];
                let (header_end, content_length) = loop {
                    let count = stream.read(&mut chunk).await.unwrap();
                    assert!(count > 0, "incomplete mock HTTP request");
                    bytes.extend_from_slice(&chunk[..count]);
                    assert!(bytes.len() < 64 * 1024);
                    if let Some(end) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&bytes[..end]);
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                line.to_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        break (end + 4, length);
                    }
                };
                while bytes.len() < header_end + content_length {
                    let count = stream.read(&mut chunk).await.unwrap();
                    assert!(count > 0);
                    bytes.extend_from_slice(&chunk[..count]);
                }
                let headers = String::from_utf8_lossy(&bytes[..header_end]);
                assert!(
                    headers
                        .to_ascii_lowercase()
                        .contains("\r\nbitwarden-client-version: 2026.10.1\r\n")
                );
                let first = headers.lines().next().unwrap();
                let reply = if first.starts_with("POST /identity/accounts/prelogin/password ")
                    || first.starts_with("POST /identity/accounts/prelogin ")
                {
                    let request: Value = serde_json::from_slice(&bytes[header_end..]).unwrap();
                    assert_eq!(request["email"], EMAIL);
                    json!({"kdfSettings":{"kdfType":0,"iterations":iterations},"salt":EMAIL})
                } else if first.starts_with("POST /identity/connect/token ") {
                    let form: std::collections::HashMap<_, _> =
                        url::form_urlencoded::parse(&bytes[header_end..])
                            .into_owned()
                            .collect();
                    assert_eq!(form["password"], password_hash);
                    assert_eq!(form["username"], EMAIL);
                    uuid::Uuid::parse_str(&form["deviceIdentifier"]).unwrap();
                    json!({"access_token":"isolated-access-token","refresh_token":"isolated-refresh-token","expires_in":3600,"Key":protected_key})
                } else if first.starts_with("GET /api/sync?excludeDomains=true ") {
                    assert!(
                        headers
                            .to_lowercase()
                            .contains("authorization: bearer isolated-access-token")
                    );
                    json!({"profile":{"id":"eb80729d-b7aa-4a63-af03-9c6df039f0cf","key":protected_key},"ciphers":items})
                } else {
                    panic!("unexpected mock route: {first}");
                };
                let body = reply.to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        Ok(Self { address, task })
    }
}

async fn cli(root: &Path, args: &[&str], input: Option<&[u8]>) -> Result<Value> {
    let mut command = tokio::process::Command::new(binary());
    command
        .arg("--data-dir")
        .arg(root)
        .arg("--json")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn()?;
    if let Some(input) = input {
        child.stdin.take().unwrap().write_all(input).await?;
    } else {
        drop(child.stdin.take());
    }
    let output = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output()).await??;
    ensure!(
        output.status.success(),
        "CLI {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).context("CLI did not emit JSON")
}

fn signing_process(paths: &Paths, public_key: &Path, file: &Path) -> Result<tokio::process::Child> {
    Ok(tokio::process::Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(public_key)
        .args(["-n", "file"])
        .arg(file)
        .env("SSH_AUTH_SOCK", paths.ssh_socket())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?)
}

async fn verify_signature(allowed: &Path, file: &Path) -> Result<()> {
    let signature = PathBuf::from(format!("{}.sig", file.display()));
    let mut child = tokio::process::Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(allowed)
        .args(["-I", EMAIL, "-n", "file", "-s"])
        .arg(signature)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&std::fs::read(file)?)
        .await?;
    let output = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output()).await??;
    ensure!(
        output.status.success(),
        "OpenSSH rejected the signature: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

async fn pending(paths: &Paths) -> Result<String> {
    for _ in 0..200 {
        let requests = ipc::call(paths, "approvals.list", json!({})).await?;
        if let Some(id) = requests.pointer("/0/id").and_then(Value::as_str) {
            return Ok(id.into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    bail!("SSH signing did not enter the approval queue")
}

async fn public_keys(paths: &Paths) -> Result<std::process::Output> {
    Ok(tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new("ssh-add")
            .arg("-L")
            .env("SSH_AUTH_SOCK", paths.ssh_socket())
            .kill_on_drop(true)
            .output(),
    )
    .await??)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_vault_ssh_approval_lock_and_restart() -> Result<()> {
    let help = Command::new(binary()).arg("--help").output()?;
    ensure!(help.status.success());
    ensure!(String::from_utf8_lossy(&help.stdout).contains("Headless Bitwarden"));
    for tool in ["ssh-add", "ssh-keygen"] {
        ensure!(
            Command::new("sh")
                .args(["-c", &format!("command -v {tool}")])
                .output()?
                .status
                .success(),
            "OpenSSH tool {tool} is required for integration tests"
        );
    }
    // The short /tmp root also remains within macOS's Unix socket length limit.
    let directory = tempfile::Builder::new()
        .prefix("bw-agent-e2e-")
        .tempdir_in("/tmp")?;
    let root = directory.path();
    let paths = Paths::new(Some(root))?;
    let generated = bw_agent::ssh::generate_key("ed25519")?;
    let public = generated["sshKey"]["publicKey"].as_str().unwrap();
    let master = MasterKey::derive(
        PASSWORD,
        EMAIL,
        &Kdf::PBKDF2 {
            iterations: NonZeroU32::new(5000).unwrap(),
        },
    )?;
    let (user, protected) = master.make_user_key()?;
    let server = MockServer::new(user.0, protected.to_string(), &generated).await?;
    let mut daemon = Daemon::start(root).await?;
    // This is a supported user policy, not a test-only authentication bypass.
    ipc::call(
        &paths,
        "config.set",
        json!({"key":"system_approval","value":false}),
    )
    .await?;
    let status = cli(root, &["status"], None).await?;
    eprintln!("Login session: {}", status["session_monitor"]);
    if status["session_monitor"] == "locked" {
        let error = ipc::call(&paths, "login", json!({})).await.unwrap_err();
        assert!(error.to_string().contains("desktop session state: locked"));
    }
    cli(
        root,
        &["config", "set", "lock_on_screen_lock", "false"],
        None,
    )
    .await?;
    let login = cli(
        root,
        &[
            "login",
            EMAIL,
            "--server",
            &server.address,
            "--password-stdin",
        ],
        Some(PASSWORD.as_bytes()),
    )
    .await?;
    assert_eq!(login["logged_in"], true);
    assert_eq!(login["synced_items"], 2);
    let listing = cli(root, &["item", "list"], None).await?;
    assert_eq!(listing.as_array().unwrap().len(), 2);
    let item = cli(root, &["item", "get", LOGIN_ID], None).await?;
    assert_eq!(item["login"]["password"], "[hidden]");
    assert_eq!(item["notes"], "[hidden]");
    assert_eq!(item["login"]["username"], "visible-user");
    let item = cli(root, &["item", "get", LOGIN_ID, "--reveal"], None).await?;
    assert_eq!(item["login"]["password"], "stored-login-password");
    let before = public_keys(&paths).await?;
    assert!(
        !before.status.success(),
        "SSH keys must be invisible before explicit enable"
    );
    cli(root, &["agent", "keys", "enable", SSH_ID], None).await?;
    let keys = public_keys(&paths).await?;
    ensure!(
        keys.status.success(),
        "ssh-add failed: {}",
        String::from_utf8_lossy(&keys.stderr)
    );
    assert!(
        String::from_utf8_lossy(&keys.stdout).contains(public.split_whitespace().nth(1).unwrap())
    );
    let public_file = root.join("identity.pub");
    std::fs::write(&public_file, public)?;
    let allowed = root.join("allowed_signers");
    std::fs::write(&allowed, format!("{EMAIL} {public}\n"))?;
    ipc::call(
        &paths,
        "config.set",
        json!({"key":"approval_mode","value":"automatic"}),
    )
    .await?;
    let config = cli(root, &["config", "get"], None).await?;
    assert_eq!(config["lock_on_screen_lock"], false);
    assert_eq!(config["approval_mode"], "automatic");
    let automatic_file = root.join("automatic.txt");
    std::fs::write(&automatic_file, b"agent-backed OpenSSH signature\n")?;
    let signature = tokio::time::timeout(
        Duration::from_secs(5),
        signing_process(&paths, &public_file, &automatic_file)?.wait_with_output(),
    )
    .await??;
    ensure!(
        signature.status.success(),
        "SSH signing failed: {}",
        String::from_utf8_lossy(&signature.stderr)
    );
    verify_signature(&allowed, &automatic_file).await?;
    ipc::call(
        &paths,
        "config.set",
        json!({"key":"approval_mode","value":"cached"}),
    )
    .await?;
    let approved_file = root.join("approved.txt");
    std::fs::write(&approved_file, b"explicit approval\n")?;
    let approved = signing_process(&paths, &public_file, &approved_file)?;
    let id = pending(&paths).await?;
    cli(root, &["approvals", "approve", &id], None).await?;
    let output =
        tokio::time::timeout(Duration::from_secs(5), approved.wait_with_output()).await??;
    ensure!(
        output.status.success(),
        "approved signature failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    verify_signature(&allowed, &approved_file).await?;
    let rejected_file = root.join("rejected.txt");
    std::fs::write(&rejected_file, b"must not sign after lock\n")?;
    let rejected = signing_process(&paths, &public_file, &rejected_file)?;
    let rejected_id = pending(&paths).await?;
    cli(root, &["lock"], None).await?;
    let rejected =
        tokio::time::timeout(Duration::from_secs(5), rejected.wait_with_output()).await??;
    assert!(
        !rejected.status.success(),
        "a pending request signed after lock"
    );
    assert!(!PathBuf::from(format!("{}.sig", rejected_file.display())).exists());
    assert!(
        ipc::call(
            &paths,
            "approvals.decide",
            json!({"id":rejected_id,"allow":true})
        )
        .await
        .is_err()
    );
    assert_eq!(
        ipc::call(&paths, "approvals.list", json!({})).await?,
        json!([])
    );
    daemon.stop(&paths).await?;
    let mut daemon = Daemon::start(root).await?;
    let status = cli(root, &["status"], None).await?;
    assert_eq!(
        cli(root, &["config", "get"], None).await?["lock_on_screen_lock"],
        false
    );
    eprintln!("Restart session: {}", status["session_monitor"]);
    assert_eq!(status["manual_lock"], true);
    assert_eq!(status["vault"]["unlocked"], false);
    assert_eq!(status["enabled_keys"], 1);
    let locked_keys = public_keys(&paths).await?;
    assert!(!locked_keys.status.success());
    cli(
        root,
        &["unlock", "--password-stdin"],
        Some(PASSWORD.as_bytes()),
    )
    .await?;
    let status = cli(root, &["status"], None).await?;
    assert_eq!(status["manual_lock"], false);
    assert_eq!(status["vault"]["unlocked"], true);
    let restored = public_keys(&paths).await?;
    assert!(restored.status.success());
    if status["session_monitor"] == "locked" {
        let error = ipc::call(&paths, "unlock", json!({})).await.unwrap_err();
        assert!(error.to_string().contains("System unlocking requires"));
        cli(
            root,
            &["config", "set", "lock_on_screen_lock", "true"],
            None,
        )
        .await?;
        assert_eq!(
            cli(root, &["status"], None).await?["vault"]["unlocked"],
            false
        );
        assert!(!public_keys(&paths).await?.status.success());
    }
    daemon.stop(&paths).await?;
    Ok(())
}

fn resident_kib(pid: u32) -> Result<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
        let line = status
            .lines()
            .find(|line| line.starts_with("VmRSS:"))
            .context("process RSS is unavailable")?;
        Ok(line
            .split_whitespace()
            .nth(1)
            .context("invalid VmRSS")?
            .parse()?)
    }
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .output()?;
        ensure!(output.status.success(), "cannot read process RSS");
        Ok(std::str::from_utf8(&output.stdout)?.trim().parse()?)
    }
}

async fn stable_rss_kib(pid: u32) -> Result<u64> {
    let mut samples = Vec::with_capacity(7);
    for _ in 0..7 {
        samples.push(resident_kib(pid)?);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    samples.sort_unstable();
    Ok(samples[samples.len() / 2])
}

fn process_cpu_seconds(pid: u32) -> Result<f64> {
    let output = Command::new("ps")
        .args(["-o", "time=", "-p", &pid.to_string()])
        .output()?;
    ensure!(
        output.status.success(),
        "cannot read owned process CPU time"
    );
    let text = std::str::from_utf8(&output.stdout)?.trim();
    let mut total = 0.0;
    for component in text.split(':') {
        total = total * 60.0 + component.parse::<f64>()?;
    }
    Ok(total)
}

async fn idle_cpu_percent(pid: u32) -> Result<f64> {
    let before = process_cpu_seconds(pid)?;
    let start = Instant::now();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let after = process_cpu_seconds(pid)?;
    Ok((after - before).max(0.0) / start.elapsed().as_secs_f64() * 100.0)
}

fn ssh_string(bytes: &[u8], output: &mut Vec<u8>) {
    output.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    output.extend_from_slice(bytes);
}

async fn raw_sign(
    stream: &mut UnixStream,
    public_key: &[u8],
    data: &[u8],
) -> Result<(Vec<u8>, f64)> {
    // Constructing the message is outside the timed section. The timed interval
    // includes UDS transport, server parsing/authorization/decryption and signing.
    let mut request = vec![13_u8];
    ssh_string(public_key, &mut request);
    ssh_string(data, &mut request);
    request.extend_from_slice(&0_u32.to_be_bytes());
    let started = Instant::now();
    stream.write_u32(request.len() as u32).await?;
    stream.write_all(&request).await?;
    let length = stream.read_u32().await? as usize;
    ensure!(
        (5..=256 * 1024).contains(&length),
        "invalid agent response length: {length}"
    );
    let mut response = vec![0; length];
    stream.read_exact(&mut response).await?;
    let milliseconds = started.elapsed().as_secs_f64() * 1000.0;
    ensure!(response[0] == 14, "agent rejected signing request");
    let signature_len = u32::from_be_bytes(response[1..5].try_into().unwrap()) as usize;
    ensure!(
        signature_len == response.len() - 5,
        "invalid agent signature framing"
    );
    Ok((response[5..].to_vec(), milliseconds))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "release performance benchmark; explicitly run with --release --ignored"]
async fn performance_budget() -> Result<()> {
    ensure!(
        !cfg!(debug_assertions),
        "performance budgets must be measured with --release"
    );
    const TOTAL_ITEMS: usize = 1000;
    const SSH_KEYS: usize = 10;
    const KDF_ITERATIONS: u32 = 600_000;
    const SAMPLES: usize = 300;
    const WARMUP: usize = 30;
    let directory = tempfile::Builder::new()
        .prefix("bw-agent-performance-")
        .tempdir_in("/tmp")?;
    let root = directory.path();
    let paths = Paths::new(Some(root))?;
    let master = MasterKey::derive(
        PASSWORD,
        EMAIL,
        &Kdf::PBKDF2 {
            iterations: NonZeroU32::new(KDF_ITERATIONS).unwrap(),
        },
    )?;
    let (user, protected) = master.make_user_key()?;
    let encrypt = |text: &str| -> String {
        let encrypted: EncString = text.encrypt_with_key(&user.0).unwrap();
        encrypted.to_string()
    };
    let mut entries = Vec::with_capacity(TOTAL_ITEMS);
    let mut keys = Vec::with_capacity(SSH_KEYS);
    for index in 0..SSH_KEYS {
        let id = uuid::Uuid::new_v4().to_string();
        let generated = bw_agent::ssh::generate_key("ed25519")?;
        let public =
            ssh_key::PublicKey::from_openssh(generated["sshKey"]["publicKey"].as_str().unwrap())?;
        entries.push(json!({"id":id,"type":5,"organizationId":null,"name":encrypt(&format!("Performance SSH {index}")),"notes":null,"favorite":false,"reprompt":0,"deletedDate":null,"revisionDate":"2026-10-22T00:00:00Z","sshKey":{"privateKey":encrypt(generated["sshKey"]["privateKey"].as_str().unwrap()),"publicKey":encrypt(generated["sshKey"]["publicKey"].as_str().unwrap()),"keyFingerprint":encrypt(generated["sshKey"]["keyFingerprint"].as_str().unwrap())}}));
        keys.push((id, public));
    }
    for index in SSH_KEYS..TOTAL_ITEMS {
        entries.push(json!({"id":uuid::Uuid::new_v4().to_string(),"type":1,"organizationId":null,"name":encrypt(&format!("Performance login {index}")),"notes":encrypt("A representative private note for performance measurement. These fixture credentials are generated for an isolated local mock server and have no external account access."),"favorite":false,"reprompt":0,"deletedDate":null,"revisionDate":"2026-10-22T00:00:00Z","login":{"username":encrypt(&format!("person-{index}@example.test")),"password":encrypt("a-unique-representative-32-character-password"),"totp":null,"uris":[{"uri":encrypt(&format!("https://example.test/{index}")),"match":0}]}}));
    }
    let server =
        MockServer::from_items(protected.to_string(), Value::Array(entries), KDF_ITERATIONS)
            .await?;
    let mut daemon = Daemon::start(root).await?;
    let pid = daemon.child.as_ref().unwrap().id();
    let cold_locked_kib = stable_rss_kib(pid).await?;
    let idle_cpu_percent = idle_cpu_percent(pid).await?;
    ipc::call(
        &paths,
        "config.set",
        json!({"key":"system_approval","value":false}),
    )
    .await?;
    ipc::call(
        &paths,
        "config.set",
        json!({"key":"approval_mode","value":"automatic"}),
    )
    .await?;
    let login_started = Instant::now();
    let login = cli(
        root,
        &[
            "login",
            EMAIL,
            "--server",
            &server.address,
            "--password-stdin",
        ],
        Some(PASSWORD.as_bytes()),
    )
    .await?;
    let login_sync_cli_ms = login_started.elapsed().as_secs_f64() * 1000.0;
    ensure!(
        login["synced_items"] == TOTAL_ITEMS,
        "fixture sync did not load all entries"
    );
    for (id, _) in &keys {
        ipc::call(&paths, "agent.enable", json!({"id":id})).await?;
    }
    ensure!(
        public_keys(&paths).await?.status.success(),
        "agent has no enabled identities"
    );
    let loaded_unlocked_kib = stable_rss_kib(pid).await?;
    let public_blobs: Vec<_> = keys
        .iter()
        .map(|(_, key)| key.to_bytes())
        .collect::<std::result::Result<_, _>>()?;
    let mut stream = UnixStream::connect(paths.ssh_socket()).await?;
    let mut latencies = Vec::with_capacity(SAMPLES);
    for index in 0..WARMUP + SAMPLES {
        let selected = index % SSH_KEYS;
        let message = format!("isolated bw-agent performance message {index}");
        let signed =
            ssh_key::SshSig::signed_data("file", ssh_key::HashAlg::Sha512, message.as_bytes())?;
        let (signature, milliseconds) = tokio::time::timeout(
            Duration::from_secs(5),
            raw_sign(&mut stream, &public_blobs[selected], &signed),
        )
        .await??;
        // Verification is required for every sample and is excluded from timing.
        let signature = ssh_key::Signature::try_from(signature.as_slice())?;
        let sshsig = ssh_key::SshSig::new(
            keys[selected].1.key_data().clone(),
            "file",
            ssh_key::HashAlg::Sha512,
            signature,
        )?;
        keys[selected]
            .1
            .verify("file", message.as_bytes(), &sshsig)?;
        if index >= WARMUP {
            latencies.push(milliseconds);
        }
    }
    drop(stream);
    let after_signing_unlocked_kib = stable_rss_kib(pid).await?;
    ipc::call(&paths, "lock", json!({})).await?;
    let used_locked_kib = stable_rss_kib(pid).await?;
    let unlock_started = Instant::now();
    ipc::call(&paths, "unlock", json!({"password":PASSWORD})).await?;
    let unlock_kdf_ipc_ms = unlock_started.elapsed().as_secs_f64() * 1000.0;
    let restored_unlocked_kib = stable_rss_kib(pid).await?;
    daemon.stop(&paths).await?;
    latencies.sort_by(f64::total_cmp);
    let p95 = latencies[(SAMPLES * 95).div_ceil(100) - 1];
    let max_locked_kib = cold_locked_kib.max(used_locked_kib);
    let max_unlocked_kib = loaded_unlocked_kib
        .max(after_signing_unlocked_kib)
        .max(restored_unlocked_kib);
    let binary_sha256 = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(std::fs::read(binary())?))
    };
    let result = json!({
        "schema_version":1,"platform":std::env::consts::OS,"architecture":std::env::consts::ARCH,"profile":"release",
        "measured_at":chrono::Utc::now().to_rfc3339(),
        "binary":{"bytes":std::fs::metadata(binary())?.len(),"sha256":binary_sha256},
        "fixture":{"personal_items":TOTAL_ITEMS,"enabled_ed25519_keys":SSH_KEYS,"kdf":"PBKDF2-SHA256","kdf_iterations":KDF_ITERATIONS},
        "measurement":{"rss_units":"KiB","rss_statistic":"median of 7 samples at 100ms intervals","rss_scope":"steady state of the owned daemon process; transient KDF peak is not sampled","signature_transport":"one persistent UnixStream","signature_samples":SAMPLES,"warmup_samples":WARMUP,"signature_verification":"all responses verified; verification excluded from timings","signature_timing_includes":"UDS round trip, protocol parsing, automatic authorization, protected-key retrieval and Ed25519 signature","signature_timing_excludes":"client process startup, key/packet generation, UI, network sync and verification"},
        "rss_kib":{"cold_locked":cold_locked_kib,"loaded_unlocked":loaded_unlocked_kib,"after_signing_unlocked":after_signing_unlocked_kib,"used_locked":used_locked_kib,"restored_unlocked":restored_unlocked_kib},
        "sign_ms":{"p50":latencies[SAMPLES/2],"p95":p95,"max":latencies[SAMPLES-1]},
        "idle_cpu_percent":idle_cpu_percent,
        "separate_timings_ms":{"login_sync_including_cli_startup_and_mock_network":login_sync_cli_ms,"unlock_including_kdf_and_ipc":unlock_kdf_ipc_ms},
        "budgets":{"locked_rss_kib":30*1024,"unlocked_rss_kib":60*1024,"sign_p95_ms":20,"idle_cpu_percent":1.0},
        "passed":{"locked_rss":max_locked_kib<=30*1024,"unlocked_rss":max_unlocked_kib<=60*1024,"sign_p95":p95<=20.0,"idle_cpu":idle_cpu_percent<=1.0}
    });
    println!(
        "BW_AGENT_PERFORMANCE_JSON={}",
        serde_json::to_string(&result)?
    );
    if let Some(output) = std::env::var_os("BW_AGENT_PERFORMANCE_OUTPUT") {
        let output = PathBuf::from(output);
        if let Some(parent) = output.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(output, serde_json::to_vec_pretty(&result)?)?;
    }
    ensure!(
        idle_cpu_percent <= 1.0,
        "idle CPU budget exceeded: {idle_cpu_percent}%"
    );
    ensure!(
        max_locked_kib <= 30 * 1024,
        "locked RSS budget exceeded: {max_locked_kib} KiB"
    );
    ensure!(
        max_unlocked_kib <= 60 * 1024,
        "unlocked RSS budget exceeded: {max_unlocked_kib} KiB"
    );
    ensure!(
        p95 <= 20.0,
        "Ed25519 signing p95 budget exceeded: {p95:.3} ms"
    );
    Ok(())
}
