//! Personal Bitwarden vault backend using the GPL Bitwarden SDK's cryptography.
//!
//! Supports classic and V2 personal accounts, with legacy and blob cipher storage.
//! Types 1..=8 are readable and 1, 2, 5 writable. Organization keys, SSO and key connector are rejected.
//! Persistent state contains only server ciphertext and user-key-encrypted tokens.

mod cipher;
mod identity;
mod sdk;
#[cfg(test)]
mod tests;
mod transport;

use anyhow::{Context, Result, bail, ensure};
use bitwarden_core::key_management::{
    KeySlotIds, MasterPasswordUnlockData, V2UpgradeToken,
    account_cryptographic_state::WrappedAccountCryptographicState,
};
use bitwarden_crypto::KeyStore;
use bitwarden_crypto::{
    BitwardenLegacyKeyBytes, EncString, HashPurpose, Kdf, KeyDecryptable, KeyEncryptable,
    MasterKey, SymmetricCryptoKey,
};
use chrono::Utc;
use reqwest::{Client, Method, StatusCode};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{num::NonZeroU32, path::Path};
use uuid::Uuid;
use zeroize::Zeroizing;

pub use identity::LoginChallenge;

// Protocol compatibility version from the pinned clients reference
// 2e473d713394daca52d7a54288983c5730c78c6f (apps/cli/package.json).
// The server uses this to select safe encryption behavior. Keep it separate
// from bw-agent's own version and review it when updating the SDK/protocol.
const BITWARDEN_CLIENT_VERSION: &str = "2026.10.1";

const DEVICE_TYPE: &str = if cfg!(target_os = "macos") {
    "24"
} else {
    "25"
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultStatus {
    pub email: Option<String>,
    pub server: Option<String>,
    pub unlocked: bool,
    pub cached_items: usize,
    pub last_sync: Option<String>,
    pub requires_login: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ItemSummary {
    pub id: String,
    pub name: String,
    pub item_type: u64,
    pub deleted: bool,
    pub revision: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Account {
    server: String,
    email: String,
    kdf: Kdf,
    protected_key: String,
    /// Server identity, used to prevent a sync from silently changing accounts.
    user_id: Option<String>,
    /// Absent only for databases created before explicit unlock salts were stored.
    #[serde(default)]
    salt: Option<String>,
    #[serde(default)]
    crypto_state: Option<WrappedAccountCryptographicState>,
    #[serde(default)]
    upgrade_token: Option<V2UpgradeToken>,
}
impl Account {
    fn salt(&self) -> &str {
        self.salt.as_deref().unwrap_or(&self.email)
    }
}

#[derive(Serialize, Deserialize)]
struct Tokens {
    access_token: String,
    refresh_token: String,
    expires_at: i64,
}

/// Identity responses contain plaintext bearer credentials even though the vault is encrypted.
struct SecretJson(Value);
impl std::ops::Deref for SecretJson {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}
impl Drop for SecretJson {
    fn drop(&mut self) {
        crate::ipc::wipe_value(&mut self.0);
    }
}
impl Drop for Tokens {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

pub struct Vault {
    db: Connection,
    http: Client,
    device_id: String,
    account: Option<Account>,
    key: Option<SymmetricCryptoKey>,
    crypto: Option<KeyStore<KeySlotIds>>,
}

impl Vault {
    pub fn open(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let path = data_dir.join("vault.sqlite3");
        let db = Connection::open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        db.execute_batch("PRAGMA secure_delete=ON; PRAGMA journal_mode=DELETE;\nCREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS ciphers(id TEXT PRIMARY KEY,body TEXT NOT NULL);")?;
        let device_id = get_meta(&db, "device_id")?.unwrap_or_else(|| Uuid::new_v4().to_string());
        set_meta(&db, "device_id", &device_id)?;
        let account: Option<Account> = get_meta(&db, "account")?
            .map(|a| serde_json::from_str(&a))
            .transpose()?;
        let http = transport::client(account.as_ref().map(|a| a.server.as_str()))?;
        Ok(Self {
            db,
            http,
            device_id,
            account,
            key: None,
            crypto: None,
        })
    }

    pub fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }
    pub fn lock(&mut self) {
        self.key = None;
        self.crypto = None;
    }
    pub fn status(&self) -> Result<VaultStatus> {
        Ok(VaultStatus {
            email: self.account.as_ref().map(|a| a.email.clone()),
            server: self.account.as_ref().map(|a| a.server.clone()),
            unlocked: self.is_unlocked(),
            cached_items: usize::try_from(self.db.query_row(
                "SELECT COUNT(*) FROM ciphers",
                [],
                |r| r.get::<_, i64>(0),
            )?)?,
            last_sync: get_meta(&self.db, "last_sync")?,
            requires_login: get_meta(&self.db, "session_revoked")?.is_some(),
        })
    }

    pub fn logout(&mut self) -> Result<()> {
        self.lock();
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM metadata WHERE key != 'device_id'", [])?;
        tx.execute("DELETE FROM ciphers", [])?;
        tx.commit()?;
        self.account = None;
        Ok(())
    }

    pub async fn login(
        &mut self,
        server: &str,
        email: &str,
        password: Zeroizing<String>,
        totp: Option<&str>,
        new_device_otp: Option<&str>,
    ) -> Result<()> {
        ensure!(
            self.account.is_none(),
            "already logged in; logout before changing accounts"
        );
        let server = normalize_server(server)?;
        self.http = transport::client(Some(&server))?;
        let (identity_url, _) = service_urls(&server);
        let email = email.trim().to_lowercase();
        ensure!(!email.is_empty(), "email is required");
        // Modern prelogin returns the explicit master-password salt. Only an
        // absent/method-incompatible endpoint justifies retrying the legacy API;
        // transport errors and server failures must remain visible.
        let response = transport::send(
            self.http
                .post(format!("{identity_url}/accounts/prelogin/password"))
                .json(&json!({"email":email})),
        )
        .await?;
        let response = if matches!(
            response.status(),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            transport::send(
                self.http
                    .post(format!("{identity_url}/accounts/prelogin"))
                    .json(&json!({"email":email})),
            )
            .await?
        } else {
            response
        };
        let prelogin = checked_json(response).await?;
        let kdf = parse_kdf(&prelogin)?;
        let salt = field(&prelogin, "salt")
            .and_then(Value::as_str)
            .unwrap_or(&email)
            .to_owned();
        let p = password.clone();
        let e = salt.clone();
        let k = kdf.clone();
        let master = tokio::task::spawn_blocking(move || MasterKey::derive(&p, &e, &k)).await??;
        let hash = Zeroizing::new(
            master
                .derive_master_key_hash(password.as_bytes(), HashPurpose::ServerAuthorization)
                .to_string(),
        );
        let mut form = vec![
            ("grant_type", "password"),
            ("scope", "api offline_access"),
            ("client_id", "cli"),
            ("username", email.as_str()),
            ("password", hash.as_str()),
            ("deviceType", DEVICE_TYPE),
            ("deviceIdentifier", self.device_id.as_str()),
            ("deviceName", "bw-agent"),
        ];
        if let Some(totp) = totp {
            form.extend([
                ("twoFactorToken", totp),
                ("twoFactorProvider", "0"),
                ("twoFactorRemember", "0"),
            ]);
        }
        if let Some(code) = new_device_otp {
            ensure!(
                !code.trim().is_empty(),
                "new device email code must not be empty"
            );
            form.push(("newDeviceOtp", code.trim()));
        }
        let reply = SecretJson(
            checked_identity(
                transport::send(
                    self.http
                        .post(format!("{identity_url}/connect/token"))
                        .form(&form),
                )
                .await?,
            )
            .await?,
        );
        ensure!(
            ![
                "resetMasterPassword",
                "ResetMasterPassword",
                "forcePasswordReset",
                "ForcePasswordReset"
            ]
            .iter()
            .any(|name| reply.get(*name).and_then(Value::as_bool).unwrap_or(false)),
            "account requires password reset; use an official client"
        );
        let tokens = parse_tokens(&reply, None)?;
        let mut account = Account {
            server,
            email,
            kdf,
            protected_key: String::new(),
            user_id: None,
            salt: Some(salt),
            crypto_state: None,
            upgrade_token: None,
        };
        update_account(&mut account, &reply, false)?;
        ensure!(
            !account.protected_key.is_empty(),
            "account has no master-password unlock data"
        );
        let key = if account.kdf == parse_kdf(&prelogin)?
            && account.salt() == e_salt(&prelogin, &account.email)
        {
            master.decrypt_user_key(parse_authenticated(&account.protected_key)?)?
        } else {
            MasterKey::derive(&password, account.salt(), &account.kdf)?
                .decrypt_user_key(parse_authenticated(&account.protected_key)?)?
        };
        // During a V1 -> V2 rollout the token can still expose the old
        // password-wrapped key while AccountKeys already contains V2 state.
        // The authenticated sync response carries the bidirectional upgrade token.
        if matches!(
            account.crypto_state,
            Some(WrappedAccountCryptographicState::V2 { .. })
        ) && matches!(key, SymmetricCryptoKey::Aes256CbcHmacKey(_))
        {
            let (_, api_url) = service_urls(&account.server);
            let snapshot = checked_json(
                transport::send(
                    self.http
                        .get(format!("{api_url}/sync?excludeDomains=true"))
                        .bearer_auth(&tokens.access_token),
                )
                .await?,
            )
            .await?;
            update_account(&mut account, &snapshot, true)?;
            ensure!(
                account.upgrade_token.is_some(),
                "V2 account requires an upgrade token for its classic unlock key"
            );
        }
        let (key, crypto) = sdk::initialize(&account, key)?;
        let token_cipher = encrypt_tokens(&tokens, &key)?;
        let tx = self.db.transaction()?;
        set_meta(&tx, "account", &serde_json::to_string(&account)?)?;
        set_meta(&tx, "tokens", &token_cipher)?;
        tx.execute("DELETE FROM ciphers", [])?;
        tx.execute("DELETE FROM metadata WHERE key='last_sync'", [])?;
        tx.execute("DELETE FROM metadata WHERE key='session_revoked'", [])?;
        tx.commit()?;
        self.account = Some(account);
        self.key = Some(key);
        self.crypto = Some(crypto);
        Ok(())
    }

    pub fn unlock_password(&mut self, password: Zeroizing<String>) -> Result<()> {
        let account = self.account.as_ref().context("not logged in")?;
        let master = MasterKey::derive(&password, account.salt(), &account.kdf)?;
        let key = master.decrypt_user_key(parse_authenticated(&account.protected_key)?)?;
        self.accept_key(key)
    }

    pub fn unlock_key(&mut self, key: &[u8]) -> Result<()> {
        self.accept_key(SymmetricCryptoKey::try_from(
            &BitwardenLegacyKeyBytes::from(key.to_vec()),
        )?)
    }

    fn accept_key(&mut self, key: SymmetricCryptoKey) -> Result<()> {
        ensure!(
            get_meta(&self.db, "session_revoked")?.is_none(),
            "session was revoked; log out and log in again"
        );
        let (key, crypto) = sdk::initialize(self.account()?, key)?;
        let encrypted = get_meta(&self.db, "tokens")?.context("no saved session")?;
        let _: Tokens = decrypt_tokens(&encrypted, &key)
            .context("incorrect unlock key or corrupted session")?;
        self.key = Some(key);
        self.crypto = Some(crypto);
        Ok(())
    }

    pub fn export_key(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(self.key()?.to_encoded().as_ref().to_vec()))
    }

    fn key(&self) -> Result<&SymmetricCryptoKey> {
        self.key.as_ref().context("vault is locked")
    }
    fn account(&self) -> Result<&Account> {
        self.account.as_ref().context("not logged in")
    }

    fn store(&self) -> Result<&KeyStore<KeySlotIds>> {
        self.crypto
            .as_ref()
            .context("SDK crypto state is unavailable; unlock the vault again")
    }
    fn decrypt_name(&self, item: &Value) -> Result<String> {
        if sdk::is_blob(item) {
            sdk::name(item, self.store()?)
        } else {
            cipher::decrypt_name(item, self.key()?)
        }
    }
    fn decrypt_item(&self, item: &Value) -> Result<Value> {
        if sdk::is_blob(item) {
            sdk::decrypt(item, self.store()?)
        } else {
            cipher::decrypt(item, self.key()?)
        }
    }
    fn use_blob(&self) -> bool {
        self.crypto
            .as_ref()
            .is_some_and(|s| bitwarden_vault::should_use_blob_encryption(&s.context(), None))
    }

    async fn bearer(&mut self) -> Result<Zeroizing<String>> {
        let encrypted = get_meta(&self.db, "tokens")?.context("not logged in")?;
        let tokens = decrypt_tokens(&encrypted, self.key()?)?;
        if tokens.expires_at > Utc::now().timestamp() + 60 {
            return Ok(Zeroizing::new(tokens.access_token.clone()));
        }
        let (identity_url, _) = service_urls(&self.account()?.server);
        let response = transport::send(
            self.http
                .post(format!("{identity_url}/connect/token"))
                .form(&[
                    ("grant_type", "refresh_token"),
                    ("client_id", "cli"),
                    ("refresh_token", tokens.refresh_token.as_str()),
                ]),
        )
        .await?;
        let (status, reply) = response_json(response).await?;
        let reply = SecretJson(reply);
        if status == StatusCode::UNAUTHORIZED || reply["error"].as_str() == Some("invalid_grant") {
            self.lock();
            set_meta(&self.db, "session_revoked", "true")?;
            bail!("session was revoked; log out and log in again");
        }
        ensure!(
            status.is_success(),
            "token refresh failed (HTTP {})",
            status.as_u16()
        );
        let refreshed = parse_tokens(&reply, Some(&tokens.refresh_token))?;
        set_meta(
            &self.db,
            "tokens",
            &encrypt_tokens(&refreshed, self.key()?)?,
        )?;
        Ok(Zeroizing::new(refreshed.access_token.clone()))
    }

    async fn request(&mut self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let token = self.bearer().await?;
        let (_, api_url) = service_urls(&self.account()?.server);
        let mut req = self
            .http
            .request(method, format!("{api_url}{path}"))
            .bearer_auth(token.as_str());
        if let Some(body) = body {
            req = req.json(body);
        }
        let response = transport::send(req).await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            self.lock();
            set_meta(&self.db, "session_revoked", "true")?;
            bail!("server rejected the session; log out and log in again");
        }
        checked_json(response).await
    }

    pub async fn sync(&mut self) -> Result<usize> {
        let reply = self
            .request(Method::GET, "/sync?excludeDomains=true", None)
            .await?;
        let mut account = self.account()?.clone();
        if let Some(profile) = field(&reply, "profile")
            && let (Some(expected), Some(actual)) = (
                &account.user_id,
                field(profile, "id").and_then(Value::as_str),
            )
            && expected != actual
        {
            self.lock();
            set_meta(&self.db, "session_revoked", "true")?;
            bail!("sync returned a different account; log out and log in again");
        }
        update_account(&mut account, &reply, true)?;
        if account.protected_key != self.account()?.protected_key && account.upgrade_token.is_none()
        {
            self.lock();
            set_meta(&self.db, "session_revoked", "true")?;
            bail!("account key changed; log out and log in again");
        }
        if matches!(
            self.account()?.crypto_state,
            Some(WrappedAccountCryptographicState::V2 { .. })
        ) {
            ensure!(
                matches!(
                    account.crypto_state,
                    Some(WrappedAccountCryptographicState::V2 { .. })
                ),
                "refusing account cryptography downgrade"
            );
        }
        let (candidate_key, candidate_crypto) = sdk::initialize(&account, self.key()?.clone())?;
        if let Some(current) = &self.crypto {
            ensure!(
                candidate_crypto.context().get_security_state_version()
                    >= current.context().get_security_state_version(),
                "refusing account security-state downgrade"
            );
        }
        let items = field(&reply, "ciphers")
            .and_then(Value::as_array)
            .context("invalid sync response: ciphers missing")?;
        let mut personal = Vec::new();
        for item in items {
            if !item.get("organizationId").unwrap_or(&Value::Null).is_null() {
                continue;
            }
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .context("cipher is missing id")?;
            Uuid::parse_str(id).context("invalid cipher id")?;
            // Authenticate known personal data before atomically replacing the cache.
            if sdk::is_blob(item) {
                sdk::name(item, &candidate_crypto)?;
            } else {
                cipher::decrypt_name(item, &candidate_key)?;
            }
            personal.push((id, serde_json::to_string(item)?));
        }
        // Rewrap local bearer credentials if a validated upgrade changed the active key.
        let encrypted = get_meta(&self.db, "tokens")?.context("no saved session")?;
        let tokens = decrypt_tokens(&encrypted, self.key()?)?;
        let encrypted = encrypt_tokens(&tokens, &candidate_key)?;
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM ciphers", [])?;
        for (id, body) in &personal {
            tx.execute(
                "INSERT INTO ciphers(id,body) VALUES(?1,?2)",
                params![id, body],
            )?;
        }
        set_meta(&tx, "last_sync", &Utc::now().to_rfc3339())?;
        set_meta(&tx, "account", &serde_json::to_string(&account)?)?;
        set_meta(&tx, "tokens", &encrypted)?;
        tx.commit()?;
        self.account = Some(account);
        self.key = Some(candidate_key);
        self.crypto = Some(candidate_crypto);
        Ok(personal.len())
    }

    pub fn list(&self, query: Option<&str>, include_deleted: bool) -> Result<Vec<ItemSummary>> {
        self.key()?;
        let mut statement = self.db.prepare("SELECT body FROM ciphers ORDER BY id")?;
        let bodies = statement.query_map([], |r| r.get::<_, String>(0))?;
        let query = query.map(str::to_lowercase);
        let mut items = Vec::new();
        for body in bodies {
            let item: Value = serde_json::from_str(&body?)?;
            let deleted = !item.get("deletedDate").unwrap_or(&Value::Null).is_null();
            if deleted && !include_deleted {
                continue;
            }
            let name = self.decrypt_name(&item)?;
            if query
                .as_ref()
                .is_some_and(|q| !name.to_lowercase().contains(q))
            {
                continue;
            }
            items.push(ItemSummary {
                id: item["id"].as_str().context("missing id")?.to_owned(),
                name,
                item_type: item["type"].as_u64().unwrap_or(0),
                deleted,
                revision: item["revisionDate"].as_str().map(str::to_owned),
            });
        }
        Ok(items)
    }

    fn raw(&self, id: &str) -> Result<Value> {
        self.key()?;
        Uuid::parse_str(id).context("invalid cipher id")?;
        let body: String = self
            .db
            .query_row("SELECT body FROM ciphers WHERE id=?1", [id], |r| r.get(0))
            .optional()?
            .context("item not found; sync first")?;
        Ok(serde_json::from_str(&body)?)
    }
    pub fn get(&self, id: &str) -> Result<Value> {
        let raw = self.raw(id)?;
        ensure!(
            raw.get("reprompt")
                .is_none_or(|value| value.is_null() || value.as_u64() == Some(0)),
            "this item requires master-password reprompt; viewing it is not supported in this version"
        );
        self.decrypt_item(&raw)
    }

    fn save_cipher(&self, item: &Value) -> Result<()> {
        let id = item["id"].as_str().context("response missing cipher id")?;
        self.db.execute("INSERT INTO ciphers(id,body) VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET body=excluded.body",params![id,serde_json::to_string(item)?])?;
        Ok(())
    }

    pub async fn create(&mut self, item: Value) -> Result<Value> {
        let mut body = cipher::create(item, self.key()?)?;
        if self.use_blob() {
            let plain = SecretJson(cipher::decrypt(&body, self.key()?)?);
            body = sdk::encrypt(&plain, self.store()?, true)?;
        }
        if let Some(store) = &self.crypto {
            sdk::write_context(&mut body, self.account()?, store)?;
        }
        let reply = self.request(Method::POST, "/ciphers", Some(&body)).await?;
        let plain = self.decrypt_item(&reply)?;
        self.save_cipher(&reply)?;
        Ok(plain)
    }
    pub async fn edit(&mut self, id: &str, patch: Value) -> Result<Value> {
        let raw = self.raw(id)?;
        ensure!(
            raw.get("reprompt")
                .is_none_or(|value| value.is_null() || value.as_u64() == Some(0)),
            "this item requires master-password reprompt; editing it is not supported in this version"
        );
        let mut body = if sdk::is_blob(&raw) {
            sdk::edit(&raw, patch, self.store()?)?
        } else {
            if self.use_blob() {
                sdk::migrate_edit(&raw, patch, self.store()?, self.key()?)?
            } else {
                cipher::edit(&raw, patch, self.key()?)?
            }
        };
        if let Some(store) = &self.crypto {
            sdk::write_context(&mut body, self.account()?, store)?;
        }
        let reply = self
            .request(Method::PUT, &format!("/ciphers/{id}"), Some(&body))
            .await?;
        let plain = self.decrypt_item(&reply)?;
        self.save_cipher(&reply)?;
        Ok(plain)
    }
    pub async fn delete(&mut self, id: &str) -> Result<()> {
        let raw = self.raw(id)?;
        ensure!(
            matches!(raw["type"].as_u64(), Some(1 | 2 | 5)),
            "only login, secure note and SSH ciphers can be modified"
        );
        ensure!(raw["deletedDate"].is_null(), "item is already in the trash");
        self.request(Method::PUT, &format!("/ciphers/{id}/delete"), None)
            .await?;
        let mut raw = raw;
        raw["deletedDate"] = json!(Utc::now().to_rfc3339());
        self.save_cipher(&raw)?;
        Ok(())
    }
    pub async fn restore(&mut self, id: &str) -> Result<()> {
        let raw = self.raw(id)?;
        ensure!(
            matches!(raw["type"].as_u64(), Some(1 | 2 | 5)),
            "only login, secure note and SSH ciphers can be modified"
        );
        ensure!(!raw["deletedDate"].is_null(), "item is not in the trash");
        let reply = self
            .request(Method::PUT, &format!("/ciphers/{id}/restore"), None)
            .await?;
        if reply.get("id").is_some() {
            self.save_cipher(&reply)?;
        } else {
            let mut raw = raw;
            raw["deletedDate"] = Value::Null;
            self.save_cipher(&raw)?;
        }
        Ok(())
    }
}

fn get_meta(db: &Connection, key: &str) -> Result<Option<String>> {
    Ok(db
        .query_row("SELECT value FROM metadata WHERE key=?1", [key], |r| {
            r.get(0)
        })
        .optional()?)
}
fn set_meta(db: &Connection, key: &str, value: &str) -> Result<()> {
    db.execute("INSERT INTO metadata(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",params![key,value])?;
    Ok(())
}

fn normalize_server(server: &str) -> Result<String> {
    let server = match server {
        "us" | "US" => "https://vault.bitwarden.com",
        "eu" | "EU" => "https://vault.bitwarden.eu",
        other => other,
    }
    .trim_end_matches('/');
    let parsed =
        url::Url::parse(server).context("server must be us, eu, or an absolute HTTPS URL")?;
    ensure!(
        parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "server URL cannot include credentials, query or fragment"
    );
    let local = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    ensure!(
        parsed.scheme() == "https" || (parsed.scheme() == "http" && local),
        "server requires HTTPS (HTTP allowed only for local testing)"
    );
    Ok(server.to_owned())
}

fn service_urls(server: &str) -> (String, String) {
    match server {
        "https://vault.bitwarden.com" => (
            "https://identity.bitwarden.com".into(),
            "https://api.bitwarden.com".into(),
        ),
        "https://vault.bitwarden.eu" => (
            "https://identity.bitwarden.eu".into(),
            "https://api.bitwarden.eu".into(),
        ),
        other => (format!("{other}/identity"), format!("{other}/api")),
    }
}

/// API clients have historically returned both PascalCase and camelCase.
fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value.get(name).or_else(|| {
        let mut pascal = name.to_owned();
        pascal[..1].make_ascii_uppercase();
        value.get(&pascal)
    })
}
fn e_salt<'a>(reply: &'a Value, email: &'a str) -> &'a str {
    field(reply, "salt")
        .and_then(Value::as_str)
        .unwrap_or(email)
}

/// Normalize server unlock metadata while keeping absent fields from old
/// servers compatible. Cryptographic verification occurs on a candidate session
/// before any of this metadata or the new snapshot is persisted.
fn update_account(account: &mut Account, reply: &Value, sync: bool) -> Result<()> {
    let profile = if sync {
        field(reply, "profile").unwrap_or(&Value::Null)
    } else {
        reply
    };
    let decryption = if sync {
        field(reply, "userDecryption")
    } else {
        field(reply, "userDecryptionOptions")
    };
    if let Some(id) = field(profile, "id")
        .or_else(|| decryption.and_then(|v| field(v, "userId")))
        .and_then(Value::as_str)
    {
        account.user_id = Some(id.to_owned());
    }
    if let Some(keys) = field(profile, "accountKeys") {
        ensure!(!keys.is_null(), "account keys cannot be null");
        let model: bitwarden_api_api::models::PrivateKeysResponseModel =
            serde_json::from_value(keys.clone())?;
        account.crypto_state = Some((&model).try_into()?);
    } else if let Some(private) = field(profile, "privateKey").filter(|v| !v.is_null()) {
        // A V2 state must never be replaced by a legacy projection.
        if !matches!(
            account.crypto_state,
            Some(WrappedAccountCryptographicState::V2 { .. })
        ) {
            account.crypto_state = Some(WrappedAccountCryptographicState::V1 {
                private_key: parse_authenticated(
                    private.as_str().context("private key is not a string")?,
                )?,
            });
        }
    }
    if let Some(unlock) = decryption
        .and_then(|v| field(v, "masterPasswordUnlock"))
        .filter(|v| !v.is_null())
    {
        let model: bitwarden_api_api::models::MasterPasswordUnlockResponseModel =
            serde_json::from_value(unlock.clone())?;
        let data = MasterPasswordUnlockData::try_from(&model)?;
        // Apply the same resource caps to login and sync unlock KDFs.
        validate_kdf(&data.kdf)?;
        account.kdf = data.kdf;
        account.protected_key = data.master_key_wrapped_user_key.to_string();
        account.salt = Some(data.salt);
    } else if let Some(key) = field(profile, "key").filter(|v| !v.is_null()) {
        account.protected_key = key
            .as_str()
            .context("wrapped user key is not a string")?
            .to_owned();
        parse_authenticated(&account.protected_key)?;
    }
    if let Some(token) = decryption
        .and_then(|v| field(v, "v2UpgradeToken"))
        .filter(|v| !v.is_null())
    {
        let model: bitwarden_api_api::models::V2UpgradeTokenResponseModel =
            serde_json::from_value(token.clone())?;
        account.upgrade_token = Some((&model).try_into()?);
    }
    Ok(())
}
fn validate_kdf(kdf: &Kdf) -> Result<()> {
    match kdf {
        Kdf::PBKDF2 { iterations } => ensure!(
            iterations.get() <= 10_000_000,
            "KDF iteration count exceeds safety limit"
        ),
        Kdf::Argon2id {
            iterations,
            memory,
            parallelism,
        } => ensure!(
            memory.get() <= 1024 && parallelism.get() <= 64 && iterations.get() <= 100,
            "Argon2 KDF parameters exceed safety limits"
        ),
    }
    Ok(())
}

fn parse_kdf(v: &Value) -> Result<Kdf> {
    let modern = field(v, "kdfSettings").filter(|value| !value.is_null());
    let normalized = if let Some(settings) = modern {
        json!({"kdf":field(settings,"kdfType"), "kdfIterations":field(settings,"iterations"),
            "kdfMemory":field(settings,"memory"), "kdfParallelism":field(settings,"parallelism")})
    } else {
        json!({"kdf":field(v,"kdf"), "kdfIterations":field(v,"kdfIterations"),
            "kdfMemory":field(v,"kdfMemory"), "kdfParallelism":field(v,"kdfParallelism")})
    };
    let v = &normalized;
    let nz = |name: &str| -> Result<NonZeroU32> {
        let n = v[name]
            .as_u64()
            .context(format!("missing KDF parameter {name}"))?;
        ensure!(n <= u32::MAX as u64, "invalid KDF value");
        NonZeroU32::new(n as u32).context("KDF value must be positive")
    };
    let iterations = nz("kdfIterations")?;
    ensure!(
        iterations.get() <= 10_000_000,
        "KDF iteration count exceeds safety limit"
    );
    match v["kdf"].as_u64() {
        Some(0) => Ok(Kdf::PBKDF2 { iterations }),
        Some(1) => {
            let memory = nz("kdfMemory")?;
            let parallelism = nz("kdfParallelism")?;
            ensure!(
                memory.get() <= 1024 && parallelism.get() <= 64 && iterations.get() <= 100,
                "Argon2 KDF parameters exceed safety limits"
            );
            Ok(Kdf::Argon2id {
                iterations,
                memory,
                parallelism,
            })
        }
        _ => bail!("unsupported account KDF"),
    }
}
#[cfg(test)]
fn parse_classic(v: &str) -> Result<EncString> {
    ensure!(
        v.starts_with("2."),
        "unsupported encryption format; classic authenticated AES-CBC-HMAC required"
    );
    Ok(EncString::parse_strict(v)?)
}
fn parse_authenticated(v: &str) -> Result<EncString> {
    let encrypted = EncString::parse_strict(v)?;
    ensure!(
        matches!(
            encrypted,
            EncString::Aes256Cbc_HmacSha256_B64 { .. } | EncString::Cose_Encrypt0_B64 { .. }
        ),
        "unsupported unauthenticated encryption format"
    );
    Ok(encrypted)
}
fn ensure_classic_key(key: &SymmetricCryptoKey) -> Result<()> {
    ensure!(
        matches!(key, SymmetricCryptoKey::Aes256CbcHmacKey(_)),
        "unsupported account key format"
    );
    Ok(())
}
fn parse_tokens(v: &Value, previous_refresh: Option<&str>) -> Result<Tokens> {
    let access_token = v["access_token"]
        .as_str()
        .context("token response missing access token")?
        .to_owned();
    let refresh_token = v["refresh_token"]
        .as_str()
        .or(previous_refresh)
        .context("token response missing refresh token")?
        .to_owned();
    let expires = v["expires_in"]
        .as_i64()
        .context("token response missing expiry")?;
    ensure!((1..=31_536_000).contains(&expires), "invalid token expiry");
    Ok(Tokens {
        access_token,
        refresh_token,
        expires_at: Utc::now().timestamp() + expires,
    })
}
fn encrypt_tokens(tokens: &Tokens, key: &SymmetricCryptoKey) -> Result<String> {
    let plain = Zeroizing::new(serde_json::to_string(tokens)?);
    let encrypted: EncString = plain.as_str().encrypt_with_key(key)?;
    Ok(encrypted.to_string())
}
fn decrypt_tokens(v: &str, key: &SymmetricCryptoKey) -> Result<Tokens> {
    let plain: String = parse_authenticated(v)?.decrypt_with_key(key)?;
    let plain = Zeroizing::new(plain);
    Ok(serde_json::from_str(&plain)?)
}
async fn response_json(response: reqwest::Response) -> Result<(StatusCode, Value)> {
    let status = response.status();
    ensure!(
        response.content_length().unwrap_or(0) <= 32 * 1024 * 1024,
        "server response too large"
    );
    let mut response = response;
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= 32 * 1024 * 1024,
            "server response too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).context("server returned invalid JSON")?
    };
    Ok((status, value))
}
async fn checked_identity(response: reqwest::Response) -> Result<Value> {
    let (status, value) = response_json(response).await?;
    let mut value = SecretJson(value);
    identity::check(status, &value)?;
    Ok(std::mem::take(&mut value.0))
}
async fn checked_json(response: reqwest::Response) -> Result<Value> {
    let (status, value) = response_json(response).await?;
    if status == StatusCode::CONFLICT
        || (status == StatusCode::BAD_REQUEST
            && value.to_string().to_lowercase().contains("revision"))
    {
        bail!("item version conflict; sync and retry your edit");
    }
    ensure!(
        status.is_success(),
        "Bitwarden request failed (HTTP {})",
        status.as_u16()
    );
    Ok(value)
}
