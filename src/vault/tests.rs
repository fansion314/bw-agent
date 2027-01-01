use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const EMAIL: &str = "person@example.test";
const PASSWORD: &str = "test-master-password";
const ITEM_ID: &str = "b1fa2ed5-5921-4d53-ad04-c02fa14f06d1";

#[test]
fn nullable_modern_kdf_settings_use_classic_parameters() {
    assert_eq!(
        parse_kdf(&json!({"kdfSettings":null,"kdf":0,"kdfIterations":600000})).unwrap(),
        Kdf::PBKDF2 {
            iterations: NonZeroU32::new(600000).unwrap()
        }
    );
}

fn key() -> SymmetricCryptoKey {
    SymmetricCryptoKey::make(bitwarden_crypto::SymmetricKeyAlgorithm::Aes256CbcHmac)
}

fn encrypted_item(key: &SymmetricCryptoKey) -> Value {
    let mut raw = cipher::create(json!({"type":1,"name":"Example login","notes":"a private note","login":{"username":"person","password":"original-password","uris":[{"uri":"https://example.test","match":0}]}}), key).unwrap();
    raw["id"] = json!(ITEM_ID);
    raw["revisionDate"] = json!("2026-10-22T00:00:00Z");
    raw["deletedDate"] = Value::Null;
    raw
}

fn legacy_data_projection(item: &Value) -> Value {
    json!(
        json!({
            "Name":item["name"], "Notes":item["notes"],
            "Username":item["login"]["username"], "Password":item["login"]["password"],
            "Uris":item["login"]["uris"],
        })
        .to_string()
    )
}

#[test]
fn legacy_data_projection_reads_and_edits_use_authenticated_fields() {
    let user_key = key();
    let raw = encrypted_item(&user_key);
    let dir = tempfile::tempdir().unwrap();
    let vault = local_vault(dir.path(), "http://localhost", &user_key);
    for data in [
        Value::Null,
        json!(""),
        json!("{}"),
        legacy_data_projection(&raw),
    ] {
        let mut item = raw.clone();
        item["data"] = data;
        assert!(!sdk::is_blob(&item));
        assert_eq!(vault.decrypt_name(&item).unwrap(), "Example login");
        let plain = vault.decrypt_item(&item).unwrap();
        assert_eq!(plain["login"]["password"], "original-password");
        assert!(plain.get("data").is_none());
        let edited = cipher::edit(
            &item,
            json!({"login":{"password":"updated-password"}}),
            &user_key,
        )
        .unwrap();
        assert!(
            edited.get("data").is_none(),
            "must not submit stale legacy data alongside edited fields"
        );
        let plain = vault.decrypt_item(&edited).unwrap();
        assert_eq!(plain["login"]["password"], "updated-password");
        assert_eq!(plain["passwordHistory"][0]["password"], "original-password");
        let mut bad = item;
        bad["name"] = json!("not-an-authenticated-ciphertext");
        assert!(vault.decrypt_name(&bad).is_err());
    }
}

#[test]
fn malformed_blob_cannot_fall_back_to_valid_legacy_fields() {
    let user_key = key();
    let dir = tempfile::tempdir().unwrap();
    let vault = local_vault(dir.path(), "http://localhost", &user_key);
    for data in [
        json!("{\"format_version\":99}"),
        json!("{\"wrapped_cek\":null}"),
        json!("{\"envelope\":null}"),
        json!("{\"format_version\":"),
        json!("not json"),
        json!([]),
        json!(42),
    ] {
        let mut item = encrypted_item(&user_key);
        item["data"] = data;
        assert!(sdk::is_blob(&item));
        assert!(vault.decrypt_name(&item).is_err());
        assert!(vault.decrypt_item(&item).is_err());
        assert!(cipher::decrypt_name(&item, &user_key).is_err());
    }
}

#[test]
fn per_cipher_keys_preserve_opaque_fields_and_password_history() {
    let user_key = key();
    let mut raw = encrypted_item(&user_key);
    raw["futureExtension"] = json!({"opaqueCiphertext":"8.some-new-format"});
    raw["login"]["fido2Credentials"] = json!([]);
    raw["login"]["unknownLoginMetadata"] = json!({"doNotLose":true});
    raw["attachments"] =
        json!([{"id":"attachment-id","fileName":raw["name"],"key":raw["key"],"size":"42"}]);
    let before = cipher::decrypt(&raw, &user_key).unwrap();
    assert_eq!(before["login"]["password"], "original-password");
    assert!(before.get("key").is_none());
    let edited = cipher::edit(
        &raw,
        json!({"name":"Renamed", "login":{"password":"new-password"}}),
        &user_key,
    )
    .unwrap();
    assert_eq!(edited["futureExtension"], raw["futureExtension"]);
    assert_eq!(
        edited["login"]["unknownLoginMetadata"],
        raw["login"]["unknownLoginMetadata"]
    );
    assert_eq!(edited["login"]["uris"], raw["login"]["uris"]);
    assert_eq!(edited["key"], raw["key"]);
    assert_eq!(edited["lastKnownRevisionDate"], raw["revisionDate"]);
    assert_eq!(
        edited["attachments2"]["attachment-id"]["fileName"],
        raw["attachments"][0]["fileName"]
    );
    let plain = cipher::decrypt(&edited, &user_key).unwrap();
    assert_eq!(plain["login"]["password"], "new-password");
    assert_eq!(plain["passwordHistory"][0]["password"], "original-password");
    assert!(
        !serde_json::to_string(&edited)
            .unwrap()
            .contains("new-password")
    );
    assert!(cipher::edit(&raw, json!({"revisionDate":"old"}), &user_key).is_err());
    assert!(cipher::edit(&raw, json!({"futureExtension":null}), &user_key).is_err());
}

#[test]
fn all_classic_personal_types_are_readable_but_only_three_are_writable() {
    let user_key = key();
    for (kind, section, field) in [
        (1, "login", "password"),
        (2, "secureNote", "unused"),
        (3, "card", "number"),
        (4, "identity", "email"),
        (5, "sshKey", "privateKey"),
        (6, "bankAccount", "iban"),
        (7, "driversLicense", "licenseNumber"),
        (8, "passport", "passportNumber"),
    ] {
        let encrypt = |text: &str| -> String {
            let v: EncString = text.encrypt_with_key(&user_key).unwrap();
            v.to_string()
        };
        let mut raw = json!({"type":kind,"name":encrypt("title"),"notes":encrypt("private note"),"organizationId":null});
        if kind != 2 {
            raw[section] = json!({field:encrypt("secret-value")});
        }
        let plain = cipher::decrypt(&raw, &user_key).unwrap();
        assert_eq!(plain["name"], "title");
        if kind != 2 {
            assert_eq!(plain[section][field], "secret-value");
        }
        if !matches!(kind, 1 | 2 | 5) {
            assert!(cipher::edit(&raw, json!({"name":"updated"}), &user_key).is_err());
        }
    }
}

#[test]
fn authenticated_ciphertexts_reject_tampering_and_new_formats() {
    let user_key = key();
    let mut raw = encrypted_item(&user_key);
    let encoded = raw["name"].as_str().unwrap().to_owned();
    let mut altered = encoded.into_bytes();
    // Change meaningful MAC bits, not the ignored padding bits of its last
    // base64 character (which previously made this test randomly pass decryption).
    let mac_start = altered.iter().rposition(|byte| *byte == b'|').unwrap() + 1;
    altered[mac_start] = if altered[mac_start] == b'A' {
        b'B'
    } else {
        b'A'
    };
    raw["name"] = json!(String::from_utf8(altered).unwrap());
    assert!(cipher::decrypt_name(&raw, &user_key).is_err());
    let mut raw = encrypted_item(&user_key);
    raw["data"] = json!("7.new-format");
    assert!(cipher::edit(&raw, json!({"name":"edited"}), &user_key).is_err());
    assert!(parse_classic("0.a|b").is_err());
}

#[test]
fn master_password_kdfs_unlock_sdk_generated_user_keys() {
    for kdf in [
        Kdf::PBKDF2 {
            iterations: NonZeroU32::new(5000).unwrap(),
        },
        Kdf::Argon2id {
            iterations: NonZeroU32::new(2).unwrap(),
            memory: NonZeroU32::new(16).unwrap(),
            parallelism: NonZeroU32::new(1).unwrap(),
        },
    ] {
        let master = MasterKey::derive(PASSWORD, EMAIL, &kdf).unwrap();
        let (user, protected) = master.make_user_key().unwrap();
        let unlocked = master.decrypt_user_key(protected.clone()).unwrap();
        assert_eq!(unlocked.to_encoded().as_ref(), user.0.to_encoded().as_ref());
        let wrong = MasterKey::derive("wrong", EMAIL, &kdf).unwrap();
        assert!(wrong.decrypt_user_key(protected).is_err());
    }
}

#[test]
fn service_url_mapping_and_transport_policy_are_explicit() {
    assert_eq!(
        service_urls(&normalize_server("us").unwrap()).0,
        "https://identity.bitwarden.com"
    );
    assert_eq!(
        service_urls(&normalize_server("eu").unwrap()).1,
        "https://api.bitwarden.eu"
    );
    assert_eq!(
        service_urls("https://example.test/bitwarden"),
        (
            "https://example.test/bitwarden/identity".into(),
            "https://example.test/bitwarden/api".into()
        )
    );
    assert!(normalize_server("http://example.test").is_err());
    assert!(normalize_server("https://name:password@example.test").is_err());
    assert!(normalize_server("https://example.test?query=bad").is_err());
    assert!(
        parse_kdf(&json!({"kdf":1,"kdfIterations":10,"kdfMemory":999999,"kdfParallelism":8}))
            .is_err()
    );
}

type BodyInspector = Box<dyn Fn(&str) + Send + Sync>;

struct Exchange {
    method: &'static str,
    path: &'static str,
    status: u16,
    reply: Value,
    inspect: Option<BodyInspector>,
}

async fn mock_server(exchanges: Vec<Exchange>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        for exchange in exchanges {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 4096];
            let (header_end, content_length) = loop {
                let count = stream.read(&mut chunk).await.unwrap();
                assert!(count > 0);
                bytes.extend_from_slice(&chunk[..count]);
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
            let lower_headers = headers.to_ascii_lowercase();
            assert!(lower_headers.contains(&format!("\r\ndevice-type: {DEVICE_TYPE}\r\n")));
            assert!(lower_headers.contains("\r\nbitwarden-client-name: cli\r\n"));
            assert!(lower_headers.contains("\r\nbitwarden-client-version: 2026.10.1\r\n"));
            assert!(
                headers.starts_with(&format!("{} {} HTTP/1.1", exchange.method, exchange.path)),
                "unexpected request: {}",
                headers.lines().next().unwrap()
            );
            if let Some(inspect) = exchange.inspect {
                inspect(
                    std::str::from_utf8(&bytes[header_end..header_end + content_length]).unwrap(),
                );
            }
            let body = if exchange.status == 204 {
                String::new()
            } else {
                exchange.reply.to_string()
            };
            let response = format!(
                "HTTP/1.1 {} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                exchange.status,
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    (format!("http://{address}"), handle)
}

fn exchange(method: &'static str, path: &'static str, status: u16, reply: Value) -> Exchange {
    Exchange {
        method,
        path,
        status,
        reply,
        inspect: None,
    }
}

#[tokio::test]
async fn password_totp_sync_restart_offline_unlock_and_encrypted_storage() {
    let dir = tempfile::tempdir().unwrap();
    let kdf = Kdf::PBKDF2 {
        iterations: NonZeroU32::new(5000).unwrap(),
    };
    let master = MasterKey::derive(PASSWORD, EMAIL, &kdf).unwrap();
    let (user, protected) = master.make_user_key().unwrap();
    let raw = encrypted_item(&user.0);
    let mut token_exchange = exchange(
        "POST",
        "/identity/connect/token",
        200,
        json!({"access_token":"test-access-token-secret","refresh_token":"test-refresh-token-secret","expires_in":3600,"Key":protected.to_string()}),
    );
    let expected_hash = master
        .derive_master_key_hash(PASSWORD.as_bytes(), HashPurpose::ServerAuthorization)
        .to_string();
    token_exchange.inspect = Some(Box::new(move |body| {
        let form: std::collections::HashMap<_, _> = url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(form["password"], expected_hash);
        assert_eq!(form["twoFactorToken"], "123456");
        assert_eq!(form["twoFactorProvider"], "0");
        assert_eq!(form["client_id"], "cli");
        Uuid::parse_str(&form["deviceIdentifier"]).unwrap();
    }));
    let (server, handle) = mock_server(vec![
        exchange(
            "POST",
            "/identity/accounts/prelogin/password",
            404,
            json!({"message":"legacy server"}),
        ),
        exchange(
            "POST",
            "/identity/accounts/prelogin",
            200,
            json!({"kdf":0,"kdfIterations":5000}),
        ),
        token_exchange,
        exchange(
            "GET",
            "/api/sync?excludeDomains=true",
            200,
            json!({"profile":{"id":"account-id","key":protected.to_string()},"ciphers":[raw]}),
        ),
    ])
    .await;
    let mut vault = Vault::open(dir.path()).unwrap();
    let device = vault.device_id.clone();
    vault
        .login(
            &server,
            EMAIL,
            Zeroizing::new(PASSWORD.into()),
            Some("123456"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(vault.sync().await.unwrap(), 1);
    assert_eq!(
        vault.get(ITEM_ID).unwrap()["login"]["password"],
        "original-password"
    );
    let exported = vault.export_key().unwrap();
    assert_eq!(exported.len(), 64);
    vault.lock();
    assert!(vault.get(ITEM_ID).is_err());
    assert!(
        vault
            .unlock_password(Zeroizing::new("incorrect".into()))
            .is_err()
    );
    drop(vault);
    handle.await.unwrap();
    let bytes = std::fs::read(dir.path().join("vault.sqlite3")).unwrap();
    let stored = String::from_utf8_lossy(&bytes);
    for secret in [
        PASSWORD,
        "original-password",
        "test-access-token-secret",
        "test-refresh-token-secret",
        "Example login",
    ] {
        assert!(!stored.contains(secret), "plaintext persisted: {secret}");
    }
    let mut vault = Vault::open(dir.path()).unwrap();
    assert_eq!(vault.device_id, device);
    vault.unlock_key(&exported).unwrap();
    assert_eq!(vault.list(None, false).unwrap()[0].name, "Example login");
    vault.lock();
    vault
        .unlock_password(Zeroizing::new(PASSWORD.into()))
        .unwrap();
    assert!(!vault.status().unwrap().requires_login);
}

#[tokio::test]
async fn failed_sync_does_not_destroy_previous_cache_and_reprompt_is_not_bypassed() {
    let dir = tempfile::tempdir().unwrap();
    let user_key = key();
    let mut raw = encrypted_item(&user_key);
    raw["reprompt"] = json!(1);
    let (server, handle) = mock_server(vec![exchange(
        "GET",
        "/api/sync?excludeDomains=true",
        200,
        json!({"ciphers":[{"id":ITEM_ID,"name":"2.invalid|invalid|invalid"}]}),
    )])
    .await;
    let mut vault = local_vault(dir.path(), &server, &user_key);
    vault.save_cipher(&raw).unwrap();
    assert!(vault.sync().await.is_err());
    assert_eq!(vault.list(None, false).unwrap().len(), 1);
    assert!(
        vault
            .get(ITEM_ID)
            .unwrap_err()
            .to_string()
            .contains("reprompt")
    );
    assert!(vault.edit(ITEM_ID, json!({"name":"bypass"})).await.is_err());
    handle.await.unwrap();
}

fn local_vault(dir: &Path, server: &str, key: &SymmetricCryptoKey) -> Vault {
    let mut vault = Vault::open(dir).unwrap();
    vault.http = transport::client(Some(server)).unwrap();
    let account = Account {
        server: server.into(),
        email: EMAIL.into(),
        kdf: Kdf::PBKDF2 {
            iterations: NonZeroU32::new(5000).unwrap(),
        },
        protected_key: "unused".into(),
        user_id: None,
        salt: None,
        crypto_state: None,
        upgrade_token: None,
    };
    set_meta(
        &vault.db,
        "account",
        &serde_json::to_string(&account).unwrap(),
    )
    .unwrap();
    set_meta(
        &vault.db,
        "tokens",
        &encrypt_tokens(
            &Tokens {
                access_token: "bearer".into(),
                refresh_token: "refresh".into(),
                expires_at: Utc::now().timestamp() + 3600,
            },
            key,
        )
        .unwrap(),
    )
    .unwrap();
    if matches!(key, SymmetricCryptoKey::Aes256CbcHmacKey(_)) {
        let (_, crypto) = sdk::initialize(&account, key.clone()).unwrap();
        vault.crypto = Some(crypto);
    }
    vault.account = Some(account);
    vault.key = Some(key.clone());
    vault
}

#[tokio::test]
async fn token_refresh_rotation_and_revocation_lock_the_vault() {
    let dir = tempfile::tempdir().unwrap();
    let user_key = key();
    let (server,handle)=mock_server(vec![exchange("POST","/identity/connect/token",200,json!({"access_token":"renewed-access","refresh_token":"rotated-refresh","expires_in":3600})),exchange("GET","/api/sync?excludeDomains=true",200,json!({"ciphers":[]})),exchange("GET","/api/sync?excludeDomains=true",401,json!({"message":"revoked"}))]).await;
    let mut vault = local_vault(dir.path(), &server, &user_key);
    set_meta(
        &vault.db,
        "tokens",
        &encrypt_tokens(
            &Tokens {
                access_token: "expired".into(),
                refresh_token: "old-refresh".into(),
                expires_at: 0,
            },
            &user_key,
        )
        .unwrap(),
    )
    .unwrap();
    vault.sync().await.unwrap();
    let tokens =
        decrypt_tokens(&get_meta(&vault.db, "tokens").unwrap().unwrap(), &user_key).unwrap();
    assert_eq!(tokens.refresh_token, "rotated-refresh");
    assert!(vault.sync().await.is_err());
    assert!(!vault.is_unlocked());
    assert!(vault.status().unwrap().requires_login);
    assert!(vault.unlock_key(user_key.to_encoded().as_ref()).is_err());
    handle.await.unwrap();
}

#[tokio::test]
async fn crud_uses_encrypted_requests_revisions_and_trash_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let user_key = key();
    let raw = encrypted_item(&user_key);
    let mut updated = cipher::edit(
        &raw,
        json!({"login":{"password":"changed-password"}}),
        &user_key,
    )
    .unwrap();
    updated["id"] = json!(ITEM_ID);
    updated["revisionDate"] = json!("2026-10-22T01:00:00Z");
    updated["deletedDate"] = Value::Null;
    let mut create = exchange("POST", "/api/ciphers", 200, raw.clone());
    let inspect_key = user_key.clone();
    create.inspect = Some(Box::new(move |body| {
        assert!(!body.contains("submitted-secret"));
        let body: Value = serde_json::from_str(body).unwrap();
        assert!(body["key"].as_str().unwrap().starts_with("2."));
        assert_eq!(
            cipher::decrypt(&body, &inspect_key).unwrap()["login"]["password"],
            "submitted-secret"
        );
    }));
    let mut edit = exchange(
        "PUT",
        "/api/ciphers/b1fa2ed5-5921-4d53-ad04-c02fa14f06d1",
        200,
        updated.clone(),
    );
    let inspect_key = user_key.clone();
    edit.inspect = Some(Box::new(move |body| {
        let body: Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["lastKnownRevisionDate"], "2026-10-22T00:00:00Z");
        assert_eq!(
            cipher::decrypt(&body, &inspect_key).unwrap()["login"]["password"],
            "changed-password"
        );
        assert!(body.get("id").is_none());
    }));
    let (server, handle) = mock_server(vec![
        create,
        edit,
        exchange(
            "PUT",
            "/api/ciphers/b1fa2ed5-5921-4d53-ad04-c02fa14f06d1/delete",
            204,
            Value::Null,
        ),
        exchange(
            "PUT",
            "/api/ciphers/b1fa2ed5-5921-4d53-ad04-c02fa14f06d1/restore",
            200,
            updated.clone(),
        ),
        exchange(
            "PUT",
            "/api/ciphers/b1fa2ed5-5921-4d53-ad04-c02fa14f06d1",
            409,
            json!({"message":"revision conflict"}),
        ),
    ])
    .await;
    let mut vault = local_vault(dir.path(), &server, &user_key);
    vault
        .create(json!({"type":1,"name":"Submitted name","login":{"password":"submitted-secret"}}))
        .await
        .unwrap();
    vault
        .edit(ITEM_ID, json!({"login":{"password":"changed-password"}}))
        .await
        .unwrap();
    assert_eq!(
        vault.get(ITEM_ID).unwrap()["login"]["password"],
        "changed-password"
    );
    vault.delete(ITEM_ID).await.unwrap();
    assert!(vault.list(None, false).unwrap().is_empty());
    assert!(vault.list(None, true).unwrap()[0].deleted);
    vault.restore(ITEM_ID).await.unwrap();
    assert!(!vault.list(None, false).unwrap()[0].deleted);
    let before = vault.raw(ITEM_ID).unwrap();
    assert!(
        vault
            .edit(ITEM_ID, json!({"name":"conflicting edit"}))
            .await
            .unwrap_err()
            .to_string()
            .contains("conflict")
    );
    assert_eq!(vault.raw(ITEM_ID).unwrap(), before);
    handle.await.unwrap();
}

#[tokio::test]
async fn totp_challenge_keeps_account_logged_out() {
    let dir = tempfile::tempdir().unwrap();
    let (server, handle) = mock_server(vec![
        exchange(
            "POST",
            "/identity/accounts/prelogin/password",
            200,
            json!({"kdf":0,"kdfIterations":5000}),
        ),
        exchange(
            "POST",
            "/identity/connect/token",
            400,
            json!({"error":"invalid_grant","TwoFactorProviders":["0","7"]}),
        ),
    ])
    .await;
    let mut vault = Vault::open(dir.path()).unwrap();
    let error = vault
        .login(&server, EMAIL, Zeroizing::new(PASSWORD.into()), None, None)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("TOTP"));
    assert!(vault.status().unwrap().email.is_none());
    assert!(!vault.is_unlocked());
    handle.await.unwrap();
}

#[tokio::test]
async fn new_device_challenge_retry_keeps_device_identity_and_does_not_store_otp() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = Vault::open(dir.path()).unwrap();
    let device = vault.device_id.clone();
    let master = MasterKey::derive(
        PASSWORD,
        EMAIL,
        &Kdf::PBKDF2 {
            iterations: NonZeroU32::new(5000).unwrap(),
        },
    )
    .unwrap();
    let (_, protected) = master.make_user_key().unwrap();
    let mut token = exchange(
        "POST",
        "/identity/connect/token",
        200,
        json!({"access_token":"access","refresh_token":"refresh","expires_in":3600,"Key":protected.to_string()}),
    );
    token.inspect = Some(Box::new(move |body| {
        let form: std::collections::HashMap<_, _> = url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(form["newDeviceOtp"], "987654");
        assert_eq!(form["deviceIdentifier"], device);
        assert!(!form.contains_key("twoFactorToken"));
        assert!(!form.contains_key("twoFactorProvider"));
    }));
    let prelogin = || {
        exchange(
            "POST",
            "/identity/accounts/prelogin/password",
            200,
            json!({"kdf":0,"kdfIterations":5000}),
        )
    };
    let (server, handle) = mock_server(vec![
        prelogin(),
        exchange("POST", "/identity/connect/token", 400,
            json!({"error":"device_error","error_description":"New device verification required","ErrorModel":{"Message":"new device verification required"}})),
        prelogin(), token,
    ]).await;
    let error = vault
        .login(&server, EMAIL, Zeroizing::new(PASSWORD.into()), None, None)
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<LoginChallenge>(),
        Some(&LoginChallenge::NewDevice)
    );
    assert!(!vault.is_unlocked());
    assert!(vault.account.is_none());
    assert!(get_meta(&vault.db, "tokens").unwrap().is_none());
    vault
        .login(
            &server,
            EMAIL,
            Zeroizing::new(PASSWORD.into()),
            None,
            Some(" 987654 "),
        )
        .await
        .unwrap();
    assert!(vault.is_unlocked());
    assert_eq!(vault.status().unwrap().email.as_deref(), Some(EMAIL));
    handle.await.unwrap();
    drop(vault);
    let bytes = std::fs::read(dir.path().join("vault.sqlite3")).unwrap();
    assert!(!bytes.windows(6).any(|v| v == b"987654"));
    assert!(
        !bytes
            .windows(PASSWORD.len())
            .any(|v| v == PASSWORD.as_bytes())
    );
}

fn v2_account(server: &str) -> (Account, SymmetricCryptoKey) {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/account-v2.json")).unwrap();
    let key =
        SymmetricCryptoKey::try_from(fixture["userKey"].as_str().unwrap().to_owned()).unwrap();
    let kdf = Kdf::PBKDF2 {
        iterations: NonZeroU32::new(5000).unwrap(),
    };
    let salt = "a-salt-that-is-not-the-email";
    let wrapped = MasterKey::derive(PASSWORD, salt, &kdf)
        .unwrap()
        .encrypt_user_key(&key)
        .unwrap();
    let model: bitwarden_api_api::models::PrivateKeysResponseModel =
        serde_json::from_value(fixture["accountKeys"].clone()).unwrap();
    (
        Account {
            server: server.into(),
            email: EMAIL.into(),
            kdf,
            protected_key: wrapped.to_string(),
            user_id: Some("060000fb-0922-4dd3-b170-6e15cb5df8c8".into()),
            salt: Some(salt.into()),
            crypto_state: Some((&model).try_into().unwrap()),
            upgrade_token: None,
        },
        key,
    )
}

fn v2_vault(dir: &Path, server: &str) -> Vault {
    let (account, key) = v2_account(server);
    let mut vault = local_vault(dir, server, &key);
    set_meta(
        &vault.db,
        "account",
        &serde_json::to_string(&account).unwrap(),
    )
    .unwrap();
    let (key, crypto) = sdk::initialize(&account, key).unwrap();
    vault.account = Some(account);
    vault.key = Some(key);
    vault.crypto = Some(crypto);
    vault
}

fn blob_response(mut body: Value, kind: u64) -> Value {
    body["id"] = json!(ITEM_ID);
    body["type"] = json!(kind);
    body["creationDate"] = json!("2026-10-22T00:00:00Z");
    body["revisionDate"] = json!("2026-10-22T01:00:00Z");
    body["deletedDate"] = Value::Null;
    body
}

#[test]
fn sdk_recorded_blob_vector_and_tampering() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/sealed-note.json")).unwrap();
    let key =
        SymmetricCryptoKey::try_from(fixture["wrappingKey"].as_str().unwrap().to_owned()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let vault = local_vault(dir.path(), "http://localhost", &key);
    let raw = blob_response(json!({"data":fixture["data"]}), 2);
    assert_eq!(
        sdk::name(&raw, vault.store().unwrap()).unwrap(),
        "Test Cipher"
    );
    let plain = vault.decrypt_item(&raw).unwrap();
    assert_eq!(plain["notes"], "Some notes");
    assert_eq!(plain["secureNote"]["type"], 0);
    let mut envelope: Value = serde_json::from_str(raw["data"].as_str().unwrap()).unwrap();
    let encoded = envelope["envelope"].as_str().unwrap();
    let mut bytes = encoded.as_bytes().to_vec();
    let n = bytes.len() - 5;
    bytes[n] = if bytes[n] == b'A' { b'B' } else { b'A' };
    envelope["envelope"] = json!(String::from_utf8(bytes).unwrap());
    let mut tampered = raw.clone();
    tampered["data"] = json!(envelope.to_string());
    assert!(vault.decrypt_item(&tampered).is_err());
    let mut wrong_type = raw;
    wrong_type["type"] = json!(5);
    assert!(vault.decrypt_name(&wrong_type).is_err());
}

#[test]
fn v2_offline_password_key_export_and_account_state_verification() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = v2_vault(dir.path(), "http://localhost");
    let legacy = encrypted_item(vault.key().unwrap());
    vault.save_cipher(&legacy).unwrap();
    let encoded = vault.export_key().unwrap();
    assert!(encoded.len() > 64);
    vault.lock();
    assert!(vault.crypto.is_none());
    assert!(
        vault
            .unlock_password(Zeroizing::new("wrong".into()))
            .is_err()
    );
    assert!(!vault.is_unlocked());
    vault
        .unlock_password(Zeroizing::new(PASSWORD.into()))
        .unwrap();
    assert_eq!(
        vault.get(ITEM_ID).unwrap()["login"]["password"],
        "original-password"
    );
    vault.lock();
    vault.unlock_key(&encoded).unwrap();
    vault.lock();
    let mut account = vault.account.clone().unwrap();
    if let Some(WrappedAccountCryptographicState::V2 { security_state, .. }) =
        &mut account.crypto_state
    {
        let mut encoded = String::from(&*security_state).into_bytes();
        let i = encoded.len() - 5;
        encoded[i] = if encoded[i] == b'A' { b'B' } else { b'A' };
        *security_state = String::from_utf8(encoded).unwrap().parse().unwrap();
    }
    vault.account = Some(account);
    assert!(vault.unlock_key(&encoded).is_err());
    assert!(!vault.is_unlocked());
    drop(vault);
    let mut reopened = Vault::open(dir.path()).unwrap();
    reopened
        .unlock_password(Zeroizing::new(PASSWORD.into()))
        .unwrap();
    assert_eq!(
        reopened.export_key().unwrap().as_slice(),
        encoded.as_slice()
    );
}

#[tokio::test]
async fn mixed_blob_legacy_snapshot_is_atomic_and_preserves_ciphertext() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/sealed-note.json")).unwrap();
    let key =
        SymmetricCryptoKey::try_from(fixture["wrappingKey"].as_str().unwrap().to_owned()).unwrap();
    let mut blob = blob_response(
        json!({"data":fixture["data"],"futureOuter":{"opaque":"unchanged"}}),
        2,
    );
    blob["id"] = json!("04e50430-a8d9-4f57-ad74-931e52ab8658");
    let mut legacy = encrypted_item(&key);
    legacy["data"] = legacy_data_projection(&legacy);
    let mut bad = blob.clone();
    bad["data"] = json!("{\"format_version\":99}");
    let (server, handle) = mock_server(vec![
        exchange(
            "GET",
            "/api/sync?excludeDomains=true",
            200,
            json!({"ciphers":[legacy,blob]}),
        ),
        exchange(
            "GET",
            "/api/sync?excludeDomains=true",
            200,
            json!({"ciphers":[bad]}),
        ),
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut vault = local_vault(dir.path(), &server, &key);
    assert_eq!(vault.sync().await.unwrap(), 2);
    assert_eq!(vault.list(None, false).unwrap().len(), 2);
    assert_eq!(vault.raw(ITEM_ID).unwrap(), legacy);
    assert_eq!(
        vault.get(ITEM_ID).unwrap()["login"]["password"],
        "original-password"
    );
    assert_eq!(vault.raw(blob["id"].as_str().unwrap()).unwrap(), blob);
    assert!(vault.sync().await.is_err());
    assert_eq!(vault.list(None, false).unwrap().len(), 2);
    assert_eq!(vault.raw(blob["id"].as_str().unwrap()).unwrap(), blob);
    handle.await.unwrap();
}

#[tokio::test]
async fn modern_login_uses_explicit_salt_and_verified_v2_state() {
    let dir = tempfile::tempdir().unwrap();
    let (account, _) = v2_account("http://localhost");
    let fixture: Value = serde_json::from_str(include_str!("fixtures/account-v2.json")).unwrap();
    let expected_hash = MasterKey::derive(PASSWORD, account.salt(), &account.kdf)
        .unwrap()
        .derive_master_key_hash(PASSWORD.as_bytes(), HashPurpose::ServerAuthorization)
        .to_string();
    let mut login = exchange(
        "POST",
        "/identity/connect/token",
        200,
        json!({
            "access_token":"access", "refresh_token":"refresh", "expires_in":3600,
            "AccountKeys":fixture["accountKeys"],
            "UserDecryptionOptions":{"userId":account.user_id, "MasterPasswordUnlock":{
                "kdf":{"kdfType":0,"iterations":5000},"salt":account.salt(),
                "masterKeyEncryptedUserKey":account.protected_key
            }}
        }),
    );
    login.inspect = Some(Box::new(move |body| {
        let form: std::collections::HashMap<_, _> = url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(form["password"], expected_hash);
    }));
    let (server, handle) = mock_server(vec![
        exchange(
            "POST",
            "/identity/accounts/prelogin/password",
            200,
            json!({"kdfSettings":{"kdfType":0,"iterations":5000},"salt":account.salt()}),
        ),
        login,
    ])
    .await;
    let mut vault = Vault::open(dir.path()).unwrap();
    vault
        .login(&server, EMAIL, Zeroizing::new(PASSWORD.into()), None, None)
        .await
        .unwrap();
    assert!(vault.use_blob());
    assert!(vault.export_key().unwrap().len() > 64);
    vault.lock();
    vault
        .unlock_password(Zeroizing::new(PASSWORD.into()))
        .unwrap();
    handle.await.unwrap();
}

#[test]
fn v2_blob_creates_are_readable_by_upstream_sdk_and_include_key_context() {
    let dir = tempfile::tempdir().unwrap();
    let vault = v2_vault(dir.path(), "http://localhost");
    for plain in [
        json!({"type":1,"name":"Login","login":{"password":"secret","username":"user"}}),
        json!({"type":2,"name":"Note","notes":"notes","secureNote":{"type":0}}),
        json!({"type":5,"name":"SSH","sshKey":{"privateKey":"test-private","publicKey":"test-public","keyFingerprint":"SHA256:test"}}),
    ] {
        // Exercise the same validated classic-to-view input path as Vault::create.
        let body = cipher::create(plain, vault.key().unwrap()).unwrap();
        let plain = SecretJson(cipher::decrypt(&body, vault.key().unwrap()).unwrap());
        let mut body = sdk::encrypt(&plain, vault.store().unwrap(), true).unwrap();
        sdk::write_context(&mut body, vault.account().unwrap(), vault.store().unwrap()).unwrap();
        assert!(body["encryptedByKeyId"].is_string());
        assert_eq!(
            body["encryptedFor"],
            vault.account().unwrap().user_id.clone().unwrap()
        );
        let raw = blob_response(body, plain["type"].as_u64().unwrap());
        let upstream: bitwarden_vault::CipherView = vault
            .store()
            .unwrap()
            .decrypt(&sdk::parse(&raw).unwrap())
            .unwrap();
        assert_eq!(upstream.name, plain["name"].as_str().unwrap());
        let recovered = vault.decrypt_item(&raw).unwrap();
        assert_eq!(recovered["name"], plain["name"]);
    }
}

#[test]
fn v2_legacy_edit_migrates_to_blob_without_losing_unknown_fields_or_attachment_keys() {
    let dir = tempfile::tempdir().unwrap();
    let vault = v2_vault(dir.path(), "http://localhost");
    let mut raw = encrypted_item(vault.key().unwrap());
    raw["creationDate"] = raw["revisionDate"].clone();
    raw["futureOuter"] = json!({"keep":true});
    raw["login"]["futureLoginMetadata"] = json!({"keep":[1,2]});
    let file_name: EncString = "file.txt"
        .encrypt_with_key(&cipher::item_key(&raw, vault.key().unwrap()).unwrap())
        .unwrap();
    raw["attachments"] = json!([{"id":"attachment","fileName":file_name.to_string(),"key":"opaque-wrapped-attachment-key","size":"12"}]);
    let result = sdk::migrate_edit(
        &raw,
        json!({"login":{"password":"updated"}}),
        vault.store().unwrap(),
        vault.key().unwrap(),
    )
    .unwrap();
    assert!(result["data"].is_string());
    assert_eq!(result["futureOuter"], raw["futureOuter"]);
    assert_eq!(
        result["attachments2"]["attachment"]["key"],
        "opaque-wrapped-attachment-key"
    );
    assert_eq!(result["lastKnownRevisionDate"], raw["revisionDate"]);
    let response = blob_response(result, 1);
    // Attachment keys are opaque in this synthetic fixture. Separately verify
    // that the content key was retained before decrypting a view without them.
    assert_eq!(
        cipher::item_key(&raw, vault.key().unwrap())
            .unwrap()
            .to_encoded()
            .as_ref(),
        cipher::item_key(&json!({"key":response["key"]}), vault.key().unwrap())
            .unwrap()
            .to_encoded()
            .as_ref()
    );
    let plain = vault.decrypt_item(&response).unwrap();
    assert_eq!(plain["login"]["password"], "updated");
    assert_eq!(
        plain["login"]["futureLoginMetadata"],
        raw["login"]["futureLoginMetadata"]
    );
    assert_eq!(plain["passwordHistory"][0]["password"], "original-password");
}

fn upgrade_snapshot(old: &SymmetricCryptoKey, old_protected: &str, invalid: bool) -> Value {
    let (account, v2) = v2_account("http://localhost");
    let store = KeyStore::<KeySlotIds>::default();
    let token = {
        let mut ctx = store.context_mut();
        let v1 = ctx.add_local_symmetric_key(old.clone());
        let v2 = ctx.add_local_symmetric_key(if invalid { key() } else { v2.clone() });
        // Invalid case uses an unrelated XAES key, not an invalid token shape.
        let v2 = if invalid {
            ctx.make_symmetric_key(bitwarden_crypto::SymmetricKeyAlgorithm::XAes256Gcm)
        } else {
            v2
        };
        V2UpgradeToken::create(v1, v2, &ctx).unwrap()
    };
    let (_, crypto) = sdk::initialize(&account, v2).unwrap();
    let raw = blob_response(
        sdk::encrypt(
            &json!({"type":2,"name":"Upgraded note","notes":"v2 secret","secureNote":{"type":0}}),
            &crypto,
            true,
        )
        .unwrap(),
        2,
    );
    let fixture: Value = serde_json::from_str(include_str!("fixtures/account-v2.json")).unwrap();
    json!({"profile":{"id":account.user_id,"key":old_protected,"accountKeys":fixture["accountKeys"]},
        "userDecryption":{"masterPasswordUnlock":{"kdf":{"kdfType":0,"iterations":5000},
            "salt":EMAIL,"masterKeyEncryptedUserKey":old_protected},
            "v2UpgradeToken":{"wrappedUserKey1":token.wrapped_user_key_1.to_string(),"wrappedUserKey2":token.wrapped_user_key_2.to_string()}},
        "ciphers":[raw]})
}

#[tokio::test]
async fn v1_to_v2_sync_rewraps_tokens_atomically_and_keeps_old_os_unlock_key_usable() {
    let dir = tempfile::tempdir().unwrap();
    let old = key();
    let kdf = Kdf::PBKDF2 {
        iterations: NonZeroU32::new(5000).unwrap(),
    };
    let protected = MasterKey::derive(PASSWORD, EMAIL, &kdf)
        .unwrap()
        .encrypt_user_key(&old)
        .unwrap()
        .to_string();
    let bad = upgrade_snapshot(&old, &protected, true);
    let good = upgrade_snapshot(&old, &protected, false);
    let (server, handle) = mock_server(vec![
        exchange("GET", "/api/sync?excludeDomains=true", 200, bad),
        exchange("GET", "/api/sync?excludeDomains=true", 200, good),
    ])
    .await;
    let mut vault = local_vault(dir.path(), &server, &old);
    vault.account.as_mut().unwrap().protected_key = protected;
    vault.account.as_mut().unwrap().user_id = Some("060000fb-0922-4dd3-b170-6e15cb5df8c8".into());
    let original = encrypted_item(&old);
    vault.save_cipher(&original).unwrap();
    let before_tokens = get_meta(&vault.db, "tokens").unwrap();
    assert!(vault.sync().await.is_err());
    assert_eq!(vault.raw(ITEM_ID).unwrap(), original);
    assert_eq!(get_meta(&vault.db, "tokens").unwrap(), before_tokens);
    assert_eq!(
        vault.export_key().unwrap().as_slice(),
        old.to_encoded().as_ref()
    );
    assert_eq!(vault.sync().await.unwrap(), 1);
    assert!(vault.use_blob());
    assert_eq!(vault.get(ITEM_ID).unwrap()["notes"], "v2 secret");
    assert!(vault.export_key().unwrap().len() > 64);
    handle.await.unwrap();
    drop(vault);
    let mut vault = Vault::open(dir.path()).unwrap();
    vault.unlock_key(old.to_encoded().as_ref()).unwrap();
    assert_eq!(vault.get(ITEM_ID).unwrap()["name"], "Upgraded note");
    vault.lock();
    vault
        .unlock_password(Zeroizing::new(PASSWORD.into()))
        .unwrap();
    assert_eq!(vault.get(ITEM_ID).unwrap()["notes"], "v2 secret");
}

#[tokio::test]
async fn initial_login_with_classic_unlock_key_fetches_and_verifies_v2_upgrade_token() {
    let dir = tempfile::tempdir().unwrap();
    let old = key();
    let kdf = Kdf::PBKDF2 {
        iterations: NonZeroU32::new(5000).unwrap(),
    };
    let protected = MasterKey::derive(PASSWORD, EMAIL, &kdf)
        .unwrap()
        .encrypt_user_key(&old)
        .unwrap()
        .to_string();
    let snapshot = upgrade_snapshot(&old, &protected, false);
    let fixture: Value = serde_json::from_str(include_str!("fixtures/account-v2.json")).unwrap();
    let (server, handle) = mock_server(vec![
        exchange("POST", "/identity/accounts/prelogin/password", 200, json!({"kdf":0,"kdfIterations":5000})),
        exchange("POST", "/identity/connect/token", 200,
            json!({"Key":protected,"AccountKeys":fixture["accountKeys"],"access_token":"access","refresh_token":"refresh","expires_in":3600})),
        exchange("GET", "/api/sync?excludeDomains=true", 200, snapshot),
    ]).await;
    let mut vault = Vault::open(dir.path()).unwrap();
    vault
        .login(&server, EMAIL, Zeroizing::new(PASSWORD.into()), None, None)
        .await
        .unwrap();
    assert!(vault.use_blob());
    assert!(vault.export_key().unwrap().len() > 64);
    vault.lock();
    vault
        .unlock_password(Zeroizing::new(PASSWORD.into()))
        .unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn modern_prelogin_server_failure_does_not_retry_legacy_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let (server, handle) = mock_server(vec![exchange(
        "POST",
        "/identity/accounts/prelogin/password",
        503,
        json!({"message":"unavailable"}),
    )])
    .await;
    let mut vault = Vault::open(dir.path()).unwrap();
    let error = vault
        .login(&server, EMAIL, Zeroizing::new(PASSWORD.into()), None, None)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("503"));
    assert!(vault.account.is_none());
    assert!(!vault.is_unlocked());
    handle.await.unwrap();
}
