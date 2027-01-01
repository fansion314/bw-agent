//! Format adapters around the pinned GPL SDK. Cryptographic algorithms, key
//! wrapping, namespace validation and envelope padding all stay in the SDK.
use anyhow::{Context, Result, ensure};
use bitwarden_api_api::models::{CipherDetailsResponseModel, CipherRequestModel};
use bitwarden_core::key_management::{KeySlotIds, SymmetricKeySlotId};
use bitwarden_crypto::{
    EncString, KeyStore, generate_versioned_sealable,
    safe::{DataEnvelope, DataEnvelopeNamespace, SealableData, SealableVersionedData},
};
use bitwarden_vault::{Cipher, CipherView, EncryptMode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Account, cipher, parse_authenticated};

/// Keep forward-compatible fields inside authenticated blobs. The SDK's typed
/// CipherView validates supported content; the raw projection preserves unknown
/// members when editing. The version and namespace match the SDK's recorded V1
/// schema; no encryption primitive or byte encoding is implemented here.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(transparent)]
struct RawContent(Value);
impl SealableData for RawContent {}
impl Drop for RawContent {
    fn drop(&mut self) {
        crate::ipc::wipe_value(&mut self.0);
    }
}
generate_versioned_sealable!(RawBlob, DataEnvelopeNamespace::VaultItem, [RawContent => "1"]);

#[derive(Serialize, Deserialize)]
struct SealedBlob {
    format_version: u8,
    wrapped_cek: EncString,
    envelope: DataEnvelope,
    #[serde(flatten)]
    extra: serde_json::Map<String, Value>,
}

pub(super) fn initialize(
    account: &Account,
    key: bitwarden_crypto::SymmetricCryptoKey,
) -> Result<(bitwarden_crypto::SymmetricCryptoKey, KeyStore<KeySlotIds>)> {
    if let Some(state) = &account.crypto_state {
        // The synchronous native entry performs the same full state verification
        // as CryptoClient::initialize_user_crypto. This CLI owns its token/local
        // state and does not need the async SDK post-unlock persistence handlers.
        let client = bitwarden_core::Client::new(None);
        client
            .internal
            .initialize_user_crypto_decrypted_key(key, state.clone(), &account.upgrade_token)
            .context("account cryptographic state failed verification")?;
        let store = client.internal.get_key_store().clone();
        #[allow(deprecated)]
        let key = store
            .context()
            .dangerous_get_symmetric_key(SymmetricKeySlotId::User)?
            .clone();
        Ok((key, store))
    } else {
        // Old servers and old on-disk accounts may have no asymmetric state.
        // Only authenticated classic symmetric vaults are accepted in that mode.
        super::ensure_classic_key(&key)?;
        ensure!(
            account.upgrade_token.is_none(),
            "upgrade token requires account keys"
        );
        let store = KeyStore::<KeySlotIds>::default();
        let mut ctx = store.context_mut();
        let local = ctx.add_local_symmetric_key(key.clone());
        ctx.persist_symmetric_key(local, SymmetricKeySlotId::User)?;
        drop(ctx);
        Ok((key, store))
    }
}

pub(super) fn parse(item: &Value) -> Result<Cipher> {
    ensure!(
        item.get("organizationId").is_none_or(Value::is_null),
        "organization ciphers are unsupported"
    );
    ensure!(
        item.get("partialData").is_none_or(Value::is_null),
        "restricted personal ciphers are unsupported"
    );
    let model: CipherDetailsResponseModel = serde_json::from_value(item.clone())?;
    let cipher: Cipher = model.try_into()?;
    if is_blob(item) {
        ensure!(
            cipher.is_blob_encrypted(),
            "invalid or unsupported cipher blob"
        );
    }
    Ok(cipher)
}

pub(super) fn is_blob(item: &Value) -> bool {
    match item.get("data") {
        None | Some(Value::Null) => false,
        Some(Value::String(data)) if data.is_empty() => false,
        Some(Value::String(data)) => {
            // The server also returns legacy field-level CipherData as a JSON
            // string. As in the SDK's SealedCipherBlob::from_opaque_string,
            // presence of `data` alone does not identify a sealed container.
            match serde_json::from_str::<Value>(data) {
                Ok(Value::Object(fields)) => {
                    fields.contains_key("format_version")
                        || fields.contains_key("wrapped_cek")
                        || fields.contains_key("envelope")
                }
                // Keep malformed containers on the strict SDK decoding path;
                // never hide a damaged blob by falling back to legacy fields.
                _ => true,
            }
        }
        Some(_) => true,
    }
}

pub(super) fn name(item: &Value, store: &KeyStore<KeySlotIds>) -> Result<String> {
    let cipher = parse(item)?;
    let view: CipherView = store.decrypt(&cipher)?;
    ensure!(
        view.r#type as u8 as u64 == item["type"].as_u64().unwrap_or(0),
        "blob type does not match cipher metadata"
    );
    Ok(view.name)
}

fn open_blob(item: &Value, store: &KeyStore<KeySlotIds>) -> Result<(SealedBlob, RawBlob)> {
    let sealed: SealedBlob =
        serde_json::from_str(item["data"].as_str().context("blob must be a string")?)?;
    ensure!(
        sealed.format_version == 1,
        "unsupported cipher blob version"
    );
    let mut ctx = store.context_mut();
    let key = match item.get("key").filter(|v| !v.is_null()) {
        Some(key) => ctx.unwrap_symmetric_key(
            SymmetricKeySlotId::User,
            &parse_authenticated(key.as_str().context("cipher key is not a string")?)?,
        )?,
        None => SymmetricKeySlotId::User,
    };
    let raw = sealed
        .envelope
        .unseal_with_wrapping_key(&key, &sealed.wrapped_cek, &mut ctx)?;
    Ok((sealed, raw))
}

fn section(kind: u64) -> Result<&'static str> {
    Ok(match kind {
        1 => "login",
        2 => "secureNote",
        3 => "card",
        4 => "identity",
        5 => "sshKey",
        6 => "bankAccount",
        7 => "driversLicense",
        8 => "passport",
        _ => anyhow::bail!("unsupported cipher type"),
    })
}

pub(super) fn decrypt(item: &Value, store: &KeyStore<KeySlotIds>) -> Result<Value> {
    // Validate the supported version/type with the upstream vault model first.
    // Unlike legacy SDK decryption, blob decryption is authenticated all-or-nothing.
    let parsed = parse(item)?;
    let view: CipherView = store.decrypt(&parsed)?;
    ensure!(
        view.r#type as u8 as u64 == item["type"].as_u64().unwrap_or(0),
        "blob type does not match cipher metadata"
    );
    let (_, mut blob) = open_blob(item, store)?;
    let RawBlob::RawContent(content) = &mut blob;
    let data = &mut content.0;
    let mut plain = item.clone();
    for field in ["name", "notes", "fields", "passwordHistory"] {
        plain[field] = data.get(field).cloned().unwrap_or_else(|| {
            if matches!(field, "fields" | "passwordHistory") {
                json!([])
            } else {
                Value::Null
            }
        });
    }
    let mut type_data = data["typeData"].clone();
    let target = section(item["type"].as_u64().context("missing cipher type")?)?;
    let object = type_data
        .as_object_mut()
        .context("blob typeData is missing")?;
    object.remove("type");
    if target == "secureNote" {
        if let Some(value) = object.remove("secureNoteType") {
            object.insert("type".into(), value);
        }
    } else if target == "sshKey"
        && let Some(value) = object.remove("fingerprint")
    {
        object.insert("keyFingerprint".into(), value);
    }
    plain[target] = type_data;
    if let Some(attachments) = plain.get_mut("attachments").and_then(Value::as_array_mut) {
        for attachment in attachments {
            if let Some(decrypted) = view
                .attachments
                .as_ref()
                .into_iter()
                .flatten()
                .find(|a| a.id.as_deref() == attachment["id"].as_str())
            {
                attachment["fileName"] = json!(decrypted.file_name);
            }
        }
    }
    ensure!(
        view.attachment_decryption_failures
            .as_ref()
            .is_none_or(Vec::is_empty),
        "attachment metadata failed decryption"
    );
    plain.as_object_mut().unwrap().remove("key");
    plain.as_object_mut().unwrap().remove("data");
    Ok(plain)
}

fn encode_blob(raw: &Value, plain: &Value, store: &KeyStore<KeySlotIds>) -> Result<Value> {
    let (mut sealed, mut blob) = open_blob(raw, store)?;
    let RawBlob::RawContent(content) = &mut blob;
    for field in ["name", "notes", "fields", "passwordHistory"] {
        content.0[field] = plain.get(field).cloned().unwrap_or(Value::Null);
    }
    let target = section(raw["type"].as_u64().context("missing cipher type")?)?;
    let mut section = plain[target].clone();
    let section = section.as_object_mut().context("missing type data")?;
    if target == "secureNote" {
        if let Some(value) = section.remove("type") {
            section.insert("secureNoteType".into(), value);
        }
    } else if target == "sshKey"
        && let Some(value) = section.remove("keyFingerprint")
    {
        section.insert("fingerprint".into(), value);
    }
    section.insert("type".into(), json!(target));
    content.0["typeData"] = Value::Object(section.clone());
    let mut ctx = store.context_mut();
    let key = match raw.get("key").filter(|v| !v.is_null()) {
        Some(key) => ctx.unwrap_symmetric_key(
            SymmetricKeySlotId::User,
            &parse_authenticated(key.as_str().context("cipher key is not a string")?)?,
        )?,
        None => SymmetricKeySlotId::User,
    };
    let (envelope, cek) = DataEnvelope::seal_with_wrapping_key(blob, &key, &mut ctx)?;
    sealed.envelope = envelope;
    sealed.wrapped_cek = cek;
    drop(ctx);
    let mut result = raw.clone();
    result["data"] = json!(serde_json::to_string(&sealed)?);
    for field in ["favorite", "folderId", "reprompt"] {
        result[field] = plain[field].clone();
    }
    // Re-run upstream decoding so a raw-schema adaptation bug never reaches the API.
    let _: CipherView = store.decrypt(&parse(&result)?)?;
    Ok(result)
}

pub(super) fn edit(raw: &Value, patch: Value, store: &KeyStore<KeySlotIds>) -> Result<Value> {
    ensure!(
        raw.get("deletedDate").is_none_or(Value::is_null),
        "restore an item before editing it"
    );
    let plain = super::SecretJson(decrypt(raw, store)?);
    let patched = super::SecretJson(cipher::patch_plain(&plain, patch)?);
    let mut result = encode_blob(raw, &patched, store)?;
    result["lastKnownRevisionDate"] = raw
        .get("revisionDate")
        .cloned()
        .context("item revision is missing; sync before editing")?;
    cipher::request_body(raw, result)
}

/// Converts an already validated partial create or a strict legacy projection
/// into the SDK view. The caller keeps the original encrypted document for
/// metadata preservation; unsupported opaque legacy type members are not rewritten.
pub(super) fn encrypt(plain: &Value, store: &KeyStore<KeySlotIds>, blob: bool) -> Result<Value> {
    encrypt_with_key(plain, store, blob, None)
}
fn encrypt_with_key(
    plain: &Value,
    store: &KeyStore<KeySlotIds>,
    blob: bool,
    key: Option<bitwarden_crypto::SymmetricCryptoKey>,
) -> Result<Value> {
    let now = chrono::Utc::now().to_rfc3339();
    let mut dto = json!({"collectionIds":[],"favorite":false,"reprompt":0,
        "organizationUseTotp":false,"edit":true,"viewPassword":true,
        "creationDate":now,"revisionDate":now});
    // Only SDK DTO fields are copied. CLI/raw API properties remain on the original Value.
    for field in [
        "id",
        "organizationId",
        "folderId",
        "name",
        "notes",
        "type",
        "login",
        "secureNote",
        "sshKey",
        "card",
        "identity",
        "bankAccount",
        "driversLicense",
        "passport",
        "favorite",
        "reprompt",
        "fields",
        "passwordHistory",
        "creationDate",
        "revisionDate",
        "deletedDate",
        "archivedDate",
    ] {
        if let Some(value) = plain.get(field) {
            dto[field] = value.clone();
        }
    }
    if let Some(ssh) = dto.get_mut("sshKey").and_then(Value::as_object_mut) {
        if let Some(value) = ssh.remove("keyFingerprint") {
            ssh.insert("fingerprint".into(), value);
        }
        let private = ssh.get("privateKey").and_then(Value::as_str).unwrap_or("");
        if let Ok(private) = ssh_key::PrivateKey::from_openssh(private) {
            ssh.entry("publicKey")
                .or_insert(json!(private.public_key().to_openssh()?));
            ssh.entry("fingerprint").or_insert(json!(
                private.fingerprint(ssh_key::HashAlg::Sha256).to_string()
            ));
        }
        ssh.entry("publicKey").or_insert(json!(""));
        ssh.entry("fingerprint").or_insert(json!(""));
    }
    for (field, names) in [
        (
            "login",
            &[
                "username",
                "password",
                "totp",
                "passwordRevisionDate",
                "uris",
                "fido2Credentials",
                "autofillOnPageLoad",
            ][..],
        ),
        ("sshKey", &["privateKey", "publicKey", "fingerprint"][..]),
        ("secureNote", &["type"][..]),
    ] {
        if let Some(section) = dto.get_mut(field).and_then(Value::as_object_mut) {
            section.retain(|name, _| names.contains(&name.as_str()));
        }
    }
    let mut view: CipherView = serde_json::from_value(dto)?;
    view.key = key;
    let cipher = store.encrypt(if blob {
        EncryptMode::Blob(view)
    } else {
        EncryptMode::Legacy(view)
    })?;
    let body: CipherRequestModel = cipher.try_into()?;
    Ok(serde_json::to_value(body)?)
}

pub(super) fn migrate_edit(
    raw: &Value,
    patch: Value,
    store: &KeyStore<KeySlotIds>,
    user_key: &bitwarden_crypto::SymmetricCryptoKey,
) -> Result<Value> {
    ensure!(
        raw.get("deletedDate").is_none_or(Value::is_null),
        "restore an item before editing it"
    );
    let plain = super::SecretJson(cipher::decrypt(raw, user_key)?);
    let patched = super::SecretJson(cipher::patch_plain(&plain, patch)?);
    // Preserve the content key so separately wrapped attachment keys remain valid.
    let key = cipher::item_key(raw, user_key)?;
    let encrypted = encrypt_with_key(&patched, store, true, Some(key))?;
    let mut merged = raw.clone();
    for field in [
        "name",
        "notes",
        "fields",
        "passwordHistory",
        "login",
        "sshKey",
        "secureNote",
    ] {
        merged
            .as_object_mut()
            .context("cipher must be an object")?
            .remove(field);
    }
    for (field, value) in encrypted
        .as_object()
        .context("invalid SDK cipher request")?
    {
        merged[field] = value.clone();
    }
    // The typed SDK projection must not discard unknown authenticated content.
    let mut merged = encode_blob(&merged, &patched, store)?;
    merged["lastKnownRevisionDate"] = raw
        .get("revisionDate")
        .cloned()
        .context("item revision is missing; sync before editing")?;
    cipher::request_body(raw, merged)
}

pub(super) fn write_context(
    body: &mut Value,
    account: &Account,
    store: &KeyStore<KeySlotIds>,
) -> Result<()> {
    if let Some(id) = &account.user_id {
        body["encryptedFor"] = json!(id);
    } else {
        ensure!(!matches!(account.crypto_state, Some(bitwarden_core::key_management::account_cryptographic_state::WrappedAccountCryptographicState::V2 { .. })),
            "sync once to establish account identity before writing V2 ciphers");
        return Ok(());
    }
    let id = store
        .context()
        .get_symmetric_key_id(SymmetricKeySlotId::User);
    if let Some(id) = id {
        body["encryptedByKeyId"] = json!(id.to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitwarden_crypto::SymmetricCryptoKey;

    fn note() -> (Value, KeyStore<KeySlotIds>) {
        let fixture: Value =
            serde_json::from_str(include_str!("fixtures/sealed-note.json")).unwrap();
        let key = SymmetricCryptoKey::try_from(fixture["wrappingKey"].as_str().unwrap().to_owned())
            .unwrap();
        let store = bitwarden_core::key_management::create_test_crypto_with_user_key(key);
        let raw = json!({"id":"c629956d-4430-4ecb-b7b9-10b6d00af5eb","type":2,"data":fixture["data"],
            "creationDate":"2026-10-22T00:00:00Z","revisionDate":"2026-10-22T00:00:00Z",
            "favorite":false,"reprompt":0,"folderId":null});
        (raw, store)
    }

    #[test]
    fn official_ssh_envelope_is_interoperable_through_public_vault_adapter() {
        let (mut raw, store) = note();
        let fixture: Value =
            serde_json::from_str(include_str!("fixtures/ssh-envelope.json")).unwrap();
        let cek =
            SymmetricCryptoKey::try_from(fixture["cek"].as_str().unwrap().to_owned()).unwrap();
        let mut ctx = store.context_mut();
        let cek = ctx.add_local_symmetric_key(cek);
        let wrapped_cek = ctx
            .wrap_symmetric_key(SymmetricKeySlotId::User, cek)
            .unwrap();
        let sealed = SealedBlob {
            format_version: 1,
            wrapped_cek,
            envelope: fixture["envelope"].as_str().unwrap().parse().unwrap(),
            extra: Default::default(),
        };
        drop(ctx);
        raw["type"] = json!(5);
        raw["data"] = json!(serde_json::to_string(&sealed).unwrap());
        let plain = decrypt(&raw, &store).unwrap();
        assert_eq!(plain["name"], "Test SSH Key");
        assert!(
            plain["sshKey"]["privateKey"]
                .as_str()
                .unwrap()
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
        );
        assert_eq!(
            plain["sshKey"]["keyFingerprint"],
            "SHA256:abcdefghijklmnopqrstuvwxyz012345678901234567"
        );
        let changed = edit(&raw, json!({"name":"Renamed SSH"}), &store).unwrap();
        let mut response = changed;
        response["id"] = raw["id"].clone();
        response["creationDate"] = raw["creationDate"].clone();
        response["revisionDate"] = raw["revisionDate"].clone();
        let recovered = decrypt(&response, &store).unwrap();
        assert_eq!(recovered["name"], "Renamed SSH");
        assert_eq!(recovered["sshKey"], plain["sshKey"]);
    }

    #[test]
    fn blob_edit_preserves_unknown_outer_container_and_authenticated_content_fields() {
        let (mut raw, store) = note();
        let (mut sealed, mut blob) = open_blob(&raw, &store).unwrap();
        sealed
            .extra
            .insert("futureContainer".into(), json!({"opaque":"container"}));
        let RawBlob::RawContent(content) = &mut blob;
        content.0["futureContent"] = json!({"nested":["keep",42]});
        content.0["typeData"]["futureTypeMetadata"] = json!({"keep":true});
        let (envelope, cek) = DataEnvelope::seal_with_wrapping_key(
            blob,
            &SymmetricKeySlotId::User,
            &mut store.context_mut(),
        )
        .unwrap();
        sealed.envelope = envelope;
        sealed.wrapped_cek = cek;
        raw["data"] = json!(serde_json::to_string(&sealed).unwrap());
        raw["futureOuter"] = json!({"opaque":"unchanged"});
        let changed = edit(
            &raw,
            json!({"name":"Renamed", "notes":"new secret"}),
            &store,
        )
        .unwrap();
        assert_eq!(changed["futureOuter"], raw["futureOuter"]);
        assert_eq!(changed["lastKnownRevisionDate"], raw["revisionDate"]);
        assert!(!changed.to_string().contains("new secret"));
        let (sealed, blob) = open_blob(&changed, &store).unwrap();
        assert_eq!(
            sealed.extra["futureContainer"],
            json!({"opaque":"container"})
        );
        let RawBlob::RawContent(content) = blob;
        assert_eq!(content.0["futureContent"], json!({"nested":["keep",42]}));
        assert_eq!(
            content.0["typeData"]["futureTypeMetadata"],
            json!({"keep":true})
        );
        assert_eq!(content.0["name"], "Renamed");
    }
}
