//! Field-aware classic cipher adapter. Updates begin with the original encrypted
//! document and touch only supplied, supported fields; opaque fields never round-trip
//! through a lossy typed model.
use anyhow::{Context, Result, bail, ensure};
use bitwarden_crypto::{
    EncString, KeyDecryptable, KeyEncryptable, KeyStore, SymmetricCryptoKey, SymmetricKeyAlgorithm,
};
use serde_json::{Value, json};

use super::parse_authenticated;
use bitwarden_core::key_management::KeySlotIds;

const LOGIN: &[&str] = &["username", "password", "totp"];
const SSH: &[&str] = &["privateKey", "publicKey", "keyFingerprint"];
const CARD: &[&str] = &[
    "cardholderName",
    "expMonth",
    "expYear",
    "code",
    "brand",
    "number",
];
const IDENTITY: &[&str] = &[
    "title",
    "firstName",
    "middleName",
    "lastName",
    "address1",
    "address2",
    "address3",
    "city",
    "state",
    "postalCode",
    "country",
    "company",
    "email",
    "phone",
    "ssn",
    "username",
    "passportNumber",
    "licenseNumber",
];
const BANK: &[&str] = &[
    "bankName",
    "nameOnAccount",
    "accountType",
    "accountNumber",
    "routingNumber",
    "branchNumber",
    "pin",
    "swiftCode",
    "iban",
    "bankContactPhone",
];
const LICENSE: &[&str] = &[
    "firstName",
    "middleName",
    "lastName",
    "dateOfBirth",
    "licenseNumber",
    "issuingCountry",
    "issuingState",
    "issueDate",
    "expirationDate",
    "issuingAuthority",
    "licenseClass",
];
const PASSPORT: &[&str] = &[
    "surname",
    "givenName",
    "dateOfBirth",
    "sex",
    "birthPlace",
    "nationality",
    "issuingCountry",
    "passportNumber",
    "passportType",
    "nationalIdentificationNumber",
    "issuingAuthority",
    "issueDate",
    "expirationDate",
];
const FIDO: &[&str] = &[
    "credentialId",
    "keyType",
    "keyAlgorithm",
    "keyCurve",
    "keyValue",
    "rpId",
    "userHandle",
    "userName",
    "counter",
    "rpName",
    "userDisplayName",
    "discoverable",
];

fn supported_classic(item: &Value) -> Result<()> {
    ensure!(item.is_object(), "cipher must be an object");
    ensure!(
        item.get("organizationId").is_none_or(Value::is_null),
        "organization ciphers are unsupported"
    );
    ensure!(
        !super::sdk::is_blob(item),
        "sealed blob ciphers require SDK decryption"
    );
    Ok(())
}

pub(super) fn item_key(item: &Value, user_key: &SymmetricCryptoKey) -> Result<SymmetricCryptoKey> {
    supported_classic(item)?;
    match item.get("key").filter(|v| !v.is_null()) {
        Some(value) => {
            let encrypted =
                parse_authenticated(value.as_str().context("cipher key is not a string")?)?;
            let store = KeyStore::<KeySlotIds>::default();
            let mut ctx = store.context_mut();
            let user = ctx.add_local_symmetric_key(user_key.clone());
            let item = ctx.unwrap_symmetric_key(user, &encrypted)?;
            #[allow(deprecated)]
            Ok(ctx.dangerous_get_symmetric_key(item)?.clone())
        }
        None => Ok(user_key.clone()),
    }
}

fn decrypt_string(value: &mut Value, key: &SymmetricCryptoKey) -> Result<()> {
    if value.is_null() {
        return Ok(());
    }
    let encrypted =
        parse_authenticated(value.as_str().context("encrypted field is not a string")?)?;
    let plain: String = encrypted.decrypt_with_key(key)?;
    *value = Value::String(plain);
    Ok(())
}

fn encrypt_string(value: &mut Value, key: &SymmetricCryptoKey) -> Result<()> {
    if value.is_null() {
        return Ok(());
    }
    let plain = value
        .as_str()
        .context("secret field must be a string or null")?;
    let encrypted: EncString = plain.encrypt_with_key(key)?;
    *value = Value::String(encrypted.to_string());
    Ok(())
}

fn decrypt_fields(object: &mut Value, fields: &[&str], key: &SymmetricCryptoKey) -> Result<()> {
    for field in fields {
        if let Some(value) = object.get_mut(*field) {
            decrypt_string(value, key).with_context(|| format!("cannot decrypt field {field}"))?;
        }
    }
    Ok(())
}

fn decrypt_array(
    object: &mut Value,
    field: &str,
    names: &[&str],
    key: &SymmetricCryptoKey,
) -> Result<()> {
    if let Some(items) = object.get_mut(field).filter(|v| !v.is_null()) {
        for item in items
            .as_array_mut()
            .context("encrypted field list is not an array")?
        {
            ensure!(item.is_object(), "encrypted list entry is not an object");
            decrypt_fields(item, names, key)?;
        }
    }
    Ok(())
}

pub(super) fn decrypt_name(item: &Value, user_key: &SymmetricCryptoKey) -> Result<String> {
    let key = item_key(item, user_key)?;
    let mut name = item
        .get("name")
        .cloned()
        .context("cipher name is missing")?;
    decrypt_string(&mut name, &key)?;
    name.as_str()
        .map(str::to_owned)
        .context("cipher name is missing")
}

pub(super) fn decrypt(item: &Value, user_key: &SymmetricCryptoKey) -> Result<Value> {
    let key = item_key(item, user_key)?;
    ensure!(
        matches!(item["type"].as_u64(), Some(1..=8)),
        "unsupported cipher type"
    );
    let mut plain = item.clone();
    decrypt_fields(&mut plain, &["name", "notes"], &key)?;
    decrypt_array(&mut plain, "fields", &["name", "value"], &key)?;
    decrypt_array(&mut plain, "passwordHistory", &["password"], &key)?;
    decrypt_array(&mut plain, "attachments", &["fileName"], &key)?;
    for (name, fields) in [
        ("login", LOGIN),
        ("sshKey", SSH),
        ("card", CARD),
        ("identity", IDENTITY),
        ("bankAccount", BANK),
        ("driversLicense", LICENSE),
        ("passport", PASSPORT),
    ] {
        if let Some(section) = plain.get_mut(name).filter(|v| !v.is_null()) {
            ensure!(section.is_object(), "cipher type data is not an object");
            decrypt_fields(section, fields, &key)?;
        }
    }
    if let Some(login) = plain.get_mut("login").filter(|v| !v.is_null()) {
        decrypt_array(login, "uris", &["uri", "uriChecksum"], &key)?;
        decrypt_array(login, "fido2Credentials", FIDO, &key)?;
    }
    // A wrapped content key is implementation detail, not a useful secret field.
    plain.as_object_mut().unwrap().remove("key");
    // Legacy `data` is a redundant encrypted response projection, not a view field.
    plain.as_object_mut().unwrap().remove("data");
    Ok(plain)
}

fn validate_item_type(item: &Value) -> Result<u64> {
    let kind = item["type"]
        .as_u64()
        .context("type must be 1 (login), 2 (note), or 5 (SSH)")?;
    ensure!(
        matches!(kind, 1 | 2 | 5),
        "only login, secure note and SSH ciphers can be modified"
    );
    Ok(kind)
}

fn encrypt_optional(value: &mut Value, key: Option<&SymmetricCryptoKey>) -> Result<()> {
    ensure!(
        value.is_string() || value.is_null(),
        "secret field must be a string or null"
    );
    if let Some(key) = key {
        encrypt_string(value, key)?;
    }
    Ok(())
}

pub(super) fn patch_plain(raw: &Value, patch: Value) -> Result<Value> {
    let mut result = apply_patch(raw, patch.clone(), None)?;
    if let Some(password) = patch.pointer("/login/password")
        && let Some(old) = raw
            .pointer("/login/password")
            .filter(|v| !v.is_null() && *v != password)
    {
        let mut history = raw["passwordHistory"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        history.insert(
            0,
            json!({"password":old,"lastUsedDate":chrono::Utc::now().to_rfc3339()}),
        );
        history.truncate(5);
        result["passwordHistory"] = Value::Array(history);
        result["login"]["passwordRevisionDate"] = json!(chrono::Utc::now().to_rfc3339());
    }
    Ok(result)
}

fn merge_secret_section(
    target: &mut Value,
    patch: &Value,
    secrets: &[&str],
    public: &[&str],
    key: Option<&SymmetricCryptoKey>,
) -> Result<()> {
    let patch = patch
        .as_object()
        .context("type-specific patch must be an object")?;
    if target.is_null() {
        *target = json!({});
    }
    let target = target
        .as_object_mut()
        .context("stored type-specific data is not an object")?;
    for (name, value) in patch {
        ensure!(
            secrets.contains(&name.as_str()) || public.contains(&name.as_str()),
            "unsupported editable field: {name}"
        );
        let mut value = value.clone();
        if secrets.contains(&name.as_str()) {
            encrypt_optional(&mut value, key)?;
        }
        if name == "autofillOnPageLoad" {
            ensure!(
                value.is_boolean() || value.is_null(),
                "autofillOnPageLoad must be boolean or null"
            );
        }
        if name == "type" {
            ensure!(value.as_u64() == Some(0), "secureNote.type must be 0");
        }
        target.insert(name.clone(), value);
    }
    Ok(())
}

fn encrypt_array_patch(
    value: &Value,
    secrets: &[&str],
    metadata: &[&str],
    key: Option<&SymmetricCryptoKey>,
) -> Result<Value> {
    if value.is_null() {
        return Ok(Value::Null);
    }
    let mut entries = value
        .as_array()
        .context("field must be an array or null")?
        .clone();
    for entry in &mut entries {
        let object = entry
            .as_object_mut()
            .context("array entries must be objects")?;
        for (name, value) in object {
            ensure!(
                secrets.contains(&name.as_str()) || metadata.contains(&name.as_str()),
                "unsupported array member {name}"
            );
            if secrets.contains(&name.as_str()) {
                encrypt_optional(value, key)?;
            }
        }
    }
    Ok(Value::Array(entries))
}

fn apply_patch(raw: &Value, patch: Value, key: Option<&SymmetricCryptoKey>) -> Result<Value> {
    let patch = patch.as_object().context("item patch must be an object")?;
    let kind = validate_item_type(raw)?;
    let mut result = raw.clone();
    for (name, value) in patch {
        match name.as_str() {
            "name" | "notes" => {
                if name == "name" {
                    ensure!(
                        value.as_str().is_some_and(|v| !v.trim().is_empty()),
                        "name cannot be empty"
                    );
                }
                let mut encrypted = value.clone();
                encrypt_optional(&mut encrypted, key)?;
                result[name] = encrypted;
            }
            "favorite" => {
                ensure!(value.is_boolean(), "favorite must be boolean");
                result[name] = value.clone();
            }
            "folderId" => {
                if !value.is_null() {
                    uuid::Uuid::parse_str(
                        value.as_str().context("folderId must be UUID or null")?,
                    )?;
                }
                result[name] = value.clone();
            }
            "reprompt" => {
                ensure!(
                    value.as_u64().is_some_and(|v| v <= 1),
                    "reprompt must be 0 or 1"
                );
                result[name] = value.clone();
            }
            "type" => {
                ensure!(
                    value.as_u64() == Some(kind),
                    "changing cipher type is unsupported"
                );
            }
            "organizationId" => {
                ensure!(value.is_null(), "organization ciphers are unsupported");
            }
            "revisionDate" => {
                ensure!(
                    value == &raw["revisionDate"],
                    "item version conflict; sync and retry your edit"
                );
            }
            "fields" => {
                result[name] =
                    encrypt_array_patch(value, &["name", "value"], &["type", "linkedId"], key)?;
            }
            "login" => {
                ensure!(kind == 1, "login data belongs only to login ciphers");
                let mut section = value
                    .as_object()
                    .context("login must be an object")?
                    .clone();
                let uris = section.remove("uris");
                merge_secret_section(
                    &mut result[name],
                    &Value::Object(section),
                    LOGIN,
                    &["autofillOnPageLoad"],
                    key,
                )?;
                if let Some(uris) = uris {
                    result[name]["uris"] =
                        encrypt_array_patch(&uris, &["uri", "uriChecksum"], &["match"], key)?;
                }
            }
            "secureNote" => {
                ensure!(kind == 2, "secureNote belongs only to notes");
                merge_secret_section(&mut result[name], value, &[], &["type"], key)?;
            }
            "sshKey" => {
                ensure!(kind == 5, "sshKey belongs only to SSH ciphers");
                merge_secret_section(&mut result[name], value, SSH, &[], key)?;
            }
            _ => bail!(
                "unsupported editable field: {name}; submit a partial patch of supported fields"
            ),
        }
    }
    Ok(result)
}

pub(super) fn create(item: Value, user_key: &SymmetricCryptoKey) -> Result<Value> {
    supported_classic(&item)?;
    let kind = validate_item_type(&item)?;
    ensure!(
        item.get("name").and_then(Value::as_str).is_some(),
        "name is required"
    );
    let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let encoded = key.to_encoded();
    let wrapped: EncString = (&encoded).encrypt_with_key(user_key)?;
    let mut raw = json!({"type":kind,"organizationId":null,"folderId":null,"favorite":false,"reprompt":0,"key":wrapped.to_string(),"name":null,"notes":null,"fields":[],"passwordHistory":[]});
    match kind {
        1 => raw["login"] = json!({"username":null,"password":null,"totp":null,"uris":[]}),
        2 => raw["secureNote"] = json!({"type":0}),
        5 => raw["sshKey"] = json!({}),
        _ => unreachable!(),
    }
    let mut result = apply_patch(&raw, item, Some(&key))?;
    if kind == 5 {
        ensure!(
            result
                .pointer("/sshKey/privateKey")
                .and_then(Value::as_str)
                .is_some(),
            "SSH privateKey is required"
        );
    }
    result["organizationId"] = Value::Null;
    Ok(result)
}

pub(super) fn edit(raw: &Value, patch: Value, user_key: &SymmetricCryptoKey) -> Result<Value> {
    let key = item_key(raw, user_key)?;
    ensure!(
        raw.get("deletedDate").is_none_or(Value::is_null),
        "restore an item before editing it"
    );
    let mut result = apply_patch(raw, patch.clone(), Some(&key))?;
    if let Some(password) = patch.pointer("/login/password") {
        let old = raw.pointer("/login/password");
        let old_plain = old
            .filter(|v| !v.is_null())
            .map(|v| {
                let mut v = v.clone();
                decrypt_string(&mut v, &key)?;
                Ok::<_, anyhow::Error>(v)
            })
            .transpose()?;
        if old_plain.as_ref().is_some_and(|old| old != password) {
            let mut history = raw
                .get("passwordHistory")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            history.insert(
                0,
                json!({"password":old.unwrap(),"lastUsedDate":chrono::Utc::now().to_rfc3339()}),
            );
            history.truncate(5);
            result["passwordHistory"] = Value::Array(history);
            result["login"]["passwordRevisionDate"] = json!(chrono::Utc::now().to_rfc3339());
        }
    }
    result["lastKnownRevisionDate"] = raw
        .get("revisionDate")
        .cloned()
        .context("item revision is missing; sync before editing")?;
    request_body(raw, result)
}

pub(super) fn request_body(raw: &Value, mut result: Value) -> Result<Value> {
    if !super::sdk::is_blob(&result) {
        // Send the updated field-level ciphertext, never the stale serialized
        // legacy projection. The original response stays intact in the cache.
        result.as_object_mut().unwrap().remove("data");
    }
    if let Some(attachments) = raw.get("attachments").filter(|v| !v.is_null()) {
        let mut wire = serde_json::Map::new();
        for attachment in attachments
            .as_array()
            .context("stored attachments must be an array")?
        {
            let id = attachment["id"]
                .as_str()
                .context("attachment ID is missing; refusing a lossy edit")?;
            // Classic API requests represent existing attachment encryption metadata
            // as an ID map rather than the response's presentation array.
            wire.insert(
                id.into(),
                json!({"fileName":attachment["fileName"], "key":attachment["key"]}),
            );
        }
        result["attachments2"] = Value::Object(wire);
    }
    // API-only response properties must not masquerade as request properties.
    for field in [
        "id",
        "object",
        "revisionDate",
        "creationDate",
        "deletedDate",
        "edit",
        "viewPassword",
        "organizationUseTotp",
        "collectionIds",
        "permissions",
        "attachments",
    ] {
        result.as_object_mut().unwrap().remove(field);
    }
    Ok(result)
}
