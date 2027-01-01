//! SSH agent implementation and public daemon integration surface.
pub use ssh_agent::{Approval, ApprovalRequest, ClientIdentity, KeyPayload, SshAgent};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, rand_core::OsRng};

/// Produce a vault item without writing a private key to the filesystem.
/// Expensive RSA generation should be called from a bounded blocking worker.
pub fn generate_key(algorithm: &str) -> Result<Value> {
    let algorithm = match algorithm {
        "ed25519" => Algorithm::Ed25519,
        "rsa" => Algorithm::Rsa { hash: None },
        "ecdsa" | "ecdsa-p256" => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
        "ecdsa-p384" => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        "ecdsa-p521" => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        },
        _ => bail!("unsupported SSH key algorithm; use ed25519, rsa, or ecdsa-p256/p384/p521"),
    };
    item_for_key(PrivateKey::random(&mut OsRng, algorithm).context("generating SSH key")?)
}

/// Parse an OpenSSH private key and normalize it into the Bitwarden SSH item shape.
/// Encrypted input is decrypted only in memory; the returned JSON contains a secret.
pub fn import_key(pem: &str, passphrase: Option<&str>) -> Result<Value> {
    ensure!(pem.len() <= 256 * 1024, "SSH private key is too large");
    let mut key = PrivateKey::from_openssh(pem).context("invalid OpenSSH private key")?;
    if key.is_encrypted() {
        key = key
            .decrypt(passphrase.context("encrypted private key requires a passphrase")?)
            .context("private key passphrase is incorrect")?;
    }
    item_for_key(key)
}

fn item_for_key(key: PrivateKey) -> Result<Value> {
    ensure!(
        matches!(
            key.algorithm(),
            Algorithm::Ed25519 | Algorithm::Rsa { .. } | Algorithm::Ecdsa { .. }
        ),
        "unsupported SSH private key type"
    );
    let private = key.to_openssh(LineEnding::LF)?;
    let public = key.public_key().to_openssh()?;
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    Ok(json!({
        "type": 5,
        "name": if key.comment().is_empty() { "SSH key" } else { key.comment() },
        "sshKey": { "privateKey": private.as_str(), "publicKey": public, "keyFingerprint": fingerprint }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_and_imported_items_match_the_public_key() {
        for algorithm in ["ed25519", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521"] {
            let item = generate_key(algorithm).unwrap();
            assert_eq!(item["type"], 5);
            let imported =
                import_key(item["sshKey"]["privateKey"].as_str().unwrap(), None).unwrap();
            assert_eq!(imported["sshKey"]["publicKey"], item["sshKey"]["publicKey"]);
            assert_eq!(
                imported["sshKey"]["keyFingerprint"],
                item["sshKey"]["keyFingerprint"]
            );
        }
        assert!(generate_key("dsa").is_err());
        assert!(import_key("not a key", None).is_err());
    }

    #[test]
    fn encrypted_import_requires_the_correct_passphrase() {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let encrypted = key
            .encrypt(&mut OsRng, "test passphrase")
            .unwrap()
            .to_openssh(LineEnding::LF)
            .unwrap();
        assert!(import_key(&encrypted, None).is_err());
        assert!(import_key(&encrypted, Some("wrong")).is_err());
        let imported = import_key(&encrypted, Some("test passphrase")).unwrap();
        assert_eq!(
            imported["sshKey"]["publicKey"],
            key.public_key().to_openssh().unwrap()
        );
    }
}
