//! Delegates key conversion, encryption and validation to RustCrypto.
use pkcs8::{
    DecodePrivateKey, EncodePrivateKey, EncryptedPrivateKeyInfoRef, PrivateKeyInfoRef,
    SecretDocument, pkcs5::pbes2::Kdf,
};
use rsa::pkcs1::DecodeRsaPrivateKey;
use ssh_key::{
    PrivateKey,
    private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair},
};
use zeroize::Zeroizing;

use crate::{Error, Result};

fn encrypted(input: &[u8], passphrase: Option<&[u8]>) -> Result<SecretDocument> {
    let password = passphrase.ok_or(Error::Config("passphrase required"))?;
    let info = EncryptedPrivateKeyInfoRef::try_from(input)
        .map_err(|_| Error::Config("invalid encrypted PKCS#8"))?;
    let params = info
        .encryption_algorithm
        .pbes2()
        .ok_or(Error::Config("expected PBES2"))?;
    match &params.kdf {
        Kdf::Pbkdf2(k) if (1..=2_000_000).contains(&k.iteration_count) => {}
        Kdf::Scrypt(k)
            if k.cost_parameter.is_power_of_two()
                && (2..=131_072).contains(&k.cost_parameter)
                && (1..=32).contains(&k.block_size)
                && (1..=8).contains(&k.parallelization)
                && k.cost_parameter * u64::from(k.block_size) <= 1_048_576 => {}
        _ => return Err(Error::Limit("PKCS#8 key derivation parameters")),
    }
    info.decrypt(password)
        .map_err(|_| Error::Crypto("PKCS#8 decryption failed"))
}

fn from_rsa(key: rsa::PrivateKey) -> Result<PrivateKey> {
    Ok(RsaKeypair::try_from(key)
        .map_err(|_| Error::Config("invalid RSA private key"))?
        .into())
}

fn from_ec(der: &[u8], sec1: bool) -> Result<PrivateKey> {
    macro_rules! try_curve {
        ($curve:ident, $variant:ident) => {{
            let key = if sec1 {
                $curve::SecretKey::from_sec1_der(der).ok()
            } else {
                $curve::SecretKey::from_pkcs8_der(der).ok()
            };
            if let Some(private) = key {
                return Ok(EcdsaKeypair::$variant {
                    public: private.public_key().into(),
                    private: private.into(),
                }
                .into());
            }
        }};
    }
    try_curve!(p256, NistP256);
    try_curve!(p384, NistP384);
    try_curve!(p521, NistP521);
    Err(Error::Config("unsupported or invalid private key"))
}

pub(super) fn import(data: &[u8], passphrase: Option<&[u8]>) -> Result<PrivateKey> {
    let text = std::str::from_utf8(data).map_err(|_| Error::Config("expected PEM input"))?;
    if text.contains("Proc-Type: 4,ENCRYPTED") || text.contains("DEK-Info:") {
        return Err(Error::Config(
            "convert legacy encrypted PEM to PKCS#8 first",
        ));
    }
    let (label, doc) =
        SecretDocument::from_pem(text).map_err(|_| Error::Config("invalid private key PEM"))?;
    let plaintext = match label {
        "RSA PRIVATE KEY" => {
            return from_rsa(
                rsa::PrivateKey::from_pkcs1_der(doc.as_bytes())
                    .map_err(|_| Error::Config("invalid RSA PKCS#1"))?,
            );
        }
        "EC PRIVATE KEY" => return from_ec(doc.as_bytes(), true),
        "ENCRYPTED PRIVATE KEY" => encrypted(doc.as_bytes(), passphrase)?,
        "PRIVATE KEY" => doc,
        _ => return Err(Error::Config("unsupported private key format")),
    };
    let bytes = plaintext.as_bytes();
    if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_der(bytes) {
        return Ok(Ed25519Keypair::from(key).into());
    }
    if let Ok(key) = rsa::PrivateKey::from_pkcs8_der(bytes) {
        return from_rsa(key);
    }
    from_ec(bytes, false)
}

/// Export Ed25519, RSA and NIST ECDSA keys as PEM, optionally using PBES2.
pub(super) fn encode_pkcs8(
    key: &PrivateKey,
    passphrase: Option<&[u8]>,
) -> Result<Zeroizing<String>> {
    super::default_signature(key.public_key())?;
    let invalid = || Error::Config("invalid private key");
    let doc = match key.key_data() {
        KeypairData::Ed25519(key) => ed25519_dalek::SigningKey::try_from(key)
            .map_err(|_| invalid())?
            .to_pkcs8_der(),
        KeypairData::Rsa(key) => rsa::PrivateKey::try_from(key)
            .map_err(|_| invalid())?
            .to_pkcs8_der(),
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 { private, .. }) => {
            p256::SecretKey::from_slice(private.as_slice())
                .map_err(|_| invalid())?
                .to_pkcs8_der()
        }
        KeypairData::Ecdsa(EcdsaKeypair::NistP384 { private, .. }) => {
            p384::SecretKey::from_slice(private.as_slice())
                .map_err(|_| invalid())?
                .to_pkcs8_der()
        }
        KeypairData::Ecdsa(EcdsaKeypair::NistP521 { private, .. }) => {
            p521::SecretKey::from_slice(private.as_slice())
                .map_err(|_| invalid())?
                .to_pkcs8_der()
        }
        _ => return Err(Error::Config("unsupported PKCS#8 export key")),
    }
    .map_err(|_| Error::Crypto("PKCS#8 encoding failed"))?;
    let (label, encoded) = if let Some(password) = passphrase {
        if password.is_empty() || password.len() > 4096 {
            return Err(Error::Config("invalid passphrase length"));
        }
        let info = PrivateKeyInfoRef::try_from(doc.as_bytes()).map_err(|_| invalid())?;
        let encrypted = info
            .encrypt_with_rng(&mut rand::rng(), password)
            .map_err(|_| Error::Crypto("PKCS#8 encryption failed"))?;
        ("ENCRYPTED PRIVATE KEY", encrypted)
    } else {
        ("PRIVATE KEY", doc)
    };
    encoded
        .to_pem(label, pkcs8::LineEnding::LF)
        .map_err(|_| Error::Crypto("PKCS#8 PEM encoding failed"))
}
