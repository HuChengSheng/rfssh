//! Application-facing key handles. Only the older integration adapters
//! require callers to name the underlying SSH key types.
use std::{path::Path, sync::Arc};

use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey};
use zeroize::Zeroizing;

use super::{
    HostTrust, encode_private_key, load_private_key, load_public_key, parse_private_key,
    parse_public_key,
};
use crate::{Error, Result};

/// Shared local private key. Cloning the handle shares key material.
/// The public representation and credentials can be derived independently.
#[derive(Clone)]
pub struct KeyPair(pub(crate) Arc<PrivateKey>);

/// A borrowed private key for operations which need no new key owner.
#[derive(Clone, Copy)]
pub struct KeyRef<'a>(pub(crate) &'a PrivateKey);

impl<'a> From<&'a KeyPair> for KeyRef<'a> {
    fn from(key: &'a KeyPair) -> Self {
        Self(&key.0)
    }
}

impl From<&KeyPair> for KeyPair {
    fn from(key: &KeyPair) -> Self {
        key.clone()
    }
}

impl From<Arc<KeyPair>> for KeyPair {
    fn from(key: Arc<KeyPair>) -> Self {
        key.as_ref().clone()
    }
}

/// Public SSH identity. Comments are ignored for authorization and pinning.
#[derive(Clone)]
pub struct PublicIdentity(pub(crate) PublicKey);

impl From<&PublicIdentity> for PublicIdentity {
    fn from(key: &PublicIdentity) -> Self {
        key.clone()
    }
}

impl PartialEq for PublicIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.0.key_data() == other.0.key_data()
    }
}
impl Eq for PublicIdentity {}

impl std::fmt::Debug for PublicIdentity {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_tuple("PublicIdentity")
            .field(&self.fingerprint())
            .finish()
    }
}

/// Parsed OpenSSH certificate. Parsing alone does not establish trust.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenSshCertificate(pub(crate) Arc<ssh_key::Certificate>);

impl From<&OpenSshCertificate> for OpenSshCertificate {
    fn from(cert: &OpenSshCertificate) -> Self {
        cert.clone()
    }
}

impl std::fmt::Debug for OpenSshCertificate {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("OpenSshCertificate")
            .field("serial", &self.serial())
            .field("host", &self.is_host())
            .finish_non_exhaustive()
    }
}

impl OpenSshCertificate {
    #[cfg(feature = "cert")]
    pub fn read(path: impl AsRef<Path>) -> Result<Self> {
        super::load_certificate(path)
    }

    /// Accept one OpenSSH certificate line or binary certificate.
    #[cfg(feature = "cert")]
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > super::MAX_PUBLIC_BLOB {
            return Err(Error::Limit("certificate"));
        }
        let cert = if data.first() == Some(&0) {
            ssh_key::Certificate::from_bytes(data)
        } else {
            let text = std::str::from_utf8(data)
                .map_err(|_| Error::Config("certificate encoding"))?
                .trim();
            if text.contains(['\r', '\n']) {
                return Err(Error::Config("expected one certificate"));
            }
            ssh_key::Certificate::from_openssh(text)
        }
        .map_err(|_| Error::Config("invalid OpenSSH certificate"))?;
        Ok(Self::from(cert))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.0
            .to_bytes()
            .map_err(|_| Error::Config("certificate encoding"))
    }

    pub fn to_openssh(&self) -> Result<String> {
        self.0
            .to_openssh()
            .map_err(|_| Error::Config("certificate encoding"))
    }

    pub fn is_host(&self) -> bool {
        self.0.cert_type().is_host()
    }
    pub fn serial(&self) -> u64 {
        self.0.serial()
    }
    pub fn valid_principals(&self) -> &[String] {
        self.0.valid_principals()
    }
    pub fn valid_after(&self) -> u64 {
        self.0.valid_after()
    }
    pub fn valid_before(&self) -> u64 {
        self.0.valid_before()
    }
    pub fn subject(&self) -> PublicIdentity {
        PublicIdentity(PublicKey::new(self.0.public_key().clone(), ""))
    }
    pub fn issuer(&self) -> PublicIdentity {
        PublicIdentity(PublicKey::new(self.0.signature_key().clone(), ""))
    }
}

/// Encoded private key material. Explicit byte access avoids accidental
/// formatting. The allocation is cleared on drop, including on errors.
pub struct PrivateKeyPem(pub(super) Zeroizing<String>);

impl PrivateKeyPem {
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl AsRef<[u8]> for PrivateKeyPem {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl KeyPair {
    pub(crate) fn into_inner(self) -> Arc<PrivateKey> {
        self.0
    }

    /// Generate a fresh Ed25519 key. Persist server identities across restarts
    /// or load an existing one using [`Self::read`].
    pub fn generate_ed25519() -> Result<Self> {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .map_err(|_| Error::Crypto("Ed25519 key generation failed"))?;
        Ok(Self(Arc::new(key)))
    }

    /// Load an OpenSSH private key or another compiled-in input format.
    /// This synchronous operation can perform expensive passphrase processing.
    pub fn read(path: impl AsRef<Path>, passphrase: Option<&[u8]>) -> Result<Self> {
        load_private_key(path, passphrase)
    }

    /// Parse a local private key from a caller-owned byte buffer.
    pub fn parse(data: &[u8], passphrase: Option<&[u8]>) -> Result<Self> {
        parse_private_key(data, passphrase)
    }

    /// Serialize in OpenSSH format. Supplying no passphrase exports plaintext.
    pub fn to_openssh(&self, passphrase: Option<&[u8]>) -> Result<PrivateKeyPem> {
        encode_private_key(self, passphrase)
    }

    #[cfg(feature = "key-formats")]
    pub fn to_pkcs8(&self, passphrase: Option<&[u8]>) -> Result<PrivateKeyPem> {
        super::encode_pkcs8(self, passphrase)
    }
    pub fn public_identity(&self) -> PublicIdentity {
        PublicIdentity(self.0.public_key().clone())
    }

    /// SHA256 public-key fingerprint, including the algorithm prefix.
    pub fn fingerprint(&self) -> String {
        self.0.fingerprint(HashAlg::Sha256).to_string()
    }

    /// Create a client credential without granting the peer agent access.
    #[cfg(feature = "client")]
    pub fn client_auth(&self) -> crate::ClientAuth {
        crate::ClientAuth::public_key(self.0.clone())
    }
}

impl PublicIdentity {
    /// Read a single public key using the same strict parser as [`Self::parse`].
    pub fn read(path: impl AsRef<Path>) -> Result<Self> {
        load_public_key(path)
    }

    /// Parse OpenSSH public text, a binary SSH key or Base64 of the binary form.
    pub fn parse(data: &[u8]) -> Result<Self> {
        parse_public_key(data)
    }

    /// SSH public-key format name. The RSA wire format name does not
    /// authorize a corresponding SHA-1 signature.
    pub fn algorithm(&self) -> String {
        self.0.algorithm().as_str().to_owned()
    }

    pub fn to_openssh(&self) -> Result<String> {
        self.0
            .to_openssh()
            .map_err(|_| Error::Config("public key encoding"))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.0
            .to_bytes()
            .map_err(|_| Error::Config("public key encoding"))
    }

    pub fn fingerprint(&self) -> String {
        self.0.fingerprint(HashAlg::Sha256).to_string()
    }

    /// Pin this exact public identity as the expected SSH host.
    pub fn host_trust(&self) -> HostTrust {
        HostTrust::pinned(self.0.clone())
    }

    /// Authorize this key for precisely one username.
    #[cfg(feature = "server")]
    pub fn authorize(&self, username: impl Into<String>) -> crate::ServerAuth {
        crate::ServerAuth::authorized(username, self.0.clone())
    }
}

#[cfg(feature = "server")]
impl crate::server::ServerBuilder {
    /// Use a locally loaded host identity. The server keeps its own handle.
    pub fn host_key(self, identity: &KeyPair) -> Self {
        self.host_identity(identity.0.clone())
    }
}

#[cfg(feature = "server")]
impl crate::ServerAuth {
    /// Allow an additional identity in a server authorization policy.
    pub fn authorize_identity(
        self,
        username: impl Into<String>,
        identity: &PublicIdentity,
    ) -> Self {
        self.authorize(username, identity.0.clone())
    }
}

impl From<PublicIdentity> for HostTrust {
    fn from(identity: PublicIdentity) -> Self {
        Self::pinned(identity.0)
    }
}

#[cfg(feature = "client")]
impl From<KeyPair> for crate::ClientAuth {
    fn from(key: KeyPair) -> Self {
        Self::public_key(key.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_handles_round_trip_public_and_private_material() -> Result<()> {
        let key = KeyPair::generate_ed25519()?;
        let identity = key.public_identity();
        let pem = key.to_openssh(None)?;
        let folder = tempfile::tempdir()?;
        let private_path = folder.path().join("local-key");
        let public_path = folder.path().join("public-key");
        std::fs::write(&private_path, pem.as_bytes())?;
        std::fs::write(&public_path, identity.to_openssh()?)?;
        assert_eq!(key.fingerprint(), identity.fingerprint());
        assert_eq!(
            KeyPair::read(private_path, None)?.fingerprint(),
            key.fingerprint()
        );
        assert_eq!(
            KeyPair::parse(pem.as_bytes(), None)?.fingerprint(),
            key.fingerprint()
        );
        let read = PublicIdentity::read(public_path)?;
        assert_eq!(read.fingerprint(), identity.fingerprint());
        assert_eq!(
            PublicIdentity::parse(&read.to_bytes()?)?.fingerprint(),
            key.fingerprint()
        );
        read.host_trust().verify("local.test", 22, &identity.0)?;
        Ok(())
    }
}
