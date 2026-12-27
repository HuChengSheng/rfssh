//! Explicit compatibility boundary for applications with existing RustCrypto
//! ssh-key objects. Conversions consume owned material or share an Arc.
//! Use the SSH wire and OpenSSH file methods on the identity types to bridge
//! different dependency versions. This module never re-exports a dependency.
use super::{KeyPair, KeyRef, OpenSshCertificate, PublicIdentity};
use ssh_key::{Certificate, PrivateKey, PublicKey};
use std::sync::Arc;

impl From<PrivateKey> for KeyPair {
    fn from(key: PrivateKey) -> Self {
        Self(Arc::new(key))
    }
}

impl From<Arc<PrivateKey>> for KeyPair {
    fn from(key: Arc<PrivateKey>) -> Self {
        Self(key)
    }
}

impl<'a> From<&'a PrivateKey> for KeyRef<'a> {
    fn from(key: &'a PrivateKey) -> Self {
        Self(key)
    }
}

impl<'a> From<&'a Arc<PrivateKey>> for KeyRef<'a> {
    fn from(key: &'a Arc<PrivateKey>) -> Self {
        Self(key)
    }
}

impl From<PublicKey> for PublicIdentity {
    fn from(key: PublicKey) -> Self {
        Self(key)
    }
}

impl From<&PublicKey> for PublicIdentity {
    fn from(key: &PublicKey) -> Self {
        Self(key.clone())
    }
}

impl From<Certificate> for OpenSshCertificate {
    fn from(cert: Certificate) -> Self {
        Self(Arc::new(cert))
    }
}

impl From<&Certificate> for OpenSshCertificate {
    fn from(cert: &Certificate) -> Self {
        Self::from(cert.clone())
    }
}
