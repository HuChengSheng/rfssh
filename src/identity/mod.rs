//! Public identities, explicit trust policies and local key loading.
//! File and passphrase operations are synchronous. Run them at configuration
//! time or off the connection's async executor.

pub mod adapters;
#[cfg(feature = "key-formats")]
mod formats;
#[cfg(feature = "known-hosts")]
mod hosts;
mod keys;
mod secret;

pub use keys::{KeyPair, KeyRef, OpenSshCertificate, PrivateKeyPem, PublicIdentity};
pub use secret::SecretBytes;

use std::{fs::File, io::Read, path::Path, sync::Arc};

use ssh_encoding::base64::{Base64, Encoding};
#[cfg(feature = "cert")]
use ssh_key::Certificate;
use ssh_key::{Algorithm, Fingerprint, HashAlg, PrivateKey, PublicKey};
use zeroize::Zeroizing;

use crate::{Error, Result};

#[cfg(feature = "known-hosts")]
pub use hosts::KnownHosts;

const MAX_KEY_FILE: usize = 1024 * 1024;
const MAX_PUBLIC_BLOB: usize = 64 * 1024;

fn read_limited(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    // Never reallocate a partially read key file. Only the final allocation
    // would otherwise be covered by the zeroizing owner.
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::Limit("identity file"));
    }
    Ok(bytes)
}

/// The algorithm permitted for a *signature* is distinct from the SSH
/// algorithm label on a raw RSA public key.
pub(crate) fn allowed_signature(name: &str) -> bool {
    match name {
        "ssh-ed25519" => true,
        #[cfg(feature = "ecdsa")]
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => true,
        #[cfg(feature = "rsa")]
        "rsa-sha2-256" | "rsa-sha2-512" => true,
        _ => false,
    }
}

pub(crate) fn default_signature(key: &PublicKey) -> Result<String> {
    let algo = key.algorithm();
    let name = match algo {
        Algorithm::Rsa { .. } => {
            let rsa = key
                .key_data()
                .rsa()
                .ok_or(Error::Config("RSA public key"))?;
            if !(2048..=8192).contains(&rsa.key_size()) {
                return Err(Error::Config("unsupported RSA key size"));
            }
            "rsa-sha2-512"
        }
        _ => algo.as_str(),
    };
    if !allowed_signature(name) {
        return Err(Error::Config("unsupported key algorithm"));
    }
    Ok(name.to_owned())
}

#[cfg(any(feature = "client", feature = "server", feature = "cert"))]
pub(crate) fn accepts_algorithm(key: &PublicKey, name: &str) -> bool {
    allowed_signature(name)
        && default_signature(key).is_ok_and(|expected| {
            expected == name || (expected == "rsa-sha2-512" && name == "rsa-sha2-256")
        })
}

/// Read a single OpenSSH public key, an SSH binary key blob, or its Base64 encoding.
pub fn parse_public_key(data: &[u8]) -> Result<PublicIdentity> {
    if data.len() > MAX_PUBLIC_BLOB {
        return Err(Error::Limit("public key"));
    }
    let key = if data.first() == Some(&0) {
        PublicKey::from_bytes(data)
    } else {
        let line = std::str::from_utf8(data)
            .map_err(|_| Error::Config("public key encoding"))?
            .trim();
        if line.contains(['\n', '\r']) {
            return Err(Error::Config("expected one public key"));
        }
        if line.contains(char::is_whitespace) {
            PublicKey::from_openssh(line)
        } else {
            PublicKey::from_bytes(
                &Base64::decode_vec(line).map_err(|_| Error::Config("public key base64"))?,
            )
        }
    }
    .map_err(|_| Error::Config("invalid public key"))?;
    default_signature(&key)?;
    Ok(key.into())
}

pub fn load_public_key(path: impl AsRef<Path>) -> Result<PublicIdentity> {
    parse_public_key(&read_limited(path.as_ref(), MAX_PUBLIC_BLOB)?)
}

pub fn load_private_key(path: impl AsRef<Path>, passphrase: Option<&[u8]>) -> Result<KeyPair> {
    parse_private_key(&read_limited(path.as_ref(), MAX_KEY_FILE)?, passphrase)
}

/// Import one local key. Input and passphrase buffers remain caller-owned.
pub fn parse_private_key(data: &[u8], passphrase: Option<&[u8]>) -> Result<KeyPair> {
    if data.len() > MAX_KEY_FILE || passphrase.is_some_and(|s| s.len() > 4096) {
        return Err(Error::Limit("private key or passphrase"));
    }
    let data = data.trim_ascii();
    let key = if data.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
        let key = PrivateKey::from_openssh(data)
            .map_err(|_| Error::Config("invalid OpenSSH private key"))?;
        if key.is_encrypted() {
            #[cfg(not(feature = "key-encryption"))]
            return Err(Error::Config("enable key-encryption to import this key"));
            #[cfg(feature = "key-encryption")]
            {
                match key.kdf() {
                    ssh_key::Kdf::Bcrypt {
                        rounds: 1..=256,
                        salt,
                    } if salt.len() <= 64 => {}
                    _ => return Err(Error::Limit("OpenSSH key derivation parameters")),
                }
                key.decrypt(passphrase.ok_or(Error::Config("passphrase required"))?)
                    .map_err(|_| Error::Crypto("private key decryption failed"))?
            }
        } else {
            key
        }
    } else if data.starts_with(b"PuTTY-User-Key-File-") {
        #[cfg(feature = "ppk")]
        {
            parse_ppk(data, passphrase)?
        }
        #[cfg(not(feature = "ppk"))]
        return Err(Error::Config("enable ppk to import this key"));
    } else {
        #[cfg(feature = "key-formats")]
        {
            formats::import(data, passphrase)?
        }
        #[cfg(not(feature = "key-formats"))]
        return Err(Error::Config("unsupported private key format"));
    };
    default_signature(key.public_key())?;
    Ok(key.into())
}

/// Return SSH private-key PEM in a buffer that wipes itself when dropped.
pub fn encode_private_key<'a>(
    key: impl Into<KeyRef<'a>>,
    passphrase: Option<&[u8]>,
) -> Result<PrivateKeyPem> {
    let key = key.into().0;
    default_signature(key.public_key())?;
    if key.is_encrypted() {
        return Err(Error::Config("decrypt the private key before exporting"));
    }
    if let Some(password) = passphrase {
        if password.is_empty() || password.len() > 4096 {
            return Err(Error::Config("invalid passphrase length"));
        }
        #[cfg(not(feature = "key-encryption"))]
        return Err(Error::Config("enable key-encryption for encrypted export"));
        #[cfg(feature = "key-encryption")]
        return key
            .encrypt(&mut rand::rng(), password)
            .and_then(|encrypted| encrypted.to_openssh(ssh_key::LineEnding::LF))
            .map(PrivateKeyPem)
            .map_err(|_| Error::Crypto("private key encryption failed"));
    }
    key.to_openssh(ssh_key::LineEnding::LF)
        .map(PrivateKeyPem)
        .map_err(|_| Error::Crypto("private key export failed"))
}

#[cfg(feature = "key-formats")]
pub fn encode_pkcs8<'a>(
    key: impl Into<KeyRef<'a>>,
    passphrase: Option<&[u8]>,
) -> Result<PrivateKeyPem> {
    formats::encode_pkcs8(key.into().0, passphrase).map(PrivateKeyPem)
}

#[cfg(feature = "ppk")]
fn parse_ppk(data: &[u8], password: Option<&[u8]>) -> Result<PrivateKey> {
    let text = std::str::from_utf8(data).map_err(|_| Error::Config("invalid PPK encoding"))?;
    if !text.starts_with("PuTTY-User-Key-File-3: ") {
        return Err(Error::Config("only PuTTY PPK v3 is supported"));
    }
    // Bound the advertised Argon2 work *before* invoking the file decoder.
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let limit = match name.trim() {
            "Argon2-Memory" => 131_072,
            "Argon2-Passes" => 64,
            "Argon2-Parallelism" => 16,
            _ => continue,
        };
        if !value
            .trim()
            .parse::<u32>()
            .is_ok_and(|v| (1..=limit).contains(&v))
        {
            return Err(Error::Limit("PPK key derivation parameters"));
        }
    }
    let password = password
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| Error::Config("invalid PPK passphrase encoding"))?
        .map(str::to_owned);
    PrivateKey::from_ppk(text, password).map_err(|_| Error::Crypto("invalid PPK or passphrase"))
}

#[cfg(feature = "cert")]
pub fn load_certificate(path: impl AsRef<Path>) -> Result<OpenSshCertificate> {
    let bytes = read_limited(path.as_ref(), MAX_PUBLIC_BLOB)?;
    OpenSshCertificate::parse(&bytes)
}

#[cfg(feature = "cert")]
pub(crate) fn valid_certificate(
    cert: &Certificate,
    host: bool,
    principal: &str,
    ca: &PublicKey,
    now: u64,
) -> bool {
    use ssh_key::certificate::CertType;
    let role = if host { CertType::Host } else { CertType::User };
    cert.cert_type() == role
        && cert.signature_key() == ca.key_data()
        && default_signature(&PublicKey::new(cert.public_key().clone(), "")).is_ok()
        && accepts_algorithm(ca, cert.signature().algorithm().as_str())
        && cert.critical_options().is_empty()
        && cert.valid_principals().iter().any(|p| {
            if host {
                p.eq_ignore_ascii_case(principal)
            } else {
                p == principal
            }
        })
        && cert
            .validate_at(now, [&ca.fingerprint(HashAlg::Sha256)])
            .is_ok()
}

#[cfg(feature = "cert")]
pub(crate) fn now() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Config("certificate verification clock"))
}

/// Source used for one host identity decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrustSource {
    PinnedKey,
    PinnedFingerprint,
    KnownHosts,
    Authority,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostStatus {
    Unknown,
    Changed,
    Revoked,
    Trusted,
    UnsupportedKey,
    CertificateRequired,
    UntrustedIssuer,
    InvalidCertificate,
}

#[derive(Clone, Copy)]
pub enum PresentedIdentity<'a> {
    Key(&'a PublicIdentity),
    Certificate(&'a OpenSshCertificate),
}

/// Metadata only. The optional source path and destination can identify a
/// deployment and are intentionally excluded from Debug output.
#[derive(Clone)]
#[non_exhaustive]
pub struct TrustReport {
    pub host: String,
    pub port: u16,
    pub source: TrustSource,
    pub file: Option<Arc<Path>>,
    pub line: Option<usize>,
    pub fingerprint: String,
    pub certificate: bool,
    pub status: HostStatus,
}

impl std::fmt::Debug for TrustReport {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("TrustReport")
            .field("source", &self.source)
            .field("status", &self.status)
            .field("certificate", &self.certificate)
            .field("line", &self.line)
            .finish_non_exhaustive()
    }
}

type TrustObserver = dyn Fn(&TrustReport) + Send + Sync;

/// A mandatory host verification policy. The transport must first verify the
/// server's proof of key possession on this connection.
#[derive(Clone)]
pub struct HostTrust(Arc<Trust>, Option<Arc<TrustObserver>>);

enum Trust {
    Pinned(PublicKey),
    Fingerprint(Fingerprint),
    #[cfg(feature = "known-hosts")]
    Known(KnownHosts),
    #[cfg(feature = "cert")]
    Authority(PublicKey),
}

impl HostTrust {
    pub fn pinned(key: impl Into<PublicIdentity>) -> Self {
        Self(Arc::new(Trust::Pinned(key.into().0)), None)
    }

    pub fn fingerprint(value: &str) -> Result<Self> {
        let fp: Fingerprint = value
            .parse()
            .map_err(|_| Error::Config("invalid SSH fingerprint"))?;
        if !matches!(fp, Fingerprint::Sha256(_)) {
            return Err(Error::Config("expected SHA256 host fingerprint"));
        }
        Ok(Self(Arc::new(Trust::Fingerprint(fp)), None))
    }

    #[cfg(feature = "known-hosts")]
    pub fn known_hosts(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self::from(KnownHosts::open(path)?))
    }

    #[cfg(feature = "known-hosts")]
    pub fn known_hosts_text(text: &str) -> Result<Self> {
        Ok(Self::from(KnownHosts::parse(text)?))
    }

    #[cfg(feature = "cert")]
    pub fn authority(ca: impl Into<PublicIdentity>) -> Self {
        Self(Arc::new(Trust::Authority(ca.into().0)), None)
    }

    pub fn supports_certificates(&self) -> bool {
        match &*self.0 {
            #[cfg(feature = "cert")]
            Trust::Authority(_) => true,
            #[cfg(all(feature = "cert", feature = "known-hosts"))]
            Trust::Known(hosts) => hosts.has_authority(),
            _ => false,
        }
    }

    pub fn requires_certificate(&self) -> bool {
        #[cfg(feature = "cert")]
        {
            matches!(&*self.0, Trust::Authority(_))
        }
        #[cfg(not(feature = "cert"))]
        {
            false
        }
    }

    /// Observe the identity actually checked for each connection. The callback
    /// must not block. It has no authority to override a rejection.
    pub fn on_verification(
        mut self,
        callback: impl Fn(&TrustReport) + Send + Sync + 'static,
    ) -> Self {
        self.1 = Some(Arc::new(callback));
        self
    }

    /// Diagnose the configured trust decision without changing it or invoking
    /// observers. The caller must inspect the status. Use [`Self::verify`] or
    /// [`Self::verify_certificate`] for the actual login gate.
    pub fn diagnose(
        &self,
        host: &str,
        port: u16,
        identity: PresentedIdentity<'_>,
    ) -> Result<TrustReport> {
        validate_target(host, port)?;
        let (source, file) = match &*self.0 {
            Trust::Pinned(_) => (TrustSource::PinnedKey, None),
            Trust::Fingerprint(_) => (TrustSource::PinnedFingerprint, None),
            #[cfg(feature = "known-hosts")]
            Trust::Known(hosts) => (TrustSource::KnownHosts, hosts.path.clone()),
            #[cfg(feature = "cert")]
            Trust::Authority(_) => (TrustSource::Authority, None),
        };
        let (status, line, fingerprint) = match identity {
            PresentedIdentity::Key(key) => {
                let key = &key.0;
                let fingerprint = key.fingerprint(HashAlg::Sha256);
                let pinned = |same| {
                    if same {
                        HostStatus::Trusted
                    } else {
                        HostStatus::Changed
                    }
                };
                let (mut status, line) = match &*self.0 {
                    Trust::Pinned(expected) => {
                        (pinned(expected.key_data() == key.key_data()), None)
                    }
                    Trust::Fingerprint(fp) => (pinned(*fp == fingerprint), None),
                    #[cfg(feature = "known-hosts")]
                    Trust::Known(hosts) => hosts.locate(host, port, key),
                    #[cfg(feature = "cert")]
                    Trust::Authority(_) => (HostStatus::CertificateRequired, None),
                };
                if status != HostStatus::Revoked && default_signature(key).is_err() {
                    status = HostStatus::UnsupportedKey;
                }
                (status, line, fingerprint)
            }
            PresentedIdentity::Certificate(cert) => {
                let cert = cert.0.as_ref();
                let (status, line) = match &*self.0 {
                    #[cfg(feature = "cert")]
                    Trust::Authority(ca) if cert.signature_key() == ca.key_data() => {
                        let status = if valid_certificate(cert, true, host, ca, now()?) {
                            HostStatus::Trusted
                        } else {
                            HostStatus::InvalidCertificate
                        };
                        (status, None)
                    }
                    #[cfg(all(feature = "cert", feature = "known-hosts"))]
                    Trust::Known(hosts) => hosts.locate_certificate(host, port, cert, now()?),
                    _ => (HostStatus::UntrustedIssuer, None),
                };
                (status, line, cert.public_key().fingerprint(HashAlg::Sha256))
            }
        };
        Ok(TrustReport {
            host: host.to_owned(),
            port,
            source,
            file,
            line,
            fingerprint: fingerprint.to_string(),
            certificate: matches!(identity, PresentedIdentity::Certificate(_)),
            status,
        })
    }

    fn enforce(&self, report: TrustReport) -> Result<()> {
        if let Some(observer) = &self.1 {
            observer(&report);
        }
        match report.status {
            HostStatus::Trusted => Ok(()),
            HostStatus::UnsupportedKey => Err(Error::Config("unsupported host key")),
            _ => Err(Error::HostKey),
        }
    }

    pub fn verify(&self, host: &str, port: u16, key: impl Into<PublicIdentity>) -> Result<()> {
        self.enforce(self.diagnose(host, port, PresentedIdentity::Key(&key.into()))?)
    }

    pub fn verify_certificate(
        &self,
        host: &str,
        port: u16,
        cert: impl Into<OpenSshCertificate>,
    ) -> Result<()> {
        self.enforce(self.diagnose(host, port, PresentedIdentity::Certificate(&cert.into()))?)
    }
}

fn validate_target(host: &str, port: u16) -> Result<()> {
    if port == 0
        || host.is_empty()
        || host.len() > 255
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "[]*?!,|#@".contains(c))
    {
        return Err(Error::Config("invalid host or port"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
