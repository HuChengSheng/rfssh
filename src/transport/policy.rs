use std::{sync::Arc, time::Duration};

use ssh_key::{Certificate, PrivateKey};

use crate::{Error, Result};

pub(super) const CURVE: &str = "curve25519-sha256";
pub(super) const ALIAS: &str = "curve25519-sha256@libssh.org";
pub(super) const HYBRID: &str = "mlkem768x25519-sha256";
pub(super) const CERT_SUFFIX: &str = "-cert-v01@openssh.com";

/// Authenticated encryption algorithms accepted for SSH transport packets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Cipher {
    /// OpenSSH's SSH-specific two-key construction.
    ChaCha20Poly1305,
    /// AES-GCM with a 256 bit key.
    Aes256Gcm,
    /// AES-GCM with a 128 bit key.
    Aes128Gcm,
}

impl Cipher {
    /// Algorithm identifier sent in KEXINIT.
    pub fn name(self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20-poly1305@openssh.com",
            Self::Aes256Gcm => "aes256-gcm@openssh.com",
            Self::Aes128Gcm => "aes128-gcm@openssh.com",
        }
    }
}

/// When to require the SSH strict key exchange extension.
///
/// All modes advertise the extension and use it when negotiated. Rekeys
/// inherit the initial outcome and recheck the selected ciphers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum StrictKex {
    /// Accept any configured cipher without the extension. Limit this
    /// exception to peers that need it, as it can lose Terrapin protection.
    Compatible,
    /// Require the extension for ChaCha20-Poly1305 in either direction.
    /// Without the extension both directions must negotiate AES-GCM.
    #[default]
    Modern,
    /// Require the extension on every connection.
    Strict,
}

impl StrictKex {
    pub(super) fn required_for(self, cipher: Cipher) -> bool {
        match self {
            Self::Compatible => false,
            Self::Modern => match cipher {
                Cipher::ChaCha20Poly1305 => true,
                Cipher::Aes256Gcm | Cipher::Aes128Gcm => false,
            },
            Self::Strict => true,
        }
    }
}

/// SSH negotiation policy. Enabling optional signing features
/// during compilation does not authorize their use on a connection.
#[derive(Clone)]
pub struct Policy {
    pub(super) id: String,
    pub(super) kex: Vec<&'static str>,
    pub(super) ciphers: Vec<Cipher>,
    pub(super) strict_kex: StrictKex,
    pub(super) read: u64,
    pub(super) write: u64,
    pub(super) age: Duration,
    pub(super) certificate: Option<Arc<Certificate>>,
    pub(super) accept_cert: Option<bool>,
    rsa: bool,
    ecdsa: bool,
}

/// A validated, immutable description of the configured transport choices.
///
/// This is the local policy before filtering by the actual server identity
/// or negotiating with a peer. It contains no keys, certificates, software
/// banners or authentication data. See [`super::Negotiated`] for the actual
/// algorithms selected on a connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectivePolicy {
    exchanges: Vec<&'static str>,
    ciphers: Vec<Cipher>,
    signatures: Vec<&'static str>,
    strict_kex: StrictKex,
    host_certificates: Option<bool>,
    presents_certificate: bool,
    rekey: (u64, u64, Duration),
}

impl EffectivePolicy {
    /// Exchange names, excluding extension indicators.
    pub fn exchanges(&self) -> &[&'static str] {
        &self.exchanges
    }
    /// AEAD preference order before directional negotiation.
    pub fn ciphers(&self) -> &[Cipher] {
        &self.ciphers
    }
    /// Local signature algorithms, including the variants allowed for RSA.
    pub fn signatures(&self) -> &[&'static str] {
        &self.signatures
    }
    /// SSH transport compression is always disabled in both directions.
    pub fn compression(&self) -> &[&'static str] {
        &[super::negotiation::NO_COMPRESSION]
    }
    /// The configured strict KEX policy before peer negotiation.
    pub fn strict_kex(&self) -> StrictKex {
        self.strict_kex
    }
    /// Whether strict KEX is required unconditionally. For cipher-specific
    /// requirements inspect [`Self::strict_kex`].
    pub fn strict_required(&self) -> bool {
        self.strict_kex == StrictKex::Strict
    }
    /// Whether the client offers certificate host algorithms.
    pub fn accepts_host_certificates(&self) -> bool {
        self.host_certificates.is_some()
    }
    /// Whether a plain host key is excluded.
    pub fn requires_host_certificate(&self) -> bool {
        self.host_certificates == Some(true)
    }
    /// Whether a host certificate is configured for server use.
    pub fn presents_host_certificate(&self) -> bool {
        self.presents_certificate
    }
    /// Inbound bytes, outbound bytes and age for automatic rekeying.
    pub fn rekey_limits(&self) -> (u64, u64, Duration) {
        self.rekey
    }
}

fn valid_list<T: PartialEq>(items: &[T]) -> bool {
    !items.is_empty()
        && !items
            .iter()
            .enumerate()
            .any(|(i, c)| items[..i].contains(c))
}

fn valid_limits(read: u64, write: u64, age: Duration) -> bool {
    (1..=1 << 30).contains(&read)
        && (1..=1 << 30).contains(&write)
        && !age.is_zero()
        && age <= Duration::from_secs(3600)
}

impl Default for Policy {
    fn default() -> Self {
        Self::modern()
    }
}

impl Policy {
    /// Prefer hybrid exchange when available. Only Ed25519 signatures are
    /// enabled initially. All advertised transport ciphers are AEADs.
    /// The default strict key exchange policy is [`StrictKex::Modern`].
    pub fn modern() -> Self {
        Self {
            id: concat!("SSH-2.0-rfssh_", env!("CARGO_PKG_VERSION")).into(),
            kex: vec![
                #[cfg(feature = "hybrid")]
                HYBRID,
                CURVE,
            ],
            ciphers: vec![
                Cipher::ChaCha20Poly1305,
                Cipher::Aes256Gcm,
                Cipher::Aes128Gcm,
            ],
            strict_kex: StrictKex::Modern,
            read: 1 << 30,
            write: 1 << 30,
            age: Duration::from_secs(3600),
            certificate: None,
            accept_cert: None,
            rsa: false,
            ecdsa: false,
        }
    }

    /// Require ML-KEM-768 with X25519, disallowing classical fallback.
    pub fn require_hybrid() -> Result<Self> {
        if !cfg!(feature = "hybrid") {
            return Err(Error::Config("hybrid support unavailable"));
        }
        Ok(Self {
            kex: vec![HYBRID],
            ..Self::modern()
        })
    }

    /// Limit the exchange to Curve25519 for interoperability with a specific
    /// peer. The libssh spelling is offered only when explicitly requested.
    #[must_use]
    pub fn curve25519_only(mut self, allow_libssh_alias: bool) -> Self {
        self.kex = vec![CURVE];
        if allow_libssh_alias {
            self.kex.push(ALIAS);
        }
        self
    }

    /// Select the cipher preference order. Empty and duplicate lists fail.
    pub fn ciphers(mut self, choices: &[Cipher]) -> Result<Self> {
        if !valid_list(choices) {
            return Err(Error::Config("invalid cipher list"));
        }
        self.ciphers = choices.to_vec();
        Ok(self)
    }

    /// Set the software identifier and optional printable ASCII comment.
    pub fn identification(mut self, software: &str, comment: Option<&str>) -> Result<Self> {
        if software.is_empty()
            || software.bytes().any(|b| !b.is_ascii_graphic() || b == b'-')
            || comment.is_some_and(|c| c.is_empty() || !c.bytes().all(|b| (32..=126).contains(&b)))
            || software
                .len()
                .saturating_add(comment.map_or(0, |s| s.len().saturating_add(1)))
                > 245
        {
            return Err(Error::Config("invalid SSH identification"));
        }
        self.id = format!("SSH-2.0-{software}");
        if let Some(comment) = comment {
            self.id.push(' ');
            self.id.push_str(comment);
        }
        Ok(self)
    }

    /// Set the strict key exchange policy. A mismatch fails the exchange
    /// without retrying or changing the negotiated algorithm order.
    #[must_use]
    pub fn strict_kex(mut self, mode: StrictKex) -> Self {
        self.strict_kex = mode;
        self
    }

    /// Select [`StrictKex::Strict`] when true, or restore the default
    /// [`StrictKex::Modern`] when false. Compatibility requires explicit opt-in.
    #[must_use]
    pub fn strict_required(self, required: bool) -> Self {
        self.strict_kex(if required {
            StrictKex::Strict
        } else {
            StrictKex::Modern
        })
    }

    /// Allow RSA SHA-2 signatures. SHA-1 signatures remain disabled.
    #[must_use]
    pub fn with_rsa(mut self, enabled: bool) -> Self {
        self.rsa = enabled;
        self
    }

    /// Allow ECDSA signatures on P-256, P-384 and P-521.
    #[must_use]
    pub fn with_ecdsa(mut self, enabled: bool) -> Self {
        self.ecdsa = enabled;
        self
    }

    /// Rekey on reaching either directional byte threshold or the time limit.
    pub fn rekey_limits(mut self, read: u64, write: u64, age: Duration) -> Result<Self> {
        if !valid_limits(read, write, age) {
            return Err(Error::Config("invalid rekey limits"));
        }
        self.read = read;
        self.write = write;
        self.age = age;
        Ok(self)
    }

    /// Present this host certificate alongside its corresponding private key.
    #[must_use]
    pub fn with_host_certificate(
        mut self,
        certificate: impl Into<crate::identity::OpenSshCertificate>,
    ) -> Self {
        self.certificate = Some(certificate.into().0);
        self
    }

    /// Advertise support for server certificates. If required, a plain host
    /// key is never offered. The application must check the CA and principals.
    #[must_use]
    pub fn accept_host_certificates(mut self, required: bool) -> Self {
        self.accept_cert = Some(required);
        self
    }

    /// The offered key exchange algorithms, excluding protocol indicators.
    pub fn exchanges(&self) -> &[&'static str] {
        &self.kex
    }

    /// Allowed signatures in preference order.
    pub fn signatures(&self) -> Vec<&'static str> {
        let mut names = vec!["ssh-ed25519"];
        if self.rsa && cfg!(feature = "rsa") {
            names.extend(["rsa-sha2-512", "rsa-sha2-256"]);
        }
        if self.ecdsa && cfg!(feature = "ecdsa") {
            names.extend([
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
            ]);
        }
        names
    }

    /// Check the complete policy without performing I/O. A requested facility
    /// that was not compiled into this build fails instead of being removed.
    pub fn validate(&self) -> Result<()> {
        if !valid_list(&self.kex) || !valid_list(&self.ciphers) {
            return Err(Error::Config("empty or duplicate transport choices"));
        }
        for name in &self.kex {
            match *name {
                CURVE | ALIAS => {}
                HYBRID if cfg!(feature = "hybrid") => {}
                HYBRID => return Err(Error::Config("hybrid support unavailable")),
                _ => return Err(Error::Config("unsupported key exchange")),
            }
        }
        if self.rsa && !cfg!(feature = "rsa") {
            return Err(Error::Config("RSA SHA-2 support unavailable"));
        }
        if self.ecdsa && !cfg!(feature = "ecdsa") {
            return Err(Error::Config("ECDSA support unavailable"));
        }
        if !cfg!(feature = "cert") && (self.certificate.is_some() || self.accept_cert.is_some()) {
            return Err(Error::Config("host certificate support unavailable"));
        }
        if let Some(cert) = &self.certificate {
            if !cert.cert_type().is_host() {
                return Err(Error::Config("expected a host certificate"));
            }
            let public = ssh_key::PublicKey::new(cert.public_key().clone(), "");
            let algorithm = crate::identity::default_signature(&public)?;
            let allowed = self.signatures();
            if !allowed.contains(&algorithm.as_str())
                || !allowed.contains(&cert.signature().algorithm().as_str())
            {
                return Err(Error::Config("host certificate signature not permitted"));
            }
        }
        if !valid_limits(self.read, self.write, self.age) {
            return Err(Error::Config("invalid rekey limits"));
        }
        Ok(())
    }

    /// Check the server policy and its actual host key together, including
    /// certificate pairing. The private key must already be unlocked.
    pub fn validate_host<'a>(&self, key: impl Into<crate::identity::KeyRef<'a>>) -> Result<()> {
        self.validate()?;
        self.host_names(Some(key.into().0)).map(|_| ())
    }

    /// Return a validated copy containing only algorithm and limit metadata.
    pub fn effective(&self) -> Result<EffectivePolicy> {
        self.validate()?;
        Ok(EffectivePolicy {
            exchanges: self.kex.clone(),
            ciphers: self.ciphers.clone(),
            signatures: self.signatures(),
            strict_kex: self.strict_kex,
            host_certificates: self.accept_cert,
            presents_certificate: self.certificate.is_some(),
            rekey: (self.read, self.write, self.age),
        })
    }

    pub(super) fn host_names(&self, key: Option<&PrivateKey>) -> Result<Vec<String>> {
        if let Some(cert) = self.certificate.as_ref()
            && (!cert.cert_type().is_host()
                || key.is_none_or(|k| k.public_key().key_data() != cert.public_key()))
        {
            return Err(Error::Config("host certificate does not match signing key"));
        }
        let mut sigs = self.signatures();
        if let Some(key) = key {
            if key.is_encrypted() {
                return Err(Error::Config("encrypted host key"));
            }
            crate::identity::default_signature(key.public_key())?;
            sigs.retain(|name| {
                key.algorithm().as_str() == *name
                    || key.algorithm().is_rsa() && name.starts_with("rsa-sha2-")
            });
        }
        if sigs.is_empty() {
            return Err(Error::Config("host signature not permitted"));
        }
        let mut names = Vec::new();
        if self.certificate.is_some() || key.is_none() && self.accept_cert.is_some() {
            names.extend(sigs.iter().map(|s| format!("{s}{CERT_SUFFIX}")));
        }
        if key.is_some() || self.accept_cert != Some(true) {
            names.extend(sigs.into_iter().map(str::to_owned));
        }
        Ok(names)
    }
}
