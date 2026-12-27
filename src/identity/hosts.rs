use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::Path,
    sync::Arc,
};

use ring::hmac;
use ssh_key::{
    PublicKey,
    known_hosts::{Entry, HostPatterns, Marker},
};

use super::{HostStatus, HostTrust, PublicIdentity, Trust, default_signature, validate_target};
use crate::{Error, Result};

const MAX_FILE: usize = 8 * 1024 * 1024;

/// An immutable snapshot. Reopen the file to pick up administrator changes.
#[derive(Clone)]
pub struct KnownHosts {
    entries: Arc<[(usize, Entry)]>,
    pub(super) path: Option<Arc<Path>>,
}

impl KnownHosts {
    pub fn parse(text: &str) -> Result<Self> {
        Self::parse_at(text, None)
    }

    fn parse_at(text: &str, path: Option<&Path>) -> Result<Self> {
        if text.len() > MAX_FILE {
            return Err(Error::Limit("known_hosts file"));
        }
        let mut entries = Vec::new();
        for (number, line) in text.lines().map(str::trim).enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.len() > 64 * 1024 || entries.len() >= 65536 {
                return Err(Error::Limit("known_hosts entries"));
            }
            let entry: Entry = line
                .parse()
                .map_err(|_| Error::Config("malformed known_hosts entry"))?;
            let valid = match entry.host_patterns() {
                HostPatterns::Patterns(patterns) => {
                    !patterns.is_empty()
                        && patterns.iter().all(|p| {
                            let body = p.strip_prefix('!').unwrap_or(p);
                            !body.is_empty() && !body.starts_with('|') && body.len() <= 512
                        })
                }
                HostPatterns::HashedName { salt, .. } => salt.len() == 20,
            };
            if !valid {
                return Err(Error::Config("invalid known_hosts pattern"));
            }
            entries.push((number + 1, entry));
        }
        Ok(Self {
            entries: entries.into(),
            path: path.map(Arc::from),
        })
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let bytes = super::read_limited(path.as_ref(), MAX_FILE)?;
        Self::parse_at(
            std::str::from_utf8(&bytes).map_err(|_| Error::Config("known_hosts encoding"))?,
            Some(path.as_ref()),
        )
    }

    pub fn open_default() -> Result<Self> {
        let home = std::env::home_dir().ok_or(Error::Config("home directory unavailable"))?;
        Self::open(home.join(".ssh").join("known_hosts"))
    }

    pub fn keys_for(&self, host: &str, port: u16) -> Result<Vec<PublicIdentity>> {
        validate_target(host, port)?;
        let name = target(host, port);
        let mut revoked = std::collections::HashSet::new();
        let mut keys = Vec::new();
        for (_, entry) in self.matching(&name) {
            match entry.marker() {
                Some(Marker::Revoked) => {
                    revoked.insert(entry.public_key().fingerprint(ssh_key::HashAlg::Sha256));
                }
                None => keys.push(entry.public_key().clone()),
                _ => {}
            }
        }
        if !revoked.is_empty() {
            keys.retain(|key| !revoked.contains(&key.fingerprint(ssh_key::HashAlg::Sha256)));
        }
        Ok(keys.into_iter().map(PublicIdentity::from).collect())
    }

    pub fn check(
        &self,
        host: &str,
        port: u16,
        key: impl Into<PublicIdentity>,
    ) -> Result<HostStatus> {
        validate_target(host, port)?;
        Ok(self.locate(host, port, &key.into().0).0)
    }

    fn matching<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a (usize, Entry)> {
        self.entries
            .iter()
            .filter(move |(_, e)| matches_host(e.host_patterns(), name))
    }

    pub(super) fn locate(
        &self,
        host: &str,
        port: u16,
        key: &PublicKey,
    ) -> (HostStatus, Option<usize>) {
        let name = target(host, port);
        let mut result = (HostStatus::Unknown, None);
        for (line, entry) in self.matching(&name) {
            let same = entry.public_key().key_data() == key.key_data();
            match entry.marker() {
                Some(Marker::Revoked) if same => return (HostStatus::Revoked, Some(*line)),
                None if same => result = (HostStatus::Trusted, Some(*line)),
                None if result.0 != HostStatus::Trusted => {
                    result = (HostStatus::Changed, Some(*line))
                }
                Some(Marker::CertAuthority) if result.0 == HostStatus::Unknown => {
                    result = (HostStatus::CertificateRequired, Some(*line))
                }
                _ => {}
            }
        }
        result
    }

    #[cfg(feature = "cert")]
    pub(super) fn has_authority(&self) -> bool {
        self.entries
            .iter()
            .any(|(_, e)| e.marker() == Some(&Marker::CertAuthority))
    }

    #[cfg(feature = "cert")]
    pub(super) fn locate_certificate(
        &self,
        host: &str,
        port: u16,
        cert: &ssh_key::Certificate,
        now: u64,
    ) -> (HostStatus, Option<usize>) {
        let name = target(host, port);
        let mut issuer = None;
        let mut unmatched = None;
        for (line, entry) in self.matching(&name) {
            let key = entry.public_key().key_data();
            match entry.marker() {
                Some(Marker::Revoked)
                    if key == cert.signature_key() || key == cert.public_key() =>
                {
                    return (HostStatus::Revoked, Some(*line));
                }
                Some(Marker::CertAuthority) if key == cert.signature_key() => {
                    issuer = Some((*line, entry.public_key()))
                }
                Some(Marker::CertAuthority) | None => unmatched = Some(*line),
                _ => {}
            }
        }
        match issuer {
            Some((line, ca)) if super::valid_certificate(cert, true, host, ca, now) => {
                (HostStatus::Trusted, Some(line))
            }
            Some((line, _)) => (HostStatus::InvalidCertificate, Some(line)),
            None if unmatched.is_some() => (HostStatus::UntrustedIssuer, unmatched),
            None => (HostStatus::Unknown, None),
        }
    }

    /// Append a manually approved first-seen key. Refuse rotation and revocation.
    /// A file lock and second lookup serialize cooperating writers. An existing
    /// entry is never rewritten. The parent directory must already be trusted.
    pub fn append_approved(
        path: impl AsRef<Path>,
        host: &str,
        port: u16,
        key: impl Into<PublicIdentity>,
    ) -> Result<Self> {
        validate_target(host, port)?;
        let key = &key.into().0;
        default_signature(key)?;
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let path = path.as_ref();
        let mut file: File = opts.open(path)?;
        file.lock()?;
        let mut text = String::new();
        (&mut file)
            .take(MAX_FILE as u64 + 1)
            .read_to_string(&mut text)?;
        let current = Self::parse_at(&text, Some(path))?;
        match current.check(host, port, key)? {
            HostStatus::Trusted => return Ok(current),
            HostStatus::Unknown => {}
            _ => return Err(Error::HostKey),
        }
        let name = target(host, port);
        // An untrusted public-key comment must not introduce extra records.
        let clean = PublicKey::new(key.key_data().clone(), "")
            .to_openssh()
            .map_err(|_| Error::Config("known_hosts public key"))?;
        let start = text.len();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&format!("{name} {clean}\n"));
        let updated = Self::parse_at(&text, Some(path))?;
        file.write_all(&text.as_bytes()[start..])?;
        file.sync_data()?;
        Ok(updated)
    }
}

impl From<KnownHosts> for HostTrust {
    fn from(hosts: KnownHosts) -> Self {
        Self(Arc::new(Trust::Known(hosts)), None)
    }
}

fn target(host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    if port == 22 {
        host
    } else {
        format!("[{host}]:{port}")
    }
}

fn matches_host(patterns: &HostPatterns, name: &str) -> bool {
    match patterns {
        HostPatterns::HashedName { salt, hash } => {
            // OpenSSH |1| host labels only, never SSH signature negotiation.
            let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
            hmac::verify(&key, name.as_bytes(), hash).is_ok()
        }
        HostPatterns::Patterns(patterns) => {
            let mut matched = false;
            for pattern in patterns {
                if let Some(exclusion) = pattern.strip_prefix('!') {
                    if glob(exclusion.as_bytes(), name.as_bytes()) {
                        return false;
                    }
                } else {
                    matched |= glob(pattern.as_bytes(), name.as_bytes());
                }
            }
            matched
        }
    }
}

// Whole-label wildcard matching with bounded inputs and no recursion.
fn glob(pattern: &[u8], value: &[u8]) -> bool {
    let (mut p, mut v) = (0, 0);
    let mut retry = None;
    while let Some(byte) = value.get(v) {
        match pattern.get(p) {
            Some(b'*') => {
                p += 1;
                retry = Some((p, v));
            }
            Some(c) if *c == b'?' || c.eq_ignore_ascii_case(byte) => {
                p += 1;
                v += 1;
            }
            _ => {
                let Some((after_star, consumed)) = retry else {
                    return false;
                };
                p = after_star;
                v = consumed + 1;
                retry = Some((p, v));
            }
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}
