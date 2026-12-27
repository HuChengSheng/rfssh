//! Local SSH agent protocol ([RFC 9987](https://www.rfc-editor.org/rfc/rfc9987.html)).
//!
//! A client serializes requests on one agent stream. Cancelling an exchange
//! leaves that client unusable because replies have no request ID. Reconnect
//! before retrying. A refusal is a complete reply and permits another request.
//! No endpoint, environment variable or private key is read implicitly.

use crate::identity::{OpenSshCertificate, PublicIdentity};
use crate::{Error, Result};
use signature::Verifier;
use ssh_key::{Certificate, PublicKey, Signature};
use std::collections::BTreeMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

#[cfg(feature = "agent-admin")]
mod admin;
#[cfg(feature = "agent-admin")]
pub use admin::Admin;
#[cfg(feature = "agent-server")]
mod server;
#[cfg(feature = "agent-server")]
pub use server::{Approval, DenyConfirmation, Server, Store};

#[cfg(feature = "agent-forward")]
mod forward;
mod platform;

const MAX_FRAME: usize = 256 * 1024;
const MAX_IDENTITIES: usize = 1024;
const BIND: &str = "session-bind@openssh.com";
const FORMAT: &str = "invalid agent message";
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const LIST: u8 = 11;
const IDENTITIES: u8 = 12;
const SIGN: u8 = 13;
const SIGNATURE: u8 = 14;
const EXTENSION: u8 = 27;
const EXTENSION_FAILURE: u8 = 28;
const EXTENSION_RESPONSE: u8 = 29;

/// Vendor extensions are local opt-ins. A successful query never enables
/// names, and the built-in query/bind operations cannot be replaced.
fn register<T>(
    map: &mut BTreeMap<String, (usize, T)>,
    name: &str,
    limit: usize,
    value: T,
) -> Result<()> {
    let Some((method, domain)) = name.split_once('@') else {
        return Err(Error::Config("agent extension must be domain-qualified"));
    };
    if method.is_empty()
        || domain.is_empty()
        || name.len() > 128
        || name == BIND
        || !method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Error::Config("invalid or reserved agent extension"));
    }
    if map.len() >= 32 || limit > 16 * 1024 {
        return Err(Error::Limit("agent extension registration"));
    }
    if map.contains_key(name) {
        return Err(Error::Config("duplicate agent extension"));
    }
    map.insert(name.to_owned(), (limit, value));
    Ok(())
}

/// Only supported constraints can be expressed. Unsupported wire constraints
/// cause rejection of the entire add operation.
#[cfg(any(feature = "agent-admin", feature = "agent-server"))]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Constraints {
    pub lifetime: Option<std::num::NonZeroU32>,
    pub confirm: bool,
}

#[cfg(any(feature = "agent-admin", feature = "agent-server"))]
fn supported(key: &ssh_key::PrivateKey) -> Result<()> {
    match key.algorithm().as_str() {
        "ssh-ed25519" => Ok(()),
        "ssh-rsa" if cfg!(feature = "rsa") => Ok(()),
        alg if cfg!(feature = "ecdsa") && alg.starts_with("ecdsa-sha2-") => Ok(()),
        _ => Err(Error::Denied("unsupported agent key")),
    }
}

/// Wire representation is preserved for certificate identities.
#[derive(Clone)]
pub struct Identity {
    key: PublicIdentity,
    certificate: Option<OpenSshCertificate>,
    blob: Vec<u8>,
    comment: String,
}

impl Identity {
    /// Parse a public key blob or OpenSSH user certificate.
    pub fn from_blob(blob: &[u8], comment: impl Into<String>) -> Result<Self> {
        let (key, certificate) = parse_key(blob, false)?;
        Ok(Self {
            key: key.into(),
            certificate: certificate.map(|cert| (*cert).into()),
            blob: blob.to_vec(),
            comment: comment.into(),
        })
    }

    pub fn public_key(&self) -> &PublicIdentity {
        &self.key
    }
    pub fn certificate(&self) -> Option<&OpenSshCertificate> {
        self.certificate.as_ref()
    }
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }
    pub fn comment(&self) -> &str {
        &self.comment
    }
    /// Fingerprint of the underlying public key. A certificate can share
    /// this fingerprint with a bare identity. Select its role explicitly.
    pub fn fingerprint(&self) -> String {
        self.key.fingerprint()
    }

    fn flags(&self, algorithm: &str) -> Result<u32> {
        match (self.key.0.algorithm().as_str(), algorithm) {
            ("ssh-rsa", "rsa-sha2-256") if cfg!(feature = "rsa") => Ok(2),
            ("ssh-rsa", "rsa-sha2-512") if cfg!(feature = "rsa") => Ok(4),
            ("ssh-ed25519", "ssh-ed25519") => Ok(0),
            (alg, name)
                if cfg!(feature = "ecdsa") && alg == name && name.starts_with("ecdsa-sha2-") =>
            {
                Ok(0)
            }
            _ => Err(Error::Denied("agent signature algorithm")),
        }
    }
}

fn parse_key(blob: &[u8], host: bool) -> Result<(PublicKey, Option<Box<Certificate>>)> {
    if blob.len() > MAX_FRAME {
        return Err(Error::Limit("agent identity"));
    }
    let algorithm = Fields(blob).text()?;
    if algorithm.ends_with("-cert-v01@openssh.com") {
        let cert = Certificate::from_bytes(blob)
            .map_err(|_| Error::Protocol("invalid agent certificate"))?;
        if cert.cert_type().is_host() != host {
            return Err(Error::Denied("agent certificate role"));
        }
        Ok((cert.public_key().clone().into(), Some(Box::new(cert))))
    } else {
        Ok((
            PublicKey::from_bytes(blob).map_err(|_| Error::Protocol("invalid agent key"))?,
            None,
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Authentication,
    Forwarding,
}

/// Evidence from an already trusted initial SSH key exchange.
/// Signature verification here does not replace host trust verification.
#[derive(Clone)]
pub struct SessionBinding {
    host_key: Vec<u8>,
    session_id: Vec<u8>,
    signature: Vec<u8>,
    purpose: Purpose,
}

impl SessionBinding {
    pub fn new(
        host_key: &[u8],
        session_id: &[u8],
        signature: &[u8],
        purpose: Purpose,
    ) -> Result<Self> {
        if session_id.is_empty() || session_id.len() > 64 || signature.len() > MAX_FRAME {
            return Err(Error::Protocol("agent binding size"));
        }
        let (key, _) = parse_key(host_key, true)?;
        let proof =
            Signature::try_from(signature).map_err(|_| Error::Crypto("agent binding signature"))?;
        Verifier::verify(&key, session_id, &proof)
            .map_err(|_| Error::Crypto("agent binding signature"))?;
        Ok(Self {
            host_key: host_key.to_vec(),
            session_id: session_id.to_vec(),
            signature: signature.to_vec(),
            purpose,
        })
    }
    pub fn host_key(&self) -> &[u8] {
        &self.host_key
    }
    pub fn session_id(&self) -> &[u8] {
        &self.session_id
    }
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }
}

/// A signing-only connection. Use a separate, explicitly constructed
/// management connection when the agent-admin feature is enabled.
pub struct Client<S> {
    io: S,
    busy: bool,
    extensions: BTreeMap<String, (usize, ())>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    pub fn new(stream: S) -> Self {
        Self {
            io: stream,
            busy: false,
            extensions: BTreeMap::new(),
        }
    }

    /// Allow the named keyless extension with a symmetric request/reply byte cap.
    pub fn allow_extension(&mut self, name: &str, limit: usize) -> Result<()> {
        register(&mut self.extensions, name, limit, ())
    }

    /// Call an explicitly enabled vendor extension. Its data is opaque.
    pub async fn call_extension(&mut self, name: &str, data: &[u8]) -> Result<Vec<u8>> {
        let &(limit, ()) = self
            .extensions
            .get(name)
            .ok_or(Error::Denied("agent extension disabled"))?;
        if data.len() > limit {
            return Err(Error::Limit("agent extension request"));
        }
        let mut msg = Zeroizing::new(Vec::with_capacity(5 + name.len() + data.len()));
        msg.push(EXTENSION);
        string(&mut msg, name.as_bytes())?;
        msg.extend_from_slice(data);
        let reply = self.exchange(&msg).await?;
        if reply.as_slice() == [SUCCESS] {
            return Ok(Vec::new());
        }
        let mut fields = Fields(&reply);
        fields.expect(EXTENSION_RESPONSE)?;
        if fields.text()? != name {
            return Err(Error::Protocol("unexpected agent extension response"));
        }
        if fields.0.len() > limit {
            return Err(Error::Limit("agent extension response"));
        }
        Ok(fields.0.to_vec())
    }

    async fn exchange(&mut self, msg: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if self.busy {
            return Err(Error::Closed);
        }
        self.busy = true;
        send(&mut self.io, msg).await?;
        let reply = receive(&mut self.io).await?.ok_or(Error::Closed)?;
        self.busy = false;
        match reply.as_slice() {
            [FAILURE] => Err(Error::Denied("agent refused request")),
            [EXTENSION_FAILURE] => Err(Error::Denied("agent refused extension")),
            _ => Ok(reply),
        }
    }

    pub async fn identities(&mut self) -> Result<Vec<Identity>> {
        let response = self.exchange(&[LIST]).await?;
        let mut fields = Fields(&response);
        fields.expect(IDENTITIES)?;
        let count = fields.number()? as usize;
        if count > MAX_IDENTITIES {
            return Err(Error::Limit("agent identities"));
        }
        let mut identities = Vec::with_capacity(count);
        for _ in 0..count {
            let blob = fields.string()?;
            let comment = fields.text()?;
            // Ignore algorithms which the host's key library cannot use.
            if let Ok(identity) = Identity::from_blob(blob, comment) {
                identities.push(identity);
            }
        }
        fields.end()?;
        Ok(identities)
    }

    pub async fn select(
        &mut self,
        fingerprint: impl std::fmt::Display,
        certificate: bool,
    ) -> Result<Identity> {
        let fingerprint = fingerprint.to_string();
        let mut found = self.identities().await?.into_iter().filter(|key| {
            key.certificate.is_some() == certificate && key.fingerprint() == fingerprint
        });
        let identity = found
            .next()
            .ok_or(Error::Denied("agent identity not found"))?;
        if found.next().is_some() {
            return Err(Error::Denied("ambiguous agent identity"));
        }
        Ok(identity)
    }

    /// Returns the complete SSH signature blob without an outer length field.
    pub async fn sign(
        &mut self,
        identity: &Identity,
        algorithm: &str,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let flags = identity.flags(algorithm)?;
        let overhead = 13 + identity.blob().len();
        if data.len() > MAX_FRAME.saturating_sub(overhead) || overhead > MAX_FRAME {
            return Err(Error::Limit("agent signing payload"));
        }
        let mut msg = Zeroizing::new(Vec::with_capacity(overhead + data.len()));
        msg.push(SIGN);
        string(&mut msg, identity.blob())?;
        string(&mut msg, data)?;
        msg.extend(flags.to_be_bytes());
        let response = self.exchange(&msg).await?;
        let mut fields = Fields(&response);
        fields.expect(SIGNATURE)?;
        let value = fields.string()?;
        fields.end()?;
        let signature =
            Signature::try_from(value).map_err(|_| Error::Protocol("agent signature format"))?;
        if signature.algorithm().as_str() != algorithm {
            return Err(Error::Denied("unexpected agent signature algorithm"));
        }
        Verifier::verify(&identity.key.0, data, &signature)
            .map_err(|_| Error::Crypto("agent signature"))?;
        Ok(value.to_vec())
    }

    /// A refused binding closes this client's authority to sign. No silent fallback.
    pub async fn bind(&mut self, binding: &SessionBinding) -> Result<()> {
        let mut msg = vec![EXTENSION];
        string(&mut msg, BIND.as_bytes())?;
        string(&mut msg, &binding.host_key)?;
        string(&mut msg, &binding.session_id)?;
        string(&mut msg, &binding.signature)?;
        msg.push(u8::from(binding.purpose == Purpose::Forwarding));
        let result = self.exchange(&msg).await;
        self.busy = true;
        if result?.as_slice() != [SUCCESS] {
            return Err(Error::Protocol(FORMAT));
        }
        self.busy = false;
        Ok(())
    }

    pub async fn extensions(&mut self) -> Result<Vec<String>> {
        let mut msg = vec![EXTENSION];
        string(&mut msg, b"query")?;
        let reply = self.exchange(&msg).await?;
        let mut fields = Fields(&reply);
        fields.expect(EXTENSION_RESPONSE)?;
        if fields.text()? != "query" {
            return Err(Error::Protocol(FORMAT));
        }
        let mut names = Vec::new();
        while !fields.0.is_empty() {
            if names.len() >= 256 {
                return Err(Error::Limit("agent extensions"));
            }
            names.push(fields.text()?.to_owned());
        }
        Ok(names)
    }

    pub fn into_signer(self, identity: Identity) -> AgentSigner<S> {
        AgentSigner {
            client: tokio::sync::Mutex::new(self),
            identity,
        }
    }

    /// Carry the selected key and its certificate into user authentication.
    /// Call bind first if the agent requires session binding.
    #[cfg(feature = "client")]
    pub fn into_auth(self, identity: Identity) -> Result<crate::auth::ClientAuth>
    where
        S: Send + 'static,
    {
        let public = identity.public_key().clone();
        let cert = identity.certificate().cloned();
        let auth = crate::auth::ClientAuth::external(
            public,
            std::sync::Arc::new(self.into_signer(identity)),
        );
        if let Some(cert) = cert {
            #[cfg(feature = "cert")]
            return auth.with_certificate(cert);
            #[cfg(not(feature = "cert"))]
            {
                let _ = cert;
                return Err(Error::Config("enable cert for agent certificates"));
            }
        }
        Ok(auth)
    }
}

/// Adapts one selected identity to SSH public-key authentication.
pub struct AgentSigner<S> {
    client: tokio::sync::Mutex<Client<S>>,
    identity: Identity,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> crate::auth::Signer for AgentSigner<S> {
    fn sign<'a>(
        &'a self,
        algorithm: &'a str,
        message: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move {
            self.client
                .lock()
                .await
                .sign(&self.identity, algorithm, message)
                .await
        })
    }
}

async fn send<S: AsyncWrite + Unpin>(io: &mut S, msg: &[u8]) -> Result<()> {
    if msg.is_empty() || msg.len() > MAX_FRAME {
        return Err(Error::Limit("agent frame"));
    }
    io.write_u32(msg.len() as u32).await?;
    io.write_all(msg).await?;
    io.flush().await?;
    Ok(())
}

async fn receive<S: AsyncRead + Unpin>(io: &mut S) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut size = [0; 4];
    let Some((first, rest)) = size.split_first_mut() else {
        return Err(Error::Protocol(FORMAT));
    };
    if io.read(std::slice::from_mut(first)).await? == 0 {
        return Ok(None);
    }
    io.read_exact(rest).await?;
    let len = u32::from_be_bytes(size) as usize;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err(Error::Limit("agent frame"));
    }
    let mut data = Zeroizing::new(vec![0; len]);
    io.read_exact(&mut data).await?;
    Ok(Some(data))
}

fn string(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    if value.len() > MAX_FRAME.saturating_sub(out.len() + 4) {
        return Err(Error::Limit("agent string"));
    }
    out.extend((value.len() as u32).to_be_bytes());
    out.extend(value);
    Ok(())
}

struct Fields<'a>(&'a [u8]);
impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (value, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(Error::Protocol(FORMAT))?;
        self.0 = rest;
        Ok(value)
    }
    fn byte(&mut self) -> Result<u8> {
        let (&byte, rest) = self.0.split_first().ok_or(Error::Protocol(FORMAT))?;
        self.0 = rest;
        Ok(byte)
    }
    fn expect(&mut self, expected: u8) -> Result<()> {
        if self.byte()? != expected {
            return Err(Error::Protocol(FORMAT));
        }
        Ok(())
    }
    fn number(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| Error::Protocol(FORMAT))?,
        ))
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let size = self.number()? as usize;
        self.take(size)
    }
    fn text(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.string()?).map_err(|_| Error::Protocol(FORMAT))
    }
    fn end(&self) -> Result<()> {
        if !self.0.is_empty() {
            return Err(Error::Protocol(FORMAT));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
