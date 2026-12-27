//! Post-authentication OpenSSH host-key announcements and proofs.
//!
//! Servers send an announcement once and retain the returned service for
//! that connection's proof requests. Clients opt in by processing an
//! incoming global announcement. Successful proofs do not change the trust
//! store. The caller must recheck the destination, local policy, revocations
//! and any conflicting entries before accepting a candidate.

#[cfg(feature = "server")]
use std::sync::Arc;

use bytes::Bytes;
#[cfg(feature = "client")]
use signature::Verifier;
#[cfg(feature = "server")]
use ssh_key::PrivateKey;
use ssh_key::PublicKey;
#[cfg(feature = "client")]
use ssh_key::Signature;

#[cfg(feature = "server")]
use super::exchange::sign;
use super::{
    Policy,
    negotiation::{Fields, string},
    policy::CERT_SUFFIX,
};
use crate::{Connection, Error, GlobalRequest, Handle, Result, wire::MAX_REQUEST};

/// Global request with a sequence of plain public keys.
pub const ANNOUNCE: &str = "hostkeys-00@openssh.com";
/// Global request for session-bound proofs of possession.
pub const PROVE: &str = "hostkeys-prove-00@openssh.com";
const MAX_KEYS: usize = 16;

#[cfg(feature = "server")]
struct Candidate {
    blob: Vec<u8>,
    private: Arc<PrivateKey>,
    algorithm: String,
}

/// Server-side proof service for an already announced list of host keys.
/// It never signs data supplied directly by an application or peer.
#[cfg(feature = "server")]
pub struct HostKeys {
    connection: Handle,
    available: Vec<Candidate>,
}

#[cfg(feature = "server")]
impl HostKeys {
    /// Queue an announcement on an authenticated server connection. The
    /// selection must be complete, unique and permitted by the supplied policy.
    pub async fn announce(
        connection: &Connection,
        keys: Vec<impl Into<crate::identity::KeyPair>>,
        policy: &Policy,
    ) -> Result<Self> {
        if connection.principal().is_none() || connection.is_closed() {
            return Err(Error::Denied("server connection required"));
        }
        if keys.is_empty() || keys.len() > MAX_KEYS {
            return Err(Error::Limit("rotation key count"));
        }
        let mut available = Vec::<Candidate>::new();
        let mut packet = Vec::new();
        policy.validate()?;
        let allowed = policy.signatures();
        for private in keys {
            let private = private.into().into_inner();
            let public = private.public_key();
            if private.is_encrypted() || !permitted(public, &allowed) {
                return Err(Error::Config("rotation key unavailable or not allowed"));
            }
            let blob = public
                .to_bytes()
                .map_err(|_| Error::Config("rotation key format"))?;
            if available.iter().any(|k| k.blob == blob) {
                return Err(Error::Config("duplicate rotation key"));
            }
            if packet.len() + 4 + blob.len() > MAX_REQUEST {
                return Err(Error::Limit("host key announcement"));
            }
            string(&mut packet, &blob);
            let algorithm = if public.algorithm().is_rsa() {
                initial_rsa(connection).unwrap_or("rsa-sha2-512").to_owned()
            } else {
                public.algorithm().as_str().to_owned()
            };
            available.push(Candidate {
                blob,
                private,
                algorithm,
            });
        }
        if !connection.claim_hostkeys() {
            return Err(Error::Denied("host keys already announced"));
        }
        connection.global(ANNOUNCE, packet.into(), false).await?;
        Ok(Self {
            connection: connection.handle(),
            available,
        })
    }

    /// Answer one proof request on the same authenticated connection. Keys
    /// absent from the announcement and repeated requests for the same key
    /// within a message cause the entire request to be rejected.
    pub fn respond(&self, request: GlobalRequest) -> Result<()> {
        if request.name != PROVE
            || !request.wants_reply()
            || !request.belongs_to(&self.connection)
            || self.connection.is_closed()
        {
            request.reject()?;
            return Err(Error::Denied("invalid host key proof request"));
        }
        match self.proofs(&request.data) {
            Ok(payload) => request.accept(payload),
            Err(e) => {
                request.reject()?;
                Err(e)
            }
        }
    }

    fn proofs(&self, data: &[u8]) -> Result<Bytes> {
        let keys = list(data)?;
        // Validate every entry before using any of the private keys.
        let requested = keys
            .iter()
            .map(|blob| {
                self.available
                    .iter()
                    .find(|item| item.blob == *blob)
                    .ok_or(Error::Denied("host key was not announced"))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut answer = Vec::new();
        for candidate in requested {
            let message = transcript(self.connection.session_id(), &candidate.blob);
            let signature = sign(&candidate.private, &candidate.algorithm, &message)?;
            let encoded = Vec::<u8>::try_from(signature)
                .map_err(|_| Error::Crypto("encoding rotation signature"))?;
            if answer.len() + 4 + encoded.len() > MAX_REQUEST {
                return Err(Error::Limit("host key proofs"));
            }
            string(&mut answer, &encoded);
        }
        Ok(answer.into())
    }
}

/// Keys for which the peer proved possession on this session. No entry is
/// automatically trusted or persisted. Unsupported keys are omitted and an
/// omitted key must never be treated as an instruction to revoke a record.
#[cfg(feature = "client")]
pub struct VerifiedCandidates {
    keys: Vec<crate::identity::PublicIdentity>,
    session_id: Bytes,
}
#[cfg(feature = "client")]
impl VerifiedCandidates {
    /// Verified public keys in the order received.
    pub fn keys(&self) -> &[crate::identity::PublicIdentity] {
        &self.keys
    }
    /// Identifier of the authenticated connection that supplied the proof.
    pub fn session_id(&self) -> &[u8] {
        &self.session_id
    }
}

/// Validate the announcement, request a possession proof for every supported
/// key, and verify all signatures in order. A failure yields no candidates.
#[cfg(feature = "client")]
pub async fn verify_announcement(
    connection: &Connection,
    request: GlobalRequest,
    policy: &Policy,
) -> Result<VerifiedCandidates> {
    if request.name != ANNOUNCE
        || request.wants_reply()
        || !request.belongs_to(connection)
        || connection.principal().is_some()
        || connection.is_closed()
        || !connection.claim_hostkeys()
    {
        request.reject()?;
        return Err(Error::Denied("invalid host key announcement"));
    }
    policy.validate()?;
    let allowed = policy.signatures();
    let mut candidates = Vec::new();
    let mut ask = Vec::new();
    for blob in list(&request.data)? {
        // Unknown key types may be present on an OpenSSH server with a wider
        // algorithm policy. Only request keys we can verify locally.
        let Ok(public) = PublicKey::from_bytes(blob) else {
            continue;
        };
        if !permitted(&public, &allowed) {
            continue;
        }
        if public
            .to_bytes()
            .map_err(|_| Error::Protocol("host key encoding"))?
            != blob
        {
            return Err(Error::Protocol("noncanonical host key"));
        }
        string(&mut ask, blob);
        candidates.push((public, blob));
    }
    if candidates.is_empty() {
        return Err(Error::Denied("no permitted host keys"));
    }
    let reply = connection.global(PROVE, ask.into(), true).await?;
    let mut fields = Fields(&reply);
    let mut keys = Vec::new();
    for (public, blob) in candidates {
        let signature =
            Signature::try_from(fields.string()?).map_err(|_| Error::Protocol("host key proof"))?;
        let algorithm = signature.algorithm();
        if !allowed.contains(&algorithm.as_str())
            || (public.algorithm().is_rsa()
                && initial_rsa(connection).is_some_and(|expected| expected != algorithm.as_str()))
        {
            return Err(Error::Denied("host key proof signature policy"));
        }
        let message = transcript(connection.session_id(), blob);
        Verifier::verify(&public, &message, &signature)
            .map_err(|_| Error::Crypto("host key proof"))?;
        keys.push(public.into());
    }
    fields.done()?;
    Ok(VerifiedCandidates {
        keys,
        session_id: Bytes::copy_from_slice(connection.session_id()),
    })
}

fn permitted(public: &PublicKey, allowed: &[&str]) -> bool {
    if crate::identity::default_signature(public).is_err() {
        return false;
    }
    if public.algorithm().is_rsa() {
        allowed.contains(&"rsa-sha2-512")
    } else {
        allowed.contains(&public.algorithm().as_str())
    }
}

fn initial_rsa(handle: &Handle) -> Option<&str> {
    let initial = handle.initial_host_algorithm();
    let name = initial.strip_suffix(CERT_SUFFIX).unwrap_or(initial);
    matches!(name, "rsa-sha2-256" | "rsa-sha2-512").then_some(name)
}

fn list(input: &[u8]) -> Result<Vec<&[u8]>> {
    if input.is_empty() || input.len() > MAX_REQUEST {
        return Err(Error::Limit("host key list length"));
    }
    let mut fields = Fields(input);
    let mut seen = Vec::new();
    while !fields.0.is_empty() {
        if seen.len() == MAX_KEYS {
            return Err(Error::Limit("rotation key count"));
        }
        let blob = fields.string()?;
        if blob.is_empty() || seen.contains(&blob) {
            return Err(Error::Protocol("empty or duplicate host key"));
        }
        seen.push(blob);
    }
    Ok(seen)
}

fn transcript(id: &[u8], blob: &[u8]) -> Vec<u8> {
    let mut message = Vec::new();
    string(&mut message, PROVE.as_bytes());
    string(&mut message, id);
    string(&mut message, blob);
    message
}
