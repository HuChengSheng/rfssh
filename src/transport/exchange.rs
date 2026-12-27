//! Role-specific packets for RFC 8731 and the ML-KEM-768/X25519 method in
//! RFC 10042. Ephemeral private keys are consumed once, before NEWKEYS.

use std::sync::Arc;

use bytes::{BufMut, Bytes};
use ring::{agreement, rand::SystemRandom};
use sha2::{Digest, Sha256};
use signature::{Signer, Verifier};
use ssh_key::{Certificate, PrivateKey, PublicKey, Signature};
use zeroize::{Zeroize, Zeroizing};

use super::{
    negotiation::{Fields, Negotiated, Selection, string},
    packet::Direction,
    policy::{CERT_SUFFIX, HYBRID},
};
use crate::{Error, Result};

const INIT: u8 = 30;
const REPLY: u8 = 31;

pub(super) struct Epoch {
    pub(super) initial_host_blob: Bytes,
    pub(super) initial_signature: Bytes,
    pub(super) host: crate::identity::PublicIdentity,
    pub(super) certificate: Option<crate::identity::OpenSshCertificate>,
    pub(super) algorithms: Negotiated,
    pub(super) session_id: [u8; 32],
}

pub(super) struct Ready {
    pub(super) epoch: Epoch,
    pub(super) incoming: Direction,
    pub(super) outgoing: Direction,
    pub(super) reply: Option<Vec<u8>>,
}

pub(super) struct Exchange {
    transcript: Sha256,
    algorithms: Negotiated,
    client_key: Option<ClientKey>,
}

struct ClientKey {
    curve: agreement::EphemeralPrivateKey,
    #[cfg(feature = "hybrid")]
    kem: Option<Box<ml_kem::DecapsulationKey768>>,
    public: Vec<u8>,
}

fn x25519(out: &mut Vec<u8>) -> Result<agreement::EphemeralPrivateKey> {
    let key = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
        .map_err(|_| Error::Crypto("X25519 generation"))?;
    let public = key
        .compute_public_key()
        .map_err(|_| Error::Crypto("X25519 public key"))?;
    out.extend_from_slice(public.as_ref());
    Ok(key)
}

impl ClientKey {
    fn new(hybrid: bool) -> Result<Self> {
        let mut public = Vec::new();
        #[cfg(feature = "hybrid")]
        let kem = if hybrid {
            use ml_kem::{Kem, KeyExport, MlKem768};
            let (secret, identity) = MlKem768::generate_keypair_from_rng(&mut rand::rng());
            public.extend_from_slice(&identity.to_bytes());
            Some(Box::new(secret))
        } else {
            None
        };
        #[cfg(not(feature = "hybrid"))]
        if hybrid {
            return Err(Error::Config("hybrid support unavailable"));
        }
        let curve = x25519(&mut public)?;
        Ok(Self {
            curve,
            #[cfg(feature = "hybrid")]
            kem,
            public,
        })
    }

    fn receive(self, s_reply: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        #[cfg(feature = "hybrid")]
        if let Some(kem) = self.kem {
            use ml_kem::Decapsulate;
            if s_reply.len() != 1088 + 32 {
                return Err(Error::Protocol("invalid hybrid reply length"));
            }
            let (ciphertext, peer) = s_reply.split_at(1088);
            let mut pq = kem
                .decapsulate_slice(ciphertext)
                .map_err(|_| Error::Crypto("ML-KEM ciphertext"))?;
            let result = agree(self.curve, peer, Some(&pq));
            pq.as_mut_slice().zeroize();
            return Ok((self.public, result?));
        }
        Ok((self.public, agree(self.curve, s_reply, None)?))
    }
}

fn server_reply(c_init: &[u8], hybrid: bool) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let mut reply = Vec::new();
    if hybrid {
        #[cfg(feature = "hybrid")]
        {
            use ml_kem::{Encapsulate, EncapsulationKey768};
            if c_init.len() != 1184 + 32 {
                return Err(Error::Protocol("invalid hybrid init length"));
            }
            let (pk, peer) = c_init.split_at(1184);
            let key = EncapsulationKey768::new(
                pk.try_into()
                    .map_err(|_| Error::Crypto("ML-KEM key size"))?,
            )
            .map_err(|_| Error::Crypto("ML-KEM public key"))?;
            let (ct, mut pq) = key.encapsulate_with_rng(&mut rand::rng());
            reply.extend_from_slice(&ct);
            // Wipe the KEM output on curve initialization errors as well as
            // agreement errors. Do not return early before this cleanup.
            let result = x25519(&mut reply).and_then(|curve| agree(curve, peer, Some(&pq)));
            pq.as_mut_slice().zeroize();
            return Ok((reply, result?));
        }
        #[cfg(not(feature = "hybrid"))]
        return Err(Error::Config("hybrid support unavailable"));
    }
    let curve = x25519(&mut reply)?;
    Ok((reply, agree(curve, c_init, None)?))
}

fn agree(
    curve: agreement::EphemeralPrivateKey,
    peer: &[u8],
    pq: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>> {
    let public = agreement::UnparsedPublicKey::new(&agreement::X25519, peer);
    agreement::agree_ephemeral(curve, &public, |secret| {
        let mut value = Zeroizing::new(Vec::with_capacity(37));
        if let Some(pq) = pq {
            // RFC 10042 uses a string, without signed integer conversion.
            let mut hash = Sha256::new()
                .chain_update(pq)
                .chain_update(secret)
                .finalize();
            string(&mut value, &hash);
            hash.as_mut_slice().zeroize();
        } else {
            // RFC 8731 reinterprets the X25519 output in network byte order
            // and encodes a positive SSH mpint.
            let start = secret.iter().position(|b| *b != 0).unwrap_or(secret.len());
            let magnitude = &secret[start..];
            let leading_zero = magnitude.first().is_some_and(|b| *b >= 0x80);
            value.put_u32(magnitude.len() as u32 + u32::from(leading_zero));
            if leading_zero {
                value.push(0);
            }
            value.extend_from_slice(magnitude);
        }
        value
    })
    .map_err(|_| Error::Crypto("X25519 agreement"))
}

fn hash_field(hash: &mut Sha256, field: &[u8]) {
    hash.update((field.len() as u32).to_be_bytes());
    hash.update(field);
}

impl Exchange {
    pub(super) fn strict(&self) -> bool {
        self.algorithms.strict
    }

    pub(super) fn start(
        selection: Selection,
        client: bool,
        versions: [&[u8]; 2],
        offers: [&[u8]; 2],
    ) -> Result<(Self, Option<Vec<u8>>)> {
        let mut transcript = Sha256::new();
        for field in versions.into_iter().chain(offers) {
            hash_field(&mut transcript, field);
        }
        let algorithms = selection.algorithms;
        let client_key = if client {
            Some(ClientKey::new(algorithms.exchange == HYBRID)?)
        } else {
            None
        };
        let init = client_key.as_ref().map(|key| {
            let mut packet = vec![INIT];
            string(&mut packet, &key.public);
            packet
        });
        Ok((
            Self {
                transcript,
                algorithms,
                client_key,
            },
            init,
        ))
    }

    pub(super) fn finish(
        mut self,
        payload: Bytes,
        previous: Option<&Epoch>,
        key: Option<&PrivateKey>,
        cert: Option<&Arc<Certificate>>,
    ) -> Result<Ready> {
        let mut fields = Fields(&payload);
        let message = fields.take(1)?[0];
        let client = self.client_key.is_some();
        let certificate_name = self.algorithms.host_algorithm.strip_suffix(CERT_SUFFIX);
        let algorithm = certificate_name.unwrap_or(&self.algorithms.host_algorithm);
        let (host, certificate, blob, init, reply, shared, proof) = if let Some(local) =
            self.client_key
        {
            if message != REPLY {
                return Err(Error::Protocol("expected SSH key exchange reply"));
            }
            let blob = fields.string()?;
            let peer = fields.string()?;
            let raw = fields.string()?;
            let signature =
                Signature::try_from(raw).map_err(|_| Error::Protocol("invalid KEX signature"))?;
            fields.done()?;
            let (host, certificate) = if certificate_name.is_some() {
                let cert = Certificate::from_bytes(blob)
                    .map_err(|_| Error::Protocol("invalid host certificate"))?;
                if !cert.cert_type().is_host() {
                    return Err(Error::HostKey);
                }
                (
                    PublicKey::new(cert.public_key().clone(), ""),
                    Some(Arc::new(cert)),
                )
            } else {
                (
                    PublicKey::from_bytes(blob).map_err(|_| Error::Protocol("invalid host key"))?,
                    None,
                )
            };
            crate::identity::default_signature(&host).map_err(|_| Error::HostKey)?;
            let (init, shared) = local.receive(peer)?;
            (
                host,
                certificate,
                blob.to_vec(),
                init,
                peer.to_vec(),
                shared,
                Some((signature, raw)),
            )
        } else {
            if message != INIT {
                return Err(Error::Protocol("expected SSH key exchange init"));
            }
            let init = fields.string()?;
            fields.done()?;
            let (reply, shared) = server_reply(init, self.algorithms.exchange == HYBRID)?;
            let host = key
                .ok_or(Error::Config("missing host key"))?
                .public_key()
                .clone();
            let certificate = certificate_name.and(cert).cloned();
            let blob = match &certificate {
                Some(c) => c.to_bytes(),
                None => host.to_bytes(),
            }
            .map_err(|_| Error::Crypto("encoding host key"))?;
            (host, certificate, blob, init.to_vec(), reply, shared, None)
        };
        for field in [&blob, &init, &reply] {
            hash_field(&mut self.transcript, field);
        }
        self.transcript.update(&*shared);
        let hash: [u8; 32] = self.transcript.finalize().into();
        let (reply, signature) = if let Some((signature, raw)) = proof {
            if signature.algorithm().as_str() != algorithm
                || Verifier::verify(&host, &hash, &signature).is_err()
            {
                return Err(Error::Crypto("invalid host key proof"));
            }
            (None, Bytes::copy_from_slice(raw))
        } else {
            let signature = sign(
                key.ok_or(Error::Config("missing host key"))?,
                algorithm,
                &hash,
            )?;
            let mut packet = vec![REPLY];
            string(&mut packet, &blob);
            string(&mut packet, &reply);
            let raw = Vec::<u8>::try_from(signature)
                .map_err(|_| Error::Crypto("encoding host signature"))?;
            string(&mut packet, &raw);
            (Some(packet), Bytes::from(raw))
        };
        if previous.is_some_and(|old| {
            old.host.0.key_data() != host.key_data()
                || old.certificate.as_ref().map(|cert| &cert.0) != certificate.as_ref()
        }) {
            return Err(Error::HostKey);
        }
        let session_id = previous.map_or(hash, |old| old.session_id);
        let derive = |ctos: bool| {
            let cipher = if ctos {
                self.algorithms.client_to_server
            } else {
                self.algorithms.server_to_client
            };
            Direction::derive(cipher, ctos, client == ctos, &shared, &hash, &session_id)
        };
        let incoming = derive(!client)?;
        let outgoing = derive(client)?;
        Ok(Ready {
            epoch: Epoch {
                initial_host_blob: previous
                    .map_or_else(|| Bytes::from(blob), |old| old.initial_host_blob.clone()),
                initial_signature: previous.map_or(signature, |old| old.initial_signature.clone()),
                host: host.into(),
                certificate: certificate.map(crate::identity::OpenSshCertificate),
                algorithms: self.algorithms,
                session_id,
            },
            incoming,
            outgoing,
            reply,
        })
    }
}

pub(super) fn sign(host: &PrivateKey, algorithm: &str, hash: &[u8]) -> Result<Signature> {
    #[cfg(feature = "rsa")]
    let result = if let ssh_key::private::KeypairData::Rsa(key) = host.key_data()
        && algorithm == "rsa-sha2-256"
    {
        (key, Some(ssh_key::HashAlg::Sha256)).try_sign(hash)
    } else {
        host.try_sign(hash)
    };
    #[cfg(not(feature = "rsa"))]
    let result = host.try_sign(hash);
    let signature: Signature = result.map_err(|_| Error::Crypto("host signature"))?;
    if signature.algorithm().as_str() != algorithm {
        return Err(Error::Crypto("signature algorithm mismatch"));
    }
    Ok(signature)
}
