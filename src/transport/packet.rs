//! SSH binary packet framing. The packet counter and the AES invocation
//! counter have different lifetimes, especially when strict KEX is absent.

use bytes::{BufMut, Bytes, BytesMut};
use ring::{
    aead::{self, chacha20_poly1305_openssh as openssh},
    rand::{SecureRandom, SystemRandom},
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::Cipher;
use crate::{Error, Result};

pub(super) const MAX_PAYLOAD: usize = 256 * 1024;
const MAX_FRAME: usize = MAX_PAYLOAD + 1024;

// Userauth records can contain passwords, interactive answers or GSS
// tokens. Channel requests can carry X11 cookies and environment values.
fn sensitive(payload: &[u8]) -> bool {
    matches!(payload.first(), Some(50..=79 | 98))
}

/// A partially encrypted packet must not leave plaintext in a reusable
/// outbound buffer on an error. Previous, already committed frames survive.
struct PendingFrame<'a> {
    target: &'a mut BytesMut,
    start: usize,
    committed: bool,
}

impl Drop for PendingFrame<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.target[self.start..].zeroize();
            self.target.truncate(self.start);
        }
    }
}

/// On any decryption or parsing error clear the entire isolated frame.
/// Ordinary application payloads can still leave as zero-copy Bytes.
struct ReadFrame(BytesMut);

impl ReadFrame {
    fn wipe(&mut self) {
        self.0.as_mut().zeroize();
    }
}

impl Drop for ReadFrame {
    fn drop(&mut self) {
        self.wipe();
    }
}

enum Protection {
    Initial,
    Seal(openssh::SealingKey),
    Open(openssh::OpeningKey),
    Aes {
        key: Box<aead::LessSafeKey>,
        prefix: [u8; 4],
        invocation: u64,
    },
}

impl Protection {
    fn block_len(&self) -> usize {
        match self {
            Self::Aes { .. } => 16,
            _ => 8,
        }
    }
    fn tag_len(&self) -> usize {
        match self {
            Self::Initial => 0,
            _ => openssh::TAG_LEN,
        }
    }
    fn length_in_body(&self) -> usize {
        match self {
            Self::Initial => 4,
            _ => 0,
        }
    }
}

/// An inbound or outbound context. Created afresh after each NEWKEYS.
pub(super) struct Direction {
    protection: Protection,
    pub(super) seq: u32,
    pub(super) bytes: u64,
    packets: u32,
}

impl Direction {
    pub(super) fn initial() -> Self {
        Self {
            protection: Protection::Initial,
            seq: 0,
            bytes: 0,
            packets: 0,
        }
    }

    pub(super) fn install(&mut self, mut next: Self, strict: bool) {
        if !strict {
            next.seq = self.seq;
        }
        *self = next;
    }

    fn count(&mut self, n: usize) -> Result<()> {
        self.packets = self
            .packets
            .checked_add(1)
            .ok_or(Error::Limit("packets per key"))?;
        self.bytes = self
            .bytes
            .checked_add(n as u64)
            .ok_or(Error::Limit("bytes per key"))?;
        self.seq = self.seq.wrapping_add(1);
        Ok(())
    }

    pub(super) fn encode(&mut self, payload: &[u8], output: &mut BytesMut) -> Result<()> {
        if payload.is_empty() || payload.len() > MAX_PAYLOAD {
            return Err(Error::Limit("SSH payload length"));
        }
        let block = self.protection.block_len();
        let prefix = self.protection.length_in_body();
        let padding = 4 + (block - (prefix + 1 + payload.len() + 4) % block) % block;
        let len = 1 + payload.len() + padding;
        if len > MAX_FRAME {
            return Err(Error::Limit("SSH frame length"));
        }

        let mut pad = [0; 20];
        SystemRandom::new()
            .fill(&mut pad[..padding])
            .map_err(|_| Error::Crypto("packet padding"))?;
        output.reserve(4 + len + self.protection.tag_len());
        let start = output.len();
        let mut pending = PendingFrame {
            target: output,
            start,
            committed: false,
        };
        let output = &mut *pending.target;
        output.put_u32(len as u32);
        output.put_u8(padding as u8);
        output.extend_from_slice(payload);
        output.extend_from_slice(&pad[..padding]);
        match &mut self.protection {
            Protection::Initial => {}
            Protection::Seal(key) => {
                let mut tag = [0; 16];
                key.seal_in_place(self.seq, &mut output[start..], &mut tag);
                output.extend_from_slice(&tag);
            }
            Protection::Aes {
                key,
                prefix,
                invocation,
            } => {
                let (aad, body) = output[start..].split_at_mut(4);
                let tag = key
                    .seal_in_place_separate_tag(
                        nonce(prefix, invocation)?,
                        aead::Aad::from(aad),
                        body,
                    )
                    .map_err(|_| Error::Crypto("packet encryption"))?;
                output.extend_from_slice(tag.as_ref());
            }
            Protection::Open(_) => return Err(Error::Protocol("invalid packet direction")),
        }
        self.count(output.len() - start)?;
        pending.committed = true;
        Ok(())
    }

    /// A partial frame consumes no input and advances no counters. Only a
    /// complete authenticated packet can be handed to a higher layer.
    pub(super) fn decode(&mut self, input: &mut BytesMut) -> Result<Option<Bytes>> {
        let Some(header) = input.first_chunk::<4>() else {
            return Ok(None);
        };
        let header = match &self.protection {
            Protection::Open(key) => key.decrypt_packet_length(self.seq, *header),
            _ => *header,
        };
        let len = u32::from_be_bytes(header) as usize;
        if !(6..=MAX_FRAME).contains(&len)
            || !(len + self.protection.length_in_body()).is_multiple_of(self.protection.block_len())
        {
            return Err(Error::Protocol("invalid SSH frame length"));
        }
        let n = 4 + len + self.protection.tag_len();
        if input.len() < n {
            return Ok(None);
        }
        let mut frame = ReadFrame(input.split_to(n));
        let packet = &mut frame.0;
        match &mut self.protection {
            Protection::Initial => {}
            Protection::Aes {
                key,
                prefix,
                invocation,
            } => {
                let (aad, body) = packet.split_at_mut(4);
                key.open_in_place(nonce(prefix, invocation)?, aead::Aad::from(aad), body)
                    .map_err(|_| Error::Crypto("packet authentication"))?;
            }
            Protection::Open(key) => {
                let (content, tag) = packet.split_at_mut(4 + len);
                let tag: &[u8; 16] = (&*tag)
                    .try_into()
                    .map_err(|_| Error::Protocol("tag length"))?;
                key.open_in_place(self.seq, content, tag)
                    .map_err(|_| Error::Crypto("packet authentication"))?;
            }
            Protection::Seal(_) => return Err(Error::Protocol("invalid packet direction")),
        }
        let padding = usize::from(packet[4]);
        if padding < 4 || padding + 1 >= len {
            return Err(Error::Protocol("invalid SSH padding"));
        }
        self.count(n)?;
        let body = 5..4 + len - padding;
        if body.len() > MAX_PAYLOAD {
            return Err(Error::Limit("SSH payload length"));
        }
        // Passwords, keyboard-interactive responses and GSSAPI tokens
        // should never linger in a buffer shared with later packets.
        if sensitive(&packet[body.clone()]) {
            return Ok(Some(Bytes::from_owner(Zeroizing::new(
                packet[body].to_vec(),
            ))));
        }
        Ok(Some(std::mem::take(packet).freeze().slice(body)))
    }

    pub(super) fn derive(
        cipher: Cipher,
        client_to_server: bool,
        outgoing: bool,
        k: &[u8],
        hash: &[u8],
        session_id: &[u8],
    ) -> Result<Self> {
        // RFC 4253 section 7.2. The shared secret arrives with the SSH
        // field encoding prescribed for the selected exchange.
        let derive = |label: u8| {
            let mut state = Sha256::new();
            state.update(k);
            state.update(hash);
            state.update([label + u8::from(!client_to_server)]);
            state.update(session_id);
            Zeroizing::new(<[u8; 32]>::from(state.finalize()))
        };
        let material = derive(b'C');
        let protection = match cipher {
            Cipher::ChaCha20Poly1305 => {
                let mut key = Zeroizing::new([0; openssh::KEY_LEN]);
                key[..32].copy_from_slice(&*material);
                let mut second = Sha256::new()
                    .chain_update(k)
                    .chain_update(hash)
                    .chain_update(material.as_slice())
                    .finalize();
                key[32..].copy_from_slice(&second);
                second.as_mut_slice().zeroize();
                if outgoing {
                    Protection::Seal(openssh::SealingKey::new(&key))
                } else {
                    Protection::Open(openssh::OpeningKey::new(&key))
                }
            }
            Cipher::Aes128Gcm | Cipher::Aes256Gcm => {
                let iv = derive(b'A');
                let alg = if cipher == Cipher::Aes128Gcm {
                    &aead::AES_128_GCM
                } else {
                    &aead::AES_256_GCM
                };
                let key = aead::UnboundKey::new(alg, &material[..alg.key_len()])
                    .map_err(|_| Error::Crypto("AES key"))?;
                let mut prefix = [0; 4];
                let mut tail = [0; 8];
                prefix.copy_from_slice(&iv[..4]);
                tail.copy_from_slice(&iv[4..12]);
                Protection::Aes {
                    key: Box::new(aead::LessSafeKey::new(key)),
                    prefix,
                    invocation: u64::from_be_bytes(tail),
                }
            }
        };
        Ok(Self {
            protection,
            ..Self::initial()
        })
    }
}

fn nonce(prefix: &[u8; 4], invocation: &mut u64) -> Result<aead::Nonce> {
    let mut iv = [0u8; 12];
    iv[..4].copy_from_slice(prefix);
    iv[4..].copy_from_slice(&invocation.to_be_bytes());
    *invocation = invocation
        .checked_add(1)
        .ok_or(Error::Limit("AES invocation counter"))?;
    Ok(aead::Nonce::assume_unique_for_key(iv))
}

#[cfg(test)]
mod memory_tests {
    use super::*;

    #[test]
    fn uncommitted_frame_wipes_only_its_own_region() {
        let mut output = BytesMut::from(&b"prefix"[..]);
        let start = output.len();
        {
            let pending = PendingFrame {
                target: &mut output,
                start,
                committed: false,
            };
            pending.target.extend_from_slice(b"synthetic credential");
        }
        assert_eq!(output.as_ref(), b"prefix");
        // Inspect the wipe routine on a still-live slice. Never read a freed
        // allocation or a truncated buffer's uninitialized spare capacity.
        let mut frame = ReadFrame(BytesMut::from(&b"plain"[..]));
        frame.wipe();
        assert_eq!(frame.0.as_ref(), &[0; 5]);
    }

    #[test]
    fn authentication_and_requests_do_not_alias_reusable_input() -> Result<()> {
        for code in [50, 60, 61, 65, 66, 98] {
            let mut frame = BytesMut::new();
            let mut sender = Direction::initial();
            let mut receiver = Direction::initial();
            sender.encode(&[code, 31, 45], &mut frame)?;
            let original = frame.as_ptr_range();
            let payload = receiver
                .decode(&mut frame)?
                .ok_or(Error::Incomplete("test frame"))?;
            assert!(!original.contains(&payload.as_ptr()));
            assert_eq!(payload.as_ref(), &[code, 31, 45]);
        }
        Ok(())
    }
}
