use bytes::{BufMut, Bytes};
use ring::rand::{SecureRandom, SystemRandom};

use super::{Cipher, Policy};
use crate::{Error, Result};

pub(super) const KEXINIT: u8 = 20;
pub(super) const NEWKEYS: u8 = 21;
pub(super) const EXT_INFO: u8 = 7;
const STRICT_CLIENT: &str = "kex-strict-c-v00@openssh.com";
const STRICT_SERVER: &str = "kex-strict-s-v00@openssh.com";
pub(super) const NO_COMPRESSION: &str = "none";

/// Public negotiation result for the active key epoch. Direction always
/// follows the SSH roles, even when inspected by the server.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Negotiated {
    pub exchange: &'static str,
    pub host_algorithm: String,
    pub client_to_server: Cipher,
    pub server_to_client: Cipher,
    /// Whether strict key exchange was negotiated on the initial exchange.
    pub strict: bool,
}

pub(super) fn string(out: &mut Vec<u8>, input: &[u8]) {
    out.put_u32(input.len() as u32);
    out.extend_from_slice(input);
}

/// A view over one already bounded SSH packet.
pub(super) struct Fields<'a>(pub(super) &'a [u8]);

impl<'a> Fields<'a> {
    pub(super) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (value, rest) = self
            .0
            .split_at_checked(n)
            .ok_or(Error::Protocol("truncated SSH field"))?;
        self.0 = rest;
        Ok(value)
    }

    pub(super) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| Error::Protocol("missing number"))?,
        ))
    }

    pub(super) fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()?;
        self.take(n as usize)
    }

    pub(super) fn done(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Protocol("trailing SSH fields"))
        }
    }
}

fn name_list(input: &[u8]) -> Result<&str> {
    let list = std::str::from_utf8(input).map_err(|_| Error::Protocol("invalid SSH names"))?;
    if !list.is_empty()
        && list
            .split(',')
            .any(|s| s.is_empty() || s.len() > 64 || !s.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(Error::Protocol("invalid SSH name-list"));
    }
    Ok(list)
}

pub(super) fn make_offer(
    policy: &Policy,
    host_names: &[String],
    client: bool,
    initial: bool,
) -> Result<Bytes> {
    let mut buf = vec![KEXINIT; 17];
    SystemRandom::new()
        .fill(&mut buf[1..])
        .map_err(|_| Error::Crypto("KEX cookie"))?;
    let mut names = policy.kex.clone();
    if initial {
        names.extend(if client {
            ["ext-info-c", STRICT_CLIENT]
        } else {
            ["ext-info-s", STRICT_SERVER]
        });
    }
    string(&mut buf, names.join(",").as_bytes());
    string(&mut buf, host_names.join(",").as_bytes());
    let ciphers = policy
        .ciphers
        .iter()
        .map(|c| c.name())
        .collect::<Vec<_>>()
        .join(",");
    for _ in 0..2 {
        string(&mut buf, ciphers.as_bytes());
    }
    // Required name-lists for peers that check for a nonempty MAC proposal.
    // All selectable ciphers already include authentication.
    for _ in 0..2 {
        string(&mut buf, b"hmac-sha2-256");
    }
    for _ in 0..2 {
        string(&mut buf, NO_COMPRESSION.as_bytes());
    }
    buf.extend_from_slice(&[0; 13]); // empty language lists, no guess, reserved
    Ok(buf.into())
}

pub(super) struct Selection {
    pub(super) algorithms: Negotiated,
    pub(super) skip_guess: bool,
    pub(super) ext_info: bool,
}

fn first<'a, T: Copy>(
    local: &[T],
    peer: &str,
    client: bool,
    name: impl Fn(T) -> &'a str,
) -> Result<T> {
    let choice = if client {
        local
            .iter()
            .copied()
            .find(|&candidate| peer.split(',').any(|p| p == name(candidate)))
    } else {
        peer.split(',').find_map(|p| {
            local
                .iter()
                .copied()
                .find(|&candidate| p == name(candidate))
        })
    };
    choice.ok_or(Error::Protocol("no shared SSH algorithm"))
}

pub(super) fn negotiate(
    policy: &Policy,
    host_names: &[String],
    peer: &[u8],
    client: bool,
    strict: Option<bool>,
) -> Result<Selection> {
    let mut r = Fields(peer);
    r.take(17)?;
    let mut names = [""; 10];
    for name in &mut names {
        *name = name_list(r.string()?)?;
    }
    let guessed = r.take(1)?[0] != 0;
    r.u32()?;
    r.done()?;
    let exchange = first(&policy.kex, names[0], client, |s| s)?;
    let hosts = host_names.iter().map(String::as_str).collect::<Vec<_>>();
    let host = first(&hosts, names[1], client, |s| s)?;
    let cipher = |s| first(&policy.ciphers, s, client, Cipher::name);
    // RFC 4253 requires agreement on both compression lists, including rekeys.
    for list in &names[6..=7] {
        if !list.split(',').any(|name| name == NO_COMPRESSION) {
            return Err(Error::Protocol("no shared SSH compression method"));
        }
    }
    let has = |name: &str| names[0].split(',').any(|p| p == name);
    let ext_info = strict.is_none() && has(if client { "ext-info-s" } else { "ext-info-c" });
    let strict = strict.unwrap_or_else(|| has(if client { STRICT_SERVER } else { STRICT_CLIENT }));
    // Both peers must select the first mutual algorithms in client order.
    // Apply local policy to that result, including on every rekey.
    let client_to_server = cipher(names[2])?;
    let server_to_client = cipher(names[3])?;
    if !strict
        && (policy.strict_kex.required_for(client_to_server)
            || policy.strict_kex.required_for(server_to_client))
    {
        return Err(Error::Protocol("strict KEX required"));
    }
    let wrong_guess =
        names[0].split(',').next() != Some(exchange) || names[1].split(',').next() != Some(host);
    Ok(Selection {
        algorithms: Negotiated {
            exchange,
            host_algorithm: host.to_owned(),
            client_to_server,
            server_to_client,
            strict,
        },
        skip_guess: guessed && wrong_guess,
        ext_info,
    })
}

pub(super) fn extensions(policy: &Policy) -> Vec<u8> {
    let mut buf = vec![EXT_INFO];
    buf.put_u32(1);
    string(&mut buf, b"server-sig-algs");
    string(&mut buf, policy.signatures().join(",").as_bytes());
    buf
}

pub(super) fn parse_extensions(payload: &[u8], client: bool) -> Result<Option<String>> {
    let mut r = Fields(payload);
    let count = r.u32()?;
    if count > 128 {
        return Err(Error::Limit("extension count"));
    }
    let mut names = Vec::new();
    let mut signatures = None;
    for _ in 0..count {
        let name = name_list(r.string()?)?;
        if name.is_empty() || name.contains(',') || names.contains(&name) {
            return Err(Error::Protocol("invalid extension name"));
        }
        names.push(name);
        let value = r.string()?;
        if name == "server-sig-algs" && client {
            signatures = Some(name_list(value)?.to_owned());
        }
    }
    r.done()?;
    Ok(signatures)
}
