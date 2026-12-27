//! Bounded views of authentication payloads. Never re-encode a received
//! public-key request to verify it: the peer signed the exact wire prefix.
use crate::{Error, Result, transport::Transport};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

pub(super) const SERVICE_REQUEST: u8 = 5;
pub(super) const SERVICE_ACCEPT: u8 = 6;
pub(super) const USERAUTH: &[u8] = b"ssh-userauth";
pub(super) const CONNECTION: &[u8] = b"ssh-connection";
pub(super) const REQUEST: u8 = 50;
pub(super) const FAILURE: u8 = 51;
pub(super) const SUCCESS: u8 = 52;
pub(super) const BANNER: u8 = 53;
pub(super) const METHOD_REPLY: u8 = 60;
#[cfg(any(feature = "interactive", feature = "password"))]
pub(super) const MAX_SECRET: usize = 4096;
pub(super) const MAX_BLOB: usize = 64 * 1024;
pub(super) const MAX_BANNER: usize = 16 * 1024;
pub(super) const CERT_SUFFIX: &str = "-cert-v01@openssh.com";
const MAX_PAYLOAD: usize = 128 * 1024;

pub(super) fn valid_user(user: &str) -> bool {
    !user.is_empty() && user.len() <= 256 && !user.chars().any(char::is_control)
}

pub(super) fn binary(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_BLOB || out.len() + 4 + bytes.len() > MAX_PAYLOAD {
        return Err(Error::Limit("authentication payload"));
    }
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn service(kind: u8) -> Result<Vec<u8>> {
    let mut msg = vec![kind];
    binary(&mut msg, USERAUTH)?;
    Ok(msg)
}

#[cfg(feature = "client")]
pub(super) fn request(user: &str, method: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut msg = Zeroizing::new(vec![REQUEST]);
    binary(&mut msg, user.as_bytes())?;
    binary(&mut msg, CONNECTION)?;
    binary(&mut msg, method.as_bytes())?;
    Ok(msg)
}

pub(super) fn transcript(session_id: &[u8], payload: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if session_id.is_empty() || session_id.len() > 128 {
        return Err(Error::Protocol("missing or invalid session id"));
    }
    let mut msg = Zeroizing::new(Vec::with_capacity(4 + session_id.len() + payload.len()));
    binary(&mut msg, session_id)?;
    msg.extend_from_slice(payload);
    Ok(msg)
}

pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl<'a> Reader<'a> {
    pub(super) fn byte(&mut self) -> Result<u8> {
        let (value, rest) = self
            .0
            .split_first()
            .ok_or(Error::Protocol("short authentication message"))?;
        self.0 = rest;
        Ok(*value)
    }

    pub(super) fn number(&mut self) -> Result<u32> {
        let (value, rest) = self
            .0
            .split_first_chunk::<4>()
            .ok_or(Error::Protocol("missing authentication length"))?;
        self.0 = rest;
        Ok(u32::from_be_bytes(*value))
    }

    pub(super) fn flag(&mut self) -> Result<bool> {
        Ok(self.byte()? != 0)
    }

    pub(super) fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.number()? as usize;
        if n > max {
            return Err(Error::Limit("authentication field"));
        }
        let (value, rest) = self
            .0
            .split_at_checked(n)
            .ok_or(Error::Protocol("short authentication field"))?;
        self.0 = rest;
        Ok(value)
    }

    pub(super) fn text(&mut self, max: usize) -> Result<&'a str> {
        std::str::from_utf8(self.bytes(max)?)
            .map_err(|_| Error::Protocol("authentication text encoding"))
    }

    pub(super) fn end(self) -> Result<()> {
        if !self.0.is_empty() {
            return Err(Error::Protocol("trailing authentication data"));
        }
        Ok(())
    }
}

pub(super) async fn receive<S>(io: &mut Transport<S>) -> Result<Bytes>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // The transport normally handles generic messages. Enforce finite work
    // even when used with a stream adapter that exposes them.
    for _ in 0..32 {
        let msg = io.recv().await?;
        if msg.len() > MAX_PAYLOAD {
            return Err(Error::Limit("authentication packet"));
        }
        match msg.first() {
            Some(1) => return Err(Error::Closed),
            Some(2 | 4 | 7) => continue,
            Some(_) => return Ok(msg),
            None => return Err(Error::Protocol("empty authentication message")),
        }
    }
    Err(Error::Limit("authentication transport messages"))
}
