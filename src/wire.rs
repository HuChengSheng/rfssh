//! Bounded connection-protocol primitives. No runtime or I/O dependency.
use crate::{Error, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use zeroize::Zeroizing;

const TRUNC: Error = Error::Protocol("truncated SSH field");

pub(crate) struct Reader(pub Bytes);
impl Reader {
    pub fn byte(&mut self) -> Result<u8> {
        if !self.0.has_remaining() {
            return Err(TRUNC);
        }
        Ok(self.0.get_u8())
    }
    pub fn flag(&mut self) -> Result<bool> {
        Ok(self.byte()? != 0)
    }
    pub fn u32(&mut self) -> Result<u32> {
        if self.0.remaining() < 4 {
            return Err(TRUNC);
        }
        Ok(self.0.get_u32())
    }
    pub fn port(&mut self) -> Result<u16> {
        self.u32()?
            .try_into()
            .map_err(|_| Error::Protocol("invalid port"))
    }
    pub fn string(&mut self, max: usize) -> Result<Bytes> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(Error::Limit("SSH field"));
        }
        if len > self.0.len() {
            return Err(TRUNC);
        }
        Ok(self.0.split_to(len))
    }
    pub fn text(&mut self, max: usize) -> Result<String> {
        let raw = self.string(max)?;
        let text = std::str::from_utf8(&raw).map_err(|_| Error::Protocol("invalid text"))?;
        if text.contains('\0') {
            return Err(Error::Protocol("embedded NUL"));
        }
        Ok(text.to_owned())
    }
    pub fn done(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Protocol("extra message data"))
        }
    }
}

pub(crate) struct Packet(BytesMut, Option<Zeroizing<Vec<u8>>>);
impl Packet {
    pub fn new(kind: u8) -> Self {
        let mut out = BytesMut::with_capacity(64);
        out.put_u8(kind);
        Self(out, None)
    }
    /// Reserve the full encoded size before appending confidential fields.
    pub fn confidential(kind: u8, size: usize) -> Self {
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        out.push(kind);
        Self(BytesMut::new(), Some(out))
    }
    pub fn number(mut self, n: u32) -> Self {
        if let Some(b) = &mut self.1 {
            b.put_u32(n)
        } else {
            self.0.put_u32(n)
        }
        self
    }
    pub fn flag(mut self, b: bool) -> Self {
        if let Some(bytes) = &mut self.1 {
            bytes.put_u8(u8::from(b))
        } else {
            self.0.put_u8(u8::from(b))
        }
        self
    }
    pub fn string(mut self, v: impl AsRef<[u8]>) -> Self {
        let v = v.as_ref();
        if let Some(b) = &mut self.1 {
            b.put_u32(v.len() as u32);
            b.extend_from_slice(v)
        } else {
            self.0.put_u32(v.len() as u32);
            self.0.extend_from_slice(v)
        }
        self
    }
    pub fn raw(mut self, v: &[u8]) -> Self {
        if let Some(b) = &mut self.1 {
            b.extend_from_slice(v)
        } else {
            self.0.extend_from_slice(v)
        }
        self
    }
    pub fn finish(self) -> Bytes {
        match self.1 {
            Some(b) => Bytes::from_owner(b),
            None => self.0.freeze(),
        }
    }
}

pub const MAX_REQUEST: usize = 30 * 1024;
pub const MAX_DATA: usize = 32 * 1024;
pub const OPEN: u8 = 90;
pub const CONFIRM: u8 = 91;
pub const REJECT: u8 = 92;
pub const ADJUST: u8 = 93;
pub const DATA: u8 = 94;
pub const EXTENDED: u8 = 95;
pub const EOF: u8 = 96;
pub const CLOSE: u8 = 97;
pub const REQUEST: u8 = 98;
pub const SUCCESS: u8 = 99;
pub const FAILURE: u8 = 100;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_checked_before_slicing() {
        let mut r = Reader(Packet::new(DATA).number(u32::MAX).finish());
        assert!(matches!(r.byte(), Ok(DATA)));
        assert!(matches!(r.string(1024), Err(Error::Limit(_))));
        assert!(r.u32().is_err());
        let mut r = Reader(Bytes::from_static(&[0, 0, 0, 2, 1]));
        assert!(r.string(1024).is_err());
    }
}
