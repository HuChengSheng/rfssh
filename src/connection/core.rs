//! Runtime-independent channel window and termination state.
use crate::{Error, Result};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Peer {
    pub id: u32,
    pub credit: u32,
    pub packet: u32,
}
#[derive(Debug)]
pub(super) struct Flow {
    pub peer: Option<Peer>,
    pub local: u32,
    pub target: u32,
    pub packet: u32,
    pub eof: bool,
    pub closing: bool,
}
impl Flow {
    pub fn new(window: u32, packet: u32) -> Self {
        Self {
            peer: None,
            local: window,
            target: window,
            packet,
            eof: false,
            closing: false,
        }
    }
    pub fn confirm(&mut self, peer: Peer) -> Result<()> {
        if self.peer.is_some() || peer.packet == 0 {
            return Err(Error::Protocol("channel confirmation"));
        }
        self.peer = Some(peer);
        Ok(())
    }
    pub fn incoming(&mut self, n: usize) -> Result<()> {
        if self.eof || n > self.packet.min(self.local) as usize {
            return Err(Error::Protocol("receive window"));
        }
        self.local -= n as u32;
        Ok(())
    }
    pub fn refill_at(&self) -> usize {
        if self.local < self.packet {
            1
        } else {
            (self.target as usize / 4).clamp(1, 128 * 1024)
        }
    }
    pub fn release(&mut self, consumed: usize) -> Result<u32> {
        if consumed > (self.target - self.local) as usize {
            return Err(Error::Protocol("invalid consumption"));
        }
        self.local += consumed as u32;
        Ok(consumed as u32)
    }
    pub fn reserve(&mut self, len: usize) -> usize {
        let Some(p) = self.peer.as_mut() else {
            return 0;
        };
        let n = len
            .min(p.credit.min(p.packet) as usize)
            .min(crate::wire::MAX_DATA);
        p.credit -= n as u32;
        n
    }
    pub fn adjust(&mut self, count: u32) -> Result<()> {
        let peer = self
            .peer
            .as_mut()
            .ok_or(Error::Protocol("window before open"))?;
        peer.credit = peer
            .credit
            .checked_add(count)
            .ok_or(Error::Protocol("window overflow"))?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credit_is_per_direction() -> Result<()> {
        let mut f = Flow::new(8, 4);
        f.confirm(Peer {
            id: 4,
            credit: 2,
            packet: 1,
        })?;
        f.incoming(4)?;
        f.incoming(4)?;
        assert!(f.incoming(1).is_err());
        assert_eq!(f.reserve(9), 1);
        assert_eq!(f.reserve(2), 1);
        assert_eq!(f.reserve(3), 0);
        f.release(1)?;
        f.incoming(1)?;
        f.adjust(1)?;
        assert_eq!(f.reserve(2), 1);
        assert!(
            f.confirm(Peer {
                id: 4,
                credit: 2,
                packet: 1
            })
            .is_err()
        );
        f.eof = true;
        assert!(f.incoming(1).is_err());
        Ok(())
    }
}
