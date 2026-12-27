//! Connection storage ledger. Charge logical ownership before allocating.
//! Not a measurement of process RSS or kernel/cryptography allocator overhead.
use crate::{Capacity, Error, Limits, Result};
use bytes::Bytes;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[derive(Clone, Debug)]
pub(crate) struct Pool(Arc<Counter>);
#[derive(Debug)]
struct Counter {
    max: usize,
    used: AtomicUsize,
}
impl Pool {
    pub fn new(max: usize) -> Self {
        Self(Arc::new(Counter {
            max,
            used: AtomicUsize::new(0),
        }))
    }
    pub fn used(&self) -> usize {
        self.0.used.load(Ordering::Acquire)
    }
    fn claim(&self, n: usize) -> Result<()> {
        // AtomicUsize::try_update is still unstable on our minimum Rust version.
        let mut used = self.used();
        loop {
            let next = used
                .checked_add(n)
                .filter(|&value| value <= self.0.max)
                .ok_or(Error::Limit("retained connection memory"))?;
            match self
                .0
                .used
                .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(actual) => used = actual,
            }
        }
    }
    fn release(&self, n: usize) {
        self.0.used.fetch_sub(n, Ordering::AcqRel);
    }
}
#[derive(Clone)]
pub(crate) struct Ledger {
    local: Pool,
    shared: Option<Pool>,
}
pub(crate) struct Charge {
    ledger: Ledger,
    bytes: usize,
}
impl Drop for Charge {
    fn drop(&mut self) {
        self.ledger.local.release(self.bytes);
        if let Some(global) = &self.ledger.shared {
            global.release(self.bytes)
        }
    }
}
impl Ledger {
    pub fn new(limits: &Limits, cap: Option<&Capacity>) -> Self {
        Self {
            local: Pool::new(limits.memory_limit),
            shared: cap.map(|c| c.memory.clone()),
        }
    }
    pub fn used(&self) -> usize {
        self.local.used()
    }
    pub fn reserve(&self, bytes: usize) -> Result<Charge> {
        self.local.claim(bytes)?;
        if let Some(shared) = &self.shared
            && let Err(e) = shared.claim(bytes)
        {
            self.local.release(bytes);
            return Err(e);
        }
        Ok(Charge {
            ledger: self.clone(),
            bytes,
        })
    }
    pub fn control(&self, bytes: usize) -> Result<Charge> {
        // Includes the wire fields, owned names/decoded job, one-shot and queue entries.
        self.reserve(1024usize.saturating_add(bytes.saturating_mul(2)))
    }
    pub fn connection(&self, limits: &Limits) -> Result<Charge> {
        // Dedicated reserve for queued approvals/replies, bounded control batch,
        // and the fixed-depth driver, event and service mailboxes.
        self.reserve(512 * 1024 + limits.queue_slots * (crate::wire::MAX_REQUEST + 4096))
    }
    pub fn channel(&self, window: usize, limits: &Limits) -> Result<Charge> {
        // Receive strings are compacted at the transport boundary if they
        // could pin a larger read slab. Include partial slices and spare space.
        let receive = window.checked_mul(3).ok_or(Error::Limit("channel bytes"))?;
        let outgoing = limits.write_budget / limits.max_channels;
        let queues = crate::channel::queue_reserve(limits.queue_slots);
        self.reserve(
            receive
                .saturating_add(outgoing)
                .saturating_add(queues)
                .saturating_add(crate::wire::MAX_DATA * 2 + 4096),
        )
    }
}
impl Charge {
    pub fn payload(self, bytes: Bytes) -> Bytes {
        // The accounting token lives through the final alias of this buffer.
        struct Retained {
            bytes: Bytes,
            _lease: Charge,
        }
        impl AsRef<[u8]> for Retained {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }
        Bytes::from_owner(Retained {
            bytes,
            _lease: self,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn denial_rolls_back_locally_and_slices_keep_the_lease() -> Result<()> {
        let cap = Capacity::new(2, 2, 2)?.with_memory_limit(2048)?;
        let a = Ledger::new(&Limits::default(), Some(&cap));
        let b = Ledger::new(&Limits::default(), Some(&cap));
        let data = a.control(512)?.payload(Bytes::from(vec![0; 512]));
        let tiny = data.slice(..1);
        drop(data);
        assert!(matches!(b.control(1), Err(Error::Limit(_))));
        assert_eq!(b.used(), 0);
        assert_eq!(cap.reserved_memory(), 2048);
        drop(tiny);
        assert_eq!(cap.reserved_memory(), 0);
        assert!(b.control(512).is_ok());
        Ok(())
    }
}
