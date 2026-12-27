use crate::{Error, Result};
use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

/// Optional per-IP admission controls, shared by every clone of one server.
/// Configure with [`super::ServerBuilder::source_limits`]. The table is bounded
/// even when new addresses arrive faster than existing entries expire.
#[derive(Clone, Copy, Debug)]
pub struct SourceLimits {
    /// Maximum simultaneous handshakes and logins from one IP.
    pub max_pending: usize,
    /// Token bucket size and refill rate per second. None disables rate limiting.
    pub starts_per_second: Option<u32>,
    /// Refuse new logins for this long after terminal authentication rejection.
    /// Individual failed attempts, disconnects and timeouts do not trigger it.
    pub auth_penalty: Option<Duration>,
    /// Limit on distinct IPs with live permits or unexpired policy state.
    /// New addresses are refused when this limit is reached.
    pub max_sources: usize,
}

impl Default for SourceLimits {
    fn default() -> Self {
        Self {
            max_pending: 4,
            starts_per_second: Some(10),
            auth_penalty: None,
            max_sources: 4096,
        }
    }
}

pub(super) struct Gate {
    limits: SourceLimits,
    state: Mutex<Table>,
}

#[derive(Default)]
struct Table {
    entries: HashMap<IpAddr, Entry>,
    // At most one deadline per idle address. Active entries cannot be evicted.
    idle: BTreeSet<(Instant, IpAddr)>,
}

struct Entry {
    pending: usize,
    full_at: Instant,
    blocked_until: Instant,
}

impl Entry {
    fn expiry(&self) -> Instant {
        self.full_at.max(self.blocked_until)
    }
}

pub(super) struct Lease {
    gate: Arc<Gate>,
    ip: IpAddr,
    rejected: bool,
}

impl Gate {
    pub(super) fn new(limits: SourceLimits) -> Self {
        Self {
            limits,
            state: Mutex::default(),
        }
    }

    pub(super) fn validate(&self) -> Result<()> {
        let limits = self.limits;
        if limits.max_pending == 0
            || limits.max_sources == 0
            || matches!(limits.starts_per_second, Some(0 | 1_000_000_001..))
            || limits
                .auth_penalty
                .is_some_and(|d| d.is_zero() || d > Duration::from_secs(86400 * 365))
        {
            return Err(Error::Config("invalid source limits"));
        }
        Ok(())
    }

    pub(super) fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<Lease> {
        let ip = ip.to_canonical();
        let mut table = self
            .state
            .lock()
            .map_err(|_| Error::Limit("source table"))?;
        let now = Instant::now();
        let Table { entries, idle } = &mut *table;
        // Bound cleanup work inside the lock. A new admission needs only one slot.
        if let Some(&(deadline, expired)) = idle.first()
            && deadline <= now
        {
            idle.pop_first();
            entries.remove(&expired);
        }
        if entries.len() >= self.limits.max_sources && !entries.contains_key(&ip) {
            return Err(Error::Limit("source table"));
        }
        let entry = entries.entry(ip).or_insert(Entry {
            pending: 0,
            full_at: now,
            blocked_until: now,
        });
        if entry.blocked_until > now {
            return Err(Error::Limit("source penalty"));
        }
        if entry.pending >= self.limits.max_pending {
            return Err(Error::Limit("source handshakes"));
        }
        let old_expiry = entry.expiry();
        if let Some(rate) = self.limits.starts_per_second {
            // One admission consumes one interval. Rejected starts never
            // extend a deadline, even if the client keeps reconnecting.
            let interval = Duration::from_nanos(1_000_000_000u64.div_ceil(u64::from(rate)));
            if entry.full_at.saturating_duration_since(now) > interval * (rate - 1) {
                return Err(Error::Limit("source rate"));
            }
            entry.full_at = entry.full_at.max(now) + interval;
        }
        if entry.pending == 0 {
            idle.remove(&(old_expiry, ip));
        }
        entry.pending += 1;
        Ok(Lease {
            gate: self.clone(),
            ip,
            rejected: false,
        })
    }
}

impl Lease {
    pub(super) fn reject(&mut self) {
        self.rejected = true;
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let Ok(mut table) = self.gate.state.lock() else {
            return;
        };
        let Table { entries, idle } = &mut *table;
        let Some(entry) = entries.get_mut(&self.ip) else {
            return;
        };
        let now = Instant::now();
        entry.pending -= 1;
        if self.rejected
            && let Some(duration) = self.gate.limits.auth_penalty
        {
            entry.blocked_until = now + duration;
        }
        if entry.pending == 0 {
            let expiry = entry.expiry();
            if expiry > now {
                idle.insert((expiry, self.ip));
            } else {
                entries.remove(&self.ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::time::advance;

    const FIRST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const SECOND: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    #[test]
    fn rejects_invalid_source_settings() {
        let base = SourceLimits::default();
        for limits in [
            SourceLimits {
                max_pending: 0,
                ..base
            },
            SourceLimits {
                max_sources: 0,
                ..base
            },
            SourceLimits {
                starts_per_second: Some(0),
                ..base
            },
            SourceLimits {
                starts_per_second: Some(u32::MAX),
                ..base
            },
            SourceLimits {
                auth_penalty: Some(Duration::ZERO),
                ..base
            },
        ] {
            assert!(matches!(
                Gate::new(limits).validate(),
                Err(Error::Config(_))
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn source_budget_is_shared_by_mapped_addresses_and_refills_gradually() -> Result<()> {
        let gate = Arc::new(Gate::new(SourceLimits {
            max_pending: 1,
            starts_per_second: Some(2),
            ..SourceLimits::default()
        }));
        let lease = gate.admit(FIRST)?;
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        assert!(matches!(
            gate.admit(mapped),
            Err(Error::Limit("source handshakes"))
        ));
        drop(gate.admit(SECOND)?);
        drop(lease);
        drop(gate.admit(mapped)?);
        advance(Duration::from_millis(499)).await;
        assert!(matches!(
            gate.admit(FIRST),
            Err(Error::Limit("source rate"))
        ));
        advance(Duration::from_millis(1)).await;
        drop(gate.admit(FIRST)?);
        assert!(matches!(
            gate.admit(FIRST),
            Err(Error::Limit("source rate"))
        ));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn table_keeps_active_sources_and_bounds_idle_records() -> Result<()> {
        let gate = Arc::new(Gate::new(SourceLimits {
            max_sources: 2,
            starts_per_second: Some(1),
            ..SourceLimits::default()
        }));
        let active = gate.admit(FIRST)?;
        for address in 2u32..1026 {
            drop(gate.admit(IpAddr::V4(Ipv4Addr::from(address)))?);
            assert!(matches!(
                gate.admit(SECOND),
                Err(Error::Limit("source table"))
            ));
            {
                let table = gate
                    .state
                    .lock()
                    .map_err(|_| Error::Limit("source table"))?;
                assert_eq!((table.entries.len(), table.idle.len()), (2, 1));
                assert_eq!(table.entries[&FIRST].pending, 1);
            }
            advance(Duration::from_secs(1)).await;
        }
        drop(active);
        drop(gate.admit(SECOND)?);
        let table = gate
            .state
            .lock()
            .map_err(|_| Error::Limit("source table"))?;
        assert_eq!(table.entries.len(), 1);
        Ok(())
    }
}
