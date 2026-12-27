use crate::{Error, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_channels: usize,
    pub max_opening: usize,
    pub window: u32,
    pub max_packet: u32,
    pub receive_budget: usize,
    pub write_budget: usize,
    /// Envelope for live protocol queues, channel storage and control records.
    pub memory_limit: usize,
    pub queue_slots: usize,
    pub handshake: Duration,
    pub request: Duration,
    pub close: Duration,
    pub idle: Option<Duration>,
    pub keepalive: Option<Duration>,
    pub missed: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_channels: 64,
            max_opening: 16,
            window: 512 * 1024,
            max_packet: 32768,
            receive_budget: 16 * 1024 * 1024,
            write_budget: 8 * 1024 * 1024,
            memory_limit: 512 * 1024 * 1024,
            queue_slots: 64,
            handshake: Duration::from_secs(15),
            request: Duration::from_secs(10),
            close: Duration::from_secs(5),
            idle: None,
            keepalive: None,
            missed: 3,
        }
    }
}
impl Limits {
    pub fn gateway() -> Self {
        Self {
            max_channels: 128,
            window: 256 * 1024,
            receive_budget: 32 * 1024 * 1024,
            queue_slots: 16,
            handshake: Duration::from_secs(10),
            idle: Some(Duration::from_secs(120)),
            keepalive: Some(Duration::from_secs(30)),
            ..Self::default()
        }
    }
    pub fn validate(&self) -> Result<()> {
        if !(1..=65536).contains(&self.max_channels)
            || !(1..=65536).contains(&self.max_opening)
            || !(1..=4096).contains(&self.queue_slots)
            || self.receive_budget < self.max_channels
            || self.write_budget < self.max_channels
            || self.memory_limit == 0
            || self.window == 0
            || !(1..=32768).contains(&self.max_packet)
            || self.missed == 0
            || self.receive_budget > i32::MAX as usize
            || self.write_budget > i32::MAX as usize
        {
            return Err(Error::Config("invalid channel or buffer limit"));
        }
        for d in [
            Some(self.handshake),
            Some(self.request),
            Some(self.close),
            self.idle,
            self.keepalive,
        ]
        .into_iter()
        .flatten()
        {
            if d.is_zero() || d > Duration::from_secs(86400 * 365) {
                return Err(Error::Config("invalid deadline"));
            }
        }
        Ok(())
    }
}

/// Share between listeners to bound concurrent work across connections.
#[derive(Clone, Debug)]
pub struct Capacity {
    #[cfg(any(feature = "client", feature = "server"))]
    pub(crate) memory: crate::connection::memory::Pool,
    pub(crate) bytes: Option<Arc<Semaphore>>,
    pub(crate) connections: Arc<Semaphore>,
    pub(crate) handshakes: Arc<Semaphore>,
    pub(crate) channels: Arc<Semaphore>,
}
impl Capacity {
    pub fn new(connections: usize, handshakes: usize, channels: usize) -> Result<Self> {
        if [connections, handshakes, channels]
            .iter()
            .any(|n| *n == 0 || *n > Semaphore::MAX_PERMITS)
        {
            return Err(Error::Config("invalid capacity"));
        }
        Ok(Self {
            #[cfg(any(feature = "client", feature = "server"))]
            memory: crate::connection::memory::Pool::new(1024 * 1024 * 1024),
            bytes: None,
            connections: Arc::new(Semaphore::new(connections)),
            handshakes: Arc::new(Semaphore::new(handshakes)),
            channels: Arc::new(Semaphore::new(channels)),
        })
    }
    /// Bound the sum of admitted receive windows and write credits across all
    /// connections using this pool. A credit is retained until the last owner drops.
    pub fn with_channel_bytes(mut self, bytes: usize) -> Result<Self> {
        if bytes == 0 || bytes > Semaphore::MAX_PERMITS {
            return Err(Error::Config("invalid shared byte budget"));
        }
        self.bytes = Some(Arc::new(Semaphore::new(bytes)));
        Ok(self)
    }
    pub fn available_bytes(&self) -> Option<usize> {
        self.bytes.as_ref().map(|b| b.available_permits())
    }
    /// Set the shared retained-queue budget in addition to flow-control credit.
    #[cfg(any(feature = "client", feature = "server"))]
    pub fn with_memory_limit(mut self, bytes: usize) -> Result<Self> {
        if bytes == 0 {
            return Err(Error::Config("empty global memory limit"));
        }
        self.memory = crate::connection::memory::Pool::new(bytes);
        Ok(self)
    }
    #[cfg(any(feature = "client", feature = "server"))]
    pub fn reserved_memory(&self) -> usize {
        self.memory.used()
    }
    pub fn available(&self) -> (usize, usize, usize) {
        (
            self.connections.available_permits(),
            self.handshakes.available_permits(),
            self.channels.available_permits(),
        )
    }
}
