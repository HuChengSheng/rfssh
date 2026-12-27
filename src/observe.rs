//! Bounded, non-blocking metadata notifications. No credential or payload fields.
use crate::{Error, Result, Snapshot};
use tokio::sync::broadcast;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Phase {
    Exchange,
    HostVerification,
    Authentication,
    Connected,
    Closed,
}

#[derive(Debug, Clone, Copy)]
pub struct Event {
    pub connection: u64,
    pub phase: Phase,
    pub stats: Snapshot,
}

#[derive(Clone)]
pub struct Observer(broadcast::Sender<Event>);
impl Observer {
    pub fn new(limit: usize) -> Result<Self> {
        if !(1..=65536).contains(&limit) {
            return Err(Error::Config("event capacity"));
        }
        Ok(Self(broadcast::channel(limit).0))
    }
    /// A lagging receiver reports the number of skipped metadata events.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.0.subscribe()
    }
}
pub(crate) struct Trace {
    observer: Option<Observer>,
    id: u64,
}
impl Trace {
    pub fn new(observer: Option<Observer>) -> Self {
        let trace = Self {
            observer,
            id: rand::random(),
        };
        trace.mark(Phase::Exchange);
        trace
    }
    pub fn mark(&self, phase: Phase) {
        self.send(phase, Snapshot::default())
    }
    fn send(&self, phase: Phase, stats: Snapshot) {
        if let Some(o) = &self.observer {
            let _ = o.0.send(Event {
                connection: self.id,
                phase,
                stats,
            });
        }
    }
    pub fn finish(&mut self, stats: Snapshot) {
        self.send(Phase::Closed, stats);
        self.observer = None;
    }
}
impl Drop for Trace {
    fn drop(&mut self) {
        self.mark(Phase::Closed)
    }
}
