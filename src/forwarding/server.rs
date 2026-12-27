use bytes::Bytes;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::watch;

use super::{Endpoint, ForwardRequest};
use crate::{Channel, ChannelKind, Connection, Error, Handle, Result};

trait Revoke: Send + Sync {
    fn revoke(&self);
    fn active(&self) -> bool;
}

struct Resource<R> {
    value: Mutex<Option<R>>,
    stopped: watch::Sender<bool>,
}

impl<R: Send> Revoke for Resource<R> {
    fn revoke(&self) {
        let value = self.value.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.stopped.send_replace(true);
        drop(value);
    }

    fn active(&self) -> bool {
        !*self.stopped.borrow()
    }
}

/// Use one table per authenticated server connection. The caller must
/// authorize each endpoint and reserve resources before approving it.
/// Closing the connection or dropping this table revokes all its leases.
pub struct ForwardTable {
    handle: Handle,
    limit: usize,
    entries: HashMap<Endpoint, Weak<dyn Revoke>>,
}

impl ForwardTable {
    pub fn new(connection: &Connection) -> Result<Self> {
        let user = connection
            .principal()
            .ok_or(Error::Denied("expected server connection"))?;
        if !user.permits_forwarding() {
            return Err(Error::Denied("certificate disallows forwarding"));
        }
        Ok(Self {
            handle: connection.handle(),
            entries: HashMap::new(),
            limit: 64,
        })
    }

    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }

    pub fn active(&self) -> usize {
        self.entries
            .values()
            .filter_map(Weak::upgrade)
            .filter(|r| r.active())
            .count()
    }

    pub(super) fn validate(&mut self, request: &ForwardRequest) -> Result<()> {
        if !request.inner.belongs_to(&self.handle) || request.cancel {
            return Err(Error::Denied("invalid forward owner or operation"));
        }
        if self.handle.is_closed() {
            return Err(Error::Closed);
        }
        self.entries
            .retain(|_, weak| weak.upgrade().is_some_and(|r| r.active()));
        if self.entries.len() >= self.limit {
            return Err(Error::Limit("active forward leases"));
        }
        if self.entries.contains_key(&request.endpoint) {
            return Err(Error::Denied("forward endpoint already bound"));
        }
        Ok(())
    }

    /// Commit a prepared application resource. For a virtual route, pass its
    /// reservation guard. No networking or DNS is performed here. For fixed
    /// ports pass the requested port. For Unix sockets pass zero.
    pub fn approve<R: Send + 'static>(
        &mut self,
        request: ForwardRequest,
        bound_port: u16,
        resource: R,
    ) -> Result<ForwardLease<R>> {
        self.validate(&request)?;
        let endpoint = request.endpoint.resolve(bound_port)?;
        if self.entries.contains_key(&endpoint) {
            return Err(Error::Denied("duplicate allocated endpoint"));
        }
        let response = if request.endpoint.port() == Some(0) {
            Bytes::copy_from_slice(&u32::from(bound_port).to_be_bytes())
        } else {
            Bytes::new()
        };
        let (stopped, mut stop_rx) = watch::channel(false);
        let resource = Arc::new(Resource {
            value: Mutex::new(Some(resource)),
            stopped,
        });
        let entry: Arc<dyn Revoke> = resource.clone();
        let weak = Arc::downgrade(&entry);
        let owner = self.handle.clone();
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| Error::Config("forwarding requires a Tokio runtime"))?;
        // No lease is visible to callers before the ordered global reply
        // has been accepted. A failed reply drops the reservation immediately.
        request.inner.accept(response)?;
        self.entries.insert(endpoint.clone(), weak.clone());
        runtime.spawn(async move {
            tokio::select! {
                _ = owner.closed() => {
                    if let Some(resource) = weak.upgrade() { resource.revoke(); }
                }
                _ = stop_rx.changed() => {}
            }
        });
        Ok(ForwardLease {
            owner: self.handle.clone(),
            requested: request.endpoint,
            endpoint,
            resource,
        })
    }

    /// Revoke the resource matching both address and actual port (or exact
    /// Unix path), then acknowledge the cancellation. Existing channels are
    /// independent and can finish draining.
    pub fn cancel(&mut self, request: ForwardRequest) -> Result<()> {
        if !request.is_cancel() || !request.inner.belongs_to(&self.handle) {
            return Err(Error::Denied("invalid cancellation owner or operation"));
        }
        let Some(resource) = self
            .entries
            .remove(&request.endpoint)
            .and_then(|w| w.upgrade())
            .filter(|r| r.active())
        else {
            request.reject()?;
            return Err(Error::Denied("unknown forward endpoint"));
        };
        resource.revoke();
        request.inner.accept(Bytes::new())
    }
}

impl Drop for ForwardTable {
    fn drop(&mut self) {
        for resource in self.entries.values().filter_map(Weak::upgrade) {
            resource.revoke();
        }
    }
}

/// One approved mapping. A new lease gets a distinct resource and stop
/// signal even if the endpoint is identical to a previously cancelled one.
#[must_use = "dropping the lease releases its listener or virtual reservation"]
pub struct ForwardLease<R: Send> {
    owner: Handle,
    requested: Endpoint,
    endpoint: Endpoint,
    resource: Arc<Resource<R>>,
}

impl<R: Send> Drop for ForwardLease<R> {
    fn drop(&mut self) {
        self.resource.revoke();
    }
}

impl<R: Send> ForwardLease<R> {
    pub fn requested(&self) -> &Endpoint {
        &self.requested
    }
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    pub fn is_active(&self) -> bool {
        !self.owner.is_closed() && self.resource.active()
    }

    /// Inspect the reservation without transferring its ownership. The
    /// closure must not block, await, or re-enter this lease.
    pub fn with_resource<T>(&self, f: impl FnOnce(&R) -> T) -> Result<T> {
        if !self.is_active() {
            return Err(Error::Closed);
        }
        let guard = self.resource.value.lock().map_err(|_| Error::Closed)?;
        guard.as_ref().map(f).ok_or(Error::Closed)
    }

    pub async fn stopped(&self) {
        let mut subscriber = self.resource.stopped.subscribe();
        let _ = subscriber.wait_for(|stopped| *stopped).await;
    }

    /// Open one return channel. A cancellation observed while awaiting OPEN
    /// discards the pending opener so the driver can retire a late reply.
    pub async fn open(&self, origin: SocketAddr) -> Result<Channel> {
        if !self.is_active() {
            return Err(Error::Closed);
        }
        let kind = match &self.endpoint {
            Endpoint::Tcp { host, port } => ChannelKind::ForwardedTcp {
                host: host.clone(),
                port: *port,
                origin,
            },
            #[cfg(feature = "unix-forward")]
            Endpoint::Unix { path } => ChannelKind::ForwardedUnix { path: path.clone() },
        };
        tokio::select! {
            biased;
            _ = self.stopped() => Err(Error::Closed),
            result = self.owner.open_forwarded(kind) => {
                let channel = result?;
                if !self.is_active() { return Err(Error::Closed); }
                Ok(channel)
            }
        }
    }
}
