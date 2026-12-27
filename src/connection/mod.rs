//! Authenticated connections and cancellable requests.
mod core;
mod driver;
pub(crate) mod memory;
mod mux;
mod protocol;
use crate::wire::MAX_REQUEST;
use crate::{
    Capacity, Channel, ChannelKind, Error, Limits, Result, auth::Principal, channel::Reply,
    transport::Transport,
};
use bytes::Bytes;
#[cfg(feature = "forward")]
use std::net::SocketAddr;
use std::{future::Future, pin::Pin, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{OwnedSemaphorePermit, mpsc, oneshot, watch},
    time::timeout,
};

pub type Driver = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

#[derive(Default, Debug, Copy, Clone)]
pub struct Snapshot {
    pub reserved_memory: usize,
    pub termination: Option<Termination>,
    pub active: usize,
    pub opening: usize,
    pub closing: usize,
    pub queued_bytes: usize,
    pub received: u64,
    pub sent: u64,
    pub key_epoch: u64,
}
pub use crate::Termination;
use crate::{Failure, Stage, Submission};
struct FinalState(
    watch::Sender<Snapshot>,
    Option<Termination>,
    #[cfg(feature = "observe")] crate::observe::Trace,
);
impl Drop for FinalState {
    fn drop(&mut self) {
        self.0.send_modify(|s| {
            s.active = 0;
            s.opening = 0;
            s.closing = 0;
            s.queued_bytes = 0;
            s.termination = Some(self.1.unwrap_or(Termination::Cancelled));
        });
        #[cfg(feature = "observe")]
        self.2.finish(*self.0.borrow());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Prohibited = 1,
    ConnectFailed = 2,
    Unsupported = 3,
    ResourceShortage = 4,
}
pub struct OpenRequest {
    owner: Arc<()>,
    pub kind: ChannelKind,
    channel: Channel,
    reply: Reply<std::result::Result<(), Refusal>>,
}
impl OpenRequest {
    pub fn belongs_to(&self, h: &Handle) -> bool {
        Arc::ptr_eq(&self.owner, &h.owner)
    }
    pub fn accept(self) -> Result<Channel> {
        if matches!(
            self.kind,
            ChannelKind::ForwardedTcp { .. } | ChannelKind::ForwardedUnix { .. }
        ) {
            return Err(Error::Denied("forward lease required"));
        }
        self.accept_inner()
    }
    fn accept_inner(self) -> Result<Channel> {
        self.reply.send(Ok(()))?;
        Ok(self.channel)
    }
    #[cfg(feature = "forward")]
    pub(crate) fn accept_forwarded(self) -> Result<Channel> {
        self.accept_inner()
    }
    pub fn reject(self) -> Result<()> {
        self.reject_with(Refusal::Prohibited)
    }
    pub fn reject_with(self, reason: Refusal) -> Result<()> {
        self.reply.send(Err(reason))
    }
}
pub struct GlobalRequest {
    memory: memory::Ledger,
    _charge: memory::Charge,
    owner: Arc<()>,
    pub name: String,
    pub data: Bytes,
    reply: Option<Reply<Option<Bytes>>>,
}
impl GlobalRequest {
    pub fn belongs_to(&self, h: &Handle) -> bool {
        Arc::ptr_eq(&self.owner, &h.owner)
    }
    pub fn wants_reply(&self) -> bool {
        self.reply.is_some()
    }
    pub fn accept(self, data: Bytes) -> Result<()> {
        if data.len() > MAX_REQUEST {
            return Err(Error::Limit("global reply"));
        }
        if let Some(reply) = self.reply {
            let charge = self.memory.control(data.len())?;
            reply.send(Some(charge.payload(Bytes::copy_from_slice(&data))))?;
        }
        Ok(())
    }
    pub fn reject(self) -> Result<()> {
        self.reply.map_or(Ok(()), |r| r.send(None))
    }
}
pub enum Incoming {
    Channel(OpenRequest),
    Global(GlobalRequest),
}

struct Global {
    want_reply: bool,
    name: String,
    data: Bytes,
    reply: Option<oneshot::Sender<Result<Bytes>>>,
    cleanup: bool,
}
enum Action {
    Drain(oneshot::Sender<Vec<Arc<crate::channel::Shared>>>),
    Open(ChannelKind, oneshot::Sender<Result<Channel>>),
    Global(Global),
    Rekey(oneshot::Sender<Result<()>>),
    Close(oneshot::Sender<Result<()>>),
}
/// Local accounting for a supervised close. A completed handshake does not
/// prove that the peer application consumed the data.
#[derive(Default, Debug)]
pub struct Shutdown {
    pub channels: usize,
    pub unfinished: usize,
    pub unsent_bytes: usize,
    pub unconfirmed_bytes: usize,
    pub deadline_elapsed: bool,
    pub error: Option<Error>,
}
#[derive(Clone)]
pub struct Handle {
    memory: memory::Ledger,
    proof: Arc<HostProof>,
    owner: Arc<()>,
    tx: mpsc::Sender<Action>,
    state: watch::Receiver<Snapshot>,
    limits: Arc<Limits>,
}
struct HostProof {
    id: Bytes,
    negotiated: crate::transport::Negotiated,
    claimed: std::sync::atomic::AtomicBool,
    #[cfg(feature = "agent")]
    key: Bytes,
    #[cfg(feature = "agent")]
    signature: Bytes,
}
impl Handle {
    pub fn initial_host_algorithm(&self) -> &str {
        &self.proof.negotiated.host_algorithm
    }
    pub fn negotiated(&self) -> &crate::transport::Negotiated {
        &self.proof.negotiated
    }
    pub fn session_id(&self) -> &[u8] {
        &self.proof.id
    }
    pub(crate) fn claim_hostkeys(&self) -> bool {
        !self
            .proof
            .claimed
            .swap(true, std::sync::atomic::Ordering::AcqRel)
    }
    #[cfg(feature = "agent")]
    pub fn agent_binding(
        &self,
        purpose: crate::agent::Purpose,
    ) -> Result<crate::agent::SessionBinding> {
        crate::agent::SessionBinding::new(
            &self.proof.key,
            self.session_id(),
            &self.proof.signature,
            purpose,
        )
    }
    pub fn same_peer(&self, other: &Handle) -> bool {
        self.tx.same_channel(&other.tx)
    }
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            reserved_memory: self.memory.used(),
            ..*self.state.borrow()
        }
    }
    /// Slow observers see the most recent counts, without applying backpressure.
    pub fn subscribe(&self) -> watch::Receiver<Snapshot> {
        self.state.clone()
    }
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
    pub async fn closed(&self) {
        self.tx.closed().await
    }
    async fn action(&self, a: Action) -> Result<()> {
        self.tx.send(a).await.map_err(|_| Error::Closed)
    }
    fn failure(&self, stage: Stage, submission: Submission, e: Error) -> Failure {
        Failure::new(e, stage, submission).with_termination(self.snapshot().termination)
    }
    /// The submission boundary is hand-off to the driver. Once it owns an
    /// operation, conservatively assume the peer may have observed it.
    async fn handoff<T>(
        &self,
        stage: Stage,
        label: &'static str,
        action: Action,
        rx: oneshot::Receiver<Result<T>>,
    ) -> std::result::Result<T, Failure> {
        let mut state = Submission::NotSubmitted;
        let limit = if stage == Stage::Shutdown {
            self.limits.close
        } else {
            self.limits.request
        };
        let result = timeout(limit, async {
            self.action(action).await?;
            state = Submission::Unconfirmed;
            rx.await.map_err(|_| Error::Closed)?
        })
        .await
        .unwrap_or(Err(Error::Timeout(label)));
        result.map_err(|e| {
            let submission = match &e {
                Error::OpenFailure(_) => Submission::Rejected,
                Error::Denied(_) if stage == Stage::GlobalRequest => Submission::Rejected,
                Error::Denied(_) | Error::Limit(_) | Error::Config(_) => Submission::NotSubmitted,
                _ => state,
            };
            self.failure(stage, submission, e)
        })
    }
    pub async fn open(&self, kind: ChannelKind) -> Result<Channel> {
        self.open_detailed(kind).await.map_err(Failure::into_error)
    }
    pub async fn open_detailed(&self, kind: ChannelKind) -> std::result::Result<Channel, Failure> {
        if matches!(
            kind,
            ChannelKind::ForwardedTcp { .. } | ChannelKind::ForwardedUnix { .. }
        ) {
            return Err(self.failure(
                Stage::ChannelOpen,
                Submission::NotSubmitted,
                Error::Denied("forward lease required"),
            ));
        }
        self.open_inner(kind).await
    }
    #[cfg(feature = "forward")]
    pub(crate) async fn open_forwarded(&self, kind: ChannelKind) -> Result<Channel> {
        self.open_inner(kind).await.map_err(Failure::into_error)
    }
    async fn open_inner(&self, kind: ChannelKind) -> std::result::Result<Channel, Failure> {
        let (tx, rx) = oneshot::channel();
        self.handoff(
            Stage::ChannelOpen,
            "channel open",
            Action::Open(kind, tx),
            rx,
        )
        .await
    }
    pub async fn open_session(&self) -> Result<Channel> {
        self.open(ChannelKind::Session).await
    }
    #[cfg(feature = "forward")]
    pub async fn direct_tcpip(&self, host: &str, port: u16, origin: SocketAddr) -> Result<Channel> {
        self.open(ChannelKind::DirectTcp {
            host: host.to_owned(),
            port,
            origin,
        })
        .await
    }
    pub async fn global(&self, name: &str, data: Bytes, want_reply: bool) -> Result<Bytes> {
        self.global_detailed(name, data, want_reply)
            .await
            .map_err(Failure::into_error)
    }
    pub async fn global_detailed(
        &self,
        name: &str,
        data: Bytes,
        want_reply: bool,
    ) -> std::result::Result<Bytes, Failure> {
        if data.len() > MAX_REQUEST || name.is_empty() || name.len() > 255 {
            return Err(self.failure(
                Stage::GlobalRequest,
                Submission::NotSubmitted,
                Error::Limit("global request"),
            ));
        }
        let charge = self
            .memory
            .control(data.len() + name.len())
            .map_err(|e| self.failure(Stage::GlobalRequest, Submission::NotSubmitted, e))?;
        let data = charge.payload(Bytes::copy_from_slice(&data));
        let (tx, rx) = oneshot::channel();
        let action = Action::Global(Global {
            name: name.into(),
            data,
            reply: Some(tx),
            want_reply,
            cleanup: false,
        });
        self.handoff(Stage::GlobalRequest, "global request", action, rx)
            .await
    }
    pub async fn ping(&self) -> Result<()> {
        match self
            .global("keepalive@openssh.com", Bytes::new(), true)
            .await
        {
            Ok(_) | Err(Error::Denied(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
    pub async fn round_trip(&self) -> Result<std::time::Duration> {
        let start = tokio::time::Instant::now();
        self.ping().await?;
        Ok(start.elapsed())
    }
    pub async fn no_more_sessions(&self) -> Result<()> {
        self.global("no-more-sessions@openssh.com", Bytes::new(), false)
            .await
            .map(|_| ())
    }
    pub async fn rekey(&self) -> Result<()> {
        self.rekey_detailed().await.map_err(Failure::into_error)
    }
    pub async fn rekey_detailed(&self) -> std::result::Result<(), Failure> {
        let (tx, rx) = oneshot::channel();
        self.handoff(Stage::Rekey, "rekey", Action::Rekey(tx), rx)
            .await
    }
    pub async fn close(&self) -> Result<()> {
        self.close_detailed().await.map_err(Failure::into_error)
    }
    pub async fn close_detailed(&self) -> std::result::Result<(), Failure> {
        if self.is_closed() {
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        self.handoff(Stage::Shutdown, "disconnect", Action::Close(tx), rx)
            .await
    }
}

/// Owns the inbox and, on automatic connections, the driver task.
pub struct Connection {
    handle: Handle,
    inbox: mpsc::Receiver<Incoming>,
    principal: Option<Principal>,
    task: Option<tokio::task::JoinHandle<Result<()>>>,
}
impl std::ops::Deref for Connection {
    type Target = Handle;
    fn deref(&self) -> &Handle {
        &self.handle
    }
}
impl Connection {
    pub fn handle(&self) -> Handle {
        self.handle.clone()
    }
    pub fn principal(&self) -> Option<&Principal> {
        self.principal.as_ref()
    }
    pub async fn incoming(&mut self) -> Option<Incoming> {
        self.inbox.recv().await
    }
    pub fn try_incoming(&mut self) -> Option<Incoming> {
        self.inbox.try_recv().ok()
    }
    pub(crate) fn start(mut self, driver: Driver) -> Self {
        self.task = Some(tokio::spawn(driver));
        self
    }
    /// Stop admitting work, drain already queued data and await channel close.
    /// The deadline covers the entire operation, including the final disconnect.
    pub async fn drain(self, deadline: tokio::time::Instant) -> Shutdown {
        let mut report = Shutdown::default();
        let mut channels = Vec::new();
        let mut events = self.subscribe();
        let closing = async {
            let (tx, rx) = oneshot::channel();
            self.handle.action(Action::Drain(tx)).await?;
            channels = rx.await.map_err(|_| Error::Closed)?;
            while channels.iter().any(|ch| !ch.lock().end) {
                events.changed().await.map_err(|_| Error::Closed)?;
            }
            self.close().await
        };
        match tokio::time::timeout_at(deadline, closing).await {
            Ok(result) => report.error = result.err(),
            Err(_) => {
                report.deadline_elapsed = true;
                report.error = Some(Error::Timeout("connection drain"))
            }
        }
        report.channels = channels.len();
        for ch in channels {
            let p = ch.lock();
            report.unfinished += usize::from(!p.end || p.truncated);
            report.unsent_bytes += p.unsent + p.queued;
            report.unconfirmed_bytes += p.in_flight;
        }
        report
    }
    pub async fn close(mut self) -> Result<()> {
        let sent = self.handle.close().await;
        if let Some(task) = self.task.take() {
            if sent.is_err() {
                task.abort();
                return sent;
            }
            task.await.map_err(|_| Error::Closed)??;
        }
        sent
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort()
        }
    }
}
pub(crate) fn attach<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut transport: Transport<S>,
    limits: Limits,
    principal: Option<Principal>,
    cap: Option<Capacity>,
    slot: Option<OwnedSemaphorePermit>,
    extensions: Vec<String>,
    #[cfg(feature = "observe")] trace: crate::observe::Trace,
) -> Result<(Connection, Driver)> {
    transport.authenticated();
    let (tx, rx) = mpsc::channel(limits.queue_slots);
    let (events, inbox) = mpsc::channel(limits.queue_slots);
    let (notify, state) = watch::channel(Snapshot {
        key_epoch: transport.key_epoch(),
        ..Snapshot::default()
    });
    let limits = Arc::new(limits);
    let owner = Arc::new(());
    let proof = Arc::new(HostProof {
        id: Bytes::copy_from_slice(transport.session_id()),
        claimed: Default::default(),
        negotiated: transport.negotiated().clone(),
        #[cfg(feature = "agent")]
        key: Bytes::copy_from_slice(transport.initial_host_blob()),
        #[cfg(feature = "agent")]
        signature: Bytes::copy_from_slice(transport.initial_signature()),
    });
    let mut mux = mux::Mux::new(
        limits.clone(),
        events,
        principal.clone(),
        cap,
        owner.clone(),
    )?;
    let handle = Handle {
        memory: mux.memory.clone(),
        tx,
        state,
        proof,
        limits: limits.clone(),
        owner: owner.clone(),
    };
    #[cfg(feature = "observe")]
    trace.mark(crate::observe::Phase::Connected);
    let end = FinalState(
        notify.clone(),
        None,
        #[cfg(feature = "observe")]
        trace,
    );
    mux.extensions = extensions;
    let driver = async move {
        let mut end = end;
        let outcome = driver::run(transport, rx, notify, mux, slot).await;
        end.1 = Some(match &outcome {
            Ok(()) => Termination::Local,
            Err(Error::PeerClosed(reason)) => Termination::Remote(*reason),
            Err(Error::Io(io)) => Termination::Io(io.kind(), io.raw_os_error()),
            Err(Error::Timeout(_)) => Termination::Deadline,
            Err(Error::Protocol(_) | Error::Crypto(_)) => Termination::Protocol,
            Err(_) => Termination::Transport,
        });
        outcome
    };
    Ok((
        Connection {
            handle,
            inbox,
            principal,
            task: None,
        },
        Box::pin(driver),
    ))
}
