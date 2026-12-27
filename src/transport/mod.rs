//! SSH-2 key exchange and authenticated binary packets.
//!
//! Client callers must validate the presented host identity against the
//! intended destination before sending credentials. The transport verifies
//! possession of that key and requires its continuity across rekeys.

mod exchange;
mod negotiation;
mod packet;
mod policy;
#[cfg(any(feature = "server", feature = "client"))]
pub mod rotation;
#[cfg(test)]
mod tests;

use std::{
    collections::VecDeque,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::identity::{KeyPair, OpenSshCertificate, PublicIdentity};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use ssh_key::PrivateKey;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    time::{Instant as TokioInstant, timeout_at},
};

use crate::{Error, Result};
use exchange::{Epoch, Exchange};
pub use negotiation::Negotiated;
use negotiation::{EXT_INFO, KEXINIT, NEWKEYS, make_offer, negotiate};
use packet::Direction;
pub use policy::{Cipher, EffectivePolicy, Policy, StrictKex};

const READ_AHEAD: usize = 512 * 1024;
const REKEY_TIMEOUT: Duration = Duration::from_secs(30);

// Clock conversion stays at the driver boundary. State receives an explicit
// monotonic instant for every transition and never reads the runtime clock.
fn now() -> Instant {
    TokioInstant::now().into_std()
}

/// Encrypted SSH packet stream. Use a single owner to serialize the operations.
/// If an operation returns a transport error, discard the connection.
pub struct Transport<S> {
    io: Io<S>,
    state: State,
    epoch: Epoch,
    deferred: VecDeque<Bytes>,
    deferred_bytes: usize,
}

struct Io<S> {
    read_slab: usize,
    rx: ReadHalf<S>,
    tx: WriteHalf<S>,
    incoming: BytesMut,
    outgoing: BytesMut,
    needs_flush: bool,
    eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Io<S> {
    fn new(io: S) -> Self {
        let (rx, tx) = tokio::io::split(io);
        Self {
            rx,
            tx,
            incoming: BytesMut::new(),
            read_slab: 0,
            outgoing: BytesMut::new(),
            needs_flush: false,
            eof: false,
        }
    }

    async fn fill(
        rx: &mut ReadHalf<S>,
        input: &mut BytesMut,
        read_slab: &mut usize,
    ) -> Result<usize> {
        // A normal 32 KiB data message also has an SSH header, padding and
        // authentication tag. Read the whole frame with one syscall if ready.
        let budget = (READ_AHEAD - input.len()).min(65536 + 128);
        if budget == 0 {
            return Err(Error::Limit("SSH read-ahead"));
        }
        // Keep the original allocation bound across split_to(). A sliced
        // BytesMut's reported capacity alone does not include earlier siblings.
        let spare = input.capacity() - input.len();
        if spare < budget.min(32768 + 64) {
            if input.is_empty() && *read_slab > budget {
                *input = BytesMut::with_capacity(budget);
                *read_slab = budget;
            } else if !input.try_reclaim(budget) {
                let mut new = BytesMut::with_capacity(input.len() + budget);
                new.extend_from_slice(input);
                *input = new;
                *read_slab = input.capacity();
            }
        }
        let budget = budget.min(input.capacity() - input.len());
        Ok(rx.read_buf(&mut input.limit(budget)).await?)
    }

    // Read while writing so both endpoints can make progress even on streams
    // with very small buffers. Persist every write offset across cancellation.
    async fn flush(&mut self) -> Result<()> {
        while !self.outgoing.is_empty() {
            tokio::select! {
                biased;
                n=self.tx.write(&self.outgoing), if !self.outgoing.is_empty()=>{
                    let n=n?;
                    if n==0 {return Err(Error::Closed);}
                    if n==self.outgoing.len(){self.outgoing.clear()}else{self.outgoing.advance(n)}
                    self.needs_flush=true;
                }
                n=Self::fill(&mut self.rx,&mut self.incoming,&mut self.read_slab), if !self.eof && self.incoming.len()<READ_AHEAD=>{
                    self.eof=n?==0;
                }
            }
        }
        if self.needs_flush {
            self.tx.flush().await?;
            self.needs_flush = false;
        }
        Ok(())
    }

    async fn more(&mut self) -> Result<()> {
        if self.eof || Self::fill(&mut self.rx, &mut self.incoming, &mut self.read_slab).await? == 0
        {
            return Err(Error::Closed);
        }
        Ok(())
    }

    async fn identify(&mut self, local: &str, client: bool) -> Result<Bytes> {
        self.outgoing.extend_from_slice(local.as_bytes());
        self.outgoing.extend_from_slice(b"\r\n");
        self.flush().await?;
        for _ in 0..=16 {
            loop {
                if let Some(end) = self.incoming.iter().position(|b| *b == b'\n') {
                    if end >= 255 {
                        return Err(Error::Limit("SSH identification line"));
                    }
                    let line = self.incoming.split_to(end + 1).freeze();
                    let mut content = &line[..end];
                    content = content.strip_suffix(b"\r").unwrap_or(content);
                    if client && !content.starts_with(b"SSH-") {
                        break;
                    }
                    let version = content.strip_prefix(b"SSH-2.0-").or_else(|| {
                        if client {
                            content.strip_prefix(b"SSH-1.99-")
                        } else {
                            None
                        }
                    });
                    if version.is_none_or(|s| s.is_empty() || s[0] == b' ')
                        || content.iter().any(|b| b.is_ascii_control())
                    {
                        return Err(Error::Protocol("invalid SSH identification"));
                    }
                    return Ok(line.slice(..content.len()));
                }
                if self.incoming.len() >= 255 {
                    return Err(Error::Limit("SSH identification line"));
                }
                self.more().await?;
            }
        }
        Err(Error::Limit("SSH preamble"))
    }

    async fn read(&mut self, rx: &mut Direction) -> Result<Bytes> {
        loop {
            if let Some(packet) = rx.decode(&mut self.incoming)? {
                // Prevent a tiny queued fragment from pinning a full read slab.
                // Secret-bearing control messages already have zeroizing owners.
                if matches!(packet.first(), Some(94 | 95))
                    && packet.len().saturating_sub(13).saturating_mul(3) < self.read_slab
                {
                    return Ok(Bytes::copy_from_slice(&packet));
                }
                return Ok(packet);
            }
            self.more().await?;
        }
    }
}

enum Phase {
    Idle,
    Offered(Bytes),
    Exchanging(Box<Exchange>),
    NewKeys(Box<(Direction, Epoch)>),
}

struct State {
    policy: Policy,
    key: Option<Arc<PrivateKey>>,
    peer_id: Bytes,
    hosts: Vec<String>,
    phase: Phase,
    skip_guess: bool,
    send_ext: bool,
    allow_ext: bool,
    expect_success: bool,
    server_signatures: Option<String>,
    rx: Direction,
    tx: Direction,
    authenticated: bool,
    deadline: Instant,
    rounds: u64,
}

enum Event {
    Internal,
    Message(Bytes),
    Complete(Box<Epoch>),
}

impl State {
    fn active(&self) -> bool {
        !matches!(self.phase, Phase::Idle)
    }

    fn start(&mut self, now: Instant, out: &mut BytesMut) -> Result<()> {
        if self.active() {
            return Ok(());
        }
        let offer = make_offer(
            &self.policy,
            &self.hosts,
            self.key.is_none(),
            self.rounds == 0,
        )?;
        self.tx.encode(&offer, out)?;
        self.phase = Phase::Offered(offer);
        self.deadline = now + REKEY_TIMEOUT;
        Ok(())
    }

    fn on_offer(
        &mut self,
        now: Instant,
        peer: Bytes,
        previous: Option<&Epoch>,
        out: &mut BytesMut,
    ) -> Result<()> {
        self.start(now, out)?;
        let Phase::Offered(local) = &self.phase else {
            return Err(Error::Protocol("duplicate SSH key exchange"));
        };
        let client = self.key.is_none();
        let previous_strict = previous.map(|epoch| epoch.algorithms.strict);
        let selection = negotiate(&self.policy, &self.hosts, &peer, client, previous_strict)?;
        if previous.is_none() && selection.algorithms.strict && self.rx.seq != 1 {
            return Err(Error::Protocol("strict KEX must start with KEXINIT"));
        }
        let mut ids = [self.policy.id.as_bytes(), &self.peer_id];
        let mut offers = [local.as_ref(), peer.as_ref()];
        if !client {
            ids.reverse();
            offers.reverse();
        }
        self.send_ext = selection.ext_info && !client;
        self.skip_guess = selection.skip_guess;
        let (exchange, init) = Exchange::start(selection, client, ids, offers)?;
        self.phase = Phase::Exchanging(Box::new(exchange));
        if let Some(init) = init {
            self.tx.encode(&init, out)?;
        }
        Ok(())
    }

    /// State transitions and their output packets are committed together.
    /// No await points may occur between consuming an input and updating
    /// the corresponding direction's counters and keys.
    fn step(
        &mut self,
        now: Instant,
        payload: Bytes,
        previous: Option<&Epoch>,
        out: &mut BytesMut,
    ) -> Result<Event> {
        let code = payload[0];
        if code == 1 {
            return Err(Error::PeerClosed(negotiation::Fields(&payload[1..]).u32()?));
        }
        if self.skip_guess {
            if !(30..=49).contains(&code) {
                return Err(Error::Protocol("unexpected KEX guess"));
            }
            self.skip_guess = false;
            return Ok(Event::Internal);
        }
        let first = std::mem::take(&mut self.allow_ext);
        if self.expect_success && code != 52 {
            return Err(Error::Protocol("expected authentication success"));
        }
        self.expect_success = false;
        if code == KEXINIT {
            self.on_offer(now, payload, previous, out)?;
            return Ok(Event::Internal);
        }
        if matches!(code, 2..=4)
            && (previous.is_some()
                || matches!(self.phase, Phase::Offered(_))
                || matches!(&self.phase,Phase::Exchanging(k) if !k.strict()))
        {
            return Ok(Event::Internal);
        }
        if matches!(self.phase, Phase::Idle | Phase::Offered(_)) && previous.is_some() {
            if code == EXT_INFO {
                let client = self.key.is_none();
                if !first && (self.authenticated || !client || self.rounds != 1) {
                    return Err(Error::Protocol("misplaced EXT_INFO"));
                }
                self.expect_success = !first;
                self.server_signatures = negotiation::parse_extensions(&payload[1..], client)?;
                return Ok(Event::Internal);
            }
            if (20..=49).contains(&code) {
                return Err(Error::Protocol("unexpected KEX packet"));
            }
            return Ok(Event::Message(payload));
        }

        match std::mem::replace(&mut self.phase, Phase::Idle) {
            Phase::Exchanging(exchange) => {
                let ready = exchange.finish(
                    payload,
                    previous,
                    self.key.as_deref(),
                    self.policy.certificate.as_ref(),
                )?;
                if let Some(cert) = &ready.epoch.certificate
                    && !self
                        .policy
                        .signatures()
                        .contains(&cert.0.signature().algorithm().as_str())
                {
                    return Err(Error::Denied("host certificate issuer outside policy"));
                }
                if let Some(reply) = ready.reply {
                    self.tx.encode(&reply, out)?;
                }
                self.tx.encode(&[NEWKEYS], out)?;
                self.tx
                    .install(ready.outgoing, ready.epoch.algorithms.strict);
                self.phase = Phase::NewKeys(Box::new((ready.incoming, ready.epoch)));
            }
            Phase::NewKeys(ready) if payload.as_ref() == [NEWKEYS] => {
                let (incoming, epoch) = *ready;
                self.rx.install(incoming, epoch.algorithms.strict);
                self.allow_ext = previous.is_none();
                // Enqueue the first encrypted packet here. The first caller
                // operation flushes it before user traffic. Finishing the
                // handshake itself never waits for an optional extension to
                // drain into a peer that has already received NEWKEYS.
                if self.send_ext {
                    self.tx
                        .encode(&negotiation::extensions(&self.policy), out)?;
                }
                self.deadline = now + self.policy.age;
                self.rounds += 1;
                return Ok(Event::Complete(Box::new(epoch)));
            }
            _ => return Err(Error::Protocol("unexpected key exchange message")),
        }
        Ok(Event::Internal)
    }
}

/// Begin a client handshake using an existing reliable byte stream. Verify
/// the returned host key or host certificate before beginning user auth.
pub async fn client<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S,
    policy: Policy,
) -> Result<Transport<S>> {
    handshake(io, policy, None).await
}

/// Begin a server handshake. Only algorithms matching the actual signing
/// identity and the configured policy are advertised.
pub async fn server<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S,
    policy: Policy,
    key: impl Into<KeyPair>,
) -> Result<Transport<S>> {
    handshake(io, policy, Some(key.into().into_inner())).await
}

async fn handshake<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    policy: Policy,
    key: Option<Arc<PrivateKey>>,
) -> Result<Transport<S>> {
    policy.validate()?;
    let hosts = policy.host_names(key.as_deref())?;
    let mut io = Io::new(stream);
    let peer_id = io.identify(&policy.id, key.is_none()).await?;
    let mut state = State {
        policy,
        key,
        hosts,
        peer_id,
        phase: Phase::Idle,
        skip_guess: false,
        send_ext: false,
        allow_ext: false,
        expect_success: false,
        server_signatures: None,
        rx: Direction::initial(),
        tx: Direction::initial(),
        authenticated: false,
        deadline: now(),
        rounds: 0,
    };
    state.start(now(), &mut io.outgoing)?;
    let epoch = loop {
        io.flush().await?;
        let msg = io.read(&mut state.rx).await?;
        if let Event::Complete(epoch) = state.step(now(), msg, None, &mut io.outgoing)? {
            break *epoch;
        }
    };
    Ok(Transport {
        io,
        state,
        epoch,
        deferred: VecDeque::new(),
        deferred_bytes: 0,
    })
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Transport<S> {
    /// The initial SSH session identifier, which persists across rekeys.
    pub fn session_id(&self) -> &[u8] {
        &self.epoch.session_id
    }
    /// Exact SSH host-key or certificate blob from the initial exchange,
    /// without the string length. Use after successful host verification.
    pub fn initial_host_blob(&self) -> &[u8] {
        &self.epoch.initial_host_blob
    }
    /// Original SSH host signature over the session identifier. Rekeying
    /// preserves this proof for OpenSSH agent session binding.
    pub fn initial_signature(&self) -> &[u8] {
        &self.epoch.initial_signature
    }
    /// Public key that verified or produced the server's SSH exchange proof.
    pub fn host_key(&self) -> &PublicIdentity {
        &self.epoch.host
    }
    /// Host certificate, when negotiated. Its trust must be checked separately.
    pub fn host_certificate(&self) -> Option<&OpenSshCertificate> {
        self.epoch.certificate.as_ref()
    }
    /// Last received server-sig-algs extension.
    pub fn server_signatures(&self) -> Option<&str> {
        self.state.server_signatures.as_deref()
    }
    /// Locally configured transport and server authentication choices.
    pub fn policy(&self) -> &Policy {
        &self.state.policy
    }
    /// Public algorithm names for the active transport.
    pub fn negotiated(&self) -> &Negotiated {
        &self.epoch.algorithms
    }
    /// Current key epoch, numbered from one.
    pub fn key_epoch(&self) -> u64 {
        self.state.rounds
    }
    /// Peer identification string, excluding its line terminator.
    pub fn peer_identification(&self) -> &[u8] {
        &self.state.peer_id
    }
    /// Mark the USERAUTH_SUCCESS boundary to enable automatic rekeying.
    pub fn authenticated(&mut self) {
        self.state.authenticated = true;
    }

    fn due(&self) -> bool {
        self.state.authenticated
            && !self.state.active()
            && (self.state.rx.bytes >= self.state.policy.read
                || self.state.tx.bytes >= self.state.policy.write
                || now() >= self.state.deadline)
    }

    async fn advance(&mut self) -> Result<Option<Bytes>> {
        if self.due() {
            self.state.start(now(), &mut self.io.outgoing)?;
        }
        self.io.flush().await?;
        let packet = if self.state.active() || self.state.authenticated {
            match timeout_at(
                TokioInstant::from_std(self.state.deadline),
                self.io.read(&mut self.state.rx),
            )
            .await
            {
                Ok(result) => result?,
                Err(_) if self.state.active() => return Err(Error::Timeout("SSH rekey")),
                Err(_) => {
                    self.state.start(now(), &mut self.io.outgoing)?;
                    return Ok(None);
                }
            }
        } else {
            self.io.read(&mut self.state.rx).await?
        };
        match self
            .state
            .step(now(), packet, Some(&self.epoch), &mut self.io.outgoing)?
        {
            Event::Internal => Ok(None),
            Event::Message(msg) => Ok(Some(msg)),
            Event::Complete(epoch) => {
                self.epoch = *epoch;
                Ok(None)
            }
        }
    }

    /// Receive one complete application or authentication payload, including
    /// its message number. Safe to cancel while polling in `tokio::select!`.
    pub async fn recv(&mut self) -> Result<Bytes> {
        if let Some(packet) = self.deferred.pop_front() {
            self.deferred_bytes -= packet.len();
            return Ok(packet);
        }
        loop {
            if let Some(payload) = self.advance().await? {
                return Ok(payload);
            }
        }
    }

    /// Send one application or authentication payload and flush its bytes.
    /// Cancelling a send does not revoke already queued data. Do not replay it.
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.enqueue(payload).await?;
        self.flush_batch().await
    }

    /// The connection driver owns the whole bounded batch. Authentication
    /// and callers of send() retain the one-message flush boundary.
    pub(crate) async fn enqueue(&mut self, payload: &[u8]) -> Result<()> {
        if payload
            .first()
            .is_none_or(|b| matches!(*b, 0 | 7 | 20..=49))
        {
            return Err(Error::Protocol("invalid transport payload"));
        }
        if self.state.active() || self.due() {
            self.rekey().await?;
        }
        self.state.tx.encode(payload, &mut self.io.outgoing)
    }

    pub(crate) async fn flush_batch(&mut self) -> Result<()> {
        self.io.flush().await
    }

    /// Start or join a key exchange. In-flight application messages retain
    /// their order and will be delivered by subsequent `recv` calls.
    pub async fn rekey(&mut self) -> Result<()> {
        self.state.start(now(), &mut self.io.outgoing)?;
        while self.state.active() {
            if let Some(msg) = self.advance().await? {
                if self.deferred.len() >= 1024 || self.deferred_bytes + msg.len() > 4 * 1024 * 1024
                {
                    return Err(Error::Limit("messages in flight during rekey"));
                }
                self.deferred_bytes += msg.len();
                self.deferred.push_back(msg);
            }
        }
        Ok(())
    }
}
