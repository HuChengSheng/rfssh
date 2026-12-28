//! Bridge between the executor-free protocol state and application endpoints.
use super::protocol::{Delivery, Effect, Permissions, Verdict, decide, decode};
use super::{
    core::{Flow, Peer},
    *,
};
use crate::{
    Request,
    channel::{ChannelEvent, ChannelRequest, Out, Shared},
    wire::*,
};
use bytes::{Buf, BufMut};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::Ordering;
use std::time::Instant;
use tokio::sync::Notify;

pub(super) struct Mux {
    pub memory: memory::Ledger,
    _storage: memory::Charge,
    pub draining: bool,
    control_streak: u8,
    generation: u64,
    pub extensions: Vec<String>,
    forward_opens: VecDeque<(u64, Bytes)>,
    replies_sent: u64,
    owner: Arc<()>,
    permissions: Permissions,
    pub limits: Arc<Limits>,
    pub wake: Arc<Notify>,
    pub server: bool,
    events: mpsc::Sender<Incoming>,
    cap: Option<Capacity>,
    slots: BTreeMap<u32, Slot>,
    next: u32,
    cursor: u32,
    pub out: VecDeque<Bytes>,
    pub globals: VecDeque<Global>,
    ack: Option<(Global, Instant)>,
    responses: VecDeque<(oneshot::Receiver<Option<Bytes>>, Instant)>,
    pub no_session: bool,
    pub stats: Snapshot,
}
struct Slot {
    agent: bool,
    x11: Option<bool>,
    flow: Flow,
    session: bool,
    shared: Arc<Shared>,
    opening: Option<(oneshot::Sender<Result<Channel>>, Channel)>,
    approval: Option<oneshot::Receiver<std::result::Result<(), Refusal>>>,
    replies: VecDeque<(oneshot::Receiver<bool>, Instant, Grant)>,
    ack: Option<(oneshot::Sender<bool>, Instant, Grant)>,
    deadline: Option<Instant>,
    _permit: Option<OwnedSemaphorePermit>,
}
#[derive(Clone, Copy)]
enum Grant {
    None,
    Agent,
    X11(bool),
}
impl Grant {
    fn from_request(name: &str, body: &Bytes) -> Self {
        match name {
            "auth-agent-req@openssh.com" if cfg!(feature = "agent-forward") => Self::Agent,
            "x11-req" if cfg!(feature = "x11") => Self::X11(body.first().is_some_and(|b| *b != 0)),
            _ => Self::None,
        }
    }
    fn commit(self, agent: &mut bool, x11: &mut Option<bool>) {
        match self {
            Self::Agent => *agent = true,
            Self::X11(single) => *x11 = Some(single),
            Self::None => {}
        }
    }
}
impl Slot {
    fn pending(&self) -> bool {
        self.opening.is_some() || self.approval.is_some()
    }
    fn poll(&mut self, now: Instant, limits: &Limits) -> Result<Option<Bytes>> {
        let Some(peer) = self.flow.peer else {
            if self.deadline.is_some_and(|d| d <= now) {
                return Err(Error::Timeout("unanswered channel open"));
            }
            return Ok(None);
        };
        let dest = peer.id;
        if self.flow.closing {
            if self.deadline.is_some_and(|d| d <= now) {
                return Err(Error::Timeout("unanswered channel close"));
            }
            return Ok(None);
        }
        let ack_due = self.ack.as_ref().is_some_and(|(_, at, _)| *at <= now);
        if self.replies.is_empty()
            && !ack_due
            && !self.deadline.is_some_and(|d| d <= now)
            && !self.shared.runnable.load(Ordering::Acquire)
        {
            return Ok(None);
        }
        let mut p = self.shared.lock();
        // Writers and consumers signal while holding the same mutex, so
        // clearing here cannot lose a concurrent enqueue.
        self.shared.runnable.store(false, Ordering::Relaxed);
        if ack_due {
            p.abort = true
        }
        if p.finish && self.deadline.is_none() {
            self.deadline = Some(now + limits.close)
        }
        if p.abort || self.deadline.is_some_and(|d| d <= now) {
            p.stop(true);
            self.flow.closing = true;
            self.deadline = Some(now + limits.close);
            return Ok(Some(Packet::new(CLOSE).number(dest).finish()));
        }
        if let Some((rx, deadline, grant)) = self.replies.front_mut() {
            let decision = decide(now, *deadline, read_decision(rx), false);
            if let Some(allow) = decision {
                if allow {
                    grant.commit(&mut self.agent, &mut self.x11)
                }
                self.replies.pop_front();
                self.shared.runnable.store(true, Ordering::Release);
                return Ok(Some(
                    Packet::new(if allow { SUCCESS } else { FAILURE })
                        .number(dest)
                        .finish(),
                ));
            }
        }
        if p.consumed > 0 && !self.flow.eof && p.consumed >= p.refill_at {
            let delta = self.flow.release(std::mem::take(&mut p.consumed))?;
            p.refill_at = self.flow.refill_at();
            self.shared
                .runnable
                .store(!p.tx.is_empty() || p.finish, Ordering::Release);
            return Ok(Some(
                Packet::new(ADJUST).number(dest).number(delta).finish(),
            ));
        }
        let mut used = 0;
        let msg = match p.tx.pop_front() {
            Some(Out::Data(code, mut bytes)) => {
                let header = if code.is_some() { 13 } else { 9 };
                let n = self.flow.reserve(bytes.len() - header);
                if n == 0 {
                    p.tx.push_front(Out::Data(code, bytes));
                    return Ok(None);
                }
                p.queued -= n;
                self.shared.queued.store(p.queued, Ordering::Relaxed);
                p.in_flight += n;
                p.dirty = true;
                self.shared.runnable.store(
                    !bytes.is_empty() && (n + header < bytes.len() || !p.tx.is_empty() || p.finish),
                    Ordering::Release,
                );
                let mut fields = &mut bytes[..header];
                fields.put_u8(if code.is_some() { EXTENDED } else { DATA });
                fields.put_u32(dest);
                if let Some(c) = code {
                    fields.put_u32(c)
                }
                fields.put_u32(n as u32);
                if n + header == bytes.len() {
                    return Ok(Some(bytes.freeze()));
                }
                // A partial window only transmits the prefix. The next header
                // occupies the final header-sized bytes already transmitted.
                let frame = Bytes::copy_from_slice(&bytes[..header + n]);
                bytes.advance(n);
                p.tx.push_front(Out::Data(code, bytes));
                return Ok(Some(frame));
            }
            Some(Out::Request { name, data, reply }) => {
                if self.ack.is_some() && reply.is_some() {
                    p.tx.push_front(Out::Request { name, data, reply });
                    return Ok(None);
                }
                used = data.len();
                let msg = Packet::confidential(REQUEST, 10 + name.len() + data.len())
                    .number(dest)
                    .string(&name)
                    .flag(reply.is_some())
                    .raw(&data);
                if let Some(tx) = reply {
                    self.ack = Some((tx, now + limits.request, Grant::from_request(&name, &data)))
                }
                msg
            }
            Some(Out::Eof) => Packet::new(EOF).number(dest),
            None if p.finish && self.replies.is_empty() => {
                self.flow.closing = true;
                self.deadline = Some(now + limits.close);
                Packet::new(CLOSE).number(dest)
            }
            None => return Ok(None),
        };
        p.queued -= used;
        self.shared.queued.store(p.queued, Ordering::Relaxed);
        p.in_flight += used;
        p.dirty = true;
        self.shared
            .runnable
            .store(!p.tx.is_empty() || p.finish, Ordering::Release);
        Ok(Some(msg.finish()))
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        self.shared.lock().stop(true)
    }
}

impl Mux {
    pub fn drain(&mut self) -> Vec<Arc<Shared>> {
        self.draining = true;
        self.slots
            .values()
            .map(|slot| {
                slot.shared.lock().finish = true;
                slot.shared.runnable.store(true, Ordering::Release);
                slot.shared.clone()
            })
            .collect()
    }
    pub fn new(
        limits: Arc<Limits>,
        events: mpsc::Sender<Incoming>,
        principal: Option<Principal>,
        cap: Option<Capacity>,
        owner: Arc<()>,
    ) -> Result<Self> {
        let memory = memory::Ledger::new(&limits, cap.as_ref());
        let storage = memory.connection(&limits)?;
        Ok(Self {
            memory,
            _storage: storage,
            draining: false,
            control_streak: 0,
            generation: 0,
            extensions: vec![],
            forward_opens: VecDeque::new(),
            replies_sent: 0,
            limits,
            wake: Arc::new(Notify::new()),
            events,
            server: principal.is_some(),
            permissions: Permissions {
                server: principal.is_some(),
                pty: principal.as_ref().is_some_and(Principal::permits_pty),
                agent: principal
                    .as_ref()
                    .is_some_and(Principal::permits_agent_forwarding),
                x11: principal.as_ref().is_some_and(Principal::permits_x11),
                forwarding: principal
                    .as_ref()
                    .is_some_and(Principal::permits_forwarding),
            },
            owner,
            cap,
            slots: BTreeMap::new(),
            next: 0,
            cursor: 0,
            out: VecDeque::new(),
            globals: VecDeque::new(),
            ack: None,
            responses: VecDeque::new(),
            no_session: false,
            stats: Snapshot::default(),
        })
    }
    fn allocate(&mut self, session: bool, now: Instant) -> Result<(u32, Slot, Channel)> {
        if self.draining {
            return Err(Error::Closed);
        }
        let l = &self.limits;
        if self.slots.len() >= l.max_channels
            || self.slots.values().filter(|s| s.pending()).count() >= l.max_opening
        {
            return Err(Error::Limit("channels"));
        }
        let permit = self
            .cap
            .as_ref()
            .map(|c| {
                c.channels
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Error::Limit("global channels"))
            })
            .transpose()?;
        while self.slots.contains_key(&self.next) {
            self.next = self.next.wrapping_add(1)
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        let remaining = l.receive_budget
            - self
                .slots
                .values()
                .map(|s| s.flow.target as usize)
                .sum::<usize>();
        // Leave at least a small window for each potential subsequent channel.
        let reserve = (l.receive_budget / l.max_channels)
            .min(l.window as usize)
            .min(16384);
        let window = (l.window as usize)
            .min(remaining.saturating_sub(reserve * (l.max_channels - self.slots.len() - 1)));
        if window == 0 {
            return Err(Error::Limit("connection receive budget"));
        }
        let budget = (window + l.write_budget / l.max_channels) as u32;
        let bytes = self
            .cap
            .as_ref()
            .and_then(|c| c.bytes.as_ref())
            .map(|b| {
                b.clone()
                    .try_acquire_many_owned(budget)
                    .map_err(|_| Error::Limit("global channel bytes"))
            })
            .transpose()?;
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::Limit("channel generation"))?;
        let storage = self.memory.channel(window, l)?;
        let (shared, ch) = Channel::pair(id, self.generation, l, &self.wake, bytes, storage);
        let slot = Slot {
            agent: false,
            x11: None,
            flow: Flow::new(window as u32, l.max_packet),
            session,
            shared,
            opening: None,
            approval: None,
            replies: VecDeque::new(),
            ack: None,
            deadline: Some(now + l.request),
            _permit: permit,
        };
        Ok((id, slot, ch))
    }
    // A return channel is permitted only while an approving session is live.
    fn consume_delegation(&mut self, kind: &ChannelKind) -> bool {
        match kind {
            ChannelKind::Agent => self.slots.values().any(|s| s.agent && !s.flow.closing),
            ChannelKind::X11 { .. } => {
                if let Some(s) = self
                    .slots
                    .values_mut()
                    .find(|s| s.x11.is_some() && !s.flow.closing)
                {
                    if s.x11 == Some(true) {
                        s.x11 = None
                    }
                    true
                } else {
                    false
                }
            }
            _ => true,
        }
    }
    pub fn open(
        &mut self,
        kind: ChannelKind,
        answer: oneshot::Sender<Result<Channel>>,
        now: Instant,
    ) {
        if answer.is_closed() {
            return;
        }
        let session = kind == ChannelKind::Session;
        if !kind.allowed(self.server)
            || (self.no_session && session)
            || !self.consume_delegation(&kind)
        {
            let _ = answer.send(Err(Error::Denied("channel type or missing grant")));
            return;
        }
        let (id, mut slot, ch) = match self.allocate(session, now) {
            Ok(parts) => parts,
            Err(e) => {
                let _ = answer.send(Err(e));
                return;
            }
        };
        let packet = match kind.encode(id, slot.flow.target, slot.flow.packet) {
            Ok(p) => p,
            Err(e) => {
                let _ = answer.send(Err(e));
                return;
            }
        };
        // Publish ownership only after the peer commits OPEN_CONFIRMATION.
        slot.opening = Some((answer, ch));
        self.slots.insert(id, slot);
        if matches!(
            kind,
            ChannelKind::ForwardedTcp { .. } | ChannelKind::ForwardedUnix { .. }
        ) && !self.responses.is_empty()
        {
            self.forward_opens
                .push_back((self.replies_sent + self.responses.len() as u64, packet));
        } else {
            self.out.push_back(packet)
        }
    }
    fn incoming(&mut self, peer: Peer, kind: ChannelKind, now: Instant) -> Result<()> {
        if self.no_session && kind == ChannelKind::Session {
            return Err(Error::Protocol("session after no-more-sessions"));
        }
        if self
            .slots
            .values()
            .any(|s| s.flow.peer.is_some_and(|p| p.id == peer.id))
        {
            return Err(Error::Protocol("duplicate peer channel"));
        }
        if matches!(&kind,ChannelKind::Extension{name,..} if !self.extensions.contains(name))
            || !kind.allowed(!self.server)
            || !self.consume_delegation(&kind)
            || (!matches!(kind, ChannelKind::Session)
                && self.server
                && !self.permissions.forwarding)
        {
            self.out.push_back(reject(peer.id, 3));
            return Ok(());
        }
        let Ok((id, mut slot, channel)) = self.allocate(kind == ChannelKind::Session, now) else {
            self.out.push_back(reject(peer.id, 4));
            return Ok(());
        };
        slot.flow.confirm(peer)?;
        let (reply, rx) = Reply::pair(&self.wake);
        slot.approval = Some(rx);
        let _ = self.events.try_send(Incoming::Channel(OpenRequest {
            owner: self.owner.clone(),
            kind,
            channel,
            reply,
        }));
        self.slots.insert(id, slot);
        Ok(())
    }
    fn global_in(&mut self, name: String, want: bool, data: Bytes, now: Instant) -> Result<()> {
        if self.responses.len() >= self.limits.queue_slots {
            return Err(Error::Limit("global queue"));
        }
        let reply = if want {
            let (tx, rx) = Reply::pair(&self.wake);
            self.responses.push_back((rx, now + self.limits.request));
            Some(tx)
        } else {
            None
        };
        let request = GlobalRequest {
            memory: self.memory.clone(),
            _charge: self.memory.control(name.len() + data.len())?,
            owner: self.owner.clone(),
            name,
            data: Bytes::copy_from_slice(&data),
            reply,
        };
        match request.name.as_str() {
            "keepalive@openssh.com" => {
                let _ = request.accept(Bytes::new());
            }
            "tcpip-forward" | "streamlocal-forward@openssh.com" if !self.permissions.forwarding => {
                let _ = request.reject();
            }
            "no-more-sessions@openssh.com" if self.server => {
                self.no_session = true;
                let _ = request.accept(Bytes::new());
            }
            _ => {
                let _ = self.events.try_send(Incoming::Global(request));
            }
        }
        Ok(())
    }
    fn global_reply(&mut self, ok: bool, mut r: Reader) -> Result<()> {
        let Some((mut g, _)) = self.ack.take() else {
            return Err(Error::Protocol("unsolicited global response"));
        };
        if !ok {
            r.done()?
        }
        let answer = if ok {
            Ok(r.0.clone())
        } else {
            Err(Error::Denied("global request"))
        };
        if g.cleanup && !ok && g.name != "keepalive@openssh.com" {
            return Err(Error::Incomplete("cancel remote forwarding"));
        }
        let abandoned = g.reply.take().is_some_and(|tx| tx.send(answer).is_err());
        if abandoned && ok {
            let mut old = Reader(g.data);
            let cleanup = match g.name.as_str() {
                "tcpip-forward" => {
                    let host = old.string(255)?;
                    let mut port = old.port()?;
                    if port == 0 {
                        port = r.port()?;
                    }
                    Some((
                        "cancel-tcpip-forward",
                        Packet::new(0)
                            .string(host)
                            .number(port.into())
                            .finish()
                            .slice(1..),
                    ))
                }
                "streamlocal-forward@openssh.com" => {
                    Some(("cancel-streamlocal-forward@openssh.com", old.0))
                }
                _ => None,
            };
            if let Some((name, data)) = cleanup {
                self.globals.push_front(Global {
                    want_reply: true,
                    name: name.into(),
                    data,
                    reply: None,
                    cleanup: true,
                })
            }
        }
        Ok(())
    }
    pub fn input(&mut self, packet: Bytes, now: Instant) -> Result<()> {
        self.stats.received = self.stats.received.saturating_add(packet.len() as u64);
        let (id, frame) = match decode(packet)? {
            Effect::Ignore => return Ok(()),
            Effect::Global {
                name,
                want_reply,
                payload,
            } => return self.global_in(name, want_reply, payload, now),
            Effect::GlobalResult { success, payload } => {
                return self.global_reply(success, Reader(payload));
            }
            Effect::Open { peer, kind } => return self.incoming(peer, kind, now),
            Effect::Refuse {
                local: id,
                reason: code,
            } => {
                let mut s = self
                    .slots
                    .remove(&id)
                    .ok_or(Error::Protocol("unknown channel"))?;
                let (reply, _ch) = s
                    .opening
                    .take()
                    .ok_or(Error::Protocol("unexpected refusal"))?;
                let _ = reply.send(Err(Error::OpenFailure(code)));
                return Ok(());
            }
            Effect::Confirm { local: id, peer } => {
                if self
                    .slots
                    .values()
                    .any(|s| s.flow.peer.is_some_and(|p| p.id == peer.id))
                {
                    return Err(Error::Protocol("duplicate peer id"));
                }
                let s = self
                    .slots
                    .get_mut(&id)
                    .ok_or(Error::Protocol("unknown channel"))?;
                let (reply, ch) = s
                    .opening
                    .take()
                    .ok_or(Error::Protocol("unexpected confirmation"))?;
                s.flow.confirm(peer)?;
                s.deadline = None;
                if reply.send(Ok(ch)).is_err() {
                    s.shared.lock().abort = true;
                    s.shared.runnable.store(true, Ordering::Release)
                }
                return Ok(());
            }
            Effect::Channel(id, frame) => (id, frame),
        };
        let s = self
            .slots
            .get_mut(&id)
            .ok_or(Error::Protocol("unregistered channel"))?;
        if s.pending() {
            return Err(Error::Protocol("unconfirmed channel"));
        }
        let request_charge = match &frame {
            super::protocol::Inbound::Request { name, payload, .. } => {
                Some(self.memory.control(name.len() + payload.len())?)
            }
            _ => None,
        };
        let mut p = s.shared.lock();
        let delivery = s
            .flow
            .receive(frame, self.permissions, s.session, p.finish)?;
        match delivery {
            Delivery::Ignore => {}
            Delivery::Close { reply } => {
                if let Some(bytes) = reply {
                    self.out.push_back(bytes)
                }
                p.stop(false);
                drop(p);
                self.slots.remove(&id);
                return Ok(());
            }
            Delivery::Credit => {
                if !p.tx.is_empty() || p.finish || p.abort || p.consumed >= p.refill_at {
                    s.shared.runnable.store(true, Ordering::Release)
                }
            }
            Delivery::Data(ext, data) => {
                p.refill_at = s.flow.refill_at();
                if p.consumed >= p.refill_at {
                    s.shared.runnable.store(true, Ordering::Release)
                }
                if p.rx.len() >= crate::channel::segment_limit(self.limits.queue_slots) {
                    p.abort = true;
                    s.shared.runnable.store(true, Ordering::Release);
                } else {
                    p.push(match ext {
                        Some(code) => ChannelEvent::Extended { code, data },
                        None => ChannelEvent::Data(data),
                    })
                }
            }
            Delivery::End => {
                p.eof_in = true;
                p.push(ChannelEvent::Eof)
            }
            Delivery::Answer(accepted) => {
                s.shared.runnable.store(true, Ordering::Release);
                let (tx, _, grant) = s
                    .ack
                    .take()
                    .ok_or(Error::Protocol("unsolicited channel reply"))?;
                if tx.send(accepted).is_ok() && accepted {
                    grant.commit(&mut s.agent, &mut s.x11)
                }
            }
            Delivery::Decide { want, .. } | Delivery::Reject { want } => {
                if s.replies.len() >= self.limits.queue_slots
                    || p.rx.len() >= crate::channel::segment_limit(self.limits.queue_slots)
                {
                    p.abort = true;
                    s.shared.runnable.store(true, Ordering::Release);
                    return Ok(());
                }
                let grant = match &delivery {
                    Delivery::Decide {
                        request: Request::X11 { single, .. },
                        ..
                    } => Grant::X11(*single),
                    Delivery::Decide {
                        request: Request::Agent,
                        ..
                    } => Grant::Agent,
                    _ => Grant::None,
                };
                let answer = if want {
                    let (tx, rx) = Reply::pair(&self.wake);
                    s.replies.push_back((rx, now + self.limits.request, grant));
                    Some(tx)
                } else {
                    None
                };
                if let Delivery::Decide { request, .. } = delivery {
                    let charge =
                        request_charge.ok_or(Error::Protocol("channel request accounting"))?;
                    p.push(ChannelEvent::Request(ChannelRequest {
                        request,
                        answer,
                        _charge: charge,
                    }));
                }
            }
        }
        Ok(())
    }

    pub fn next(&mut self, now: Instant) -> Result<Option<(Bytes, Option<u32>)>> {
        // Offer a channel turn even with sustained global control activity.
        if self.control_streak >= 4 {
            self.control_streak = 0;
            if let Some(packet) = self.channel_turn(now)? {
                return Ok(Some(packet));
            }
        }
        self.control_streak += 1;
        if self.ack.as_ref().is_some_and(|(_, due)| *due <= now) {
            return Err(Error::Timeout("global reply"));
        }
        if let Some((rx, d)) = self.responses.front_mut() {
            let response = decide(now, *d, read_decision(rx), None);
            if let Some(data) = response {
                self.responses.pop_front();
                self.replies_sent += 1;
                let msg = match data {
                    Some(b) => Packet::new(81).raw(&b),
                    None => Packet::new(82),
                };
                return Ok(Some((msg.finish(), None)));
            }
        }
        if self
            .forward_opens
            .front()
            .is_some_and(|(n, _)| *n <= self.replies_sent)
            && let Some((_, msg)) = self.forward_opens.pop_front()
        {
            return Ok(Some((msg, None)));
        }
        if let Some(msg) = self.out.pop_front() {
            return Ok(Some((msg, None)));
        }
        if self.ack.is_none() {
            while let Some(g) = self.globals.pop_front() {
                if g.reply.as_ref().is_some_and(oneshot::Sender::is_closed) {
                    continue;
                }
                if g.name == "no-more-sessions@openssh.com" {
                    self.no_session = true
                }
                let want = g.want_reply;
                let packet = Packet::new(80)
                    .string(&g.name)
                    .flag(want)
                    .raw(&g.data)
                    .finish();
                if want {
                    self.ack = Some((g, now + self.limits.request))
                } else if let Some(tx) = g.reply {
                    let _ = tx.send(Ok(Bytes::new()));
                }
                return Ok(Some((packet, None)));
            }
        }
        self.control_streak = 0;
        self.channel_turn(now)
    }
    fn channel_turn(&mut self, now: Instant) -> Result<Option<(Bytes, Option<u32>)>> {
        // No channel-table copy per packet. Each turn consumes at most one
        // 32 KiB quantum, bounded by peer credit and packet limits.
        let mut start = self.cursor;
        for _ in 0..self.slots.len() {
            let Some((&id, _)) = self
                .slots
                .range(start..)
                .next()
                .or_else(|| self.slots.first_key_value())
            else {
                break;
            };
            start = id.wrapping_add(1);
            let Some(s) = self.slots.get_mut(&id) else {
                continue;
            };
            if let Some(rx) = s.approval.as_mut() {
                let deadline = s
                    .deadline
                    .ok_or(Error::Protocol("approval without deadline"))?;
                let Some(allow) =
                    decide(now, deadline, read_decision(rx), Err(Refusal::Prohibited))
                else {
                    continue;
                };
                let dest = s.flow.peer.ok_or(Error::Protocol("missing peer"))?.id;
                s.approval = None;
                s.deadline = None;
                self.cursor = start;
                let packet = match allow {
                    Ok(()) => Packet::new(CONFIRM)
                        .number(dest)
                        .number(id)
                        .number(s.flow.target)
                        .number(s.flow.packet)
                        .finish(),
                    Err(reason) => {
                        self.slots.remove(&id);
                        reject(dest, reason as u32)
                    }
                };
                return Ok(Some((packet, None)));
            }
            if let Some(msg) = s.poll(now, &self.limits)? {
                self.cursor = id.wrapping_add(1);
                return Ok(Some((msg, Some(id))));
            }
        }
        Ok(None)
    }
    pub fn written(&mut self, id: Option<u32>, len: usize) {
        self.stats.sent = self.stats.sent.saturating_add(len as u64);
        if let Some(s) = id.and_then(|id| self.slots.get(&id)) {
            let mut p = s.shared.lock();
            p.in_flight = 0;
            p.written()
        }
    }
    pub fn sample(&mut self, epoch: u64) -> Snapshot {
        let mut stats = Snapshot {
            reserved_memory: self.memory.used(),
            key_epoch: epoch,
            ..self.stats
        };
        for s in self.slots.values() {
            if s.pending() {
                stats.opening += 1
            } else if s.flow.closing {
                stats.closing += 1
            } else {
                stats.active += 1
            }
            stats.queued_bytes += s.shared.queued.load(Ordering::Relaxed);
        }
        stats
    }
}
fn read_decision<T>(rx: &mut oneshot::Receiver<T>) -> Verdict<T> {
    match rx.try_recv() {
        Ok(v) => Verdict::Complete(v),
        Err(oneshot::error::TryRecvError::Empty) => Verdict::Waiting,
        Err(oneshot::error::TryRecvError::Closed) => Verdict::Dropped,
    }
}
fn reject(dest: u32, reason: u32) -> Bytes {
    Packet::new(REJECT)
        .number(dest)
        .number(reason)
        .string("channel unavailable")
        .string("en")
        .finish()
}

#[cfg(test)]
mod replay {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    fn session(now: Instant) -> Result<(Mux, Channel)> {
        let (tx, _inbox) = mpsc::channel(1);
        let mut mux = Mux::new(Arc::new(Limits::default()), tx, None, None, Arc::new(()))?;
        let (id, mut slot, channel) = mux.allocate(true, now)?;
        slot.flow.confirm(Peer {
            id: 17,
            credit: 8192,
            packet: 1024,
        })?;
        slot.deadline = None;
        mux.slots.insert(id, slot);
        Ok((mux, channel))
    }

    async fn close_during_shutdown(mut mux: Mux, ch: &mut Channel, now: Instant) -> Result<()> {
        let close = Packet::new(CLOSE).number(ch.id()).finish();
        // Queue stdin EOF, then receive CLOSE before the driver's next write turn.
        let (shutdown, received) = tokio::join!(
            biased;
            ch.shutdown(),
            async { mux.input(close, now) }
        );
        received?;
        shutdown.map_err(Error::from)
    }

    #[tokio::test]
    async fn peer_close_supersedes_pending_eof_and_preserves_output() -> Result<()> {
        let now = Instant::now();
        let (mut mux, mut ch) = session(now)?;
        let id = ch.id();
        mux.input(Packet::new(DATA).number(id).string("fixture").finish(), now)?;
        mux.input(
            Packet::new(REQUEST)
                .number(id)
                .string("exit-status")
                .flag(false)
                .number(1)
                .finish(),
            now,
        )?;
        mux.input(Packet::new(EOF).number(id).finish(), now)?;
        close_during_shutdown(mux, &mut ch, now).await?;
        assert!(!ch.incomplete());
        assert!(matches!(ch.next_event().await, Some(ChannelEvent::Data(b)) if b == "fixture"));
        let Some(ChannelEvent::Request(r)) = ch.next_event().await else {
            return Err(Error::Incomplete("missing exit status"));
        };
        assert!(matches!(r.request, Request::ExitStatus(1)));
        assert!(matches!(ch.next_event().await, Some(ChannelEvent::Eof)));
        assert!(matches!(ch.next_event().await, Some(ChannelEvent::Closed)));
        Ok(())
    }

    #[tokio::test]
    async fn peer_close_still_reports_unsent_data_and_requests() -> Result<()> {
        for data in [true, false] {
            let now = Instant::now();
            let (mux, mut ch) = session(now)?;
            if data {
                ch.write_all(b"input").await?;
            } else {
                ch.notify(Request::Shell)?;
            }
            let shutdown = close_during_shutdown(mux, &mut ch, now).await;
            assert!(
                matches!(shutdown, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::BrokenPipe)
            );
            assert!(ch.incomplete());
            assert_eq!(ch.close_report().unsent, if data { 5 } else { 0 });
        }
        Ok(())
    }

    #[test]
    fn late_open_and_delayed_close_use_injected_time() -> Result<()> {
        let (tx, _inbox) = mpsc::channel(1);
        let mut mux = Mux::new(Arc::new(Limits::default()), tx, None, None, Arc::new(()))?;
        let start = Instant::now();
        let (sender, receiver) = oneshot::channel();
        mux.open(ChannelKind::Session, sender, start);
        let (packet, _) = mux.next(start)?.ok_or(Error::Closed)?;
        assert_eq!(packet, ChannelKind::Session.encode(0, 512 * 1024, 32768)?);
        drop(receiver);
        let confirm = Packet::new(CONFIRM)
            .number(0)
            .number(17)
            .number(8192)
            .number(1024)
            .finish();
        mux.input(confirm, start)?;
        assert_eq!(
            mux.next(start)?.map(|item| item.0),
            Some(Packet::new(CLOSE).number(17).finish())
        );
        assert_eq!(mux.sample(1).closing, 1);
        assert!(mux.next(start + Duration::from_secs(4))?.is_none());
        assert!(matches!(
            mux.next(start + Duration::from_secs(6)),
            Err(Error::Timeout(_))
        ));
        Ok(())
    }
    #[test]
    fn global_replies_and_ownership_are_ordered_without_a_runtime() -> Result<()> {
        let (tx, mut inbox) = mpsc::channel(2);
        let mut mux = Mux::new(Arc::new(Limits::default()), tx, None, None, Arc::new(()))?;
        let now = Instant::now();
        for name in ["a@example.test", "b@example.test"] {
            mux.input(Packet::new(80).string(name).flag(true).finish(), now)?;
        }
        let Ok(Incoming::Global(first)) = inbox.try_recv() else {
            return Err(Error::Closed);
        };
        let Ok(Incoming::Global(second)) = inbox.try_recv() else {
            return Err(Error::Closed);
        };
        second.accept(Bytes::new())?;
        assert!(mux.next(now)?.is_none());
        first.reject()?;
        assert_eq!(mux.next(now)?.map(|v| v.0), Some(Packet::new(82).finish()));
        assert_eq!(mux.next(now)?.map(|v| v.0), Some(Packet::new(81).finish()));
        Ok(())
    }
}
