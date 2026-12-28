//! One owner per application direction. Only the driver serializes wire messages.
use crate::{Error, Limits, Request, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::{
    collections::VecDeque,
    future::poll_fn,
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, oneshot},
    time::timeout,
};

pub(crate) struct Reply<T> {
    tx: Option<oneshot::Sender<T>>,
    wake: Arc<Notify>,
}
impl<T> Reply<T> {
    pub(crate) fn pair(wake: &Arc<Notify>) -> (Self, oneshot::Receiver<T>) {
        let (tx, rx) = oneshot::channel();
        (
            Self {
                tx: Some(tx),
                wake: wake.clone(),
            },
            rx,
        )
    }
    pub(crate) fn send(mut self, v: T) -> Result<()> {
        self.tx
            .take()
            .ok_or(Error::Closed)?
            .send(v)
            .map_err(|_| Error::Cancelled)
    }
}
impl<T> Drop for Reply<T> {
    fn drop(&mut self) {
        self.tx.take();
        self.wake.notify_one();
    }
}

pub struct ChannelRequest {
    pub(crate) _charge: crate::connection::memory::Charge,
    pub request: Request,
    pub(crate) answer: Option<Reply<bool>>,
}
impl ChannelRequest {
    pub fn wants_reply(&self) -> bool {
        self.answer.is_some()
    }
    pub fn respond(mut self, ok: bool) -> Result<()> {
        self.answer.take().map_or(Ok(()), |a| a.send(ok))
    }
}
#[non_exhaustive]
pub enum ChannelEvent {
    Data(Bytes),
    Extended { code: u32, data: Bytes },
    Request(ChannelRequest),
    Eof,
    Closed,
}

// One contiguous run of small payloads occupies a single queue position.
// Keep stream boundaries, not SSH packet boundaries. Control messages end a run.
enum Segment {
    Single(ChannelEvent),
    Batch {
        bytes: BytesMut,
        parts: VecDeque<(Option<u32>, usize)>,
    },
}
const MAX_PARTS: usize = 128;
pub(crate) fn segment_limit(slots: usize) -> usize {
    slots.max(32) * 4
}
pub(crate) fn queue_reserve(slots: usize) -> usize {
    // The inline control/data metadata, possible batch stretches and
    // per-request reply slots. VecDeque may round allocation up to a power of two.
    let segments = (segment_limit(slots) + 4).next_power_of_two();
    segments * (size_of::<Segment>() + MAX_PARTS * size_of::<(Option<u32>, usize)>())
        + (slots + 2).next_power_of_two() * (size_of::<Out>() + 512)
}
#[derive(Default)]
pub(crate) struct Input(VecDeque<Segment>);
impl Input {
    pub fn len(&self) -> usize {
        self.0.len()
    }
    fn clear(&mut self) {
        self.0.clear()
    }
    fn push_front(&mut self, event: ChannelEvent) {
        self.0.push_front(Segment::Single(event))
    }
    fn payload(event: &ChannelEvent) -> Option<(Option<u32>, &Bytes)> {
        match event {
            ChannelEvent::Data(b) => Some((None, b)),
            ChannelEvent::Extended { code, data } => Some((Some(*code), data)),
            _ => None,
        }
    }
    fn push_back(&mut self, event: ChannelEvent) {
        if let Some((kind, body)) = Self::payload(&event) {
            if let Some(Segment::Single(last)) = self.0.back()
                && let Some((k, b)) = Self::payload(last)
                && b.len() + body.len() <= crate::wire::MAX_DATA
            {
                let parts = VecDeque::from([(k, b.len())]);
                let bytes = BytesMut::from(b.as_ref());
                self.0.pop_back();
                self.0.push_back(Segment::Batch { bytes, parts });
            }
            if let Some(Segment::Batch { bytes, parts }) = self.0.back_mut()
                && bytes.len() + body.len() <= crate::wire::MAX_DATA
                && parts.len() < MAX_PARTS
            {
                bytes.extend_from_slice(body);
                if let Some((k, n)) = parts.back_mut()
                    && *k == kind
                {
                    *n += body.len()
                } else {
                    parts.push_back((kind, body.len()))
                }
                return;
            }
        }
        self.0.push_back(Segment::Single(event))
    }
    fn pop_front(&mut self) -> Option<ChannelEvent> {
        match self.0.pop_front()? {
            Segment::Single(ev) => Some(ev),
            Segment::Batch {
                mut bytes,
                mut parts,
            } => {
                let (kind, n) = parts.pop_front()?;
                let data = if parts.is_empty() {
                    bytes.freeze()
                } else {
                    let b = Bytes::copy_from_slice(&bytes[..n]);
                    bytes.advance(n);
                    self.0.push_front(Segment::Batch { bytes, parts });
                    b
                };
                Some(match kind {
                    Some(code) => ChannelEvent::Extended { code, data },
                    None => ChannelEvent::Data(data),
                })
            }
        }
    }
}
/// Local accounting at channel shutdown. A completed SSH write does not
/// prove delivery to an application at the far end.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CloseReport {
    pub unsent: usize,
    pub unconfirmed: usize,
    pub incomplete: bool,
    pub peer_eof: bool,
}
pub(crate) enum Out {
    Data(Option<u32>, BytesMut),
    Request {
        name: String,
        data: Bytes,
        reply: Option<oneshot::Sender<bool>>,
    },
    Eof,
}
pub(crate) struct Pipe {
    pub refill_at: usize,
    pub rx: Input,
    pub tx: VecDeque<Out>,
    pub in_flight: usize,
    pub unsent: usize,
    pub consumed: usize,
    pub queued: usize,
    pub eof_in: bool,
    pub eof_out: bool,
    pub end: bool,
    pub abort: bool,
    pub finish: bool,
    pub dirty: bool,
    pub truncated: bool,
    pub reader: Option<Waker>,
    pub writer: Option<Waker>,
    pub closer: Option<Waker>,
}
impl Pipe {
    pub fn new() -> Self {
        Self {
            rx: Input::default(),
            refill_at: 1,
            tx: VecDeque::new(),
            in_flight: 0,
            unsent: 0,
            consumed: 0,
            queued: 0,
            eof_in: false,
            eof_out: false,
            end: false,
            abort: false,
            finish: false,
            dirty: false,
            truncated: false,
            reader: None,
            writer: None,
            closer: None,
        }
    }
    pub fn push(&mut self, event: ChannelEvent) {
        self.rx.push_back(event);
        if let Some(w) = self.reader.take() {
            w.wake()
        }
    }
    pub fn written(&mut self) {
        self.dirty = false;
        if let Some(w) = self.writer.take() {
            w.wake()
        }
    }
    pub fn stop(&mut self, lost: bool) {
        if self.end {
            return;
        }
        // A peer CLOSE ends both directions. A queued EOF is now redundant,
        // so let shutdown succeed and the reader drain buffered output.
        self.truncated =
            lost || self.abort || self.dirty || self.tx.iter().any(|out| !matches!(out, Out::Eof));
        self.unsent = self.queued;
        self.tx.clear();
        self.queued = 0;
        self.end = true;
        self.push(ChannelEvent::Closed);
        self.written();
        if let Some(w) = self.closer.take() {
            w.wake()
        }
    }
}
pub(crate) struct Shared {
    _storage: crate::connection::memory::Charge,
    pub runnable: AtomicBool,
    pub queued: AtomicUsize,
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
    generation: u64,
    pub pipe: Mutex<Pipe>,
    pub wake: Arc<Notify>,
    pub cap: usize,
    pub slots: usize,
    pub deadline: Duration,
    pub close: Duration,
}
impl Shared {
    pub fn schedule(&self) {
        if !self.runnable.swap(true, Ordering::Release) {
            self.wake.notify_one()
        }
    }
    fn consume(&self, p: &mut Pipe, len: usize) {
        let previous = p.consumed;
        p.consumed += len;
        if previous < p.refill_at && p.consumed >= p.refill_at {
            self.schedule()
        }
    }
    pub fn lock(&self) -> MutexGuard<'_, Pipe> {
        self.pipe.lock().unwrap_or_else(|p| p.into_inner())
    }
}
pub struct Channel {
    pub(crate) shared: Arc<Shared>,
    pub(crate) id: u32,
}
pub type ChannelStream = Channel;
impl Channel {
    pub(crate) fn pair(
        id: u32,
        generation: u64,
        limits: &Limits,
        wake: &Arc<Notify>,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
        storage: crate::connection::memory::Charge,
    ) -> (Arc<Shared>, Self) {
        let shared = Arc::new(Shared {
            _storage: storage,
            runnable: AtomicBool::new(false),
            queued: AtomicUsize::new(0),
            generation,
            _permit: permit,
            pipe: Mutex::new(Pipe::new()),
            wake: wake.clone(),
            cap: limits.write_budget / limits.max_channels,
            slots: limits.queue_slots,
            deadline: limits.request,
            close: limits.close,
        });
        (shared.clone(), Self { shared, id })
    }
    pub fn id(&self) -> u32 {
        self.id
    }
    pub fn generation(&self) -> u64 {
        self.shared.generation
    }
    pub fn into_stream(self) -> ChannelStream {
        self
    }
    pub fn split(self) -> (tokio::io::ReadHalf<Self>, tokio::io::WriteHalf<Self>) {
        tokio::io::split(self)
    }
    pub fn abort(&mut self) {
        self.shared.lock().abort = true;
        self.shared.schedule();
    }
    pub async fn close(&mut self) -> Result<()> {
        self.shared.lock().finish = true;
        self.shared.schedule();
        timeout(
            self.shared.close,
            poll_fn(|cx| {
                let mut p = self.shared.lock();
                if p.end {
                    return Poll::Ready(if p.truncated {
                        Err(Error::Incomplete("channel close"))
                    } else {
                        Ok(())
                    });
                }
                p.closer = Some(cx.waker().clone());
                Poll::Pending
            }),
        )
        .await
        .map_err(|_| Error::Timeout("close"))?
    }
    pub async fn next_event(&mut self) -> Option<ChannelEvent> {
        poll_fn(|cx| {
            let mut p = self.shared.lock();
            if let Some(event) = p.rx.pop_front() {
                if let ChannelEvent::Data(b) | ChannelEvent::Extended { data: b, .. } = &event {
                    self.shared.consume(&mut p, b.len());
                }
                return Poll::Ready(Some(event));
            }
            if p.end {
                return Poll::Ready(None);
            }
            p.reader = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
    pub fn incomplete(&self) -> bool {
        self.shared.lock().truncated
    }
    pub fn close_report(&self) -> CloseReport {
        let p = self.shared.lock();
        CloseReport {
            unsent: p.unsent + p.queued,
            unconfirmed: p.in_flight,
            incomplete: p.truncated || !p.end,
            peer_eof: p.eof_in,
        }
    }
    pub async fn request(&mut self, req: Request) -> Result<()> {
        self.request_detailed(req)
            .await
            .map_err(crate::Failure::into_error)
    }
    pub async fn request_detailed(
        &mut self,
        req: Request,
    ) -> std::result::Result<(), crate::Failure> {
        use crate::{Failure, Stage, Submission};
        let fail = |error, state| Failure::new(error, Stage::ChannelRequest, state);
        let (tx, rx) = oneshot::channel();
        self.enqueue(req, Some(tx))
            .map_err(|e| fail(e, Submission::NotSubmitted))?;
        let accepted = timeout(self.shared.deadline, rx)
            .await
            .map_err(|_| fail(Error::Timeout("channel request"), Submission::Unconfirmed))?
            .map_err(|_| fail(Error::Closed, Submission::Unconfirmed))?;
        if accepted {
            Ok(())
        } else {
            Err(fail(Error::Denied("channel request"), Submission::Rejected))
        }
    }
    pub fn notify(&mut self, req: Request) -> Result<()> {
        self.enqueue(req, None)
    }
    fn enqueue(&self, req: Request, reply: Option<oneshot::Sender<bool>>) -> Result<()> {
        match &req {
            Request::Agent if !cfg!(feature = "agent-forward") || reply.is_none() => {
                return Err(Error::Denied(
                    "agent forwarding disabled or approval missing",
                ));
            }
            Request::X11 { .. } if !cfg!(feature = "x11") || reply.is_none() => {
                return Err(Error::Denied("X11 disabled or approval missing"));
            }
            Request::Extension(name, _)
                if !name.contains('@')
                    || name.ends_with("@openssh.com")
                    || !name.bytes().all(|b| b.is_ascii_graphic()) =>
            {
                return Err(Error::Config("vendor request name"));
            }
            _ => {}
        }
        let data = req.encode()?;
        let mut p = self.shared.lock();
        if p.end || p.abort || p.finish {
            return Err(Error::Closed);
        }
        if matches!(req, Request::Resize { .. })
            && reply.is_none()
            && let Some(Out::Request {
                name,
                data: prior,
                reply: None,
            }) = p.tx.back_mut()
            && name == "window-change"
            && prior.len() == data.len()
        {
            *prior = data;
            return Ok(());
        }
        if p.tx.len() >= self.shared.slots || data.len() > self.shared.cap.saturating_sub(p.queued)
        {
            return Err(Error::Limit("channel control queue"));
        }
        p.queued += data.len();
        self.shared.queued.store(p.queued, Ordering::Relaxed);
        p.tx.push_back(Out::Request {
            name: req.name().to_owned(),
            data,
            reply,
        });
        self.shared.schedule();
        Ok(())
    }
    pub async fn write_extended(&mut self, code: u32, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let n = poll_fn(|cx| self.write_part(cx, Some(code), bytes)).await?;
            bytes = &bytes[n..];
        }
        Ok(())
    }
    fn write_part(
        &self,
        cx: &mut Context<'_>,
        code: Option<u32>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut p = self.shared.lock();
        if p.end || p.eof_out || p.finish || p.abort {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let n = data
            .len()
            .min(self.shared.cap.saturating_sub(p.queued))
            .min(crate::wire::MAX_DATA);
        if n == 0 || p.tx.len() >= self.shared.slots {
            p.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        p.queued += n;
        self.shared.queued.store(p.queued, Ordering::Relaxed);
        // Reserve room for the channel header. The common unsplit case
        // fills the header in place rather than copying a second payload.
        let header = if code.is_some() { 13 } else { 9 };
        let mut packet = BytesMut::with_capacity(n + header);
        packet.put_bytes(0, header);
        packet.extend_from_slice(&data[..n]);
        p.tx.push_back(Out::Data(code, packet));
        self.shared.schedule();
        Poll::Ready(Ok(n))
    }
}
impl Drop for Channel {
    fn drop(&mut self) {
        let mut p = self.shared.lock();
        p.finish = true;
        p.rx.clear();
        self.shared.schedule()
    }
}
impl AsyncWrite for Channel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_part(cx, None, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut p = self.shared.lock();
        if p.truncated || p.abort {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if p.tx.is_empty() && !p.dirty {
            return Poll::Ready(Ok(()));
        }
        p.writer = Some(cx.waker().clone());
        Poll::Pending
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut p = self.shared.lock();
            if !p.eof_out && !p.end && !p.finish {
                p.eof_out = true;
                p.tx.push_back(Out::Eof);
                self.shared.schedule()
            }
        }
        self.poll_flush(cx)
    }
}
impl AsyncRead for Channel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut p = self.shared.lock();
        loop {
            match p.rx.pop_front() {
                Some(ChannelEvent::Data(mut bytes)) => {
                    let n = bytes.len().min(buf.remaining());
                    buf.put_slice(&bytes[..n]);
                    bytes.advance(n);
                    if !bytes.is_empty() {
                        p.rx.push_front(ChannelEvent::Data(bytes))
                    }
                    self.shared.consume(&mut p, n);
                    return Poll::Ready(Ok(()));
                }
                Some(ChannelEvent::Extended { data, .. }) => {
                    self.shared.consume(&mut p, data.len())
                }
                Some(ChannelEvent::Request(_)) => {}
                Some(ChannelEvent::Eof) => return Poll::Ready(Ok(())),
                Some(ChannelEvent::Closed) | None if p.end || p.eof_in => {
                    return Poll::Ready(if p.truncated && !p.eof_in {
                        Err(io::ErrorKind::ConnectionAborted.into())
                    } else {
                        Ok(())
                    });
                }
                _ => {
                    p.reader = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
        }
    }
}
