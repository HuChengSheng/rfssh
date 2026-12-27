//! Runtime-free connection protocol. Input consists only of bytes, elapsed
//! instants and application decisions. A driver is responsible for waking
//! callers and dispatching the effects. There is no ambient executor or I/O.
use super::core::{Flow, Peer};
use crate::{ChannelKind, Error, Request, Result, wire::*};
use bytes::Bytes;
use std::time::Instant;

#[derive(Debug)]
pub(super) enum Effect {
    Ignore,
    Open {
        peer: Peer,
        kind: ChannelKind,
    },
    Confirm {
        local: u32,
        peer: Peer,
    },
    Refuse {
        local: u32,
        reason: u32,
    },
    Global {
        name: String,
        want_reply: bool,
        payload: Bytes,
    },
    GlobalResult {
        success: bool,
        payload: Bytes,
    },
    Channel(u32, Inbound),
}
#[derive(Debug)]
pub(super) enum Inbound {
    Adjust(u32),
    Payload(Option<u32>, Bytes),
    Eof,
    Close,
    Request {
        name: String,
        want: bool,
        payload: Bytes,
    },
    Reply(bool),
}
fn peer(r: &mut Reader) -> Result<Peer> {
    Ok(Peer {
        id: r.u32()?,
        credit: r.u32()?,
        packet: r.u32()?,
    })
}
pub(super) fn decode(input: Bytes) -> Result<Effect> {
    let mut r = Reader(input);
    let kind = r.byte()?;
    let effect = match kind {
        1 => return Err(Error::PeerClosed(r.u32()?)),
        2..=4 => return Ok(Effect::Ignore),
        80 => {
            let name = r.text(255)?;
            let want_reply = r.flag()?;
            if r.0.len() > MAX_REQUEST {
                return Err(Error::Limit("global request"));
            }
            return Ok(Effect::Global {
                name,
                want_reply,
                payload: r.0,
            });
        }
        81 => {
            return Ok(Effect::GlobalResult {
                success: true,
                payload: r.0,
            });
        }
        82 => Effect::GlobalResult {
            success: false,
            payload: Bytes::new(),
        },
        OPEN => {
            let name = r.text(255)?;
            let peer = peer(&mut r)?;
            let kind = ChannelKind::parse(name, r)?;
            return Ok(Effect::Open { peer, kind });
        }
        CONFIRM => Effect::Confirm {
            local: r.u32()?,
            peer: peer(&mut r)?,
        },
        REJECT => {
            let local = r.u32()?;
            let reason = r.u32()?;
            r.string(16384)?;
            r.string(256)?;
            Effect::Refuse { local, reason }
        }
        ADJUST..=FAILURE => {
            let local = r.u32()?;
            let message = match kind {
                ADJUST => Inbound::Adjust(r.u32()?),
                DATA => Inbound::Payload(None, r.string(MAX_DATA)?),
                EXTENDED => Inbound::Payload(Some(r.u32()?), r.string(MAX_DATA)?),
                EOF => Inbound::Eof,
                CLOSE => Inbound::Close,
                SUCCESS | FAILURE => Inbound::Reply(kind == SUCCESS),
                REQUEST => {
                    let name = r.text(255)?;
                    let want = r.flag()?;
                    if r.0.len() > MAX_REQUEST {
                        return Err(Error::Limit("channel request"));
                    }
                    return Ok(Effect::Channel(
                        local,
                        Inbound::Request {
                            name,
                            want,
                            payload: r.0,
                        },
                    ));
                }
                _ => return Err(Error::Protocol("unknown channel message")),
            };
            Effect::Channel(local, message)
        }
        _ => return Err(Error::Protocol("unexpected connection message")),
    };
    // A malformed suffix must never commit a partial state transition.
    r.done()?;
    Ok(effect)
}

/// Only the owner of an outstanding operation can approve it. An approval
/// first observed at the deadline is expired, even if a task completed earlier.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Verdict<T> {
    Waiting,
    Complete(T),
    Dropped,
}
pub(super) fn decide<T>(
    now: Instant,
    deadline: Instant,
    answer: Verdict<T>,
    fallback: T,
) -> Option<T> {
    match answer {
        _ if now >= deadline => Some(fallback),
        Verdict::Waiting => None,
        Verdict::Complete(v) => Some(v),
        Verdict::Dropped => Some(fallback),
    }
}
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Permissions {
    pub server: bool,
    pub pty: bool,
    pub forwarding: bool,
    pub agent: bool,
    pub x11: bool,
}
impl Permissions {
    pub fn authorize(self, request: &Request, want: bool) -> bool {
        match request {
            Request::Pty(_) => self.server && self.pty,
            Request::Agent => cfg!(feature = "agent-forward") && want && self.server && self.agent,
            Request::X11 { .. } => cfg!(feature = "x11") && want && self.server && self.x11,
            Request::ExitStatus(_) | Request::ExitSignal { .. } | Request::XonXoff(_) => {
                !self.server
            }
            Request::Extension(..) => true,
            _ => self.server,
        }
    }
}

/// The actions below carry no task, channel handle, or allocation permit.
#[derive(Debug)]
pub(super) enum Delivery {
    Credit,
    Data(Option<u32>, Bytes),
    End,
    Close { reply: Option<Bytes> },
    Answer(bool),
    Decide { request: Request, want: bool },
    Reject { want: bool },
    Ignore,
}
impl Flow {
    pub fn receive(
        &mut self,
        event: Inbound,
        permissions: Permissions,
        session: bool,
        finished: bool,
    ) -> Result<Delivery> {
        let peer = self.peer.ok_or(Error::Protocol("unconfirmed channel"))?;
        let live = !self.closing && !finished;
        Ok(match event {
            Inbound::Adjust(amount) => {
                self.adjust(amount)?;
                Delivery::Credit
            }
            Inbound::Payload(ext, data) => {
                self.incoming(data.len())?;
                if live && !data.is_empty() {
                    Delivery::Data(ext, data)
                } else {
                    Delivery::Ignore
                }
            }
            Inbound::Eof if self.eof => Delivery::Ignore,
            Inbound::Eof => {
                self.eof = true;
                Delivery::End
            }
            Inbound::Close => {
                let reply = (!self.closing).then(|| Packet::new(CLOSE).number(peer.id).finish());
                self.closing = true;
                Delivery::Close { reply }
            }
            Inbound::Reply(ok) => Delivery::Answer(ok),
            Inbound::Request {
                name,
                want,
                payload,
            } if live && session => {
                let request = Request::parse(name, Reader(payload))?;
                if permissions.authorize(&request, want) {
                    Delivery::Decide { request, want }
                } else {
                    Delivery::Reject { want }
                }
            }
            Inbound::Request { want, .. } => Delivery::Reject { want },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_suffix_cannot_update_credit() {
        let payload = Packet::new(ADJUST).number(3).number(4).flag(true).finish();
        assert!(decode(payload).is_err());
    }
    #[test]
    fn replay_uses_supplied_instant_only() {
        let now = Instant::now();
        let t = now + std::time::Duration::from_secs(1);
        assert_eq!(decide(now, t, Verdict::Waiting, false), None);
        assert_eq!(decide(t, t, Verdict::Complete(true), false), Some(false));
        assert_eq!(decide(now, t, Verdict::Dropped, false), Some(false));
        assert_eq!(decide(now, t, Verdict::Complete(true), false), Some(true));
    }
    #[test]
    fn control_and_data_decisions_are_separate() -> Result<()> {
        let mut f = Flow::new(64, 32);
        f.confirm(Peer {
            id: 2,
            credit: 0,
            packet: 64,
        })?;
        let permissions = Permissions {
            server: true,
            ..Default::default()
        };
        let exec = Inbound::Request {
            name: "exec".into(),
            want: true,
            payload: Packet::new(0).string("status").finish().slice(1..),
        };
        assert!(matches!(
            f.receive(exec, permissions, false, false)?,
            Delivery::Reject { want: true }
        ));
        assert!(matches!(
            f.receive(
                Inbound::Payload(None, Bytes::from_static(b"hi")),
                permissions,
                false,
                false
            )?,
            Delivery::Data(..)
        ));
        assert_eq!(f.local, 62);
        assert!(matches!(
            f.receive(Inbound::Eof, permissions, false, false)?,
            Delivery::End
        ));
        assert!(matches!(
            f.receive(Inbound::Close, permissions, false, false)?,
            Delivery::Close { reply: Some(_) }
        ));
        Ok(())
    }
}
