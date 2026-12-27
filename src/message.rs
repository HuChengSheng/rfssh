use crate::wire::{MAX_REQUEST, Packet, Reader};
use crate::{Error, Result};
use bytes::Bytes;
use std::net::SocketAddr;

/// Session, tunnel, or an explicitly authorized OpenSSH extension.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChannelKind {
    Session,
    DirectTcp {
        host: String,
        port: u16,
        origin: SocketAddr,
    },
    ForwardedTcp {
        host: String,
        port: u16,
        origin: SocketAddr,
    },
    DirectUnix {
        path: Bytes,
    },
    ForwardedUnix {
        path: Bytes,
    },
    Agent,
    X11 {
        origin: SocketAddr,
    },
    Extension {
        name: String,
        data: Bytes,
    },
}
impl std::fmt::Debug for ChannelKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Session => "Session",
            Self::DirectTcp { .. } => "DirectTcp",
            Self::ForwardedTcp { .. } => "ForwardedTcp",
            Self::DirectUnix { .. } => "DirectUnix",
            Self::ForwardedUnix { .. } => "ForwardedUnix",
            Self::Agent => "Agent",
            Self::X11 { .. } => "X11",
            Self::Extension { .. } => "Extension",
        })
    }
}
fn origin(r: &mut Reader) -> Result<SocketAddr> {
    Ok(SocketAddr::new(
        r.text(64)?
            .parse()
            .map_err(|_| Error::Protocol("origin address"))?,
        r.port()?,
    ))
}
impl ChannelKind {
    pub(crate) fn parse(name: String, mut r: Reader) -> Result<Self> {
        let k = match name.as_str() {
            "session" => Self::Session,
            "direct-tcpip" => Self::DirectTcp {
                host: r.text(255)?,
                port: r.port()?,
                origin: origin(&mut r)?,
            },
            "forwarded-tcpip" => Self::ForwardedTcp {
                host: r.text(255)?,
                port: r.port()?,
                origin: origin(&mut r)?,
            },
            "direct-streamlocal@openssh.com" => {
                let path = r.string(4096)?;
                r.string(1024)?;
                r.u32()?;
                Self::DirectUnix { path }
            }
            "forwarded-streamlocal@openssh.com" => {
                let path = r.string(4096)?;
                r.string(1024)?;
                Self::ForwardedUnix { path }
            }
            "auth-agent@openssh.com" => Self::Agent,
            "x11" => Self::X11 {
                origin: origin(&mut r)?,
            },
            _ => return Ok(Self::Extension { name, data: r.0 }),
        };
        r.done()?;
        Ok(k)
    }
    pub(crate) fn allowed(&self, server_origin: bool) -> bool {
        match self {
            Self::Session => !server_origin,
            Self::DirectTcp { .. } => cfg!(feature = "forward") && !server_origin,
            Self::ForwardedTcp { .. } => cfg!(feature = "forward") && server_origin,
            Self::DirectUnix { .. } => cfg!(feature = "unix-forward") && !server_origin,
            Self::ForwardedUnix { .. } => cfg!(feature = "unix-forward") && server_origin,
            Self::Agent => cfg!(feature = "agent-forward") && server_origin,
            Self::X11 { .. } => cfg!(feature = "x11") && server_origin,
            Self::Extension { name, .. } => {
                server_origin && name.contains('@') && !name.ends_with("@openssh.com")
            }
        }
    }
    pub(crate) fn encode(&self, id: u32, window: u32, max: u32) -> Result<Bytes> {
        let name = match self {
            Self::Session => "session",
            Self::DirectTcp { .. } => "direct-tcpip",
            Self::ForwardedTcp { .. } => "forwarded-tcpip",
            Self::DirectUnix { .. } => "direct-streamlocal@openssh.com",
            Self::ForwardedUnix { .. } => "forwarded-streamlocal@openssh.com",
            Self::Agent => "auth-agent@openssh.com",
            Self::X11 { .. } => "x11",
            Self::Extension { name, data } => {
                if name.len() > 255 || data.len() > MAX_REQUEST {
                    return Err(Error::Limit("extension"));
                }
                name
            }
        };
        let base = Packet::new(crate::wire::OPEN)
            .string(name)
            .number(id)
            .number(window)
            .number(max);
        let with_origin = |p: Packet, addr: &SocketAddr| {
            p.string(addr.ip().to_string()).number(addr.port().into())
        };
        Ok(match self {
            Self::Session | Self::Agent => base,
            Self::DirectTcp { host, port, origin } | Self::ForwardedTcp { host, port, origin } => {
                if host.len() > 255 || host.contains('\0') || *port == 0 {
                    return Err(Error::Config("invalid tcp endpoint"));
                }
                with_origin(base.string(host).number((*port).into()), origin)
            }
            Self::DirectUnix { path } | Self::ForwardedUnix { path } => {
                if path.is_empty() || path.len() > 4096 || path.contains(&0) {
                    return Err(Error::Config("invalid path"));
                }
                let p = base.string(path).string([]);
                if matches!(self, Self::DirectUnix { .. }) {
                    p.number(0)
                } else {
                    p
                }
            }
            Self::X11 { origin } => with_origin(base, origin),
            Self::Extension { data, .. } => base.raw(data),
        }
        .finish())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pty {
    pub term: String,
    pub cols: u32,
    pub rows: u32,
    pub width: u32,
    pub height: u32,
    /// Pairs of terminal mode opcodes and big-endian values.
    pub modes: Vec<(u8, u32)>,
}
impl Pty {
    pub fn new(term: impl Into<String>, cols: u32, rows: u32) -> Self {
        Self {
            term: term.into(),
            cols,
            rows,
            width: 0,
            height: 0,
            modes: Vec::new(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Request {
    Exec(Bytes),
    Shell,
    Subsystem(String),
    Env(String, Bytes),
    Pty(Pty),
    Signal(String),
    Resize {
        cols: u32,
        rows: u32,
        width: u32,
        height: u32,
    },
    ExitStatus(u32),
    ExitSignal {
        signal: String,
        core_dumped: bool,
        message: String,
        language: String,
    },
    XonXoff(bool),
    Agent,
    X11 {
        single: bool,
        protocol: String,
        cookie: Bytes,
        screen: u32,
    },
    Extension(String, Bytes),
}
impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
impl Request {
    pub fn name(&self) -> &str {
        match self {
            Self::Exec(_) => "exec",
            Self::Shell => "shell",
            Self::Subsystem(_) => "subsystem",
            Self::Env(..) => "env",
            Self::Pty(_) => "pty-req",
            Self::Signal(_) => "signal",
            Self::Resize { .. } => "window-change",
            Self::ExitStatus(_) => "exit-status",
            Self::ExitSignal { .. } => "exit-signal",
            Self::XonXoff(_) => "xon-xoff",
            Self::Agent => "auth-agent-req@openssh.com",
            Self::X11 { .. } => "x11-req",
            Self::Extension(n, _) => n,
        }
    }
    pub(crate) fn parse(name: String, mut r: Reader) -> Result<Self> {
        let req = match name.as_str() {
            "exec" => Self::Exec(r.string(MAX_REQUEST)?),
            "shell" => Self::Shell,
            "subsystem" => Self::Subsystem(r.text(255)?),
            "env" => Self::Env(r.text(256)?, r.string(MAX_REQUEST)?),
            "signal" => Self::Signal(r.text(128)?),
            "window-change" => Self::Resize {
                cols: r.u32()?,
                rows: r.u32()?,
                width: r.u32()?,
                height: r.u32()?,
            },
            "exit-status" => Self::ExitStatus(r.u32()?),
            "exit-signal" => Self::ExitSignal {
                signal: r.text(128)?,
                core_dumped: r.flag()?,
                message: r.text(8192)?,
                language: r.text(128)?,
            },
            "xon-xoff" => Self::XonXoff(r.flag()?),
            "auth-agent-req@openssh.com" => Self::Agent,
            "x11-req" => Self::X11 {
                single: r.flag()?,
                protocol: r.text(256)?,
                cookie: r.string(1024)?,
                screen: r.u32()?,
            },
            "pty-req" => {
                let mut p = Pty {
                    term: r.text(256)?,
                    cols: r.u32()?,
                    rows: r.u32()?,
                    width: r.u32()?,
                    height: r.u32()?,
                    modes: Vec::new(),
                };
                let mut modes = Reader(r.string(4096)?);
                while !modes.0.is_empty() {
                    let code = modes.byte()?;
                    if !(1..160).contains(&code) {
                        break;
                    }
                    p.modes.push((code, modes.u32()?));
                }
                Self::Pty(p)
            }
            _ => return Ok(Self::Extension(name, r.0)),
        };
        r.done()?;
        Ok(req)
    }
    pub(crate) fn encode(&self) -> Result<Bytes> {
        let size = match self {
            Self::Exec(b) => b.len().saturating_add(5),
            Self::Env(key, value) => key.len().saturating_add(value.len()).saturating_add(9),
            Self::X11 {
                protocol, cookie, ..
            } => protocol
                .len()
                .saturating_add(cookie.len())
                .saturating_add(14),
            Self::Extension(_, body) => body.len().saturating_add(1),
            _ => 0,
        };
        if size > MAX_REQUEST + 1 {
            return Err(Error::Limit("channel request"));
        }
        let p = if size == 0 {
            Packet::new(0)
        } else {
            Packet::confidential(0, size)
        };
        let bytes = match self {
            Self::Exec(c) => p.string(c),
            Self::Shell | Self::Agent => p,
            Self::Subsystem(name) | Self::Signal(name) => p.string(name),
            Self::Env(key, val) => p.string(key).string(val),
            Self::Pty(t) => {
                let mut modes = Vec::new();
                for (k, v) in &t.modes {
                    if !(1..160).contains(k) {
                        return Err(Error::Config("invalid terminal mode"));
                    }
                    modes.push(*k);
                    modes.extend_from_slice(&v.to_be_bytes());
                }
                modes.push(0);
                p.string(&t.term)
                    .number(t.cols)
                    .number(t.rows)
                    .number(t.width)
                    .number(t.height)
                    .string(modes)
            }
            Self::Resize {
                cols,
                rows,
                width,
                height,
            } => p.number(*cols).number(*rows).number(*width).number(*height),
            Self::ExitStatus(n) => p.number(*n),
            Self::ExitSignal {
                signal,
                core_dumped,
                message,
                language,
            } => p
                .string(signal)
                .flag(*core_dumped)
                .string(message)
                .string(language),
            Self::XonXoff(b) => p.flag(*b),
            Self::X11 {
                single,
                protocol,
                cookie,
                screen,
            } => p
                .flag(*single)
                .string(protocol)
                .string(cookie)
                .number(*screen),
            Self::Extension(_, b) => p.raw(b),
        }
        .finish();
        if bytes.len() > MAX_REQUEST + 1 || self.name().len() > 255 {
            return Err(Error::Limit("channel request"));
        }
        Ok(bytes.slice(1..))
    }
}
