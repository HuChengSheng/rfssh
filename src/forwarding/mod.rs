//! Explicit SSH forwarding leases. A remote request never creates a socket
//! until an application authorizes it. Forwarded channels are matched to
//! their owning connection and the exact endpoint that was approved.
mod client;
#[cfg(feature = "net")]
mod network;
mod server;
#[cfg(test)]
mod tests;

use bytes::Bytes;
use std::net::IpAddr;

use crate::{
    ChannelKind, Error, GlobalRequest, Result,
    wire::{Packet, Reader},
};

pub use client::RemoteForward;
#[cfg(all(feature = "unix-forward", unix))]
pub use network::UnixBinding;
pub use server::{ForwardLease, ForwardTable};

const TCP: &str = "tcpip-forward";
const CANCEL_TCP: &str = "cancel-tcpip-forward";
#[cfg(feature = "unix-forward")]
const UNIX: &str = "streamlocal-forward@openssh.com";
#[cfg(feature = "unix-forward")]
const CANCEL_UNIX: &str = "cancel-streamlocal-forward@openssh.com";

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Endpoint {
    Tcp {
        host: String,
        port: u16,
    },
    #[cfg(feature = "unix-forward")]
    Unix {
        path: Bytes,
    },
}

impl Endpoint {
    pub fn tcp(host: &str, port: u16) -> Result<Self> {
        // The empty bind name is a wildcard in RFC 4254, not loopback.
        if host.len() > 255 || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(Error::Config("invalid TCP forward address"));
        }
        Ok(Self::Tcp {
            host: host.to_owned(),
            port,
        })
    }

    #[cfg(feature = "unix-forward")]
    pub fn unix(path: impl AsRef<[u8]>) -> Result<Self> {
        let path = path.as_ref();
        if path.is_empty() || path.len() > 4096 || path.contains(&0) {
            return Err(Error::Config("invalid Unix socket path"));
        }
        Ok(Self::Unix {
            path: Bytes::copy_from_slice(path),
        })
    }

    pub fn port(&self) -> Option<u16> {
        match self {
            Self::Tcp { port, .. } => Some(*port),
            #[cfg(feature = "unix-forward")]
            Self::Unix { .. } => None,
        }
    }

    fn command(&self, cancel: bool) -> (&'static str, Bytes) {
        let (name, packet) = match self {
            Self::Tcp { host, port } => (
                if cancel { CANCEL_TCP } else { TCP },
                Packet::new(0).string(host).number(u32::from(*port)),
            ),
            #[cfg(feature = "unix-forward")]
            Self::Unix { path } => (
                if cancel { CANCEL_UNIX } else { UNIX },
                Packet::new(0).string(path),
            ),
        };
        (name, packet.finish().slice(1..))
    }

    fn resolve(&self, assigned: u16) -> Result<Self> {
        match self {
            Self::Tcp { host, port: 0 } if assigned >= 1024 => Self::tcp(host, assigned),
            Self::Tcp { port, .. } if assigned == *port && assigned != 0 => Ok(self.clone()),
            #[cfg(feature = "unix-forward")]
            Self::Unix { .. } if assigned == 0 => Ok(self.clone()),
            _ => Err(Error::Protocol("invalid allocated forwarding port")),
        }
    }

    fn accepts(&self, kind: &ChannelKind) -> bool {
        match (self, kind) {
            (
                Self::Tcp { host, port },
                ChannelKind::ForwardedTcp {
                    host: actual,
                    port: p,
                    ..
                },
            ) => {
                if port != p || *port == 0 {
                    return false;
                }
                if host == actual {
                    return true;
                }
                let Ok(ip) = actual.parse::<IpAddr>() else {
                    return false;
                };
                match host.as_str() {
                    "" => true,
                    "0.0.0.0" => ip.is_ipv4(),
                    "::" => ip.is_ipv6(),
                    "localhost" => ip.is_loopback(),
                    _ => host.parse::<IpAddr>() == Ok(ip),
                }
            }
            #[cfg(feature = "unix-forward")]
            (Self::Unix { path }, ChannelKind::ForwardedUnix { path: actual }) => path == actual,
            _ => false,
        }
    }
}

/// A pending bind or cancellation. Dropping it without a decision rejects
/// requests for which the sender requested a reply.
pub struct ForwardRequest {
    inner: GlobalRequest,
    endpoint: Endpoint,
    cancel: bool,
}

impl ForwardRequest {
    pub fn recognizes(name: &str) -> bool {
        match name {
            TCP | CANCEL_TCP => true,
            #[cfg(feature = "unix-forward")]
            UNIX | CANCEL_UNIX => true,
            _ => false,
        }
    }

    pub fn parse(inner: GlobalRequest) -> Result<Self> {
        let mut fields = Reader(inner.data.clone());
        let (endpoint, cancel) = match inner.name.as_str() {
            TCP | CANCEL_TCP => {
                let host = fields.text(255)?;
                let port = fields.port()?;
                if port == 0 && (inner.name == CANCEL_TCP || !inner.wants_reply()) {
                    return Err(Error::Protocol("unidentifiable dynamic port"));
                }
                (Endpoint::tcp(&host, port)?, inner.name == CANCEL_TCP)
            }
            #[cfg(feature = "unix-forward")]
            UNIX | CANCEL_UNIX => (
                Endpoint::unix(fields.string(4096)?)?,
                inner.name == CANCEL_UNIX,
            ),
            _ => return Err(Error::Denied("unsupported forward request")),
        };
        fields.done()?;
        Ok(Self {
            inner,
            endpoint,
            cancel,
        })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    pub fn is_cancel(&self) -> bool {
        self.cancel
    }
    pub fn wants_reply(&self) -> bool {
        self.inner.wants_reply()
    }
    pub fn reject(self) -> Result<()> {
        self.inner.reject()
    }
}
