//! RFC 4462 client with a host-supplied GSS context. This adapter requires
//! integrity support and never requests delegation on the caller's behalf.
use super::{AuthFuture, ClientAuth, Method, client::next_reply, codec::*};
use crate::{Error, Result, transport::Transport};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

const TOKEN: u8 = 61;
const GSS_ERROR: u8 = 64;
const ERROR_TOKEN: u8 = 65;
const MIC: u8 = 66;
const MAX_STEPS: usize = 16;

pub trait GssProvider: Send + Sync {
    /// Allowed DER OIDs in order of preference.
    fn mechanisms(&self) -> &[Vec<u8>];
    /// Create a fresh context tied to the already verified SSH host. The
    /// provider must request integrity and select its target service explicitly.
    fn start<'a>(
        &'a self,
        user: &'a str,
        mechanism: &'a [u8],
    ) -> AuthFuture<'a, Box<dyn GssContext>>;
}

pub trait GssContext: Send {
    fn step<'a>(&'a mut self, incoming: Option<&'a [u8]>) -> AuthFuture<'a, GssStep>;
    /// Return a MIC only for a complete, integrity-capable context.
    fn mic<'a>(&'a mut self, data: &'a [u8]) -> AuthFuture<'a, Vec<u8>>;
    fn error_token(&mut self, _token: &[u8]) {}
}

pub enum GssStep {
    Continue(Vec<u8>),
    Complete(Vec<u8>),
}

pub(super) async fn authenticate<S>(
    io: &mut Transport<S>,
    user: &str,
    auth: &ClientAuth,
    provider: &dyn GssProvider,
) -> Result<Bytes>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let oids = provider.mechanisms();
    if !(1..=16).contains(&oids.len()) || oids.iter().any(|oid| oid.is_empty() || oid.len() > 128) {
        return Err(Error::Config("GSS mechanism list"));
    }
    let mut req = request(user, Method::Gssapi.name())?;
    let signed = transcript(io.session_id(), &req)?;
    req.extend_from_slice(&(oids.len() as u32).to_be_bytes());
    for oid in oids {
        binary(&mut req, oid)?;
    }
    io.send(&req).await?;
    let reply = next_reply(io, auth).await?;
    let mut r = Reader(&reply);
    match r.byte()? {
        FAILURE => return Ok(reply),
        METHOD_REPLY => {}
        _ => return Err(Error::Protocol("expected GSS mechanism")),
    }
    let chosen = r.bytes(128)?;
    r.end()?;
    if !oids.iter().any(|oid| oid == chosen) {
        return Err(Error::Protocol("unoffered GSS mechanism"));
    }
    let mut context = provider.start(user, chosen).await?;
    let mut incoming: Option<Bytes> = None;
    for _ in 0..MAX_STEPS {
        // A provider is called only for a budgeted step. Move its output
        // directly into a wiping owner, before any other fallible operation.
        let (token, complete) = match context.step(incoming.take().as_deref()).await? {
            GssStep::Continue(token) => (Zeroizing::new(token), false),
            GssStep::Complete(token) => (Zeroizing::new(token), true),
        };
        if !token.is_empty() {
            if token.len() > MAX_BLOB {
                return Err(Error::Limit("GSS token"));
            }
            let mut msg = Zeroizing::new(Vec::with_capacity(5 + token.len()));
            msg.push(TOKEN);
            binary(&mut msg, &token)?;
            io.send(&msg).await?;
        }
        drop(token);
        if complete {
            let mic = Zeroizing::new(context.mic(&signed).await?);
            if mic.is_empty() {
                return Err(Error::Authentication);
            }
            if mic.len() > MAX_BLOB {
                return Err(Error::Limit("GSS MIC"));
            }
            let mut msg = Zeroizing::new(Vec::with_capacity(5 + mic.len()));
            msg.push(MIC);
            binary(&mut msg, &mic)?;
            drop(mic);
            io.send(&msg).await?;
            drop(msg);
            return next_reply(io, auth).await;
        }
        let reply = next_reply(io, auth).await?;
        let mut r = Reader(&reply);
        match r.byte()? {
            FAILURE => return Ok(reply),
            TOKEN => {
                let _ = r.bytes(MAX_BLOB)?;
                r.end()?;
                // Keep the transport's zeroizing owner. The prefix is one
                // message byte followed by a four-byte SSH string length.
                incoming = Some(reply.slice(5..));
            }
            ERROR_TOKEN => {
                let token = r.bytes(MAX_BLOB)?;
                r.end()?;
                context.error_token(token);
                return Err(Error::Authentication);
            }
            GSS_ERROR => return Err(Error::Authentication),
            _ => return Err(Error::Protocol("expected GSS token")),
        }
    }
    Err(Error::Limit("GSS rounds"))
}
