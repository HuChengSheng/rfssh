use bytes::Bytes;
use tokio::{sync::oneshot, task::JoinHandle};

use super::Endpoint;
use crate::{Channel, Error, Handle, OpenRequest, Result, wire::Reader};

/// An approved remote listener. Dropping it signals the owner task to
/// cancel, including when the caller stopped waiting during allocation.
/// Use [`Self::cancel`] to observe the server's acknowledgement.
#[must_use = "dropping the forward requests cancellation"]
pub struct RemoteForward {
    handle: Handle,
    endpoint: Endpoint,
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<()>>,
}

impl RemoteForward {
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    pub fn port(&self) -> Option<u16> {
        self.endpoint.port()
    }

    pub fn matches(&self, request: &OpenRequest) -> bool {
        !self.handle.is_closed()
            && request.belongs_to(&self.handle)
            && self.endpoint.accepts(&request.kind)
    }

    pub fn accept(&self, request: OpenRequest) -> Result<Channel> {
        if !self.matches(&request) {
            request.reject()?;
            return Err(Error::Denied("unrelated forwarded channel"));
        }
        request.accept_forwarded()
    }

    /// Once started, cancellation proceeds even if the caller drops this future.
    pub async fn cancel(self) -> Result<()> {
        let _ = self.stop.send(());
        self.task
            .await
            .map_err(|_| Error::Incomplete("forward cleanup task"))?
    }
}

fn assigned(request: &Endpoint, reply: Bytes) -> Result<Endpoint> {
    let mut fields = Reader(reply);
    let port = match request.port() {
        Some(0) => fields.port()?,
        Some(value) => value,
        None => 0,
    };
    fields.done()?;
    request.resolve(port)
}

impl Handle {
    /// Bind a TCP endpoint on the SSH server. Port zero requests allocation.
    pub async fn remote_tcpip(&self, host: &str, port: u16) -> Result<RemoteForward> {
        self.bind_remote(Endpoint::tcp(host, port)?).await
    }

    #[cfg(feature = "unix-forward")]
    pub async fn remote_streamlocal(&self, path: impl AsRef<[u8]>) -> Result<RemoteForward> {
        self.bind_remote(Endpoint::unix(path)?).await
    }

    #[cfg(feature = "unix-forward")]
    pub async fn direct_streamlocal(&self, path: impl AsRef<[u8]>) -> Result<Channel> {
        let Endpoint::Unix { path } = Endpoint::unix(path)? else {
            return Err(Error::Config("expected socket path"));
        };
        self.open(crate::ChannelKind::DirectUnix { path }).await
    }

    async fn bind_remote(&self, request: Endpoint) -> Result<RemoteForward> {
        let (ready, result) = oneshot::channel();
        let (stop, stopped) = oneshot::channel();
        let owner = self.clone();
        // A single task owns the transition from pending to active to cancelled.
        // This also covers the window between a reply being queued and the
        // waiting user future being polled again.
        let task = tokio::spawn(async move {
            if ready.is_closed() {
                return Ok(());
            }
            let (name, data) = request.command(false);
            let reply = match owner.global(name, data, true).await {
                Ok(reply) => reply,
                Err(e) => {
                    let _ = ready.send(Err(e));
                    return Ok(());
                }
            };
            let endpoint = match assigned(&request, reply) {
                Ok(endpoint) => endpoint,
                Err(e) => {
                    let _ = ready.send(Err(e));
                    // Successful binding with an unusable identifier. Only
                    // closing the owning SSH connection can reliably undo it.
                    return owner.close().await;
                }
            };
            if ready.send(Ok(endpoint.clone())).is_ok() {
                tokio::select! {
                    _ = stopped => {}
                    _ = owner.closed() => return Err(Error::Closed),
                }
            }
            let (name, data) = endpoint.command(true);
            match owner.global(name, data, true).await {
                Ok(reply) if reply.is_empty() => Ok(()),
                _ => {
                    owner.close().await?;
                    Err(Error::Incomplete("remote forward cancellation"))
                }
            }
        });
        let endpoint = result.await.map_err(|_| Error::Closed)??;
        Ok(RemoteForward {
            handle: self.clone(),
            endpoint,
            stop,
            task,
        })
    }
}
