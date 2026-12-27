use std::{
    future::poll_fn,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    task::Poll,
};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

use super::{Endpoint, ForwardLease, ForwardRequest, ForwardTable};
use crate::{Channel, ChannelKind, Error, Handle, OpenRequest, Result};

fn matches_bind(request: &Endpoint, actual: SocketAddr) -> bool {
    match request {
        Endpoint::Tcp { host, port } => {
            (*port == 0 || *port == actual.port())
                && ((host == "localhost" && actual.ip().is_loopback())
                    || host.parse::<IpAddr>() == Ok(actual.ip()))
        }
        #[cfg(feature = "unix-forward")]
        Endpoint::Unix { .. } => false,
    }
}

impl ForwardTable {
    /// Bind the explicitly approved loopback address. The convenience path
    /// never resolves a hostname, broadens scope or binds all interfaces.
    pub async fn bind_loopback(
        &mut self,
        request: ForwardRequest,
    ) -> Result<ForwardLease<TcpListener>> {
        self.validate(&request)?;
        let addr = match request.endpoint() {
            Endpoint::Tcp { host, port } => {
                let ip = if host == "localhost" {
                    IpAddr::V4(Ipv4Addr::LOCALHOST)
                } else {
                    host.parse::<IpAddr>()
                        .map_err(|_| Error::Denied("loopback IP required"))?
                };
                if !ip.is_loopback() {
                    return Err(Error::Denied("loopback IP required"));
                }
                SocketAddr::new(ip, *port)
            }
            #[cfg(feature = "unix-forward")]
            Endpoint::Unix { .. } => return Err(Error::Denied("expected TCP forward")),
        };
        let listener = TcpListener::bind(addr).await?;
        self.approve_tcp(request, listener)
    }

    /// Consume an application-prepared listener only when its actual address
    /// matches the name and port the caller approved.
    pub fn approve_tcp(
        &mut self,
        request: ForwardRequest,
        listener: TcpListener,
    ) -> Result<ForwardLease<TcpListener>> {
        let addr = listener.local_addr()?;
        if !matches_bind(request.endpoint(), addr) {
            return Err(Error::Denied(
                "listener does not match approved TCP endpoint",
            ));
        }
        self.approve(request, addr.port(), listener)
    }
}

impl ForwardLease<TcpListener> {
    /// Accept one visitor and open a matching SSH channel. Invoke this from
    /// a single accept loop, then relay the returned streams concurrently.
    pub async fn accept(&self) -> Result<(TcpStream, Channel)> {
        let (stream, peer) = tokio::select! {
            biased;
            _ = self.stopped() => return Err(Error::Closed),
            pair = poll_fn(|cx| match self.with_resource(|listener| listener.poll_accept(cx)) {
                Ok(poll) => poll.map(|result| result.map_err(Error::from)),
                Err(e) => Poll::Ready(Err(e)),
            }) => pair?,
        };
        Ok((stream, self.open(peer).await?))
    }
}

impl Handle {
    /// Serve an application-owned local listener, forwarding each accepted
    /// connection to one fixed remote TCP endpoint. Dropping this future
    /// closes the listener and aborts all children. At most `concurrency`
    /// relays are active, including requests awaiting channel confirmation.
    pub async fn forward_local_tcp(
        &self,
        listener: TcpListener,
        destination: &str,
        port: u16,
        concurrency: usize,
    ) -> Result<()> {
        Endpoint::tcp(destination, port)?;
        if destination.is_empty() || port == 0 || !(1..=65536).contains(&concurrency) {
            return Err(Error::Config("invalid local forward limits or destination"));
        }
        let mut jobs = JoinSet::new();
        loop {
            tokio::select! {
                _ = self.closed() => return Err(Error::Closed),
                result = jobs.join_next(), if !jobs.is_empty() => {
                    if let Some(result) = result {
                        result.map_err(|_| Error::Incomplete("local relay task"))??;
                    }
                }
                visitor = listener.accept(), if jobs.len() < concurrency => {
                    let (mut socket, peer) = visitor?;
                    let owner = self.clone();
                    let host = destination.to_owned();
                    jobs.spawn(async move {
                        let mut channel = owner.direct_tcpip(&host, port, peer).await?;
                        copy_bidirectional(&mut socket, &mut channel).await?;
                        channel.close().await
                    });
                }
            }
        }
    }
}

impl OpenRequest {
    /// Connect to an explicitly authorized numeric destination only. No
    /// secondary name resolution occurs after the application's decision.
    pub async fn connect_direct_tcpip(
        self,
        authorized: SocketAddr,
    ) -> Result<(TcpStream, Channel)> {
        match &self.kind {
            ChannelKind::DirectTcp { host, port, .. }
                if *port == authorized.port()
                    && *port != 0
                    && host.parse::<IpAddr>() == Ok(authorized.ip()) => {}
            _ => return Err(Error::Denied("unapproved TCP destination")),
        }
        let stream = TcpStream::connect(authorized).await?;
        Ok((stream, self.accept()?))
    }
}

#[cfg(all(feature = "unix-forward", unix))]
pub use unix::UnixBinding;

#[cfg(all(feature = "unix-forward", unix))]
mod unix {
    use super::*;
    use std::{
        fs,
        os::unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
        },
        path::{Path, PathBuf},
    };
    use tokio::net::{UnixListener, UnixStream};

    /// A listener bound in an application-controlled directory. Existing
    /// files are never removed before binding.
    pub struct UnixBinding {
        socket: UnixListener,
        path: PathBuf,
        device: u64,
        inode: u64,
    }

    impl Drop for UnixBinding {
        fn drop(&mut self) {
            if let Ok(meta) = fs::symlink_metadata(&self.path)
                && meta.file_type().is_socket()
                && meta.dev() == self.device
                && meta.ino() == self.inode
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    impl ForwardTable {
        /// Bind only this explicit absolute path in a trusted directory.
        /// Applications must prevent other writers from racing pathname cleanup.
        pub fn bind_unix(
            &mut self,
            request: ForwardRequest,
            approved: &Path,
        ) -> Result<ForwardLease<UnixBinding>> {
            self.validate(&request)?;
            if !approved.is_absolute()
                || request.endpoint() != &Endpoint::unix(approved.as_os_str().as_bytes())?
            {
                return Err(Error::Denied("unapproved Unix listener path"));
            }
            let socket = UnixListener::bind(approved)?;
            let meta = fs::symlink_metadata(approved)?;
            self.approve(
                request,
                0,
                UnixBinding {
                    socket,
                    path: approved.to_owned(),
                    device: meta.dev(),
                    inode: meta.ino(),
                },
            )
        }
    }

    impl ForwardLease<UnixBinding> {
        pub async fn accept(&self) -> Result<(UnixStream, Channel)> {
            let (stream, _) = tokio::select! {
                biased;
                _ = self.stopped() => return Err(Error::Closed),
                pair = poll_fn(|cx| match self.with_resource(|binding| binding.socket.poll_accept(cx)) {
                    Ok(poll) => poll.map(|result| result.map_err(Error::from)),
                    Err(e) => Poll::Ready(Err(e)),
                }) => pair?,
            };
            // Unix forwarding has no IP origin field on the wire.
            Ok((
                stream,
                self.open(SocketAddr::from(([127, 0, 0, 1], 0))).await?,
            ))
        }
    }

    impl OpenRequest {
        pub async fn connect_direct_unix(self, approved: &Path) -> Result<(UnixStream, Channel)> {
            if !approved.is_absolute()
                || !matches!(&self.kind, ChannelKind::DirectUnix { path }
                if path.as_ref() == approved.as_os_str().as_bytes())
            {
                return Err(Error::Denied("unapproved Unix destination"));
            }
            let socket = UnixStream::connect(approved).await?;
            Ok((socket, self.accept()?))
        }
    }
}
