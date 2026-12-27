use super::*;

#[test]
fn endpoint_policy_preserves_bind_scope() -> Result<()> {
    let origin = std::net::SocketAddr::from(([127, 0, 0, 1], 88));
    let incoming = |host: &str| ChannelKind::ForwardedTcp {
        host: host.into(),
        port: 2200,
        origin,
    };
    let endpoint = Endpoint::tcp("localhost", 0)?.resolve(2200)?;
    assert!(endpoint.accepts(&incoming("127.0.0.1")));
    assert!(endpoint.accepts(&incoming("::1")));
    assert!(!endpoint.accepts(&incoming("192.0.2.1")));
    assert!(!Endpoint::tcp("::", 2200)?.accepts(&incoming("127.0.0.1")));
    assert!(!Endpoint::tcp("localhost", 2201)?.accepts(&incoming("127.0.0.1")));
    assert!(Endpoint::tcp("localhost", 0)?.resolve(0).is_err());
    Ok(())
}

#[cfg(all(feature = "client", feature = "server"))]
mod integration {
    use super::*;
    use crate::{
        Client, ClientAuth, Connection, HostTrust, Incoming, OpenRequest, Server, ServerAuth,
    };
    use ssh_key::{PrivateKey, private::Ed25519Keypair};
    use std::{net::SocketAddr, sync::Arc, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        time::timeout,
    };
    const TEST_TIMEOUT: Duration = Duration::from_secs(8);
    const ORIGIN: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 7000);

    async fn pair() -> Result<(Connection, Connection)> {
        let key = || Arc::new(PrivateKey::from(Ed25519Keypair::random(&mut rand::rng())));
        let (host, user) = (key(), key());
        let server = Server::builder()
            .host_identity(host.clone())
            .authentication(ServerAuth::authorized("test", user.public_key().clone()))
            .build()?;
        let client = Client::builder()
            .username("test")
            .trust(HostTrust::pinned(host.public_key().clone()))
            .identity(ClientAuth::public_key(user))
            .build()?;
        let (a, b) = duplex(65536);
        tokio::try_join!(client.connect_stream(a, "gateway", 22), server.accept(b))
    }

    async fn request(connection: &mut Connection) -> Result<ForwardRequest> {
        match connection.incoming().await {
            Some(Incoming::Global(raw)) => ForwardRequest::parse(raw),
            _ => Err(Error::Protocol("expected a global request")),
        }
    }

    async fn opening(connection: &mut Connection) -> Result<OpenRequest> {
        match connection.incoming().await {
            Some(Incoming::Channel(open)) => Ok(open),
            _ => Err(Error::Protocol("expected an incoming channel")),
        }
    }

    #[tokio::test]
    async fn virtual_routes_cancel_and_rebind() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let (mut client, mut server) = pair().await?;
            let mut table = ForwardTable::new(&server)?;
            let (forward, lease) = tokio::try_join!(client.remote_tcpip("private", 0), async {
                table.approve(request(&mut server).await?, 4500, "route-a")
            })?;
            assert_eq!(forward.port(), Some(4500));
            assert_eq!(lease.with_resource(|r| *r)?, "route-a");
            let (mut tx, mut rx) = tokio::try_join!(lease.open(ORIGIN), async {
                forward.accept(opening(&mut client).await?)
            })?;
            tokio::try_join!(forward.cancel(), async {
                table.cancel(request(&mut server).await?)
            })?;
            assert!(!lease.is_active());
            assert!(lease.open(ORIGIN).await.is_err());
            // Already opened streams can still drain after cancellation.
            tx.write_all(b"tail").await?;
            tx.shutdown().await?;
            let mut tail = Vec::new();
            rx.read_to_end(&mut tail).await?;
            assert_eq!(tail, b"tail");
            let (next, replacement) =
                tokio::try_join!(client.remote_tcpip("private", 4500), async {
                    table.approve(request(&mut server).await?, 4500, "route-b")
                })?;
            drop(lease);
            assert!(replacement.is_active());
            drop(next);
            table.cancel(request(&mut server).await?)?;
            assert_eq!(table.active(), 0);
            Ok(())
        })
        .await
        .map_err(|_| Error::Timeout("virtual route test"))?
    }

    #[tokio::test]
    async fn abandoned_open_compensates_using_actual_port() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let (client, mut server) = pair().await?;
            let mut table = ForwardTable::new(&server)?;
            let owner = client.handle();
            let wait = tokio::spawn(async move { owner.remote_tcpip("localhost", 0).await });
            let pending = request(&mut server).await?;
            wait.abort();
            assert!(wait.await.is_err());
            let lease = table.approve(pending, 5000, ())?;
            let cancel = request(&mut server).await?;
            assert_eq!(cancel.endpoint(), &Endpoint::tcp("localhost", 5000)?);
            table.cancel(cancel)?;
            assert!(!lease.is_active());
            client.ping().await?;
            Ok(())
        })
        .await
        .map_err(|_| Error::Timeout("late binding test"))?
    }

    #[tokio::test]
    async fn ownership_prevents_cross_connection_approval() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let (client, mut server) = pair().await?;
            let (_other_client, other_server) = pair().await?;
            let mut table = ForwardTable::new(&other_server)?;
            let (result, wrong) = tokio::join!(client.remote_tcpip("private", 5000), async {
                table.approve(request(&mut server).await?, 5000, ())
            });
            assert!(matches!(wrong, Err(Error::Denied(_))));
            assert!(matches!(result, Err(Error::Denied(_))));
            assert_eq!(table.active(), 0);
            Ok(())
        })
        .await
        .map_err(|_| Error::Timeout("lease owner test"))?
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn tcp_accept_and_immediate_rebind() -> Result<()> {
        use tokio::net::{TcpListener, TcpStream};
        timeout(TEST_TIMEOUT, async {
            let (mut client, mut server) = pair().await?;
            let mut table = ForwardTable::new(&server)?;
            let (forward, lease) = tokio::try_join!(client.remote_tcpip("127.0.0.1", 0), async {
                table.bind_loopback(request(&mut server).await?).await
            })?;
            let address = lease.with_resource(TcpListener::local_addr)??;
            assert_eq!(forward.port(), Some(address.port()));
            let mut socket = TcpStream::connect(address).await?;
            let ((mut visitor, mut outbound), mut inbound) =
                tokio::try_join!(lease.accept(), async {
                    forward.accept(opening(&mut client).await?)
                })?;
            socket.write_all(b"echo").await?;
            let mut data = [0u8; 4];
            visitor.read_exact(&mut data).await?;
            outbound.write_all(&data).await?;
            inbound.read_exact(&mut data).await?;
            assert_eq!(&data, b"echo");
            drop(socket);
            drop(visitor);
            tokio::try_join!(forward.cancel(), async {
                table.cancel(request(&mut server).await?)
            })?;
            assert!(!lease.is_active());
            let again = TcpListener::bind(address).await?;
            assert_eq!(again.local_addr()?, address);
            Ok(())
        })
        .await
        .map_err(|_| Error::Timeout("TCP lease test"))?
    }

    #[cfg(feature = "unix-forward")]
    #[tokio::test]
    async fn streamlocal_wire_keeps_path_bytes() -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            let (mut client, mut server) = pair().await?;
            let mut table = ForwardTable::new(&server)?;
            let path = b"/virtual/\xff";
            let (forward, lease) = tokio::try_join!(client.remote_streamlocal(path), async {
                table.approve(request(&mut server).await?, 0, ())
            })?;
            assert_eq!(forward.endpoint(), &Endpoint::unix(path)?);
            let (_a, _b) = tokio::try_join!(lease.open(ORIGIN), async {
                forward.accept(opening(&mut client).await?)
            })?;
            tokio::try_join!(forward.cancel(), async {
                table.cancel(request(&mut server).await?)
            })?;
            assert!(!lease.is_active());
            Ok(())
        })
        .await
        .map_err(|_| Error::Timeout("Unix forward test"))?
    }

    #[cfg(all(feature = "unix-forward", unix))]
    #[tokio::test]
    async fn unix_listener_releases_only_its_own_path() -> Result<()> {
        use std::os::unix::ffi::OsStrExt;
        use tokio::net::UnixStream;
        timeout(TEST_TIMEOUT, async {
            let (mut client, mut server) = pair().await?;
            let mut table = ForwardTable::new(&server)?;
            let folder = tempfile::tempdir()?;
            let path = folder.path().join("socket");
            let bytes = path.as_os_str().as_bytes();
            let (forward, lease) = tokio::try_join!(client.remote_streamlocal(bytes), async {
                table.bind_unix(request(&mut server).await?, &path)
            })?;
            let mut visitor = UnixStream::connect(&path).await?;
            let ((mut incoming, mut out), mut receiver) =
                tokio::try_join!(lease.accept(), async {
                    forward.accept(opening(&mut client).await?)
                })?;
            visitor.write_all(b"U").await?;
            let value = incoming.read_u8().await?;
            out.write_u8(value).await?;
            assert_eq!(receiver.read_u8().await?, b'U');
            tokio::try_join!(forward.cancel(), async {
                table.cancel(request(&mut server).await?)
            })?;
            assert!(!path.exists());
            let (next, next_lease) = tokio::try_join!(client.remote_streamlocal(bytes), async {
                table.bind_unix(request(&mut server).await?, &path)
            })?;
            // A replacement file is owned by the application. Cleanup of the
            // now-renamed listener must never remove the replacement.
            std::fs::rename(&path, folder.path().join("old"))?;
            std::fs::write(&path, b"application")?;
            tokio::try_join!(next.cancel(), async {
                table.cancel(request(&mut server).await?)
            })?;
            assert!(!next_lease.is_active());
            assert_eq!(std::fs::read(&path)?, b"application");
            Ok(())
        })
        .await
        .map_err(|_| Error::Timeout("Unix listener test"))?
    }
}
