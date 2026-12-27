#![cfg(all(feature = "client", feature = "server"))]

use rfssh::{Capacity, Client, Error, Server, SourceLimits, Stage, identity::KeyPair};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use tokio::{io::duplex, time::timeout};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const PEER: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn endpoints() -> Result<(Client, Client, Server, Capacity)> {
    let host = KeyPair::generate_ed25519()?;
    let key = KeyPair::generate_ed25519()?;
    let make_client = |name: &str| {
        Client::builder()
            .username(name)
            .trust(host.public_identity().host_trust())
            .identity(key.client_auth())
            .build()
    };
    let capacity = Capacity::new(8, 4, 16)?;
    let server = Server::builder()
        .host_key(&host)
        .authentication(
            key.public_identity()
                .authorize("fixture")
                .attempts(1)
                .rejection_delay(Duration::ZERO),
        )
        .capacity(capacity.clone())
        .source_limits(SourceLimits {
            max_pending: 1,
            starts_per_second: None,
            auth_penalty: Some(Duration::from_secs(5)),
            ..SourceLimits::default()
        })
        .build()?;
    Ok((
        make_client("fixture")?,
        make_client("unknown")?,
        server,
        capacity,
    ))
}

#[tokio::test(start_paused = true)]
async fn missing_source_and_cancelled_logins_release_all_permits() -> Result<()> {
    let (_, _, server, capacity) = endpoints()?;
    let (a, _b) = duplex(4096);
    let failure = server
        .attach_detailed(a)
        .await
        .err()
        .ok_or("source required")?;
    assert_eq!(failure.stage, Stage::Configuration);
    assert!(matches!(
        failure.error(),
        Error::Config("missing source IP")
    ));
    let scoped = server.for_source(PEER);
    let (a, _b) = duplex(4096);
    let mut blocked = Box::pin(scoped.accept(a));
    assert!(
        timeout(Duration::from_millis(1), &mut blocked)
            .await
            .is_err()
    );
    assert_eq!(capacity.available(), (7, 3, 16));
    let (a, _b) = duplex(4096);
    assert!(matches!(
        server.for_source(PEER).serve_stream(a).await,
        Err(Error::Limit("source handshakes"))
    ));
    assert_eq!(capacity.available(), (7, 3, 16));
    drop(blocked);
    assert_eq!(capacity.available(), (8, 4, 16));
    let (a, _b) = duplex(4096);
    assert!(matches!(
        scoped.accept(a).await,
        Err(Error::Timeout("server login"))
    ));
    assert_eq!(capacity.available(), (8, 4, 16));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn penalty_only_applies_to_rejected_source_until_deadline() -> Result<()> {
    let (client, denied, server, capacity) = endpoints()?;
    let peer = server.for_source(PEER);
    let (x, y) = duplex(8192);
    let (first, second) = tokio::join!(denied.connect_stream(x, "fixture", 22), peer.accept(y));
    assert!(first.is_err());
    assert!(matches!(second, Err(Error::Authentication)));
    assert_eq!(capacity.available(), (8, 4, 16));
    let (a, _b) = duplex(4096);
    assert!(matches!(
        peer.accept(a).await,
        Err(Error::Limit("source penalty"))
    ));
    let other = server.for_source(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    let (a, b) = duplex(8192);
    let (_client, _server) =
        tokio::try_join!(client.connect_stream(a, "fixture", 22), other.accept(b))?;
    tokio::time::advance(Duration::from_secs(5)).await;
    let (a, b) = duplex(8192);
    let (_client, _server) =
        tokio::try_join!(client.connect_stream(a, "fixture", 22), peer.accept(b))?;
    // Pending slots return at login, not when the live SSH connection closes.
    assert_eq!(capacity.available(), (6, 4, 16));
    let (a, b) = duplex(8192);
    let _pair = tokio::try_join!(client.connect_stream(a, "fixture", 22), peer.accept(b))?;
    Ok(())
}

#[cfg(feature = "net")]
#[tokio::test]
async fn listener_uses_socket_peer_before_spawning_login() -> Result<()> {
    use tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
    };
    let (_, _, server, capacity) = endpoints()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let worker = tokio::spawn(async move { server.serve(listener).await });
    let outcome = timeout(Duration::from_secs(5), async {
        let mut first = TcpStream::connect(addr).await?;
        let mut prefix = [0; 4];
        first.read_exact(&mut prefix).await?;
        assert_eq!(&prefix, b"SSH-");
        let mut second = TcpStream::connect(addr).await?;
        match second.read(&mut prefix).await {
            Ok(0) => (),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
            Err(e) => return Err(e),
            Ok(_) => return Err(std::io::Error::other("expected admission refusal")),
        }
        assert_eq!(capacity.available(), (7, 3, 16));
        Ok::<_, std::io::Error>(())
    })
    .await;
    worker.abort();
    assert!(matches!(worker.await, Err(e) if e.is_cancelled()));
    outcome??;
    Ok(())
}
