#![cfg(all(feature = "client", feature = "server"))]
use bytes::Bytes;
use rfssh::{
    Capacity, Client, Connection, Error, Incoming, Limits, Result, Server, identity::KeyPair,
};
use std::time::Duration;
use tokio::{io::duplex, time::timeout};

fn pair(cap: Capacity) -> Result<(Client, Server)> {
    let host = KeyPair::generate_ed25519()?;
    let user = KeyPair::generate_ed25519()?;
    let client = Client::builder()
        .username("fixture")
        .identity(user.client_auth())
        .trust(host.public_identity().host_trust())
        .build()?;
    let server = Server::builder()
        .host_key(&host)
        .public_key_auth(user.public_identity().authorize("fixture"))
        .capacity(cap)
        .build()?;
    Ok((client, server))
}
async fn link(client: &Client, server: &Server) -> Result<(Connection, Connection)> {
    let (a, b) = duplex(1024);
    tokio::try_join!(
        client.connect_stream(a, "test.invalid", 22),
        server.accept(b)
    )
}

#[tokio::test]
async fn connection_memory_is_reserved_and_rolled_back_on_denial() -> Result<()> {
    let pool = Capacity::new(4, 4, 4)?.with_memory_limit(3 * 1024 * 1024)?;
    let (client, server) = pair(pool.clone())?;
    let (conn, peer) = link(&client, &server).await?;
    let first = pool.reserved_memory();
    assert!(first > 0);
    let (a, b) = duplex(1024);
    let (next, failed) = tokio::join!(
        client.connect_stream(a, "test.invalid", 22),
        server.accept(b)
    );
    assert!(matches!(
        failed,
        Err(Error::Limit("retained connection memory"))
    ));
    drop(next);
    assert_eq!(pool.reserved_memory(), first);
    assert_eq!(pool.available(), (3, 4, 4));
    assert!(matches!(
        conn.open_session().await,
        Err(Error::OpenFailure(4))
    ));
    assert_eq!(pool.available(), (3, 4, 4));
    conn.close().await?;
    peer.closed().await;
    drop(peer);
    assert_eq!(pool.reserved_memory(), 0);
    Ok(())
}

#[tokio::test]
async fn application_owned_requests_hold_their_control_credit() -> Result<()> {
    timeout(Duration::from_secs(4), async {
        let pool = Capacity::new(2, 2, 8)?.with_memory_limit(32 * 1024 * 1024)?;
        let (c, s) = pair(pool.clone())?;
        let (client, mut server) = link(&c, &s).await?;
        let base = pool.reserved_memory();
        let payload = Bytes::from(vec![0x42; 262144]);
        client
            .global("limit@example.test", payload.slice(..24000), false)
            .await?;
        let Some(Incoming::Global(global)) = server.incoming().await else {
            return Err(Error::Closed);
        };
        assert_eq!(global.data.len(), 24000);
        assert!(pool.reserved_memory() >= base + 24000);
        drop(global);
        assert_eq!(pool.reserved_memory(), base);
        let (mut tx, mut rx) = tokio::try_join!(client.open_session(), async {
            let Some(Incoming::Channel(req)) = server.incoming().await else {
                return Err(Error::Closed);
            };
            req.accept()
        })?;
        let window = pool.reserved_memory();
        tx.notify(rfssh::Request::Env(
            "SYNTHETIC".into(),
            payload.slice(..2048),
        ))?;
        let Some(rfssh::ChannelEvent::Request(req)) = rx.next_event().await else {
            return Err(Error::Closed);
        };
        assert!(pool.reserved_memory() >= window + 2048);
        drop(req);
        assert_eq!(pool.reserved_memory(), window);
        tx.close().await?;
        drop(rx);
        client.ping().await?;
        assert_eq!(pool.reserved_memory(), base);
        client.close().await?;
        server.closed().await;
        assert_eq!(pool.reserved_memory(), 0);
        Ok(())
    })
    .await
    .map_err(|_| Error::Timeout("retention fixture"))?
}

#[tokio::test]
async fn local_limit_is_checked_before_transport_ownership() -> Result<()> {
    let pool = Capacity::new(2, 2, 2)?;
    let (client, _) = pair(pool)?;
    assert!(
        Limits {
            memory_limit: 0,
            ..Limits::default()
        }
        .validate()
        .is_err()
    );
    let result = client.connect_stream(duplex(32).0, "", 0).await;
    assert!(matches!(result, Err(Error::Config(_))));
    Ok(())
}

#[test]
fn extension_debug_does_not_print_payload_or_path() {
    let kind = rfssh::ChannelKind::Extension {
        name: "example@invalid".into(),
        data: Bytes::from_static(b"redacted"),
    };
    let path = rfssh::ChannelKind::DirectUnix {
        path: Bytes::from_static(b"redacted"),
    };
    assert!(!format!("{kind:?} {path:?}").contains("redacted"));
}
