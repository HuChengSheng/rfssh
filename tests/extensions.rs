#![cfg(all(feature = "client", feature = "server"))]
#![allow(clippy::unwrap_used, clippy::panic)]
#[cfg(any(
    all(feature = "agent-forward", feature = "x11"),
    all(
        feature = "config",
        feature = "net",
        feature = "known-hosts",
        feature = "forward"
    )
))]
use rfssh::ChannelKind;
#[cfg(all(feature = "agent-forward", feature = "x11"))]
use rfssh::{ChannelEvent, Request};
use rfssh::{Client, ClientAuth, Error, HostTrust, Incoming, Result, Server, ServerAuth};
use ssh_key::{Algorithm, PrivateKey};
use std::{sync::Arc, time::Duration};
use tokio::{io::duplex, time::timeout};
fn peers() -> Result<(Client, Server)> {
    let key = Arc::new(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
    let host = Arc::new(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
    Ok((
        Client::builder()
            .username("reader")
            .identity(ClientAuth::public_key(key.clone()))
            .trust(HostTrust::pinned(host.public_key().clone()))
            .build()?,
        Server::builder()
            .host_identity(host)
            .public_key_auth(ServerAuth::authorized("reader", key.public_key().clone()))
            .build()?,
    ))
}

#[tokio::test]
async fn explicit_open_refusal_and_round_trip() -> Result<()> {
    timeout(Duration::from_secs(4), async {
        let (c, s) = peers()?;
        let (a, b) = duplex(256);
        let (c, mut s) = tokio::try_join!(c.connect_stream(a, "target", 22), s.accept(b))?;
        let (result, ()) = tokio::join!(c.open_session(), async {
            let Some(Incoming::Channel(req)) = s.incoming().await else {
                panic!()
            };
            req.reject_with(rfssh::connection::Refusal::ResourceShortage)
                .unwrap();
        });
        assert!(matches!(result, Err(Error::OpenFailure(4))));
        c.round_trip().await?;
        c.close().await
    })
    .await
    .unwrap()
}
#[cfg(all(feature = "agent-forward", feature = "x11"))]
#[tokio::test]
async fn return_channels_require_a_live_request_and_respect_single_use() -> Result<()> {
    timeout(Duration::from_secs(4), async {
        let (c, s) = peers()?;
        let (a, b) = duplex(512);
        let (mut c, mut s) = tokio::try_join!(c.connect_stream(a, "target", 22), s.accept(b))?;
        let x11 = ChannelKind::X11 {
            origin: "127.0.0.1:6000".parse().unwrap(),
        };
        assert!(s.open(x11.clone()).await.is_err());
        assert!(s.open(ChannelKind::Agent).await.is_err());
        let (mut local, mut remote) = tokio::try_join!(c.open_session(), async {
            let Some(Incoming::Channel(req)) = s.incoming().await else {
                panic!()
            };
            req.accept()
        })?;
        for request in [
            Request::X11 {
                single: true,
                protocol: "MIT-MAGIC-COOKIE-1".into(),
                cookie: bytes::Bytes::from_static(b"0000"),
                screen: 0,
            },
            Request::Agent,
        ] {
            tokio::try_join!(local.request(request), async {
                let Some(ChannelEvent::Request(r)) = remote.next_event().await else {
                    panic!()
                };
                r.respond(true)
            })?;
        }
        for kind in [x11.clone(), ChannelKind::Agent] {
            let (mut returned, _ch) = tokio::try_join!(s.open(kind), async {
                let Some(Incoming::Channel(req)) = c.incoming().await else {
                    panic!()
                };
                req.accept()
            })?;
            returned.close().await?;
        }
        assert!(s.open(x11).await.is_err());
        local.close().await?;
        assert!(s.open(ChannelKind::Agent).await.is_err());
        c.close().await
    })
    .await
    .unwrap()
}

#[cfg(all(
    feature = "client",
    feature = "config",
    feature = "net",
    feature = "known-hosts",
    feature = "forward"
))]
#[tokio::test]
async fn independent_trust_on_two_hops() -> Result<()> {
    use rfssh::{
        config::{Config, Host},
        hops::JumpDialer,
    };
    use tokio::net::TcpListener;
    timeout(Duration::from_secs(6),async{
        let (jump_client,jump)=peers()?;
        let (target_client,target)=peers()?;
        let listener=TcpListener::bind("127.0.0.1:0").await?;
        let port=listener.local_addr()?.port();
        let config=Config::parse(&format!("Host jump\n HostName 127.0.0.1\n Port {port}\nHost dest\n HostName destination.test\n ProxyJump jump")).unwrap();
        let route=config.route("dest",3).unwrap();
        let job=tokio::spawn(async move{
            let mut s=jump.accept(listener.accept().await?.0).await?;
            let Some(Incoming::Channel(req))=s.incoming().await else{panic!()};
            assert!(matches!(&req.kind,ChannelKind::DirectTcp{host,..} if host=="destination.test"));
            let dest=target.accept(req.accept()?).await?;
            dest.closed().await;
            s.closed().await;
            Ok::<_,Error>(())
        });
        let mut dial=JumpDialer::new(move |host:&Host|match host.alias.as_str(){
            "jump"=>Ok(jump_client.clone()), "dest"=>Ok(target_client.clone()), _=>Err(Error::Denied("unknown hop"))
        });
        let chain=route.connect(&mut dial).await?;
        chain.destination().ping().await?;
        chain.close(&mut dial).await;
        job.await.unwrap()
    }).await.unwrap()
}
