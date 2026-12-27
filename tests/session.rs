#![cfg(all(feature = "client", feature = "server"))]
#![allow(clippy::unwrap_used, clippy::panic)]
use rfssh::{
    Channel, ChannelEvent, Client, ClientAuth, Connection, Error, ExitStatus, HostTrust, Incoming,
    Limits, Policy, Request, Result, Server, ServerAuth,
};
use ssh_key::{Algorithm, PrivateKey};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    time::timeout,
};

fn pair(limits: Limits) -> Result<(Client, rfssh::server::ServerBuilder)> {
    let key = Arc::new(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
    let host = Arc::new(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
    let policy = Policy::modern().curve25519_only(false);
    let client = Client::builder()
        .username("demo")
        .policy(policy.clone())
        .limits(limits.clone())
        .trust(HostTrust::pinned(host.public_key().clone()))
        .identity(ClientAuth::public_key(key.clone()))
        .build()?;
    let server = Server::builder()
        .policy(policy)
        .limits(limits)
        .host_identity(host)
        .public_key_auth(ServerAuth::authorized("demo", key.public_key().clone()));
    Ok((client, server))
}
async fn attached(limits: Limits) -> Result<(Connection, Connection)> {
    let (client, server) = pair(limits)?;
    let server = server.build()?;
    let (a, b) = duplex(2048);
    tokio::try_join!(client.connect_stream(a, "localhost", 22), server.accept(b))
}
async fn open(client: &Connection, server: &mut Connection) -> Result<(Channel, Channel)> {
    tokio::try_join!(client.open_session(), async {
        match server.incoming().await {
            Some(Incoming::Channel(c)) => c.accept(),
            _ => Err(Error::Closed),
        }
    })
}

#[tokio::test]
async fn exec_collects_tail_and_bounds_capture() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let (client, server) = pair(Limits::default())?;
        let server = server
            .exec_service(|session, mut ch| async move {
                assert_eq!(session.user.username, "demo");
                assert_eq!(session.command.as_deref(), Some(b"status".as_slice()));
                ch.write_extended(1, b"err").await?;
                ch.notify(Request::ExitStatus(7))?;
                ch.write_all(b"tail").await?;
                ch.shutdown().await?;
                ch.close().await
            })
            .build()?;
        let (a, b) = duplex(4096);
        let running = tokio::spawn(async move { server.serve_stream(b).await });
        let c = client.connect_stream(a, "localhost", 22).await?;
        let result = c.exec("status").capture_limit(5).output().await?;
        assert_eq!(result.stderr, b"err");
        assert_eq!(result.stdout, b"ta");
        assert_eq!(result.stdout_bytes, 4);
        assert!(result.truncated);
        assert_eq!(result.status, ExitStatus::Code(7));
        let mut ch = c.open_session().await?;
        assert!(matches!(
            ch.request(Request::Shell).await,
            Err(Error::Denied(_))
        ));
        ch.close().await?;
        c.close().await?;
        running.await.unwrap()
    })
    .await
    .unwrap()
}
#[tokio::test]
async fn slow_receiver_cannot_stall_peer_and_eof_is_half_close() -> Result<()> {
    timeout(Duration::from_secs(8), async {
        let (c, mut s) = attached(Limits {
            window: 64,
            max_packet: 32,
            write_budget: 4096,
            ..Limits::default()
        })
        .await?;
        let (mut a, mut ar) = open(&c, &mut s).await?;
        let (mut b, mut br) = open(&c, &mut s).await?;
        let slow = tokio::spawn(async move {
            a.write_all(&[3; 4096]).await?;
            a.shutdown().await?;
            Ok::<_, Error>(a)
        });
        let fast = tokio::spawn(async move {
            b.write_all(&[9; 4096]).await?;
            b.shutdown().await?;
            Ok::<_, Error>(b)
        });
        let mut data = Vec::new();
        br.read_to_end(&mut data).await?;
        assert_eq!(data, vec![9; 4096]);
        assert!(!slow.is_finished());
        c.ping().await?;
        c.rekey().await?;
        br.write_all(b"after-eof").await?;
        br.shutdown().await?;
        let mut b = fast.await.unwrap()?;
        data.clear();
        b.read_to_end(&mut data).await?;
        assert_eq!(data, b"after-eof");
        data.clear();
        ar.read_to_end(&mut data).await?;
        assert_eq!(data, vec![3; 4096]);
        let mut a = slow.await.unwrap()?;
        a.close().await?;
        b.close().await?;
        assert_eq!(c.snapshot().active, 0);
        c.close().await
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn cancelled_opener_closes_late_confirmation() -> Result<()> {
    timeout(Duration::from_secs(4), async {
        let (c, mut s) = attached(Limits {
            max_channels: 1,
            ..Limits::default()
        })
        .await?;
        let h = c.handle();
        let t = tokio::spawn(async move { h.open_session().await });
        let Some(Incoming::Channel(offer)) = s.incoming().await else {
            panic!()
        };
        t.abort();
        assert!(t.await.is_err());
        let mut channel = offer.accept()?;
        assert!(matches!(
            channel.next_event().await,
            Some(ChannelEvent::Closed)
        ));
        c.ping().await?;
        let (_a, _b) = open(&c, &mut s).await?;
        c.close().await
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn cancelled_request_preserves_reply_order() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let (c, mut s) = attached(Limits::default()).await?;
        let (mut client, mut server) = open(&c, &mut s).await?;
        let Some(ChannelEvent::Request(old)) = ({
            let first = client.request(Request::Shell);
            tokio::pin!(first);
            tokio::select! {e=server.next_event()=>e,_=&mut first=>panic!()}
        }) else {
            panic!()
        };
        old.respond(false)?;
        let (result, ()) = tokio::join!(client.request(Request::Shell), async {
            let Some(ChannelEvent::Request(second)) = server.next_event().await else {
                panic!()
            };
            second.respond(true).unwrap();
        });
        result?;
        c.close().await
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn unknown_host_rejected_before_login() -> Result<()> {
    let (c, _) = pair(Limits::default())?;
    let (_, s) = pair(Limits::default())?;
    let server = s.build()?;
    let (a, b) = duplex(4096);
    let (client, server) = tokio::join!(c.connect_stream(a, "localhost", 22), server.accept(b));
    assert!(matches!(client, Err(Error::HostKey)));
    assert!(server.is_err());
    Ok(())
}

#[tokio::test]
async fn connection_shutdown_stops_existing_channel() -> Result<()> {
    let (c, mut s) = attached(Limits::default()).await?;
    let (mut a, _b) = open(&c, &mut s).await?;
    drop(s);
    assert!(matches!(
        timeout(Duration::from_secs(2), a.next_event())
            .await
            .unwrap(),
        Some(ChannelEvent::Closed)
    ));
    assert!(a.incomplete());
    Ok(())
}

#[tokio::test]
async fn revoked_permission_stops_a_registered_service() -> Result<()> {
    timeout(Duration::from_secs(4), async {
        let (c, s) = pair(Limits::default())?;
        let permit = rfssh::server::Permit::grant();
        let auth = permit.clone();
        let svc = s
            .authorize(move |user, req| {
                (user.username == "demo"
                    && matches!(req,Request::Exec(cmd) if cmd.as_ref()==b"read"))
                .then(|| auth.clone())
            })
            .exec_service(|_, mut ch| async move {
                ch.write_all(b"started").await?;
                std::future::pending::<Result<()>>().await
            })
            .build()?;
        let (a, b) = duplex(2048);
        let job = tokio::spawn(async move { svc.serve_stream(b).await });
        let client = c.connect_stream(a, "localhost", 22).await?;
        assert!(matches!(
            client.exec("write").start().await,
            Err(Error::Denied(_))
        ));
        let mut p = client.exec("read").start().await?;
        assert!(p.next_event().await?.is_some());
        permit.revoke();
        assert_eq!(p.wait().await?, ExitStatus::Missing);
        assert!(matches!(
            client.exec("read").start().await,
            Err(Error::Denied(_))
        ));
        client.close().await?;
        job.await.unwrap()
    })
    .await
    .unwrap()
}
#[tokio::test]
async fn shared_permits_are_reclaimed_when_the_channels_end() -> Result<()> {
    timeout(Duration::from_secs(4), async {
        let limits = Limits {
            max_channels: 2,
            window: 512,
            write_budget: 1024,
            ..Limits::default()
        };
        let (c, s) = pair(limits)?;
        let capacity = rfssh::Capacity::new(2, 1, 3)?.with_channel_bytes(1024)?;
        let srv = s.capacity(capacity.clone()).build()?;
        let (a, b) = duplex(500);
        let (client, mut server) =
            tokio::try_join!(c.connect_stream(a, "localhost", 22), srv.accept(b))?;
        let (mut one, remote) = open(&client, &mut server).await?;
        assert_eq!(capacity.available_bytes(), Some(0));
        assert!(matches!(
            client.open_session().await,
            Err(Error::OpenFailure(4))
        ));
        one.close().await?;
        drop(remote);
        client.ping().await?;
        assert_eq!(capacity.available_bytes(), Some(1024));
        let (mut two, _remote) = open(&client, &mut server).await?;
        assert!(two.generation() > one.generation());
        two.close().await?;
        assert!(!two.close_report().incomplete);
        client.close().await
    })
    .await
    .unwrap()
}
#[cfg(feature = "observe")]
#[tokio::test]
async fn observation_is_bounded_and_retains_the_final_reason() -> Result<()> {
    let observer = rfssh::observe::Observer::new(2)?;
    let mut events = observer.subscribe();
    let (c, s) = pair(Limits::default())?;
    let s = s.observe(observer).build()?;
    let (a, b) = duplex(1024);
    let (c, s) = tokio::try_join!(c.connect_stream(a, "localhost", 22), s.accept(b))?;
    c.round_trip().await?;
    c.close().await?;
    s.closed().await;
    assert!(matches!(
        events.recv().await,
        Err(tokio::sync::broadcast::error::RecvError::Lagged(_))
    ));
    let last = timeout(Duration::from_secs(1), async {
        loop {
            let e = events.recv().await.unwrap();
            if e.phase == rfssh::observe::Phase::Closed {
                break e;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(
        last.stats.termination,
        Some(rfssh::connection::Termination::Remote(11))
    );
    Ok(())
}
#[tokio::test]
async fn coalesced_packets_preserve_small_stream_boundaries() -> Result<()> {
    timeout(Duration::from_secs(4),async{
        let (c,mut s)=attached(Limits{queue_slots:4,..Limits::default()}).await?;
        let (mut tx,mut rx)=open(&c,&mut s).await?;
        for _ in 0..200 {
            tx.write_all(b"o").await?;
            tx.write_extended(1,b"e").await?;
        }
        tx.shutdown().await?;
        c.ping().await?;
        for _ in 0..200 {
            assert!(matches!(rx.next_event().await,Some(ChannelEvent::Data(d)) if d.as_ref()==b"o"));
            assert!(matches!(rx.next_event().await,Some(ChannelEvent::Extended{code:1,data}) if data.as_ref()==b"e"));
        }
        assert!(matches!(rx.next_event().await,Some(ChannelEvent::Eof)));
        c.close().await
    }).await.unwrap()
}

#[tokio::test]
async fn partial_command_result_survives_disconnect() -> Result<()> {
    timeout(Duration::from_secs(3), async {
        let (c, s) = attached(Limits::default()).await?;
        let mut server = s;
        let (report, peer) = tokio::join!(c.exec("status").report(), async move {
            let Some(Incoming::Channel(open)) = server.incoming().await else {
                return Err(Error::Closed);
            };
            let mut ch = open.accept()?;
            let Some(ChannelEvent::Request(req)) = ch.next_event().await else {
                return Err(Error::Closed);
            };
            req.respond(true)?;
            ch.write_all(b"part").await?;
            ch.notify(Request::ExitStatus(8))?;
            ch.flush().await?;
            server.ping().await?;
            server.close().await
        });
        peer?;
        assert_eq!(report.submission, rfssh::Submission::Accepted);
        assert!(report.error.is_some());
        assert_eq!(report.output.stdout, b"part");
        assert_eq!(report.output.status, ExitStatus::Code(8));
        Ok(())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn only_registered_vendor_channels_are_offered() -> Result<()> {
    let (c, s) = attached(Limits::default()).await?;
    let outcome = s
        .open(rfssh::ChannelKind::Extension {
            name: "events@example.test".into(),
            data: bytes::Bytes::new(),
        })
        .await;
    assert!(matches!(outcome, Err(Error::OpenFailure(3))));
    c.close().await
}

#[tokio::test]
async fn graceful_shutdown_counts_live_channels() -> Result<()> {
    let (client, mut server) = attached(Limits::default()).await?;
    let (mut tx, mut rx) = open(&client, &mut server).await?;
    tx.write_all(b"final bytes").await?;
    let summary = client
        .drain(tokio::time::Instant::now() + Duration::from_secs(1))
        .await;
    assert_eq!(
        (
            summary.channels,
            summary.unfinished,
            summary.unsent_bytes,
            summary.unconfirmed_bytes
        ),
        (1, 0, 0, 0)
    );
    assert!(summary.error.is_none());
    let mut bytes = Vec::new();
    rx.read_to_end(&mut bytes).await?;
    assert_eq!(bytes, b"final bytes");
    Ok(())
}
#[tokio::test]
async fn shutdown_deadline_reports_bytes_blocked_by_zero_credit() -> Result<()> {
    let (client, mut server) = attached(Limits {
        window: 16,
        ..Limits::default()
    })
    .await?;
    let (mut tx, _rx) = open(&client, &mut server).await?;
    tx.write_all(&[7; 2048]).await?;
    client.ping().await?;
    let summary = client
        .drain(tokio::time::Instant::now() + Duration::from_millis(200))
        .await;
    assert!(summary.deadline_elapsed);
    assert_eq!(summary.unfinished, 1);
    assert_eq!(summary.unsent_bytes, 2032);
    Ok(())
}

#[tokio::test]
async fn denied_exec_releases_the_only_slot_before_returning() -> Result<()> {
    timeout(Duration::from_secs(6), async {
        let (c, s) = pair(Limits {
            max_channels: 1,
            ..Limits::default()
        })?;
        let srv = s
            .authorize(|_, _| None)
            .exec_service(|_, _| async { panic!("must not run") })
            .build()?;
        let (a, b) = duplex(512);
        let job = tokio::spawn(async move { srv.serve_stream(b).await });
        let client = c.connect_stream(a, "localhost", 22).await?;
        for _ in 0..16 {
            assert!(matches!(
                client.exec("a").start().await,
                Err(Error::Denied(_))
            ));
            let report = client.exec("b").report().await;
            assert_eq!(report.submission, rfssh::Submission::Rejected);
            assert!(matches!(report.error, Some(Error::Denied(_))));
        }
        client.close().await?;
        job.await.unwrap()
    })
    .await
    .unwrap()
}
