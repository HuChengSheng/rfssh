use rfssh::{Error, ErrorKind, Failure, Stage, Submission, Termination};

#[test]
fn detailed_errors_omit_external_io_text() {
    use std::error::Error as _;
    let error = Error::from(std::io::Error::other("should-never-appear-in-diagnostics"));
    let failure = Failure::new(error, Stage::Transfer, Submission::Accepted)
        .with_termination(Some(Termination::Io(std::io::ErrorKind::Other, None)));
    assert_eq!(failure.kind(), ErrorKind::Transport);
    let diagnostic = format!(
        "{failure} {failure:?} {} {:?}",
        failure.error(),
        failure.error()
    );
    assert!(!diagnostic.contains("should-never-appear"));
    assert!(failure.source().is_none());
    assert!(failure.error().source().is_none());
    assert!(matches!(failure.into_error(), Error::Io(_)));
}

#[test]
fn channel_refusal_and_peer_shutdown_have_distinct_context() {
    let refusal = Failure::new(
        Error::OpenFailure(2),
        Stage::ChannelOpen,
        Submission::Rejected,
    );
    assert_eq!(refusal.kind(), ErrorKind::Denied);
    assert_eq!(refusal.peer_code(), Some(2));
    assert_eq!(refusal.termination, None);
    let shutdown = Failure::new(
        Error::PeerClosed(11),
        Stage::Driver,
        Submission::Unconfirmed,
    )
    .with_termination(None);
    assert_eq!(shutdown.kind(), ErrorKind::PeerClosed);
    assert_eq!(shutdown.termination, Some(Termination::Remote(11)));
    let lost = Failure::new(Error::Closed, Stage::Execution, Submission::Accepted)
        .with_termination(shutdown.termination);
    assert_eq!(lost.peer_code(), Some(11));
}

#[cfg(all(feature = "client", feature = "server"))]
mod connected {
    use super::*;
    use rfssh::{
        ChannelEvent, Client, Connection, ExitStatus, Incoming, Request, Server, identity::KeyPair,
    };
    use tokio::{
        io::{AsyncWriteExt, duplex},
        time::{Duration, timeout},
    };
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn endpoints(trust: bool, authorized: bool) -> Result<(Client, Server)> {
        let host = KeyPair::generate_ed25519()?;
        let key = KeyPair::generate_ed25519()?;
        let expected = if trust {
            host.public_identity()
        } else {
            KeyPair::generate_ed25519()?.public_identity()
        };
        let client = Client::builder()
            .username("alice")
            .trust(expected.host_trust())
            .identity(key.client_auth())
            .build()?;
        let server = Server::builder()
            .host_key(&host)
            .authentication(
                key.public_identity()
                    .authorize(if authorized { "alice" } else { "bob" })
                    .attempts(1)
                    .rejection_delay(Duration::ZERO),
            )
            .build()?;
        Ok((client, server))
    }

    async fn pair() -> Result<(Connection, Connection)> {
        let (client, server) = endpoints(true, true)?;
        let (x, y) = duplex(8192);
        Ok(tokio::try_join!(
            client.connect_stream_detailed(x, "test.example", 22),
            server.accept_detailed(y)
        )?)
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_stream_preserves_the_handshake_stage() -> Result<()> {
        let (client, server) = endpoints(true, true)?;
        let (a, _unused) = duplex(8192);
        let failure = client
            .attach_detailed(a, "test.example", 22)
            .await
            .err()
            .ok_or("unexpected login")?;
        assert_eq!(failure.stage, Stage::Handshake);
        assert_eq!(failure.kind(), ErrorKind::TimedOut);
        assert_eq!(failure.submission, Submission::NotSubmitted);
        let (b, _unused) = duplex(8192);
        let failure = server
            .attach_detailed(b)
            .await
            .err()
            .ok_or("unexpected server login")?;
        assert_eq!(failure.stage, Stage::Handshake);
        assert_eq!(failure.kind(), ErrorKind::TimedOut);
        Ok(())
    }

    #[tokio::test]
    async fn trust_rejection_precedes_user_authentication() -> Result<()> {
        let (client, server) = endpoints(false, true)?;
        let (a, b) = duplex(8192);
        let (client_result, server_result) = tokio::join!(
            client.attach_detailed(a, "test.example", 22),
            server.attach_detailed(b)
        );
        let failure = client_result.err().ok_or("wrong host accepted")?;
        assert_eq!(failure.kind(), ErrorKind::HostTrust);
        assert_eq!(failure.stage, Stage::HostVerification);
        assert_eq!(failure.submission, Submission::NotSubmitted);
        assert!(matches!(failure.into_error(), Error::HostKey));
        assert!(server_result.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn rejected_login_has_staged_failure_on_both_ends() -> Result<()> {
        let (client, server) = endpoints(true, false)?;
        let (a, b) = duplex(8192);
        let (left, right) = tokio::join!(
            client.connect_stream_detailed(a, "test.example", 22),
            server.accept_detailed(b)
        );
        for outcome in [left, right] {
            let failure = outcome.err().ok_or("login should fail")?;
            assert_eq!(failure.kind(), ErrorKind::Auth);
            assert_eq!(failure.stage, Stage::Authentication);
            assert_eq!(failure.submission, Submission::Rejected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn command_rejection_is_distinct_from_channel_rejection() -> Result<()> {
        let (client, mut server) = pair().await?;
        let handler = async {
            let Some(Incoming::Channel(open)) = server.incoming().await else {
                return Err("missing channel");
            };
            open.reject().map_err(|_| "reject")?;
            let Some(Incoming::Channel(open)) = server.incoming().await else {
                return Err("missing retry channel");
            };
            let mut ch = open.accept().map_err(|_| "accept")?;
            let Some(ChannelEvent::Request(request)) = ch.next_event().await else {
                return Err("missing exec");
            };
            assert!(matches!(&request.request, Request::Exec(_)));
            request.respond(false).map_err(|_| "refuse")
        };
        let attempts = async {
            let first = client
                .exec("private-command")
                .start_detailed()
                .await
                .err()
                .ok_or("unexpected first")?;
            let second = client
                .exec("private-command")
                .output_detailed()
                .await
                .err()
                .ok_or("unexpected second")?;
            assert_eq!(first.submission, Submission::NotSubmitted);
            assert_eq!(first.stage, Stage::ChannelOpen);
            assert_eq!(second.stage, Stage::ChannelRequest);
            assert_eq!(second.submission, Submission::Rejected);
            assert_eq!(second.kind(), ErrorKind::Denied);
            assert!(!format!("{second:?}").contains("private-command"));
            Ok::<(), &str>(())
        };
        timeout(Duration::from_secs(5), async {
            tokio::try_join!(handler, attempts)
        })
        .await??;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn unresolved_exec_is_not_reported_as_a_refusal() -> Result<()> {
        let (client, mut server) = pair().await?;
        let command = client
            .exec("one-shot")
            .timeout(Duration::from_millis(100))
            .report();
        let handler = async {
            let Some(Incoming::Channel(open)) = server.incoming().await else {
                return Err("no channel");
            };
            let mut ch = open.accept().map_err(|_| "channel was cancelled")?;
            let Some(ChannelEvent::Request(req)) = ch.next_event().await else {
                return Err("no request");
            };
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(req);
            Ok::<_, &str>(())
        };
        let (report, handler) = tokio::join!(command, handler);
        handler?;
        assert_eq!(report.stage, Stage::ChannelRequest);
        assert_eq!(report.submission, Submission::Unconfirmed);
        assert!(matches!(report.error, Some(Error::Timeout(_))));
        assert_eq!(report.output.status, ExitStatus::Missing);
        Ok(())
    }

    #[tokio::test]
    async fn nonzero_exit_is_a_process_outcome() -> Result<()> {
        let (client, mut server) = pair().await?;
        let handler = async {
            let Some(Incoming::Channel(open)) = server.incoming().await else {
                return Err("no channel");
            };
            let mut ch = open.accept().map_err(|_| "accept")?;
            let Some(ChannelEvent::Request(req)) = ch.next_event().await else {
                return Err("no request");
            };
            req.respond(true).map_err(|_| "request")?;
            ch.write_all(b"fixture").await.map_err(|_| "write")?;
            ch.notify(Request::ExitStatus(1)).map_err(|_| "status")?;
            ch.shutdown().await.map_err(|_| "shutdown")?;
            ch.close().await.map_err(|_| "close")
        };
        let (report, served) = tokio::join!(
            client
                .exec("fixture")
                .timeout(Duration::from_secs(4))
                .report(),
            handler
        );
        served?;
        assert_eq!(report.submission, Submission::Accepted);
        assert_eq!(report.output.stdout, b"fixture");
        assert_eq!(report.into_result()?.status, ExitStatus::Code(1));
        Ok(())
    }

    #[tokio::test]
    async fn driver_shutdown_is_distinct_from_a_remote_global_refusal() -> Result<()> {
        use bytes::Bytes;
        let (client, mut server) = pair().await?;
        let invalid = client
            .global_detailed("", Bytes::new(), true)
            .await
            .err()
            .ok_or("empty global name")?;
        assert_eq!(invalid.stage, Stage::GlobalRequest);
        assert_eq!(invalid.submission, Submission::NotSubmitted);
        let (outcome, answer) = tokio::join!(
            client.global_detailed("diagnostic@example.org", Bytes::new(), true),
            async {
                let Some(Incoming::Global(req)) = server.incoming().await else {
                    return Err("no global request");
                };
                req.reject().map_err(|_| "rejection unavailable")
            }
        );
        answer?;
        let failure = outcome.err().ok_or("request was accepted")?;
        assert_eq!(failure.stage, Stage::GlobalRequest);
        assert_eq!(failure.submission, Submission::Rejected);
        assert_eq!(failure.termination, None);
        let mut snapshots = client.subscribe();
        server.close().await?;
        timeout(
            Duration::from_secs(3),
            snapshots.wait_for(|s| s.termination.is_some()),
        )
        .await??;
        let ended = client
            .rekey_detailed()
            .await
            .err()
            .ok_or("closed transport accepted rekey")?;
        assert_eq!(ended.stage, Stage::Rekey);
        assert_eq!(ended.submission, Submission::NotSubmitted);
        assert_eq!(ended.termination, Some(Termination::Remote(11)));
        assert_eq!(ended.peer_code(), Some(11));
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_unspawned_driver_retains_its_termination() -> Result<()> {
        let (c, s) = endpoints(true, true)?;
        let (x, y) = duplex(8192);
        let ((client, driver), _server) = tokio::try_join!(
            c.attach_detailed(x, "test.example", 22),
            s.accept_detailed(y)
        )?;
        drop(driver);
        let report = client.exec("never sent").report().await;
        assert_eq!(report.submission, Submission::NotSubmitted);
        assert_eq!(report.termination, Some(Termination::Cancelled));
        assert_eq!(report.stage, Stage::ChannelOpen);
        let failure = report
            .into_result()
            .err()
            .ok_or("closed driver succeeded")?;
        assert_eq!(failure.termination, Some(Termination::Cancelled));
        assert_eq!(failure.kind(), ErrorKind::Closed);
        Ok(())
    }

    #[tokio::test]
    async fn accepted_command_retains_output_and_disconnect_reason() -> Result<()> {
        let (client, mut server) = pair().await?;
        let handler = async {
            let Some(Incoming::Channel(open)) = server.incoming().await else {
                return Err("no channel");
            };
            let mut ch = open.accept().map_err(|_| "accept")?;
            let Some(ChannelEvent::Request(req)) = ch.next_event().await else {
                return Err("no command");
            };
            req.respond(true).map_err(|_| "reply")?;
            ch.write_all(b"part").await.map_err(|_| "write")?;
            ch.flush().await.map_err(|_| "flush")?;
            server.ping().await.map_err(|_| "ping")?;
            server.close().await.map_err(|_| "disconnect")
        };
        let (report, result) = tokio::join!(
            client
                .exec("fixture")
                .timeout(Duration::from_secs(5))
                .report(),
            handler
        );
        result?;
        assert_eq!(report.output.stdout, b"part");
        assert_eq!(report.output.status, ExitStatus::Missing);
        assert_eq!(report.submission, Submission::Accepted);
        assert_eq!(report.stage, Stage::Execution);
        assert_eq!(report.termination, Some(Termination::Remote(11)));
        let failure = report
            .into_result()
            .err()
            .ok_or("partial output was reported as complete")?;
        assert_eq!(failure.kind(), ErrorKind::Incomplete);
        assert_eq!(failure.peer_code(), Some(11));
        Ok(())
    }
}
