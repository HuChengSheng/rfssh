use super::*;
use crate::{
    Error,
    identity::HostTrust,
    transport::{self, Policy, Transport},
};
use ssh_key::{PrivateKey, private::Ed25519Keypair};
use std::{sync::Arc, time::Duration};
use tokio::io::{DuplexStream, duplex};

fn key() -> Arc<PrivateKey> {
    Arc::new(Ed25519Keypair::random(&mut rand::rng()).into())
}

async fn pair() -> Result<(Transport<DuplexStream>, Transport<DuplexStream>)> {
    let (a, b) = duplex(64 * 1024);
    let host = key();
    let trust = HostTrust::pinned(host.public_key().clone());
    let (left, right) = tokio::try_join!(
        transport::client(
            a,
            Policy::default()
                .with_rsa(cfg!(feature = "rsa"))
                .with_ecdsa(cfg!(feature = "ecdsa"))
        ),
        transport::server(
            b,
            Policy::default()
                .with_rsa(cfg!(feature = "rsa"))
                .with_ecdsa(cfg!(feature = "ecdsa")),
            host
        ),
    )?;
    trust.verify("server.test", 22, left.host_key())?;
    Ok((left, right))
}

#[test]
fn rsa_selection_intersects_local_and_peer_policy() {
    use super::client::select_signature;
    let default = "rsa-sha2-512";
    let both = Some("ssh-ed25519,rsa-sha2-256,rsa-sha2-512");
    assert_eq!(select_signature(default, None, both), Some(default));
    assert_eq!(
        select_signature(default, None, Some("ssh-rsa,rsa-sha2-256")),
        Some("rsa-sha2-256")
    );
    assert_eq!(
        select_signature(default, Some("rsa-sha2-256"), both),
        Some("rsa-sha2-256")
    );
    assert_eq!(
        select_signature(default, Some(default), Some("rsa-sha2-256")),
        None
    );
    assert_eq!(select_signature(default, None, None), Some(default));
    assert_eq!(select_signature(default, None, Some("ssh-rsa")), None);
}

#[tokio::test]
async fn discovery_returns_methods_without_authentication() -> Result<()> {
    let (io, mut peer) = pair().await?;
    let trust = HostTrust::pinned(io.host_key().clone());
    let policy = ServerAuth::authorized("alice", key().public_key().clone());
    let (report, server_result) = tokio::join!(
        ClientAuth::probe(io, &trust, "server.test", 22, "alice"),
        server(&mut peer, &policy)
    );
    let methods = report?;
    assert!(!methods.partial_success);
    assert_eq!(methods.remaining, ["publickey"]);
    assert!(server_result.is_err());
    Ok(())
}

#[tokio::test]
async fn local_provider_failure_needs_explicit_alternative() -> Result<()> {
    struct Offline;
    impl Signer for Offline {
        fn sign<'a>(&'a self, _: &'a str, _: &'a [u8]) -> AuthFuture<'a, Vec<u8>> {
            Box::pin(async { Err(Error::Closed) })
        }
    }
    let first = key();
    let second = key();
    let auth = ClientAuth::external(first.public_key().clone(), Arc::new(Offline))
        .or_else(ClientAuth::public_key(second.clone()));
    let allow = ServerAuth::authorized("alice", first.public_key().clone())
        .authorize("alice", second.public_key().clone());
    assert!(matches!(
        login(auth.clone(), allow.clone()).await,
        Err(Error::Closed)
    ));
    let principal = login(auth.retry_signer_failures(), allow).await?;
    assert_eq!(
        principal.fingerprint,
        Some(second.fingerprint(ssh_key::HashAlg::Sha256).to_string())
    );
    Ok(())
}

async fn login(credentials: ClientAuth, policy: ServerAuth) -> Result<Principal> {
    tokio::time::timeout(Duration::from_secs(10), async move {
        let (mut left, mut right) = pair().await?;
        let role = async move { client(&mut left, "alice", &credentials).await };
        let peer = async move { server(&mut right, &policy).await };
        let (_, principal) = tokio::try_join!(role, peer)?;
        Ok(principal)
    })
    .await
    .map_err(|_| Error::Timeout("test login"))?
}

#[tokio::test]
async fn public_key_offer_and_direct_have_same_proof() -> Result<()> {
    for direct in [false, true] {
        let k = key();
        let policy = ServerAuth::authorized("alice", k.public_key().clone()).banner("testing");
        let mut auth = ClientAuth::public_key(k)
            .probe_methods()
            .on_banner(|text, lang| {
                assert_eq!(text, "testing");
                assert!(lang.is_empty());
            });
        if direct {
            auth = auth.direct();
        }
        let principal = login(auth, policy).await?;
        assert_eq!(principal.username, "alice");
        assert_eq!(principal.methods, [Method::PublicKey]);
        assert!(principal.fingerprint.is_some());
    }
    Ok(())
}

#[tokio::test]
async fn account_mismatch_is_denied() {
    let k = key();
    let policy =
        ServerAuth::authorized("bob", k.public_key().clone()).rejection_delay(Duration::ZERO);
    assert!(matches!(
        login(ClientAuth::public_key(k), policy).await,
        Err(Error::Authentication)
    ));
}

// In-memory peers and Tokio's paused clock check policy deadlines without
// making assertions about wall-clock timing or an external identity service.
async fn check_rejections(
    user: &str,
    credentials: ClientAuth,
    policy: &ServerAuth,
    methods: &[&str],
    failures: usize,
    delay: Duration,
) -> Result<()> {
    use tokio::time::Instant;

    let (mut left, mut right) = pair().await?;
    let (tx, mut rx) = tokio::sync::mpsc::channel(failures + 1);
    let credentials = credentials.on_methods(move |report| {
        assert!(tx.try_send((Instant::now(), report.clone())).is_ok());
    });
    let mut previous = Instant::now();
    let (outgoing, incoming) = tokio::join!(
        async move { client(&mut left, user, &credentials).await },
        async move { server(&mut right, policy).await }
    );
    assert!(matches!(outgoing, Err(Error::Authentication)));
    assert!(matches!(incoming, Err(Error::Authentication)));
    for index in 0..=failures {
        let (at, report) = rx
            .try_recv()
            .map_err(|_| Error::Incomplete("missing authentication rejection"))?;
        assert!(!report.partial_success);
        assert_eq!(report.remaining, methods);
        // Discovery is free. All ordinary refusals share a processing floor.
        let floor = if index == 0 { Duration::ZERO } else { delay };
        assert!((floor..=floor + Duration::from_millis(2)).contains(&(at - previous)));
        previous = at;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn discovery_preserves_six_failures_for_either_account() -> Result<()> {
    let policy = ServerAuth::authorized("alice", key().public_key().clone());
    let denied = ClientAuth::public_key(key());
    let credentials = (1..6).fold(denied.clone(), |c, _| c.or_else(denied.clone().direct()));
    for user in ["alice", "other"] {
        check_rejections(
            user,
            credentials.clone(),
            &policy,
            &["publickey"],
            6,
            Duration::from_millis(200),
        )
        .await?;
    }
    Ok(())
}

#[cfg(feature = "password")]
#[tokio::test(start_paused = true)]
async fn external_password_denials_share_the_configured_policy() -> Result<()> {
    let (tx, mut calls) = tokio::sync::mpsc::channel(2);
    let delay = Duration::from_millis(25);
    let policy = ServerAuth::authorized("alice", key().public_key().clone())
        .with_password_fn(move |user, _| {
            assert!(tx.try_send(user.to_owned()).is_ok());
            false
        })
        .attempts(1)
        .rejection_delay(delay);
    for user in ["alice", "other"] {
        check_rejections(
            user,
            ClientAuth::password("test value"),
            &policy,
            &["publickey", "password"],
            1,
            delay,
        )
        .await?;
        assert_eq!(calls.try_recv().as_deref(), Ok(user));
    }
    Ok(())
}

#[cfg(feature = "ecdsa")]
#[tokio::test]
async fn locked_user_signature_policy_cannot_expand_with_features()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let private = Arc::new(PrivateKey::random(
        &mut rand::rng(),
        ssh_key::Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256,
        },
    )?);
    let policy = ServerAuth::authorized("alice", private.public_key().clone())
        .rejection_delay(Duration::ZERO);
    let auth = ClientAuth::public_key(private).direct();
    for client_enabled in [false, true] {
        let host = key();
        let (a, b) = duplex(32768);
        let (mut left, mut right) = tokio::try_join!(
            transport::client(a, Policy::modern().with_ecdsa(client_enabled)),
            transport::server(
                b,
                Policy::modern().with_ecdsa(!client_enabled),
                host.clone()
            )
        )?;
        HostTrust::pinned(host.public_key()).verify("policy.test", 22, left.host_key())?;
        let (outgoing, incoming) = tokio::join!(
            async {
                let result = client(&mut left, "alice", &auth).await;
                drop(left);
                result
            },
            server(&mut right, &policy)
        );
        assert!(incoming.is_err());
        if client_enabled {
            assert!(matches!(outgoing, Err(Error::Authentication)));
        } else {
            assert!(matches!(outgoing, Err(Error::Denied(_))));
        }
    }
    Ok(())
}

#[cfg(feature = "ecdsa")]
#[tokio::test]
async fn all_nist_user_keys_can_sign() -> std::result::Result<(), Box<dyn std::error::Error>> {
    use ssh_key::{
        Algorithm,
        EcdsaCurve::{NistP256, NistP384, NistP521},
    };
    for curve in [NistP256, NistP384, NistP521] {
        let user = Arc::new(PrivateKey::random(
            &mut rand::rng(),
            Algorithm::Ecdsa { curve },
        )?);
        let auth = ServerAuth::authorized("alice", user.public_key().clone());
        let principal = login(ClientAuth::public_key(user), auth).await?;
        assert_eq!(principal.methods, [Method::PublicKey]);
    }
    Ok(())
}

#[cfg(feature = "key-formats")]
#[tokio::test]
async fn rsa_key_supports_both_sha2_signatures()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::identity::{encode_pkcs8, parse_private_key};
    let pair = ssh_key::private::RsaKeypair::random(&mut rand::rng(), 2048)?;
    let key = PrivateKey::from(pair);
    let encoded = encode_pkcs8(&key, None)?;
    let imported = Arc::new(parse_private_key(encoded.as_bytes(), None)?);
    assert_eq!(
        imported.public_identity(),
        crate::identity::PublicIdentity::from(key.public_key())
    );
    for name in ["rsa-sha2-256", "rsa-sha2-512"] {
        let auth = ServerAuth::authorized("alice", key.public_key().clone());
        let credential = ClientAuth::public_key(imported.clone()).with_algorithm(name)?;
        assert_eq!(login(credential, auth).await?.methods, [Method::PublicKey]);
    }
    assert!(
        ClientAuth::public_key(imported)
            .with_algorithm("ssh-rsa")
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn external_signer_requires_offer_and_correct_identity() -> Result<()> {
    struct Never;
    impl Signer for Never {
        fn sign<'a>(&'a self, _: &'a str, _: &'a [u8]) -> AuthFuture<'a, Vec<u8>> {
            Box::pin(async { Err(Error::Cancelled) })
        }
    }
    let k = key();
    let auth = ClientAuth::external(k.public_key().clone(), Arc::new(Never));
    let policy =
        ServerAuth::authorized("alice", k.public_key().clone()).rejection_delay(Duration::ZERO);
    let alternative = auth
        .clone()
        .or_else(ClientAuth::public_key(k))
        .retry_signer_failures();
    assert!(matches!(
        login(alternative, policy.clone()).await,
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        login(auth.clone(), policy).await,
        Err(Error::Cancelled)
    ));
    let wrong_key =
        ServerAuth::authorized("alice", key().public_key().clone()).rejection_delay(Duration::ZERO);
    assert!(matches!(
        login(auth, wrong_key).await,
        Err(Error::Authentication)
    ));
    Ok(())
}

#[cfg(feature = "password")]
#[tokio::test]
async fn mfa_requires_an_independent_password_factor() -> Result<()> {
    let k = key();
    let policy = ServerAuth::authorized("alice", k.public_key().clone())
        .with_password_fn(|user, value| user == "alice" && value == b"test value")
        .require_all()
        .rejection_delay(Duration::ZERO);
    let auth = ClientAuth::public_key(k);
    assert!(matches!(
        login(auth.clone(), policy.clone()).await,
        Err(Error::Authentication)
    ));
    let (tx, mut rx) = tokio::sync::mpsc::channel(3);
    let auth = auth
        .then(ClientAuth::password("test value"))
        .on_methods(move |report| {
            let _ = tx.try_send(report.clone());
        });
    let identity = login(auth, policy).await?;
    let offered = rx
        .try_recv()
        .map_err(|_| Error::Incomplete("missing auth methods"))?;
    assert!(!offered.partial_success);
    assert_eq!(offered.remaining, ["publickey", "password"]);
    let remaining = rx
        .try_recv()
        .map_err(|_| Error::Incomplete("missing remaining factor"))?;
    assert!(remaining.partial_success);
    assert_eq!(remaining.remaining, ["password"]);
    assert_eq!(identity.methods, [Method::PublicKey, Method::Password]);
    Ok(())
}

#[cfg(feature = "cert")]
#[tokio::test]
async fn user_certificate_restricts_services() -> std::result::Result<(), Box<dyn std::error::Error>>
{
    use ssh_key::certificate::Builder;
    let ca = key();
    let leaf = key();
    let mut builder = Builder::new(
        vec![3; 32],
        leaf.public_key().key_data().clone(),
        0,
        u64::MAX,
    )?;
    builder
        .valid_principal("alice")?
        .extension("permit-pty", "")?;
    let auth = ClientAuth::public_key(leaf).with_certificate(builder.sign(&*ca)?)?;
    let policy = ServerAuth::default().trust_user_ca("alice", ca.public_key().clone());
    let principal = login(auth, policy).await?;
    assert!(principal.permits_pty());
    assert!(!principal.permits_forwarding());
    assert!(!principal.permits_agent_forwarding());
    assert!(!principal.permits_x11());
    Ok(())
}

#[cfg(feature = "cert")]
#[tokio::test]
async fn unhandled_certificate_restrictions_fail_closed()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use ssh_key::certificate::Builder;
    let ca = key();
    for (option, value) in [
        ("source-address", "127.0.0.1/32"),
        ("force-command", "fixed-command"),
    ] {
        let leaf = key();
        let mut builder = Builder::new(
            vec![1; 32],
            leaf.public_key().key_data().clone(),
            0,
            u64::MAX,
        )?;
        builder
            .valid_principal("alice")?
            .critical_option(option, value)?;
        let credential = ClientAuth::public_key(leaf).with_certificate(builder.sign(&*ca)?)?;
        let policy = ServerAuth::default()
            .trust_user_ca("alice", ca.public_key().clone())
            .rejection_delay(Duration::ZERO);
        assert!(matches!(
            login(credential, policy).await,
            Err(Error::Authentication)
        ));
    }
    Ok(())
}

#[cfg(feature = "gssapi-client")]
#[tokio::test]
async fn gss_final_step_never_requests_an_unconsumed_output() -> Result<()> {
    use super::codec::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct Provider {
        oids: Vec<Vec<u8>>,
        complete: bool,
        calls: Arc<AtomicUsize>,
        closed: Arc<AtomicBool>,
    }
    struct Context(bool, Arc<AtomicUsize>, Arc<AtomicBool>);
    impl Drop for Context {
        fn drop(&mut self) {
            self.2.store(true, Ordering::Release);
        }
    }
    impl GssProvider for Provider {
        fn mechanisms(&self) -> &[Vec<u8>] {
            &self.oids
        }
        fn start<'a>(&'a self, _: &'a str, _: &'a [u8]) -> AuthFuture<'a, Box<dyn GssContext>> {
            let context = Context(self.complete, self.calls.clone(), self.closed.clone());
            Box::pin(async move { Ok(Box::new(context) as Box<dyn GssContext>) })
        }
    }
    impl GssContext for Context {
        fn step<'a>(&'a mut self, incoming: Option<&'a [u8]>) -> AuthFuture<'a, GssStep> {
            Box::pin(async move {
                let n = self.1.fetch_add(1, Ordering::Relaxed) + 1;
                assert_eq!(incoming.is_some(), n > 1);
                if self.0 && n == 16 {
                    Ok(GssStep::Complete(vec![1]))
                } else {
                    Ok(GssStep::Continue(vec![1]))
                }
            })
        }
        fn mic<'a>(&'a mut self, _: &'a [u8]) -> AuthFuture<'a, Vec<u8>> {
            Box::pin(async { Ok(vec![2]) })
        }
    }

    for complete in [false, true] {
        let calls = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let oid = vec![6, 2, 42, 3];
        let auth = ClientAuth::gssapi(Provider {
            oids: vec![oid.clone()],
            complete,
            calls: calls.clone(),
            closed: closed.clone(),
        });
        let (mut left, mut right) = pair().await?;
        let peer = async {
            assert_eq!(receive(&mut right).await?, service(SERVICE_REQUEST)?);
            right.send(&service(SERVICE_ACCEPT)?).await?;
            let _ = receive(&mut right).await?;
            let mut chosen = vec![METHOD_REPLY];
            binary(&mut chosen, &oid)?;
            right.send(&chosen).await?;
            for round in 1..=16 {
                assert_eq!(receive(&mut right).await?.as_ref(), &[61, 0, 0, 0, 1, 1]);
                if complete && round == 16 {
                    assert_eq!(receive(&mut right).await?.as_ref(), &[66, 0, 0, 0, 1, 2]);
                    return right.send(&[SUCCESS]).await;
                }
                right.send(&[61, 0, 0, 0, 1, 3]).await?;
            }
            Ok(())
        };
        let (result, served) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(client(&mut left, "alice", &auth), peer)
        })
        .await
        .map_err(|_| Error::Timeout("GSS step test"))?;
        served?;
        assert_eq!(calls.load(Ordering::Relaxed), 16);
        assert!(closed.load(Ordering::Acquire));
        if complete {
            result?;
        } else {
            assert!(matches!(result, Err(Error::Limit("GSS rounds"))));
        }
    }
    Ok(())
}

#[cfg(feature = "gssapi-client")]
#[tokio::test]
async fn gss_client_carries_tokens_and_session_bound_mic() -> Result<()> {
    use super::codec::*;
    use sha2::{Digest, Sha256};
    // A deterministic protocol fixture. No Kerberos implementation or
    // operating-system credential store participates in this exchange.
    struct Example(Vec<Vec<u8>>);
    struct Context;
    impl GssProvider for Example {
        fn mechanisms(&self) -> &[Vec<u8>] {
            &self.0
        }
        fn start<'a>(&'a self, _: &'a str, _: &'a [u8]) -> AuthFuture<'a, Box<dyn GssContext>> {
            Box::pin(async { Ok(Box::new(Context) as Box<dyn GssContext>) })
        }
    }
    impl GssContext for Context {
        fn step<'a>(&'a mut self, input: Option<&'a [u8]>) -> AuthFuture<'a, GssStep> {
            Box::pin(async move {
                match input {
                    None => Ok(GssStep::Continue(b"initial".to_vec())),
                    Some(b"challenge") => Ok(GssStep::Complete(b"last".to_vec())),
                    _ => Err(Error::Authentication),
                }
            })
        }
        fn mic<'a>(&'a mut self, data: &'a [u8]) -> AuthFuture<'a, Vec<u8>> {
            Box::pin(async move { Ok(Sha256::digest(data).to_vec()) })
        }
    }
    let oid = vec![6, 2, 42, 3];
    let auth = ClientAuth::gssapi(Example(vec![oid.clone()]));
    for ok in [false, true] {
        let (mut left, mut right) = pair().await?;
        let peer = async {
            assert_eq!(receive(&mut right).await?, service(SERVICE_REQUEST)?);
            right.send(&service(SERVICE_ACCEPT)?).await?;
            let request = receive(&mut right).await?;
            let mut r = Reader(&request);
            assert_eq!(r.byte()?, REQUEST);
            assert_eq!(r.text(30)?, "alice");
            assert_eq!(r.bytes(64)?, CONNECTION);
            assert_eq!(r.text(32)?, "gssapi-with-mic");
            let signed = transcript(right.session_id(), &request[..request.len() - r.0.len()])?;
            assert_eq!(r.number()?, 1);
            assert_eq!(r.bytes(128)?, oid);
            r.end()?;
            let mut select = vec![METHOD_REPLY];
            binary(&mut select, if ok { &oid } else { b"unexpected" })?;
            right.send(&select).await?;
            if !ok {
                return Ok::<_, Error>(());
            }
            for token in [b"initial".as_slice(), b"last"] {
                let mut expected = vec![61];
                binary(&mut expected, token)?;
                assert_eq!(receive(&mut right).await?, expected);
                if token == b"initial" {
                    let mut packet = vec![61];
                    binary(&mut packet, b"challenge")?;
                    right.send(&packet).await?;
                }
            }
            let mut expected = vec![66];
            binary(&mut expected, &Sha256::digest(&signed))?;
            assert_eq!(receive(&mut right).await?, expected);
            right.send(&[SUCCESS]).await
        };
        let (client_result, peer_result) = tokio::join!(client(&mut left, "alice", &auth), peer);
        peer_result?;
        if ok {
            client_result?;
        } else {
            assert!(matches!(client_result, Err(Error::Protocol(_))));
        }
    }
    Ok(())
}

#[cfg(feature = "interactive")]
#[tokio::test(start_paused = true)]
async fn interactive_two_rounds() -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Provider;
    struct Conversation {
        round: u8,
        valid: bool,
    }
    impl ChallengeVerifier for Provider {
        fn begin<'a>(
            &'a self,
            user: &'a str,
            _: &'a str,
        ) -> AuthFuture<'a, Box<dyn ChallengeSession>> {
            let session = Conversation {
                round: 0,
                valid: user == "alice",
            };
            Box::pin(async move { Ok(Box::new(session) as Box<dyn ChallengeSession>) })
        }
    }
    impl ChallengeSession for Conversation {
        fn next<'a>(
            &'a mut self,
            previous: Option<&'a Responses>,
        ) -> AuthFuture<'a, ChallengeStep> {
            Box::pin(async move {
                if self.round > 0 {
                    self.valid &= previous.and_then(|r| r.get(0)) == Some("answer");
                }
                self.round += 1;
                if self.round > 2 {
                    return Ok(if self.valid {
                        ChallengeStep::Accepted
                    } else {
                        ChallengeStep::Rejected
                    });
                }
                Ok(ChallengeStep::Ask(Challenge {
                    name: "challenge".into(),
                    instruction: String::new(),
                    language: String::new(),
                    prompts: vec![Prompt {
                        text: self.round.to_string(),
                        echo: self.round == 1,
                    }],
                }))
            })
        }
    }
    struct Responder {
        user: &'static str,
        answer: &'static str,
        rounds: Arc<AtomicUsize>,
    }
    impl ChallengeResponder for Responder {
        fn respond<'a>(
            &'a self,
            user: &'a str,
            challenge: &'a Challenge,
        ) -> AuthFuture<'a, Responses> {
            Box::pin(async move {
                assert_eq!(user, self.user);
                let round = self.rounds.fetch_add(1, Ordering::Relaxed) + 1;
                let prompt = challenge.prompts.first().ok_or(Error::Authentication)?;
                assert_eq!(prompt.text, round.to_string());
                assert_eq!(prompt.echo, round == 1);
                Responses::new([self.answer.into()])
            })
        }
    }
    let policy = ServerAuth::default().interactive(Provider).attempts(1);
    for (user, answer) in [("alice", "answer"), ("alice", "wrong"), ("other", "answer")] {
        let rounds = Arc::new(AtomicUsize::new(0));
        let auth = ClientAuth::interactive(Responder {
            user,
            answer,
            rounds: rounds.clone(),
        });
        if user == "alice" && answer == "answer" {
            let principal = login(auth, policy.clone()).await?;
            assert_eq!(principal.methods, [Method::Interactive]);
        } else {
            check_rejections(
                user,
                auth,
                &policy,
                &["keyboard-interactive"],
                1,
                Duration::from_millis(200),
            )
            .await?;
        }
        assert_eq!(rounds.load(Ordering::Relaxed), 2);
    }
    Ok(())
}
