use super::*;
use ssh_key::Algorithm;
use tokio::io::{DuplexStream, duplex};

type TestIo = Transport<DuplexStream>;

#[test]
fn restricted_policy_is_invariant_under_feature_unification() -> Result<()> {
    let p = Policy::modern()
        .curve25519_only(false)
        .strict_required(true)
        .identification("application", Some("private-metadata"))?
        .ciphers(&[Cipher::Aes256Gcm])?;
    let accepted = p.effective()?;
    assert_eq!(accepted.exchanges(), ["curve25519-sha256"]);
    assert_eq!(accepted.signatures(), ["ssh-ed25519"]);
    assert_eq!(accepted.ciphers(), [Cipher::Aes256Gcm]);
    assert_eq!(accepted.compression(), ["none"]);
    assert!(accepted.strict_required());
    assert_eq!(accepted.strict_kex(), StrictKex::Strict);
    let restored = p.clone().strict_required(false).effective()?;
    assert_eq!(restored.strict_kex(), StrictKex::Modern);
    assert!(!restored.strict_required());
    assert!(!accepted.accepts_host_certificates());
    assert!(!accepted.requires_host_certificate());
    assert!(!accepted.presents_host_certificate());
    assert_eq!(
        accepted.rekey_limits(),
        (1 << 30, 1 << 30, Duration::from_secs(3600))
    );
    assert!(!format!("{accepted:?}").contains("private-metadata"));
    let key = host()?;
    p.validate_host(&key)?;
    for client in [false, true] {
        let hosts = p.host_names((!client).then_some(key.as_ref()))?;
        let offer = make_offer(&p, &hosts, client, true)?;
        let mut r = negotiation::Fields(&offer[17..]);
        let kex = r.string()?;
        let expected = if client {
            "curve25519-sha256,ext-info-c,kex-strict-c-v00@openssh.com"
        } else {
            "curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com"
        };
        assert_eq!(kex, expected.as_bytes());
        assert_eq!(r.string()?, b"ssh-ed25519");
        assert_eq!(r.string()?, b"aes256-gcm@openssh.com");
        assert_eq!(r.string()?, b"aes256-gcm@openssh.com");
        r.string()?;
        r.string()?;
        assert_eq!(r.string()?, b"none");
        assert_eq!(r.string()?, b"none");
        let wider = Policy::modern().ciphers(&[Cipher::ChaCha20Poly1305])?;
        let incompatible = make_offer(&wider, &hosts, !client, true)?;
        assert!(negotiate(&p, &hosts, &incompatible, client, None).is_err());
    }
    Ok(())
}

#[test]
fn unavailable_options_fail_policy_validation() -> Result<()> {
    let p = Policy::modern();
    assert_eq!(
        p.clone().with_rsa(true).effective().is_ok(),
        cfg!(feature = "rsa")
    );
    assert_eq!(
        p.clone().with_ecdsa(true).validate().is_ok(),
        cfg!(feature = "ecdsa")
    );
    assert_eq!(
        p.clone().accept_host_certificates(true).validate().is_ok(),
        cfg!(feature = "cert")
    );
    assert_eq!(Policy::require_hybrid().is_ok(), cfg!(feature = "hybrid"));
    assert_eq!(
        p.effective()?.exchanges().contains(&policy::HYBRID),
        cfg!(feature = "hybrid")
    );
    let mut invalid = p.clone();
    invalid.kex = vec![policy::HYBRID];
    assert_eq!(invalid.validate().is_ok(), cfg!(feature = "hybrid"));
    invalid.kex.clear();
    assert!(invalid.validate().is_err());
    invalid.kex = vec!["none"];
    assert!(invalid.validate().is_err());
    Ok(())
}

#[tokio::test]
async fn invalid_policy_rejected_before_identification() -> Result<()> {
    let mut policy = Policy::modern();
    policy.ciphers.clear();
    let (x, mut y) = duplex(256);
    let result = client(x, policy).await;
    assert!(matches!(result, Err(Error::Config(_))));
    assert_eq!(y.read(&mut [0; 1]).await?, 0);
    Ok(())
}

#[tokio::test]
async fn rekey_state_uses_injected_clock() -> Result<()> {
    let (mut a, _b) = pair(Policy::modern(), Policy::modern(), 4096).await?;
    let injected = now() + Duration::from_secs(61);
    a.state.start(injected, &mut a.io.outgoing)?;
    assert_eq!(a.state.deadline, injected + REKEY_TIMEOUT);
    let expected = a.io.outgoing.len();
    a.state
        .start(injected + Duration::from_secs(1), &mut a.io.outgoing)?;
    assert_eq!(a.state.deadline, injected + REKEY_TIMEOUT);
    assert_eq!(a.io.outgoing.len(), expected);
    Ok(())
}

fn host() -> Result<Arc<PrivateKey>> {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .map(Arc::new)
        .map_err(|_| Error::Crypto("test host key"))
}

async fn pair(a: Policy, b: Policy, capacity: usize) -> Result<(TestIo, TestIo)> {
    let key = host()?;
    let (x, y) = duplex(capacity);
    let (client, server) = tokio::try_join!(client(x, a), server(y, b, key.clone()))?;
    assert_eq!(client.session_id(), server.session_id());
    assert_eq!(client.host_key(), &PublicIdentity::from(key.public_key()));
    assert_eq!(client.negotiated(), server.negotiated());
    assert!(client.negotiated().strict);
    Ok((client, server))
}

async fn exercise(policy: Policy) -> Result<()> {
    let (mut a, mut b) =
        tokio::time::timeout(Duration::from_secs(5), pair(policy.clone(), policy, 13))
            .await
            .map_err(|_| Error::Timeout("handshake"))??;
    let id = a.session_id().to_vec();
    let (r, s) = tokio::try_join!(
        async {
            a.send(&[5, 1]).await?;
            a.recv().await
        },
        async {
            let packet = b.recv().await?;
            b.send(&[6, 2]).await?;
            Ok(packet)
        }
    )?;
    assert_eq!(r.as_ref(), [6, 2]);
    assert_eq!(s.as_ref(), [5, 1]);
    assert_eq!(a.server_signatures(), Some("ssh-ed25519"));
    a.authenticated();
    b.authenticated();
    let data = vec![94; 32768];
    let (rx, tx) = tokio::try_join!(
        async {
            a.send(&data).await?;
            a.recv().await
        },
        async {
            b.send(&data).await?;
            b.recv().await
        }
    )?;
    assert_eq!(rx, data);
    assert_eq!(tx, data);
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(a.rekey(), b.rekey())
    })
    .await
    .map_err(|_| Error::Timeout("crossed rekey"))??;
    assert_eq!(a.key_epoch(), 2);
    assert_eq!(b.key_epoch(), 2);
    assert_eq!(a.session_id(), id);
    assert_eq!(b.session_id(), id);
    let ((), packet) = tokio::try_join!(a.send(&[96, 3]), b.recv())?;
    assert_eq!(packet.as_ref(), [96, 3]);
    Ok(())
}

#[tokio::test]
async fn three_ciphers_partial_writes_and_crossed_rekey() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(20), async {
        for cipher in [
            Cipher::ChaCha20Poly1305,
            Cipher::Aes128Gcm,
            Cipher::Aes256Gcm,
        ] {
            exercise(Policy::modern().curve25519_only(false).ciphers(&[cipher])?).await?;
        }
        Ok(())
    })
    .await
    .map_err(|_| Error::Timeout("cipher test"))?
}

#[cfg(feature = "hybrid")]
#[tokio::test]
async fn require_hybrid_and_reject_classical_peer() -> Result<()> {
    exercise(Policy::require_hybrid()?).await?;
    assert!(
        pair(
            Policy::require_hybrid()?,
            Policy::modern().curve25519_only(false),
            4096
        )
        .await
        .is_err()
    );
    Ok(())
}

#[test]
fn compression_requires_none_in_both_directions() -> Result<()> {
    let policy = Policy::modern();
    let hosts = policy.host_names(None)?;
    for (client, initial) in [(false, true), (true, true), (false, false), (true, false)] {
        let peer = make_offer(&policy, &hosts, !client, initial)?;
        let previous = (!initial).then_some(true);
        let mut fields = negotiation::Fields(&peer[17..]);
        for _ in 0..6 {
            fields.string()?;
        }
        let prefix = &peer[..peer.len() - fields.0.len()];
        assert_eq!(fields.string()?, b"none");
        assert_eq!(fields.string()?, b"none");
        for (ctos, stoc, accepted) in [
            ("none", "none", true),
            ("zlib@openssh.com,none", "none,zlib", true),
            ("zlib", "none", false),
            ("none", "zlib@openssh.com", false),
            ("none", "none-extra", false),
        ] {
            let mut offer = prefix.to_vec();
            negotiation::string(&mut offer, ctos.as_bytes());
            negotiation::string(&mut offer, stoc.as_bytes());
            offer.extend_from_slice(fields.0);
            let result = negotiate(&policy, &hosts, &offer, client, previous);
            if accepted {
                result?;
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Protocol("no shared SSH compression method"))
                ));
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn cancel_receive_during_remote_rekey() -> Result<()> {
    let (mut a, mut b) = pair(Policy::modern(), Policy::modern(), 4096).await?;
    let key = a.session_id().to_vec();
    b.state.start(now(), &mut b.io.outgoing)?;
    b.io.flush().await?;
    // Drive through KEXINIT and cancel once the client is waiting for a reply.
    tokio::select! {
        biased;
        result=a.recv()=>{result?;return Err(Error::Protocol("unexpected data"));}
        ()=tokio::task::yield_now()=>{}
    }
    assert!(a.state.active());
    tokio::try_join!(b.rekey(), a.rekey())?;
    assert_eq!(a.session_id(), key);
    assert_eq!(a.key_epoch(), 2);
    Ok(())
}

#[tokio::test]
async fn rekey_preserves_in_flight_messages() -> Result<()> {
    let (mut a, mut b) = pair(Policy::modern(), Policy::modern(), 4096).await?;
    b.send(&[80, 42]).await?;
    tokio::try_join!(a.rekey(), b.rekey())?;
    assert_eq!(a.recv().await?.as_ref(), [80, 42]);
    Ok(())
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn host_rotation_requires_a_single_announcement_and_session_proofs() -> Result<()> {
    use super::rotation::{HostKeys, verify_announcement};
    use crate::{Client, ClientAuth, HostTrust, Incoming, Server, ServerAuth};
    let current = host()?;
    let next = host()?;
    let user = host()?;
    let c = Client::builder()
        .username("demo")
        .trust(HostTrust::pinned(current.public_key().clone()))
        .identity(ClientAuth::public_key(user.clone()))
        .build()?;
    let s = Server::builder()
        .host_identity(current.clone())
        .public_key_auth(ServerAuth::authorized("demo", user.public_key().clone()))
        .build()?;
    let (x, y) = duplex(4096);
    let (mut a, mut b) = tokio::try_join!(c.connect_stream(x, "localhost", 22), s.accept(y))?;
    let policy = Policy::modern();
    let service = HostKeys::announce(&b, vec![current.clone(), next.clone()], &policy).await?;
    assert!(
        HostKeys::announce(&b, vec![current.clone()], &policy)
            .await
            .is_err()
    );
    let Some(Incoming::Global(announcement)) = a.incoming().await else {
        return Err(Error::Protocol("missing announcement"));
    };
    let (verified, ()) = tokio::try_join!(verify_announcement(&a, announcement, &policy), async {
        let Some(Incoming::Global(prove)) = b.incoming().await else {
            return Err(Error::Protocol("missing proof request"));
        };
        service.respond(prove)
    })?;
    assert_eq!(
        verified.keys(),
        &[
            PublicIdentity::from(current.public_key()),
            PublicIdentity::from(next.public_key())
        ]
    );
    assert_eq!(verified.session_id(), a.session_id());
    let mut payload = Vec::new();
    negotiation::string(
        &mut payload,
        &user
            .public_key()
            .to_bytes()
            .map_err(|_| Error::Protocol("test key"))?,
    );
    let (result, service_result) =
        tokio::join!(a.global(rotation::PROVE, payload.into(), true), async {
            let Some(Incoming::Global(prove)) = b.incoming().await else {
                return Err(Error::Protocol("missing proof request"));
            };
            service.respond(prove)
        });
    assert!(matches!(result, Err(Error::Denied(_))));
    assert!(matches!(service_result, Err(Error::Denied(_))));
    a.close().await
}

#[tokio::test(start_paused = true)]
async fn read_write_and_clock_rekey_independently() -> Result<()> {
    for (read, write, age) in [(512, 4096, 3600), (4096, 512, 3600), (4096, 4096, 1)] {
        let p = Policy::modern().rekey_limits(read, write, Duration::from_secs(age))?;
        let (mut a, mut b) = pair(p, Policy::modern(), 8192).await?;
        a.authenticated();
        b.authenticated();
        let original_key = a.initial_host_blob().to_vec();
        let proof = a.initial_signature().to_vec();
        assert!(!a.due());
        if read == 512 {
            b.send(&[94; 600]).await?;
            assert_eq!(a.recv().await?.as_ref(), &[94; 600]);
        } else if write == 512 {
            a.send(&[94; 600]).await?;
            assert_eq!(b.recv().await?.as_ref(), &[94; 600]);
        } else {
            tokio::time::advance(Duration::from_secs(age)).await;
        }
        assert!(a.due());
        let ((), msg) = tokio::try_join!(a.send(&[96]), b.recv())?;
        assert_eq!(msg.as_ref(), [96]);
        assert_eq!(a.key_epoch(), 2);
        assert_eq!(b.key_epoch(), 2);
        assert_eq!(a.initial_host_blob(), original_key);
        assert_eq!(a.initial_signature(), proof);
        let signature =
            ssh_key::Signature::try_from(&*proof).map_err(|_| Error::Protocol("test signature"))?;
        signature::Verifier::verify(&a.host_key().0, a.session_id(), &signature)
            .map_err(|_| Error::Crypto("binding proof"))?;
    }
    Ok(())
}

#[tokio::test]
async fn limited_banner_and_pipelined_identification() -> Result<()> {
    let (a, mut b) = duplex(1024);
    b.write_all(b"ready\r\nSSH-2.0-test\r\n\0\x01\x02").await?;
    let mut io = Io::new(a);
    assert_eq!(
        io.identify("SSH-2.0-rfssh", true).await?.as_ref(),
        b"SSH-2.0-test"
    );
    assert_eq!(io.incoming.as_ref(), [0, 1, 2]);
    let (a, mut b) = duplex(1024);
    b.write_all(&[b'x'; 255]).await?;
    assert!(matches!(
        Io::new(a).identify("SSH-2.0-test", true).await,
        Err(Error::Limit(_))
    ));
    Ok(())
}

fn directional_offer(kex: &str, c2s: Cipher, s2c: Cipher, guess: bool) -> Vec<u8> {
    let mut offer = vec![KEXINIT; 17];
    for field in [
        kex,
        "ssh-ed25519",
        c2s.name(),
        s2c.name(),
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        negotiation::string(&mut offer, field.as_bytes());
    }
    offer.extend_from_slice(&[u8::from(guess), 0, 0, 0, 0]);
    offer
}

#[test]
fn strict_kex_modes_enforce_negotiated_ciphers_without_fallback() -> Result<()> {
    use Cipher::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
    use StrictKex::{Compatible, Modern, Strict};
    let base = Policy::default();
    let aes128 = base.clone().ciphers(&[Aes128Gcm])?;
    let aes256 = base.clone().ciphers(&[Aes256Gcm])?;
    let hosts = base.host_names(None)?;
    assert_eq!(base.effective()?.strict_kex(), Modern);
    for client in [false, true] {
        for mode in [Compatible, Modern, Strict] {
            let local = base.clone().strict_kex(mode);
            assert_eq!(local.effective()?.strict_kex(), mode);
            for (peer, expected, plain_allowed) in [
                // Mutual AES-GCM support must not change the negotiated first choice.
                (&base, ChaCha20Poly1305, mode == Compatible),
                (&aes128, Aes128Gcm, mode != Strict),
                (&aes256, Aes256Gcm, mode != Strict),
            ] {
                for advertised in [false, true] {
                    let offer = make_offer(peer, &hosts, !client, advertised)?;
                    let result = negotiate(&local, &hosts, &offer, client, None);
                    if advertised || plain_allowed {
                        let selected = result?.algorithms;
                        assert_eq!(selected.strict, advertised);
                        assert_eq!(selected.client_to_server, expected);
                        assert_eq!(selected.server_to_client, expected);
                    } else {
                        assert!(matches!(
                            result,
                            Err(Error::Protocol("strict KEX required"))
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn modern_requires_strict_kex_in_either_direction() -> Result<()> {
    use Cipher::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
    let local = Policy::default();
    let hosts = local.host_names(None)?;
    for client in [false, true] {
        for (c2s, s2c) in [(Aes128Gcm, ChaCha20Poly1305), (ChaCha20Poly1305, Aes256Gcm)] {
            let offer = directional_offer(policy::CURVE, c2s, s2c, false);
            for previous in [None, Some(false)] {
                assert!(matches!(
                    negotiate(&local, &hosts, &offer, client, previous),
                    Err(Error::Protocol("strict KEX required"))
                ));
            }
            // Rekey inherits the initial exchange's strict mode.
            let rekey = negotiate(&local, &hosts, &offer, client, Some(true))?;
            assert!(rekey.algorithms.strict);
        }
    }
    Ok(())
}

#[test]
fn asymmetric_ciphers_wrong_guess_and_ext_info() -> Result<()> {
    use super::negotiation::{parse_extensions, string};
    let policy = Policy::modern().curve25519_only(true);
    let hosts = policy.host_names(None)?;
    let offer = directional_offer(
        "unsupported,curve25519-sha256@libssh.org,kex-strict-c-v00@openssh.com,ext-info-c",
        Cipher::Aes128Gcm,
        Cipher::ChaCha20Poly1305,
        true,
    );
    let choice = negotiate(&policy, &hosts, &offer, false, None)?;
    assert_eq!(choice.algorithms.client_to_server, Cipher::Aes128Gcm);
    assert_eq!(choice.algorithms.server_to_client, Cipher::ChaCha20Poly1305);
    assert_eq!(choice.algorithms.exchange, super::policy::ALIAS);
    assert!(choice.skip_guess && choice.ext_info && choice.algorithms.strict);
    assert!(negotiate(&Policy::modern(), &hosts, &offer, false, None).is_err());
    let mut extensions = vec![0, 0, 0, 2];
    string(&mut extensions, b"unknown@example.org");
    string(&mut extensions, &[255; 10]);
    string(&mut extensions, b"server-sig-algs");
    string(&mut extensions, b"ssh-ed25519");
    assert_eq!(
        parse_extensions(&extensions, true)?.as_deref(),
        Some("ssh-ed25519")
    );
    Ok(())
}

#[test]
fn partial_packets_never_consume_the_next_record() -> Result<()> {
    for cipher in [
        Cipher::ChaCha20Poly1305,
        Cipher::Aes128Gcm,
        Cipher::Aes256Gcm,
    ] {
        let derive =
            |outgoing| Direction::derive(cipher, true, outgoing, b"fixture", b"hash", b"identity");
        let mut tx = derive(true)?;
        let mut rx = derive(false)?;
        let mut records = BytesMut::new();
        tx.encode(b"first", &mut records)?;
        let first_length = records.len();
        tx.encode(b"second", &mut records)?;
        let mut input = BytesMut::new();
        for n in 0..first_length - 1 {
            input.extend_from_slice(&records[n..n + 1]);
            assert!(rx.decode(&mut input)?.is_none());
            assert_eq!(rx.seq, 0);
            assert_eq!(input.len(), n + 1);
        }
        input.extend_from_slice(&records[first_length - 1..]);
        assert_eq!(rx.decode(&mut input)?.as_deref(), Some(&b"first"[..]));
        assert_eq!(rx.decode(&mut input)?.as_deref(), Some(&b"second"[..]));
        assert_eq!(rx.seq, 2);
        assert!(input.is_empty());
    }
    Ok(())
}

#[cfg(feature = "cert")]
#[tokio::test]
async fn host_certificate_and_agent_proof_survive_rekey()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use ssh_key::certificate::{Builder, CertType};
    let ca = host()?;
    let key = host()?;
    let mut builder = Builder::new(
        vec![3; 32],
        key.public_key().key_data().clone(),
        1,
        u64::MAX,
    )?;
    builder
        .cert_type(CertType::Host)?
        .valid_principal("localhost")?;
    let cert = builder.sign(&*ca)?;
    let policy = Policy::modern().with_host_certificate(cert.clone());
    let (x, y) = duplex(4096);
    let (mut a, mut b) = tokio::try_join!(
        client(x, Policy::modern().accept_host_certificates(true)),
        server(y, policy, key)
    )?;
    assert_eq!(a.host_certificate(), Some(&OpenSshCertificate::from(&cert)));
    tokio::try_join!(a.rekey(), b.rekey())?;
    assert_eq!(a.initial_host_blob(), cert.to_bytes()?);
    assert_eq!(a.initial_signature(), b.initial_signature());
    Ok(())
}

#[cfg(feature = "ecdsa")]
#[tokio::test]
async fn ecdsa_hosts_must_be_allowed_by_policy()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use ssh_key::EcdsaCurve::{NistP256, NistP384, NistP521};
    for curve in [NistP256, NistP384, NistP521] {
        let key = Arc::new(PrivateKey::random(
            &mut rand::rng(),
            Algorithm::Ecdsa { curve },
        )?);
        let policy = Policy::modern().with_ecdsa(true);
        assert!(Policy::modern().host_names(Some(&key)).is_err());
        let (x, y) = duplex(4096);
        let (a, _) = tokio::try_join!(client(x, policy.clone()), server(y, policy, key.clone()))?;
        assert_eq!(a.host_key(), &PublicIdentity::from(key.public_key()));
    }
    Ok(())
}

#[test]
fn proposal_excludes_obsolete_choices_and_unavailable_policy() -> Result<()> {
    let p = Policy::modern();
    let hosts = p.host_names(None)?;
    let offer = make_offer(&p, &hosts, true, true)?;
    let mut r = negotiation::Fields(&offer[17..]);
    let kex = std::str::from_utf8(r.string()?).map_err(|_| Error::Protocol("test kex"))?;
    assert!(kex.split(',').all(|s| matches!(
        s,
        "curve25519-sha256"
            | "mlkem768x25519-sha256"
            | "ext-info-c"
            | "kex-strict-c-v00@openssh.com"
    )));
    assert_eq!(r.string()?, b"ssh-ed25519");
    assert_eq!(
        r.string()?,
        b"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com"
    );
    assert!(
        p.clone()
            .identification("ok", Some("invalid\r\nline"))
            .is_err()
    );
    assert!(p.ciphers(&[]).is_err());
    Ok(())
}
