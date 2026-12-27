use super::*;
use tokio::io::duplex;

#[tokio::test]
async fn cancellation_prevents_reusing_an_unpaired_reply() -> Result<()> {
    let (io, mut peer) = duplex(32);
    let mut client = Client::new(io);
    tokio::select! {
        msg = receive(&mut peer) => assert_eq!(msg?.as_deref(), Some(&vec![LIST])),
        _ = client.identities() => return Err(Error::Protocol("missing reply was accepted")),
    }
    send(&mut peer, &[IDENTITIES, 0, 0, 0, 0]).await?;
    assert!(matches!(client.identities().await, Err(Error::Closed)));
    Ok(())
}

#[tokio::test]
async fn frame_limit_is_checked_before_reading_body() -> Result<()> {
    let (io, mut peer) = duplex(32);
    peer.write_u32(u32::MAX).await?;
    let mut client = Client::new(io);
    assert!(matches!(client.identities().await, Err(Error::Limit(_))));
    Ok(())
}

#[cfg(feature = "agent-server")]
mod local {
    use super::*;
    use signature::Signer;
    use ssh_key::{Algorithm, PrivateKey};

    fn temporary_key() -> Result<PrivateKey> {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .map_err(|_| Error::Crypto("test key"))
    }

    #[tokio::test]
    async fn named_extensions_require_both_allowlists_and_enforce_limits() -> Result<()> {
        const NAME: &str = "echo@example.test";
        let mut server = Server::new(Store::default());
        server.register_extension(NAME, 4, |arg| Ok(arg.to_vec()))?;
        assert!(
            server
                .register_extension(NAME, 4, |_| Ok(Vec::new()))
                .is_err()
        );
        assert!(
            server
                .register_extension(BIND, 4, |_| Ok(Vec::new()))
                .is_err()
        );
        server.register_extension("large@example.test", 2, |_| Ok(vec![0; 3]))?;
        let (a, b) = duplex(128);
        let (out, served) = tokio::join!(
            async move {
                let mut client = Client::new(a);
                assert!(client.extensions().await?.iter().any(|v| v == NAME));
                assert!(client.call_extension(NAME, b"ok").await.is_err());
                client.allow_extension(NAME, 8)?;
                client.allow_extension("large@example.test", 4)?;
                client.allow_extension("missing@example.test", 0)?;
                assert!(client.allow_extension("query", 1).is_err());
                assert!(
                    client
                        .call_extension("missing@example.test", b"")
                        .await
                        .is_err()
                );
                assert!(client.call_extension(NAME, b"12345").await.is_err());
                assert!(client.call_extension(NAME, b"123456789").await.is_err());
                assert!(
                    client
                        .call_extension("large@example.test", b"")
                        .await
                        .is_err()
                );
                assert_eq!(client.call_extension(NAME, b"ok").await?, b"ok");
                client.bind(&proof(Purpose::Authentication, 81)?).await?;
                assert!(!client.extensions().await?.iter().any(|v| v == NAME));
                assert!(client.call_extension(NAME, b"ok").await.is_err());
                Ok::<_, Error>(())
            },
            server.serve(b)
        );
        out?;
        served
    }

    #[cfg(feature = "agent-admin")]
    #[tokio::test]
    async fn named_constraints_survive_shared_store_and_rejections() -> Result<()> {
        const NAME: &str = "policy@example.test";
        let store = Store::default();
        let mut server = Server::new(store.clone()).with_admin();
        server.register_constraint(NAME, 4, |data| {
            if data != b"read" {
                return Err(Error::Denied("policy"));
            }
            Ok(|_: &Identity, _: &[SessionBinding], message: &[u8]| message == b"permitted")
        })?;
        let signer = Server::new(store);
        let (a, b) = duplex(128);
        let (c, d) = duplex(128);
        let (out, managed, signed) = tokio::join!(
            async move {
                let mut admin = Admin::new(a);
                let mut client = Client::new(c);
                let key = temporary_key()?;
                let limits = Constraints::default();
                assert!(
                    admin
                        .add_constrained(&key, "test", &limits, &[(NAME, b"read")])
                        .await
                        .is_err()
                );
                admin.allow_constraint(NAME, 8)?;
                admin.allow_constraint("missing@example.test", 4)?;
                admin
                    .add_constrained(&key, "test", &limits, &[(NAME, b"read")])
                    .await?;
                let identity = client.identities().await?.pop().ok_or(Error::Closed)?;
                for invalid in [b"no".as_slice(), b"large", b"very-long"] {
                    assert!(
                        admin
                            .add_constrained(&key, "test", &limits, &[(NAME, invalid)])
                            .await
                            .is_err()
                    );
                }
                assert!(
                    admin
                        .add_constrained(&key, "test", &limits, &[("missing@example.test", b"x")])
                        .await
                        .is_err()
                );
                assert!(
                    client
                        .sign(&identity, "ssh-ed25519", b"refused")
                        .await
                        .is_err()
                );
                client.sign(&identity, "ssh-ed25519", b"permitted").await?;
                admin
                    .add_constrained(
                        &key,
                        "test",
                        &Constraints {
                            confirm: true,
                            ..limits
                        },
                        &[(NAME, b"read")],
                    )
                    .await?;
                assert!(
                    client
                        .sign(&identity, "ssh-ed25519", b"permitted")
                        .await
                        .is_err()
                );
                Ok::<_, Error>(())
            },
            server.serve(b),
            signer.serve(d)
        );
        out?;
        managed?;
        signed
    }

    fn proof(purpose: Purpose, byte: u8) -> Result<SessionBinding> {
        let host = temporary_key()?;
        let id = [byte; 32];
        let proof: Signature = host.try_sign(&id).map_err(|_| Error::Crypto("proof"))?;
        let proof = Vec::<u8>::try_from(proof).map_err(|_| Error::Crypto("proof"))?;
        let key = host
            .public_key()
            .to_bytes()
            .map_err(|_| Error::Crypto("key"))?;
        assert!(SessionBinding::new(&key, &[0; 32], &proof, Purpose::Authentication).is_err());
        SessionBinding::new(&key, &id, &proof, purpose)
    }

    #[tokio::test]
    async fn sign_by_fingerprint_and_reject_duplicate_binding() -> Result<()> {
        let (a, b) = duplex(16);
        let key = temporary_key()?;
        let fingerprint = key.fingerprint(ssh_key::HashAlg::Sha256);
        let store = Store::default();
        store.insert(key, "临时身份", Constraints::default())?;
        let server = Server::new(store);
        let (out, served) = tokio::join!(
            async move {
                let mut client = Client::new(a);
                assert!(client.extensions().await?.iter().any(|name| name == BIND));
                let identity = client.select(&fingerprint, false).await?;
                assert_eq!(identity.comment(), "临时身份");
                let evidence = proof(Purpose::Authentication, 42)?;
                client.bind(&evidence).await?;
                assert!(
                    client
                        .sign(&identity, "ssh-ed25519", b"local test")
                        .await
                        .is_ok()
                );
                assert!(client.bind(&evidence).await.is_err());
                assert!(matches!(client.identities().await, Err(Error::Closed)));
                Ok::<_, Error>(())
            },
            server.serve(b)
        );
        out?;
        served
    }

    #[cfg(all(windows, feature = "pageant"))]
    #[tokio::test]
    async fn isolated_pageant_compatible_named_pipe() -> Result<()> {
        use tokio::net::windows::named_pipe::ServerOptions;
        let path = format!(
            r"\\.\pipe\rfssh-pageant-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        );
        let pipe = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&path)?;
        let cfg = format!("IdentityAgent \"{}\"", path.replace('\\', "/"));
        let mut client = Client::pageant(&cfg)?;
        assert!(Client::connect_pipe(r"\\remote\pipe\agent").is_err());
        pipe.connect().await?;
        let store = Store::default();
        store.insert(temporary_key()?, "test", Constraints::default())?;
        let server = Server::new(store);
        let (test, served) = tokio::join!(
            async move {
                let id = client.identities().await?.pop().ok_or(Error::Closed)?;
                let signer = client.into_signer(id);
                let proof = crate::auth::Signer::sign(&signer, "ssh-ed25519", b"pipe test").await?;
                assert!(!proof.is_empty());
                Ok::<_, Error>(())
            },
            server.serve(pipe)
        );
        test?;
        served
    }

    #[cfg(feature = "agent-forward")]
    #[tokio::test]
    async fn forwarding_filters_keys_management_and_unsigned_contexts() -> Result<()> {
        struct Yes;
        impl Approval for Yes {
            async fn confirm(&self, _: &Identity, _: &[SessionBinding]) -> bool {
                true
            }
        }
        let store = Store::default();
        let key = temporary_key()?;
        let id = Identity::from_blob(
            &key.public_key()
                .to_bytes()
                .map_err(|_| Error::Crypto("key"))?,
            "visible",
        )?;
        store.insert(key, "visible", Constraints::default())?;
        store.insert(temporary_key()?, "hidden", Constraints::default())?;
        let server = Server::new(store).with_approval(Yes);
        let forwarding = proof(Purpose::Forwarding, 31)?;
        let destination = proof(Purpose::Authentication, 32)?;
        let (local, local_server) = duplex(256);
        let (remote, peer) = duplex(256);
        let allowed = [id];
        let (tested, bridge, served) = tokio::join!(
            async move {
                let mut client = Client::new(remote);
                assert_eq!(client.identities().await?.len(), 1);
                let id = client.identities().await?.pop().ok_or(Error::Closed)?;
                assert!(client.exchange(&[19]).await.is_err());
                client.bind(&destination).await?;
                assert!(client.sign(&id, "ssh-ed25519", b"unrelated").await.is_err());
                let mut transcript = Vec::new();
                string(&mut transcript, destination.session_id())?;
                transcript.push(50);
                string(&mut transcript, b"authorized")?;
                string(&mut transcript, b"ssh-connection")?;
                string(&mut transcript, b"publickey")?;
                transcript.push(1);
                string(&mut transcript, b"ssh-ed25519")?;
                string(&mut transcript, id.blob())?;
                let signature = client.sign(&id, "ssh-ed25519", &transcript).await?;
                assert!(!signature.is_empty());
                Ok::<_, Error>(())
            },
            Client::new(local).forward(&forwarding, peer, &allowed, |_, _, user| user
                == "authorized"),
            server.serve(local_server)
        );
        tested?;
        bridge?;
        served
    }

    #[tokio::test(start_paused = true)]
    async fn expired_and_unconfirmed_keys_are_unusable() -> Result<()> {
        let store = Store::default();
        store.insert(
            temporary_key()?,
            "temporary",
            Constraints {
                lifetime: std::num::NonZeroU32::new(4),
                confirm: true,
            },
        )?;
        let (a, b) = duplex(32);
        let server = Server::new(store);
        let (out, served) = tokio::join!(
            async move {
                let mut client = Client::new(a);
                let identity = client.identities().await?.pop().ok_or(Error::Closed)?;
                assert!(
                    client
                        .sign(&identity, "ssh-ed25519", b"local test")
                        .await
                        .is_err()
                );
                tokio::time::advance(std::time::Duration::from_secs(5)).await;
                assert!(client.identities().await?.is_empty());
                Ok::<_, Error>(())
            },
            server.serve(b)
        );
        out?;
        served
    }

    #[cfg(feature = "agent-admin")]
    #[tokio::test]
    async fn admin_operations_are_opt_in_and_lock_is_shared() -> Result<()> {
        let (a, b) = duplex(32);
        let (c, d) = duplex(32);
        let store = Store::default();
        let admin = Server::new(store.clone()).with_admin();
        let ordinary = Server::new(store);
        let (out, left, right) = tokio::join!(
            async move {
                let mut manager = Admin::new(a);
                let mut other = Admin::new(c);
                assert!(other.remove_all().await.is_err());
                let mut client = other.into_client();
                let key = temporary_key()?;
                manager.add(&key, "temp", &Constraints::default()).await?;
                let id = client.identities().await?.pop().ok_or(Error::Closed)?;
                manager.lock(b"temporary test secret").await?;
                assert!(client.sign(&id, "ssh-ed25519", b"test").await.is_err());
                assert!(manager.unlock(b"different").await.is_err());
                manager.unlock(b"temporary test secret").await?;
                let proof = client.sign(&id, "ssh-ed25519", b"test").await?;
                assert!(!proof.is_empty());
                manager.remove(&id).await?;
                assert!(client.identities().await?.is_empty());
                manager.add(&key, "temp", &Constraints::default()).await?;
                manager.remove_all().await?;
                assert!(client.identities().await?.is_empty());
                Ok::<_, Error>(())
            },
            admin.serve(b),
            ordinary.serve(d)
        );
        out?;
        left?;
        right
    }
}
