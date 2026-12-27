#![cfg(all(feature = "sftp", feature = "client", feature = "server"))]

use rfssh::{Client, ClientAuth, Error, HostTrust, Server, ServerAuth, sftp};
use ssh_key::{Algorithm, PrivateKey};
use std::{sync::Arc, time::Duration};
use tokio::{fs::File, io::duplex, sync::mpsc, time::timeout};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

async fn roundtrip(auth: ClientAuth, host: PrivateKey, user: &PrivateKey) -> Result<()> {
    let client = Client::builder()
        .username("files")
        .identity(auth)
        .trust(HostTrust::pinned(host.public_key().clone()))
        .build()?;
    let (done, mut released) = mpsc::channel(1);
    let server = Server::builder()
        .host_identity(Arc::new(host))
        .public_key_auth(ServerAuth::authorized("files", user.public_key().clone()))
        .subsystem("sftp", move |ctx, mut ch| {
            let done = done.clone();
            async move {
                if ctx.user.username != "files" {
                    return Err(Error::Denied("file access"));
                }
                let (file, _path) =
                    tempfile::NamedTempFile::new_in(env!("CARGO_MANIFEST_DIR"))?.into_parts();
                let file = File::from_std(file);
                let storage = sftp::SingleFile::read_write(file, 1024 * 1024);
                sftp::serve(&mut ch, storage)
                    .await
                    .map_err(|_| Error::Incomplete("file transfer"))?;
                done.send(()).await.map_err(|_| Error::Closed)?;
                ch.close().await
            }
        })
        .build()?;
    let (a, b) = duplex(8192);
    let (transferred, served) = tokio::join!(
        async {
            let conn = client.connect_stream(a, "test-host", 22).await?;
            assert!(conn.subsystem("not-registered").await.is_err());
            let channel = conn.subsystem("sftp").await?;
            let mut files = sftp::Client::connect(channel).await?;
            let body: Vec<_> = (0..700_003).map(|n| (n % 251) as u8).collect();
            assert!(matches!(
                files.upload("other", body.as_slice()).await,
                Err(sftp::Error::Status(sftp::StatusCode::PermissionDenied))
            ));
            assert_eq!(
                files.upload("file", body.as_slice()).await?,
                body.len() as u64
            );
            let mut downloaded = Vec::new();
            assert_eq!(
                files.download("file", &mut downloaded).await?,
                body.len() as u64
            );
            assert_eq!(downloaded, body);
            files.close().await?;
            released
                .recv()
                .await
                .ok_or(Error::Incomplete("subsystem did not finish"))?;
            conn.close().await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        },
        server.serve_stream(b)
    );
    transferred?;
    served?;
    Ok(())
}

#[tokio::test]
async fn restricted_file_over_authenticated_ssh() -> Result<()> {
    let host = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?;
    let user = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?;
    let auth = ClientAuth::public_key(Arc::new(user.clone()));
    timeout(Duration::from_secs(20), roundtrip(auth, host, &user)).await?
}

#[cfg(feature = "agent-server")]
#[tokio::test]
async fn isolated_agent_authenticates_sftp_client() -> Result<()> {
    use rfssh::agent;
    let host = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?;
    let user = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?;
    let store = agent::Store::default();
    store.insert(user.clone(), "ephemeral", agent::Constraints::default())?;
    let agent = agent::Server::new(store);
    let (a, b) = duplex(1024);
    let (transfer, served) = timeout(Duration::from_secs(20), async {
        tokio::join!(
            async move {
                let mut client = agent::Client::new(a);
                let key = client
                    .select(&user.fingerprint(ssh_key::HashAlg::Sha256), false)
                    .await?;
                roundtrip(client.into_auth(key)?, host, &user).await
            },
            agent.serve(b)
        )
    })
    .await?;
    transfer?;
    served?;
    Ok(())
}
