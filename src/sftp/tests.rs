use super::*;
use std::sync::Arc;
use tokio::{
    fs::File,
    io::{AsyncSeekExt, SeekFrom, duplex},
};

fn temporary() -> Result<File> {
    Ok(File::from_std(tempfile::tempfile_in(env!(
        "CARGO_MANIFEST_DIR"
    ))?))
}

// Keep the backing pathname alive through the last truncate on a shared
// filesystem. Some Docker Desktop volumes cannot truncate an unlinked file.
fn writable_storage() -> Result<(File, tempfile::TempPath)> {
    let (file, path) = tempfile::NamedTempFile::new_in(env!("CARGO_MANIFEST_DIR"))?.into_parts();
    Ok((File::from_std(file), path))
}

#[tokio::test]
async fn remote_binary_handle_survives_data_and_close_requests() -> Result<()> {
    // SFTP handles are opaque. They need not contain text and can include NULs.
    let token = [0u8, 0xff, b'X', 0, 0xfe];
    let (a, mut b) = duplex(128);
    let (client, peer) = tokio::join!(
        async {
            let mut session = Client::connect(a).await?;
            let mut data = Vec::new();
            assert_eq!(session.download("file", &mut data).await?, 3);
            assert_eq!(&data, b"abc");
            session.close().await
        },
        async {
            assert!(matches!(read(&mut b).await?, Some(Packet::Init(_))));
            write(&mut b, protocol::Version::new().into()).await?;
            let Some(Packet::Open(open)) = read(&mut b).await? else {
                return Err(Error::Protocol);
            };
            write(
                &mut b,
                protocol::Handle {
                    id: open.id,
                    handle: (&token).into(),
                }
                .into(),
            )
            .await?;
            for offset in [0, 3] {
                let Some(Packet::Read(request)) = read(&mut b).await? else {
                    return Err(Error::Protocol);
                };
                assert_eq!(request.handle.as_bytes(), &token);
                assert_eq!(request.offset, offset);
                let reply = if offset == 0 {
                    protocol::Data {
                        id: request.id,
                        data: b"abc".to_vec(),
                    }
                    .into()
                } else {
                    Packet::error(request.id, StatusCode::Eof)
                };
                write(&mut b, reply).await?;
            }
            let Some(Packet::Close(close)) = read(&mut b).await? else {
                return Err(Error::Protocol);
            };
            assert_eq!(close.handle.as_bytes(), &token);
            write(&mut b, Packet::status(close.id, StatusCode::Ok, "", "")).await
        }
    );
    client?;
    peer
}

#[tokio::test]
async fn transfer_files_over_a_narrow_stream() -> Result<()> {
    let mut source = temporary()?;
    let mut destination = temporary()?;
    let content: Vec<_> = (0..(CHUNK * 9 + 77)).map(|n| (n % 251) as u8).collect();
    source.write_all(&content).await?;
    source.flush().await?;
    source.seek(SeekFrom::Start(0)).await?;
    let (a, b) = duplex(257);
    let (file, _path) = writable_storage()?;
    let storage = SingleFile::read_write(file, content.len() as u64);
    let (client, server) = tokio::join!(
        async {
            let mut session = Client::connect(a).await?;
            assert_eq!(session.upload("file", source).await?, content.len() as u64);
            assert_eq!(
                session.download("file", &mut destination).await?,
                content.len() as u64
            );
            session.close().await
        },
        serve(b, storage)
    );
    client?;
    server?;
    destination.seek(SeekFrom::Start(0)).await?;
    let mut received = Vec::new();
    destination.read_to_end(&mut received).await?;
    assert_eq!(content, received);
    Ok(())
}

#[tokio::test]
async fn refusal_and_quota_errors_preserve_framing() -> Result<()> {
    let (a, b) = duplex(128);
    let (fixture, _path) = writable_storage()?;
    let storage = SingleFile::read_write(fixture, 3);
    let (client, server) = tokio::join!(
        async {
            let mut session = Client::connect(a).await?;
            for name in ["../outside", "/file", "file"] {
                assert!(matches!(
                    session.upload(name, &b"toolong"[..]).await,
                    Err(Error::Status(StatusCode::PermissionDenied))
                ));
            }
            assert_eq!(session.upload("file", &b"abc"[..]).await?, 3);
            session.close().await
        },
        serve(b, storage)
    );
    client?;
    server
}

#[tokio::test]
async fn upstream_client_can_read_a_restricted_file()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut file = temporary()?;
    file.write_all(b"published").await?;
    file.flush().await?;
    let (a, b) = duplex(256);
    let (client, server) = tokio::join!(
        async {
            let session = russh_sftp::client::SftpSession::new(a).await?;
            assert!(session.create("file").await.is_err());
            let mut remote = session.open("file").await?;
            let mut data = Vec::new();
            remote.read_to_end(&mut data).await?;
            remote.shutdown().await?;
            assert_eq!(data, b"published");
            session.close().await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        },
        serve(b, SingleFile::read_only(file, 9))
    );
    client?;
    server?;
    Ok(())
}

struct Wait(Arc<()>);
impl Handler for Wait {
    type Error = StatusCode;
    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }
    async fn open(
        &mut self,
        _: u32,
        _: protocol::SftpString,
        _: protocol::OpenFlags,
        _: protocol::FileAttributes,
    ) -> std::result::Result<protocol::Handle, StatusCode> {
        let _retained = self.0.clone();
        std::future::pending().await
    }
}

#[tokio::test]
async fn our_client_closes_an_upstream_handler() -> Result<()> {
    struct Tracked(tokio::sync::oneshot::Sender<()>);
    impl Handler for Tracked {
        type Error = StatusCode;
        fn unimplemented(&self) -> StatusCode {
            let _ = &self.0;
            StatusCode::OpUnsupported
        }
    }
    let (tx, dropped) = tokio::sync::oneshot::channel();
    let (a, b) = duplex(128);
    russh_sftp::server::run(b, Tracked(tx)).await;
    let mut session = Client::connect(a).await?;
    assert!(matches!(
        session.download("file", tokio::io::sink()).await,
        Err(Error::Status(StatusCode::OpUnsupported))
    ));
    session.close().await?;
    assert!(
        timeout(Duration::from_secs(2), dropped)
            .await
            .map_err(|_| Error::Timeout)?
            .is_err()
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn server_timeout_drops_a_pending_storage_future() -> Result<()> {
    let signal = Arc::new(());
    let (a, b) = duplex(128);
    let (client, server) = tokio::join!(
        async {
            let mut session = Client::connect(a).await?;
            assert!(matches!(
                session.download("file", tokio::io::sink()).await,
                Err(Error::Closed)
            ));
            Ok::<_, Error>(())
        },
        serve_with_timeout(b, Wait(signal.clone()), Duration::from_secs(2))
    );
    client?;
    assert!(matches!(server, Err(Error::Timeout)));
    assert_eq!(Arc::strong_count(&signal), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cancelled_client_releases_transport_without_background_io() -> Result<()> {
    let (a, mut peer) = duplex(128);
    let (client, other) = tokio::join!(
        async {
            let mut client = Client::connect(a).await?;
            let result = timeout(
                Duration::from_millis(100),
                client.download("file", tokio::io::sink()),
            )
            .await;
            assert!(result.is_err());
            assert!(matches!(client.close().await, Err(Error::Closed)));
            Ok::<_, Error>(())
        },
        async {
            assert!(matches!(read(&mut peer).await?, Some(Packet::Init(_))));
            write(&mut peer, protocol::Version::new().into()).await?;
            assert!(matches!(read(&mut peer).await?, Some(Packet::Open(_))));
            assert!(read(&mut peer).await?.is_none());
            Ok::<_, Error>(())
        }
    );
    client?;
    other
}

#[tokio::test(start_paused = true)]
async fn stalled_handshake_and_oversized_frame_fail_early() -> Result<()> {
    let (a, _pending) = duplex(128);
    assert!(matches!(
        Client::connect_with_timeout(a, Duration::from_secs(1)).await,
        Err(Error::Timeout)
    ));
    let (a, mut peer) = duplex(128);
    peer.write_u32(u32::MAX).await?;
    assert!(matches!(Client::connect(a).await, Err(Error::Limit)));
    Ok(())
}
