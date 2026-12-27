//! Self-contained SFTP v3 upload and download example.
//!
//! Run inside this repository:
//! `cargo run --locked --features sftp --example sftp`
//!
//! Dependencies for a standalone project (`Cargo.toml`):
//! `rfssh = { version = "0.1.0", features = ["sftp"] }`,
//! `tokio = { version = "1", features = ["full"] }`, and `tempfile = "3"`

use rfssh::{Client, Error, Server, identity::KeyPair, sftp};
use tokio::{fs::File, io::duplex};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Generate ephemeral keys for the server and the SFTP user.
    let host_key = KeyPair::generate_ed25519()?;
    let user_key = KeyPair::generate_ed25519()?;

    // 2. Register the "sftp" subsystem on the server.
    //    `sftp::SingleFile` exposes one pre-opened temporary file under the
    //    virtual name "file" with a 64 KiB quota (no arbitrary host path access).
    let server = Server::builder()
        .host_key(&host_key)
        .public_key_auth(user_key.public_identity().authorize("uploader"))
        .subsystem("sftp", |_session, mut ch| async move {
            let temp = File::from_std(tempfile::tempfile()?);
            let storage = sftp::SingleFile::read_write(temp, 64 * 1024);
            sftp::serve(&mut ch, storage)
                .await
                .map_err(|_| Error::Incomplete("sftp session"))?;
            ch.close().await
        })
        .build()?;

    let client = Client::builder()
        .username("uploader")
        .trust(host_key.public_identity().host_trust())
        .identity(user_key.client_auth())
        .build()?;

    // 3. Connect and open the "sftp" subsystem channel.
    let (client_io, server_io) = duplex(8192);
    let server_task = tokio::spawn(async move { server.serve_stream(server_io).await });

    let conn = client.connect_stream(client_io, "sftp.test", 22).await?;
    let mut channel = conn.subsystem("sftp").await?;
    let mut sftp_client = sftp::Client::connect(&mut channel).await?;

    // 4. Upload bytes to "file" and download them back.
    let payload = b"hello from rfssh SFTP!\n";
    sftp_client.upload("file", &payload[..]).await?;

    let mut downloaded = Vec::new();
    sftp_client.download("file", &mut downloaded).await?;
    assert_eq!(downloaded, payload);
    print!("{}", String::from_utf8(downloaded)?);

    // 5. Close the SFTP stream (EOF), await channel close, and disconnect.
    sftp_client.close().await?;
    channel.close().await?;
    conn.close().await?;
    server_task.await??;
    Ok(())
}
