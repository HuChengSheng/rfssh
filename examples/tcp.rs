//! Real TCP SSH client & server example on localhost (`127.0.0.1`).
//!
//! Run inside this repository:
//! `cargo run --locked --example tcp`
//!
//! Dependencies for a standalone project (`Cargo.toml`):
//! `rfssh = "0.1.0"` and `tokio = { version = "1", features = ["full"] }`

use rfssh::{Client, ExitStatus, Request, Server, identity::KeyPair};
use std::time::Duration;
use tokio::{io::AsyncWriteExt, net::TcpListener};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Generate ephemeral keys for this local demo.
    //    In production, load keys from disk with `KeyPair::read(...)` and `PublicIdentity::read(...)`.
    let host_key = KeyPair::generate_ed25519()?;
    let user_key = KeyPair::generate_ed25519()?;

    // 2. Configure the SSH server with one custom "ping" command.
    let server = Server::builder()
        .host_key(&host_key)
        .public_key_auth(user_key.public_identity().authorize("alice"))
        .exec_service(|session, mut ch| async move {
            match session.command.as_deref() {
                Some(b"ping") => {
                    let reply = format!("pong for {}\n", session.user.username);
                    ch.write_all(reply.as_bytes()).await?;
                    ch.notify(Request::ExitStatus(0))?;
                }
                _ => {
                    ch.write_extended(1, b"unknown command\n").await?;
                    ch.notify(Request::ExitStatus(1))?;
                }
            }
            ch.shutdown().await?;
            ch.close().await
        })
        .build()?;

    // 3. Bind an ephemeral localhost TCP port and accept one connection.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_task = tokio::spawn(async move {
        let (stream, _peer) = listener.accept().await?;
        server.serve_stream(stream).await
    });

    // 4. Connect over TCP, verify the server's host key, and run "ping".
    let client = Client::builder()
        .username("alice")
        .trust(host_key.public_identity().host_trust())
        .identity(user_key.client_auth())
        .build()?;

    let conn = client.connect(("127.0.0.1", addr.port())).await?;
    let out = conn
        .exec("ping")
        .timeout(Duration::from_secs(5))
        .output()
        .await?;

    assert_eq!(out.status, ExitStatus::Code(0));
    print!("{}", String::from_utf8(out.stdout)?);

    conn.close().await?;
    server_task.await??;
    Ok(())
}
