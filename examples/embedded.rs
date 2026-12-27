//! Minimal in-memory SSH client & server example.
//!
//! Run inside this repository:
//! `cargo run --locked --example embedded`
//!
//! Dependencies for a standalone project (`Cargo.toml`):
//! `rfssh = "0.1.0"` and `tokio = { version = "1", features = ["full"] }`

use rfssh::{Client, ExitStatus, Request, Server, identity::KeyPair};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, duplex};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Generate temporary Ed25519 keys for the server and the user.
    let host_key = KeyPair::generate_ed25519()?;
    let user_key = KeyPair::generate_ed25519()?;

    // 2. Build an embedded SSH server that only answers the "status" command.
    let server = Server::builder()
        .host_key(&host_key)
        .public_key_auth(user_key.public_identity().authorize("reader"))
        .exec_service(|session, mut ch| async move {
            let exit_code = if session.command.as_deref() == Some(b"status") {
                ch.write_all(b"ready\n").await?;
                0
            } else {
                ch.write_extended(1, b"unsupported operation\n").await?;
                1
            };
            ch.notify(Request::ExitStatus(exit_code))?;
            ch.shutdown().await?;
            ch.close().await
        })
        .build()?;

    // 3. Build an SSH client that pins the server's public key.
    let client = Client::builder()
        .username("reader")
        .trust(host_key.public_identity().host_trust())
        .identity(user_key.client_auth())
        .build()?;

    // 4. Connect over an in-memory duplex stream (no TCP socket needed).
    let (client_io, server_io) = duplex(4096);
    let server_task = tokio::spawn(async move { server.serve_stream(server_io).await });

    let conn = client
        .connect_stream(client_io, "in-process.test", 22)
        .await?;
    let output = conn
        .exec("status")
        .capture_limit(4096)
        .timeout(Duration::from_secs(5))
        .output()
        .await?;

    assert_eq!(output.status, ExitStatus::Code(0));
    assert_eq!(output.stdout, b"ready\n");
    print!("{}", String::from_utf8(output.stdout)?);

    conn.close().await?;
    server_task.await??;
    Ok(())
}
