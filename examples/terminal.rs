//! Interactive PTY / shell session example.
//!
//! Run inside this repository:
//! `cargo run --locked --example terminal`
//!
//! Dependencies for a standalone project (`Cargo.toml`):
//! `rfssh = "0.1.0"` and `tokio = { version = "1", features = ["full"] }`

use rfssh::{Client, ExitStatus, OutputEvent, Pty, Request, Server, identity::KeyPair};
use tokio::io::{AsyncWriteExt, duplex};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Generate ephemeral identities for the demo.
    let host_key = KeyPair::generate_ed25519()?;
    let user_key = KeyPair::generate_ed25519()?;

    // 2. Enable PTY requests (`allow_pty`) and register a custom `shell_service`.
    //    No OS shell (/bin/sh or cmd.exe) is spawned unless your handler chooses to.
    let server = Server::builder()
        .host_key(&host_key)
        .public_key_auth(user_key.public_identity().authorize("operator"))
        .allow_pty()
        .shell_service(|session, mut ch| async move {
            if let Some(pty) = session.pty {
                let greeting = format!("Terminal {}x{}\r\n", pty.cols, pty.rows);
                ch.write_all(greeting.as_bytes()).await?;
            }
            ch.notify(Request::ExitStatus(0))?;
            ch.shutdown().await?;
            ch.close().await
        })
        .build()?;

    let client = Client::builder()
        .username("operator")
        .trust(host_key.public_identity().host_trust())
        .identity(user_key.client_auth())
        .build()?;

    // 3. Connect and open a 100x30 xterm PTY session.
    let (client_io, server_io) = duplex(4096);
    let server_task = tokio::spawn(async move { server.serve_stream(server_io).await });

    let conn = client
        .connect_stream(client_io, "terminal.test", 22)
        .await?;
    let mut process = conn.terminal(Pty::new("xterm", 100, 30)).await?;

    // 4. Stream output events until the remote shell closes.
    while let Some(event) = process.next_event().await? {
        if let OutputEvent::Stdout(bytes) = event {
            print!("{}", String::from_utf8_lossy(&bytes));
        }
    }

    assert_eq!(process.wait().await?, ExitStatus::Code(0));
    conn.close().await?;
    server_task.await??;
    Ok(())
}
