//! Local TCP port forwarding over an SSH connection (`direct-tcpip`).
//!
//! Run inside this repository:
//! `cargo run --locked --features forward --example port_forward`
//!
//! Dependencies for a standalone project (`Cargo.toml`):
//! `rfssh = { version = "0.1.0", features = ["forward"] }` and
//! `tokio = { version = "1", features = ["full"] }`

use rfssh::{ChannelKind, Client, Incoming, Server, identity::KeyPair};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional, duplex},
    net::{TcpListener, TcpStream},
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Start a plain local backend TCP service that replies "forwarded-ok\n".
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = backend.local_addr()?;
    let backend_task = tokio::spawn(async move {
        let (mut socket, _) = backend.accept().await?;
        let mut req = [0u8; 4];
        socket.read_exact(&mut req).await?;
        assert_eq!(&req, b"ping");
        socket.write_all(b"forwarded-ok\n").await?;
        socket.shutdown().await
    });

    // 2. Build an SSH server and use `server.accept(...)` to approve forwarding
    //    requests ONLY to `backend_addr`.
    let host_key = KeyPair::generate_ed25519()?;
    let user_key = KeyPair::generate_ed25519()?;
    let server = Server::builder()
        .host_key(&host_key)
        .public_key_auth(user_key.public_identity().authorize("tunnel"))
        .build()?;

    let client = Client::builder()
        .username("tunnel")
        .trust(host_key.public_identity().host_trust())
        .identity(user_key.client_auth())
        .build()?;

    let (client_io, server_io) = duplex(8192);
    let server_task = tokio::spawn(async move {
        let mut conn = server.accept(server_io).await?;
        while let Some(event) = conn.incoming().await {
            if let Incoming::Channel(open) = event {
                if matches!(&open.kind, ChannelKind::DirectTcp { port, .. } if *port == backend_addr.port())
                {
                    let (mut tcp, mut ssh_ch) = open.connect_direct_tcpip(backend_addr).await?;
                    copy_bidirectional(&mut tcp, &mut ssh_ch).await?;
                    ssh_ch.close().await?;
                } else {
                    open.reject()?;
                }
            }
        }
        Ok::<_, rfssh::Error>(())
    });

    // 3. Connect the SSH client and bind a local forwarded listener (`127.0.0.1:0`).
    let conn = client.connect_stream(client_io, "gateway.test", 22).await?;
    let local_listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_addr = local_listener.local_addr()?;
    let tunnel_handle = conn.handle();
    let forward_task = tokio::spawn(async move {
        tunnel_handle
            .forward_local_tcp(local_listener, "127.0.0.1", backend_addr.port(), 4)
            .await
    });

    // 4. Connect a normal TCP client to the local forwarded port.
    let mut app_socket = TcpStream::connect(local_addr).await?;
    app_socket.write_all(b"ping").await?;
    app_socket.shutdown().await?;
    let mut reply = Vec::new();
    app_socket.read_to_end(&mut reply).await?;
    print!("{}", String::from_utf8(reply)?);

    // 5. Stop the local forward loop and close the SSH connection cleanly.
    forward_task.abort();
    conn.close().await?;
    backend_task.await??;
    server_task.await??;
    Ok(())
}
