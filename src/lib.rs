//! # rfssh — Rust Fast SSH
//!
//! An embeddable SSH-2 client and server library for Rust and Tokio.
//!
//! ## Installation
//!
//! ```toml
//! [dependencies]
//! rfssh = "0.1.0"
//! tokio = { version = "1", features = ["full"] }
//! ```
//!
//! Enable optional capabilities such as SFTP or port forwarding with Cargo
//! features (e.g. `rfssh = { version = "0.1.0", features = ["sftp", "forward"] }`).
//!
//! ## Core Entry Points
//!
//! - **Client**: Build a `Client` with `Client::builder()`, verify the server via
//!   `HostTrust`, authenticate with `ClientAuth`, and run commands, terminals,
//!   subsystems, or port forwards on the resulting `Connection`.
//! - **Server**: Build a `Server` with `Server::builder()`, configure a host key
//!   and `ServerAuth`, and register explicit handlers (`exec_service`,
//!   `shell_service`, `subsystem`) before calling `listen`, `serve`, or `serve_stream`.
//! - **Identities**: Generate or load keys with `identity::KeyPair` and
//!   `identity::PublicIdentity`.
//! - **Policies & Quotas**: Tune algorithms and `StrictKex` via `Policy`,
//!   per-connection limits via `Limits`, server-wide quotas via `Capacity`, and
//!   per-IP admission limits via `SourceLimits`.
//!
//! ## Quick Example (In-Memory Client & Server)
//!
//! ```rust
//! # #[cfg(all(feature = "client", feature = "server"))]
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use rfssh::{Client, ExitStatus, Request, Server, identity::KeyPair};
//! use tokio::io::{AsyncWriteExt, duplex};
//!
//! let host_key = KeyPair::generate_ed25519()?;
//! let user_key = KeyPair::generate_ed25519()?;
//!
//! let server = Server::builder()
//!     .host_key(&host_key)
//!     .public_key_auth(user_key.public_identity().authorize("alice"))
//!     .exec_service(|_session, mut ch| async move {
//!         ch.write_all(b"hello\n").await?;
//!         ch.notify(Request::ExitStatus(0))?;
//!         ch.shutdown().await?;
//!         ch.close().await
//!     })
//!     .build()?;
//!
//! let client = Client::builder()
//!     .username("alice")
//!     .trust(host_key.public_identity().host_trust())
//!     .identity(user_key.client_auth())
//!     .build()?;
//!
//! let (client_io, server_io) = duplex(4096);
//! let server_task = tokio::spawn(async move { server.serve_stream(server_io).await });
//!
//! let conn = client.connect_stream(client_io, "example.internal", 22).await?;
//! let out = conn.exec("greet").output().await?;
//! assert_eq!(out.status, ExitStatus::Code(0));
//! assert_eq!(out.stdout, b"hello\n");
//!
//! conn.close().await?;
//! server_task.await??;
//! # Ok(())
//! # }
//! # #[cfg(not(all(feature = "client", feature = "server")))]
//! # fn main() {}
//! ```
#![forbid(unsafe_code)]

mod error;
pub use error::{Error, ErrorKind, Failure, Result, Stage, Submission, Termination};
#[cfg(feature = "agent")]
pub mod agent;
pub mod auth;
#[cfg(feature = "config")]
pub mod config;
#[cfg(all(
    feature = "config",
    feature = "client",
    feature = "forward",
    feature = "net",
    feature = "known-hosts"
))]
pub mod hops;
pub mod identity;
mod limits;
#[cfg(feature = "sftp")]
pub mod sftp;
pub mod transport;
#[cfg(any(feature = "client", feature = "server"))]
mod wire;
pub use limits::{Capacity, Limits};
#[cfg(any(feature = "client", feature = "server"))]
mod message;
#[cfg(any(feature = "client", feature = "server"))]
pub use message::{ChannelKind, Pty, Request};
#[cfg(any(feature = "client", feature = "server"))]
mod channel;
#[cfg(any(feature = "client", feature = "server"))]
pub use channel::{Channel, ChannelEvent, ChannelRequest, ChannelStream, CloseReport};
#[cfg(any(feature = "client", feature = "server"))]
pub mod connection;
#[cfg(all(feature = "observe", any(feature = "client", feature = "server")))]
pub mod observe;
#[cfg(feature = "client")]
pub use auth::ClientAuth;
pub use auth::Principal;
#[cfg(feature = "server")]
pub use auth::ServerAuth;
#[cfg(any(feature = "client", feature = "server"))]
pub use connection::{Connection, Driver, GlobalRequest, Handle, Incoming, OpenRequest, Snapshot};
pub use identity::HostTrust;
pub use transport::{Policy, StrictKex};
#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "client")]
pub use client::{Client, Command, CommandReport, ExitStatus, Output, OutputEvent, Process};
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
pub use server::{Server, SourceLimits};
#[cfg(all(feature = "forward", any(feature = "client", feature = "server")))]
pub mod forwarding;
#[cfg(all(feature = "x11", feature = "client"))]
pub mod x11;
