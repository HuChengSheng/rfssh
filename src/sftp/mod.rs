//! Bounded SFTP v3 on an already authorized subsystem stream.
//!
//! Use only after the SSH subsystem request succeeded. This adapter reuses
//! russh-sftp's wire codec and Handler API. It keeps all I/O in the caller's
//! futures instead of starting the upstream detached reader and writer.
//! Dropping serve drops the stream and the current handler future. Cancelling
//! a client operation likewise drops its stream, since a partial frame cannot
//! be retried safely. One operation is in flight per stream.

use bytes::Bytes;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

pub use russh_sftp::protocol::{self, Packet, StatusCode};
pub use russh_sftp::server::Handler;
mod client;
mod server;
mod storage;
pub use client::Client;
pub use server::{serve, serve_with_timeout};
pub use storage::SingleFile;

const FRAME_LIMIT: usize = 256 * 1024;
const CHUNK: usize = 32 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("SFTP I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid SFTP packet or state")]
    Protocol,
    #[error("SFTP v3 required")]
    Version,
    #[error("SFTP session closed")]
    Closed,
    #[error("SFTP packet limit exceeded")]
    Limit,
    #[error("SFTP operation timed out")]
    Timeout,
    #[error("SFTP operation refused: {0}")]
    Status(StatusCode),
}

pub type Result<T> = std::result::Result<T, Error>;

async fn read<S: AsyncRead + Unpin>(io: &mut S) -> Result<Option<Packet>> {
    let mut size = [0; 4];
    if io.read(&mut size[..1]).await? == 0 {
        return Ok(None);
    }
    io.read_exact(&mut size[1..]).await?;
    let size = u32::from_be_bytes(size) as usize;
    if !(1..=FRAME_LIMIT).contains(&size) {
        return Err(Error::Limit);
    }
    let mut data = vec![0; size];
    io.read_exact(&mut data).await?;
    Packet::try_from(&mut Bytes::from(data))
        .map(Some)
        .map_err(|_| Error::Protocol)
}

async fn write<S: AsyncWrite + Unpin>(io: &mut S, packet: Packet) -> Result<()> {
    let bytes = Bytes::try_from(packet).map_err(|_| Error::Protocol)?;
    if bytes.len() > FRAME_LIMIT + 4 {
        return Err(Error::Limit);
    }
    io.write_all(&bytes).await?;
    io.flush().await?;
    Ok(())
}

fn response_id(packet: &Packet) -> Result<u32> {
    match packet {
        Packet::Status(p) => Ok(p.id),
        Packet::Handle(p) => Ok(p.id),
        Packet::Data(p) => Ok(p.id),
        Packet::Name(p) => Ok(p.id),
        Packet::Attrs(p) => Ok(p.id),
        Packet::ExtendedReply(p) => Ok(p.id),
        _ => Err(Error::Protocol),
    }
}

#[cfg(test)]
mod tests;
