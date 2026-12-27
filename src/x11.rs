//! Opt-in, single-use X11 setup approval. See
//! [RFC 4254 §6.3](https://www.rfc-editor.org/rfc/rfc4254.html#section-6.3)
//! and the [X11 connection setup layout](https://www.x.org/releases/X11R7.7/doc/xproto/x11protocol.html).
//!
//! Send the returned request on a session and require successful authorization.
//! Associate its grant only with that session's approved X11 return channel.
//! Revoke on refusal or session end. The host chooses the local adapter after
//! approval. No local authority file, display address or socket is accessed.

use crate::{Error, Request, Result};
use bytes::Bytes;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{fmt, sync::Mutex, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Notify,
    time::{Instant, sleep_until},
};
use zeroize::Zeroizing;

const NAME: &str = "MIT-MAGIC-COOKIE-1";
const DENIED: &str = "X11 setup not authorized";

/// The request carries hex digits. The X11 setup carries 16 binary bytes.
/// Only the last owner of the request's Bytes releases its zeroizing buffer.
pub fn issue(screen: u32, lifetime: Duration) -> Result<(Request, Grant)> {
    let deadline = Instant::now()
        .checked_add(lifetime)
        .filter(|_| !lifetime.is_zero())
        .ok_or(Error::Config("invalid X11 lifetime"))?;
    let mut placeholder = Zeroizing::new([0u8; 16]);
    SystemRandom::new()
        .fill(&mut *placeholder)
        .map_err(|_| Error::Crypto("X11 randomness"))?;
    let mut hex = Zeroizing::new([0u8; 32]);
    const DIGITS: &[u8] = b"0123456789abcdef";
    let (pairs, _) = hex.as_chunks_mut::<2>();
    for (out, byte) in pairs.iter_mut().zip(placeholder.iter().copied()) {
        out[0] = DIGITS[usize::from(byte >> 4)];
        out[1] = DIGITS[usize::from(byte & 15)];
    }
    // Store only a verifier. The placeholder itself is wiped on leaving issue.
    let mut tag = Zeroizing::new([0u8; 32]);
    tag.copy_from_slice(hmac::sign(&comparison_key(), &*placeholder).as_ref());
    let request = Request::X11 {
        single: true,
        protocol: NAME.to_owned(),
        cookie: Bytes::from_owner(hex),
        screen,
    };
    let grant = Grant {
        deadline,
        state: Mutex::new(State::Ready(tag)),
        revoked: Notify::new(),
    };
    Ok((request, grant))
}

// A fixed, public domain label for constant-time tag comparison. Authentication
// comes from the per-request random placeholder, never from this label.
fn comparison_key() -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, b"rfssh X11 one-time placeholder")
}

enum State {
    Ready(Zeroizing<[u8; 32]>),
    Reading,
    Spent,
}

/// One attempt, including a mismatched, cancelled or truncated setup.
/// Approval commits under the same lock as revocation.
pub struct Grant {
    deadline: Instant,
    state: Mutex<State>,
    revoked: Notify,
}

impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X11Grant(<redacted>)")
    }
}

impl Grant {
    pub fn revoke(&self) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = State::Spent;
        self.revoked.notify_one();
    }

    /// Consume one setup. A failed attempt drops the stream. This reads
    /// exactly the setup bytes, leaving any following protocol data intact.
    pub async fn approve<S: AsyncRead + Unpin>(&self, mut stream: S) -> Result<Approved<S>> {
        let verifier = {
            let mut state = self.state.lock().map_err(|_| Error::Denied(DENIED))?;
            if Instant::now() >= self.deadline {
                *state = State::Spent;
                return Err(Error::Timeout("X11 setup"));
            }
            if !matches!(*state, State::Ready(_)) {
                return Err(Error::Denied(DENIED));
            }
            let State::Ready(tag) = std::mem::replace(&mut *state, State::Reading) else {
                return Err(Error::Denied(DENIED));
            };
            tag
        };
        let order = tokio::select! {
            biased;
            _=self.revoked.notified()=>return Err(Error::Denied(DENIED)),
            _=sleep_until(self.deadline)=>return Err(Error::Timeout("X11 setup")),
            order=check_setup(&mut stream,&verifier)=>order?,
        };
        let mut state = self.state.lock().map_err(|_| Error::Denied(DENIED))?;
        if !matches!(*state, State::Reading) || Instant::now() >= self.deadline {
            return Err(Error::Denied(DENIED));
        }
        *state = State::Spent;
        Ok(Approved { stream, order })
    }
}

fn header(order: u8) -> Result<[u8; 12]> {
    match order {
        b'l' => Ok([order, 0, 11, 0, 0, 0, 18, 0, 16, 0, 0, 0]),
        b'B' => Ok([order, 0, 0, 11, 0, 0, 0, 18, 0, 16, 0, 0]),
        _ => Err(Error::Denied(DENIED)),
    }
}

async fn check_setup<S: AsyncRead + Unpin>(stream: &mut S, verifier: &[u8; 32]) -> Result<u8> {
    let mut prefix = Zeroizing::new([0u8; 12]);
    stream.read_exact(&mut *prefix).await?;
    let order = prefix[0];
    // The three unused header bytes need not be zero on input.
    if prefix[2..10] != header(order)?[2..10] {
        return Err(Error::Denied(DENIED));
    }
    let mut tail = Zeroizing::new([0u8; 36]);
    stream.read_exact(&mut *tail).await?;
    if &tail[..18] != NAME.as_bytes() {
        return Err(Error::Denied(DENIED));
    }
    hmac::verify(&comparison_key(), &tail[20..], verifier).map_err(|_| Error::Denied(DENIED))?;
    Ok(order)
}

/// Created only after matching a grant. No received setup bytes are retained.
pub struct Approved<S> {
    stream: S,
    order: u8,
}

impl<S> fmt::Debug for Approved<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApprovedX11(<redacted>)")
    }
}

impl<S> Approved<S> {
    /// Write a fresh setup to the explicit host adapter. No automatic
    /// connection, credential lookup or subsequent byte relay occurs.
    pub async fn handoff<L: AsyncWrite + Unpin>(
        self,
        mut adapter: L,
        replacement: Zeroizing<[u8; 16]>,
    ) -> Result<(S, L)> {
        adapter.write_all(&header(self.order)?).await?;
        adapter.write_all(NAME.as_bytes()).await?;
        adapter.write_all(&[0, 0]).await?;
        adapter.write_all(&*replacement).await?;
        adapter.flush().await?;
        Ok((self.stream, adapter))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn setup(request: &Request, order: u8) -> Result<Zeroizing<Vec<u8>>> {
        let Request::X11 {
            single: true,
            protocol,
            cookie,
            screen: 7,
        } = request
        else {
            return Err(Error::Protocol("invalid X11 fixture"));
        };
        assert_eq!(protocol, NAME);
        assert_eq!(cookie.len(), 32);
        let mut data = Zeroizing::new(header(order)?.to_vec());
        data.extend(NAME.as_bytes());
        data.extend([0, 0]);
        for pair in cookie.as_chunks::<2>().0 {
            let text = std::str::from_utf8(pair).map_err(|_| Error::Protocol("hex"))?;
            data.push(u8::from_str_radix(text, 16).map_err(|_| Error::Protocol("hex"))?);
        }
        Ok(data)
    }

    #[tokio::test]
    async fn one_time_setup_replaces_only_the_placeholder_and_preserves_data() -> Result<()> {
        for order in *b"lB" {
            let (req, grant) = issue(7, Duration::from_secs(2))?;
            assert_eq!(format!("{req:?}"), "x11-req");
            assert_eq!(format!("{grant:?}"), "X11Grant(<redacted>)");
            let mut input = setup(&req, order)?;
            input.extend(b"tail");
            let (mut peer, stream) = duplex(3);
            let (sent, approval) =
                tokio::join!(peer.write_all(&input[..48]), grant.approve(stream));
            sent?;
            let approved = approval?;
            assert_eq!(format!("{approved:?}"), "ApprovedX11(<redacted>)");
            let mut local = Zeroizing::new(Vec::new());
            let (mut stream, _) = approved
                .handoff(&mut *local, Zeroizing::new([0x55; 16]))
                .await?;
            assert!(local[..32] == input[..32]);
            assert!(local[32..] == [0x55; 16]);
            let mut body = [0; 4];
            let (sent, read) = tokio::join!(peer.write_all(b"tail"), stream.read_exact(&mut body));
            sent?;
            read?;
            assert_eq!(&body, b"tail");
            assert!(grant.approve(&input[..]).await.is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn invalid_setup_consumes_the_grant() -> Result<()> {
        for index in [0, 2, 6, 8, 12, 32, 47] {
            let (request, grant) = issue(7, Duration::from_secs(2))?;
            let mut input = setup(&request, b'l')?;
            input[index] ^= 1;
            assert!(grant.approve(&input[..]).await.is_err());
            input[index] ^= 1;
            assert!(grant.approve(&input[..]).await.is_err());
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_and_revocation_interrupt_incomplete_setups() -> Result<()> {
        let (_, grant) = issue(7, Duration::from_secs(1))?;
        let (_peer, stream) = duplex(1);
        assert!(matches!(
            grant.approve(stream).await,
            Err(Error::Timeout(_))
        ));
        let (req, grant) = issue(7, Duration::from_secs(1))?;
        let (_peer, stream) = duplex(1);
        let (result, _) = tokio::join!(grant.approve(stream), async {
            tokio::task::yield_now().await;
            grant.revoke();
        });
        assert!(matches!(result, Err(Error::Denied(_))));
        let input = setup(&req, b'B')?;
        assert!(grant.approve(&input[..]).await.is_err());
        let (_, grant) = issue(7, Duration::from_secs(1))?;
        grant.revoke();
        assert!(grant.approve(&input[..]).await.is_err());
        Ok(())
    }
}
