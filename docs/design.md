# Architecture & Security Policies

[简体中文](design_zh.md) · [Usage Guide](guide.md) · [Error Handling](diagnostics.md) · [Limits & Quotas](resources.md)

This document summarizes how `rfssh` manages connections and what security defaults apply out of the box.

---

## 1. Connection Model (`Connection`, `Handle`, and `Driver`)

- **Automatic mode (`connect`, `connect_stream`, `accept`, `serve_stream`)**:
  `rfssh` spawns the background transport task (`Driver`) on Tokio automatically and returns a `Connection` (or runs registered server handlers to completion).
- **Cloneable `Handle`**:
  Call `conn.handle()` to share lightweight handles across Tokio tasks for opening channels, running commands, or sending pings without locking the whole connection.
- **Caller-supervised mode (`attach`)**:
  `Client::attach` and `Server::attach` return `(Connection, Driver)` without spawning a task, so your supervisor can poll `Driver` directly. Dropping `Driver` closes the underlying stream immediately.

### Clean Shutdown & Cancellation

- **Half-close vs. full close**: `channel.shutdown().await` sends SSH `EOF` in the write direction while still allowing reads. `channel.close().await` exchanges `CLOSE` with a bounded deadline.
- **Graceful connection drain**: Before shutting down an application, stop accepting new work and call `conn.drain(deadline).await` to flush queued frames and wait for open channels to finish.
- **Cancelled futures**: Dropping a pending channel-open or request future is safe—if the peer replies late, `Driver` automatically cleans up the orphaned channel without mixing up replies for subsequent requests.

---

## Security policies

### 1. Transport Algorithms

By default (`Policy::modern()`):
- **Key exchange**: Prefers post-quantum hybrid `mlkem768x25519-sha256` (when the default `hybrid` feature is enabled), falling back to `curve25519-sha256`. Call `Policy::require_hybrid()?` to reject classical fallback.
- **Ciphers**: AEAD only (`chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`).
- **Signatures**: `ssh-ed25519` by default. Even if you enable the `rsa` or `ecdsa` Cargo features, you must also opt in per connection via `Policy::modern().with_rsa(true)` or `.with_ecdsa(true)` (SHA-1 RSA is never permitted).
- **Compression**: Always `none` in both directions. Peers that accept `none` connect normally; peers requiring transport compression are rejected.

### 2. Strict Key Exchange (`StrictKex`)

Both client and server advertise the OpenSSH strict key exchange extension (mitigating prefix-truncation / Terrapin attacks).

| `StrictKex` Mode | Peer supports strict KEX | Peer lacks strict KEX |
| --- | --- | --- |
| `Modern` *(default)* | Enabled | Allowed **only** if both directions select AES-GCM (rejected if ChaCha20-Poly1305 is selected) |
| `Strict` | Enabled | Always rejected |
| `Compatible` | Enabled | Allowed for all configured ciphers (use only for legacy peers that lack strict KEX) |

When you control both endpoints (for example, an internal gateway and its agents), enforce `Strict` on both sides:

```rust
use rfssh::{Policy, StrictKex};

let policy = Policy::modern().strict_kex(StrictKex::Strict);
```

### 3. Login Hardening & Per-IP Admission (`SourceLimits`)

- **Bounded login attempts**: Servers allow at most 6 failed authentication attempts per connection by default, with a 200 ms minimum floor on ordinary rejections. Anonymous `none` login is never accepted.
- **Per-IP rate & concurrency limits**: Enable `SourceLimits` on shared or internet-facing servers:

```rust
use rfssh::{Server, SourceLimits};
use std::time::Duration;

let builder = Server::builder().source_limits(SourceLimits {
    auth_penalty: Some(Duration::from_secs(5)),
    ..SourceLimits::default()
});
```

`Server::listen` and `Server::serve` automatically extract the peer IP from the TCP socket. When accepting custom streams with `SourceLimits` enabled, bind the verified peer IP explicitly via `server.for_source(peer_ip).serve_stream(stream).await`.

---

## Application Responsibilities

`rfssh` handles the SSH-2 wire protocol, cryptography, framing, and quotas, while your host application owns authorization:

- **No implicit shell**: Incoming `exec` payloads are untrusted bytes. Match against an allowlist or pass arguments safely without interpolating into a system shell.
- **No implicit `ProxyCommand`**: In `rfssh::config`, `ProxyCommand` is parsed purely as inert data and never executed.
- **Explicit forwarding & files**: Port forwards and SFTP paths only access resources your handlers explicitly approve.
