# rfssh Usage Guide & Cookbook

[简体中文](guide_zh.md) · [README](../README.md) · [Architecture & Security](design.md) · [Error Handling](diagnostics.md) · [Limits & Quotas](resources.md)

Start with [Installation](../README.md#installation), then use the recipes below or jump straight to [Cargo features](#cargo-features).

---

## 1. Keys and Host Verification

Every SSH client needs two things before logging in:
1. **Host Trust (`HostTrust`)** — how to verify the server's identity.
2. **Client Credential (`ClientAuth`)** — how to prove the client's identity.

```rust,no_run
use rfssh::{HostTrust, Result, identity::{KeyPair, PublicIdentity}};

fn load_identities() -> Result<()> {
    // Generate an ephemeral Ed25519 key or read an existing private key
    let ephemeral = KeyPair::generate_ed25519()?;
    let from_disk = KeyPair::read("/path/to/id_ed25519", None)?;
    let encrypted = KeyPair::read("/path/to/encrypted_key", Some(b"passphrase"))?;

    // Ways to verify the remote server:
    let by_known_hosts = HostTrust::known_hosts("/path/to/known_hosts")?;
    let by_fingerprint = HostTrust::fingerprint("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")?;
    let by_pinned_key = PublicIdentity::read("/path/to/server_host_key.pub")?.host_trust();

    let _ = (ephemeral, from_disk, encrypted, by_known_hosts, by_fingerprint, by_pinned_key);
    Ok(())
}
```

> **Note:** `rfssh` never silently accepts an unknown or changed host key. If a server rotates its key, verify the change explicitly before updating your trust store.

---

## 2. Authentication Methods

### Public Key (Default)

- **Client**: `.identity(user_key.client_auth())`
- **Server**: `.public_key_auth(user_pub.authorize("alice"))`

To authorize multiple users or keys on one server:

```rust,no_run
use rfssh::{ServerAuth, identity::PublicIdentity};

fn users(k1: PublicIdentity, k2: PublicIdentity) -> ServerAuth {
    ServerAuth::authorized("alice", k1).authorize("bob", k2)
}
```

### Password Authentication (`features = ["password"]`)

- **Client**: `.identity(ClientAuth::password(secret))` (supply `secret` at runtime).
- **Server**: `.authentication(ServerAuth::password_fn(verify))` (return `false` for both unknown accounts and wrong passwords; implement `auth::PasswordVerifier` for async database lookups).

### Fallback & Multi-Factor Auth

- **Try another key on rejection**: `key1.client_auth().or_else(key2.client_auth())`
- **Two-factor client (Key + Password, requires `password`)**: `key.client_auth().then(ClientAuth::password(secret))`
- **Two-factor server**: configure both public key and password on `ServerAuth`, then call `.require_all()`.

### OpenSSH Certificates (`features = ["cert"]`)

- **Client**:
  - Present a user certificate: `key.client_auth().with_certificate(OpenSshCertificate::read("id_ed25519-cert.pub")?)?`
  - Trust a host CA: `HostTrust::authority(PublicIdentity::read("host_ca.pub")?)`
- **Server**:
  - Trust a user CA: `ServerAuth::default().trust_user_ca("alice", user_ca_pub)`
  - Present a host certificate: `Policy::modern().with_host_certificate(host_cert)`

---

## 3. Running Commands & Streaming Output

### Collect Bounded Output (`output()`)

Best for short commands. `capture_limit` caps the combined `stdout + stderr` kept in memory (default `1 MiB`) and sets `out.truncated = true` if exceeded.

```rust,no_run
use rfssh::{Connection, ExitStatus, Result};
use std::time::Duration;

async fn run_short(conn: &Connection) -> Result<()> {
    let out = conn
        .exec("status")
        .timeout(Duration::from_secs(10))
        .capture_limit(64 * 1024)
        .output()
        .await?;

    if out.status == ExitStatus::Code(0) {
        println!("{}", String::from_utf8_lossy(&out.stdout));
    }
    Ok(())
}
```

### Stream Live Output or Interactive PTY (`start()` / `terminal()`)

Use `.start()` or `conn.terminal(Pty::new("xterm", 80, 24))` to get a `Process` handle for streaming output, writing `stdin`, resizing, or sending signals:

```rust,no_run
use rfssh::{Connection, OutputEvent, Pty, Result};
use tokio::io::AsyncWriteExt;

async fn interactive_shell(conn: &Connection) -> Result<()> {
    let mut proc = conn.terminal(Pty::new("xterm-256color", 100, 30)).await?;
    proc.channel.write_all(b"help\nexit\n").await?;

    while let Some(event) = proc.next_event().await? {
        match event {
            OutputEvent::Stdout(chunk) => print!("{}", String::from_utf8_lossy(&chunk)),
            OutputEvent::Stderr(chunk) => eprint!("{}", String::from_utf8_lossy(&chunk)),
            _ => {}
        }
    }
    let status = proc.wait().await?;
    println!("Exited with: {status:?}");
    Ok(())
}
```

See [`examples/terminal.rs`](../examples/terminal.rs) for a runnable PTY client + server demo.

---

## 4. SFTP File Upload & Download (`features = ["sftp"]`)

Open the `"sftp"` subsystem on an authenticated `Connection` and wrap the channel in `rfssh::sftp::Client`. The snippet below uses `"file"` (the virtual filename accepted by `sftp::SingleFile`); use an authorized path when connecting to other SFTP servers.

```rust,no_run
use rfssh::{Connection, sftp};

async fn transfer(conn: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    let mut channel = conn.subsystem("sftp").await?;
    let mut sftp = sftp::Client::connect(&mut channel).await?;

    // Upload from any AsyncRead (overwrites destination)
    sftp.upload("file", &b"hello from rfssh\n"[..]).await?;

    // Download into any AsyncWrite (Vec<u8>, tokio::fs::File, etc.)
    let mut buf = Vec::new();
    sftp.download("file", &mut buf).await?;

    sftp.close().await?;
    channel.close().await?;
    Ok(())
}
```

On the server side, register `.subsystem("sftp", |session, mut ch| async move { ... })` and call `sftp::serve(&mut ch, handler).await` with `sftp::SingleFile` or your own `sftp::Handler`. See [`examples/sftp.rs`](../examples/sftp.rs).

---

## 5. Port Forwarding & Jump Hosts

### Local TCP Port Forwarding (`features = ["forward"]`)

Forward connections from a local `TcpListener` through SSH to a target `host:port`:

```rust,no_run
use rfssh::{Connection, Result};
use tokio::net::TcpListener;

async fn local_forward(conn: &Connection) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:8080").await?;
    // Forward up to 16 concurrent local connections to 127.0.0.1:9000 via the SSH server
    conn.forward_local_tcp(listener, "127.0.0.1", 9000, 16).await
}
```

For single streams without binding a local socket, call `conn.direct_tcpip(host, port, origin_addr).await?` to get a `Channel` implementing `AsyncRead + AsyncWrite`. See [`examples/port_forward.rs`](../examples/port_forward.rs).

### Multi-Hop Jump Hosts (`features = ["config", "forward"]`)

Parse an OpenSSH config subset with `rfssh::config::Config::parse(...)` and connect through each jump host with independent host verification using `rfssh::hops::JumpDialer`.

---

## Cargo features

**Default features** (`client`, `server`, `net`, `known-hosts`, `key-encryption`, `hybrid`) enable TCP client/server connections, `known_hosts` verification, passphrase-encrypted OpenSSH keys, commands, PTY shells, and post-quantum hybrid KEX (`mlkem768x25519-sha256`).

### Choose by Use Case

Add optional features in `Cargo.toml` (for example `rfssh = { version = "0.1.0", features = ["sftp", "forward"] }`):

| Use case | `features = [...]` | Key API / Notes |
| --- | --- | --- |
| SFTP v3 file transfer | `["sftp"]` | `sftp::Client` & `sftp::serve` ([`examples/sftp.rs`](../examples/sftp.rs)) |
| TCP port forwarding | `["forward"]` | `forward_local_tcp`, `direct_tcpip`, `remote_tcpip`, `ForwardTable` ([`examples/port_forward.rs`](../examples/port_forward.rs)) |
| Unix socket forwarding | `["unix-forward"]` | Includes `forward` + `net` (local Unix socket bindings require Unix) |
| `ssh_config` parsing | `["config"]` | `config::Config::parse` for supported OpenSSH directives |
| Multi-hop `ProxyJump` | `["config", "forward"]` | `hops::JumpDialer` with independent trust & auth per hop |
| Password / Interactive auth | `["password"]` / `["interactive"]` | `ClientAuth::password` / `interactive` & `ServerAuth` verifiers |
| OpenSSH certificates | `["cert"]` | User & host certificates (`OpenSshCertificate`, `HostTrust::authority`, `trust_user_ca`) |
| RSA-SHA2 / ECDSA keys | `["rsa"]` / `["ecdsa"]` | Also enable `.with_rsa(true)` or `.with_ecdsa(true)` on `Policy` |
| PKCS#8 PEM / PuTTY PPK | `["key-formats"]` / `["ppk"]` | `KeyPair::read` (and `to_pkcs8` export for `key-formats`) |
| SSH Agent / Pageant | `["agent"]` / `["pageant"]` | `agent::Client` (`agent-server`, `agent-admin`, `agent-forward` also available) |
| GSSAPI / X11 / Observer | `["gssapi-client"]` / `["x11"]` / `["observe"]` | `ClientAuth::gssapi` / `x11::issue` / `observe::Observer` |

### Minimal & WASI Builds (`default-features = false`)

Disable defaults when you only need one role or target:

```toml
# Server-only build with TCP forwarding
rfssh = { version = "0.1.0", default-features = false, features = ["server", "net", "forward"] }
```

- Add `"key-encryption"` for encrypted OpenSSH private keys or `"hybrid"` for ML-KEM hybrid KEX.
- Minimal multi-hop jump client: `features = ["client", "net", "known-hosts", "config", "forward"]`.
- `wasm32-wasip1` client (host supplies stream to `connect_stream`): `default-features = false, features = ["wasm-client"]` (pair with Tokio `features = ["rt", "time", "io-util", "macros"]`).

Run `cargo tree -e features -i rfssh` in your project to inspect active features, or see [`Cargo.toml`](../Cargo.toml) for the full dependency graph.
