# rfssh Usage Guide & Cookbook

[简体中文](guide_zh.md) · [README](../README.md) · [Architecture & Security](design.md) · [Error Handling](diagnostics.md) · [Limits & Quotas](resources.md)

Start with [installation](../README.md#installation). For SFTP, password login, jump hosts and other options, see [Cargo features](#cargo-features).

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

A server can authorize multiple users or keys.

```rust,no_run
use rfssh::{ServerAuth, identity::PublicIdentity};

fn users(k1: PublicIdentity, k2: PublicIdentity) -> ServerAuth {
    ServerAuth::authorized("alice", k1).authorize("bob", k2)
}
```

### Password Authentication (`features = ["password"]`)

On the client, pass a secret obtained at runtime to `.identity(ClientAuth::password(secret))`. On the server, register the verifier with `.authentication(ServerAuth::password_fn(verify))`. Return `false` for both unknown users and incorrect passwords. For asynchronous lookups, implement `auth::PasswordVerifier`.

### Fallback & Multi-Factor Auth

- **Try another key on rejection**: `key1.client_auth().or_else(key2.client_auth())`
- **Two-factor client (key and password)** requires `password`. Use `key.client_auth().then(ClientAuth::password(secret))`.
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

See [`examples/terminal.rs`](../examples/terminal.rs) for a complete runnable PTY client + server demo.

---

## 4. SFTP File Upload & Download (`features = ["sftp"]`)

Open the `"sftp"` subsystem on an authenticated `Connection` and pass its channel to `rfssh::sftp::Client`. The example uses the virtual name `file` exposed by `SingleFile`. Uploading overwrites the destination, so select an authorized path when using another server.

```rust,no_run
use rfssh::{Connection, sftp};

async fn transfer(conn: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    let mut channel = conn.subsystem("sftp").await?;
    let mut sftp = sftp::Client::connect(&mut channel).await?;

    // Upload from any AsyncRead
    sftp.upload("file", &b"hello from rfssh\n"[..]).await?;

    // Download into any AsyncWrite (such as Vec<u8> or tokio::fs::File)
    let mut buf = Vec::new();
    sftp.download("file", &mut buf).await?;

    sftp.close().await?;
    channel.close().await?;
    Ok(())
}
```

On the server side, register `.subsystem("sftp", |session, mut ch| async move { ... })` and serve either `sftp::SingleFile` (which exposes one pre-opened file under the virtual name `"file"`) or your own `sftp::Handler` implementation via `sftp::serve(&mut ch, handler).await`. See [`examples/sftp.rs`](../examples/sftp.rs).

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

Parse an OpenSSH config subset with `rfssh::config::Config::parse(...)`, plan the route, and connect through each jump host with independent host verification using `rfssh::hops::JumpDialer`.

---

## Cargo features

**The default build** supports SSH over TCP, host verification, public-key login, command execution and interactive terminals. It includes six features.

- `client`, `server` and `net` provide both SSH roles and Tokio TCP connections and listeners.
- `known-hosts` and `key-encryption` support OpenSSH host records and passphrase-protected OpenSSH private keys.
- `hybrid` gives ML-KEM-768/X25519 priority in negotiation. To require hybrid exchange, pass `Policy::require_hybrid()?` to the builder's `.policy(...)` method.

### Add features to an application

**rfssh supports every capability listed below.** In your application's `Cargo.toml`, set `features` on the `rfssh` dependency under `[dependencies]`. This example adds SFTP and TCP forwarding to the defaults.

```toml
[dependencies]
rfssh = { version = "0.1.0", features = ["sftp", "forward"] }
tokio = { version = "1", features = ["full"] }
```

If you already depend on `rfssh`, edit its existing array. Use `features = ["sftp"]` for SFTP alone or `features = ["sftp", "password"]` to add password login as well. Tokio's `full` setting only affects Tokio. Run `cargo tree -e features -i rfssh` in your application to inspect the features Cargo selected.

### Choose by use case

These recipes keep the defaults. Cargo selects which APIs to compile. Your application still provides credentials, registers services and grants permissions.

| Use case | Add to the `rfssh` dependency | How to use it |
|---|---|---|
| SFTP v3 transfers | `features = ["sftp"]` | Open the `sftp` subsystem on the client. Register a handler on the server and restrict file access. See the [SFTP example](../examples/sftp.rs). |
| Local and remote TCP forwarding | `features = ["forward"]` | Select the listening address and authorize the destination. See the [forwarding example](../examples/port_forward.rs). |
| Unix domain socket forwarding | `features = ["unix-forward"]` | Includes `forward` and `net`. Local Unix socket adapters require Unix. |
| Read OpenSSH configuration | `features = ["config"]` | Use `config::Config::parse` for the supported subset of `ssh_config`. |
| Jump hosts | `features = ["config", "forward"]` | Use `hops::JumpDialer` for `ProxyJump` with credentials and a trust policy for each hop. |
| Password login | `features = ["password"]` | Use `ClientAuth::password` and register a password verifier on the server. |
| Keyboard-interactive login | `features = ["interactive"]` | Connect challenge handlers with `ClientAuth::interactive` and `ServerAuth::interactive`. |
| OpenSSH user or host certificates | `features = ["cert"]` | Configure certificates and trusted CAs as described in section 2. |
| RSA-SHA2 signatures | `features = ["rsa"]` | Set `.policy(Policy::modern().with_rsa(true))` on the builder. |
| ECDSA signatures | `features = ["ecdsa"]` | Use `.policy(Policy::modern().with_ecdsa(true))` for P-256, P-384 and P-521. |
| PKCS#8 private keys | `features = ["key-formats"]` | Read PEM with `KeyPair::read` and export it with `to_pkcs8`. Includes `key-encryption`, `rsa` and `ecdsa`. Enable RSA or ECDSA signatures separately on the policy. |
| PuTTY private keys | `features = ["ppk"]` | Import PPK v3 with `KeyPair::read`. Include the signature feature for the key type if needed. |
| Sign with a local SSH agent | `features = ["agent"]` | Use `agent::Client` to connect and select an identity, then call `.into_auth(identity)?` for SSH login. |
| Windows Pageant | `features = ["pageant"]` | Pass the `IdentityAgent` configuration text to `agent::Client::pageant`. |
| Serve an SSH agent | `features = ["agent-server"]` | Use `agent::Server` on a local stream supplied by the host. |
| Manage agent keys | `features = ["agent-admin"]` | Use `agent::Admin`. To accept management requests on your own agent, also enable `agent-server` and call `.with_admin()` on a trusted endpoint. |
| Agent forwarding | `features = ["agent-forward"]` | Use `agent::Client::forward` with session binding, an identity allowlist and a signing approval callback. |
| GSSAPI client authentication | `features = ["gssapi-client"]` | Pass an external `auth::GssProvider` to `ClientAuth::gssapi`. |
| X11 forwarding grants | `features = ["x11"]` | Call `x11::issue` on the client for a single-use grant. The application connects the local service. |
| Connection events and statistics | `features = ["observe"]` | Subscribe to an `observe::Observer` and pass it to the builder's `.observe(...)` method. |

### Select a smaller build

Use `default-features = false` to turn off defaults for this dependency and select the roles and features explicitly. For a server with TCP forwarding, replace the `rfssh` line above with the following entry.

```toml
rfssh = { version = "0.1.0", default-features = false, features = ["server", "net", "forward"] }
```

This server can use keys supplied by the host. Add `key-encryption` to read encrypted OpenSSH private keys or `hybrid` for hybrid key exchange. With defaults disabled, the complete set for the built-in jump client is `["client", "net", "known-hosts", "config", "forward"]`.

For a `wasm32-wasip1` client, use `default-features = false, features = ["wasm-client"]`. This includes `client`. The host supplies an asynchronous stream to `connect_stream`. For this target, limit Tokio to supported features such as `["rt", "time", "io-util", "macros"]`.

### Run examples in the rfssh checkout

From the repository root, try each capability with the commands below. The `--features` argument applies to that invocation. Keep the dependency configuration in your application's own `Cargo.toml`.

```console
cargo run --locked --features sftp --example sftp
cargo run --locked --features forward --example port_forward
```

See [Cargo.toml](../Cargo.toml) for all feature dependencies.
