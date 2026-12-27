# rfssh · Rust Fast SSH

[![rfssh checks](https://github.com/HuChengSheng/rfssh/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/HuChengSheng/rfssh/actions/workflows/ci.yml) · [Rust 1.91+](Cargo.toml) · [MIT License](LICENSE)

[简体中文](README_zh.md) · [Quick start](#quick-start) · [Examples](examples) · [Usage guide](docs/guide.md) · [Contribute](CONTRIBUTING.md) · [Security](SECURITY.md)

**rfssh** is a clean, embeddable SSH-2 client and server library for **Rust** and **Tokio**.
Use it to run remote commands, host custom SSH endpoints, open interactive terminals (PTY), transfer files over SFTP, or forward TCP/Unix ports—over regular TCP sockets or any async `AsyncRead + AsyncWrite` stream.

## Why rfssh?

- **Simple High-Level API**: Build an SSH `Client` or `Server` in ~15 lines of Rust.
- **Safe by Default**: `#![forbid(unsafe_code)]`, mandatory host-key verification before login, modern AEAD ciphers + Ed25519 + post-quantum hybrid key exchange (`mlkem768x25519-sha256`).
- **Embeddable & Explicit**: `rfssh` never spawns `/bin/sh` or touches local sockets behind your back—your application decides which commands, files, or forwarding targets to allow.
- **Bounded Resources**: Built-in timeouts, channel flow control, connection/global memory limits, and optional per-IP rate limiting (`SourceLimits`).
- **Modular Cargo Features**: Enable only what you need—SFTP, port forwarding, SSH Agent & Windows Pageant, OpenSSH certificates, password/interactive/GSSAPI auth, `ssh_config` + `ProxyJump`, or `wasm32-wasip1`.

---

## Installation

`0.1.0` is in pre-release development (not yet published on crates.io). Requires **Rust 1.91+** (Edition 2024) and **Tokio**. Add the Git dependency below—Cargo will pin the exact commit in your `Cargo.lock`:

```toml
[dependencies]
rfssh = { git = "https://github.com/HuChengSheng/rfssh.git", branch = "main" }
tokio = { version = "1", features = ["full"] }
```

Need SFTP or port forwarding? Enable the optional Cargo features:

```toml
[dependencies]
rfssh = { git = "https://github.com/HuChengSheng/rfssh.git", branch = "main", features = ["sftp", "forward"] }
tokio = { version = "1", features = ["full"] }
```

---

## Quick Start

### 1. Run the Built-in Examples

Clone the repository and run a local example. Each example creates temporary keys and works without a system SSH daemon.

```console
git clone https://github.com/HuChengSheng/rfssh.git
cd rfssh
cargo run --locked --example embedded
cargo run --locked --example tcp
cargo run --locked --example terminal
cargo run --locked --features sftp --example sftp
cargo run --locked --features forward --example port_forward
```

| Example | What it shows |
| --- | --- |
| [`examples/embedded.rs`](examples/embedded.rs) | Minimal client + server over an in-memory stream (`ready` command) |
| [`examples/tcp.rs`](examples/tcp.rs) | Real local TCP listener and client connection (`127.0.0.1`) |
| [`examples/terminal.rs`](examples/terminal.rs) | Interactive PTY / shell session |
| [`examples/sftp.rs`](examples/sftp.rs) | SFTP v3 file upload and download |
| [`examples/port_forward.rs`](examples/port_forward.rs) | Local TCP port forwarding through an SSH tunnel |

### 2. SSH Client: Connect and Run a Command

```rust,no_run
use rfssh::{Client, HostTrust, Result, identity::KeyPair};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<()> {
    // 1. Load your private key and trusted known_hosts file
    let key = KeyPair::read("/path/to/id_ed25519", None)?;
    let trust = HostTrust::known_hosts("/path/to/known_hosts")?;

    // 2. Build the client and connect over TCP
    let client = Client::builder()
        .username("alice")
        .trust(trust)
        .identity(key.client_auth())
        .build()?;
    let conn = client.connect(("example.com", 22)).await?;

    // 3. Execute a command with timeout and output size limit
    let out = conn
        .exec("uname -a")
        .timeout(Duration::from_secs(10))
        .capture_limit(64 * 1024)
        .output()
        .await?;

    println!("status: {:?}", out.status);
    print!("{}", String::from_utf8_lossy(&out.stdout));

    conn.close().await
}
```

> **Tip:** Instead of `known_hosts`, you can pin a server key directly with `HostTrust::pinned(public_key)` or a SHA-256 fingerprint with `HostTrust::fingerprint("SHA256:...")?`.

### 3. SSH Server: Expose Custom Commands Over TCP

`rfssh` is an application-level SSH server: you register handlers (`exec_service`, `shell_service`, `subsystem`) and control what each authenticated user can run.

```rust,no_run
use rfssh::{Request, Result, Server, identity::{KeyPair, PublicIdentity}};
use tokio::io::AsyncWriteExt;

#[tokio::main]
async fn main() -> Result<()> {
    let host_key = KeyPair::read("/path/to/ssh_host_ed25519_key", None)?;
    let alice_key = PublicIdentity::read("/path/to/alice_ed25519.pub")?;

    let server = Server::builder()
        .host_key(&host_key)
        .public_key_auth(alice_key.authorize("alice"))
        .exec_service(|session, mut ch| async move {
            match session.command.as_deref() {
                Some(b"ping") => {
                    ch.write_all(b"pong\n").await?;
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

    server.listen("127.0.0.1:2222").await
}
```

---

## Common Feature Flags

Default features (`client`, `server`, `net`, `known-hosts`, `key-encryption`, `hybrid`) cover most Ed25519 + TCP applications out of the box.

| Feature | Default | Description |
| --- | :---: | --- |
| `client` / `server` | Yes | High-level SSH client and server builders |
| `net` | Yes | Tokio TCP (`connect`, `listen`, `serve`) |
| `known-hosts` | Yes | OpenSSH `known_hosts` parsing and verification |
| `key-encryption` | Yes | Encrypted OpenSSH private keys (passphrase support) |
| `hybrid` | Yes | Post-quantum hybrid key exchange (`mlkem768x25519-sha256`) |
| `sftp` | No | SFTP v3 client (`sftp::Client`) and server adapter (`sftp::serve`) |
| `forward` / `unix-forward` | No | Local & remote TCP / Unix domain socket port forwarding |
| `password` / `interactive` | No | Password and keyboard-interactive authentication |
| `cert` | No | OpenSSH user and host certificate verification |
| `rsa` / `ecdsa` | No | RSA-SHA2 (`rsa-sha2-256/512`) and NIST P-256/384/521 keys (also enable on `Policy`) |
| `key-formats` / `ppk` | No | PKCS#8 PEM/DER and PuTTY `.ppk` v3 private key import |
| `agent` / `pageant` | No | SSH Agent client (`agent-server`, `agent-admin`, `agent-forward`) & Windows Pageant |
| `config` | No | Strict `ssh_config` parser and multi-hop `ProxyJump` (`JumpDialer`) |
| `gssapi-client` / `x11` | No | External GSSAPI-with-MIC client adapter / single-use X11 setup grant |
| `observe` | No | Non-blocking connection lifecycle and stats event stream |
| `wasm-client` | No | Client support on `wasm32-wasip1` with a host-supplied async stream |

See [`Cargo.toml`](Cargo.toml) for the exact dependency mapping of each feature.

---

## Documentation Map

- **[Usage Guide & Cookbook](docs/guide.md)**: Practical recipes for keys, password/certificate auth, PTY shells, SFTP, port forwarding, and jump hosts.
- **[Architecture & Security Policies](docs/design.md)**: How `Connection` and `Driver` work, `StrictKex` modes, per-IP rate limiting, and security boundaries.
- **[Error Handling & Diagnostics](docs/diagnostics.md)**: Using `*_detailed` APIs, preserving partial command output with `Command::report()`, and retry safety.
- **[Limits, Timeouts & Memory Control](docs/resources.md)**: Tuning `Limits`, server-wide `Capacity`, and `SourceLimits`.
- **[Wiki](https://github.com/HuChengSheng/rfssh/wiki)**: Quick online reference and FAQ.
- **[Contributing](CONTRIBUTING.md)** · **[Code of Conduct](CODE_OF_CONDUCT.md)** · **[Security Policy](SECURITY.md)**: Local checks, community standards, and private vulnerability reporting.

## License

rfssh is licensed under the [MIT License](LICENSE). Third-party dependencies retain their own licenses.
