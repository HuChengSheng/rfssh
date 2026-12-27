# rfssh · Rust Fast SSH

[![crates.io](https://img.shields.io/crates/v/rfssh.svg)](https://crates.io/crates/rfssh)
[![docs.rs](https://docs.rs/rfssh/badge.svg)](https://docs.rs/rfssh)
[![rfssh checks](https://github.com/HuChengSheng/rfssh/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/HuChengSheng/rfssh/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[简体中文](README_zh.md) · [Release v0.1.0](https://github.com/HuChengSheng/rfssh/releases/tag/v0.1.0) · [API Docs](https://docs.rs/rfssh) · [Usage Guide](docs/guide.md) · [Cargo Features](docs/guide.md#cargo-features) · [Examples](examples) · [Wiki](https://github.com/HuChengSheng/rfssh/wiki) · [Changelog](CHANGELOG.md)

**rfssh** is a clean, embeddable SSH-2 client and server library for **Rust** and **Tokio**.
Run remote commands, host custom SSH endpoints, open interactive terminals (PTY), transfer files over SFTP, or forward TCP and Unix sockets—over regular TCP or any custom async stream.

## Why rfssh?

- **Simple High-Level API**: Build an SSH `Client` or `Server` in ~15 lines of Rust.
- **Safe by Default**: `#![forbid(unsafe_code)]`, mandatory host-key verification before login, AEAD ciphers + Ed25519 signatures, and post-quantum hybrid key exchange (`mlkem768x25519-sha256`).
- **Explicit & Embeddable**: `rfssh` never spawns `/bin/sh` or touches local sockets behind your back—your application decides which commands, files, and forwarding targets to allow.
- **Bounded Resources**: Built-in timeouts, channel flow control, per-connection and server-wide memory limits, plus optional per-IP admission controls (`SourceLimits`).
- **Modular Cargo Features**: Enable only what you need—SFTP, port forwarding, SSH Agent & Windows Pageant, OpenSSH certificates, password / interactive / GSSAPI auth, `ssh_config` + `ProxyJump`, or `wasm32-wasip1`.

---

## Installation

Requires **Rust 1.91+** (Edition 2024) and **Tokio**.

```console
cargo add rfssh
```

Or add `rfssh` directly to your `Cargo.toml`:

```toml
[dependencies]
rfssh = "0.1.0"
tokio = { version = "1", features = ["full"] }
```

To enable SFTP file transfers and TCP port forwarding:

```toml
[dependencies]
rfssh = { version = "0.1.0", features = ["sftp", "forward"] }
tokio = { version = "1", features = ["full"] }
```

---

## Quick Start

### 1. Run the Built-in Examples

Every example generates temporary Ed25519 keys in memory and runs without a local SSH daemon:

```console
git clone https://github.com/HuChengSheng/rfssh.git
cd rfssh
cargo run --locked --example embedded
cargo run --locked --example tcp
cargo run --locked --example terminal
cargo run --locked --features sftp --example sftp
cargo run --locked --features forward --example port_forward
```

| Example | What it demonstrates |
| --- | --- |
| [`examples/embedded.rs`](examples/embedded.rs) | Minimal client + server over an in-memory stream (`status` → `ready`) |
| [`examples/tcp.rs`](examples/tcp.rs) | Real local TCP listener and client connection (`127.0.0.1`) |
| [`examples/terminal.rs`](examples/terminal.rs) | Interactive PTY / shell session |
| [`examples/sftp.rs`](examples/sftp.rs) | SFTP v3 file upload and download |
| [`examples/port_forward.rs`](examples/port_forward.rs) | Local TCP port forwarding through an SSH tunnel |

### 2. SSH Client: Connect and Run a Command

The client and server snippets below are standalone templates—replace the host and key paths with your own, or run [`examples/tcp.rs`](examples/tcp.rs) for a self-contained pair.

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

## Common Cargo Features

Default features (`client`, `server`, `net`, `known-hosts`, `key-encryption`, `hybrid`) cover Ed25519 + TCP client/server usage out of the box.

| Feature | Default | Capability |
| --- | :---: | --- |
| `client` / `server` / `net` | Yes | SSH client & server builders + Tokio TCP sockets |
| `known-hosts` / `key-encryption` | Yes | OpenSSH `known_hosts` verification & passphrase-encrypted private keys |
| `hybrid` | Yes | Post-quantum hybrid key exchange (`mlkem768x25519-sha256`) |
| `sftp` | No | SFTP v3 client (`sftp::Client`) and server adapter (`sftp::serve`) |
| `forward` / `unix-forward` | No | Local & remote TCP / Unix domain socket forwarding |
| `password` / `interactive` | No | Password and `keyboard-interactive` authentication |
| `cert` | No | OpenSSH user and host certificate verification |
| `rsa` / `ecdsa` | No | RSA-SHA2 and NIST P-256/384/521 signatures (also opt in via `Policy`) |
| `key-formats` / `ppk` | No | PKCS#8 PEM and PuTTY `.ppk` v3 private key import |
| `agent` / `pageant` | No | SSH Agent (`agent-server`, `agent-admin`, `agent-forward`) & Windows Pageant |
| `config` | No | Strict `ssh_config` subset and multi-hop `ProxyJump` (`JumpDialer`) |
| `gssapi-client` / `x11` / `observe` | No | External GSSAPI client / single-use X11 grant / lifecycle event observer |
| `wasm-client` | No | Client support on `wasm32-wasip1` over a host-supplied stream |

See [Cargo features by use case](docs/guide.md#cargo-features) and [`Cargo.toml`](Cargo.toml) for minimal `default-features = false` combinations.

---

## Documentation Map

- **[API Reference (docs.rs)](https://docs.rs/rfssh)**: Generated Rustdoc for all types and feature flags.
- **[Usage Guide & Cookbook](docs/guide.md)**: Practical recipes for keys, auth, PTY shells, SFTP, port forwarding, jump hosts, and Cargo features.
- **[Architecture & Security Policies](docs/design.md)**: `Connection` / `Driver` model, `StrictKex` modes, per-IP rate limiting, and host boundaries.
- **[Error Handling & Diagnostics](docs/diagnostics.md)**: `*_detailed` APIs, keeping partial output with `Command::report()`, and retry safety.
- **[Limits, Timeouts & Memory Control](docs/resources.md)**: Tuning `Limits`, server-wide `Capacity`, and `SourceLimits`.
- **[GitHub Wiki](https://github.com/HuChengSheng/rfssh/wiki)** · **[Changelog](CHANGELOG.md)**: Online quick reference, FAQ, and release history.
- **[Contributing](CONTRIBUTING.md)** · **[Code of Conduct](CODE_OF_CONDUCT.md)** · **[Security Policy](SECURITY.md)**: Local checks, community standards, and private vulnerability reporting.

## License

`rfssh` is licensed under the [MIT License](LICENSE). Third-party dependencies retain their own licenses.
