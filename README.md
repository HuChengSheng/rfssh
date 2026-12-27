# rfssh · Rust Fast SSH

[Release v0.1.0](https://github.com/HuChengSheng/rfssh/releases/tag/v0.1.0) · [crates.io](https://crates.io/crates/rfssh/0.1.0) · [docs.rs](https://docs.rs/rfssh/0.1.0/rfssh/) · [![rfssh checks](https://github.com/HuChengSheng/rfssh/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/HuChengSheng/rfssh/actions/workflows/ci.yml) · [Rust 1.91+](Cargo.toml) · [MIT License](LICENSE)

[简体中文](README_zh.md) · [Quick start](#quick-start) · [Examples](examples) · [Cargo features](docs/guide.md#cargo-features) · [Usage guide](docs/guide.md) · [Contribute](CONTRIBUTING.md) · [Security](SECURITY.md)

**rfssh** is an embeddable SSH-2 client and server library for **Rust** and **Tokio**.
Version 0.1.0 supports public-key login, remote commands and terminal sessions by default. Add SFTP or TCP and Unix socket forwarding through Cargo features. Connect over TCP or supply a stream implementing `AsyncRead + AsyncWrite + Send + Unpin + 'static`.

## Why rfssh?

- The high-level `Client` verifies the host before login. The default policy uses AEAD ciphers and Ed25519 signatures and prefers hybrid key exchange (`mlkem768x25519-sha256`).
- Your application decides which commands, files and forwarding targets to allow. The server never launches a system shell automatically.
- Set timeouts, channel windows and queue memory budgets per connection or across a server. Enable per-IP admission controls with `SourceLimits`.
- The crate forbids unsafe Rust in its own code.

---

## Installation

Use **Rust 1.91+** and add these dependencies to your application's `Cargo.toml`. Commit the application's `Cargo.lock` to preserve the resolved versions.

```toml
[dependencies]
rfssh = "0.1.0"
tokio = { version = "1", features = ["full"] }
```

To enable SFTP and TCP forwarding, replace the `rfssh` line with `rfssh = { version = "0.1.0", features = ["sftp", "forward"] }`. See [feature combinations](docs/guide.md#cargo-features).

If your registry cannot resolve the version yet, use the Git tag in place of the registry dependency.

```toml
rfssh = { git = "https://github.com/HuChengSheng/rfssh.git", tag = "v0.1.0" }
```

---

## Quick Start

### 1. Run the Built-in Examples

Clone the repository and run a local example. Each example creates temporary keys and works without a system SSH daemon.

```console
git clone --branch v0.1.0 https://github.com/HuChengSheng/rfssh.git
cd rfssh
cargo run --locked --example embedded
cargo run --locked --example tcp
cargo run --locked --example terminal
cargo run --locked --features sftp --example sftp
cargo run --locked --features forward --example port_forward
```

| Example | What it shows |
| --- | --- |
| [`examples/embedded.rs`](examples/embedded.rs) | In-memory client and server. The `status` command returns `ready`. |
| [`examples/tcp.rs`](examples/tcp.rs) | Real local TCP listener and client connection (`127.0.0.1`) |
| [`examples/terminal.rs`](examples/terminal.rs) | Interactive PTY / shell session |
| [`examples/sftp.rs`](examples/sftp.rs) | SFTP v3 file upload and download |
| [`examples/port_forward.rs`](examples/port_forward.rs) | Local TCP port forwarding through an SSH tunnel |

### 2. Connect and run a command

The next two snippets are independent. Replace the example host and key paths with your own values. For a matching client and server, run [the TCP example](examples/tcp.rs).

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

## Documentation Map

- **[Usage Guide & Cookbook](docs/guide.md)**: Practical recipes for keys, password/certificate auth, PTY shells, SFTP, port forwarding, and jump hosts.
- **[Architecture & Security Policies](docs/design.md)**: How `Connection` and `Driver` work, `StrictKex` modes, per-IP rate limiting, and security boundaries.
- **[Error Handling & Diagnostics](docs/diagnostics.md)**: Using `*_detailed` APIs, preserving partial command output with `Command::report()`, and retry safety.
- **[Limits, Timeouts & Memory Control](docs/resources.md)**: Tuning `Limits`, server-wide `Capacity`, and `SourceLimits`.
- **[Wiki](https://github.com/HuChengSheng/rfssh/wiki)**: Quick online reference and FAQ.
- **[Contributing](CONTRIBUTING.md)** · **[Code of Conduct](CODE_OF_CONDUCT.md)** · **[Security Policy](SECURITY.md)**: Local checks, community standards, and private vulnerability reporting.

## License

rfssh is licensed under the [MIT License](LICENSE). Third-party dependencies retain their own licenses.
