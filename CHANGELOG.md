# Changelog

[简体中文](#中文更新记录)

## [0.1.0](https://github.com/HuChengSheng/rfssh/releases/tag/v0.1.0) · 2026-12-28

[crates.io](https://crates.io/crates/rfssh/0.1.0) · [docs.rs](https://docs.rs/rfssh/0.1.0/rfssh/) · [GitHub Release](https://github.com/HuChengSheng/rfssh/releases/tag/v0.1.0)

Initial public release of **rfssh** (MIT License, Rust 1.91+).

- **Embeddable Client & Server**: High-level `Client` and `Server` builders for Tokio over TCP or caller-supplied async streams (`connect`, `connect_stream`, `listen`, `serve_stream`, `accept`, `attach`).
- **Modern Transport Defaults**: `#![forbid(unsafe_code)]`, mandatory pre-login host verification (`HostTrust`), Ed25519 + AEAD ciphers, post-quantum hybrid key exchange (`mlkem768x25519-sha256`), and `StrictKex::Modern`.
- **Sessions & Diagnostics**: Remote command execution (`exec`), interactive PTY terminals (`terminal`), channel multiplexing, bounded output capture, and `Command::report()` / `*_detailed` diagnostics.
- **Resource Controls**: Per-connection `Limits`, server-wide `Capacity`, and optional per-IP admission limiting (`SourceLimits`).
- **Optional Cargo Features**: SFTP v3 (`sftp`), local & remote TCP/Unix port forwarding (`forward`, `unix-forward`), `ssh_config` & multi-hop `ProxyJump` (`config`), OpenSSH certificates (`cert`), password / interactive / GSSAPI auth, SSH Agent & Windows Pageant, RSA/ECDSA, PKCS#8 & PuTTY PPK keys, lifecycle observer (`observe`), and `wasm32-wasip1` client (`wasm-client`).

See the [Usage Guide](docs/guide.md), [Examples](examples), and [Security Policy](SECURITY.md).

---

## 中文更新记录

[English](#changelog)

### [0.1.0](https://github.com/HuChengSheng/rfssh/releases/tag/v0.1.0) · 2026-12-28

**rfssh** 首个正式发布版本（MIT 许可证，要求 Rust 1.91+）。

- **可嵌入客户端与服务端**：基于 Tokio 提供高层 `Client` 与 `Server` 构建器，支持 TCP 及自定义异步流。
- **现代默认安全策略**：全库禁用 `unsafe`，登录前强制核验主机身份（`HostTrust`），默认采用 Ed25519、AEAD 加密、后量子混合密钥交换（`mlkem768x25519-sha256`）与 `StrictKex::Modern`。
- **会话与操作诊断**：支持远程命令执行（`exec`）、交互式伪终端（`terminal`）、多通道复用、有界输出捕获，以及保留部分输出的 `Command::report()` 与 `*_detailed` 结构化错误诊断。
- **多级资源限制**：提供单连接 `Limits`、服务端全局 `Capacity` 与可选的单 IP 接入限流（`SourceLimits`）。
- **模块化 Cargo 特性**：按需启用 SFTP v3（`sftp`）、TCP / Unix 端口转发（`forward`、`unix-forward`）、`ssh_config` 与多跳跳板机（`config`）、OpenSSH 证书（`cert`）、密码/交互式/GSSAPI 认证、SSH Agent 与 Windows Pageant、RSA/ECDSA、PKCS#8 与 PuTTY PPK 私钥、生命周期事件订阅（`observe`）及 `wasm32-wasip1` 客户端（`wasm-client`）。

详见[中文使用指南](docs/guide_zh.md)、[示例目录](examples)与[安全政策](SECURITY_zh.md)。
