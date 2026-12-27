# rfssh · Rust Fast SSH

[![crates.io](https://img.shields.io/crates/v/rfssh.svg)](https://crates.io/crates/rfssh)
[![docs.rs](https://docs.rs/rfssh/badge.svg)](https://docs.rs/rfssh)
[![rfssh 检查](https://github.com/HuChengSheng/rfssh/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/HuChengSheng/rfssh/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[English](README.md) · [发布说明 v0.1.0](https://github.com/HuChengSheng/rfssh/releases/tag/v0.1.0) · [API 文档](https://docs.rs/rfssh) · [使用指南](docs/guide_zh.md) · [Cargo 特性](docs/guide_zh.md#cargo-特性配置) · [示例](examples) · [Wiki](https://github.com/HuChengSheng/rfssh/wiki) · [更新日志](CHANGELOG.md)

**rfssh** 是一个基于 **Rust** 和 **Tokio** 的轻量、可嵌入 SSH-2 客户端与服务端库。
支持在普通 TCP 连接或任意异步流之上执行远程命令、构建内嵌 SSH 服务端、打开交互式终端（PTY）、通过 SFTP 传输文件，以及进行 TCP / Unix 端口转发。

## 核心特点

- **简单易用**：只需十几行代码即可构建并启动 SSH 客户端或服务端。
- **默认安全**：全库禁用 `unsafe`（`#![forbid(unsafe_code)]`），登录前强制核验主机密钥，默认启用 AEAD 加密、Ed25519 签名与后量子混合密钥交换（`mlkem768x25519-sha256`）。
- **显式可控**：不会在后台隐式调用系统 `/bin/sh` 或擅自开放端口；允许执行哪些命令、读写哪些文件、转发到哪些目标，完全由宿主应用决定。
- **资源有界**：内置握手与请求超时、通道窗口流控、单连接与服务端全局内存预算，以及可选的单 IP 接入限流（`SourceLimits`）。
- **按需裁剪**：通过 Cargo Feature 按需启用 SFTP、端口转发、SSH Agent / Windows Pageant、OpenSSH 证书、密码/交互式/GSSAPI 认证、`ssh_config` 跳板机（`ProxyJump`）或 `wasm32-wasip1` 客户端。

---

## 安装

需要 **Rust 1.91+**（Edition 2024）和 **Tokio**。可直接通过 Cargo 添加：

```console
cargo add rfssh
```

或在应用的 `Cargo.toml` 中配置：

```toml
[dependencies]
rfssh = "0.1.0"
tokio = { version = "1", features = ["full"] }
```

如需启用 SFTP 文件传输和 TCP 端口转发，开启对应特性即可：

```toml
[dependencies]
rfssh = { version = "0.1.0", features = ["sftp", "forward"] }
tokio = { version = "1", features = ["full"] }
```

---

## 快速上手

### 1. 一键运行内置示例

每个示例都会在内存中生成临时密钥对，无需配置本机 `sshd` 或个人私钥即可直接运行：

```console
git clone https://github.com/HuChengSheng/rfssh.git
cd rfssh
cargo run --locked --example embedded
cargo run --locked --example tcp
cargo run --locked --example terminal
cargo run --locked --features sftp --example sftp
cargo run --locked --features forward --example port_forward
```

| 示例文件 | 演示内容 |
| --- | --- |
| [`examples/embedded.rs`](examples/embedded.rs) | 最小闭环：内存双工流上的客户端与服务端（执行 `status` 输出 `ready`） |
| [`examples/tcp.rs`](examples/tcp.rs) | 真实本地 TCP 监听与客户端连接（`127.0.0.1`） |
| [`examples/terminal.rs`](examples/terminal.rs) | 交互式伪终端（PTY / Shell）会话 |
| [`examples/sftp.rs`](examples/sftp.rs) | SFTP v3 文件上传与下载 |
| [`examples/port_forward.rs`](examples/port_forward.rs) | 通过 SSH 隧道进行本地 TCP 端口转发 |

### 2. 客户端：连接服务器并执行命令

下方的客户端与服务端代码为独立模板，使用时请替换为实际主机名与密钥路径；若想在本机同时跑通配套双端，可直接运行 [`examples/tcp.rs`](examples/tcp.rs)。

```rust,no_run
use rfssh::{Client, HostTrust, Result, identity::KeyPair};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<()> {
    // 1. 加载客户端私钥与受信任的 known_hosts 文件
    let key = KeyPair::read("/path/to/id_ed25519", None)?;
    let trust = HostTrust::known_hosts("/path/to/known_hosts")?;

    // 2. 构建客户端并建立 TCP 连接（自动完成握手、主机核验和登录）
    let client = Client::builder()
        .username("alice")
        .trust(trust)
        .identity(key.client_auth())
        .build()?;
    let conn = client.connect(("example.com", 22)).await?;

    // 3. 执行远程命令（支持超时与输出大小限制）
    let out = conn
        .exec("uname -a")
        .timeout(Duration::from_secs(10))
        .capture_limit(64 * 1024)
        .output()
        .await?;

    println!("退出状态: {:?}", out.status);
    print!("{}", String::from_utf8_lossy(&out.stdout));

    conn.close().await
}
```

> **提示**：除了 `known_hosts`，也可以直接固定服务端公钥 `HostTrust::pinned(public_key)`，或固定 SHA-256 指纹 `HostTrust::fingerprint("SHA256:...")?`。

### 3. 服务端：暴露自定义 SSH 命令服务

`rfssh` 服务端适合直接嵌入到网关、管理端或业务进程中——只需注册允许的服务处理器（如 `exec_service`、`shell_service`、`subsystem`）：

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

## 常用 Cargo 特性速览

默认特性（`client`、`server`、`net`、`known-hosts`、`key-encryption`、`hybrid`）已覆盖常规 Ed25519 + TCP 客户端与服务端场景。

| 特性名 | 默认开启 | 功能说明 |
| --- | :---: | --- |
| `client` / `server` / `net` | 是 | 高层 SSH 客户端、服务端构建器与 Tokio TCP 网络支持 |
| `known-hosts` / `key-encryption` | 是 | OpenSSH `known_hosts` 主机核验与带口令私钥加解密 |
| `hybrid` | 是 | 后量子混合密钥交换（`mlkem768x25519-sha256`） |
| `sftp` | 否 | SFTP v3 客户端（`sftp::Client`）与服务端适配（`sftp::serve`） |
| `forward` / `unix-forward` | 否 | 本地与远程 TCP / Unix 域套接字端口转发 |
| `password` / `interactive` | 否 | 密码认证与键盘交互式（`keyboard-interactive`）认证 |
| `cert` | 否 | OpenSSH 用户证书与主机证书校验 |
| `rsa` / `ecdsa` | 否 | RSA-SHA2 与 NIST P-256/384/521 签名（还需在 `Policy` 中显式开启） |
| `key-formats` / `ppk` | 否 | PKCS#8 PEM 与 PuTTY `.ppk` v3 私钥格式导入 |
| `agent` / `pageant` | 否 | SSH Agent（含 `agent-server`、`agent-admin`、`agent-forward`）与 Windows Pageant |
| `config` | 否 | `ssh_config` 子集解析与多跳跳板机（`ProxyJump` / `JumpDialer`） |
| `gssapi-client` / `x11` / `observe` | 否 | 外部 GSSAPI 客户端 / 单次 X11 授权 / 连接生命周期事件订阅 |
| `wasm-client` | 否 | `wasm32-wasip1` 目标下的客户端支持（由宿主传入异步流） |

按业务场景裁剪依赖或使用 `default-features = false` 的示例，请查看 [Cargo 特性配置指南](docs/guide_zh.md#cargo-特性配置)与 [`Cargo.toml`](Cargo.toml)。

---

## 文档导航

- **[API 参考文档 (docs.rs)](https://docs.rs/rfssh)**：完整的公开类型、模块与特性签名文档。
- **[使用指南与常见写法](docs/guide_zh.md)**：密钥与主机信任、多种登录方式、PTY 终端、SFTP、端口转发、跳板机与特性裁剪示例。
- **[架构与安全策略](docs/design_zh.md)**：`Connection` 与 `Driver` 模型、`StrictKex` 严格密钥交换模式、单 IP 接入限流与宿主安全边界。
- **[错误处理与操作诊断](docs/diagnostics_zh.md)**：`*_detailed` 详细错误、`Command::report()` 保留中断前部分输出与重试安全性判断。
- **[超时、并发与资源限制](docs/resources_zh.md)**：单连接 `Limits`、全局 `Capacity` 与单 IP `SourceLimits` 配置说明。
- **[GitHub Wiki](https://github.com/HuChengSheng/rfssh/wiki)** · **[更新日志](CHANGELOG.md)**：在线速查手册、常见问答（FAQ）与版本发布记录。
- **[参与贡献](CONTRIBUTING_zh.md)** · **[社区行为准则](CODE_OF_CONDUCT.md#社区行为准则)** · **[安全政策](SECURITY_zh.md)**：本地校验命令、社区规范与私密漏洞报告入口。

## 开源许可

`rfssh` 采用 [MIT 许可证](LICENSE)。第三方依赖遵循各自的许可证。
