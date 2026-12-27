# rfssh · Rust Fast SSH

[发布说明 v0.1.0](https://github.com/HuChengSheng/rfssh/releases/tag/v0.1.0) · [crates.io](https://crates.io/crates/rfssh/0.1.0) · [docs.rs](https://docs.rs/rfssh/0.1.0/rfssh/) · [![rfssh 检查](https://github.com/HuChengSheng/rfssh/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/HuChengSheng/rfssh/actions/workflows/ci.yml) · [Rust 1.91+](Cargo.toml) · [MIT 许可证](LICENSE)

[English](README.md) · [快速上手](#快速上手) · [示例](examples) · [功能配置](docs/guide_zh.md#cargo-特性配置) · [使用指南](docs/guide_zh.md) · [参与贡献](CONTRIBUTING_zh.md) · [安全政策](SECURITY_zh.md)

**rfssh** 是基于 **Rust** 和 **Tokio** 的可嵌入 SSH-2 客户端与服务端库。
0.1.0 默认支持公钥登录、远程命令和伪终端会话。SFTP、TCP 和 Unix 套接字转发可通过 Cargo 特性按需启用。你可以使用 TCP 或自行提供实现 `AsyncRead + AsyncWrite + Send + Unpin + 'static` 的流。

## 核心特点

- 高级客户端 `Client` 在登录前核验主机身份。默认策略采用 AEAD 加密和 Ed25519 签名，优先协商混合密钥交换（`mlkem768x25519-sha256`）。
- 应用负责授权可执行的命令、可访问的文件和转发目标。服务端不会自动启动系统 Shell。
- 支持配置超时、通道窗口、单连接与服务端共享的队列内存预算。可通过 `SourceLimits` 启用单 IP 接入限制。
- rfssh 自身代码禁止使用 `unsafe`。

---

## 安装

使用 **Rust 1.91+**，将以下依赖加入应用的 `Cargo.toml`。提交应用的 `Cargo.lock` 可锁定实际解析出的依赖版本。

```toml
[dependencies]
rfssh = "0.1.0"
tokio = { version = "1", features = ["full"] }
```

同时启用 SFTP 和 TCP 转发时，将上面的 `rfssh` 一行替换为 `rfssh = { version = "0.1.0", features = ["sftp", "forward"] }`。详见[按场景选择特性](docs/guide_zh.md#cargo-特性配置)。

如果仓库索引暂时无法解析该版本，可将 `rfssh` 依赖替换为固定的 Git 标签。

```toml
rfssh = { git = "https://github.com/HuChengSheng/rfssh.git", tag = "v0.1.0" }
```

---

## 快速上手

### 1. 一键运行内置示例

克隆仓库后任选一条示例命令运行。示例会生成临时密钥，无需配置本机 `sshd` 或个人私钥。

```console
git clone --branch v0.1.0 https://github.com/HuChengSheng/rfssh.git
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

### 2. 连接服务器并执行命令

下文的客户端与服务端是两个独立示例。使用前请替换主机名和密钥路径。需要在本机运行配套的客户端与服务端时，请使用 [TCP 示例](examples/tcp.rs)。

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

> **提示**：除了 `known_hosts`，你也可以直接固定服务端公钥 `HostTrust::pinned(public_key)`，或固定 SHA-256 指纹 `HostTrust::fingerprint("SHA256:...")?`。

### 3. 服务端：暴露自定义 SSH 命令服务

`rfssh` 服务端适合直接嵌入到你的网关、管理端或业务进程中——你只需注册允许的服务处理器（如 `exec_service`、`shell_service`、`subsystem`）：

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

## 文档导航

- **[使用指南与常见写法](docs/guide_zh.md)**：密钥与主机信任、密码/证书/Agent 登录、PTY 终端、SFTP、端口转发与跳板机的代码示例。
- **[架构与安全策略](docs/design_zh.md)**：`Connection` 与 `Driver` 模型、`StrictKex` 严格密钥交换模式、单 IP 接入限流与宿主安全边界。
- **[错误处理与操作诊断](docs/diagnostics_zh.md)**：`*_detailed` 详细错误、`Command::report()` 保留中断前的部分输出、以及请求重试安全性判断。
- **[超时、并发与资源限制](docs/resources_zh.md)**：如何配置单连接 `Limits`、全局 `Capacity` 与单 IP `SourceLimits`。
- **[GitHub Wiki](https://github.com/HuChengSheng/rfssh/wiki)**：在线速查手册与常见问答（FAQ）。
- **[参与贡献](CONTRIBUTING_zh.md)** · **[社区行为准则](CODE_OF_CONDUCT.md#社区行为准则)** · **[安全政策](SECURITY_zh.md)**：本地校验命令、社区规范与私密漏洞报告入口。

## 开源许可

rfssh 采用 [MIT 许可证](LICENSE)。第三方依赖遵循各自的许可证。
