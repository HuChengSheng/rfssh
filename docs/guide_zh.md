# rfssh 使用指南与常见场景

[English](guide.md) · [README](../README_zh.md) · [架构与安全策略](design_zh.md) · [错误处理与诊断](diagnostics_zh.md) · [超时与资源限制](resources_zh.md)

从[安装 rfssh](../README_zh.md#安装)开始。要添加 SFTP、密码登录或跳板机等功能，可直接查看 [Cargo 特性配置](#cargo-特性配置)。

---

## 1. 密钥加载与服务端身份校验

客户端连接前必须显式配置两项内容：
1. **主机信任策略（`HostTrust`）**：如何确认连接的服务器不是中间人伪造的。
2. **客户端凭据（`ClientAuth`）**：客户端用什么身份登录服务器。

```rust,no_run
use rfssh::{HostTrust, Result, identity::{KeyPair, PublicIdentity}};

fn load_identities() -> Result<()> {
    // 生成临时 Ed25519 密钥（测试用），或从磁盘读取私钥
    let ephemeral = KeyPair::generate_ed25519()?;
    let from_disk = KeyPair::read("/path/to/id_ed25519", None)?;
    let encrypted = KeyPair::read("/path/to/encrypted_key", Some(b"passphrase"))?;

    // 三种常见的主机信任方式：
    let by_known_hosts = HostTrust::known_hosts("/path/to/known_hosts")?;
    let by_fingerprint = HostTrust::fingerprint("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")?;
    let by_pinned_key = PublicIdentity::read("/path/to/server_host_key.pub")?.host_trust();

    let _ = (ephemeral, from_disk, encrypted, by_known_hosts, by_fingerprint, by_pinned_key);
    Ok(())
}
```

> **提示**：`rfssh` 永远不会自动信任陌生主机或悄悄覆盖已变更的主机公钥。若服务端更换了主机密钥，请先人工核实再更新本地配置。

---

## 2. 多种身份认证方式

### 公钥认证（默认支持）

- **客户端**：`.identity(user_key.client_auth())`
- **服务端**：`.public_key_auth(user_pub.authorize("alice"))`

同一个服务端可以同时授权多个用户或多把公钥。

```rust,no_run
use rfssh::{ServerAuth, identity::PublicIdentity};

fn users(k1: PublicIdentity, k2: PublicIdentity) -> ServerAuth {
    ServerAuth::authorized("alice", k1).authorize("bob", k2)
}
```

### 密码认证（需开启 `features = ["password"]`）

客户端通过 `.identity(ClientAuth::password(secret))` 传入运行时读取的密码。服务端使用 `.authentication(ServerAuth::password_fn(verify))` 注册校验函数，账号不存在与密码错误均应返回 `false`。需要异步查库时可实现 `auth::PasswordVerifier`。

### 多凭据回退与双因素认证（MFA）

- **客户端备选密钥**：`key1.client_auth().or_else(key2.client_auth())`
- **客户端双因素（公钥 + 密码）** 需开启 `password`，使用 `key.client_auth().then(ClientAuth::password(secret))`。
- **服务端强制多因素**：在 `ServerAuth` 上同时配置公钥与密码校验后调用 `.require_all()`。

### OpenSSH 证书认证（需开启 `features = ["cert"]`）

- **客户端**：
  - 携带用户证书：`key.client_auth().with_certificate(OpenSshCertificate::read("id_ed25519-cert.pub")?)?`
  - 信任主机 CA：`HostTrust::authority(PublicIdentity::read("host_ca.pub")?)`
- **服务端**：
  - 信任用户 CA：`ServerAuth::default().trust_user_ca("alice", user_ca_pub)`
  - 出示主机证书：`Policy::modern().with_host_certificate(host_cert)`

---

## 3. 执行命令与交互式终端

### 一次性获取命令结果（`output()`）

适合短命令。`capture_limit` 限制保存在内存中的 `stdout + stderr` 总字节数（默认 `1 MiB`），超出时会将 `out.truncated` 置为 `true`。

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

### 流式输出或交互式终端（`start()` / `terminal()`）

需要持续读取日志、向远端写入 `stdin`、调整窗口大小（`resize`）或发送信号（`signal`）时，使用 `exec(...).start()` 或 `conn.terminal(Pty::new(...))` 获取 `Process`：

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
    println!("退出状态: {status:?}");
    Ok(())
}
```

完整可运行代码见 [`examples/terminal.rs`](../examples/terminal.rs)。

---

## 4. SFTP 文件上传与下载（需开启 `features = ["sftp"]`）

在已登录的 `Connection` 上打开 `"sftp"` 子系统通道，并交给 `rfssh::sftp::Client`：

```rust,no_run
use rfssh::{Connection, sftp};

async fn transfer(conn: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    let channel = conn.subsystem("sftp").await?;
    let mut sftp = sftp::Client::connect(channel).await?;

    // 从任意 AsyncRead 上传文件
    sftp.upload("hello.txt", &b"hello from rfssh\n"[..]).await?;

    // 下载到任意 AsyncWrite（如 Vec<u8> 或 tokio::fs::File）
    let mut buf = Vec::new();
    sftp.download("hello.txt", &mut buf).await?;

    sftp.close().await?;
    Ok(())
}
```

服务端只需通过 `.subsystem("sftp", |session, mut ch| async move { ... })` 注册处理器，并调用 `sftp::serve(&mut ch, handler).await`（可使用将单个预打开文件暴露为固定名称 `"file"` 的 `sftp::SingleFile`，或实现自定义 `sftp::Handler`）。完整示例见 [`examples/sftp.rs`](../examples/sftp.rs)。

---

## 5. 端口转发与多跳跳板机

### 本地 TCP 端口转发（需开启 `features = ["forward"]`）

将本地 `TcpListener` 接到的连接通过 SSH 隧道转发至远端目标地址：

```rust,no_run
use rfssh::{Connection, Result};
use tokio::net::TcpListener;

async fn local_forward(conn: &Connection) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:8080").await?;
    // 最多允许 16 条并发连接经 SSH 转发到 127.0.0.1:9000
    conn.forward_local_tcp(listener, "127.0.0.1", 9000, 16).await
}
```

若不想监听本地端口，也可以直接调用 `conn.direct_tcpip(host, port, origin_addr).await?` 打开一条实现 `AsyncRead + AsyncWrite` 的转发 `Channel`。完整示例见 [`examples/port_forward.rs`](../examples/port_forward.rs)。

### `ssh_config` 与多跳跳板机（需开启 `features = ["config", "forward"]`）

使用 `rfssh::config::Config::parse(...)` 解析受控 `ssh_config` 配置，配合 `rfssh::hops::JumpDialer` 即可按每跳独立的主机信任与凭据完成 `ProxyJump` 链式连接。

---

## Cargo 特性配置

**默认可用**的功能包括通过 TCP 建立 SSH 连接、校验主机身份、公钥登录、执行命令和使用交互式终端。默认构建包含六个特性。

- `client`、`server` 和 `net` 提供双端 API 与 Tokio TCP 连接和监听。
- `known-hosts` 和 `key-encryption` 支持 OpenSSH 主机记录与带口令的 OpenSSH 私钥。
- `hybrid` 优先协商 ML-KEM-768/X25519。必须使用混合密钥交换时，将 `Policy::require_hybrid()?` 传给构建器的 `.policy(...)`。

### 给应用添加功能

**下表中的功能 rfssh 均已实现。** 在应用的 `Cargo.toml` 中，把需要的特性写进 `[dependencies]` 下的 `rfssh` 依赖。以下配置在默认功能上增加 SFTP 和 TCP 转发。

```toml
[dependencies]
rfssh = { git = "https://github.com/HuChengSheng/rfssh.git", branch = "main", features = ["sftp", "forward"] }
tokio = { version = "1", features = ["full"] }
```

已有 `rfssh` 依赖时，直接修改原来的 `features` 数组。只需 SFTP 时写 `features = ["sftp"]`，再加密码登录时写 `features = ["sftp", "password"]`。Tokio 的 `full` 只影响 Tokio。可在应用目录运行 `cargo tree -e features -i rfssh` 查看实际启用的特性。

### 按场景选择

下面的写法均保留默认特性。Cargo 决定编译哪些接口，应用仍需指定凭据、注册服务并授予权限。

| 使用场景 | 在 `rfssh` 依赖中添加 | 代码用法与条件 |
|---|---|---|
| SFTP v3 文件传输 | `features = ["sftp"]` | 客户端打开 `sftp` 子系统。服务端注册处理器并限制可访问的文件。见[文件传输示例](../examples/sftp.rs) |
| TCP 本地和远程转发 | `features = ["forward"]` | 显式指定监听地址和允许的目标。见[转发示例](../examples/port_forward.rs) |
| Unix 域套接字转发 | `features = ["unix-forward"]` | 自动包含 `forward` 和 `net`。本机 Unix 套接字适配器限 Unix 平台 |
| 解析 OpenSSH 配置 | `features = ["config"]` | 使用 `config::Config::parse` 解析支持的 `ssh_config` 指令 |
| 通过跳板机连接 | `features = ["config", "forward"]` | 用 `hops::JumpDialer` 处理 `ProxyJump`，为每一跳提供凭据和主机信任策略 |
| 密码登录 | `features = ["password"]` | 客户端提供 `ClientAuth::password`，服务端注册密码校验器 |
| 键盘交互认证 | `features = ["interactive"]` | 客户端用 `ClientAuth::interactive`，服务端用 `ServerAuth::interactive` 处理问答 |
| OpenSSH 用户或主机证书 | `features = ["cert"]` | 配置相应的证书和受信 CA，见第 2 节 |
| RSA-SHA2 签名 | `features = ["rsa"]` | 在构建器上设置 `.policy(Policy::modern().with_rsa(true))` |
| ECDSA 签名 | `features = ["ecdsa"]` | 设置 `.policy(Policy::modern().with_ecdsa(true))`，支持 P-256、P-384、P-521 |
| PKCS#8 私钥 | `features = ["key-formats"]` | 用 `KeyPair::read` 读取 PEM，用 `to_pkcs8` 导出。自动包含 `key-encryption`、`rsa` 和 `ecdsa`。使用 RSA 或 ECDSA 签名时仍需配置策略 |
| PuTTY 私钥 | `features = ["ppk"]` | 使用 `KeyPair::read` 导入 PPK v3，按密钥类型再选择签名特性 |
| 使用本地 SSH Agent 签名 | `features = ["agent"]` | 用 `agent::Client` 连接代理并选择身份，再调用 `.into_auth(identity)?` 获取 SSH 登录凭据 |
| Windows Pageant | `features = ["pageant"]` | 使用 `agent::Client::pageant` 读取 `IdentityAgent` 配置文本 |
| 提供 Agent 服务 | `features = ["agent-server"]` | `agent::Server` 处理宿主提供的本地流 |
| 管理 Agent 密钥 | `features = ["agent-admin"]` | 使用 `agent::Admin`。若自建代理需要接受管理请求，还要启用 `agent-server` 并在可信端点调用 `.with_admin()` |
| 转发 Agent | `features = ["agent-forward"]` | 向 `agent::Client::forward` 提供会话绑定、允许的身份和签名审批回调 |
| GSSAPI 客户端认证 | `features = ["gssapi-client"]` | 向 `ClientAuth::gssapi` 传入外部 `auth::GssProvider` |
| X11 转发授权 | `features = ["x11"]` | 客户端通过 `x11::issue` 创建一次性授权，应用负责对接本地服务 |
| 连接事件与统计 | `features = ["observe"]` | 通过构建器的 `.observe(...)` 传入 `observe::Observer` 并订阅事件 |

### 只编译需要的部分

用 `default-features = false` 关闭这条依赖的默认特性，再明确选择角色和功能。例如，只构建需要 TCP 转发的 SSH 服务端时，可将上方的 `rfssh` 依赖行替换为以下内容。

```toml
rfssh = { git = "https://github.com/HuChengSheng/rfssh.git", branch = "main", default-features = false, features = ["server", "net", "forward"] }
```

这个组合适合由宿主提供密钥的服务端。需要读取带口令的 OpenSSH 私钥时加上 `key-encryption`，需要混合密钥交换时加上 `hybrid`。关闭默认特性后，内置跳板机客户端的完整组合是 `["client", "net", "known-hosts", "config", "forward"]`。

针对 `wasm32-wasip1` 的客户端，使用 `default-features = false, features = ["wasm-client"]`。`wasm-client` 已包含 `client`。由宿主向 `connect_stream` 提供异步流。Tokio 也要按平台选择特性，例如 `["rt", "time", "io-util", "macros"]`。

### 在 rfssh 仓库内运行示例

在克隆的仓库根目录执行以下命令可分别体验文件传输和端口转发。`--features` 只影响本次运行。应用的持久配置写在自己的 `Cargo.toml` 中。

```console
cargo run --locked --features sftp --example sftp
cargo run --locked --features forward --example port_forward
```

完整的特性依赖关系见 [Cargo.toml](../Cargo.toml#L25)。
