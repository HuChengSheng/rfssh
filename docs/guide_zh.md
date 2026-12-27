# rfssh 使用指南与常见场景

[English](guide.md) · [README](../README_zh.md) · [架构与安全策略](design_zh.md) · [错误处理与诊断](diagnostics_zh.md) · [超时与资源限制](resources_zh.md)

建议先阅读 [安装说明](../README_zh.md#安装)，再参考下方常见场景代码，或直接跳至 [Cargo 特性配置](#cargo-特性配置)。

---

## 1. 密钥加载与服务端身份校验

客户端连接前必须显式配置两项内容：
1. **主机信任策略（`HostTrust`）**：确认连接的服务器身份可信。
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

> **提示**：`rfssh` 永远不会自动信任陌生主机或静默覆盖已变更的主机公钥。若服务端轮换了主机密钥，请先人工核实再更新本地配置。

---

## 2. 多种身份认证方式

### 公钥认证（默认支持）

- **客户端**：`.identity(user_key.client_auth())`
- **服务端**：`.public_key_auth(user_pub.authorize("alice"))`

同一个服务端可以同时授权多个用户或多把公钥：

```rust,no_run
use rfssh::{ServerAuth, identity::PublicIdentity};

fn users(k1: PublicIdentity, k2: PublicIdentity) -> ServerAuth {
    ServerAuth::authorized("alice", k1).authorize("bob", k2)
}
```

### 密码认证（需开启 `features = ["password"]`）

- **客户端**：`.identity(ClientAuth::password(secret))`（运行时传入密码）。
- **服务端**：`.authentication(ServerAuth::password_fn(verify))`（账号不存在与密码错误均应返回 `false`；异步查库可实现 `auth::PasswordVerifier`）。

### 多凭据回退与双因素认证（MFA）

- **客户端备选密钥**：`key1.client_auth().or_else(key2.client_auth())`
- **客户端双因素（公钥 + 密码，需开启 `password`）**：`key.client_auth().then(ClientAuth::password(secret))`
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

在已登录的 `Connection` 上打开 `"sftp"` 子系统通道并交给 `rfssh::sftp::Client`。下方代码使用 `sftp::SingleFile` 暴露的固定虚拟文件名 `"file"`；连接其他 SFTP 服务端时请替换为已获授权的路径。

```rust,no_run
use rfssh::{Connection, sftp};

async fn transfer(conn: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    let mut channel = conn.subsystem("sftp").await?;
    let mut sftp = sftp::Client::connect(&mut channel).await?;

    // 从任意 AsyncRead 上传文件（覆盖同名目标）
    sftp.upload("file", &b"hello from rfssh\n"[..]).await?;

    // 下载到任意 AsyncWrite（如 Vec<u8> 或 tokio::fs::File）
    let mut buf = Vec::new();
    sftp.download("file", &mut buf).await?;

    sftp.close().await?;
    channel.close().await?;
    Ok(())
}
```

服务端通过 `.subsystem("sftp", |session, mut ch| async move { ... })` 注册处理器，并调用 `sftp::serve(&mut ch, handler).await`（可使用 `sftp::SingleFile` 或自定义 `sftp::Handler`）。完整示例见 [`examples/sftp.rs`](../examples/sftp.rs)。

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

**默认构建**包含 6 个特性（`client`、`server`、`net`、`known-hosts`、`key-encryption`、`hybrid`），开箱支持 TCP 双端连接、`known_hosts` 主机核验、加密私钥读取、命令执行、PTY 终端与后量子混合密钥交换（`mlkem768x25519-sha256`）。

### 按场景开启特性

在应用的 `Cargo.toml` 中按需添加特性（例如 `rfssh = { version = "0.1.0", features = ["sftp", "forward"] }`）：

| 使用场景 | `features = [...]` | 核心接口与说明 |
| --- | --- | --- |
| SFTP v3 文件传输 | `["sftp"]` | `sftp::Client` 与 `sftp::serve`（见 [`examples/sftp.rs`](../examples/sftp.rs)） |
| TCP 本地/远程转发 | `["forward"]` | `forward_local_tcp`、`direct_tcpip`、`remote_tcpip`、`ForwardTable`（见 [`examples/port_forward.rs`](../examples/port_forward.rs)） |
| Unix 域套接字转发 | `["unix-forward"]` | 自动包含 `forward` 与 `net`（本地套接字绑定限 Unix 平台） |
| 解析 `ssh_config` | `["config"]` | `config::Config::parse` 解析受支持的 OpenSSH 配置指令 |
| 多跳跳板机（`ProxyJump`） | `["config", "forward"]` | `hops::JumpDialer` 为每一跳配置独立凭据与主机信任 |
| 密码 / 键盘交互认证 | `["password"]` / `["interactive"]` | `ClientAuth::password` / `interactive` 与 `ServerAuth` 校验器 |
| OpenSSH 用户/主机证书 | `["cert"]` | `OpenSshCertificate`、`HostTrust::authority`、`trust_user_ca` |
| RSA-SHA2 / ECDSA 签名 | `["rsa"]` / `["ecdsa"]` | 同时需在 `Policy` 上开启 `.with_rsa(true)` 或 `.with_ecdsa(true)` |
| PKCS#8 PEM / PuTTY 私钥 | `["key-formats"]` / `["ppk"]` | `KeyPair::read` 读取（`key-formats` 支持 `to_pkcs8` 导出） |
| SSH Agent / Pageant | `["agent"]` / `["pageant"]` | `agent::Client`（另可选 `agent-server`、`agent-admin`、`agent-forward`） |
| GSSAPI / X11 / 事件监控 | `["gssapi-client"]` / `["x11"]` / `["observe"]` | `ClientAuth::gssapi` / `x11::issue` / `observe::Observer` |

### 最小化裁剪与 WASI 构建（`default-features = false`）

只需单一角色或跨平台目标时，可关闭默认特性再显式组合：

```toml
# 仅构建支持 TCP 端口转发的服务端
rfssh = { version = "0.1.0", default-features = false, features = ["server", "net", "forward"] }
```

- 需要加载加密私钥时加上 `"key-encryption"`，需要后量子混合交换时加上 `"hybrid"`。
- 最小多跳跳板客户端组合：`features = ["client", "net", "known-hosts", "config", "forward"]`。
- `wasm32-wasip1` 客户端（由宿主向 `connect_stream` 提供异步流）：`default-features = false, features = ["wasm-client"]`（Tokio 对应精简为 `features = ["rt", "time", "io-util", "macros"]`）。

可在应用目录执行 `cargo tree -e features -i rfssh` 检查最终启用的特性，完整依赖映射见 [`Cargo.toml`](../Cargo.toml)。
