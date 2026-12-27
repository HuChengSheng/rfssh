# 核心架构与安全策略

[English](design.md) · [使用指南](guide_zh.md) · [错误处理与诊断](diagnostics_zh.md) · [超时与资源限制](resources_zh.md)

本文用简明的方式说明 `rfssh` 的连接驱动模型与默认安全策略。

---

## 1. 连接模型（`Connection`、`Handle` 与 `Driver`）

- **自动托管模式（`connect`、`connect_stream`、`accept`、`serve_stream`）**：
  登录成功后，`rfssh` 自动在 Tokio 后台启动协议驱动任务（`Driver`），向调用方返回 `Connection`（或持续运行服务端已注册的业务处理器）。
- **跨任务共享句柄（`Handle`）**：
  调用 `conn.handle()` 可克隆轻量级句柄，在多个异步任务间并发执行命令、打开新通道或发送心跳，无需给整个连接加锁。
- **调用方自管模式（`attach`）**：
  `Client::attach` 与 `Server::attach` 返回未后台化的 `(Connection, Driver)`，方便宿主放入自己的任务监督树中轮询。一旦丢弃 `Driver`，底层传输流会立即终止。

### 优雅关闭与取消安全性

- **半关闭与全关闭**：`channel.shutdown().await` 仅向写方向发送 `EOF`，仍可继续读取对端输出；`channel.close().await` 则在超时时间内等待双方完成 `CLOSE` 确认。
- **连接排空（Drain）**：服务停机前先停止提交新请求，再调用 `conn.drain(deadline).await` 等待队列中的数据刷出并收尾活跃通道。
- **Future 取消安全**：中途取消（drop）正在等待打开通道或请求的 Future 不会弄乱协议状态——若对端回复迟到，底层驱动会自动补发关闭并回收编号，不会串台到下一次调用。

---

## 安全策略

### 1. 默认加密与签名算法

`Policy::modern()`（默认策略）仅启用现代算法：
- **密钥交换（KEX）**：默认优先使用后量子混合交换 `mlkem768x25519-sha256`（默认开启 `hybrid` 特性），并兼容回退到 `curve25519-sha256`。若需禁止传统算法回退，可使用 `Policy::require_hybrid()?`。
- **对称加密**：仅使用 AEAD 算法（`chacha20-poly1305@openssh.com`、`aes256-gcm@openssh.com`、`aes128-gcm@openssh.com`）。
- **数字签名**：默认仅启用 `ssh-ed25519`。即使编译时开启了 `rsa` 或 `ecdsa` Cargo 特性，连接上也必须通过 `Policy::modern().with_rsa(true)` 或 `.with_ecdsa(true)` 显式放行（永久禁用不安全的 RSA SHA-1）。
- **传输压缩**：双向固定为 `none`（无压缩），避免传输层压缩侧信道与解压放大风险；支持 `none` 的客户端（如默认 OpenSSH）均可正常连接。

### 2. 严格密钥交换（`StrictKex`）

客户端与服务端均默认声明严格密钥交换扩展（防御 Terrapin 前缀截断攻击）：

| `StrictKex` 模式 | 对端支持严格交换 | 对端不支持严格交换 |
| --- | --- | --- |
| `Modern` *（默认）* | 启用 | **仅当**双向均协商为 AES-GCM 时放行；若任一方向选中 ChaCha20-Poly1305 则拒绝 |
| `Strict` | 启用 | 直接拒绝连接 |
| `Compatible` | 启用 | 允许已配置的算法继续连接（仅在必须兼容老旧对端时按需开启） |

如果双端均由你控制（例如自建网关与节点），建议双端统一强制 `Strict`：

```rust
use rfssh::{Policy, StrictKex};

let policy = Policy::modern().strict_kex(StrictKex::Strict);
```

### 3. 登录防爆破与单 IP 接入限流（`SourceLimits`）

- **认证次数与耗时下限**：默认单连接最多允许 6 次失败尝试，普通拒绝路径保持至少 200 ms 的处理耗时目标；绝不允许匿名 `none` 登录。
- **按来源 IP 限流**：面向公网或多租户的服务端可开启 `SourceLimits`：

```rust
use rfssh::{Server, SourceLimits};
use std::time::Duration;

let builder = Server::builder().source_limits(SourceLimits {
    auth_penalty: Some(Duration::from_secs(5)),
    ..SourceLimits::default()
});
```

使用内置 `Server::listen` 或 `Server::serve` 时会自动从 TCP Socket 获取客户端 IP；若传入自定义流，需通过 `server.for_source(peer_ip).serve_stream(stream).await` 显式绑定可信来源 IP。

---

## 宿主应用职责

`rfssh` 负责 SSH 协议栈、加密验签与配额隔离，宿主应用负责业务授权边界：

- **不自动执行系统 Shell**：收到的 `exec` 命令字节属于不可信外部输入，请按白名单路由或安全传参，切勿直接拼接到系统 Shell。
- **不自动运行 `ProxyCommand`**：`rfssh::config` 仅把 `ProxyCommand` 解析为纯数据字段，不会自行启动外部子进程。
- **显式授权文件与转发**：只有你显式注册并批准的 SFTP 路径或转发目标才会被放行。
