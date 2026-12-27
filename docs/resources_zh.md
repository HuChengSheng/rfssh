# 超时、并发与资源限制

[English](resources.md) · [使用指南](guide_zh.md) · [架构与安全策略](design_zh.md) · [错误处理与诊断](diagnostics_zh.md)

为了防止慢速读取端、海量并发通道或无界排队拖垮进程内存，`rfssh` 通过三个直观的配置结构体管理资源：

1. **`Limits`**：单条连接内的通道数、流控窗口、内存上限与超时时间。
2. **`Capacity`**：整个服务端（或跨多个监听器）的全局并发连接、握手与内存总额度。
3. **`SourceLimits`**：可选的单 IP 登录并发与接入速率限制。

---

## 1. 单连接限制（`Limits`）

可在 `Client::builder()` 或 `Server::builder()` 上调用 `.limits(...)` 传入自定义配置，或直接使用网关预设 `Limits::gateway()`。

| 字段 | `Limits::default()` | `Limits::gateway()` | 作用说明 |
| --- | --- | --- | --- |
| `max_channels` | `64` | `128` | 单条连接允许同时打开的最大通道数 |
| `max_opening` | `16` | `16` | 同时处于“正在打开确认中”的最大通道数 |
| `window` | `512 KiB` | `256 KiB` | 单通道初始 SSH 接收窗口大小 |
| `max_packet` | `32 KiB` | `32 KiB` | 单个 SSH 数据包最大负载（上限 `32768`） |
| `receive_budget` | `16 MiB` | `32 MiB` | 单连接所有通道共享的接收窗口总额度池 |
| `write_budget` | `8 MiB` | `8 MiB` | 单连接允许排队的待发送总字节数 |
| `memory_limit` | `512 MiB` | `512 MiB` | 单连接协议队列与通道缓冲的保守内存账本上限 |
| `handshake` | `15s` | `10s` | 建连、密钥交换与登录认证的总超时时间 |
| `request` | `10s` | `10s` | 开通道、服务请求与重新换钥（rekey）的超时时间 |
| `close` | `5s` | `5s` | 关闭通道或断开连接时等待对端确认的超时时间 |
| `idle` | `None` | `Some(120s)` | 空闲无流量自动断开时间 |
| `keepalive` / `missed` | `None` / `3` | `Some(30s)` / `3` | 自动发送心跳探测的间隔与允许连续丢失的次数 |

---

## 2. 服务端全局配额（`Capacity`）

未显式指定时，`Server` 默认使用 `Capacity::new(256, 32, 2048)?`（最多 **256** 条活动连接、**32** 个并发握手、**2048** 个总通道，以及 **1 GiB** 全局协议队列内存账本上限）。

你可以自定义 `Capacity`，也可克隆同一个 `Capacity` 在多个 `Server` 监听器之间共享配额池：

```rust,no_run
use rfssh::{Capacity, Result};

fn build_pool() -> Result<Capacity> {
    Capacity::new(500, 64, 4096)?
        .with_channel_bytes(256 * 1024 * 1024)?
        .with_memory_limit(512 * 1024 * 1024)
}
```

运行期可随时通过 `conn.snapshot().reserved_memory`、`capacity.reserved_memory()` 和 `capacity.available()` 观测当前额度占用。

> **说明**：`reserved_memory` 是针对库内部队列、接收缓冲和控制帧的**保守预留账本**（记账时并不会提前在堆上分配这些内存）。业务代码从通道读出数据后自行缓存的内容、文件或日志，需由应用单独控制预算。

---

## 3. 单 IP 接入限流（`SourceLimits`）

公网服务端可通过 `Server::builder().source_limits(SourceLimits::default())` 开启按来源 IP 限流：

- **单 IP 并发登录数**：默认最多同时进行 `4` 个未完成认证的握手（登录成功或失败后立即归还握手名额）。
- **单 IP 接入速率令牌桶**：默认初始突发容量 `10`，每秒恢复 `10` 个令牌。
- **有界来源表**：最多跟踪 `4,096` 个 IP 记录（IPv4 映射的 IPv6 地址会自动归一为 IPv4；过期空闲记录按需惰性回收，不会为每个 IP 启动后台定时器）。
- **认证失败冷却（`auth_penalty`）**：默认关闭（`None`）；设为 `Some(Duration::from_secs(5))` 后，当登录以认证失败结束时会对该 IP 施加短暂冷却期。

---

## 运行时支持范围

`rfssh` 的公开嵌入接口专为 **Tokio** 异步运行时构建（内部线协议与多路复用状态机本身与运行时解耦），暂不支持其他异步运行时或 `no_std` 环境。
