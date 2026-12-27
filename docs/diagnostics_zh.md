# 错误处理与操作诊断

[English](diagnostics.md) · [使用指南](guide_zh.md) · [架构与安全策略](design_zh.md) · [超时与资源限制](resources_zh.md)

日常调用时，`rfssh` 的常规方法返回 `rfssh::Result<T>`（即 `Result<T, rfssh::Error>`）。
如果你需要精确区分**失败发生在哪一阶段**、**能否安全自动重试**，或者想在**超时/断线时保留已收到的部分输出**，请使用带 `_detailed` 后缀的方法或 `Command::report()`。

---

## 1. 常规接口与详细诊断接口对照

| 操作范围 | 常规接口（返回 `Error`） | 详细诊断接口（返回 `Failure`） |
| --- | --- | --- |
| 客户端登录 | `connect`、`connect_stream`、`attach` | `connect_detailed`、`connect_stream_detailed`、`attach_detailed` |
| 服务端登录 | `accept`、`attach` | `accept_detailed`、`attach_detailed` |
| 连接与句柄 | `open`、`global`、`rekey`、`close` | `open_detailed`、`global_detailed`、`rekey_detailed`、`close_detailed` |
| 通道请求 | `request` | `request_detailed` |
| 命令执行 | `start`、`output` | `start_detailed`、`output_detailed` |

在业务代码中请通过 `failure.kind()`、`failure.stage` 和 `failure.submission` 等结构化字段进行分支处理，不要靠解析错误字符串文本来判断原因。

---

## 2. 保留部分输出与判断能否重试（`Command::report`）

`Command::report().await` 直接返回 `CommandReport`，即使发生超时或断线也能读取报告。调用 `into_result()` 会消费报告，建议先检查 `report.error`、`report.submission` 和 `report.output`。

`capture_limit` 限制 stdout 和 stderr 合计保留的字节数，默认 1 MiB。通过 `report.output.truncated` 判断输出是否被截断。`stdout_bytes` 和 `stderr_bytes` 统计实际收到的字节数，包含超出上限的部分。

```rust,no_run
use rfssh::{Connection, Failure, Output, Submission};
use std::time::Duration;

async fn run_safely(conn: &Connection) -> Result<Output, Failure> {
    let report = conn
        .exec("deploy-step")
        .timeout(Duration::from_secs(10))
        .report()
        .await;

    if report.error.is_some() {
        eprintln!(
            "失败阶段={:?}, 提交状态={:?}, 已收到 stdout={} 字节",
            report.stage, report.submission, report.output.stdout_bytes
        );
        if report.submission == Submission::NotSubmitted {
            // 命令尚未发往对端（例如开通道前就失败了），换新连接重试是安全的
        }
    }

    report.into_result()
}
```

### `Submission`（请求提交状态）速查表

| 状态值 | 含义 | 非幂等操作能否盲目自动重试？ |
| --- | --- | :---: |
| `NotSubmitted` | 请求根本没发给对端（例如本地配额已满或打开通道失败） | **可以** |
| `Rejected` | 对端明确拒绝了该请求（未执行） | **可以**（排查拒绝原因后） |
| `Unconfirmed` | 请求已交由传输层发送，但收到确认前断线或超时 | **不可以**（对端可能已开始执行） |
| `Accepted` | 对端已受理请求，仍需检查 `report.error` 和 `report.output.status` 判断命令是否完成 | **不可以** |

> **注意**：远端命令返回非零退出码（例如 `ExitStatus::Code(1)`）属于**正常完成的命令结果**，不会返回 `Error`；请通过 `output.status` 判断远端程序的返回码。

---

## 3. 连接状态快照与断开原因监控

- **`conn.snapshot()`**：即时读取当前连接的活跃通道数、排队字节数、保留内存账本、换钥轮次（`key_epoch`）以及已知终止原因（`Termination`）。
- **`conn.subscribe()`**：获取 `tokio::sync::watch::Receiver<Snapshot>`，可在不阻塞传输驱动的前提下监听连接最终断开原因。

更多覆盖超时、登录被拒与命令中断的实际断言示例见 [`tests/diagnostic.rs`](../tests/diagnostic.rs)。
