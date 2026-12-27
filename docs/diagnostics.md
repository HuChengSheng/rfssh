# Error Handling & Diagnostics

[简体中文](diagnostics_zh.md) · [Usage Guide](guide.md) · [Architecture & Security](design.md) · [Limits & Quotas](resources.md)

Standard `rfssh` methods return `rfssh::Result<T>` (`Result<T, rfssh::Error>`).
When you need to know **where** an operation failed and **whether it is safe to retry**, use the `*_detailed` methods or `Command::report()`.

---

## 1. Standard vs. Detailed Entry Points

The following `*_detailed` methods return `Result<T, rfssh::Failure>`.

| Scope | Standard (`Error`) | Detailed (`Failure`) |
| --- | --- | --- |
| Client login | `connect`, `connect_stream`, `attach` | `connect_detailed`, `connect_stream_detailed`, `attach_detailed` |
| Server login | `accept`, `attach` | `accept_detailed`, `attach_detailed` |
| Connection / Handle | `open`, `global`, `rekey`, `close` | `open_detailed`, `global_detailed`, `rekey_detailed`, `close_detailed` |
| Channel | `request` | `request_detailed` |
| Command | `start`, `output` | `start_detailed`, `output_detailed` |

Always match structured fields (`failure.kind()`, `failure.stage`, `failure.submission`) rather than matching formatted error strings.

---

## 2. Keeping Partial Output & Checking Retry Safety (`Command::report`)

`Command::report().await` returns a `CommandReport` even when a timeout or disconnect interrupts the command. Inspect `report.error`, `report.submission` and `report.output` before consuming it with `into_result()`.

`capture_limit` caps the combined bytes retained from stdout and stderr, with a default of 1 MiB. Check `report.output.truncated` for omitted data. The `stdout_bytes` and `stderr_bytes` counters include bytes received beyond the limit.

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
            "failed at stage={:?}, submission={:?}, partial_stdout={} bytes",
            report.stage, report.submission, report.output.stdout_bytes
        );
        if report.submission == Submission::NotSubmitted {
            // Safe to retry on a fresh connection: the peer never received the command
        }
    }

    report.into_result()
}
```

### Understanding `Submission`

| `Submission` | What happened | Safe to auto-retry non-idempotent commands? |
| --- | --- | :---: |
| `NotSubmitted` | Failed locally (e.g. channel open failed or quota full) before sending the request | **Yes** |
| `Rejected` | The peer explicitly refused the request | **Yes** (after fixing reason) |
| `Unconfirmed` | Sent to the transport, but disconnected/timed out before confirmation | **No** — peer may have executed it |
| `Accepted` | The peer acknowledged the request. Completion is still uncertain until you check `report.error` and `report.output.status`. | **No** |

> **Note:** A non-zero remote exit code (e.g., `ExitStatus::Code(1)`) is a **successful SSH protocol exchange**, not an `rfssh::Error`. Check `output.status` for the remote command's exit code.

---

## 3. Observing Connection State & Disconnect Reasons

- **`conn.snapshot()`** returns a point-in-time `Snapshot` (active channels, queued bytes, reserved memory, key epoch, and any known `Termination`).
- **`conn.subscribe()`** returns a `tokio::sync::watch::Receiver<Snapshot>` so monitoring tasks can await final connection termination without adding backpressure.

See [`tests/diagnostic.rs`](../tests/diagnostic.rs) for runnable tests covering timeouts, rejected logins, and interrupted commands.
