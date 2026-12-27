# Limits, Timeouts & Memory Control

[简体中文](resources_zh.md) · [Usage Guide](guide.md) · [Architecture & Security](design.md) · [Error Handling](diagnostics.md)

`rfssh` prevents slow readers, channel floods, and unbounded queues from exhausting memory through three simple configuration structs:

1. **`Limits`** — per-connection channels, flow-control windows, memory cap, and timeouts.
2. **`Capacity`** — server-wide caps across all concurrent connections.
3. **`SourceLimits`** — optional per-IP login rate and concurrency limits.

---

## 1. Per-Connection Limits (`Limits`)

Pass `.limits(Limits { ..Limits::default() })` (or the ready-made `Limits::gateway()` preset) to `Client::builder()` or `Server::builder()`.

| Field | `Limits::default()` | `Limits::gateway()` | Purpose |
| --- | --- | --- | --- |
| `max_channels` | `64` | `128` | Max open channels on one connection |
| `max_opening` | `16` | `16` | Max concurrent in-flight channel open requests |
| `window` | `512 KiB` | `256 KiB` | Initial SSH receive window per channel |
| `max_packet` | `32 KiB` | `32 KiB` | Max SSH data frame size (up to `32768`) |
| `receive_budget` | `16 MiB` | `32 MiB` | Total receive window pool across all channels on one connection |
| `write_budget` | `8 MiB` | `8 MiB` | Total outbound buffered bytes per connection |
| `memory_limit` | `512 MiB` | `512 MiB` | Conservative per-connection retained-queue memory cap |
| `handshake` | `15s` | `10s` | Deadline covering TCP setup, key exchange, and authentication |
| `request` | `10s` | `10s` | Deadline for channel open, service requests, and rekey |
| `close` | `5s` | `5s` | Deadline when awaiting peer close acknowledgement |
| `idle` | `None` | `Some(120s)` | Disconnect automatically after inactivity |
| `keepalive` / `missed` | `None` / `3` | `Some(30s)` / `3` | Periodic keepalive probe interval and max missed replies |

---

## 2. Server-Wide Quotas (`Capacity`)

A `Server` defaults to `Capacity::new(256, 32, 2048)?` (up to **256** active connections, **32** concurrent handshakes, **2048** total channels, and a **1 GiB** shared retained-queue memory cap).

You can customize `Capacity` and share a single `Capacity` clone across multiple `Server` listeners:

```rust,no_run
use rfssh::{Capacity, Result, Server};

fn build_pool() -> Result<Capacity> {
    Capacity::new(500, 64, 4096)?
        .with_channel_bytes(256 * 1024 * 1024)?
        .with_memory_limit(512 * 1024 * 1024)
}
```

Inspect live usage anytime with `conn.snapshot().reserved_memory`, `capacity.reserved_memory()`, and `capacity.available()`.

> **Note:** `reserved_memory` tracks protocol queues, channel buffers, and in-flight control frames inside `rfssh`—without pre-allocating that memory upfront. Your application should separately bound any payloads, files, or logs it stores after reading from a channel.

---

## 3. Per-IP Rate & Login Limits (`SourceLimits`)

Opt in via `Server::builder().source_limits(SourceLimits::default())` on public servers:

- **Concurrent logins per IP**: `4` simultaneous unauthenticated handshakes (released once login completes or fails).
- **Rate bucket per IP**: Burst of `10` connections, refilling at `10` connections/sec.
- **Tracked IP table**: Bounded to `4,096` active/cooldown IP entries (IPv4-mapped IPv6 addresses are normalized to IPv4; expired idle entries are reclaimed lazily without background timers).
- **Auth failure cooldown (`auth_penalty`)**: Off by default (`None`); set `Some(Duration::from_secs(5))` to temporarily cool down an IP after terminal `Error::Authentication` failure.

---

## Runtime Scope

`rfssh`'s high-level embedding API is built specifically for **Tokio** (while keeping core wire and protocol state machines executor-free internally). Alternative async runtimes and `no_std` environments are outside the crate's scope.
