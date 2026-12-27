# Contributing to rfssh

[简体中文](CONTRIBUTING_zh.md) · [Security Policy](SECURITY.md)

Questions, bug reports and pull requests are welcome in English or Chinese. Please follow the [code of conduct](CODE_OF_CONDUCT.md).

## Before Opening a Pull Request

- **Discuss major changes first**: [Open an issue](https://github.com/HuChengSheng/rfssh/issues/new/choose) before changing wire behavior, default security policies, or public APIs.
- **Describe impact clearly**: In your PR, note what behavior changed, any compatibility implications, and what happens when a caller cancels or times out an operation.
- **Report vulnerabilities privately**: Never open a public issue for security bugs—follow [SECURITY.md](SECURITY.md).

## Local Checks

Run these commands from the repository root (`rfssh/`) before submitting:

```console
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo test --locked --all-features
cargo doc --locked --all-features --no-deps
```

Keep English and Chinese documentation (`README*.md`, `docs/*.md`) and [`examples/`](examples) in sync when public APIs change.

## Testing & Review Guidelines

- **Add focused tests**: Put unit tests next to the implementation and public API tests in [`tests/`](tests).
- **Stay isolated**: Always use ephemeral generated keys, synthetic data, and local streams/loopback ports. Never connect tests to real servers or include real credentials in logs.
- **Benchmarking**: If a PR claims a performance improvement, specify hardware, workload, auth method, and negotiated cipher/KEX across repeated paired runs.
- **Code review**: All changes require review; changes touching authentication, cryptography, or host trust require a second reviewer.
