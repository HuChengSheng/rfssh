# Contributing to rfssh

[简体中文](CONTRIBUTING_zh.md) · [Security Policy](SECURITY.md)

Questions, bug reports and pull requests are welcome in English or Chinese. Please follow the [code of conduct](CODE_OF_CONDUCT.md).

## Report a problem or suggest a change

For suspected vulnerabilities, use the [private reporting form](https://github.com/HuChengSheng/rfssh/security/advisories/new) and follow the [security policy](SECURITY.md). Remove credentials, private keys, hostnames and session contents from anything you share.

[Search existing issues](https://github.com/HuChengSheng/rfssh/issues) first. Add new details to a matching issue or [report a bug, suggest a feature or ask a question](https://github.com/HuChengSheng/rfssh/issues/new/choose).

## Open a pull request

**All changes to `main` go through a pull request (PR), including changes by maintainers.** Small fixes can go straight to a PR. Discuss major features, protocol changes, default security policies and public API changes in an issue first.

1. Fork the repository if you need a writable copy. Create a branch from the latest upstream `main` and focus on one change.
2. Run the relevant checks below. When behavior changes, update examples and both languages of the documentation.
3. Push your branch and [open a PR](https://github.com/HuChengSheng/rfssh/compare) targeting `HuChengSheng/rfssh:main`. Link any related issue and describe the impact on interoperability, timeouts or cancellation where applicable.
4. Fill in the [PR template](https://github.com/HuChengSheng/rfssh/blob/main/.github/pull_request_template.md), including test results and the level of AI assistance. AI-assisted contributions are welcome. Review the full diff and be prepared to explain it.
5. Address review feedback and resolve all review conversations before merging. Ask a second person to review changes to authentication, cryptography or host trust.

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
- Review all changes to supported branches. Publish a new version if a release needs a correction. Existing `v*` tags are protected against changes and deletion.
