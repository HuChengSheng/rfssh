# Security Policy

[简体中文](SECURITY_zh.md)

## Supported scope

Please report issues affecting rfssh 0.1.0, including optional features. The library provides SSH-2 client and server APIs for Tokio. Applications are responsible for their trust policy, credential handling, service authorization and deployment isolation. Review these boundaries before deploying.

## Reporting a Vulnerability

Please report suspected security vulnerabilities **privately**:

- Use the [private vulnerability reporting form](https://github.com/HuChengSheng/rfssh/security/advisories/new) to contact the maintainers.
- **Do not** post exploit details or sensitive logs in public GitHub issues.

To help us reproduce the issue quickly, please include:

1. Commit hash or release version, and enabled Cargo features.
2. Affected role (`Client`, `Server`, `sftp`, `agent`, etc.) and peer SSH implementation/version.
3. Minimal reproduction steps in an isolated local environment.

> **Important:** Never attach real private keys, passwords, session payloads, or private host configurations to a report.

## Response targets

We aim to acknowledge reports within one business day and provide an initial assessment of severity and scope within three business days.

For confirmed high-impact issues, we aim to share progress with the reporter and coordinate disclosure so downstream users have time to upgrade.
