# Security Policy

[简体中文](SECURITY_zh.md)

## Current Status

`rfssh` `0.1.0` is currently in pre-release development. Do not deploy unreleased development snapshots to production environments without independent review.

## Reporting a Vulnerability

Please report suspected security vulnerabilities **privately**:

- Use the [private vulnerability reporting form](https://github.com/HuChengSheng/rfssh/security/advisories/new) to contact the maintainers.
- **Do not** post exploit details or sensitive logs in public GitHub issues.

To help us reproduce the issue quickly, please include:

1. Commit hash or release version, and enabled Cargo features.
2. Affected role (`Client`, `Server`, `sftp`, `agent`, etc.) and peer SSH implementation/version.
3. Minimal reproduction steps in an isolated local environment.

> **Important:** Never attach real private keys, passwords, session payloads, or private host configurations to a report.

## Response Targets (Post-Release)

Once a public release is officially supported, our response targets are:

- **1 business day**: Acknowledge receipt of the report.
- **3 business days**: Provide an initial severity and scope assessment.
- **Coordinated disclosure**: Work together on a fix window before public disclosure so downstream users have time to upgrade.
