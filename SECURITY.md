# Security Policy

[简体中文](SECURITY_zh.md)

## Supported Versions

| Version | Supported |
| --- | :---: |
| `0.1.x` | Yes |

`rfssh` provides SSH-2 client and server protocol APIs for Tokio. Host applications remain responsible for their trust policy, credential storage, service authorization, and deployment isolation—please review [Architecture & Security Policies](docs/design.md) before production deployment.

## Reporting a Vulnerability

Please report suspected security vulnerabilities **privately**:

- Submit via GitHub's [private vulnerability reporting form](https://github.com/HuChengSheng/rfssh/security/advisories/new).
- **Do not** post exploit details or sensitive logs in public GitHub issues or pull requests.

To help us reproduce the issue quickly, please include:

1. `rfssh` version (e.g., `0.1.0`) or commit hash, and enabled Cargo features.
2. Affected role (`Client`, `Server`, `sftp`, `agent`, etc.) and peer SSH implementation/version.
3. Minimal reproduction steps in an isolated local environment.

> **Important:** Never attach real private keys, passwords, session payloads, or private host configurations to a report.

## Response Targets

- **1 business day**: Acknowledge receipt of the report.
- **3 business days**: Provide an initial assessment of severity and scope.
- **Coordinated disclosure**: Share fix progress with the reporter and coordinate disclosure timing so downstream users have time to upgrade.
