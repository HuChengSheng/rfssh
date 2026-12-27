# Changelog

## [0.1.0](https://github.com/HuChengSheng/rfssh/releases/tag/v0.1.0) · 2026-12-28

### First release

- Embed an SSH-2 client or server in a Tokio application over TCP or a caller-provided asynchronous stream.
- Run commands, open a PTY, multiplex channels and register application-defined services. The host controls authorization and resource limits.
- Verify host keys before login with the high-level client. The default policy offers Ed25519, AEAD ciphers and hybrid key exchange. It requires strict key exchange for ChaCha20-Poly1305.
- Enable SFTP v3, TCP and Unix socket forwarding, jump hosts, OpenSSH certificates, agent integration, and additional authentication methods through [Cargo features](docs/guide.md#cargo-features).

Requires Rust 1.91 or newer. SSH transport compression is disabled. Applications provide file access policies and command handlers. See the [usage guide](docs/guide.md), [security policy](SECURITY.md) and [examples](examples).

### 首个版本

- 在 Tokio 应用中嵌入 SSH-2 客户端或服务端，使用 TCP 或由应用提供的异步流。
- 支持远程命令、交互式终端、多通道复用和自定义服务。宿主负责授权并配置资源限额。
- 高层客户端在登录前核验主机身份。默认策略支持 Ed25519、AEAD 加密和混合密钥交换。使用 ChaCha20-Poly1305 时要求严格密钥交换。
- 通过 [Cargo 特性](docs/guide_zh.md#cargo-特性配置)按需启用 SFTP v3、TCP 与 Unix 域套接字转发、跳板机、OpenSSH 证书、SSH Agent 及其他认证方式。

最低 Rust 版本为 1.91。SSH 传输层只支持无压缩模式。文件访问策略和命令处理器由应用提供。详见[使用指南](docs/guide_zh.md)、[安全政策](SECURITY_zh.md)和[示例](examples)。
