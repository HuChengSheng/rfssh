# 参与 rfssh 开发

[English](CONTRIBUTING.md) · [安全政策](SECURITY_zh.md)

欢迎使用中文或英文提问、反馈问题和提交代码。请遵守[社区行为准则](CODE_OF_CONDUCT.md#社区行为准则)。

## 提交前沟通

- **重大改动先讨论**：涉及 SSH 协议交互、默认安全策略或公开 API 的调整，请先[创建 Issue](https://github.com/HuChengSheng/rfssh/issues/new/choose) 沟通方案。
- **PR 说明清晰**：请在 PR 中简明列出行为变化、兼容性影响，以及异步操作被取消或超时时的预期表现。
- **安全问题私密报告**：切勿在公开 Issue 中披露安全漏洞细节，请参考 [安全政策](SECURITY_zh.md)。

## 本地检查命令

提交代码前，请在仓库根目录（`rfssh/`）运行以下检查：

```console
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo test --locked --all-features
cargo doc --locked --all-features --no-deps
```

若修改了公开接口，请同步更新中英文文档（`README*.md`、`docs/*.md`）与 [`examples/`](examples) 示例。

## 测试与评审规范

- **补充回归测试**：内部逻辑的单元测试放在对应模块旁，公开 API 的回归测试放在 [`tests/`](tests) 目录。
- **保持环境隔离**：测试必须使用临时生成的密钥、合成数据和本地内存流/回环端口，严禁连接生产主机或在日志中附带真实凭据。
- **性能对比说明**：涉及性能优化的结论需注明硬件环境、负载模型、认证方式及协商出的算法，并给出多轮重复运行结果。
- **代码评审**：所有合入受支持分支的改动均需经过评审；涉及密码学、身份认证与主机信任的改动需第二人复核。
