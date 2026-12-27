# 参与 rfssh 开发

[English](CONTRIBUTING.md) · [安全政策](SECURITY_zh.md)

欢迎使用中文或英文提问、反馈问题和提交代码。请遵守[社区行为准则](CODE_OF_CONDUCT.md#社区行为准则)。

## 反馈问题或提出建议

疑似漏洞请按[安全政策](SECURITY_zh.md)通过[私密入口](https://github.com/HuChengSheng/rfssh/security/advisories/new)报告。分享任何材料前，请移除凭据、私钥、主机名和会话内容。

请先[搜索已有 Issue](https://github.com/HuChengSheng/rfssh/issues)。如有相同问题，直接补充新信息即可。也可以选择相应表单[反馈缺陷、提出功能建议或咨询用法](https://github.com/HuChengSheng/rfssh/issues/new/choose)。

## 提交 Pull Request

**所有进入 `main` 的改动都必须通过 Pull Request（PR），维护者也一样。** 小修复可直接提 PR。重大功能、协议行为、默认安全策略或公开 API 的调整，请先开 Issue 讨论。

1. 没有写入权限时先 Fork 仓库。从上游最新的 `main` 创建分支，一个 PR 尽量只解决一个问题。
2. 运行下方与改动相关的检查。使用方式发生变化时，同步更新示例和中英文文档。
3. 推送开发分支，向 `HuChengSheng/rfssh:main` [提交 PR](https://github.com/HuChengSheng/rfssh/compare)。如有相关 Issue，请附上链接，并说明对互操作、超时或取消行为的影响。
4. 按 [PR 模板](https://github.com/HuChengSheng/rfssh/blob/main/.github/pull_request_template.md)填写验证结果并勾选 AI 参与程度。欢迎使用 AI 辅助开发，提交者需审阅全部改动并能解释其作用。
5. 合并前处理评审反馈并解决所有评审讨论。涉及身份认证、密码学或主机信任时，需由第二人复核。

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
- 所有合入受支持分支的改动均需经过评审。已有的 `v*` 标签禁止修改或删除，修正已发布的版本时请发布新版本。
