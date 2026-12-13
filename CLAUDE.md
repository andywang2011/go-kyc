# go-kyc AI 开发上下文

> 单一事实源（中文）。`AGENTS.md` 是指向本文件的符号链接。
> monorepo 规则见 [../AGENTS.md](../AGENTS.md)；建库/发布规范见 [../docs/GO_LIBS.md](../docs/GO_LIBS.md)；职责索引见 [../GO_MODULES.md](../GO_MODULES.md)。

## 定位

- 独立 module `github.com/andywang2011/go-kyc`：实人 / 身份核验多提供商统一 `Provider`。
- 不依赖其他 go-*；消费方：demo API（开户、合规核验流程）。
- 已发布 v0.2.0。

## Commands

```bash
go build ./... && go test ./...
go doc .
```

## API 概览（详见 doc.go / README）

| 入口 | 说明 |
|---|---|
| `NewFake(cfg) Provider`（留在根包） | 本地假实现（无 HTTP） |
| `aliyun.New(aliyun.Config) (kyc.Provider, error)` | 阿里云实人认证（子包 `aliyun/`） |
| `stripe.New(stripe.Config) (kyc.Provider, error)` | Stripe Identity（子包 `stripe/`） |
| `persona.New(persona.Config) (kyc.Provider, error)` | Persona（子包 `persona/`） |
| `client_iface.go` | `Provider`：`Start` / `Status` / `VerifyWebhook` |
| `webhook.go` | 根包只留 `WebhookEventStore` 与 `ErrWebhook*`；HMAC 验签在 `internal/util`（Stripe/Persona 共用） |
| `internal/util` | 子包共用：默认 HTTP client、body 截断、校验、HMAC 验签、密钥脱敏 |

边界：**无 ConfigDefault**——各后端独立 `*Config`；HTTP client 可注入；webhook secret 未配置时 `VerifyWebhook` 返回 `ErrWebhookUnverifiable`。

## 设计约束（doc.go 为事实源）

- 调用方注入配置与可选 HTTP client；无 viper / 不读环境变量 / 无 `Fatal` / 无单例。
- 会话由 `Start` 创建并返回 redirect URL；`Status` 按 external ID 查询；webhook 常数时间比较 + 时间窗（默认 5 分钟 `WebhookTolerance`）。
- API key、webhook secret、证件信息禁入日志。

## 改库规则

- `Provider` 三方法语义或 `StartResult`/`StatusResult` 变更 = 破坏性 → CHANGELOG + major；新增后端走 minor。
- Webhook 验签行为变更 → CHANGELOG + 提醒人打 tag（安全敏感）。
- 测试：httptest + `NewFake`；各 provider *_test；webhook 边界（过期签名、缺失 secret）。
- README 仅四段；Quick start 与 `example_test.go` 逐字一致；导出标识符英文 godoc。

## 文档索引

[doc.go](doc.go) · [README.md](README.md) · [CHANGELOG.md](CHANGELOG.md) · example_test.go · [../docs/GO_LIBS.md](../docs/GO_LIBS.md)