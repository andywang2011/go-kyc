---
name: go-kyc-dev
description: >-
  Modify, extend, or fix the go-kyc library (Fake, Aliyun real-name, Stripe
  Identity, Persona, webhook verification). Use when the user asks to change
  go-kyc itself or a defect is found. Not for writing demo onboarding flows.
---

# go-kyc 库开发

事实以 [CLAUDE.md](../../../CLAUDE.md) 为单一事实源；通用规范见 [docs/GO_LIBS.md](../../../../docs/GO_LIBS.md)。

## Hard rules

- `Provider`（Start/Status/VerifyWebhook）= 契约；破坏性变更 → CHANGELOG + major；新后端 → minor。
- Webhook HMAC 与时间窗变更是安全敏感 → CHANGELOG + 明确测试。
- 无 viper/env/Fatal/单例；HTTP client 可注入；证件与 secret 禁入日志。
- 提醒人打 tag；不碰应用侧 go.mod。

## 流程

1. 读 [doc.go](../../../doc.go) + `webhook.go` + `go doc .`。
2. 实现 + 测试（`NewFake`、httptest、webhook 过期/错签/无 secret）。
3. 同步 doc.go / example_test.go / CHANGELOG.md。
4. `go build ./... && go test ./...`。
5. 提醒打 tag。

## Done checklist

- [ ] VerifyWebhook 常数时间与 tolerance 有测试
- [ ] 各 Provider Start/Status 主路径有 httptest 或 Fake
- [ ] CHANGELOG / example 已同步；已提醒打 tag