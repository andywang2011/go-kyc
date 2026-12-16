---
name: go-kyc-dev
description: >-
  Modify, extend, or fix the go-kyc library (Fake, Aliyun real-name, Stripe
  Identity, Persona, webhook verification). Use when the user asks to change
  go-kyc itself or a defect is found. Not for writing demo onboarding flows.
---

# Working on the go-kyc library

[CLAUDE.md](../../../CLAUDE.md) is the single source of truth; the
contributor rules are in [CONTRIBUTING.md](../../../CONTRIBUTING.md).

## Hard rules

- `Provider` (`Start`, `Status`, `VerifyWebhook`) is a contract: a breaking change takes CHANGELOG plus a major version, and a new backend is a minor version.
- A change to the webhook HMAC or the freshness window is security sensitive → CHANGELOG plus explicit tests.
- No viper, no environment reads, no Fatal, no singletons. The HTTP client is injectable. Identity-document data and secrets never reach a log.
- Ask the maintainer to tag; do not touch the application side's `go.mod`.

## Procedure

1. Read [doc.go](../../../doc.go), `webhook.go` and `go doc .`.
2. Implement, with tests using `NewFake` and httptest, plus webhook cases: expired, wrongly signed, and no secret configured.
3. Keep `doc.go`, `example_test.go` and `CHANGELOG.md` in step.
4. Run `go build ./... && go test ./...`.
5. Ask the maintainer to tag.

## Done checklist

- [ ] `VerifyWebhook`'s constant-time comparison and tolerance are covered by tests
- [ ] Each provider's `Start` and `Status` happy path has an httptest or a Fake
- [ ] CHANGELOG and examples are in step, and a tag has been requested
