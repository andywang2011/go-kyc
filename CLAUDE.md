# go-kyc AI development context

> Single source of truth. `AGENTS.md` is a symlink to this file.
> This repository is self-contained: every rule that binds a change to it is in
> this file, in [CONTRIBUTING.md](CONTRIBUTING.md) and in [doc.go](doc.go). The
> monorepo this library is developed in holds a wider authoring standard and a
> module index, but neither is published here and nothing here depends on them.

## Scope

- Standalone module `github.com/andywang2011/go-kyc`: a unified `Provider` over several identity-verification backends.
- Depends on no other go-*. Consumers: the demo APIs, for onboarding and compliance checks.
- `git tag` and the CHANGELOG are authoritative for versions.

## Commands

```bash
go build ./... && go test ./...
go doc .
```

## API overview (see doc.go / README for detail)

| Entry point | Notes |
|---|---|
| `NewFake(cfg FakeConfig) Provider` (stays in the root package) | A local fake, with no HTTP |
| `aliyun.New(aliyun.Config) (kyc.Provider, error)` | Alibaba Cloud real-name verification (subpackage `aliyun/`) |
| `stripe.New(stripe.Config) (kyc.Provider, error)` | Stripe Identity (subpackage `stripe/`) |
| `persona.New(persona.Config) (kyc.Provider, error)` | Persona (subpackage `persona/`) |
| `client_iface.go` | `Provider`: `Start`, `Status`, `VerifyWebhook` |
| `webhook.go` | The root package keeps only `WebhookEventStore` and the `ErrWebhook*` values; HMAC verification lives in `internal/util`, shared by Stripe and Persona |
| `internal/util` | Shared by the subpackages: the default HTTP client, body truncation, validation, HMAC verification, and secret redaction |

Boundary: **there is no ConfigDefault** — each backend has its own `*Config`. The HTTP client is injectable. When no webhook secret is configured, `VerifyWebhook` returns `ErrWebhookUnverifiable`.

## Design constraints (doc.go is the source of truth)

- The caller injects the configuration and an optional HTTP client. No viper, no environment reads, no `Fatal`, no singletons.
- `Start` creates the session and returns a redirect URL; `Status` queries by external id. Webhook verification uses a constant-time comparison plus a freshness window (`WebhookTolerance`, five minutes by default).
- API keys, webhook secrets and identity-document data never reach a log.

## Rules for changing this library

- A change to the semantics of the three `Provider` methods, or to `StartResult` or `StatusResult`, is breaking → CHANGELOG plus a major version. A new backend is a minor version.
- A change to webhook verification behaviour is security sensitive → CHANGELOG, then ask the maintainer to tag.
- Tests: httptest plus `NewFake`; a `*_test` per provider; webhook edges such as an expired signature or a missing secret.
- The README has exactly four sections (Install / Quick start / Examples / License). The Quick start shows how an application actually calls the library and must contain no test scaffolding (no `httptest`, no fake server, no recorder); `example_test.go` carries the compiled proof, and the two no longer have to match word for word. Every exported identifier carries English godoc.

## Document index

[doc.go](doc.go) · [README.md](README.md) · [CHANGELOG.md](CHANGELOG.md) · example_test.go · [CONTRIBUTING.md](CONTRIBUTING.md)
