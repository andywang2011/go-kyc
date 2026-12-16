# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.1] - 2026-12-16

### Documentation

- Added runnable `Example*` coverage for the asynchronous part of a verification: driving the Fake through its status transitions, the Fake's deliberate lack of webhook verification (it must not reach production), and `stripe`'s distinction between an unverifiable webhook (`ErrWebhookUnverifiable`, no secret configured) and a wrongly signed one.
- The README Quick start now shows a real provider and the webhook path instead of only the in-memory fake.
- `README.md` carries the standard badge row (pkg.go.dev, the `test` workflow, the licence), so the published repository states its build and licence status up front.
- The `Examples` section now states where runnable examples are, rather than asking the reader to go looking in the test files.
- The AI agent-context files (`CLAUDE.md` / `AGENTS.md`, `.claude/skills/*/SKILL.md`, `.cursor/rules/*.mdc`) are now in English, so a consumer's coding agent can read the architecture rules it is expected to follow. `scripts/check_no_han.py` no longer exempts them, and now also covers `.mdc` and `.sql`, so this cannot regress.
- Corrected the constructors named in the Cursor rule: `NewAliyunRealName`, `NewStripeIdentity` and `NewPersona` do not exist. The API is `NewFake` in the root package and `aliyun.New`, `stripe.New` and `persona.New` in the subpackages.
- Agent-context files (`CLAUDE.md` / `AGENTS.md`, `.claude/skills/*/SKILL.md`, `.cursor/rules/*.mdc`) no longer link to monorepo files that are not published with this repository; those references are now plain text. The `.cursor/rules` glob matches this repository's own files instead of a path that only exists in the monorepo.
- The stale `0.2.1` entry no longer sits above `[Unreleased]`; it is back in release order. Added the Keep a Changelog preamble.

## [0.6.0] - 2026-12-14

### Changed (behaviour)

- A negative `WebhookTolerance` is now invalid (`Validate` error) instead of disabling the timestamp check: a signed webhook without a freshness window can be replayed forever.
- Stripe webhooks are de-duplicated by event id (`stripe.Config.EventStore`, like Persona); a webhook without an event id is rejected.
- A redirect URL returned by a provider must be absolute https (http for loopback) or the call fails, so a confused provider cannot hand `javascript:` or `data:` to the user's browser.
- The default HTTP client never follows redirects.

### Security

- Aliyun API errors no longer include the response body (it can echo the identity data sent).
- Response bodies larger than 1 MiB or unreadable are an error instead of a truncated parse; webhook bodies above 1 MiB are refused (`ErrWebhookBodyTooLarge`).
- `StartRequest` has `String` / `GoString` / `LogValue` that mask `CertName`, `CertNo` and `MetaInfo`.
- `NewFake` documents that it must not be used in production (its webhook has no signature); its redirect URL escapes the return URL.

### Security

- `Start` requires `ReturnURL` to be an absolute http(s) URL; `javascript:`, `data:`, relative and scheme-relative values are refused before reaching the provider, which redirects the user's browser there. **Behaviour change.**
- `BaseURL` overrides (stripe, persona, aliyun) must be https, or http on a loopback host. **Behaviour change.**
- Stripe and Persona `Status`/`Start` errors no longer echo the response body (it can hold identity data); the status code remains.
- Persona `Status` path-escapes the external id (`../` could reach other API paths).
- `Config.LogValue` on all three backends: slog JSON handlers print the masked form.

### Added

- Stripe `VerifyWebhook` fills `WebhookEvent.EventID` (the Stripe event id) so callers can dedupe with a `WebhookEventStore`, as Persona already allowed.

## [0.5.0] - 2026-12-13

### Changed (BREAKING)

- Providers moved into sub-packages so the root package holds only the shared contract (`Provider`, `Status`, request/result types, `HTTPDoer`, `WebhookEventStore`, `ErrWebhook*`) and `NewFake`:
  - `kyc.NewAliyunRealName(kyc.AliyunRealNameConfig)` -> `aliyun.New(aliyun.Config)`
  - `kyc.NewStripeIdentity(kyc.StripeIdentityConfig)` -> `stripe.New(stripe.Config)`
  - `kyc.NewPersona(kyc.PersonaConfig)` -> `persona.New(persona.Config)`
- Behaviour, error values and `String`/`GoString` masking are unchanged; shared helpers live in `internal/util`.

## [0.4.1] - 2026-12-12

## [0.4.0] - 2026-12-12

### Added

- `String` / `GoString` on `AliyunRealNameConfig`, `StripeIdentityConfig` and `PersonaConfig` mask access-key secrets, API keys and webhook secrets in `%v` / `%+v` / `%#v` output.

### Changed

- Aliyun real-name requests are signed by `github.com/andywang2011/go-aliyun/signer` (`SignACS3`) instead of a private copy of the ACS3 code. The signer module has no dependencies of its own; run `go get github.com/andywang2011/go-aliyun/signer@<tag>` once its tag exists.
- `go` directive raised to 1.27.5; `review_p2_test.go` renamed `stripe_locale_test.go`.

### Removed

- The private ACS3 implementation and its tests (covered by the signer module's known-answer tests), `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md` and the nested `examples` module (`ExampleNewFake` covers it).

## [0.3.0] - 2026-12-11

### Fixed

- Stripe: setting `Locale` no longer restricts verification to driving licences; API errors carry only the status code (P2 B36).

### Added

- `PersonaConfig.EventStore` (`WebhookEventStore`) shares webhook de-duplication across processes; without it de-duplication stays in-process.

### Security

- Minimum Go version is now 1.27.4 (GO-2026-6859, `net/http` `MaxBytesReader` crash).
- **Behaviour change:** Persona inquiry status `completed` maps to pending, not approved. Only `approved` and `passed` approve.

### Fixed

- ACS3 signing percent-encodes path and query per RFC 3986 (spaces as `%20`) and no longer sends `x-acs-accesskey-id`, matching `go-aliyun/signer`.
- Persona webhooks read the inquiry id and status from `data.attributes.payload.data`. The event id is returned as `WebhookEvent.EventID` and a second delivery of the same id inside the tolerance window returns `ErrWebhookDuplicate` (in-process only). An unknown or empty inquiry status is an error instead of `pending`. 
- Aliyun `Passed` values `T` and `F` map to approved and rejected. `InitFaceVerify` and `DescribeFaceVerify` send `x-acs-action` and `x-acs-version` (`2019-03-07`), and those headers are included in the ACS3 signature. `Start` requires `CertName`, `CertNo`, `MetaInfo`, `ProductCode`, and `CertType`. `Status` sends `SceneId` with `CertifyId`.

## [0.2.2] - 2026-11-30


### Security

- Aliyun real-name provider now signs requests with ACS3-HMAC-SHA256; AccessKey Secret is never sent as an HTTP header.
- API error messages truncate response bodies to avoid leaking PII into logs.


## [0.2.1] - 2026-11-29

### Added

- AI agent scaffolding (CLAUDE.md, AGENTS.md, .claude skill, .agents, .cursor rule).

## [0.2.0] - 2026-11-07

### Breaking

- See repository diff for API changes in this release (secure defaults, renamed packages where applicable, context-aware constructors).

### Security

- Hardened defaults: TLS, timeouts, body limits, PII redaction where logging applies.

### Fixed

- Bug fixes from the v0.2.0 hardening pass.

### Changed

- CI uses go-version-file; added race, staticcheck, govulncheck, golangci-lint (gosec).



- Security: Stripe and Persona `VerifyWebhook` now verify HMAC-SHA256 signatures (`t=,v1=`) with constant-time comparison and a timestamp tolerance (default 5 minutes, `WebhookTolerance`).
- Security: Stripe, Persona, and Aliyun `VerifyWebhook` return `ErrWebhookUnverifiable` when the origin cannot be proven (no secret configured, or no signing scheme).

## [0.1.0]

- Initial release: unified `Provider` interface with Fake, Aliyun real-name, Stripe Identity, and Persona backends.
- HTTP clients injectable for httptest.
