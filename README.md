# go-kyc

Identity verification providers for Go (Fake, Aliyun, Stripe Identity, Persona).

[![Go Reference](https://pkg.go.dev/badge/github.com/andywang2011/go-kyc.svg)](https://pkg.go.dev/github.com/andywang2011/go-kyc)
[![test](https://github.com/andywang2011/go-kyc/actions/workflows/test.yml/badge.svg)](https://github.com/andywang2011/go-kyc/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Install

```bash
go get github.com/andywang2011/go-kyc@latest
```

## Quick start

```go
// Pick a backend; every provider satisfies the same kyc.Provider interface,
// so swapping one for another does not change the calling code.
provider, err := stripe.New(stripe.Config{
	SecretKey:     os.Getenv("STRIPE_SECRET_KEY"),
	WebhookSecret: os.Getenv("STRIPE_WEBHOOK_SECRET"),
})
if err != nil {
	return err
}

// Start the session and send the user to the provider's hosted flow.
start, err := provider.Start(ctx, kyc.StartRequest{
	SubjectID: "user-42",
	ReturnURL: "https://app.example/kyc/callback",
	Locale:    "en",
})
if err != nil {
	return err
}
// Persist start.ExternalID against your user before redirecting.
http.Redirect(w, r, start.RedirectURL, http.StatusFound)

// Later, on the provider's webhook: verify first, then act on the event.
event, err := provider.VerifyWebhook(ctx, r.Header, body)
if err != nil {
	return err // expired, wrongly signed, replayed, or no secret configured
}
log.Printf("kyc %s is now %s", event.ExternalID, event.Status)

// Or poll, for a provider without webhooks.
st, err := provider.Status(ctx, start.ExternalID)
if err != nil {
	return err
}
log.Println(st.Status)
```

## Examples

Runnable examples are the `Example*` functions in `example_test.go`; they compile and run with the test suite and render on [pkg.go.dev](https://pkg.go.dev/github.com/andywang2011/go-kyc#pkg-examples).

## License

MIT — see [LICENSE](LICENSE).
