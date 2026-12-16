package stripe_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/andywang2011/go-kyc"
	"github.com/andywang2011/go-kyc/stripe"
)

// A KYC webhook decides whether a person may trade or withdraw, so an unsigned
// one must never be acted on. With no WebhookSecret configured the library
// refuses to parse at all, rather than returning an event the caller might
// mistake for a verified decision.
func ExampleConfig_webhookSecret() {
	ctx := context.Background()

	// Start and Status work without a webhook secret...
	p, err := stripe.New(stripe.Config{SecretKey: "sk_test_example"})
	if err != nil {
		panic(err)
	}

	// ...but verification cannot, and says so explicitly.
	_, err = p.VerifyWebhook(ctx, http.Header{"Stripe-Signature": {"t=1,v1=abc"}},
		[]byte(`{"type":"identity.verification_session.verified"}`))
	fmt.Println("refused without a secret:", err != nil)
	fmt.Println("reason is explicit:", errors.Is(err, kyc.ErrWebhookUnverifiable))

	// With a secret configured, a wrongly signed request is rejected too --
	// but as a signature failure, not as a missing configuration.
	p, err = stripe.New(stripe.Config{
		SecretKey:     "sk_test_example",
		WebhookSecret: "whsec_example",
	})
	if err != nil {
		panic(err)
	}
	_, err = p.VerifyWebhook(ctx, http.Header{"Stripe-Signature": {"t=1,v1=deadbeef"}},
		[]byte(`{"type":"identity.verification_session.verified"}`))
	fmt.Println("bad signature rejected:", err != nil)
	fmt.Println("not a configuration problem:", !errors.Is(err, kyc.ErrWebhookUnverifiable))

	// Output:
	// refused without a secret: true
	// reason is explicit: true
	// bad signature rejected: true
	// not a configuration problem: true
}
