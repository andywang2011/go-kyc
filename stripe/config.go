// Package stripe implements kyc.Provider on Stripe Identity verification sessions.
package stripe

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/andywang2011/go-kyc"
	"github.com/andywang2011/go-kyc/internal/util"
)

const (
	defaultBaseURL = "https://api.stripe.com"
	// Doc: https://docs.stripe.com/api/identity/verification_sessions
	createSessionPath = "/v1/identity/verification_sessions"
)

// Config holds Stripe Identity API credentials.
type Config struct {
	// SecretKey is the Stripe secret API key (required).
	SecretKey string
	// WebhookSecret is used to verify Stripe-Signature on webhooks. It is optional for
	// Start/Status, but VerifyWebhook returns ErrWebhookUnverifiable when it is empty.
	WebhookSecret string
	// WebhookTolerance is the maximum age or clock skew of a signed webhook timestamp.
	// Zero uses the default of 5 minutes; a negative value is invalid.
	WebhookTolerance time.Duration
	// BaseURL overrides the Stripe API base URL (for httptest).
	BaseURL string
	// EventStore de-duplicates webhook events across processes. Nil de-duplicates in
	// this process only, which is not enough behind a load balancer.
	EventStore kyc.WebhookEventStore
	// HTTPClient is the HTTP client used for requests; nil uses a client with a 10s timeout.
	HTTPClient kyc.HTTPDoer
}

// Validate checks required Stripe fields.
func (c Config) Validate() error {
	if strings.TrimSpace(c.SecretKey) == "" {
		return errors.New("stripe secret key is not set")
	}
	if c.WebhookTolerance < 0 {
		return errors.New("webhook tolerance must not be negative: a signed webhook without a freshness window can be replayed")
	}
	if err := util.RequireSecureBaseURL(c.BaseURL); err != nil {
		return fmt.Errorf("%s: %w", "stripe", err)
	}
	return nil
}

func (c Config) resolvedBaseURL() string {
	if strings.TrimSpace(c.BaseURL) != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return defaultBaseURL
}

// String formats the config for logs with secrets masked.
func (c Config) String() string {
	return fmt.Sprintf("stripe.Config{SecretKey:%q WebhookSecret:%q WebhookTolerance:%s BaseURL:%q}",
		util.MaskSecret(c.SecretKey), util.MaskSecret(c.WebhookSecret), c.WebhookTolerance, c.BaseURL)
}

// GoString keeps %#v from leaking secrets.
func (c Config) GoString() string { return c.String() }

// LogValue implements slog.LogValuer so slog handlers (JSON included) print the masked form.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }
