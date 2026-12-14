// Package persona implements kyc.Provider on Persona inquiries.
package persona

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
	defaultBaseURL = "https://withpersona.com"
	// Doc: https://docs.withpersona.com/reference/create-an-inquiry
	createInquiryPath = "/api/v1/inquiries"
)

// Config holds Persona inquiry API credentials.
type Config struct {
	// APIKey is the Persona API key (required).
	APIKey string
	// TemplateID is the inquiry template ID (required).
	TemplateID string
	// WebhookSecret verifies Persona-Signature headers. VerifyWebhook returns
	// ErrWebhookUnverifiable when it is empty.
	WebhookSecret string
	// WebhookTolerance is the maximum age or clock skew of a signed webhook timestamp.
	// Zero uses the default of 5 minutes; a negative value is invalid.
	WebhookTolerance time.Duration
	// BaseURL overrides the Persona API base URL (for httptest).
	BaseURL string
	// HTTPClient is the HTTP client used for requests; nil uses a client with a 10s timeout.
	HTTPClient kyc.HTTPDoer
	// EventStore de-duplicates webhook events across processes. Nil de-duplicates in
	// this process only, which is not enough behind a load balancer.
	EventStore kyc.WebhookEventStore
}

// Validate checks required Persona fields.
func (c Config) Validate() error {
	if strings.TrimSpace(c.APIKey) == "" {
		return errors.New("persona api key is not set")
	}
	if strings.TrimSpace(c.TemplateID) == "" {
		return errors.New("persona template id is not set")
	}
	if c.WebhookTolerance < 0 {
		return errors.New("webhook tolerance must not be negative: a signed webhook without a freshness window can be replayed")
	}
	if err := util.RequireSecureBaseURL(c.BaseURL); err != nil {
		return fmt.Errorf("%s: %w", "persona", err)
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
	return fmt.Sprintf("persona.Config{APIKey:%q TemplateID:%q WebhookSecret:%q WebhookTolerance:%s BaseURL:%q}",
		util.MaskSecret(c.APIKey), c.TemplateID, util.MaskSecret(c.WebhookSecret), c.WebhookTolerance, c.BaseURL)
}

// GoString keeps %#v from leaking secrets.
func (c Config) GoString() string { return c.String() }

// LogValue implements slog.LogValuer so slog handlers (JSON included) print the masked form.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }
