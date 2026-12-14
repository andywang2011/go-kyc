package kyc

import (
	"context"
	"time"

	"github.com/andywang2011/go-kyc/internal/util"
)

var (
	// ErrWebhookUnverifiable is returned when the origin of a webhook cannot be
	// proven, for example when no webhook secret is configured or the provider
	// does not offer a signing scheme.
	ErrWebhookUnverifiable = util.ErrUnverifiable
	// ErrWebhookSignatureMissing is returned when the signature header is absent or empty.
	ErrWebhookSignatureMissing = util.ErrSignatureMissing
	// ErrWebhookSignatureInvalid is returned when the signature header is malformed
	// or does not match the payload.
	ErrWebhookSignatureInvalid = util.ErrSignatureInvalid
	// ErrWebhookTimestampOutOfTolerance is returned when the signed timestamp is
	// outside the allowed tolerance window.
	ErrWebhookTimestampOutOfTolerance = util.ErrTimestampOutOfTolerance
	// ErrWebhookDuplicate is returned when the same event ID is delivered again
	// inside the webhook tolerance window.
	ErrWebhookDuplicate = util.ErrDuplicateEvent
	// ErrWebhookBodyTooLarge is returned when a webhook body exceeds 1 MiB.
	ErrWebhookBodyTooLarge = util.ErrBodyTooLarge
)

// WebhookEventStore remembers delivered webhook events. ClaimEvent atomically records
// eventID for at least ttl and reports whether this is its first delivery (for example a
// database unique key or Redis SET NX).
type WebhookEventStore interface {
	ClaimEvent(ctx context.Context, eventID string, ttl time.Duration) (first bool, err error)
}
