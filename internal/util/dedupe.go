// Package util holds the helpers shared by the kyc providers: HTTP defaults, validation, webhook verification and de-duplication.
package util

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

// ErrDuplicateEvent is returned when an event id was already seen inside the window.
var ErrDuplicateEvent = errors.New("kyc webhook duplicate event")

// EventStore is the shared-store hook (kyc.WebhookEventStore has the same shape).
type EventStore interface {
	ClaimEvent(ctx context.Context, eventID string, ttl time.Duration) (first bool, err error)
}

// Deduper rejects a webhook event id delivered twice inside the tolerance window,
// through the shared store when one is set and an in-process map otherwise.
type Deduper struct {
	Store EventStore

	mu        sync.Mutex
	seen      map[string]time.Time
	lastSweep time.Time
}

// Claim records id. It returns ErrDuplicateEvent on a repeat.
func (d *Deduper) Claim(ctx context.Context, id string, tolerance time.Duration, now time.Time) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("kyc webhook missing event id")
	}
	window := tolerance
	if window <= 0 {
		window = DefaultWebhookTolerance
	}
	if d.Store != nil {
		first, err := d.Store.ClaimEvent(ctx, id, window)
		if err != nil {
			return err
		}
		if !first {
			return ErrDuplicateEvent
		}
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen == nil {
		d.seen = make(map[string]time.Time)
	}
	// Sweep expired ids at most twice per window instead of on every delivery.
	if now.Sub(d.lastSweep) > window/2 {
		for k, at := range d.seen {
			if now.Sub(at) > window {
				delete(d.seen, k)
			}
		}
		d.lastSweep = now
	}
	if at, ok := d.seen[id]; ok && now.Sub(at) <= window {
		return ErrDuplicateEvent
	}
	d.seen[id] = now
	return nil
}
