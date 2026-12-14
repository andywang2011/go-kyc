package persona

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/andywang2011/go-kyc"
	"github.com/andywang2011/go-kyc/internal/util"
)

type sharedStore struct {
	seen map[string]time.Duration
	err  error
}

func (s *sharedStore) ClaimEvent(_ context.Context, id string, ttl time.Duration) (bool, error) {
	if s.err != nil {
		return false, s.err
	}
	if _, ok := s.seen[id]; ok {
		return false, nil
	}
	s.seen[id] = ttl
	return true, nil
}

// S-041: replicas share webhook de-duplication through an injected store.
func TestS041_WebhookEventStoreIsShared(t *testing.T) {
	store := &sharedStore{seen: map[string]time.Duration{}}
	first := &personaProvider{events: util.Deduper{Store: store}}
	second := &personaProvider{events: util.Deduper{Store: store}}
	ctx, now := context.Background(), time.Now()
	if err := first.claimEvent(ctx, "evt_1", now); err != nil {
		t.Fatal(err)
	}
	if err := second.claimEvent(ctx, "evt_1", now); !errors.Is(err, kyc.ErrWebhookDuplicate) {
		t.Fatalf("second replica: %v", err)
	}
	if store.seen["evt_1"] != util.DefaultWebhookTolerance {
		t.Fatalf("ttl = %v", store.seen["evt_1"])
	}
	down := errors.New("store down")
	failing := &personaProvider{events: util.Deduper{Store: &sharedStore{err: down}}}
	if err := failing.claimEvent(ctx, "evt_2", now); !errors.Is(err, down) {
		t.Fatalf("store error must be returned: %v", err)
	}
}
