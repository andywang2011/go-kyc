package persona

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/andywang2011/go-kyc"
)

func personaInquiryBody(eventID, inquiryID, status string) []byte {
	return []byte(`{"data":{"type":"event","id":"` + eventID + `","attributes":{"name":"inquiry.approved","payload":{"data":{"type":"inquiry","id":"` + inquiryID + `","attributes":{"status":"` + status + `"}}}}}}`)
}

func TestPersonaWebhookReadsInquiry(t *testing.T) {
	const secret = "whsec"
	now := time.Unix(1_700_000_000, 0)
	p := newPersonaWithClock(t, secret, 0, now)
	body := personaInquiryBody("evt_1", "inq_1", "approved")
	h := http.Header{}
	h.Set("Persona-Signature", signTimestamped(secret, now.Unix(), body))

	ev, err := p.VerifyWebhook(context.Background(), h, body)
	if err != nil {
		t.Fatalf("VerifyWebhook: %v", err)
	}
	if ev.ExternalID != "inq_1" || ev.Status != kyc.StatusApproved || ev.EventID != "evt_1" {
		t.Fatalf("parsed ExternalID=%q kyc.Status=%q EventID=%q", ev.ExternalID, ev.Status, ev.EventID)
	}

	_, err = p.VerifyWebhook(context.Background(), h, body)
	if !errors.Is(err, kyc.ErrWebhookDuplicate) {
		t.Fatalf("replay err = %v, want ErrWebhookDuplicate", err)
	}
}

func TestPersonaWebhookRejectsUnknownStatus(t *testing.T) {
	const secret = "whsec"
	now := time.Unix(1_700_000_000, 0)
	for _, status := range []string{"", "needs_review"} {
		p := newPersonaWithClock(t, secret, 0, now)
		body := personaInquiryBody("evt_"+status, "inq_1", status)
		h := http.Header{}
		h.Set("Persona-Signature", signTimestamped(secret, now.Unix(), body))
		ev, err := p.VerifyWebhook(context.Background(), h, body)
		if err == nil || ev.Status == kyc.StatusPending {
			t.Fatalf("status %q parsed as pending: ev=%+v err=%v", status, ev, err)
		}
	}
}
