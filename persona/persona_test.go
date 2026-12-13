package persona

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/andywang2011/go-kyc"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewPersonaInvalidConfig(t *testing.T) {
	_, err := New(Config{})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestPersonaStartStatusWebhook(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == createInquiryPath:
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer key_") {
				t.Errorf("auth = %q", r.Header.Get("Authorization"))
			}
			_, _ = io.WriteString(w, `{"data":{"id":"inq_1","attributes":{"redirect-uri":"https://persona.test/r","status":"pending"}}}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, createInquiryPath+"/"):
			_, _ = io.WriteString(w, `{"data":{"id":"inq_1","attributes":{"status":"approved"}}}`)
		default:
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)

	p, err := New(Config{
		APIKey: "key_live", TemplateID: "itmpl_1", WebhookSecret: "whsec_persona",
		BaseURL: srv.URL, HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	start, err := p.Start(context.Background(), kyc.StartRequest{SubjectID: "sub", ReturnURL: "https://cb", Locale: "en-US"})
	if err != nil {
		t.Fatal(err)
	}
	if start.ExternalID != "inq_1" {
		t.Fatalf("start = %+v", start)
	}

	st, err := p.Status(context.Background(), "inq_1")
	if err != nil || st.Status != kyc.StatusApproved {
		t.Fatalf("Status() = %+v, %v", st, err)
	}

	h := http.Header{}
	webhookBody := []byte(`{"data":{"type":"event","id":"evt_declined","attributes":{"name":"inquiry.declined","payload":{"data":{"type":"inquiry","id":"inq_1","attributes":{"status":"declined"}}}}}}`)
	h.Set("Persona-Signature", signTimestamped("whsec_persona", time.Now().Unix(), webhookBody))
	ev, err := p.VerifyWebhook(context.Background(), h, webhookBody)
	if err != nil || ev.Status != kyc.StatusRejected {
		t.Fatalf("VerifyWebhook() = %+v, %v", ev, err)
	}
}

func TestPersonaWebhookRequiresSignatureWhenConfigured(t *testing.T) {
	p, _ := New(Config{APIKey: "k", TemplateID: "t", WebhookSecret: "secret"})
	_, err := p.VerifyWebhook(context.Background(), http.Header{}, []byte(`{"data":{"id":"x","attributes":{"status":"pending"}}}`))
	if err == nil {
		t.Fatal("expected signature error")
	}
}

const personaWebhookBody = `{"data":{"type":"event","id":"evt_sig","attributes":{"name":"inquiry.approved","payload":{"data":{"type":"inquiry","id":"inq_1","attributes":{"status":"approved"}}}}}}`

func newPersonaWithClock(t *testing.T, secret string, tolerance time.Duration, now time.Time) kyc.Provider {
	t.Helper()
	p, err := New(Config{APIKey: "k", TemplateID: "t", WebhookSecret: secret, WebhookTolerance: tolerance})
	if err != nil {
		t.Fatal(err)
	}
	p.(*personaProvider).now = func() time.Time { return now }
	return p
}

func TestPersonaWebhookSignatures(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	body := []byte(personaWebhookBody)
	valid := signTimestamped("whsec", now.Unix(), body)
	rotated := signTimestamped("old", now.Unix(), body) + " " + valid
	_, goodMAC, _ := strings.Cut(valid, "v1=")

	tests := []struct {
		name      string
		secret    string
		tolerance time.Duration
		header    string
		wantErr   error
	}{
		{name: "valid", secret: "whsec", header: valid},
		{name: "valid rotated signatures", secret: "whsec", header: rotated},
		{name: "valid, tolerance disabled", secret: "whsec", tolerance: -1, header: signTimestamped("whsec", now.Unix()-86400, body)},
		{name: "missing header", secret: "whsec", header: "", wantErr: kyc.ErrWebhookSignatureMissing},
		{name: "forged wrong secret", secret: "whsec", header: signTimestamped("evil", now.Unix(), body), wantErr: kyc.ErrWebhookSignatureInvalid},
		{name: "forged body mismatch", secret: "whsec", header: signTimestamped("whsec", now.Unix(), []byte(`{}`)), wantErr: kyc.ErrWebhookSignatureInvalid},
		{name: "forged opaque value", secret: "whsec", header: "sig", wantErr: kyc.ErrWebhookSignatureInvalid},
		{name: "missing timestamp", secret: "whsec", header: "v1=" + goodMAC, wantErr: kyc.ErrWebhookSignatureInvalid},
		{name: "bad timestamp", secret: "whsec", header: "t=x,v1=" + goodMAC, wantErr: kyc.ErrWebhookSignatureInvalid},
		{name: "stale timestamp", secret: "whsec", header: signTimestamped("whsec", now.Unix()-301, body), wantErr: kyc.ErrWebhookTimestampOutOfTolerance},
		{name: "no secret configured", secret: "", header: valid, wantErr: kyc.ErrWebhookUnverifiable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPersonaWithClock(t, tt.secret, tt.tolerance, now)
			h := http.Header{}
			if tt.header != "" {
				h.Set("Persona-Signature", tt.header)
			}
			ev, err := p.VerifyWebhook(context.Background(), h, body)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				if ev != (kyc.WebhookEvent{}) {
					t.Fatalf("event must be empty on error, got %+v", ev)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if ev.ExternalID != "inq_1" || ev.Status != kyc.StatusApproved || ev.EventType != "inquiry.approved" {
				t.Fatalf("event = %+v", ev)
			}
		})
	}
}
