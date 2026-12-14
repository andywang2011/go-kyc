package kyc_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/andywang2011/go-kyc"
	"github.com/andywang2011/go-kyc/persona"
	"github.com/andywang2011/go-kyc/stripe"
)

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

func reply(code int, body string) doerFunc {
	return func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	}
}

func TestBaseURLMustBeHTTPSUnlessLoopback(t *testing.T) {
	for base, ok := range map[string]bool{"": true, "https://api.stripe.com": true, "http://127.0.0.1:1": true, "http://api.stripe.com": false, "api.stripe.com": false} {
		if err := (stripe.Config{SecretKey: "k", BaseURL: base}).Validate(); (err == nil) != ok {
			t.Errorf("stripe %q: %v", base, err)
		}
		if err := (persona.Config{APIKey: "k", TemplateID: "t", BaseURL: base}).Validate(); (err == nil) != ok {
			t.Errorf("persona %q: %v", base, err)
		}
	}
}

func TestReturnURLMustBeAbsoluteHTTP(t *testing.T) {
	p, _ := stripe.New(stripe.Config{SecretKey: "k", HTTPClient: reply(200, `{"id":"vs_1","url":"https://x"}`)})
	for _, bad := range []string{"javascript:alert(1)", "/relative", "data:text/html,x", "//evil.example"} {
		if _, err := p.Start(context.Background(), kyc.StartRequest{SubjectID: "u", ReturnURL: bad}); err == nil {
			t.Errorf("return url %q accepted", bad)
		}
	}
	if _, err := p.Start(context.Background(), kyc.StartRequest{SubjectID: "u", ReturnURL: "https://app.example/done"}); err != nil {
		t.Fatal(err)
	}
}

func TestStatusErrorsDoNotEchoTheBody(t *testing.T) {
	const pii = "passport-X1234567"
	s, _ := stripe.New(stripe.Config{SecretKey: "k", HTTPClient: reply(500, pii)})
	if _, err := s.Status(context.Background(), "vs_1"); err == nil || strings.Contains(err.Error(), pii) {
		t.Fatalf("stripe: %v", err)
	}
	p, _ := persona.New(persona.Config{APIKey: "k", TemplateID: "t", HTTPClient: reply(500, pii)})
	if _, err := p.Status(context.Background(), "inq_1"); err == nil || strings.Contains(err.Error(), pii) {
		t.Fatalf("persona status: %v", err)
	}
	if _, err := p.Start(context.Background(), kyc.StartRequest{SubjectID: "u", ReturnURL: "https://a.example"}); err == nil || strings.Contains(err.Error(), pii) {
		t.Fatalf("persona start: %v", err)
	}
}

func TestPersonaStatusEscapesTheID(t *testing.T) {
	var path string
	p, _ := persona.New(persona.Config{APIKey: "k", TemplateID: "t", HTTPClient: doerFunc(func(r *http.Request) (*http.Response, error) {
		path = r.URL.EscapedPath()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"data":{"id":"x","attributes":{"status":"pending"}}}`)), Header: http.Header{}}, nil
	})})
	if _, err := p.Status(context.Background(), "../../accounts"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(path, "/../") || !strings.HasPrefix(path, "/api/v1/inquiries/") || strings.Count(path, "/") != 4 {
		t.Fatalf("path = %q", path)
	}
}

func TestStripeWebhookCarriesEventID(t *testing.T) {
	// signed with the library's own scheme through a tiny local signer
	secret := "whsec"
	body := []byte(`{"id":"evt_1","type":"identity.verification_session.verified","data":{"object":{"id":"vs_1","status":"verified"}}}`)
	ts := time.Now().Unix()
	sig := signStripe(secret, ts, body)
	p, _ := stripe.New(stripe.Config{SecretKey: "k", WebhookSecret: secret})
	ev, err := p.VerifyWebhook(context.Background(), http.Header{"Stripe-Signature": {fmt.Sprintf("t=%d,v1=%s", ts, sig)}}, body)
	if err != nil {
		t.Fatal(err)
	}
	if ev.EventID != "evt_1" {
		t.Fatalf("EventID = %q", ev.EventID)
	}
}

func TestConfigsNeverLogSecrets(t *testing.T) {
	var js strings.Builder
	l := slog.New(slog.NewJSONHandler(&js, nil))
	l.Info("s", "c", stripe.Config{SecretKey: "sk-secret", WebhookSecret: "wh-secret"})
	l.Info("p", "c", persona.Config{APIKey: "pk-secret", TemplateID: "t", WebhookSecret: "pw-secret"})
	for _, s := range []string{"sk-secret", "wh-secret", "pk-secret", "pw-secret"} {
		if strings.Contains(js.String(), s) {
			t.Fatalf("%s leaked: %s", s, js.String())
		}
	}
}

func TestStartRequestNeverPrintsIdentityData(t *testing.T) {
	r := kyc.StartRequest{SubjectID: "u1", ReturnURL: "https://a.example/r", CertName: "Zhang San", CertNo: "110101199001011234", MetaInfo: "device-blob"}
	for _, out := range []string{r.String(), fmt.Sprintf("%v", r), fmt.Sprintf("%+v", &r), fmt.Sprintf("%#v", r)} {
		for _, secret := range []string{"Zhang San", "110101199001011234", "device-blob"} {
			if strings.Contains(out, secret) {
				t.Fatalf("%q leaked in %s", secret, out)
			}
		}
	}
}
