package stripe

import (
	"net/http"
	"testing"
	"time"
)

func TestNew_DefaultHTTPClientHasTimeout(t *testing.T) {
	p, err := New(Config{SecretKey: "sk", WebhookSecret: "wh"})
	if err != nil {
		t.Fatal(err)
	}
	c, ok := p.(*stripeIdentityProvider).client.(*http.Client)
	if !ok || c == http.DefaultClient || c.Timeout != 10*time.Second {
		t.Fatalf("default client = %#v, want *http.Client with 10s timeout", p.(*stripeIdentityProvider).client)
	}
}
