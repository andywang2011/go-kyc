package persona

import (
	"net/http"
	"testing"
	"time"
)

func TestNew_DefaultHTTPClientHasTimeout(t *testing.T) {
	p, err := New(Config{APIKey: "k", TemplateID: "t", WebhookSecret: "w"})
	if err != nil {
		t.Fatal(err)
	}
	c, ok := p.(*personaProvider).client.(*http.Client)
	if !ok || c == http.DefaultClient || c.Timeout != 10*time.Second {
		t.Fatalf("default client = %#v, want *http.Client with 10s timeout", p.(*personaProvider).client)
	}
}
