package stripe

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/andywang2011/go-kyc"
)

type stripeStub struct {
	status int
	form   url.Values
}

func (s *stripeStub) RoundTrip(r *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(r.Body)
	s.form, _ = url.ParseQuery(string(b))
	return &http.Response{StatusCode: s.status, Body: io.NopCloser(strings.NewReader(`{"id":"vs_1","url":"https://verify.example/u","secret":"pii@example.com"}`)), Header: http.Header{}}, nil
}

// B36: a locale does not narrow the accepted documents, and vendor bodies stay out of errors.
func TestStripeLocaleAndErrorBody(t *testing.T) {
	stub := &stripeStub{status: 200}
	p := &stripeIdentityProvider{client: &http.Client{Transport: stub}, baseURL: "http://stripe.test"}
	req := kyc.StartRequest{SubjectID: "1", ReturnURL: "https://a.example/r", Locale: "zh"}
	if _, err := p.Start(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if got := stub.form.Get("options[document][allowed_types][]"); got != "" {
		t.Errorf("allowed_types=%q", got)
	}
	stub.status = 400
	if _, err := p.Start(context.Background(), req); err == nil || strings.Contains(err.Error(), "pii@") {
		t.Errorf("err=%v", err)
	}
}
