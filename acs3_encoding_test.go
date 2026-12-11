package kyc

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// S-106: same canonical encoding and header set as go-aliyun/signer (S-122).
func TestS106_ACS3CanonicalEncoding(t *testing.T) {
	u, err := url.Parse("https://example.com/a%20b/c+d?q=x%20y&k=*~")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := canonicalQuery(u), "k=%2A~&q=x%20y"; got != want {
		t.Errorf("canonicalQuery = %q, want %q", got, want)
	}
	if got, want := canonicalURI(u), "/a%20b/c%2Bd"; got != want {
		t.Errorf("canonicalURI = %q, want %q", got, want)
	}
}

func TestS106_ACS3DoesNotSendAccessKeyIDHeader(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "https://example.com/", nil)
	if err := signACS3(req, nil, "akid", "secret"); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("x-acs-accesskey-id") != "" {
		t.Fatal("x-acs-accesskey-id is not part of the protocol")
	}
	if auth := req.Header.Get("Authorization"); !strings.Contains(auth, "Credential=akid,") {
		t.Fatalf("Authorization = %q", auth)
	}
}
