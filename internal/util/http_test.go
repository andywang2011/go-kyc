package util

import (
	"net/http"
	"testing"
	"time"
)

func TestDefaultHTTPClient_HasTimeout(t *testing.T) {
	c := DefaultHTTPClient()
	if c == http.DefaultClient {
		t.Fatal("must not return http.DefaultClient")
	}
	if c.Timeout != 10*time.Second {
		t.Fatalf("Timeout = %v, want 10s", c.Timeout)
	}
	if DefaultHTTPClient() == c {
		t.Fatal("each call must return a fresh client")
	}
}
