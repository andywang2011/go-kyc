package util

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDefaultClientNeverFollowsRedirects(t *testing.T) {
	c := DefaultHTTPClient()
	if err := c.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("err = %v", err)
	}
}

func TestReadResponseBounds(t *testing.T) {
	if _, err := ReadResponse(strings.NewReader(strings.Repeat("a", MaxResponseBody+1))); err == nil {
		t.Fatal("oversized body accepted")
	}
	if b, err := ReadResponse(strings.NewReader("ok")); err != nil || string(b) != "ok" {
		t.Fatalf("%q %v", b, err)
	}
}

func TestRequireProviderURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"": true, "https://verify.example/x": true, "http://127.0.0.1:1/x": true,
		"javascript:alert(1)": false, "data:text/html,x": false, "http://evil.example/": false, "//evil.example": false, "u": false,
	} {
		if err := RequireProviderURL(raw); (err == nil) != ok {
			t.Errorf("%q: err=%v want ok=%v", raw, err, ok)
		}
	}
}

func TestWebhookBodyLimitAndNegativeTolerance(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	big := []byte(strings.Repeat("x", MaxWebhookBody+1))
	if err := VerifyTimestampedHMAC("s", "t=1,v1=00", big, 0, now); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if err := VerifyTimestampedHMAC("s", "t=1,v1=00", []byte("x"), -1, now); err == nil {
		t.Fatal("negative tolerance must not pass")
	}
}

func TestDeduper(t *testing.T) {
	var d Deduper
	now := time.Now()
	ctx := context.Background()
	if err := d.Claim(ctx, "e1", time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if err := d.Claim(ctx, "e1", time.Minute, now.Add(time.Second)); !errors.Is(err, ErrDuplicateEvent) {
		t.Fatalf("err = %v", err)
	}
	if err := d.Claim(ctx, "e1", time.Minute, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("expired id must be claimable again: %v", err)
	}
	if err := d.Claim(ctx, " ", time.Minute, now); err == nil {
		t.Fatal("blank id accepted")
	}
}
