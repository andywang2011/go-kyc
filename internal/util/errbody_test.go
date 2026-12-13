package util

import (
	"strings"
	"testing"
)

func TestTruncateBody(t *testing.T) {
	if got := TruncateBody([]byte("short")); got != "short" {
		t.Fatalf("got %q", got)
	}
	long := strings.Repeat("a", MaxErrorBody+50)
	got := TruncateBody([]byte(long))
	if !strings.HasSuffix(got, "…") || len(got) != MaxErrorBody+len("…") {
		t.Fatalf("got len=%d %q", len(got), got)
	}
}
