package kyc

import (
	"strings"
	"testing"
)

func TestTruncateBody(t *testing.T) {
	if got := truncateBody([]byte("short")); got != "short" {
		t.Fatalf("got %q", got)
	}
	long := strings.Repeat("a", maxErrorBody+50)
	got := truncateBody([]byte(long))
	if !strings.HasSuffix(got, "…") || len(got) != maxErrorBody+len("…") {
		t.Fatalf("got len=%d %q", len(got), got)
	}
}
