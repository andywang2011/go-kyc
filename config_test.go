package kyc

import "testing"

func TestParseStatus(t *testing.T) {
	st, err := parseStatus("approved")
	if err != nil || st != StatusApproved {
		t.Fatalf("parseStatus() = %q, %v", st, err)
	}
	if _, err := parseStatus("unknown"); err == nil {
		t.Fatal("expected error")
	}
}
