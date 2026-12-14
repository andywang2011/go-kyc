package persona

import (
	"testing"

	"github.com/andywang2011/go-kyc"
)

// "completed" only means the member finished the flow; the verdict comes later.
func TestMapPersonaStatus_CompletedIsNotApproved(t *testing.T) {
	cases := map[string]kyc.Status{
		"completed": kyc.StatusPending,
		"approved":  kyc.StatusApproved,
		"passed":    kyc.StatusApproved,
		"declined":  kyc.StatusRejected,
	}
	for raw, want := range cases {
		got, err := mapPersonaStatus(raw)
		if err != nil || got != want {
			t.Errorf("mapPersonaStatus(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
}
