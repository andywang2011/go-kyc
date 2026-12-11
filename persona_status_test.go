package kyc

import "testing"

// "completed" only means the member finished the flow; the verdict comes later.
func TestMapPersonaStatus_CompletedIsNotApproved(t *testing.T) {
	cases := map[string]Status{
		"completed": StatusPending,
		"approved":  StatusApproved,
		"passed":    StatusApproved,
		"declined":  StatusRejected,
	}
	for raw, want := range cases {
		got, err := mapPersonaStatus(raw)
		if err != nil || got != want {
			t.Errorf("mapPersonaStatus(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
}
