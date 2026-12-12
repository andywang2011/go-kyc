package kyc

import "strings"

const maxErrorBody = 200

// truncateBody returns a short, safe snippet for error messages (no full API body).
func truncateBody(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) <= maxErrorBody {
		return s
	}
	return s[:maxErrorBody] + "…"
}
