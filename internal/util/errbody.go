package util

import "strings"

// MaxErrorBody is the longest snippet TruncateBody returns.
const MaxErrorBody = 200

// TruncateBody returns a short, safe snippet for error messages (no full API body).
func TruncateBody(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) <= MaxErrorBody {
		return s
	}
	return s[:MaxErrorBody] + "…"
}
