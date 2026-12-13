package util

// MaskSecret hides a non-empty secret in String/GoString output.
func MaskSecret(s string) string {
	if s == "" {
		return ""
	}
	return "***"
}
