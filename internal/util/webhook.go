package util

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// MaxWebhookBody bounds the body a webhook verification will hash and parse.
const MaxWebhookBody = 1 << 20

// DefaultWebhookTolerance is the maximum allowed clock skew between the
// webhook timestamp and the local clock when no tolerance is configured.
const DefaultWebhookTolerance = 5 * time.Minute

var (
	// ErrUnverifiable is returned when the origin of a webhook cannot be
	// proven, for example when no webhook secret is configured or the provider
	// does not offer a signing scheme.
	ErrUnverifiable = errors.New("kyc webhook origin cannot be verified")
	// ErrSignatureMissing is returned when the signature header is absent or empty.
	ErrSignatureMissing = errors.New("kyc webhook signature missing")
	// ErrSignatureInvalid is returned when the signature header is malformed
	// or does not match the payload.
	ErrSignatureInvalid = errors.New("kyc webhook signature invalid")
	// ErrBodyTooLarge is returned when a webhook body exceeds MaxWebhookBody.
	ErrBodyTooLarge = errors.New("kyc webhook body too large")
	// ErrTimestampOutOfTolerance is returned when the signed timestamp is
	// outside the allowed tolerance window.
	ErrTimestampOutOfTolerance = errors.New("kyc webhook timestamp outside tolerance")
)

// parsedSignature is the decoded form of a "t=<unix>,v1=<hex>" signature header.
type parsedSignature struct {
	timestamp int64
	hasTime   bool
	v1        []string
}

// parseSignatureHeader parses headers of the form "t=1700000000,v1=abcd".
// Elements may be separated by commas or whitespace; multiple v1 values
// (secret rotation) are all collected.
func parseSignatureHeader(header string) (parsedSignature, error) {
	var out parsedSignature
	fields := strings.FieldsFunc(header, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "t":
			ts, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return parsedSignature{}, ErrSignatureInvalid
			}
			out.timestamp = ts
			out.hasTime = true
		case "v1":
			out.v1 = append(out.v1, strings.TrimSpace(v))
		}
	}
	return out, nil
}

// computeHMACSHA256 returns HMAC-SHA256(secret, message).
func computeHMACSHA256(secret string, message []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(message)
	return mac.Sum(nil)
}

// matchesAnySignature reports whether any hex-encoded candidate equals expected,
// using constant-time comparison.
func matchesAnySignature(expected []byte, candidates []string) bool {
	matched := false
	for _, c := range candidates {
		got, err := hex.DecodeString(c)
		if err != nil {
			continue
		}
		if hmac.Equal(expected, got) {
			matched = true
		}
	}
	return matched
}

// signedPayload builds "<timestamp>.<body>".
func signedPayload(ts int64, body []byte) []byte {
	prefix := strconv.FormatInt(ts, 10) + "."
	out := make([]byte, 0, len(prefix)+len(body))
	out = append(out, prefix...)
	out = append(out, body...)
	return out
}

// VerifyTimestampedHMAC verifies a "t=,v1=" header against body.
// Zero tolerance uses the default; a negative one is rejected as invalid, since
// a signed webhook without a freshness window can be replayed forever.
func VerifyTimestampedHMAC(secret, header string, body []byte, tolerance time.Duration, now time.Time) error {
	if strings.TrimSpace(secret) == "" {
		return ErrUnverifiable
	}
	if strings.TrimSpace(header) == "" {
		return ErrSignatureMissing
	}
	if len(body) > MaxWebhookBody {
		return ErrBodyTooLarge
	}
	sig, err := parseSignatureHeader(header)
	if err != nil {
		return err
	}
	if !sig.hasTime || len(sig.v1) == 0 {
		return ErrSignatureInvalid
	}
	expected := computeHMACSHA256(secret, signedPayload(sig.timestamp, body))
	if !matchesAnySignature(expected, sig.v1) {
		return ErrSignatureInvalid
	}
	if tolerance == 0 {
		tolerance = DefaultWebhookTolerance
	}
	if tolerance < 0 {
		return ErrTimestampOutOfTolerance // fail closed on a misconfigured window
	}
	skew := now.Sub(time.Unix(sig.timestamp, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > tolerance {
		return ErrTimestampOutOfTolerance
	}
	return nil
}
