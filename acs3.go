package kyc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	acs3Algorithm = "ACS3-HMAC-SHA256"
	maxErrorBody  = 200
)

// signACS3 applies Aliyun ACS3-HMAC-SHA256 request signing.
// The AccessKey Secret is used only as the HMAC key and never placed on the wire.
func signACS3(req *http.Request, body []byte, accessKeyID, accessKeySecret string) error {
	if req == nil {
		return fmt.Errorf("acs3: nil request")
	}
	if accessKeyID == "" || accessKeySecret == "" {
		return fmt.Errorf("acs3: empty credentials")
	}

	payloadHash := sha256.Sum256(body)
	payloadHex := hex.EncodeToString(payloadHash[:])

	nonce, err := randomNonce(16)
	if err != nil {
		return err
	}
	date := time.Now().UTC().Format("2006-01-02T15:04:05Z")

	host := req.URL.Host
	if host == "" && req.Host != "" {
		host = req.Host
	}

	req.Header.Set("Host", host)
	req.Header.Set("x-acs-date", date)
	req.Header.Set("x-acs-signature-nonce", nonce)
	req.Header.Set("x-acs-content-sha256", payloadHex)
	// The AccessKey ID travels in Credential only. Never set x-acs-accesskey-secret.

	signedHeaderNames := []string{"host"}
	seen := map[string]bool{"host": true}
	for name := range req.Header {
		canonical := strings.ToLower(name)
		if !strings.HasPrefix(canonical, "x-acs-") || canonical == "x-acs-accesskey-secret" || seen[canonical] {
			continue
		}
		seen[canonical] = true
		signedHeaderNames = append(signedHeaderNames, canonical)
	}
	sort.Strings(signedHeaderNames)

	var canonHeaders strings.Builder
	for _, name := range signedHeaderNames {
		canonHeaders.WriteString(name)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(strings.TrimSpace(headerValue(req.Header, name)))
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(signedHeaderNames, ";")

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI(req.URL),
		canonicalQuery(req.URL),
		canonHeaders.String(),
		signedHeaders,
		payloadHex,
	}, "\n")

	hashedRequest := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := acs3Algorithm + "\n" + hex.EncodeToString(hashedRequest[:])

	mac := hmac.New(sha256.New, []byte(accessKeySecret))
	_, _ = mac.Write([]byte(stringToSign))
	signature := hex.EncodeToString(mac.Sum(nil))

	req.Header.Set("Authorization", fmt.Sprintf(
		"%s Credential=%s,SignedHeaders=%s,Signature=%s",
		acs3Algorithm, accessKeyID, signedHeaders, signature,
	))
	return nil
}

func headerValue(h http.Header, canonicalName string) string {
	for k, vals := range h {
		if strings.EqualFold(k, canonicalName) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func canonicalURI(u *url.URL) string {
	if u == nil || u.EscapedPath() == "" {
		return "/"
	}
	segs := strings.Split(u.EscapedPath(), "/")
	for i, seg := range segs {
		// Decode first so already-encoded input is not double-encoded.
		if d, err := url.PathUnescape(seg); err == nil {
			segs[i] = rfc3986Escape(d)
		}
	}
	return strings.Join(segs, "/")
}

// rfc3986Escape percent-encodes everything but the unreserved characters.
func rfc3986Escape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func canonicalQuery(u *url.URL) string {
	if u == nil || u.RawQuery == "" {
		return ""
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return u.RawQuery
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		for j, v := range values[k] {
			if i > 0 || j > 0 {
				b.WriteByte('&')
			}
			b.WriteString(rfc3986Escape(k))
			b.WriteByte('=')
			b.WriteString(rfc3986Escape(v))
		}
	}
	return b.String()
}

func randomNonce(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("acs3: nonce: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// truncateBody returns a short, safe snippet for error messages (no full API body).
func truncateBody(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) <= maxErrorBody {
		return s
	}
	return s[:maxErrorBody] + "…"
}
