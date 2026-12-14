package util

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	defaultHTTPTimeout = 10 * time.Second
	// MaxResponseBody bounds a provider response read into memory.
	MaxResponseBody = 1 << 20
)

// DefaultHTTPClient returns a fresh client with a 10s timeout that never follows
// redirects: these are API calls to a fixed endpoint, and a redirect would send
// the bearer token or signed request somewhere else.
func DefaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout: defaultHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ReadResponse reads a provider response body, failing on a read error or a
// body larger than MaxResponseBody instead of parsing a truncated document.
func ReadResponse(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxResponseBody+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(b) > MaxResponseBody {
		return nil, errors.New("response body too large")
	}
	return b, nil
}
