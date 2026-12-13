package util

import (
	"net/http"
	"time"
)

const defaultHTTPTimeout = 10 * time.Second

// DefaultHTTPClient returns a fresh client with a 10s timeout.
func DefaultHTTPClient() *http.Client {
	return &http.Client{Timeout: defaultHTTPTimeout}
}
