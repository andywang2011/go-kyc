package util

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

// RequireStart checks the fields every provider needs to start a session.
func RequireStart(subjectID, returnURL string) error {
	if strings.TrimSpace(subjectID) == "" {
		return errors.New("kyc subject id is not set")
	}
	if strings.TrimSpace(returnURL) == "" {
		return errors.New("kyc return url is not set")
	}
	// The provider redirects the user's browser here; javascript:, data: and
	// scheme-less values must never reach it.
	u, err := url.Parse(returnURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("kyc return url must be an absolute http(s) URL")
	}
	return nil
}

// RequireSecureBaseURL checks an optional provider base URL override: https,
// or http for a loopback host (local mocks). Empty is allowed (the default is used).
func RequireSecureBaseURL(base string) error {
	if strings.TrimSpace(base) == "" {
		return nil
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return errors.New("kyc base url is not a valid URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	h := u.Hostname()
	if ip, perr := netip.ParseAddr(h); u.Scheme == "http" && (strings.EqualFold(h, "localhost") || (perr == nil && ip.IsLoopback())) {
		return nil
	}
	return errors.New("kyc base url must be https (http is allowed for loopback only)")
}

// RequireExternalID checks that a provider session ID is set.
func RequireExternalID(id string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("kyc external id is not set")
	}
	return nil
}

// RequireProviderURL checks a URL a provider returned for the user's browser to
// open: absolute https (http only for a loopback host, for local mocks). Empty is
// allowed. A javascript:, data: or scheme-less value from a compromised or
// confused provider must never reach a redirect.
func RequireProviderURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	if err := RequireSecureBaseURL(raw); err != nil {
		return errors.New("kyc provider returned an unsafe redirect url")
	}
	return nil
}
