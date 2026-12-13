package util

import (
	"errors"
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
	return nil
}

// RequireExternalID checks that a provider session ID is set.
func RequireExternalID(id string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("kyc external id is not set")
	}
	return nil
}
