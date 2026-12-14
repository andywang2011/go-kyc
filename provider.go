package kyc

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/andywang2011/go-kyc/internal/util"
)

// Status is the verification outcome for a KYC session.
type Status string

const (
	// StatusPending means verification is in progress.
	StatusPending Status = "pending"
	// StatusApproved means the subject passed verification.
	StatusApproved Status = "approved"
	// StatusRejected means verification failed or was declined.
	StatusRejected Status = "rejected"
)

// StartRequest begins a verification flow for a subject.
type StartRequest struct {
	// SubjectID is the caller's stable user or account identifier.
	SubjectID string
	// ReturnURL is where the user is redirected after completing the flow.
	ReturnURL string
	// Locale is a BCP 47 language tag for the provider UI (optional).
	Locale string
	// CertName is the legal name. Aliyun InitFaceVerify requires it.
	CertName string
	// CertNo is the identity document number. Aliyun InitFaceVerify requires it.
	CertNo string
	// MetaInfo is the client device payload. Aliyun InitFaceVerify requires it.
	MetaInfo string
	// ProductCode is the Aliyun product code, for example ID_PRO.
	ProductCode string
	// CertType is the identity document type, for example IDENTITY_CARD.
	CertType string
}

// String masks the identity fields, so logging a request (%v, %+v, %#v or slog)
// never prints a legal name, a document number or the device payload.
func (r StartRequest) String() string {
	return fmt.Sprintf("kyc.StartRequest{SubjectID:%q ReturnURL:%q Locale:%q CertName:%q CertNo:%q MetaInfo:%q ProductCode:%q CertType:%q}",
		r.SubjectID, r.ReturnURL, r.Locale, util.MaskSecret(r.CertName), util.MaskSecret(r.CertNo),
		util.MaskSecret(r.MetaInfo), r.ProductCode, r.CertType)
}

// GoString keeps %#v from leaking identity data.
func (r StartRequest) GoString() string { return r.String() }

// LogValue implements slog.LogValuer.
func (r StartRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }

// StartResult holds provider-side identifiers after starting verification.
type StartResult struct {
	// ExternalID is the provider verification session or inquiry ID.
	ExternalID string
	// RedirectURL is the URL to open in a browser or webview.
	RedirectURL string
}

// StatusResult is the current state of a verification session.
type StatusResult struct {
	// ExternalID matches the ID returned from Start.
	ExternalID string
	// Status is pending, approved, or rejected.
	Status Status
}

// WebhookEvent is a normalized event parsed from a provider webhook.
type WebhookEvent struct {
	// ExternalID is the provider verification session ID.
	ExternalID string
	// EventID is the provider event ID when the webhook is an envelope around
	// the session, used to ignore a replay inside the signature window.
	EventID string
	// Status is the new verification status when known.
	Status Status
	// EventType is the raw provider event name when available.
	EventType string
}

func validateStartRequest(req StartRequest) error {
	return util.RequireStart(req.SubjectID, req.ReturnURL)
}

func validateExternalID(id string) error { return util.RequireExternalID(id) }

func parseStatus(s string) (Status, error) {
	switch Status(strings.ToLower(strings.TrimSpace(s))) {
	case StatusPending, StatusApproved, StatusRejected:
		return Status(strings.ToLower(strings.TrimSpace(s))), nil
	default:
		return "", errors.New("kyc unknown status: " + s)
	}
}
