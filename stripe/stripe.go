package stripe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/andywang2011/go-kyc"
	"github.com/andywang2011/go-kyc/internal/util"
)

type stripeIdentityProvider struct {
	secretKey        string
	webhookSecret    string
	webhookTolerance time.Duration
	baseURL          string
	client           kyc.HTTPDoer
	now              func() time.Time
	events           util.Deduper
}

// New creates a Stripe Identity verification provider stub.
func New(cfg Config) (kyc.Provider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	client := cfg.HTTPClient
	if client == nil {
		client = util.DefaultHTTPClient()
	}
	return &stripeIdentityProvider{
		secretKey:        cfg.SecretKey,
		webhookSecret:    cfg.WebhookSecret,
		webhookTolerance: cfg.WebhookTolerance,
		baseURL:          cfg.resolvedBaseURL(),
		client:           client,
		now:              time.Now,
		events:           util.Deduper{Store: cfg.EventStore},
	}, nil
}

// Start creates a verification session.
func (p *stripeIdentityProvider) Start(ctx context.Context, req kyc.StartRequest) (kyc.StartResult, error) {
	if err := util.RequireStart(req.SubjectID, req.ReturnURL); err != nil {
		return kyc.StartResult{}, err
	}

	form := url.Values{}
	form.Set("type", "document")
	form.Set("return_url", req.ReturnURL)
	form.Set("metadata[subject_id]", req.SubjectID)
	if req.Locale != "" {
		form.Set("metadata[locale]", req.Locale)
	}

	reqURL := p.baseURL + createSessionPath
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, strings.NewReader(form.Encode()))
	if err != nil {
		return kyc.StartResult{}, fmt.Errorf("stripe create request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+p.secretKey)
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.client.Do(httpReq)
	if err != nil {
		return kyc.StartResult{}, fmt.Errorf("stripe request: %w", err)
	}
	defer resp.Body.Close()

	respBody, rerr := util.ReadResponse(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return kyc.StartResult{}, fmt.Errorf("stripe api error: status %d", resp.StatusCode) // the body may hold personal data
	}

	if rerr != nil {
		return kyc.StartResult{}, fmt.Errorf("stripe: %w", rerr)
	}
	var parsed struct {
		ID     string `json:"id"`
		URL    string `json:"url"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return kyc.StartResult{}, fmt.Errorf("stripe decode response: %w", err)
	}
	if parsed.ID == "" {
		return kyc.StartResult{}, fmt.Errorf("stripe missing session id")
	}
	if err := util.RequireProviderURL(parsed.URL); err != nil {
		return kyc.StartResult{}, err
	}
	return kyc.StartResult{ExternalID: parsed.ID, RedirectURL: parsed.URL}, nil
}

// Status retrieves a verification session by ID.
func (p *stripeIdentityProvider) Status(ctx context.Context, externalID string) (kyc.StatusResult, error) {
	if err := util.RequireExternalID(externalID); err != nil {
		return kyc.StatusResult{}, err
	}

	reqURL := p.baseURL + createSessionPath + "/" + url.PathEscape(externalID)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, http.NoBody)
	if err != nil {
		return kyc.StatusResult{}, fmt.Errorf("stripe create request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+p.secretKey)

	resp, err := p.client.Do(httpReq)
	if err != nil {
		return kyc.StatusResult{}, fmt.Errorf("stripe request: %w", err)
	}
	defer resp.Body.Close()

	respBody, rerr := util.ReadResponse(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return kyc.StatusResult{}, fmt.Errorf("stripe api error: status %d", resp.StatusCode) // the body may hold personal data
	}

	if rerr != nil {
		return kyc.StatusResult{}, fmt.Errorf("stripe: %w", rerr)
	}
	var parsed struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return kyc.StatusResult{}, fmt.Errorf("stripe decode response: %w", err)
	}
	st, err := mapStripeStatus(parsed.Status)
	if err != nil {
		return kyc.StatusResult{}, err
	}
	return kyc.StatusResult{ExternalID: parsed.ID, Status: st}, nil
}

// VerifyWebhook verifies the Stripe-Signature header (t=<unix>,v1=<hex>) using
// HMAC-SHA256 over "<timestamp>.<payload>" with the webhook secret, enforces the
// timestamp tolerance, and then parses the identity verification session event.
// It returns ErrWebhookUnverifiable when no webhook secret is configured.
func (p *stripeIdentityProvider) VerifyWebhook(ctx context.Context, headers http.Header, body []byte) (kyc.WebhookEvent, error) {
	if err := util.VerifyTimestampedHMAC(p.webhookSecret, headers.Get("Stripe-Signature"), body, p.webhookTolerance, p.now()); err != nil {
		return kyc.WebhookEvent{}, fmt.Errorf("stripe webhook: %w", err)
	}

	var envelope struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Data struct {
			Object struct {
				ID     string `json:"id"`
				Status string `json:"status"`
			} `json:"object"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return kyc.WebhookEvent{}, fmt.Errorf("stripe webhook decode: %w", err)
	}
	obj := envelope.Data.Object
	if err := util.RequireExternalID(obj.ID); err != nil {
		return kyc.WebhookEvent{}, err
	}
	st, err := mapStripeStatus(obj.Status)
	if err != nil {
		return kyc.WebhookEvent{}, err
	}
	if err := p.events.Claim(ctx, envelope.ID, p.webhookTolerance, p.now()); err != nil {
		return kyc.WebhookEvent{}, fmt.Errorf("stripe webhook: %w", err)
	}
	return kyc.WebhookEvent{
		ExternalID: obj.ID,
		EventID:    envelope.ID,
		Status:     st,
		EventType:  envelope.Type,
	}, nil
}

func mapStripeStatus(raw string) (kyc.Status, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "requires_input", "processing", "requires_action":
		return kyc.StatusPending, nil
	case "verified", "succeeded":
		return kyc.StatusApproved, nil
	case "canceled", "failed":
		return kyc.StatusRejected, nil
	default:
		// Unknown or empty: not approved, and not final.
		return kyc.StatusPending, nil
	}
}
