package persona

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/andywang2011/go-kyc"
	"github.com/andywang2011/go-kyc/internal/util"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type personaProvider struct {
	apiKey           string
	templateID       string
	webhookSecret    string
	webhookTolerance time.Duration
	baseURL          string
	client           kyc.HTTPDoer
	now              func() time.Time
	mu               sync.Mutex
	seenEvents       map[string]time.Time
	eventStore       kyc.WebhookEventStore
}

// New creates a Persona inquiry provider stub.
func New(cfg Config) (kyc.Provider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	client := cfg.HTTPClient
	if client == nil {
		client = util.DefaultHTTPClient()
	}
	return &personaProvider{
		apiKey:           cfg.APIKey,
		templateID:       cfg.TemplateID,
		webhookSecret:    cfg.WebhookSecret,
		webhookTolerance: cfg.WebhookTolerance,
		baseURL:          cfg.resolvedBaseURL(),
		client:           client,
		now:              time.Now,
		eventStore:       cfg.EventStore,
	}, nil
}

// Start creates a Persona inquiry.
func (p *personaProvider) Start(ctx context.Context, req kyc.StartRequest) (kyc.StartResult, error) {
	if err := util.RequireStart(req.SubjectID, req.ReturnURL); err != nil {
		return kyc.StartResult{}, err
	}

	payload := map[string]interface{}{
		"data": map[string]interface{}{
			"type": "inquiry",
			"attributes": map[string]interface{}{
				"inquiry-template-id": p.templateID,
				"reference-id":        req.SubjectID,
				"redirect-uri":        req.ReturnURL,
			},
		},
	}
	if req.Locale != "" {
		payload["data"].(map[string]interface{})["attributes"].(map[string]interface{})["locale"] = req.Locale
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return kyc.StartResult{}, fmt.Errorf("persona encode request: %w", err)
	}

	reqURL := p.baseURL + createInquiryPath
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(body))
	if err != nil {
		return kyc.StartResult{}, fmt.Errorf("persona create request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+p.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(httpReq)
	if err != nil {
		return kyc.StartResult{}, fmt.Errorf("persona request: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return kyc.StartResult{}, fmt.Errorf("persona api error: status %d", resp.StatusCode) // the body may hold personal data
	}

	var parsed struct {
		Data struct {
			ID         string `json:"id"`
			Attributes struct {
				RedirectURI string `json:"redirect-uri"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return kyc.StartResult{}, fmt.Errorf("persona decode response: %w", err)
	}
	if parsed.Data.ID == "" {
		return kyc.StartResult{}, fmt.Errorf("persona missing inquiry id")
	}
	return kyc.StartResult{
		ExternalID:  parsed.Data.ID,
		RedirectURL: parsed.Data.Attributes.RedirectURI,
	}, nil
}

// Status fetches inquiry status by ID.
func (p *personaProvider) Status(ctx context.Context, externalID string) (kyc.StatusResult, error) {
	if err := util.RequireExternalID(externalID); err != nil {
		return kyc.StatusResult{}, err
	}

	reqURL := p.baseURL + createInquiryPath + "/" + url.PathEscape(externalID)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, http.NoBody)
	if err != nil {
		return kyc.StatusResult{}, fmt.Errorf("persona create request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+p.apiKey)

	resp, err := p.client.Do(httpReq)
	if err != nil {
		return kyc.StatusResult{}, fmt.Errorf("persona request: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return kyc.StatusResult{}, fmt.Errorf("persona api error: status %d", resp.StatusCode) // the body may hold personal data
	}

	var parsed struct {
		Data struct {
			ID         string `json:"id"`
			Attributes struct {
				Status string `json:"status"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return kyc.StatusResult{}, fmt.Errorf("persona decode response: %w", err)
	}
	st, err := mapPersonaStatus(parsed.Data.Attributes.Status)
	if err != nil {
		return kyc.StatusResult{}, err
	}
	return kyc.StatusResult{ExternalID: parsed.Data.ID, Status: st}, nil
}

// VerifyWebhook verifies the Persona-Signature header (t=<unix>,v1=<hex>) using
// HMAC-SHA256 over "<timestamp>.<payload>" with the webhook secret, enforces the
// timestamp tolerance, and then parses the inquiry event. Multiple space-separated
// signatures (secret rotation) are accepted if any one matches.
// It returns ErrWebhookUnverifiable when no webhook secret is configured.
func (p *personaProvider) VerifyWebhook(ctx context.Context, headers http.Header, body []byte) (kyc.WebhookEvent, error) {
	if err := util.VerifyTimestampedHMAC(p.webhookSecret, headers.Get("Persona-Signature"), body, p.webhookTolerance, p.now()); err != nil {
		return kyc.WebhookEvent{}, fmt.Errorf("persona webhook: %w", err)
	}

	var envelope struct {
		Data struct {
			ID         string `json:"id"`
			Attributes struct {
				Name    string `json:"name"`
				Payload struct {
					Data struct {
						ID         string `json:"id"`
						Attributes struct {
							Status string `json:"status"`
						} `json:"attributes"`
					} `json:"data"`
				} `json:"payload"`
			} `json:"attributes"`
		} `json:"data"`
		EventType string `json:"event_type"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return kyc.WebhookEvent{}, fmt.Errorf("persona webhook decode: %w", err)
	}
	inquiry := envelope.Data.Attributes.Payload.Data
	if err := util.RequireExternalID(inquiry.ID); err != nil {
		return kyc.WebhookEvent{}, err
	}
	st, err := mapPersonaStatus(inquiry.Attributes.Status)
	if err != nil {
		return kyc.WebhookEvent{}, err
	}
	if err := p.claimEvent(ctx, envelope.Data.ID, p.now()); err != nil {
		return kyc.WebhookEvent{}, err
	}
	evType := envelope.Data.Attributes.Name
	if evType == "" {
		evType = envelope.EventType
	}
	if evType == "" {
		evType = headers.Get("Persona-Event-Type")
	}
	return kyc.WebhookEvent{
		ExternalID: inquiry.ID,
		EventID:    envelope.Data.ID,
		Status:     st,
		EventType:  evType,
	}, nil
}

func (p *personaProvider) claimEvent(ctx context.Context, id string, now time.Time) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("persona webhook missing event id")
	}
	window := p.webhookTolerance
	if window <= 0 {
		window = util.DefaultWebhookTolerance
	}
	if p.eventStore != nil {
		first, err := p.eventStore.ClaimEvent(ctx, id, window)
		if err != nil {
			return fmt.Errorf("persona webhook: claim event: %w", err)
		}
		if !first {
			return fmt.Errorf("persona webhook: %w", kyc.ErrWebhookDuplicate)
		}
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seenEvents == nil {
		p.seenEvents = make(map[string]time.Time)
	}
	for seenID, at := range p.seenEvents {
		if now.Sub(at) > window {
			delete(p.seenEvents, seenID)
		}
	}
	if at, ok := p.seenEvents[id]; ok && now.Sub(at) <= window {
		return fmt.Errorf("persona webhook: %w", kyc.ErrWebhookDuplicate)
	}
	p.seenEvents[id] = now
	return nil
}

func mapPersonaStatus(raw string) (kyc.Status, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	// "completed" means the flow was finished, not that verification passed.
	case "pending", "created", "started", "in_progress", "completed":
		return kyc.StatusPending, nil
	case "approved", "passed":
		return kyc.StatusApproved, nil
	case "failed", "declined", "rejected", "expired":
		return kyc.StatusRejected, nil
	default:
		return "", fmt.Errorf("persona: unknown inquiry status %q", raw)
	}
}
