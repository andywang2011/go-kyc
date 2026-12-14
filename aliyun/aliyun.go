// Package aliyun implements kyc.Provider on Alibaba Cloud real-name verification (Cloudauth).
package aliyun

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/andywang2011/go-kyc"
	"github.com/andywang2011/go-kyc/internal/util"

	"github.com/andywang2011/go-alibaba/aliyun/signer"
)

type aliyunRealNameProvider struct {
	accessKeyID     string
	accessKeySecret string
	sceneID         string
	baseURL         string
	client          kyc.HTTPDoer
}

// New creates an Alibaba Cloud real-name verification provider stub.
func New(cfg Config) (kyc.Provider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	client := cfg.HTTPClient
	if client == nil {
		client = util.DefaultHTTPClient()
	}
	return &aliyunRealNameProvider{
		accessKeyID:     cfg.AccessKeyID,
		accessKeySecret: cfg.AccessKeySecret,
		sceneID:         cfg.SceneID,
		baseURL:         cfg.resolvedBaseURL(),
		client:          client,
	}, nil
}

// Start calls InitFaceVerify and returns CertifyUrl when successful.
func (p *aliyunRealNameProvider) Start(ctx context.Context, req kyc.StartRequest) (kyc.StartResult, error) {
	if err := util.RequireStart(req.SubjectID, req.ReturnURL); err != nil {
		return kyc.StartResult{}, err
	}
	if strings.TrimSpace(req.CertName) == "" || strings.TrimSpace(req.CertNo) == "" ||
		strings.TrimSpace(req.MetaInfo) == "" || strings.TrimSpace(req.ProductCode) == "" ||
		strings.TrimSpace(req.CertType) == "" {
		return kyc.StartResult{}, fmt.Errorf("aliyun start requires cert name, cert no, meta info, product code, and cert type")
	}

	payload := map[string]string{
		"SceneId":      p.sceneID,
		"OuterOrderNo": req.SubjectID,
		"ReturnUrl":    req.ReturnURL,
		"ProductCode":  req.ProductCode,
		"CertType":     req.CertType,
		"CertName":     req.CertName,
		"CertNo":       req.CertNo,
		"MetaInfo":     req.MetaInfo,
	}
	if req.Locale != "" {
		payload["Language"] = req.Locale
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return kyc.StartResult{}, fmt.Errorf("aliyun encode request: %w", err)
	}

	respBody, err := p.doSigned(ctx, initVerifyPath, "InitFaceVerify", body)
	if err != nil {
		return kyc.StartResult{}, err
	}

	var parsed struct {
		ResultObject struct {
			CertifyID  string `json:"CertifyId"`
			CertifyUrl string `json:"CertifyUrl"`
		} `json:"ResultObject"`
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return kyc.StartResult{}, fmt.Errorf("aliyun decode response: %w", err)
	}
	if parsed.Code != "" && parsed.Code != "200" {
		msg := parsed.Message
		if msg == "" {
			msg = "aliyun start failed"
		}
		return kyc.StartResult{}, fmt.Errorf("aliyun start failed: code=%s msg=%s", parsed.Code, util.TruncateBody([]byte(msg)))
	}
	if parsed.ResultObject.CertifyID == "" {
		return kyc.StartResult{}, fmt.Errorf("aliyun missing certify id")
	}
	if err := util.RequireProviderURL(parsed.ResultObject.CertifyUrl); err != nil {
		return kyc.StartResult{}, err
	}
	return kyc.StartResult{
		ExternalID:  parsed.ResultObject.CertifyID,
		RedirectURL: parsed.ResultObject.CertifyUrl,
	}, nil
}

// Status queries verification status by CertifyId.
func (p *aliyunRealNameProvider) Status(ctx context.Context, externalID string) (kyc.StatusResult, error) {
	if err := util.RequireExternalID(externalID); err != nil {
		return kyc.StatusResult{}, err
	}

	payload := map[string]string{
		"SceneId":   p.sceneID,
		"CertifyId": externalID,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return kyc.StatusResult{}, err
	}

	respBody, err := p.doSigned(ctx, "/api/DescribeFaceVerify", "DescribeFaceVerify", body)
	if err != nil {
		return kyc.StatusResult{}, err
	}

	var parsed struct {
		ResultObject struct {
			Passed string `json:"Passed"`
		} `json:"ResultObject"`
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return kyc.StatusResult{}, fmt.Errorf("aliyun decode response: %w", err)
	}
	if parsed.Code != "" && parsed.Code != "200" {
		msg := parsed.Message
		if msg == "" {
			msg = "aliyun status failed"
		}
		return kyc.StatusResult{}, fmt.Errorf("aliyun status failed: code=%s msg=%s", parsed.Code, util.TruncateBody([]byte(msg)))
	}

	st := kyc.StatusPending
	switch strings.ToLower(parsed.ResultObject.Passed) {
	case "y", "yes", "true", "1", "t":
		st = kyc.StatusApproved
	case "n", "no", "false", "0", "f":
		st = kyc.StatusRejected
	}
	return kyc.StatusResult{ExternalID: externalID, Status: st}, nil
}

// VerifyWebhook always returns ErrWebhookUnverifiable: Alibaba Cloud real-name
// callbacks carry no signature that this provider can validate, so the origin of
// the request cannot be proven. Callers should confirm the result with Status
// (an authenticated API call) instead of trusting the callback body.
func (p *aliyunRealNameProvider) VerifyWebhook(_ context.Context, _ http.Header, _ []byte) (kyc.WebhookEvent, error) {
	return kyc.WebhookEvent{}, fmt.Errorf("aliyun webhook: %w", kyc.ErrWebhookUnverifiable)
}

func (p *aliyunRealNameProvider) doSigned(ctx context.Context, path, action string, body []byte) ([]byte, error) {
	reqURL := p.baseURL + path
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("aliyun create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-acs-action", action)
	httpReq.Header.Set("x-acs-version", apiVersion)
	if err := signer.SignACS3(httpReq, body, p.accessKeyID, p.accessKeySecret); err != nil {
		return nil, err
	}
	if httpReq.Header.Get("x-acs-accesskey-secret") != "" {
		return nil, fmt.Errorf("aliyun: refusing to send access key secret on the wire")
	}

	resp, err := p.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("aliyun request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("aliyun api error: status %d", resp.StatusCode) // the body may echo the identity data sent
	}
	respBody, err := util.ReadResponse(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("aliyun: %w", err)
	}
	return respBody, nil
}
