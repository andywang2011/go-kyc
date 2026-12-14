package aliyun

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/andywang2011/go-kyc"
	"github.com/andywang2011/go-kyc/internal/util"
)

const (
	defaultBaseURL = "https://cloudauth.aliyuncs.com"
	// apiVersion is the Cloudauth RPC version for InitFaceVerify and DescribeFaceVerify.
	// Doc: https://help.aliyun.com/document_detail/154606.html
	apiVersion = "2019-03-07"
	// Doc: https://help.aliyun.com/document_detail/154606.html
	initVerifyPath = "/api/InitFaceVerify"
)

// Config holds Alibaba Cloud real-name / face verify API settings.
type Config struct {
	// AccessKeyID is the Alibaba Cloud access key ID.
	AccessKeyID string
	// AccessKeySecret is the Alibaba Cloud access key secret.
	AccessKeySecret string
	// SceneID is the cloud auth scene identifier (required).
	SceneID string
	// BaseURL overrides the API base URL (for httptest).
	BaseURL string
	// HTTPClient is the HTTP client used for requests; nil uses a client with a 10s timeout.
	HTTPClient kyc.HTTPDoer
}

// Validate checks required Aliyun fields.
func (c Config) Validate() error {
	if strings.TrimSpace(c.AccessKeyID) == "" {
		return errors.New("aliyun access key id is not set")
	}
	if strings.TrimSpace(c.AccessKeySecret) == "" {
		return errors.New("aliyun access key secret is not set")
	}
	if strings.TrimSpace(c.SceneID) == "" {
		return errors.New("aliyun scene id is not set")
	}
	if err := util.RequireSecureBaseURL(c.BaseURL); err != nil {
		return fmt.Errorf("%s: %w", "aliyun", err)
	}
	return nil
}

func (c Config) resolvedBaseURL() string {
	if strings.TrimSpace(c.BaseURL) != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return defaultBaseURL
}

// String formats the config for logs with secrets masked.
func (c Config) String() string {
	return fmt.Sprintf("aliyun.Config{AccessKeyID:%q AccessKeySecret:%q SceneID:%q BaseURL:%q}",
		c.AccessKeyID, util.MaskSecret(c.AccessKeySecret), c.SceneID, c.BaseURL)
}

// GoString keeps %#v from leaking secrets.
func (c Config) GoString() string { return c.String() }

// LogValue implements slog.LogValuer so slog handlers (JSON included) print the masked form.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }
