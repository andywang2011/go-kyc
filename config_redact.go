package kyc

import "fmt"

func maskSecret(s string) string {
	if s == "" {
		return ""
	}
	return "***"
}

// String formats the config for logs with secrets masked.
func (c AliyunRealNameConfig) String() string {
	return fmt.Sprintf("kyc.AliyunRealNameConfig{AccessKeyID:%q AccessKeySecret:%q SceneID:%q BaseURL:%q}",
		c.AccessKeyID, maskSecret(c.AccessKeySecret), c.SceneID, c.BaseURL)
}

// GoString keeps %#v from leaking secrets.
func (c AliyunRealNameConfig) GoString() string { return c.String() }

// String formats the config for logs with secrets masked.
func (c StripeIdentityConfig) String() string {
	return fmt.Sprintf("kyc.StripeIdentityConfig{SecretKey:%q WebhookSecret:%q WebhookTolerance:%s BaseURL:%q}",
		maskSecret(c.SecretKey), maskSecret(c.WebhookSecret), c.WebhookTolerance, c.BaseURL)
}

// GoString keeps %#v from leaking secrets.
func (c StripeIdentityConfig) GoString() string { return c.String() }

// String formats the config for logs with secrets masked.
func (c PersonaConfig) String() string {
	return fmt.Sprintf("kyc.PersonaConfig{APIKey:%q TemplateID:%q WebhookSecret:%q WebhookTolerance:%s BaseURL:%q}",
		maskSecret(c.APIKey), c.TemplateID, maskSecret(c.WebhookSecret), c.WebhookTolerance, c.BaseURL)
}

// GoString keeps %#v from leaking secrets.
func (c PersonaConfig) GoString() string { return c.String() }
