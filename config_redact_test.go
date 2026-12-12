package kyc

import (
	"fmt"
	"strings"
	"testing"
)

func TestConfigsMaskSecrets(t *testing.T) {
	const s = "LEAK-ME"
	cases := []any{
		AliyunRealNameConfig{AccessKeyID: "id", AccessKeySecret: s},
		StripeIdentityConfig{SecretKey: s, WebhookSecret: s},
		PersonaConfig{APIKey: s, WebhookSecret: s, TemplateID: "tpl"},
	}
	for _, c := range cases {
		for _, out := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c)} {
			if strings.Contains(out, s) {
				t.Fatalf("%T leaked a secret: %s", c, out)
			}
		}
	}
}
