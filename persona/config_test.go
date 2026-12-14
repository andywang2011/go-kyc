package persona

import (
	"fmt"
	"strings"
	"testing"
)

func TestConfigMasksSecrets(t *testing.T) {
	const s = "LEAK-ME"
	c := Config{APIKey: s, WebhookSecret: s, TemplateID: "tpl"}
	for _, out := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c)} {
		if strings.Contains(out, s) {
			t.Fatalf("%T leaked a secret: %s", c, out)
		}
	}
}

func TestConfigValidate(t *testing.T) {
	if err := (Config{}).Validate(); err == nil {
		t.Fatal("empty config must fail")
	}
}

func TestNegativeWebhookToleranceIsInvalid(t *testing.T) {
	if err := (Config{APIKey: "k", TemplateID: "t", WebhookTolerance: -1}).Validate(); err == nil {
		t.Fatal("a negative tolerance would disable replay protection")
	}
}
