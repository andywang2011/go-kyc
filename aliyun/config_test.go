package aliyun

import (
	"fmt"
	"strings"
	"testing"
)

func TestConfigMasksSecrets(t *testing.T) {
	const s = "LEAK-ME"
	c := Config{AccessKeyID: "id", AccessKeySecret: s}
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
