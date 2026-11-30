package kyc

import (
	"net/http"
	"strings"
	"testing"
)

func TestSignACS3_NoSecretOnWire(t *testing.T) {
	body := []byte(`{"SceneId":"1"}`)
	req, err := http.NewRequest(http.MethodPost, "https://cloudauth.aliyuncs.com/api/InitFaceVerify", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if err := signACS3(req, body, "akid", "aksecret"); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("x-acs-accesskey-secret") != "" {
		t.Fatal("secret must not be set as a header")
	}
	auth := req.Header.Get("Authorization")
	if !strings.HasPrefix(auth, acs3Algorithm+" Credential=akid,") {
		t.Fatalf("Authorization = %q", auth)
	}
	if !strings.Contains(auth, "Signature=") {
		t.Fatalf("missing Signature in %q", auth)
	}
	if req.Header.Get("x-acs-content-sha256") == "" {
		t.Fatal("missing content hash")
	}
	if strings.Contains(auth, "aksecret") {
		t.Fatal("secret leaked into Authorization")
	}
}

func TestTruncateBody(t *testing.T) {
	if got := truncateBody([]byte("short")); got != "short" {
		t.Fatalf("got %q", got)
	}
	long := strings.Repeat("a", maxErrorBody+50)
	got := truncateBody([]byte(long))
	if !strings.HasSuffix(got, "…") || len(got) != maxErrorBody+len("…") {
		t.Fatalf("got len=%d %q", len(got), got)
	}
}
