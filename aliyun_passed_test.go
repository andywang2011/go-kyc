package kyc

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Documented DescribeFaceVerify response shape (Passed is T or F).
// Not captured from a live Cloudauth account.
const (
	recordedDescribeFaceVerifyT = `{"Code":"200","Message":"success","RequestId":"req-recorded-1","ResultObject":{"Passed":"T","SubCode":"200"}}`
	recordedDescribeFaceVerifyF = `{"Code":"200","Message":"success","RequestId":"req-recorded-2","ResultObject":{"Passed":"F","SubCode":"201"}}`
)

func TestAliyunPassedTF(t *testing.T) {
	for _, tc := range []struct {
		body string
		want Status
	}{
		{recordedDescribeFaceVerifyT, StatusApproved},
		{recordedDescribeFaceVerifyF, StatusRejected},
	} {
		var action, version, auth string
		var payload map[string]string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			action = r.Header.Get("x-acs-action")
			version = r.Header.Get("x-acs-version")
			auth = r.Header.Get("Authorization")
			_ = json.NewDecoder(r.Body).Decode(&payload)
			_, _ = io.WriteString(w, tc.body)
		}))
		t.Cleanup(srv.Close)

		p, err := NewAliyunRealName(AliyunRealNameConfig{
			AccessKeyID: "id", AccessKeySecret: "sk", SceneID: "scene-1",
			BaseURL: srv.URL, HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}
		st, err := p.Status(context.Background(), "cert-1")
		if err != nil || st.Status != tc.want {
			t.Fatalf("Passed body %s -> status %q err %v, want %q", tc.body, st.Status, err, tc.want)
		}
		if action != "DescribeFaceVerify" || version != "2019-03-07" {
			t.Fatalf("RPC headers action=%q version=%q", action, version)
		}
		if !strings.Contains(auth, "x-acs-action") || !strings.Contains(auth, "x-acs-version") {
			t.Fatalf("signature does not cover RPC headers: %s", auth)
		}
		if payload["SceneId"] != "scene-1" || payload["CertifyId"] != "cert-1" {
			t.Fatalf("DescribeFaceVerify payload = %#v", payload)
		}
	}
}

func TestAliyunStartRequiresIdentityFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"Code":"200","ResultObject":{"CertifyId":"cert-1","CertifyUrl":"https://verify"}}`)
	}))
	t.Cleanup(srv.Close)
	p, err := NewAliyunRealName(AliyunRealNameConfig{
		AccessKeyID: "id", AccessKeySecret: "sk", SceneID: "scene-1",
		BaseURL: srv.URL, HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Start(context.Background(), StartRequest{SubjectID: "sub", ReturnURL: "https://return"})
	if err == nil {
		t.Fatal("Start without cert name, cert no, and meta info succeeded")
	}

	var action, version string
	var payload map[string]string
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action = r.Header.Get("x-acs-action")
		version = r.Header.Get("x-acs-version")
		_ = json.NewDecoder(r.Body).Decode(&payload)
		_, _ = io.WriteString(w, `{"Code":"200","ResultObject":{"CertifyId":"cert-9","CertifyUrl":"https://verify"}}`)
	}))
	t.Cleanup(srv2.Close)
	p2, err := NewAliyunRealName(AliyunRealNameConfig{
		AccessKeyID: "id", AccessKeySecret: "sk", SceneID: "scene-1",
		BaseURL: srv2.URL, HTTPClient: srv2.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	start, err := p2.Start(context.Background(), StartRequest{
		SubjectID:   "sub",
		ReturnURL:   "https://return",
		CertName:    "\u5f20\u4e09",
		CertNo:      "110101199001011234",
		MetaInfo:    `{"zimVer":"3.0.0"}`,
		ProductCode: "ID_PRO",
		CertType:    "IDENTITY_CARD",
	})
	if err != nil {
		t.Fatal(err)
	}
	if start.ExternalID != "cert-9" {
		t.Fatalf("start = %+v", start)
	}
	if action != "InitFaceVerify" || version != "2019-03-07" {
		t.Fatalf("RPC headers action=%q version=%q", action, version)
	}
	for _, key := range []string{"CertName", "CertNo", "MetaInfo", "ProductCode", "CertType", "SceneId"} {
		if payload[key] == "" {
			t.Fatalf("InitFaceVerify missing %s in %#v", key, payload)
		}
	}
	if strings.Contains(payload["CertName"], "\n") {
		t.Fatalf("payload = %#v", payload)
	}
}
