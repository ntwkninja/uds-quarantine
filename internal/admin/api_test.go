package admin

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/slaskawi/uds-quarantine/internal/quarantine"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

func TestAdminBoundary(t *testing.T) {
	const origin = "https://quarantine.admin.uds.dev"
	const issuer = "https://sso.uds.dev/realms/uds"
	const audience = "uds-quarantine"
	const body = `{"namespaceUID":"ns-uid","packageUID":"pkg-uid","quarantine":true,"revision":{"uid":"","generation":0},"reason":"Test alert"}`
	validReason := strings.Repeat("🟢", 256)
	escapedReason := strings.Repeat(`\ud83d\udfe2`, 256)
	ctx := context.Background()
	pkg := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "uds.dev/v1alpha1", "kind": "Package",
		"metadata": map[string]any{"namespace": "fixture", "name": "app", "uid": "pkg-uid"},
	}}
	store := &quarantine.Store{
		Kube:    kubefake.NewSimpleClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "fixture", UID: "ns-uid"}}),
		Dynamic: dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), pkg), Namespace: "uds-quarantine",
		Eligible: map[string]string{"fixture": "app"},
	}
	parsedOrigin, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	verify := VerifyOIDC(oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, &oidc.Config{
		ClientID: audience, SupportedSigningAlgs: []string{oidc.RS256},
	}), audience)
	handler := API{Origin: parsedOrigin, TokenHeader: "Authorization", Store: store, Verify: verify}.Handler(fstest.MapFS{
		"index.html": {Data: []byte("admin page")},
	})
	makeToken := func(key *rsa.PrivateKey, groups []string, client, tokenIssuer string, expires time.Time) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
		if err != nil {
			t.Fatal(err)
		}
		token, err := jwt.Signed(signer).Claims(jwt.Claims{
			Issuer: tokenIssuer, Subject: "test-admin", Audience: jwt.Audience{client}, Expiry: jwt.NewNumericDate(expires),
		}).Claims(Claims{Groups: groups}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	adminGroup := []string{"/UDS Core/Admin"}
	expires := time.Now().Add(time.Hour)
	adminToken := makeToken(key, adminGroup, audience, issuer, expires)

	for _, tc := range []struct {
		name, token, from, payload, contentType string
		want                                    int
	}{
		{"missing token", "", origin, body, "application/json", 401},
		{"forged signature", makeToken(otherKey, adminGroup, audience, issuer, expires), origin, body, "application/json", 401},
		{"wrong audience", makeToken(key, adminGroup, "uds-portal", issuer, expires), origin, body, "application/json", 401},
		{"wrong issuer", makeToken(key, adminGroup, audience, "https://example.test", expires), origin, body, "application/json", 401},
		{"expired", makeToken(key, adminGroup, audience, issuer, time.Now().Add(-time.Hour)), origin, body, "application/json", 401},
		{"nested group", makeToken(key, []string{"/UDS Core/Admin/Other"}, audience, issuer, expires), origin, body, "application/json", 403},
		{"wrong origin", adminToken, "https://other.example.test", body, "application/json", 403},
		{"missing origin", adminToken, "", body, "application/json", 403},
		{"form post", adminToken, origin, body, "text/plain", 415},
		{"unknown field", adminToken, origin, strings.Replace(body, `"reason"`, `"selector"`, 1), "application/json", 400},
		{"multiple JSON documents", adminToken, origin, body + "{}", "application/json", 400},
		{"oversized body", adminToken, origin, strings.Repeat(" ", 4200) + body, "application/json", 400},
		{"stale package", adminToken, origin, strings.Replace(body, "pkg-uid", "old-uid", 1), "application/json", 409},
		{"stale revision", adminToken, origin, strings.Replace(body, `"uid":"","generation":0`, `"uid":"previous-incident","generation":1`, 1), "application/json", 409},
		{"too many code points", adminToken, origin, strings.Replace(body, "Test alert", validReason+"🟢", 1), "application/json", 400},
		{"valid Unicode reason", adminToken, origin, strings.Replace(body, "Test alert", escapedReason, 1), "application/json", 202},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, origin+"/api/packages/fixture/app", strings.NewReader(tc.payload))
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			req.Header.Set("X-Forwarded-Groups", "/UDS Core/Admin")
			req.Header.Set("Content-Type", tc.contentType)
			if tc.from != "" {
				req.Header.Set("Origin", tc.from)
			}
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			if res.Code != tc.want {
				t.Fatalf("got %d, want %d: %s", res.Code, tc.want, res.Body)
			}
		})
	}
	state, err := store.States().Get(ctx, "ns-uid", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	spec, _, err := quarantine.Decode(state)
	if err != nil || !spec.Quarantine || spec.Reason != validReason {
		t.Fatalf("unexpected stored intent: %+v, %v", spec, err)
	}

	for _, tc := range []struct {
		url, token string
		want       int
	}{
		{"https://other.example.test/", adminToken, 404},
		{origin + "/", "", 401},
		{origin + "/", adminToken, 200},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.url, nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != tc.want {
			t.Errorf("%s got %d, want %d", tc.url, res.Code, tc.want)
		}
	}
}
