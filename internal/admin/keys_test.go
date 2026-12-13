package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func testCertificate(t *testing.T, serial int64) (tls.Certificate, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestKeyRefreshReloadsCAFailsClosedAndRetiresKeys(t *testing.T) {
	firstCert, firstCA := testCertificate(t, 1)
	secondCert, secondCA := testCertificate(t, 2)
	var cert atomic.Pointer[tls.Certificate]
	cert.Store(&firstCert)
	var signingKey atomic.Pointer[rsa.PublicKey]
	sign := func() (string, *rsa.PublicKey) {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := signer.Sign([]byte(`{"sub":"test"}`))
		if err != nil {
			t.Fatal(err)
		}
		token, err := signature.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return token, &key.PublicKey
	}
	first, firstKey := sign()
	second, secondKey := sign()
	signingKey.Store(firstKey)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signingKey.Load(), Use: "sig"}}}); err != nil {
			t.Error(err)
		}
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*cert.Load()}}, nil
		},
	}
	server.StartTLS()
	defer server.Close()

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	keys := NewKeySet(server.URL, caFile, "").(*keySet)
	verify := func(token string, want bool) {
		t.Helper()
		_, err := keys.VerifySignature(context.Background(), token)
		if (err == nil) != want {
			t.Fatalf("verification success = %v, expected %v, error %v", err == nil, want, err)
		}
	}
	verify(first, false) // The private CA has yet to arrive.
	if err := os.WriteFile(caFile, firstCA, 0600); err != nil {
		t.Fatal(err)
	}
	keys.refreshAt = time.Time{}
	verify(first, true)

	cert.Store(&secondCert)
	signingKey.Store(secondKey)
	keys.refreshAt = time.Time{}
	verify(first, false) // Old keys cannot extend trust after a failed refresh.
	if err := os.WriteFile(caFile, secondCA, 0600); err != nil {
		t.Fatal(err)
	}
	keys.refreshAt = time.Time{}
	verify(second, true)
	verify(first, false)
}
