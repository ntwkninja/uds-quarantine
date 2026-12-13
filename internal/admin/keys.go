package admin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
)

const keyLifetime = time.Minute

// NewKeySet refreshes verified signing keys and the mounted CA together.
// Once the cache expires, a successful HTTPS refresh is required.
func NewKeySet(jwksURL, caFile, dialAddress string) oidc.KeySet {
	return &keySet{url: jwksURL, caFile: caFile, dialAddress: dialAddress, gate: make(chan struct{}, 1)}
}

type keySet struct {
	url, caFile, dialAddress string
	gate                     chan struct{}
	refreshAt                time.Time
	keys                     oidc.StaticKeySet
	refreshErr               error
}

func (s *keySet) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	keys, err := s.current(ctx)
	if err != nil {
		return nil, err
	}
	return keys.VerifySignature(ctx, token)
}

func (s *keySet) current(ctx context.Context) (oidc.StaticKeySet, error) {
	select {
	case <-ctx.Done():
		return oidc.StaticKeySet{}, ctx.Err()
	case s.gate <- struct{}{}:
	}
	defer func() { <-s.gate }()
	if !time.Now().Before(s.refreshAt) {
		s.keys, s.refreshErr = s.fetch(ctx)
		if s.refreshErr != nil {
			s.refreshAt = time.Now().Add(2 * time.Second)
		} else {
			s.refreshAt = time.Now().Add(keyLifetime)
		}
	}
	return s.keys, s.refreshErr
}

func (s *keySet) fetch(ctx context.Context) (oidc.StaticKeySet, error) {
	certs, err := x509.SystemCertPool()
	if err != nil {
		certs = x509.NewCertPool()
	}
	if s.caFile != "" {
		raw, err := os.ReadFile(s.caFile)
		if !errors.Is(err, os.ErrNotExist) && (err != nil || !certs.AppendCertsFromPEM(raw)) {
			return oidc.StaticKeySet{}, errors.New("invalid OIDC CA bundle")
		}
	}
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: certs, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	if s.dialAddress != "" {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, s.dialAddress)
		}
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return oidc.StaticKeySet{}, err
	}
	res, err := client.Do(req)
	if err != nil {
		return oidc.StaticKeySet{}, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return oidc.StaticKeySet{}, fmt.Errorf("OIDC signing keys returned HTTP %d", res.StatusCode)
	}
	const maxJWKS = 256 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxJWKS+1))
	if err != nil {
		return oidc.StaticKeySet{}, err
	}
	var jwks jose.JSONWebKeySet
	if len(raw) > maxJWKS || json.Unmarshal(raw, &jwks) != nil {
		return oidc.StaticKeySet{}, errors.New("invalid OIDC signing key set")
	}
	var keys oidc.StaticKeySet
	for _, key := range jwks.Keys {
		if key.IsPublic() && (key.Use == "" || key.Use == "sig") && (key.Algorithm == "" || key.Algorithm == oidc.RS256) {
			keys.PublicKeys = append(keys.PublicKeys, key.Key)
		}
	}
	if len(keys.PublicKeys) == 0 {
		return oidc.StaticKeySet{}, errors.New("OIDC signing key set has no public signing keys")
	}
	return keys, nil
}
