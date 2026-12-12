package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/slaskawi/uds-killswitch/internal/admin"
	"github.com/slaskawi/uds-killswitch/internal/falco"
	"github.com/slaskawi/uds-killswitch/internal/quarantine"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

func get(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func jsonList(key string) ([]string, error) {
	var values []string
	if err := json.Unmarshal([]byte(get(key, "[]")), &values); err != nil {
		return nil, fmt.Errorf("%s must be a JSON string array: %w", key, err)
	}
	return values, nil
}

func httpsURL(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, errors.New("expected an HTTPS URL without credentials, query, or fragment")
	}
	return u, nil
}

func oidcVerifier(ctx context.Context, issuer *url.URL, audience string) *oidc.IDTokenVerifier {
	certs, err := x509.SystemCertPool()
	if err != nil {
		certs = x509.NewCertPool()
	}
	if file := os.Getenv("OIDC_CA_FILE"); file != "" {
		raw, err := os.ReadFile(file)
		if !errors.Is(err, os.ErrNotExist) && (err != nil || !certs.AppendCertsFromPEM(raw)) {
			slog.Error("read OIDC CA bundle", "error", err)
			return nil
		}
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: certs, MinVersion: tls.VersionTLS12},
	}
	if address := os.Getenv("OIDC_DIAL_ADDRESS"); address != "" {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		}
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(ctx, client), issuer.String()+"/protocol/openid-connect/certs")
	return oidc.NewVerifier(issuer.String(), keys, &oidc.Config{
		ClientID: audience, SupportedSigningAlgs: []string{oidc.RS256},
	})
}

func run(ctx context.Context, args []string) error {
	setup := len(args) == 1 && args[0] == "setup-falco"
	if len(args) != 0 && !setup {
		return errors.New("usage: killswitch [setup-falco]")
	}
	cfg, err := rest.InClusterConfig()
	if setup {
		cfg, err = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
			clientcmd.NewDefaultClientConfigLoadingRules(), &clientcmd.ConfigOverrides{
				CurrentContext: os.Getenv("KUBE_CONTEXT"),
			}).ClientConfig()
	}
	if err != nil {
		return err
	}
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	source := falco.Source{
		Kube: kube, Namespace: get("FALCO_NAMESPACE", "falco"), DaemonSet: get("FALCO_DAEMONSET", "falco"),
		Container: get("FALCO_CONTAINER", "falco"), ConfigMap: get("FALCO_CONFIGMAP", "falco"),
	}
	if setup {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		count, err := source.Validate(ctx)
		if err == nil {
			fmt.Printf("Falco ConfigMap enables JSON stdout with output_fields. Running log sources: %d.\n", count)
			fmt.Println("The consumer checks the Kubernetes log timestamp and live pod and container identity.")
		}
		return err
	}
	origin, err := httpsURL(os.Getenv("ADMIN_ORIGIN"))
	if err != nil || origin.Path != "" {
		return errors.New("ADMIN_ORIGIN must be an HTTPS origin without a path")
	}
	issuer, err := httpsURL(os.Getenv("OIDC_ISSUER"))
	if err != nil {
		return fmt.Errorf("OIDC_ISSUER: %w", err)
	}
	audience := get("OIDC_CLIENT_ID", "uds-killswitch")
	verifier := oidcVerifier(ctx, issuer, audience)
	if verifier == nil {
		return errors.New("unable to configure OIDC verification")
	}

	namespace := os.Getenv("POD_NAMESPACE")
	if namespace == "" {
		return errors.New("POD_NAMESPACE is required")
	}
	entries, err := jsonList("ELIGIBLE_PACKAGES")
	if err != nil {
		return err
	}
	eligible, err := quarantine.ParseEligible(entries, namespace)
	if err != nil {
		return err
	}
	dynamicClient, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}
	store := &quarantine.Store{Kube: kube, Dynamic: dynamicClient, Namespace: namespace, FalcoNamespace: source.Namespace, Eligible: eligible}
	controller := quarantine.Controller{Store: store}
	if get("FALCO_ENABLED", "true") == "true" {
		rules, err := jsonList("FALCO_RULES")
		if err != nil {
			return err
		}
		filter, err := falco.NewFilter(get("FALCO_PRIORITY", "debug"), rules)
		if err != nil {
			return err
		}
		go source.Run(ctx, store, filter)
	}
	api := admin.API{
		Store: store, Origin: origin, TokenHeader: get("OIDC_TOKEN_HEADER", "Authorization"),
		Verify: admin.VerifyOIDC(verifier, audience),
	}
	server := &http.Server{
		Addr: ":8080", Handler: api.Handler(os.DirFS("/ui")),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10,
	}
	errs := make(chan error, 2)
	go func() { errs <- controller.Run(ctx) }()
	go func() { errs <- server.ListenAndServe() }()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("kill-switch failed", "error", err)
		os.Exit(1)
	}
}
