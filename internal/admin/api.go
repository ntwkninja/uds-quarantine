package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/slaskawi/uds-killswitch/internal/quarantine"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

type Claims struct {
	Groups          []string `json:"groups"`
	AuthorizedParty string   `json:"azp"`
}

func VerifyOIDC(verifier *oidc.IDTokenVerifier, clientID string) func(context.Context, string) (Claims, error) {
	return func(ctx context.Context, raw string) (Claims, error) {
		token, err := verifier.Verify(ctx, raw)
		if err != nil {
			return Claims{}, err
		}
		if token.Subject == "" {
			return Claims{}, errors.New("missing OIDC token subject")
		}
		var claims Claims
		if err := token.Claims(&claims); err != nil {
			return Claims{}, err
		}
		if (len(token.Audience) != 1 || claims.AuthorizedParty != "") && claims.AuthorizedParty != clientID {
			return Claims{}, errors.New("unexpected OIDC authorized party")
		}
		return claims, nil
	}
}

type API struct {
	Store       *quarantine.Store
	Origin      *url.URL
	TokenHeader string
	Verify      func(context.Context, string) (Claims, error)
}

func (a API) Handler(ui fs.FS) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/packages", a.list)
	mux.HandleFunc("PUT /api/packages/{namespace}/{package}", a.change)
	mux.HandleFunc("GET /api/", http.NotFound)
	mux.Handle("GET /", http.FileServerFS(ui))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		if r.Host != a.Origin.Host {
			http.NotFound(w, r)
			return
		}
		tokens := r.Header.Values(a.TokenHeader)
		if len(tokens) != 1 {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		token, ok := strings.CutPrefix(tokens[0], "Bearer ")
		if !ok || token == "" || len(token) > 16<<10 || strings.ContainsAny(token, " ,\t\n") {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		claims, err := a.Verify(r.Context(), token)
		if err != nil {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		if !slices.Contains(claims.Groups, "/UDS Core/Admin") {
			http.Error(w, "administrator group required", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (a API) list(w http.ResponseWriter, r *http.Request) {
	states, err := a.Store.States().List(r.Context(), metav1.ListOptions{})
	if err != nil {
		a.failed(w, err)
		return
	}
	rows := make([]quarantine.Row, 0)
	stored := make(map[quarantine.Target]bool)
	locked := make(map[types.UID]bool)
	for _, state := range states.Items {
		spec, status, err := quarantine.Decode(&state)
		if err != nil {
			a.failed(w, err)
			return
		}
		ns, err := a.Store.Kube.CoreV1().Namespaces().Get(r.Context(), spec.Namespace, metav1.GetOptions{})
		if apierrors.IsNotFound(err) || (err == nil && ns.UID != spec.NamespaceUID) {
			continue
		}
		if err != nil {
			a.failed(w, err)
			return
		}
		if status.ObservedGeneration != state.GetGeneration() {
			status = quarantine.Status{Phase: "Pending"}
		}
		if status.Phase != "Released" {
			rows = append(rows, quarantine.Row{Spec: spec, Status: status})
			stored[spec.Target] = true
			locked[spec.NamespaceUID] = true
		} else {
			live, err := a.Store.Resolve(r.Context(), spec.Namespace, spec.Package)
			if err != nil && !errors.Is(err, quarantine.ErrTarget) {
				a.failed(w, err)
				return
			}
			if err == nil && live == spec.Target {
				rows = append(rows, quarantine.Row{Spec: spec, Status: status})
				stored[spec.Target] = true
			}
		}
	}
	targets, err := a.Store.Discover(r.Context())
	if err != nil {
		a.failed(w, err)
		return
	}
	for _, target := range targets {
		if !stored[target] && !locked[target.NamespaceUID] {
			ns, err := a.Store.Kube.CoreV1().Namespaces().Get(r.Context(), target.Namespace, metav1.GetOptions{})
			if err != nil {
				a.failed(w, err)
				return
			}
			status := quarantine.Status{Phase: "Ready"}
			if ns.Labels[quarantine.Marker] != "" {
				status = quarantine.Status{Phase: "Error", Message: "Namespace has a quarantine marker without a matching state."}
			}
			rows = append(rows, quarantine.Row{Spec: quarantine.Spec{Target: target}, Status: status})
		}
	}
	slices.SortFunc(rows, func(a, b quarantine.Row) int {
		return strings.Compare(a.Namespace, b.Namespace)
	})
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(rows); err != nil {
		slog.Warn("write package response", "error", err)
	}
}

func (a API) change(w http.ResponseWriter, r *http.Request) {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != a.Origin.String() {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		http.Error(w, "JSON request required", http.StatusUnsupportedMediaType)
		return
	}
	namespace, name := r.PathValue("namespace"), r.PathValue("package")
	if len(validation.IsDNS1123Label(namespace)) != 0 || len(validation.IsDNS1123Subdomain(name)) != 0 {
		http.Error(w, "invalid package identifier", http.StatusBadRequest)
		return
	}
	var input struct {
		NamespaceUID types.UID `json:"namespaceUID"`
		PackageUID   types.UID `json:"packageUID"`
		Quarantine   *bool     `json:"quarantine"`
		Reason       string    `json:"reason"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF ||
		input.Quarantine == nil || !validUID(input.NamespaceUID) || !validUID(input.PackageUID) || !quarantine.ValidReason(input.Reason) {
		http.Error(w, "invalid quarantine request", http.StatusBadRequest)
		return
	}
	target := quarantine.Target{Namespace: namespace, Package: name, NamespaceUID: input.NamespaceUID, PackageUID: input.PackageUID}
	err = a.Store.Request(r.Context(), target, *input.Quarantine, strings.TrimSpace(input.Reason), time.Time{})
	switch {
	case errors.Is(err, quarantine.ErrTarget), errors.Is(err, quarantine.ErrConflict):
		http.Error(w, err.Error(), http.StatusConflict)
	case err != nil:
		a.failed(w, err)
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

func validUID(uid types.UID) bool {
	return uid != "" && len(validation.IsDNS1123Label(string(uid))) == 0
}

func (a API) failed(w http.ResponseWriter, err error) {
	slog.Warn("admin API request failed", "error", err)
	http.Error(w, "Kubernetes request failed", http.StatusServiceUnavailable)
}
