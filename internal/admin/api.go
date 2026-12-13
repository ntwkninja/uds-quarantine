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
	"github.com/slaskawi/uds-quarantine/internal/quarantine"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

type Claims struct {
	Issuer          string   `json:"-"`
	Subject         string   `json:"-"`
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
		claims.Issuer, claims.Subject = token.Issuer, token.Subject
		return claims, nil
	}
}

type API struct {
	Store       *quarantine.Store
	Origin      *url.URL
	TokenHeader string
	Verify      func(context.Context, string) (Claims, error)
}

type claimsKey struct{}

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
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		claims, err := a.Verify(ctx, token)
		if err != nil {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		if !slices.Contains(claims.Groups, "/UDS Core/Admin") {
			http.Error(w, "administrator group required", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(ctx, claimsKey{}, claims)))
	})
}

func (a API) list(w http.ResponseWriter, r *http.Request) {
	states, err := a.Store.States().List(r.Context(), metav1.ListOptions{})
	if err != nil {
		a.failed(w, err)
		return
	}
	inventory, err := a.Store.Discover(r.Context())
	if err != nil {
		a.failed(w, err)
		return
	}
	rows := make([]quarantine.Row, 0)
	revisions := make(map[types.UID]quarantine.Revision)
	for _, state := range states.Items {
		spec, status, err := quarantine.Decode(&state)
		if err != nil {
			a.failed(w, err)
			return
		}
		ns, ok := inventory[spec.Namespace]
		if !ok || ns.UID != spec.NamespaceUID {
			continue
		}
		revision := quarantine.Revision{UID: state.GetUID(), Generation: state.GetGeneration()}
		revisions[ns.UID] = revision
		if status.ObservedGeneration != state.GetGeneration() {
			status = quarantine.Status{Phase: "Pending"}
		}
		if status.Phase != "Released" || ns.Target == spec.Target {
			rows = append(rows, quarantine.Row{Spec: spec, Status: status, Revision: revision})
			delete(inventory, spec.Namespace)
		}
	}
	for _, ns := range inventory {
		if ns.Target.PackageUID == "" {
			continue
		}
		status := quarantine.Status{Phase: "Ready"}
		if ns.Marker != "" {
			status = quarantine.Status{Phase: "Error", Message: "Namespace has a quarantine marker without a matching state."}
		}
		rows = append(rows, quarantine.Row{Spec: quarantine.Spec{Target: ns.Target}, Status: status, Revision: revisions[ns.UID]})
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
		NamespaceUID types.UID            `json:"namespaceUID"`
		PackageUID   types.UID            `json:"packageUID"`
		Quarantine   *bool                `json:"quarantine"`
		Reason       string               `json:"reason"`
		Revision     *quarantine.Revision `json:"revision"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF ||
		input.Quarantine == nil || input.Revision == nil ||
		(*input.Revision != (quarantine.Revision{}) && (!validUID(input.Revision.UID) || input.Revision.Generation < 1)) || !validUID(input.NamespaceUID) || !validUID(input.PackageUID) || !quarantine.ValidReason(input.Reason) {
		http.Error(w, "invalid quarantine request", http.StatusBadRequest)
		return
	}
	target := quarantine.Target{Namespace: namespace, Package: name, NamespaceUID: input.NamespaceUID, PackageUID: input.PackageUID}
	claims, _ := r.Context().Value(claimsKey{}).(Claims)
	err = a.Store.Request(r.Context(), target, *input.Quarantine, strings.TrimSpace(input.Reason), time.Time{},
		&quarantine.ManualDecision{Revision: *input.Revision, Issuer: claims.Issuer, Subject: claims.Subject})
	switch {
	case errors.Is(err, quarantine.ErrTarget), errors.Is(err, quarantine.ErrConflict), errors.Is(err, quarantine.ErrRevision):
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
