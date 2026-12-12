package quarantine

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func testStore(t *testing.T, objects ...runtime.Object) (*Store, Target) {
	t.Helper()
	pkg := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "uds.dev/v1alpha1", "kind": "Package",
		"metadata": map[string]any{"namespace": "fixture", "name": "app", "uid": "package-uid"},
	}}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "fixture", UID: "namespace-uid"}}
	objects = append(objects, ns)
	return &Store{
		Kube:    kubefake.NewSimpleClientset(objects...),
		Dynamic: dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), pkg), Namespace: "uds-killswitch",
		Eligible: map[string]string{"fixture": "app"},
	}, Target{Namespace: "fixture", Package: "app", PackageUID: "package-uid", NamespaceUID: "namespace-uid"}
}

func TestRequestIdentityAndReplay(t *testing.T) {
	ctx := context.Background()
	store, target := testStore(t)
	live, err := store.Resolve(ctx, "fixture", "app")
	if err != nil || live != target {
		t.Fatalf("resolve = %+v, %v", live, err)
	}
	stale := target
	stale.PackageUID = "previous"
	if err := store.Request(ctx, stale, true, "stale", time.Time{}); !errors.Is(err, ErrTarget) {
		t.Fatalf("stale activation error = %v", err)
	}

	alertTime := time.Now().Add(-time.Second)
	if err := store.Request(ctx, target, true, "Falco: test", alertTime); err != nil {
		t.Fatal(err)
	}
	if err := store.Request(ctx, target, false, "reviewed", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := store.Request(ctx, target, true, "Falco: replay", alertTime); err != nil {
		t.Fatal(err)
	}
	record, err := store.States().Get(ctx, string(target.NamespaceUID), metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	spec, _, err := Decode(record)
	if err != nil || spec.Quarantine || spec.Reason != "reviewed" {
		t.Fatalf("replayed alert changed intent: %+v, %v", spec, err)
	}
	if err := store.Request(ctx, stale, false, "stale release", time.Time{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale release error = %v", err)
	}
}

func TestRequestRetriesConflictAndRejectsMarkerCollision(t *testing.T) {
	ctx := context.Background()
	store, target := testStore(t)
	kube := store.Kube.(*kubefake.Clientset)
	ns, err := kube.CoreV1().Namespaces().Get(ctx, target.Namespace, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ns.Labels = map[string]string{Marker: "another-quarantine"}
	if _, err := kube.CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := store.Request(ctx, target, true, "test", time.Time{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("marker collision error = %v", err)
	}
	ns.Labels = nil
	if _, err := kube.CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := store.Request(ctx, target, true, "test", time.Time{}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	store.Dynamic.(*dynamicfake.FakeDynamicClient).PrependReactor("update", "quarantines",
		func(action ktesting.Action) (bool, runtime.Object, error) {
			calls++
			if calls == 1 {
				return true, nil, apierrors.NewConflict(Quarantines.GroupResource(), string(target.NamespaceUID), errors.New("test edit conflict"))
			}
			return false, nil, nil
		})
	if err := store.Request(ctx, target, false, "test release", time.Time{}); err != nil || calls != 2 {
		t.Fatalf("expected release retry, attempts=%d err=%v", calls, err)
	}
}

func TestReleaseRestoresOnlyOwnedSelector(t *testing.T) {
	ctx := context.Background()
	const owner = types.UID("state-uid")
	ours := guard(owner)
	ours.Namespace, ours.UID = "fixture", "guard-uid"
	app := &netv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "fixture", UID: "policy-uid", Annotations: map[string]string{"other": "changed"}},
		Spec: netv1.NetworkPolicySpec{Ingress: []netv1.NetworkPolicyIngressRule{{}}, PodSelector: metav1.LabelSelector{
			MatchLabels: map[string]string{"app": "server"},
			MatchExpressions: []metav1.LabelSelectorRequirement{
				{Key: SelectorKey, Operator: metav1.LabelSelectorOpIn, Values: []string{string(owner)}},
				{Key: "tier", Operator: metav1.LabelSelectorOpExists},
				{Key: SelectorKey, Operator: metav1.LabelSelectorOpNotIn, Values: []string{string(owner)}},
			},
		}},
	}
	unrelated := app.DeepCopy()
	unrelated.Name, unrelated.UID = "unrelated", "unrelated-uid"
	unrelated.Spec.PodSelector.MatchExpressions[0].Values = []string{"foreign"}
	unrelated.Spec.PodSelector.MatchExpressions[2].Values = []string{"foreign"}

	store, target := testStore(t, ours, app, unrelated)
	c := Controller{Store: store}
	kube := store.Kube.(*kubefake.Clientset)
	kube.PrependReactor("create", "networkpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
		req := action.(ktesting.CreateActionImpl)
		if len(req.GetCreateOptions().DryRun) != 0 {
			return true, req.GetObject(), nil
		}
		return false, nil, nil
	})
	phase, err := c.reconcile(ctx, owner, Spec{Target: target})
	if err != nil || phase != "Released" {
		t.Fatalf("release = %q, %v", phase, err)
	}
	policies := store.Kube.NetworkingV1().NetworkPolicies(target.Namespace)
	got, err := policies.Get(ctx, app.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !allows(got) || got.UID != app.UID || got.Annotations["other"] != "changed" ||
		len(got.Spec.PodSelector.MatchExpressions) != 1 || got.Spec.PodSelector.MatchExpressions[0].Key != "tier" {
		t.Fatalf("restored policy lost user fields: %+v", got)
	}
	if _, err := policies.Get(ctx, GuardName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("owned guard remains: %v", err)
	}
	got, err = policies.Get(ctx, unrelated.Name, metav1.GetOptions{})
	if err != nil || !suspended(got, "foreign") {
		t.Fatalf("unrelated policy was restored: %v", err)
	}
}

func TestProtectedTargets(t *testing.T) {
	for _, target := range []string{"falco/falco", "monitoring/monitoring", "istio-admin-gateway/test", "uds-killswitch/test", "uds-crds/test", "fixture/*"} {
		if _, err := ParseEligible([]string{target}, "uds-killswitch"); err == nil {
			t.Errorf("allowed %s", target)
		}
	}
	if _, err := ParseEligible([]string{"uds-example/app", "istio-example/app"}, "uds-killswitch"); err != nil {
		t.Fatalf("ordinary application namespace prefixes must remain eligible: %v", err)
	}
}

func TestDiscoveryAndProtection(t *testing.T) {
	ctx := context.Background()
	store, wanted := testStore(t)
	store.Eligible = nil
	if targets, err := store.Discover(ctx); err != nil || len(targets) != 1 || targets[0] != wanted {
		t.Fatalf("discover = %+v, %v", targets, err)
	}
	if target, err := store.Resolve(ctx, wanted.Namespace, ""); err != nil || target != wanted {
		t.Fatalf("resolve discovered namespace = %+v, %v", target, err)
	}
	packages := store.Dynamic.Resource(Packages).Namespace(wanted.Namespace)
	for _, owner := range []string{"core", "core-base", "core-monitoring", "core-runtime-security",
		"core-identity-authorization", "core-backup-restore", "core-logging", "core-portal", "core-metrics-server", "core-crds"} {
		pkg, err := packages.Get(ctx, wanted.Package, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		pkg.SetLabels(map[string]string{"zarf.dev/package": owner})
		if _, err := packages.Update(ctx, pkg, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Resolve(ctx, wanted.Namespace, ""); !errors.Is(err, ErrTarget) {
			t.Fatalf("resolve Core owner %s: %v", owner, err)
		}
		if targets, err := store.Discover(ctx); err != nil || len(targets) != 0 {
			t.Fatalf("discovered Core owner %s: %+v, %v", owner, targets, err)
		}
	}
	pkg, err := packages.Get(ctx, wanted.Package, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pkg.SetLabels(nil)
	if _, err := packages.Update(ctx, pkg, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	store.Eligible = map[string]string{"different": "app"}
	if targets, err := store.Discover(ctx); err != nil || len(targets) != 0 {
		t.Fatalf("ignored narrowing: %+v, %v", targets, err)
	}
	store.Eligible = nil
	ns, err := store.Kube.CoreV1().Namespaces().Get(ctx, wanted.Namespace, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ns.Labels = map[string]string{"zarf.dev/package": "core-base"}
	if _, err := store.Kube.CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Resolve(ctx, wanted.Namespace, ""); !errors.Is(err, ErrTarget) {
		t.Fatalf("resolve Core-owned namespace: %v", err)
	}
}
