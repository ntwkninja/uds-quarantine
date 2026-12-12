package quarantine

import (
	"context"
	"errors"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	networkingclient "k8s.io/client-go/kubernetes/typed/networking/v1"
)

const (
	Marker      = "killswitch.uds.dev/quarantine"
	SelectorKey = "killswitch.uds.dev/suspended"
	GuardName   = "uds-killswitch-deny"
	probePrefix = "uds-killswitch-probe-"
	probeName   = "uds-killswitch-validation-probe"
	probeDenial = "ValidatingAdmissionPolicy 'uds-killswitch-deny-allows' with binding 'uds-killswitch-deny-allows' denied request: quarantine requires suspended NetworkPolicy allows"
)

var errAdmissionPending = errors.New("waiting for admission policy to observe the namespace")

func allows(p *networkingv1.NetworkPolicy) bool {
	return len(p.Spec.Ingress) != 0 || len(p.Spec.Egress) != 0
}

func suspended(p *networkingv1.NetworkPolicy, owner types.UID) bool {
	var in, notIn bool
	for _, expr := range p.Spec.PodSelector.MatchExpressions {
		if expr.Key == SelectorKey && slices.Equal(expr.Values, []string{string(owner)}) {
			in = in || expr.Operator == metav1.LabelSelectorOpIn
			notIn = notIn || expr.Operator == metav1.LabelSelectorOpNotIn
		}
	}
	return in && notIn
}

func hasReserved(p *networkingv1.NetworkPolicy) bool {
	return slices.ContainsFunc(p.Spec.PodSelector.MatchExpressions, func(expr metav1.LabelSelectorRequirement) bool {
		return expr.Key == SelectorKey
	})
}

func stripSuspension(p *networkingv1.NetworkPolicy, owner types.UID) {
	exprs := p.Spec.PodSelector.MatchExpressions
	p.Spec.PodSelector.MatchExpressions = slices.DeleteFunc(exprs, func(expr metav1.LabelSelectorRequirement) bool {
		return expr.Key == SelectorKey && slices.Equal(expr.Values, []string{string(owner)}) &&
			(expr.Operator == metav1.LabelSelectorOpIn || expr.Operator == metav1.LabelSelectorOpNotIn)
	})
}

func guard(owner types.UID) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: GuardName, Annotations: map[string]string{Marker: string(owner)}},
		Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{
			networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress,
		}},
	}
}

func ensureGuard(ctx context.Context, policies networkingclient.NetworkPolicyInterface, owner types.UID) error {
	want := guard(owner)
	existing, err := policies.Get(ctx, GuardName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = policies.Create(ctx, want, metav1.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}
	if existing.Annotations[Marker] != string(owner) {
		return errors.New("deny policy name is already in use")
	}
	if apiequality.Semantic.DeepEqual(existing.Spec, want.Spec) {
		return nil
	}
	existing.Spec = want.Spec
	_, err = policies.Update(ctx, existing, metav1.UpdateOptions{})
	return err
}

func checkAdmission(ctx context.Context, policies networkingclient.NetworkPolicyInterface, owner types.UID, locked bool) error {
	probe := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{GenerateName: probePrefix},
		Spec: networkingv1.NetworkPolicySpec{
			Ingress: []networkingv1.NetworkPolicyIngressRule{{}},
		},
	}
	opts := metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}
	result, err := policies.Create(ctx, probe, opts)
	if err != nil {
		return fmt.Errorf("probe mutation: %w", err)
	}
	if (locked && !suspended(result, owner)) || (!locked && hasReserved(result)) {
		return errAdmissionPending
	}
	if locked {
		probe.GenerateName, probe.Name = "", probeName
		_, err := policies.Create(ctx, probe, opts)
		if err == nil {
			return errAdmissionPending
		}
		if !apierrors.IsForbidden(err) && !apierrors.IsInvalid(err) {
			return fmt.Errorf("probe validation: %w", err)
		}
		var status apierrors.APIStatus
		if !errors.As(err, &status) || status.Status().Details == nil || !slices.ContainsFunc(status.Status().Details.Causes, func(c metav1.StatusCause) bool {
			return c.Message == probeDenial
		}) {
			return fmt.Errorf("probe validation: %w", err)
		}
	}
	return nil
}

func (c *Controller) changeMarker(ctx context.Context, ns *corev1.Namespace, owner string) error {
	copy := ns.DeepCopy()
	if copy.Labels == nil {
		copy.Labels = make(map[string]string)
	}
	if owner == "" {
		delete(copy.Labels, Marker)
	} else {
		copy.Labels[Marker] = owner
	}
	_, err := c.Kube.CoreV1().Namespaces().Update(ctx, copy, metav1.UpdateOptions{})
	return err
}
