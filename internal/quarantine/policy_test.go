package quarantine

import (
	"context"
	"fmt"
	"testing"

	netv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestAdmissionProbes(t *testing.T) {
	const owner = types.UID("state-uid")
	for _, tc := range []struct {
		name, deniedBy         string
		locked, mutate, wantOK bool
	}{
		{
			name: "both policies applied", locked: true, mutate: true, wantOK: true,
			deniedBy: "ValidatingAdmissionPolicy 'uds-killswitch-deny-allows' with binding 'uds-killswitch-deny-allows' denied request: quarantine requires suspended NetworkPolicy allows",
		},
		{name: "other admission rejection", locked: true, mutate: true, deniedBy: "another admission policy denied the request"},
		{name: "mutation not applied", locked: true},
		{name: "mutation still active after release", mutate: true},
		{name: "release observed", wantOK: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := kubefake.NewSimpleClientset()
			client.PrependReactor("create", "networkpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
				req := action.(ktesting.CreateActionImpl)
				policy := req.GetObject().(*netv1.NetworkPolicy)
				if len(req.GetCreateOptions().DryRun) != 1 {
					t.Fatal("admission probe must be dry-run")
				}
				if policy.Name == probeName && tc.deniedBy != "" {
					err := apierrors.NewForbidden(netv1.Resource("networkpolicies"), policy.Name, fmt.Errorf("admission rejected request"))
					err.ErrStatus.Details.Causes = []metav1.StatusCause{{Message: tc.deniedBy}}
					return true, nil, err
				}
				if tc.mutate && policy.Name != probeName {
					policy.Spec.PodSelector.MatchExpressions = []metav1.LabelSelectorRequirement{
						{Key: SelectorKey, Operator: metav1.LabelSelectorOpIn, Values: []string{string(owner)}},
						{Key: SelectorKey, Operator: metav1.LabelSelectorOpNotIn, Values: []string{string(owner)}},
					}
				}
				return true, policy, nil
			})
			err := checkAdmission(context.Background(), client.NetworkingV1().NetworkPolicies("fixture"), owner, tc.locked)
			if (err == nil) != tc.wantOK {
				t.Fatalf("checkAdmission = %v, want success %t", err, tc.wantOK)
			}
		})
	}
}
