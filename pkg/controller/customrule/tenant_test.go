package customrule

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	"github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

func validRule(ns string) *v1alpha1.CustomRule {
	return &v1alpha1.CustomRule{
		ObjectMeta: metav1.ObjectMeta{Name: "my-rule", Namespace: ns, Generation: 1},
		Spec: v1alpha1.CustomRuleSpec{RulePayload: v1alpha1.RulePayload{
			ID:          "my-rule",
			Title:       "My rule",
			Severity:    "medium",
			ScannerType: v1alpha1.ScannerTypeCEL,
			Expression:  "pods.items.size() >= 0",
			Inputs: []v1alpha1.InputPayload{{
				Name:                "pods",
				KubernetesInputSpec: v1alpha1.KubernetesInputSpec{APIVersion: "v1", Resource: "pods"},
			}},
			FailureReason: "never",
		}},
	}
}

func newTenantReconciler(t *testing.T, rule *v1alpha1.CustomRule) *CustomRuleReconciler {
	t.Helper()
	s := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(s))
	require.NoError(t, apis.AddToScheme(s))
	c := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(&v1alpha1.CustomRule{}).WithObjects(rule).Build()
	return &CustomRuleReconciler{Client: c, Scheme: s}
}

func reconcileRule(t *testing.T, r *CustomRuleReconciler, rule *v1alpha1.CustomRule) *v1alpha1.CustomRule {
	t.Helper()
	key := types.NamespacedName{Name: rule.Name, Namespace: rule.Namespace}
	_, err := r.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	found := &v1alpha1.CustomRule{}
	require.NoError(t, r.Get(context.TODO(), key, found))
	return found
}

func TestTenantCustomRuleFromWhileRestrictedIsNotUsedUntilItChanges(t *testing.T) {
	common.SetTenantNamespacePolicy("auto")
	common.SetBuiltinRolesWriteAccess(true, nil)
	t.Cleanup(common.ResetTenantNamespacePolicy)

	rule := validRule("team-a")
	r := newTenantReconciler(t, rule)

	// While restricted, the rule is validated as usual and recorded.
	found := reconcileRule(t, r, rule)
	assert.Equal(t, v1alpha1.CustomRulePhaseReady, found.Status.Phase)
	assert.Equal(t, int64(1), found.Status.RestrictedGeneration)

	// OLM role aggregation is turned off: the rule hasn't changed since.
	common.SetBuiltinRolesWriteAccess(false, nil)
	found = reconcileRule(t, r, rule)
	assert.Equal(t, v1alpha1.CustomRulePhaseError, found.Status.Phase)
	assert.Contains(t, found.Status.ErrorMessage, "CustomRule team-a/my-rule is not used: tenant namespaces are no longer restricted, "+
		"but the CustomRule hasn't changed since they were.")
	assert.Contains(t, found.Status.ErrorMessage, "change its spec, or delete and re-create it")
	assert.Equal(t, int64(1), found.Status.RestrictedGeneration)

	// The status is written once.
	rv := found.ResourceVersion
	found = reconcileRule(t, r, rule)
	assert.Equal(t, rv, found.ResourceVersion)

	// A content admin of the namespace changes it.
	found.Spec.Title = "My changed rule"
	found.Generation = 2
	require.NoError(t, r.Update(context.TODO(), found))
	found = reconcileRule(t, r, rule)
	assert.Equal(t, v1alpha1.CustomRulePhaseReady, found.Status.Phase)
	assert.Empty(t, found.Status.ErrorMessage)
	assert.Zero(t, found.Status.RestrictedGeneration)

	// Restricted again, and lifted again.
	common.SetBuiltinRolesWriteAccess(true, nil)
	found = reconcileRule(t, r, rule)
	assert.Equal(t, v1alpha1.CustomRulePhaseReady, found.Status.Phase)
	assert.Equal(t, int64(2), found.Status.RestrictedGeneration)
	common.SetBuiltinRolesWriteAccess(false, nil)
	found = reconcileRule(t, r, rule)
	assert.Equal(t, v1alpha1.CustomRulePhaseError, found.Status.Phase)
	assert.Equal(t, int64(2), found.Status.RestrictedGeneration)
}

func TestCustomRuleCreatedAfterTheLiftIsUsed(t *testing.T) {
	common.SetTenantNamespacePolicy("auto")
	common.SetBuiltinRolesWriteAccess(false, nil)
	t.Cleanup(common.ResetTenantNamespacePolicy)

	rule := validRule("team-a")
	found := reconcileRule(t, newTenantReconciler(t, rule), rule)
	assert.Equal(t, v1alpha1.CustomRulePhaseReady, found.Status.Phase)
	assert.Zero(t, found.Status.RestrictedGeneration)
}

func TestOperatorNamespaceCustomRuleIsNeverRecorded(t *testing.T) {
	common.SetTenantNamespacePolicy("restricted")
	t.Cleanup(common.ResetTenantNamespacePolicy)

	rule := validRule(common.GetComplianceOperatorNamespace())
	found := reconcileRule(t, newTenantReconciler(t, rule), rule)
	assert.Equal(t, v1alpha1.CustomRulePhaseReady, found.Status.Phase)
	assert.Zero(t, found.Status.RestrictedGeneration)
}
