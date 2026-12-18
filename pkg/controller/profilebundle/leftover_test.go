package profilebundle

import (
	"context"
	"errors"
	"strings"
	"testing"

	compliancev1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

const otherImage = "registry.example.com/custom/content:v2"

// changeBundle sets the content image of the tenant bundle pb as a user
// would, which gives it a new generation.
func changeBundle(t *testing.T, r *ReconcileProfileBundle, pb *compliancev1alpha1.ProfileBundle, image string) {
	t.Helper()
	found := getBundle(t, r, pb)
	found.Spec.ContentImage = image
	found.Generation++
	if err := r.Client.Update(context.TODO(), found); err != nil {
		t.Fatal(err)
	}
}

// expectRefused checks that pb is not parsed, with a message that has want,
// and that its status records generation.
func expectRefused(t *testing.T, r *ReconcileProfileBundle, pb *compliancev1alpha1.ProfileBundle, generation int64, want ...string) {
	t.Helper()
	if parserWorkload(t, r, pb) != nil {
		t.Fatal("the bundle must get no parser workload")
	}
	found := getBundle(t, r, pb)
	if found.Status.DataStreamStatus != compliancev1alpha1.DataStreamInvalid {
		t.Errorf("the bundle must be INVALID, got %s", found.Status.DataStreamStatus)
	}
	if cond := found.Status.Conditions.GetCondition("Ready"); cond == nil || cond.Reason != untrustedContentReason {
		t.Errorf("the Ready condition must say the content is untrusted, got %+v", cond)
	}
	if found.Status.RestrictedGeneration != generation {
		t.Errorf("the status must record generation %d, got %d", generation, found.Status.RestrictedGeneration)
	}
	for _, w := range want {
		if !strings.Contains(found.Status.ErrorMessage, w) {
			t.Errorf("the message must mention %q: %s", w, found.Status.ErrorMessage)
		}
	}
}

// expectParsed checks that pb gets a parser workload for image, and that its
// status records nothing.
func expectParsed(t *testing.T, r *ReconcileProfileBundle, pb *compliancev1alpha1.ProfileBundle, image string) {
	t.Helper()
	depl := parserWorkload(t, r, pb)
	if depl == nil {
		t.Fatal("the bundle must get a parser workload")
	}
	if got := contentImageOf(depl); got != image {
		t.Errorf("the parser must run %s, got %s", image, got)
	}
	found := getBundle(t, r, pb)
	if found.Status.RestrictedGeneration != 0 {
		t.Errorf("the record must be cleared, got %d", found.Status.RestrictedGeneration)
	}
	if found.Status.DataStreamStatus == compliancev1alpha1.DataStreamInvalid {
		t.Errorf("the bundle must not be INVALID: %s", found.Status.ErrorMessage)
	}
}

func TestTenantBundleRefusedWhileRestrictedStaysInertUntilItChanges(t *testing.T) {
	withTenantPolicy(t, "auto", true)
	pb := newBundle(tenantNs, "custom", customImage, ocp4File)
	pb.Generation = 1
	r := newTestReconciler(t, pb)

	reconcileBundle(t, r, pb)
	expectRefused(t, r, pb, 1, "while tenant namespaces are restricted",
		"Tenant namespaces are restricted because the built-in edit/admin roles can write Compliance Operator resources")

	// OLM role aggregation is turned off: the bundle hasn't changed since.
	common.SetBuiltinRolesWriteAccess(false, nil)
	reconcileBundle(t, r, pb)
	expectRefused(t, r, pb, 1,
		"tenant namespaces are no longer restricted, but the bundle hasn't changed since its content was refused while they were",
		"there is no ProfileBundle "+common.GetComplianceOperatorNamespace()+"/custom",
		"doesn't take effect when the restriction lifts",
		"change its spec, or delete and re-create it")

	// A content admin of the namespace changes it.
	changeBundle(t, r, pb, otherImage)
	reconcileBundle(t, r, pb)
	expectParsed(t, r, pb, otherImage)

	// Role aggregation is turned on again.
	common.SetBuiltinRolesWriteAccess(true, nil)
	reconcileBundle(t, r, pb)
	expectRefused(t, r, pb, 2, "while tenant namespaces are restricted")

	// And off again.
	common.SetBuiltinRolesWriteAccess(false, nil)
	reconcileBundle(t, r, pb)
	expectRefused(t, r, pb, 2, "hasn't changed since its content was refused")

	changeBundle(t, r, pb, customImage)
	reconcileBundle(t, r, pb)
	expectParsed(t, r, pb, customImage)
}

func TestTenantBundleRefusedWhileRestrictedStaysInertWhenUnrestricted(t *testing.T) {
	withTenantPolicy(t, "restricted", false)
	pb := newBundle(tenantNs, "custom", customImage, ocp4File)
	pb.Generation = 3
	r := newTestReconciler(t, pb)
	reconcileBundle(t, r, pb)
	expectRefused(t, r, pb, 3, "because TENANT_NAMESPACE_POLICY=restricted")

	// The operator restarts with TENANT_NAMESPACE_POLICY=unrestricted.
	common.SetTenantNamespacePolicy("unrestricted")
	reconcileBundle(t, r, pb)
	expectRefused(t, r, pb, 3, "hasn't changed since its content was refused")
}

func TestBundleOfAnotherNamespaceIsParsedInAnAllNamespacesInstall(t *testing.T) {
	withTenantPolicy(t, "restricted", true)
	common.SetTenantNamespacesWatched(false)
	pb := newBundle(tenantNs, "custom", customImage, ocp4File)
	pb.Generation = 1
	r := newTestReconciler(t, pb)
	reconcileBundle(t, r, pb)
	expectParsed(t, r, pb, customImage)
}

func TestTenantBundleRefusedWhileTheRolesCantBeReadIsNotRecorded(t *testing.T) {
	withTenantPolicy(t, "auto", false)
	common.SetBuiltinRolesWriteAccess(false, errors.New("forbidden"))
	pb := newBundle(tenantNs, "custom", customImage, ocp4File)
	pb.Generation = 1
	r := newTestReconciler(t, pb)
	reconcileBundle(t, r, pb)
	// Tenant namespaces are restricted, but nothing is recorded.
	expectRefused(t, r, pb, 0, "couldn't be read (forbidden)")

	// The roles can be read again, and can't write Compliance Operator
	// resources.
	common.SetBuiltinRolesWriteAccess(false, nil)
	reconcileBundle(t, r, pb)
	expectParsed(t, r, pb, customImage)
}

func TestTenantBundleCreatedAfterTheLiftIsParsed(t *testing.T) {
	withTenantPolicy(t, "auto", false)
	pb := newBundle(tenantNs, "custom", customImage, ocp4File)
	pb.Generation = 1
	r := newTestReconciler(t, pb)
	reconcileBundle(t, r, pb)
	expectParsed(t, r, pb, customImage)
}

func TestTenantBundleWithOperatorContentIsNotRecorded(t *testing.T) {
	withTenantPolicy(t, "auto", true)
	anchor := newBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, ocp4File)
	pb := newBundle(tenantNs, "ocp4", trustedImage, ocp4File)
	pb.Generation = 1
	r := newTestReconciler(t, anchor, pb)
	reconcileBundle(t, r, pb)
	expectParsed(t, r, pb, trustedImage)

	common.SetBuiltinRolesWriteAccess(false, nil)
	reconcileBundle(t, r, pb)
	expectParsed(t, r, pb, trustedImage)
}

func TestTenantBundleRefusedWhileRestrictedIsParsedWithOperatorContent(t *testing.T) {
	withTenantPolicy(t, "auto", true)
	pb := newBundle(tenantNs, "ocp4", trustedImage, ocp4File)
	pb.Generation = 1
	r := newTestReconciler(t, pb)
	reconcileBundle(t, r, pb)
	expectRefused(t, r, pb, 1, "there is no ProfileBundle")

	// After the lift, an administrator creates the bundle in the operator
	// namespace with that content: the tenant bundle has content that tenant
	// namespaces may use even while restricted, so it is parsed, and the
	// record stays for as long as the bundle doesn't change.
	common.SetBuiltinRolesWriteAccess(false, nil)
	anchor := newBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, ocp4File)
	if err := r.Client.Create(context.TODO(), anchor); err != nil {
		t.Fatal(err)
	}
	reconcileBundle(t, r, pb)
	if parserWorkload(t, r, pb) == nil {
		t.Fatal("the bundle must get a parser workload")
	}
	if got := getBundle(t, r, pb).Status.RestrictedGeneration; got != 1 {
		t.Errorf("the record must stay, got %d", got)
	}

	// The administrator changes the content of the operator namespace.
	anchor = getBundle(t, r, anchor)
	anchor.Spec.ContentImage = otherImage
	if err := r.Client.Update(context.TODO(), anchor); err != nil {
		t.Fatal(err)
	}
	reconcileBundle(t, r, pb)
	expectRefused(t, r, pb, 1, "the spec of ProfileBundle "+common.GetComplianceOperatorNamespace()+"/ocp4 differs")
}
