package authorization_e2e

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/tests/e2e/framework"
)

// createRemediation creates the remediation and deletes it when the test
// finishes, unless keep is set: the remediation is handed to a later state
// group, which deletes it.
func createRemediation(t *testing.T, rem *compv1alpha1.ComplianceRemediation, keep bool) {
	t.Helper()
	f := framework.Global
	if err := f.Client.Create(context.TODO(), rem, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if keep {
			return
		}
		if err := f.Client.Delete(context.TODO(), rem); err != nil {
			t.Logf("deleting the remediation: %v", err)
		}
	})
}

// setRemediationApply sets spec.apply of the remediation.
func setRemediationApply(t *testing.T, ns, name string, apply bool) {
	t.Helper()
	f := framework.Global
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		rem, err := f.GetRemediation(ns, name)
		if err != nil {
			return err
		}
		rem.Spec.Apply = apply
		return f.Client.Update(context.TODO(), rem)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// getRemediationState returns the application state of the remediation.
func getRemediationState(t *testing.T, ns, name string) compv1alpha1.RemediationApplicationState {
	t.Helper()
	f := framework.Global
	rem, err := f.GetRemediation(ns, name)
	if err != nil {
		t.Fatal(err)
	}
	return rem.Status.ApplicationState
}

// tenantRemediationIsNotApplied checks what the operator does with a
// remediation of an unauthorized tenant namespace: the object is not
// applied, the status says how to authorize the namespace, an event tells
// the user, and a remediation of the operator namespace is applied as
// always.
func tenantRemediationIsNotApplied(t *testing.T, ns string) {
	f := framework.Global
	rem := f.NewConfigMapRemediation(ns, "rem-tenant-refused", "rem-tenant-refused-cm", true)
	createRemediation(t, rem, false)

	if err := f.WaitForRemediationMessage(ns, rem.Name, "requires authorization"); err != nil {
		t.Fatal(err)
	}
	found, err := f.GetRemediation(ns, rem.Name)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(found.Status.ErrorMessage, "Applying or removing remediations") ||
		!contains(found.Status.ErrorMessage, ns) ||
		!contains(found.Status.ErrorMessage, framework.AuthorizedNamespacesEnvVar) {
		t.Fatalf("the refusal doesn't say how to authorize %s: %q", ns, found.Status.ErrorMessage)
	}
	if found.Status.ApplicationState != compv1alpha1.RemediationNotApplied {
		t.Fatalf("the refused remediation is %s", found.Status.ApplicationState)
	}
	f.AssertNoSentinel(t, "rem-tenant-refused-cm")
	if err := f.WaitForEvent(ns, rem.Name, "RemediationNotAuthorized"); err != nil {
		t.Fatal(err)
	}

	// The operator namespace is always authorized.
	opRem := f.NewConfigMapRemediation(f.OperatorNamespace, "rem-operator-applied", "rem-operator-applied-cm", true)
	createRemediation(t, opRem, false)
	if err := f.WaitForRemediationState(opRem.Name, f.OperatorNamespace, compv1alpha1.RemediationApplied); err != nil {
		t.Fatal(err)
	}
	f.AssertSentinel(t, "rem-operator-applied-cm")
}

// authorizedRemediationApplies checks that authorizing one tenant namespace
// changes what the operator does there, and only there: its remediation
// applies, while one of the other tenant namespace is still refused.
func authorizedRemediationApplies(t *testing.T, authorizedNS, refusedNS string) {
	f := framework.Global
	rem := f.NewConfigMapRemediation(authorizedNS, authorizedRemediationName, authorizedSentinelName, true)
	createRemediation(t, rem, true)
	if err := f.WaitForRemediationState(rem.Name, authorizedNS, compv1alpha1.RemediationApplied); err != nil {
		t.Fatal(err)
	}
	f.AssertSentinel(t, authorizedSentinelName)
	found, err := f.GetRemediation(authorizedNS, rem.Name)
	if err != nil {
		t.Fatal(err)
	}
	if found.Status.ErrorMessage != "" {
		t.Fatalf("the applied remediation still carries a refusal message: %q", found.Status.ErrorMessage)
	}

	// The other tenant namespace is still unauthorized.
	remB := f.NewConfigMapRemediation(refusedNS, "rem-tenant-b-refused", "rem-tenant-b-refused-cm", true)
	createRemediation(t, remB, false)
	if err := f.WaitForRemediationMessage(refusedNS, remB.Name, "requires authorization"); err != nil {
		t.Fatal(err)
	}
	f.AssertNoSentinel(t, "rem-tenant-b-refused-cm")
}

// deauthorizedRemediationKeepsApplied checks what happens to the remediation
// that was applied while its namespace was authorized, after the
// authorization is removed: the object stays applied, and asking to unapply
// is refused with a message and one more event.
func deauthorizedRemediationKeepsApplied(t *testing.T, ns string) {
	f := framework.Global
	events, err := f.EventCount(ns, authorizedRemediationName, "RemediationNotAuthorized")
	if err != nil {
		t.Fatal(err)
	}

	// Asking to unapply is refused; the object stays as it is.
	setRemediationApply(t, ns, authorizedRemediationName, false)
	if err := f.WaitForRemediationMessage(ns, authorizedRemediationName, "requires authorization"); err != nil {
		t.Fatal(err)
	}
	if state := getRemediationState(t, ns, authorizedRemediationName); state != compv1alpha1.RemediationApplied {
		t.Fatalf("the deauthorized remediation is %s, not Applied", state)
	}
	f.AssertSentinel(t, authorizedSentinelName)
	if err := f.WaitForEventCount(ns, authorizedRemediationName, "RemediationNotAuthorized", events); err != nil {
		t.Fatal(err)
	}

	// Delete it now that the tests are done with it.
	t.Cleanup(func() {
		if err := f.Client.Delete(context.TODO(), &compv1alpha1.ComplianceRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: authorizedRemediationName, Namespace: ns},
		}); err != nil {
			t.Logf("deleting the authorized remediation: %v", err)
		}
	})
}

// wildcardAuthorizesEverything checks that the wildcard authorizes every
// tenant namespace: a remediation of the second tenant namespace applies,
// and its ProfileBundle with foreign content is parsed.
func wildcardAuthorizesEverything(t *testing.T, ns string) {
	f := framework.Global
	rem := f.NewConfigMapRemediation(ns, "rem-tenant-b-wild", "rem-tenant-b-wild-cm", true)
	createRemediation(t, rem, false)
	if err := f.WaitForRemediationState(rem.Name, ns, compv1alpha1.RemediationApplied); err != nil {
		t.Fatal(err)
	}
	f.AssertSentinel(t, "rem-tenant-b-wild-cm")

	pb := newProfileBundle(ns, "wild-content", foreignContentImage())
	if err := f.Client.Create(context.TODO(), pb, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Client.Delete(context.TODO(), pb); err != nil {
			t.Logf("deleting the ProfileBundle: %v", err)
		}
	})
	if err := f.WaitForProfileBundleStatusInNamespace(pb.Name, ns, compv1alpha1.DataStreamValid); err != nil {
		t.Fatal(err)
	}
}
