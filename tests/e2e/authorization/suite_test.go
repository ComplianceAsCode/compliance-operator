package authorization_e2e

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	dynclient "sigs.k8s.io/controller-runtime/pkg/client"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/tests/e2e/framework"
)

// tenantSuiteAutoApplyIsRefused checks that a suite of an unauthorized tenant
// namespace that would apply its remediations by itself never runs: it fails
// validation with a message that says how to authorize the namespace, and
// its scan is never created. The rule of the scan has no remediation, so
// nothing could be applied even if the gate were broken.
func tenantSuiteAutoApplyIsRefused(t *testing.T, ns string) {
	f := framework.Global
	suite := &compv1alpha1.ComplianceSuite{
		ObjectMeta: metav1.ObjectMeta{Name: "suite-auto-apply", Namespace: ns},
		Spec: compv1alpha1.ComplianceSuiteSpec{
			ComplianceSuiteSettings: compv1alpha1.ComplianceSuiteSettings{
				AutoApplyRemediations: true,
			},
			Scans: []compv1alpha1.ComplianceScanSpecWrapper{
				{
					Name: "suite-auto-apply-scan",
					ComplianceScanSpec: compv1alpha1.ComplianceScanSpec{
						ScanType:     compv1alpha1.ScanTypePlatform,
						ContentImage: contentImagePath,
						Content:      framework.OcpContentFile,
						Profile:      scanProfile,
						Rule:         scanRule,
					},
				},
			},
		},
	}
	if err := f.Client.Create(context.TODO(), suite, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Client.Delete(context.TODO(), suite); err != nil {
			t.Logf("deleting the suite: %v", err)
		}
	})

	found, err := f.WaitForSuiteMessage(ns, suite.Name, "Suite was invalid: ")
	if err != nil {
		t.Fatal(err)
	}
	if !contains(found.Status.ErrorMessage, "Applying remediations automatically") ||
		!contains(found.Status.ErrorMessage, framework.AuthorizedNamespacesEnvVar) {
		t.Fatalf("the suite's refusal doesn't say how to authorize the namespace: %q", found.Status.ErrorMessage)
	}
	if err := f.WaitForEvent(ns, suite.Name, "SuiteValidationError"); err != nil {
		t.Fatal(err)
	}

	// The refused suite never created its scan.
	scans := &compv1alpha1.ComplianceScanList{}
	if err := f.Client.List(context.TODO(), scans, dynclient.InNamespace(ns)); err != nil {
		t.Fatal(err)
	}
	for i := range scans.Items {
		if scans.Items[i].Name == "suite-auto-apply-scan" {
			t.Fatalf("the refused suite created its scan %s", scans.Items[i].Name)
		}
	}
}
