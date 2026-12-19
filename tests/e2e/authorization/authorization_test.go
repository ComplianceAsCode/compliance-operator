package authorization_e2e

import (
	"context"
	"strings"
	"testing"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/tests/e2e/framework"
)

// The scans of the tests run a single rule of a profile of the content, so
// they need no TailoredProfile and finish fast. The rule must exist in every
// content image the tests scan with: CONTENT_IMAGE, FOREIGN_CONTENT_IMAGE
// and CTRL_CONTENT_IMAGE (verified for the defaults and the CI test content).
const (
	scanProfile = "xccdf_org.ssgproject.content_profile_moderate"
	scanRule    = "xccdf_org.ssgproject.content_rule_ocp_idp_no_htpasswd"
)

// The lifecycle cases hand objects from one state group to the next, because
// what the operator does with an object when the authorization changes is
// what they test. The names are fixed so the groups can find each other's
// objects:
//
//   - tenantContentScanName runs to DONE with the content of a tenant
//     ProfileBundle while its namespace is authorized, and is then rescanned
//     after the authorization is removed.
//   - authorizedRemediationName is created with its namespace authorized and
//     applied, and asked to unapply once the authorization is gone.
const (
	tenantContentScanName     = "tenant-content-scan"
	authorizedRemediationName = "rem-tenant-a-applied"
	authorizedSentinelName    = "rem-tenant-a-applied-cm"
)

// TestAuthorization runs the cases in state groups: the cases of a group run
// in parallel against one value of AUTHORIZED_NAMESPACES, and the groups
// change the variable between them, which restarts the operator because it
// reads the variable when it starts. See pkg/controller/common/constants.go.
func TestAuthorization(t *testing.T) {
	f := framework.Global
	if len(f.TenantNamespaces()) == 0 {
		t.Fatal("the fixture created no tenant namespaces; pass framework.WithTenantNamespaces to NewFramework")
	}
	tenantA := f.TenantNamespace("tenant-a")
	tenantB := f.TenantNamespace("tenant-b")

	// With AUTHORIZED_NAMESPACES unset, no tenant namespace is authorized.
	t.Run("WhileNoTenantNamespaceIsAuthorized", func(t *testing.T) {
		t.Run("TenantRemediationIsNotApplied", func(t *testing.T) {
			t.Parallel()
			tenantRemediationIsNotApplied(t, tenantA)
		})
		t.Run("TenantScanWithOperatorContentRuns", func(t *testing.T) {
			t.Parallel()
			tenantScanWithOperatorContentRuns(t, tenantA)
		})
		t.Run("TenantScanWithForeignContentIsRefused", func(t *testing.T) {
			t.Parallel()
			tenantScanWithForeignContentIsRefused(t, tenantA)
		})
		t.Run("TenantProfileBundleIsRefused", func(t *testing.T) {
			t.Parallel()
			tenantProfileBundleIsRefused(t, tenantB)
		})
		t.Run("TenantSuiteAutoApplyIsRefused", func(t *testing.T) {
			t.Parallel()
			tenantSuiteAutoApplyIsRefused(t, tenantA)
		})
	})

	// Authorizing tenant-a must change what the operator does there, and
	// only there.
	if err := f.SetAuthorizedNamespaces(tenantA); err != nil {
		t.Fatalf("setting %s=%s: %v", framework.AuthorizedNamespacesEnvVar, tenantA, err)
	}
	t.Run("WhileTenantAIsAuthorized", func(t *testing.T) {
		t.Run("AuthorizedRemediationApplies", func(t *testing.T) {
			t.Parallel()
			authorizedRemediationApplies(t, tenantA, tenantB)
		})
		t.Run("AuthorizedScanRunsTenantBundleContent", func(t *testing.T) {
			t.Parallel()
			authorizedScanRunsTenantBundleContent(t, tenantA)
		})
	})

	// Removing the authorization must leave what was applied and finished
	// alone, refuse changes, and not loop on the refused rerun.
	if err := f.SetAuthorizedNamespaces(); err != nil {
		t.Fatalf("unsetting %s: %v", framework.AuthorizedNamespacesEnvVar, err)
	}
	t.Run("AfterTheAuthorizationIsRemoved", func(t *testing.T) {
		t.Run("DeauthorizedRemediationKeepsApplied", func(t *testing.T) {
			t.Parallel()
			deauthorizedRemediationKeepsApplied(t, tenantA)
		})
		t.Run("FinishedScanKeepsResultAndRerunDoesNotLoop", func(t *testing.T) {
			t.Parallel()
			finishedScanKeepsResultAndRerunDoesNotLoop(t, tenantA)
		})
	})

	// The wildcard authorizes every tenant namespace.
	if err := f.SetAuthorizedNamespaces("*"); err != nil {
		t.Fatalf("setting %s=*: %v", framework.AuthorizedNamespacesEnvVar, err)
	}
	t.Run("WithTheWildcard", func(t *testing.T) {
		t.Run("WildcardAuthorizesEverything", func(t *testing.T) {
			t.Parallel()
			wildcardAuthorizesEverything(t, tenantB)
		})
	})

	// Leave the operator as the manifests deploy it; TearDown repeats this.
	if err := f.SetAuthorizedNamespaces(); err != nil {
		t.Fatalf("unsetting %s: %v", framework.AuthorizedNamespacesEnvVar, err)
	}
}

// createScan creates the scan and deletes it when the test finishes, unless
// keep is set: the scan is handed to a later state group, which deletes it.
func createScan(t *testing.T, scan *compv1alpha1.ComplianceScan, keep bool) {
	t.Helper()
	f := framework.Global
	if err := f.Client.Create(context.TODO(), scan, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if keep {
			return
		}
		if err := f.Client.Delete(context.TODO(), scan); err != nil {
			t.Logf("deleting the scan: %v", err)
		}
	})
}

// waitForScanDoneWithoutError waits until the scan finished with a result and
// no error, and fails the test when it doesn't.
func waitForScanDoneWithoutError(t *testing.T, ns, name string) *compv1alpha1.ComplianceScan {
	t.Helper()
	f := framework.Global
	if err := f.WaitForScanStatus(ns, name, compv1alpha1.PhaseDone); err != nil {
		t.Fatal(err)
	}
	scan, err := f.GetScan(ns, name)
	if err != nil {
		t.Fatal(err)
	}
	if scan.Status.ErrorMessage != "" {
		t.Fatalf("scan %s/%s finished with an error: %s", ns, name, scan.Status.ErrorMessage)
	}
	if scan.Status.Result != compv1alpha1.ResultCompliant && scan.Status.Result != compv1alpha1.ResultNonCompliant {
		t.Fatalf("scan %s/%s finished with result %s", ns, name, scan.Status.Result)
	}
	return scan
}

// notAuthorized is the part of every refusal message that names the variable
// and shows how to set it; contains is a shorthand for the assertions.
func contains(s, part string) bool {
	return strings.Contains(s, part)
}
