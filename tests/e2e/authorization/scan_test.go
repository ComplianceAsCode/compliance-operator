package authorization_e2e

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/tests/e2e/framework"
)

// foreignContentImage and ctrlContentImage are content images that no
// ProfileBundle of the operator namespace provides by default: foreign for
// the bundles and scans of the tenant namespaces, ctrl for the control
// bundle and scan of the operator namespace. They differ from each other and
// from CONTENT_IMAGE, so that a scan of one can't run through the bundle of
// another, which is what the authorization check matches them by. Their
// content needn't differ: the check is about which image provides it.
func foreignContentImage() string {
	return foreignContentImagePath
}

func ctrlContentImage() string {
	return ctrlContentImagePath
}

// tenantScanWithOperatorContentRuns checks that the scan check is about the
// content, not the namespace: a scan of an unauthorized tenant namespace
// whose content a ProfileBundle of the operator namespace provides runs and
// its results land in the tenant namespace.
func tenantScanWithOperatorContentRuns(t *testing.T, ns string) {
	f := framework.Global
	scan := f.NewSingleRuleScan(ns, "tenant-op-content-scan", contentImagePath, framework.OcpContentFile, scanProfile, scanRule)
	createScan(t, scan, false)
	waitForScanDoneWithoutError(t, ns, scan.Name)

	checkResults, err := f.ListCheckResults(ns, scan.Name)
	if err != nil {
		t.Fatal(err)
	}
	if len(checkResults.Items) == 0 {
		t.Fatalf("scan %s left no ComplianceCheckResults in %s", scan.Name, ns)
	}
}

// tenantScanWithForeignContentIsRefused checks the scan check itself: a scan
// of an unauthorized tenant namespace whose content no ProfileBundle of the
// operator namespace provides is refused before any pod runs, with a CEL
// scan or a TailoredProfile refused just the same, while a scan of the
// operator namespace still runs.
func tenantScanWithForeignContentIsRefused(t *testing.T, ns string) {
	f := framework.Global
	scan := f.NewSingleRuleScan(ns, "tenant-foreign-content-scan", foreignContentImage(), framework.OcpContentFile, scanProfile, scanRule)
	createScan(t, scan, false)

	found, err := f.WaitForScanResult(ns, scan.Name, compv1alpha1.ResultError, "requires authorization")
	if err != nil {
		t.Fatal(err)
	}
	if !contains(found.Status.ErrorMessage, "Scanning content that no ProfileBundle of the operator namespace defines") ||
		!contains(found.Status.ErrorMessage, framework.AuthorizedNamespacesEnvVar) {
		t.Fatalf("the refusal of scan %s/%s doesn't say how to authorize the namespace: %q", ns, scan.Name, found.Status.ErrorMessage)
	}
	if err := f.WaitForEvent(ns, scan.Name, "ScanNotAuthorized"); err != nil {
		t.Fatal(err)
	}
	f.AssertNoScanPods(t, scan.Name)

	// A CEL scan is refused too, whatever its content.
	celScan := f.NewSingleRuleScan(ns, "tenant-cel-scan", contentImagePath, framework.OcpContentFile, scanProfile, scanRule)
	celScan.Spec.ScannerType = compv1alpha1.ScannerTypeCEL
	createScan(t, celScan, false)
	if _, err := f.WaitForScanResult(ns, celScan.Name, compv1alpha1.ResultError, "Running CEL scans"); err != nil {
		t.Fatal(err)
	}
	f.AssertNoScanPods(t, celScan.Name)

	// So is a scan that refers to a TailoredProfile.
	tpScan := f.NewSingleRuleScan(ns, "tenant-tailoring-scan", contentImagePath, framework.OcpContentFile, scanProfile, scanRule)
	tpScan.Spec.TailoringConfigMap = &compv1alpha1.TailoringConfigMapRef{Name: "does-not-exist"}
	createScan(t, tpScan, false)
	if _, err := f.WaitForScanResult(ns, tpScan.Name, compv1alpha1.ResultError, "Scanning with a TailoredProfile"); err != nil {
		t.Fatal(err)
	}
	f.AssertNoScanPods(t, tpScan.Name)

	if ctrlContentImage() == contentImagePath || ctrlContentImage() == foreignContentImage() {
		t.Logf("skipping the operator-namespace foreign-content control:"+
			" CTRL_CONTENT_IMAGE (%s) isn't distinct from the other content images."+
			" A scan of the default content still runs below.", ctrlContentImage())
	} else {
		// The control: the operator namespace runs the same kind of content
		// through a ProfileBundle of its own, which the tenants can't.
		pb := newProfileBundle(f.OperatorNamespace, "operator-ctrl-content", ctrlContentImage())
		if err := f.Client.Create(context.TODO(), pb, nil); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.Client.Delete(context.TODO(), pb); err != nil {
				t.Logf("deleting the ProfileBundle: %v", err)
			}
		})
		if err := f.WaitForProfileBundleStatusInNamespace(pb.Name, f.OperatorNamespace, compv1alpha1.DataStreamValid); err != nil {
			t.Fatal(err)
		}
		opScan := f.NewSingleRuleScan(f.OperatorNamespace, "operator-ctrl-content-scan", ctrlContentImage(), framework.OcpContentFile, scanProfile, scanRule)
		createScan(t, opScan, false)
		waitForScanDoneWithoutError(t, f.OperatorNamespace, opScan.Name)
		return
	}
	// The control: scans of the operator namespace still run.
	opScan := f.NewSingleRuleScan(f.OperatorNamespace, "operator-content-scan", contentImagePath, framework.OcpContentFile, scanProfile, scanRule)
	createScan(t, opScan, false)
	waitForScanDoneWithoutError(t, f.OperatorNamespace, opScan.Name)
}

// authorizedScanRunsTenantBundleContent runs a scan of an authorized tenant
// namespace on the content that its own ProfileBundle provides. The scan is
// kept for AfterTheAuthorizationIsRemoved/FinishedScanKeepsResultAndRerun-
// DoesNotLoop, which rescans it.
func authorizedScanRunsTenantBundleContent(t *testing.T, ns string) {
	f := framework.Global
	pb := newProfileBundle(ns, tenantContentScanName+"-bundle", foreignContentImage())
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

	scan := f.NewSingleRuleScan(ns, tenantContentScanName, foreignContentImage(), framework.OcpContentFile, scanProfile, scanRule)
	createScan(t, scan, true)
	waitForScanDoneWithoutError(t, ns, scan.Name)
}

// finishedScanKeepsResultAndRerunDoesNotLoop checks what happens to a scan
// that finished while its namespace was authorized, after the authorization
// is removed: the finished scan keeps its result, a rerun is refused and the
// rerun request is consumed, so the refusal doesn't loop. The scan was
// created by WhileTenantAIsAuthorized/AuthorizedScanRunsTenantBundleContent.
func finishedScanKeepsResultAndRerunDoesNotLoop(t *testing.T, ns string) {
	f := framework.Global
	before, err := f.GetScan(ns, tenantContentScanName)
	if err != nil {
		t.Fatalf("the scan of the earlier group is gone: %v", err)
	}
	if before.Status.Phase != compv1alpha1.PhaseDone || before.Status.ErrorMessage != "" {
		t.Fatalf("the finished scan was rewritten while the authorization was removed: phase=%s result=%s message=%q",
			before.Status.Phase, before.Status.Result, before.Status.ErrorMessage)
	}
	result := before.Status.Result

	// A rerun of the finished scan is refused, and the request is consumed.
	if err := f.AnnotateRescan(ns, tenantContentScanName); err != nil {
		t.Fatal(err)
	}
	// The scan was DONE before the rerun, so waiting for DONE alone could
	// return the old status before the operator refused the rerun; wait for
	// the refusal itself.
	refused, err := f.WaitForScanResult(ns, tenantContentScanName, compv1alpha1.ResultError, "Scanning content that no ProfileBundle of the operator namespace defines")
	if err != nil {
		t.Fatal(err)
	}
	if refused.Status.Result != compv1alpha1.ResultError || refused.Status.ErrorMessage == "" {
		t.Fatalf("the rerun wasn't refused: result=%s message=%q", refused.Status.Result, refused.Status.ErrorMessage)
	}
	if _, ok := refused.Annotations[compv1alpha1.ComplianceScanRescanAnnotation]; ok {
		t.Fatal("the refused scan still asks for a rerun")
	}
	f.AssertNoScanPods(t, tenantContentScanName)

	// The refusal must not loop: a loop would rewrite the status over and
	// over. Give it time to show, then check the status didn't change.
	time.Sleep(30 * time.Second)
	after, err := f.GetScan(ns, tenantContentScanName)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status.Result != compv1alpha1.ResultError || after.Status.ErrorMessage != refused.Status.ErrorMessage {
		t.Fatalf("the refused scan's status changed: result=%s (was %s) message=%q", after.Status.Result, result, after.Status.ErrorMessage)
	}
	if after.Status.EndTimestamp == nil || refused.Status.EndTimestamp == nil || !after.Status.EndTimestamp.Equal(refused.Status.EndTimestamp) {
		t.Fatalf("the refused scan's end timestamp moved: was %v, is %v", refused.Status.EndTimestamp, after.Status.EndTimestamp)
	}

	t.Cleanup(func() {
		if err := f.Client.Delete(context.TODO(), &compv1alpha1.ComplianceScan{
			ObjectMeta: objectMeta(tenantContentScanName, ns),
		}); err != nil {
			t.Logf("deleting the scan: %v", err)
		}
	})
}

// objectMeta is a shorthand for the ObjectMeta of the objects the tests
// delete after handing them to a later group.
func objectMeta(name, ns string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Name: name, Namespace: ns}
}
