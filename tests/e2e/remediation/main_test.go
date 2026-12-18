package remediation_e2e

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/tests/e2e/framework"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

var brokenContentImagePath string
var contentImagePath string

func TestMain(m *testing.M) {
	f := framework.NewFramework(framework.WithTestPools())
	err := f.SetUp()
	if err != nil {
		log.Fatal(err)
	}

	contentImagePath = os.Getenv("CONTENT_IMAGE")
	if contentImagePath == "" {
		fmt.Println("Please set the 'CONTENT_IMAGE' environment variable")
		os.Exit(1)
	}

	brokenContentImagePath = os.Getenv("BROKEN_CONTENT_IMAGE")

	if brokenContentImagePath == "" {
		fmt.Println("Please set the 'BROKEN_CONTENT_IMAGE' environment variable")
		os.Exit(1)
	}

	exitCode := m.Run()
	if exitCode == 0 || (exitCode > 0 && f.CleanUpOnError()) {
		if err = f.TearDown(); err != nil {
			log.Fatal(err)
		}
	}
	os.Exit(exitCode)
}

// recordPayloadDigest plays the role of the operator's aggregator, which is the
// only principal allowed to write complianceremediations/status. The operator
// refuses to apply or unapply a remediation whose payload has no recorded
// digest, so remediations created by hand in these tests need one.
func recordPayloadDigest(f *framework.Framework, rem *compv1alpha1.ComplianceRemediation) error {
	key := types.NamespacedName{Name: rem.Name, Namespace: rem.Namespace}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cur := &compv1alpha1.ComplianceRemediation{}
		if err := f.Client.Get(context.TODO(), key, cur); err != nil {
			return err
		}
		digest, err := cur.Spec.Current.Digest(cur.GetScan())
		if err != nil {
			return err
		}
		cur.Status.CurrentPayloadDigest = digest
		return f.Client.Client.Status().Update(context.TODO(), cur)
	})
}

func TestApplyGenericRemediation(t *testing.T) {
	t.Parallel()
	f := framework.Global
	remName := "test-apply-generic-remediation"
	unstruct := &unstructured.Unstructured{}
	unstruct.SetUnstructuredContent(map[string]interface{}{
		"kind":       "ConfigMap",
		"apiVersion": "v1",
		"metadata": map[string]interface{}{
			"name":      "generic-rem-cm",
			"namespace": f.OperatorNamespace,
		},
		"data": map[string]interface{}{
			"key": "value",
		},
	})

	genericRem := &compv1alpha1.ComplianceRemediation{
		ObjectMeta: metav1.ObjectMeta{
			Name:      remName,
			Namespace: f.OperatorNamespace,
		},
		Spec: compv1alpha1.ComplianceRemediationSpec{
			ComplianceRemediationSpecMeta: compv1alpha1.ComplianceRemediationSpecMeta{
				Apply: true,
			},
			Current: compv1alpha1.ComplianceRemediationPayload{
				Object: unstruct,
			},
		},
	}
	// use Context's create helper to create the object and add a cleanup function for the new object
	err := f.Client.Create(context.TODO(), genericRem, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Client.Delete(context.TODO(), genericRem)
	if err := recordPayloadDigest(f, genericRem); err != nil {
		t.Fatal(err)
	}
	err = f.WaitForRemediationState(remName, f.OperatorNamespace, compv1alpha1.RemediationApplied)
	if err != nil {
		t.Fatal(err)
	}

	cm := &corev1.ConfigMap{}
	cmName := "generic-rem-cm"
	err = f.WaitForObjectToExist(cmName, f.OperatorNamespace, cm)
	if err != nil {
		t.Fatal(err)
	}
	val, ok := cm.Data["key"]
	if !ok || val != "value" {
		t.Fatalf("ComplianceRemediation '%s' generated a malformed ConfigMap", remName)
	}

	// verify object is marked as created by the operator
	if !compv1alpha1.RemediationWasCreatedByOperator(cm) {
		t.Fatalf("ComplianceRemediation '%s' is missing controller annotation '%s'",
			remName, compv1alpha1.RemediationCreatedByOperatorAnnotation)
	}
}

func TestPatchGenericRemediation(t *testing.T) {
	t.Parallel()
	f := framework.Global
	remName := framework.GetObjNameFromTest(t)
	cmName := remName
	cmKey := types.NamespacedName{
		Name:      cmName,
		Namespace: f.OperatorNamespace,
	}
	existingCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      cmKey.Name,
			Namespace: cmKey.Namespace,
		},
		Data: map[string]string{
			"existingKey": "existingData",
		},
	}

	if err := f.Client.Create(context.TODO(), existingCM, nil); err != nil {
		t.Fatal(err)
	}
	defer f.Client.Delete(context.TODO(), existingCM)

	cm := &corev1.ConfigMap{}
	err := f.WaitForObjectToExist(cmKey.Name, f.OperatorNamespace, cm)
	if err != nil {
		t.Fatal(err)
	}

	unstruct := &unstructured.Unstructured{}
	unstruct.SetUnstructuredContent(map[string]interface{}{
		"kind":       "ConfigMap",
		"apiVersion": "v1",
		"metadata": map[string]interface{}{
			"name":      cmKey.Name,
			"namespace": cmKey.Namespace,
		},
		"data": map[string]interface{}{
			"newKey": "newData",
		},
	})

	genericRem := &compv1alpha1.ComplianceRemediation{
		ObjectMeta: metav1.ObjectMeta{
			Name:      remName,
			Namespace: f.OperatorNamespace,
		},
		Spec: compv1alpha1.ComplianceRemediationSpec{
			ComplianceRemediationSpecMeta: compv1alpha1.ComplianceRemediationSpecMeta{
				Apply: true,
			},
			Current: compv1alpha1.ComplianceRemediationPayload{
				Object: unstruct,
			},
		},
	}
	// use Context's create helper to create the object and add a cleanup function for the new object
	err = f.Client.Create(context.TODO(), genericRem, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Client.Delete(context.TODO(), genericRem)
	if err := recordPayloadDigest(f, genericRem); err != nil {
		t.Fatal(err)
	}

	err = f.WaitForRemediationState(remName, f.OperatorNamespace, compv1alpha1.RemediationApplied)
	if err != nil {
		t.Fatal(err)
	}

	err = f.WaitForObjectToUpdate(cmKey.Name, f.OperatorNamespace, cm)
	if err != nil {
		t.Fatal(err)
	}

	// Old data should still be there
	val, ok := cm.Data["existingKey"]
	if !ok || val != "existingData" {
		t.Fatalf("ComplianceRemediation '%s' generated a malformed ConfigMap", remName)
	}

	// new data should be there too
	val, ok = cm.Data["newKey"]
	if !ok || val != "newData" {
		t.Fatalf("ComplianceRemediation '%s' generated a malformed ConfigMap", remName)
	}
}

func TestGenericRemediationFailsWithUnknownType(t *testing.T) {
	t.Parallel()
	f := framework.Global
	remName := "test-generic-remediation-fails-unknown"
	genericRem := &compv1alpha1.ComplianceRemediation{
		ObjectMeta: metav1.ObjectMeta{
			Name:      remName,
			Namespace: f.OperatorNamespace,
		},
		Spec: compv1alpha1.ComplianceRemediationSpec{
			ComplianceRemediationSpecMeta: compv1alpha1.ComplianceRemediationSpecMeta{
				Apply: true,
			},
			Current: compv1alpha1.ComplianceRemediationPayload{
				Object: &unstructured.Unstructured{
					Object: map[string]interface{}{
						"kind":       "OopsyDoodle",
						"apiVersion": "foo.bar/v1",
						"metadata": map[string]interface{}{
							"name":      "unknown-remediation",
							"namespace": f.OperatorNamespace,
						},
						"data": map[string]interface{}{
							"key": "value",
						},
					},
				},
			},
		},
	}
	// use Context's create helper to create the object and add a cleanup function for the new object
	err := f.Client.Create(context.TODO(), genericRem, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Client.Delete(context.TODO(), genericRem)
	if err := recordPayloadDigest(f, genericRem); err != nil {
		t.Fatal(err)
	}
	err = f.WaitForRemediationState(remName, f.OperatorNamespace, compv1alpha1.RemediationError)
	if err != nil {
		t.Fatal(err)
	}
}

// TestRemediationWithUnsetValueNeedsReview tests when a
// remediation needs a variable that the tailored profile doesn't set, the
// aggregator records the variable in the unset-value annotation. The operator
// must not apply such a remediation, even with apply set, and must report
// NeedsReview instead.
func TestRemediationWithUnsetValueNeedsReview(t *testing.T) {
	t.Parallel()
	f := framework.Global
	remName := framework.GetObjNameFromTest(t)
	cmName := remName
	unstruct := &unstructured.Unstructured{}
	unstruct.SetUnstructuredContent(map[string]interface{}{
		"kind":       "ConfigMap",
		"apiVersion": "v1",
		"metadata": map[string]interface{}{
			"name":      cmName,
			"namespace": f.OperatorNamespace,
		},
		"data": map[string]interface{}{
			"key": "value",
		},
	})

	rem := &compv1alpha1.ComplianceRemediation{
		ObjectMeta: metav1.ObjectMeta{
			Name:      remName,
			Namespace: f.OperatorNamespace,
			Annotations: map[string]string{
				compv1alpha1.RemediationUnsetValueAnnotation: "var-multiple-time-servers",
			},
		},
		Spec: compv1alpha1.ComplianceRemediationSpec{
			ComplianceRemediationSpecMeta: compv1alpha1.ComplianceRemediationSpecMeta{
				Apply: true,
			},
			Current: compv1alpha1.ComplianceRemediationPayload{
				Object: unstruct,
			},
		},
	}
	err := f.Client.Create(context.TODO(), rem, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Client.Delete(context.TODO(), rem)

	err = f.WaitForRemediationState(remName, f.OperatorNamespace, compv1alpha1.RemediationNeedsReview)
	if err != nil {
		t.Fatal(err)
	}

	// The operator labels remediations with unset values so that users can
	// find the ones that need a variable set.
	err = f.Client.Get(context.TODO(), types.NamespacedName{Name: remName, Namespace: f.OperatorNamespace}, rem)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rem.Labels[compv1alpha1.RemediationUnsetValueLabel]; !ok {
		t.Fatalf("ComplianceRemediation %s is missing label %s, labels: %v",
			remName, compv1alpha1.RemediationUnsetValueLabel, rem.Labels)
	}

	// The remediation must not have been applied.
	cm := &corev1.ConfigMap{}
	err = f.Client.Get(context.TODO(), types.NamespacedName{Name: cmName, Namespace: f.OperatorNamespace}, cm)
	if err == nil {
		t.Fatalf("ComplianceRemediation %s needs review, but its ConfigMap %s was created", remName, cmName)
	} else if !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
}

// TestVariableTemplate runs in parallel with the lane tests. Its remediation
// and the restore that follows roll out kube-apiserver, which takes over ten
// minutes and which the test waits for when it ends. The lane tests don't
// read the APIServer config and don't touch the control plane nodes.
func TestVariableTemplate(t *testing.T) {
	t.Parallel()
	f := framework.Global
	var baselineImage = fmt.Sprintf("%s:%s", brokenContentImagePath, "variabletemplate")
	const requiredRule = "audit-profile-set"
	pbName := framework.GetObjNameFromTest(t)
	prefixName := func(profName, ruleBaseName string) string { return profName + "-" + ruleBaseName }

	// The remediation this test applies sets the cluster APIServer's audit
	// profile, which rolls out kube-apiserver, and deleting the remediation
	// doesn't undo it. Read the profile before anything can change it and put
	// it back when the test ends. t.Cleanup runs after the deferred deletes
	// below, so the binding that auto-applies the remediation and its scan
	// are gone by then.
	apiServerBeforeRemediation, err := f.GetClusterAPIServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		profile := apiServerBeforeRemediation.Spec.Audit.Profile
		if err := f.SetAPIServerAuditProfile(profile); err != nil {
			t.Errorf("failed to restore the APIServer audit profile %s: %s", profile, err)
		}
	})

	ocpPb, err := f.CreateProfileBundle(pbName, baselineImage, framework.OcpContentFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Client.Delete(context.TODO(), ocpPb)
	if err := f.WaitForProfileBundleStatus(pbName, compv1alpha1.DataStreamValid); err != nil {
		t.Fatal(err)
	}

	// Check that if the rule we are going to test is there
	requiredRuleName := prefixName(pbName, requiredRule)
	err, found := f.DoesRuleExist(f.OperatorNamespace, requiredRuleName)
	if err != nil {
		t.Fatal(err)
	} else if !found {
		t.Fatalf("expected rule %s not found", requiredRuleName)
	}

	suiteName := "audit-profile-set-test"
	scanName := "audit-profile-set-test"

	tp := &compv1alpha1.TailoredProfile{
		ObjectMeta: metav1.ObjectMeta{
			Name:      suiteName,
			Namespace: f.OperatorNamespace,
		},
		Spec: compv1alpha1.TailoredProfileSpec{
			Title:       "Audit-Profile-Set-Test",
			Description: "A test tailored profile to auto remediate audit profile set",
			EnableRules: []compv1alpha1.RuleReferenceSpec{
				{
					Name:      prefixName(pbName, requiredRule),
					Rationale: "To be tested",
				},
			},
			SetValues: []compv1alpha1.VariableValueSpec{
				{
					Name:      prefixName(pbName, "var-openshift-audit-profile"),
					Rationale: "Value to be set",
					Value:     "WriteRequestBodies",
				},
			},
		},
	}

	createTPErr := f.Client.Create(context.TODO(), tp, nil)
	if createTPErr != nil {
		t.Fatal(createTPErr)
	}
	defer f.Client.Delete(context.TODO(), tp)

	ssb := &compv1alpha1.ScanSettingBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      suiteName,
			Namespace: f.OperatorNamespace,
		},
		Profiles: []compv1alpha1.NamedObjectReference{
			{
				APIGroup: "compliance.openshift.io/v1alpha1",
				Kind:     "TailoredProfile",
				Name:     suiteName,
			},
		},
		SettingsRef: &compv1alpha1.NamedObjectReference{
			APIGroup: "compliance.openshift.io/v1alpha1",
			Kind:     "ScanSetting",
			Name:     "default-auto-apply",
		},
	}
	err = f.Client.Create(context.TODO(), ssb, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Wait for the scan to go, so that nothing applies the remediation again
	// after the cleanup above has put the audit profile back.
	defer func() {
		if err := f.DeleteScanSettingBindingAndWaitForCleanup(ssb); err != nil {
			t.Logf("cleanup ScanSettingBinding %s: %v", ssb.Name, err)
		}
	}()

	// Ensure that all the scans in the suite have finished and are marked as Done
	err = f.WaitForSuiteScansStatus(f.OperatorNamespace, suiteName, compv1alpha1.PhaseDone, compv1alpha1.ResultNonCompliant)
	if err != nil {
		t.Fatal(err)
	}

	// We need to check that the remediation is auto-applied. It changes the
	// APIServer config and no node, so there is no node rollout to wait for,
	// and waiting for every node would wait for the lane tests' reboots.
	remName := "audit-profile-set-test-audit-profile-set"
	if err := f.WaitForRemediationState(remName, f.OperatorNamespace, compv1alpha1.RemediationApplied); err != nil {
		t.Fatal(err)
	}

	// We can re-run the scan at this moment and check that it's now compliant
	// and it's reflected in a CheckResult
	err = f.ReRunScan(scanName, f.OperatorNamespace)
	if err != nil {
		t.Fatal(err)
	}

	// Scan has been re-started
	log.Println("scan phase should be reset")
	err = f.WaitForSuiteScansStatus(f.OperatorNamespace, suiteName, compv1alpha1.PhaseRunning, compv1alpha1.ResultNotAvailable)
	if err != nil {
		t.Fatal(err)
	}

	// Ensure that all the scans in the suite have finished and are marked as Done
	log.Printf("waiting for scan to complete")
	err = f.WaitForSuiteScansStatus(f.OperatorNamespace, suiteName, compv1alpha1.PhaseDone, compv1alpha1.ResultCompliant)
	if err != nil {
		t.Fatal(err)
	}
	log.Printf("scan re-run has finished")

	// Now the check should be passing
	auditProfileSet := compv1alpha1.ComplianceCheckResult{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-audit-profile-set", scanName),
			Namespace: f.OperatorNamespace,
		},
		ID:       "xccdf_org.ssgproject.content_rule_audit_profile_set",
		Status:   compv1alpha1.CheckResultPass,
		Severity: compv1alpha1.CheckResultSeverityMedium,
	}
	err = f.AssertHasCheck(suiteName, scanName, auditProfileSet)
	if err != nil {
		t.Fatal(err)
	}
}

func newConfigMapRemediation(f *framework.Framework, remName, cmName, value string) *compv1alpha1.ComplianceRemediation {
	unstruct := &unstructured.Unstructured{}
	unstruct.SetUnstructuredContent(map[string]interface{}{
		"kind":       "ConfigMap",
		"apiVersion": "v1",
		"metadata": map[string]interface{}{
			"name":      cmName,
			"namespace": f.OperatorNamespace,
		},
		"data": map[string]interface{}{"key": value},
	})
	return &compv1alpha1.ComplianceRemediation{
		ObjectMeta: metav1.ObjectMeta{Name: remName, Namespace: f.OperatorNamespace},
		Spec: compv1alpha1.ComplianceRemediationSpec{
			ComplianceRemediationSpecMeta: compv1alpha1.ComplianceRemediationSpecMeta{Apply: true},
			Current:                       compv1alpha1.ComplianceRemediationPayload{Object: unstruct},
		},
	}
}

// A remediation nobody generated (no digest recorded by the operator) must not
// be applied, and the user must be told why instead of seeing it wait silently.
func TestHandMadeRemediationIsNotApplied(t *testing.T) {
	t.Parallel()
	f := framework.Global
	remName := "test-hand-made-remediation"
	cmName := "hand-made-rem-cm"
	rem := newConfigMapRemediation(f, remName, cmName, "value")
	if err := f.Client.Create(context.TODO(), rem, nil); err != nil {
		t.Fatal(err)
	}
	defer f.Client.Delete(context.TODO(), rem)

	key := types.NamespacedName{Name: remName, Namespace: f.OperatorNamespace}
	err := wait.PollImmediate(framework.RetryInterval, framework.Timeout, func() (bool, error) {
		cur := &compv1alpha1.ComplianceRemediation{}
		if err := f.Client.Get(context.TODO(), key, cur); err != nil {
			return false, nil
		}
		return cur.Status.ErrorMessage != "", nil
	})
	if err != nil {
		t.Fatalf("the remediation never reported why it is not applied: %v", err)
	}

	// Give the controller time to (wrongly) act, then check it didn't.
	time.Sleep(30 * time.Second)
	cur := &compv1alpha1.ComplianceRemediation{}
	if err := f.Client.Get(context.TODO(), key, cur); err != nil {
		t.Fatal(err)
	}
	if cur.Status.ApplicationState == compv1alpha1.RemediationApplied {
		t.Fatalf("remediation without a recorded digest was applied")
	}
	if !strings.Contains(cur.Status.ErrorMessage, "rerun the scan") {
		t.Fatalf("unexpected status message: %q", cur.Status.ErrorMessage)
	}
	err = f.Client.Get(context.TODO(), types.NamespacedName{Name: cmName, Namespace: f.OperatorNamespace}, &corev1.ConfigMap{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("ConfigMap from a remediation without a digest exists (err=%v)", err)
	}
}

// Editing the payload of an applied remediation (which anyone with update on
// the remediation can do) must not change what the operator applies.
func TestEditedRemediationPayloadIsRefused(t *testing.T) {
	t.Parallel()
	f := framework.Global
	remName := "test-edited-remediation"
	cmName := "edited-rem-cm"
	rem := newConfigMapRemediation(f, remName, cmName, "original")
	if err := f.Client.Create(context.TODO(), rem, nil); err != nil {
		t.Fatal(err)
	}
	defer f.Client.Delete(context.TODO(), rem)
	if err := recordPayloadDigest(f, rem); err != nil {
		t.Fatal(err)
	}
	if err := f.WaitForRemediationState(remName, f.OperatorNamespace, compv1alpha1.RemediationApplied); err != nil {
		t.Fatal(err)
	}

	key := types.NamespacedName{Name: remName, Namespace: f.OperatorNamespace}
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cur := &compv1alpha1.ComplianceRemediation{}
		if err := f.Client.Get(context.TODO(), key, cur); err != nil {
			return err
		}
		if err := unstructured.SetNestedField(cur.Spec.Current.Object.Object, "edited", "data", "key"); err != nil {
			return err
		}
		return f.Client.Update(context.TODO(), cur)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.WaitForRemediationState(remName, f.OperatorNamespace, compv1alpha1.RemediationError); err != nil {
		t.Fatal(err)
	}

	cm := &corev1.ConfigMap{}
	if err := f.Client.Get(context.TODO(), types.NamespacedName{Name: cmName, Namespace: f.OperatorNamespace}, cm); err != nil {
		t.Fatal(err)
	}
	if cm.Data["key"] != "original" {
		t.Fatalf("edited payload reached the cluster: %q", cm.Data["key"])
	}
}

// Moving a remediation to another scan changes what the operator does with it
// (which pool it pauses, which scan it reports to), so the label is part of
// what the digest vouches for.
func TestRelabeledRemediationIsRefused(t *testing.T) {
	t.Parallel()
	f := framework.Global
	remName := "test-relabeled-remediation"
	cmName := "relabeled-rem-cm"
	rem := newConfigMapRemediation(f, remName, cmName, "value")
	rem.Labels = map[string]string{compv1alpha1.ComplianceScanLabel: "scan-a"}
	if err := f.Client.Create(context.TODO(), rem, nil); err != nil {
		t.Fatal(err)
	}
	defer f.Client.Delete(context.TODO(), rem)
	if err := recordPayloadDigest(f, rem); err != nil {
		t.Fatal(err)
	}
	if err := f.WaitForRemediationState(remName, f.OperatorNamespace, compv1alpha1.RemediationApplied); err != nil {
		t.Fatal(err)
	}

	key := types.NamespacedName{Name: remName, Namespace: f.OperatorNamespace}
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cur := &compv1alpha1.ComplianceRemediation{}
		if err := f.Client.Get(context.TODO(), key, cur); err != nil {
			return err
		}
		cur.Labels[compv1alpha1.ComplianceScanLabel] = "scan-b"
		return f.Client.Update(context.TODO(), cur)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.WaitForRemediationState(remName, f.OperatorNamespace, compv1alpha1.RemediationError); err != nil {
		t.Fatal(err)
	}
}

// A scan whose content image matches no ProfileBundle must end in ERROR without
// running any pod.
func TestScanWithUnknownContentImageIsRejected(t *testing.T) {
	t.Parallel()
	f := framework.Global
	scanName := "test-unknown-content-image"
	scan := &compv1alpha1.ComplianceScan{
		ObjectMeta: metav1.ObjectMeta{Name: scanName, Namespace: f.OperatorNamespace},
		Spec: compv1alpha1.ComplianceScanSpec{
			ScanType:     compv1alpha1.ScanTypePlatform,
			ContentImage: "registry.invalid/not-a-profilebundle:latest",
			Profile:      "xccdf_org.ssgproject.content_profile_moderate",
			Content:      "ssg-ocp4-ds.xml",
		},
	}
	if err := f.Client.Create(context.TODO(), scan, nil); err != nil {
		t.Fatal(err)
	}
	defer f.Client.Delete(context.TODO(), scan)

	if err := f.WaitForScanStatus(f.OperatorNamespace, scanName, compv1alpha1.PhaseDone); err != nil {
		t.Fatal(err)
	}
	if err := f.AssertScanIsInError(scanName, f.OperatorNamespace); err != nil {
		t.Fatal(err)
	}
	pods := &corev1.PodList{}
	if err := f.Client.List(context.TODO(), pods, client.InNamespace(f.OperatorNamespace),
		client.MatchingLabels{compv1alpha1.ComplianceScanLabel: scanName}); err != nil {
		t.Fatal(err)
	}
	if len(pods.Items) != 0 {
		t.Fatalf("a rejected scan started %d pod(s)", len(pods.Items))
	}
}
