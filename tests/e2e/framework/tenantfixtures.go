package framework

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/util/retry"
	dynclient "sigs.k8s.io/controller-runtime/pkg/client"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
)

// tenantWaitTimeout covers the operator reading the built-in roles every 30
// seconds before it reconciles the objects of tenant namespaces again, plus
// the reconcile itself.
const tenantWaitTimeout = 3 * time.Minute

// NewConfigMapRemediation returns a hand-made ComplianceRemediation in
// remNamespace whose payload is a ConfigMap in the operator namespace: the
// sentinel object that tells whether the operator applied the payload. The
// tests record its payload digest (RecordPayloadDigest), which only the
// operator's aggregator would otherwise do, so the operator applies it.
// Deleting the remediation doesn't unapply the sentinel: only the operator
// namespace's deletion removes an applied one.
func (f *Framework) NewConfigMapRemediation(remNamespace, remName, cmName string, apply bool) *compv1alpha1.ComplianceRemediation {
	unstruct := &unstructured.Unstructured{}
	unstruct.SetUnstructuredContent(map[string]interface{}{
		"kind":       "ConfigMap",
		"apiVersion": "v1",
		"metadata": map[string]interface{}{
			"name":      cmName,
			"namespace": f.OperatorNamespace,
		},
		"data": map[string]interface{}{"key": "value"},
	})
	return &compv1alpha1.ComplianceRemediation{
		ObjectMeta: metav1.ObjectMeta{Name: remName, Namespace: remNamespace},
		Spec: compv1alpha1.ComplianceRemediationSpec{
			ComplianceRemediationSpecMeta: compv1alpha1.ComplianceRemediationSpecMeta{Apply: apply},
			Current:                       compv1alpha1.ComplianceRemediationPayload{Object: unstruct},
		},
	}
}

// NewSingleRuleScan returns a platform ComplianceScan in ns that runs a single
// rule of a profile of the given content, without a TailoredProfile: raw
// result storage is off, so the scan needs no result server or volume, and
// debug is off, so the operator reaps the scan's pods when it finishes.
func (f *Framework) NewSingleRuleScan(ns, name, contentImage, contentFile, profile, rule string) *compv1alpha1.ComplianceScan {
	noRawStorage := false
	return &compv1alpha1.ComplianceScan{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: compv1alpha1.ComplianceScanSpec{
			ScanType:     compv1alpha1.ScanTypePlatform,
			ContentImage: contentImage,
			Content:      contentFile,
			Profile:      profile,
			Rule:         rule,
			ComplianceScanSettings: compv1alpha1.ComplianceScanSettings{
				RawResultStorage: compv1alpha1.RawResultStorageSettings{
					Enabled: &noRawStorage,
				},
			},
		},
	}
}

// WaitForRemediationMessage waits until the status of the remediation says a
// message that contains part. An empty part waits until the message is empty.
func (f *Framework) WaitForRemediationMessage(ns, name, part string) error {
	key := types.NamespacedName{Name: name, Namespace: ns}
	return wait.PollImmediate(RetryInterval, tenantWaitTimeout, func() (bool, error) {
		rem := &compv1alpha1.ComplianceRemediation{}
		if err := f.Client.Get(context.TODO(), key, rem); err != nil {
			return false, nil
		}
		if part == "" {
			return rem.Status.ErrorMessage == "", nil
		}
		return strings.Contains(rem.Status.ErrorMessage, part), nil
	})
}

// GetRemediation returns the current state of the remediation.
func (f *Framework) GetRemediation(ns, name string) (*compv1alpha1.ComplianceRemediation, error) {
	rem := &compv1alpha1.ComplianceRemediation{}
	err := f.Client.Get(context.TODO(), types.NamespacedName{Name: name, Namespace: ns}, rem)
	return rem, err
}

// WaitForScanResult waits until the scan in ns is DONE with the given result
// and, when messagePart isn't empty, an error message that contains it. It
// returns the final scan.
func (f *Framework) WaitForScanResult(ns, name string, result compv1alpha1.ComplianceScanStatusResult, messagePart string) (*compv1alpha1.ComplianceScan, error) {
	key := types.NamespacedName{Name: name, Namespace: ns}
	scan := &compv1alpha1.ComplianceScan{}
	err := wait.PollImmediate(RetryInterval, Timeout, func() (bool, error) {
		if err := f.Client.Get(context.TODO(), key, scan); err != nil {
			return false, nil
		}
		if scan.Status.Phase != compv1alpha1.PhaseDone || scan.Status.Result != result {
			return false, nil
		}
		if messagePart != "" && !strings.Contains(scan.Status.ErrorMessage, messagePart) {
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		return scan, fmt.Errorf("scan %s/%s never reached %s/%s: phase=%s result=%s message=%q",
			ns, name, compv1alpha1.PhaseDone, result, scan.Status.Phase, scan.Status.Result, scan.Status.ErrorMessage)
	}
	return scan, nil
}

// GetScan returns the current state of the scan.
func (f *Framework) GetScan(ns, name string) (*compv1alpha1.ComplianceScan, error) {
	scan := &compv1alpha1.ComplianceScan{}
	err := f.Client.Get(context.TODO(), types.NamespacedName{Name: name, Namespace: ns}, scan)
	return scan, err
}

// WaitForProfileBundleMessage waits until the status of the ProfileBundle
// says a message that contains part, and returns it. An empty part waits
// until the message is empty.
func (f *Framework) WaitForProfileBundleMessage(ns, name, part string) (*compv1alpha1.ProfileBundle, error) {
	key := types.NamespacedName{Name: name, Namespace: ns}
	pb := &compv1alpha1.ProfileBundle{}
	err := wait.PollImmediate(RetryInterval, tenantWaitTimeout, func() (bool, error) {
		if err := f.Client.Get(context.TODO(), key, pb); err != nil {
			return false, nil
		}
		if part == "" {
			return pb.Status.ErrorMessage == "", nil
		}
		return strings.Contains(pb.Status.ErrorMessage, part), nil
	})
	if err != nil {
		return pb, fmt.Errorf("ProfileBundle %s/%s never said %q: status=%s message=%q",
			ns, name, part, pb.Status.DataStreamStatus, pb.Status.ErrorMessage)
	}
	return pb, nil
}

// GetProfileBundle returns the current state of the ProfileBundle.
func (f *Framework) GetProfileBundle(ns, name string) (*compv1alpha1.ProfileBundle, error) {
	pb := &compv1alpha1.ProfileBundle{}
	err := f.Client.Get(context.TODO(), types.NamespacedName{Name: name, Namespace: ns}, pb)
	return pb, err
}

// AnnotateRescan asks for a rescan of the scan, like `oc annotate` would.
func (f *Framework) AnnotateRescan(ns, name string) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		scan := &compv1alpha1.ComplianceScan{}
		key := types.NamespacedName{Name: name, Namespace: ns}
		if err := f.Client.Get(context.TODO(), key, scan); err != nil {
			return err
		}
		annotations := scan.GetAnnotations()
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[compv1alpha1.ComplianceScanRescanAnnotation] = ""
		scan.SetAnnotations(annotations)
		return f.Client.Update(context.TODO(), scan)
	})
}

// WaitForEvent waits until a Warning event with the given reason exists for
// the object named objName in ns.
func (f *Framework) WaitForEvent(ns, objName, reason string) error {
	return wait.PollImmediate(RetryInterval, tenantWaitTimeout, func() (bool, error) {
		count, err := f.EventCount(ns, objName, reason)
		if err != nil {
			return false, nil
		}
		return count > 0, nil
	})
}

// WaitForEventCount waits until more than count Warning events with the given
// reason were recorded for the object named objName in ns. Take the count
// BEFORE acting on the object: the operator may record the reaction before a
// count taken afterwards is read, and the wait would never end. The event
// recorder folds repeated events into one object with a higher count, so
// EventCount sums the counts of the matching objects.
func (f *Framework) WaitForEventCount(ns, objName, reason string, count int) error {
	return wait.PollImmediate(RetryInterval, tenantWaitTimeout, func() (bool, error) {
		got, err := f.EventCount(ns, objName, reason)
		if err != nil {
			return false, nil
		}
		return got > count, nil
	})
}

// EventCount returns how often a Warning event with the given reason was
// recorded for the object named objName in ns: the recorder folds repeated
// events into one object with a count, so the counts of the matching objects
// are summed. Events are recorded by the operator about the objects it
// refuses or holds back in tenant namespaces.
func (f *Framework) EventCount(ns, objName, reason string) (int, error) {
	events, err := f.KubeClient.CoreV1().Events(ns).List(context.TODO(), metav1.ListOptions{})
	if err != nil {
		return 0, err
	}
	count := 0
	for i := range events.Items {
		event := &events.Items[i]
		if event.Type == corev1.EventTypeWarning && event.Reason == reason && event.InvolvedObject.Name == objName {
			count += int(event.Count)
		}
	}
	return count, nil
}

// AssertNoScanPods fails the test when the operator namespace holds any pod
// of the scan named scanName for long: the pods of a scan are created in the
// operator namespace and labelled after it, so a scan that was refused before
// its pods launched leaves none, and a scan that ran leaves none once the
// operator has reaped them (debug scans keep theirs, which is why the scan
// fixtures turn debug off). Call it only after waiting for the operator's own
// signal (the scan status or an event) that it refused or finished the scan.
func (f *Framework) AssertNoScanPods(t *testing.T, scanName string) {
	t.Helper()
	err := wait.PollImmediate(time.Second, 30*time.Second, func() (bool, error) {
		pods, err := f.KubeClient.CoreV1().Pods(f.OperatorNamespace).List(context.TODO(), metav1.ListOptions{
			LabelSelector: fmt.Sprintf("%s=%s", compv1alpha1.ComplianceScanLabel, scanName),
		})
		if err != nil {
			return false, nil
		}
		return len(pods.Items) == 0, nil
	})
	if err != nil {
		pods, _ := f.KubeClient.CoreV1().Pods(f.OperatorNamespace).List(context.TODO(), metav1.ListOptions{
			LabelSelector: fmt.Sprintf("%s=%s", compv1alpha1.ComplianceScanLabel, scanName),
		})
		names := make([]string, 0, len(pods.Items))
		for i := range pods.Items {
			names = append(names, pods.Items[i].Name)
		}
		t.Fatalf("scan %s still has pods in %s: %v", scanName, f.OperatorNamespace, names)
	}
}

// AssertNoParserDeployment fails the test when the operator namespace holds
// the parser Deployment of the ProfileBundle named pbName in pbNamespace: the
// parser of a tenant bundle that the operator refuses to parse never runs.
func (f *Framework) AssertNoParserDeployment(t *testing.T, pbName, pbNamespace string) {
	t.Helper()
	deploymentName := fmt.Sprintf("%s-%s-pp", pbName, pbNamespace)
	_, err := f.KubeClient.AppsV1().Deployments(f.OperatorNamespace).Get(
		context.TODO(), deploymentName, metav1.GetOptions{})
	if err == nil {
		t.Fatalf("ProfileBundle %s/%s has a parser deployment %s", pbNamespace, pbName, deploymentName)
	}
	if !apierrors.IsNotFound(err) {
		t.Fatalf("getting the parser deployment %s: %v", deploymentName, err)
	}
}

// AssertNoSentinel fails the test when the sentinel ConfigMap named cmName
// exists in the operator namespace: the object of a remediation that the
// operator refused to apply.
func (f *Framework) AssertNoSentinel(t *testing.T, cmName string) {
	t.Helper()
	err := f.Client.Get(context.TODO(), types.NamespacedName{Name: cmName, Namespace: f.OperatorNamespace}, &corev1.ConfigMap{})
	if err == nil {
		t.Fatalf("sentinel ConfigMap %s exists in %s", cmName, f.OperatorNamespace)
	}
	if !apierrors.IsNotFound(err) {
		t.Fatalf("getting the sentinel ConfigMap %s: %v", cmName, err)
	}
}

// AssertSentinel fails the test when the sentinel ConfigMap named cmName
// doesn't exist in the operator namespace.
func (f *Framework) AssertSentinel(t *testing.T, cmName string) {
	t.Helper()
	if err := f.Client.Get(context.TODO(), types.NamespacedName{Name: cmName, Namespace: f.OperatorNamespace}, &corev1.ConfigMap{}); err != nil {
		t.Fatalf("sentinel ConfigMap %s missing in %s: %v", cmName, f.OperatorNamespace, err)
	}
}

// WaitForSuiteMessage waits until the status of the ComplianceSuite says a
// message that contains part, and returns it.
func (f *Framework) WaitForSuiteMessage(ns, name string, part string) (*compv1alpha1.ComplianceSuite, error) {
	key := types.NamespacedName{Name: name, Namespace: ns}
	suite := &compv1alpha1.ComplianceSuite{}
	err := wait.PollImmediate(RetryInterval, Timeout, func() (bool, error) {
		if err := f.Client.Get(context.TODO(), key, suite); err != nil {
			return false, nil
		}
		return strings.Contains(suite.Status.ErrorMessage, part), nil
	})
	if err != nil {
		return suite, fmt.Errorf("suite %s/%s never said %q: phase=%s result=%s message=%q",
			ns, name, part, suite.Status.Phase, suite.Status.Result, suite.Status.ErrorMessage)
	}
	return suite, nil
}

// ListCheckResults returns the ComplianceCheckResults of the scan named
// scanName in scanNamespace.
func (f *Framework) ListCheckResults(scanNamespace, scanName string) (*compv1alpha1.ComplianceCheckResultList, error) {
	list := &compv1alpha1.ComplianceCheckResultList{}
	err := f.Client.List(context.TODO(), list, dynclient.InNamespace(scanNamespace),
		dynclient.MatchingLabels{compv1alpha1.ComplianceScanLabel: scanName})
	return list, err
}
