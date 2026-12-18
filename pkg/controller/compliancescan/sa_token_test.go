package compliancescan

import (
	"testing"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
)

// assertContentContainerHasNoToken checks that the pod runs its content image
// without the pod's service account token, and that every other container
// still has it.
func assertContentContainerHasNoToken(t *testing.T, what string, spec corev1.PodSpec) {
	t.Helper()
	if spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken {
		t.Errorf("%s: automatic token mount must be off", what)
	}
	sawContent := false
	for _, c := range append(append([]corev1.Container{}, spec.InitContainers...), spec.Containers...) {
		hasToken := false
		for _, m := range c.VolumeMounts {
			if m.MountPath == utils.ServiceAccountTokenMountPath {
				hasToken = true
			}
		}
		if c.Name == utils.ContentContainerName {
			sawContent = true
			if hasToken {
				t.Errorf("%s: the content container must not get the service account token", what)
			}
		} else if !hasToken {
			t.Errorf("%s: container %q must keep the service account token", what, c.Name)
		}
	}
	if !sawContent {
		t.Errorf("%s: no content container found", what)
	}
}

func TestOperandPodsRunContentImageWithoutToken(t *testing.T) {
	logger := logr.Discard()
	r := &ReconcileComplianceScan{}
	scan := &compv1alpha1.ComplianceScan{
		ObjectMeta: metav1.ObjectMeta{Name: "test-scan", Namespace: common.GetComplianceOperatorNamespace()},
		Spec:       compv1alpha1.ComplianceScanSpec{ContentImage: "example.com/content:v1", Content: "ssg-ocp4-ds.xml"},
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}}

	assertContentContainerHasNoToken(t, "node scanner", newScanPodForNode(scan, node, logger).Spec)
	assertContentContainerHasNoToken(t, "platform scanner", r.newPlatformScanPod(scan, logger).Spec)
	assertContentContainerHasNoToken(t, "aggregator", r.newAggregatorPod(scan, logger).Spec)
}
