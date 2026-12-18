package compliancescan

import (
	"context"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics/metricsfakes"
	. "github.com/onsi/gomega"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const testScanName = "ocp4-cis"

// newTestReconciler returns a reconciler on a fake client holding objs.
func newTestReconciler(objs ...client.Object) *ReconcileComplianceScan {
	cscheme := scheme.Scheme
	Expect(apis.AddToScheme(cscheme)).To(Succeed())
	c := fake.NewClientBuilder().
		WithScheme(cscheme).
		WithStatusSubresource(&compv1alpha1.ComplianceScan{}).
		WithObjects(objs...).
		Build()
	mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
	Expect(mockMetrics.Register()).To(Succeed())
	return &ReconcileComplianceScan{Client: c, Scheme: cscheme, Metrics: mockMetrics, Recorder: record.NewFakeRecorder(10)}
}

// newTestScan returns a pending node scan named testScanName in namespace ns.
func newTestScan(ns string) *compv1alpha1.ComplianceScan {
	scan := &compv1alpha1.ComplianceScan{
		ObjectMeta: metav1.ObjectMeta{Name: testScanName, Namespace: ns},
		Spec: compv1alpha1.ComplianceScanSpec{
			ScanType:     compv1alpha1.ScanTypeNode,
			ScannerType:  compv1alpha1.ScannerTypeOpenSCAP,
			ContentImage: "registry.example.com/content:latest",
			Content:      "ssg-ocp4-ds.xml",
			Profile:      "xccdf_org.ssgproject.content_profile_cis-node",
		},
		Status: compv1alpha1.ComplianceScanStatus{Phase: compv1alpha1.PhasePending},
	}
	scan.Spec.RawResultStorage = compv1alpha1.RawResultStorageSettings{
		Size:          compv1alpha1.DefaultRawStorageSize,
		Enabled:       &trueVal,
		PVAccessModes: defaultAccessMode,
	}
	return scan
}

func objectExists(r *ReconcileComplianceScan, obj client.Object) bool {
	err := r.Client.Get(context.TODO(), types.NamespacedName{Name: obj.GetName(), Namespace: obj.GetNamespace()}, obj)
	if kerrors.IsNotFound(err) {
		return false
	}
	Expect(err).ToNot(HaveOccurred())
	return true
}
