package compliancesuite

import (
	"context"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics/metricsfakes"
	"github.com/go-logr/logr"
	"github.com/go-logr/zapr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	mcfgapi "github.com/openshift/api/machineconfiguration"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

var _ = Describe("Suites with the same name in other namespaces", func() {
	const (
		otherNs   = "other-ns"
		suiteName = "my-suite"
		scanName  = "my-scan"
		remName   = "my-rem"
	)
	var (
		reconciler *ReconcileComplianceSuite
		suite      *compv1alpha1.ComplianceSuite
		logger     logr.Logger
		ctx        = context.TODO()
		suiteNs    = common.GetComplianceOperatorNamespace()
	)

	// Each namespace has a finished scan labeled with the suite's name, and a
	// remediation from it.
	objectsIn := func(ns string) []runtime.Object {
		cm := &corev1.ConfigMap{
			TypeMeta:   metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
			ObjectMeta: metav1.ObjectMeta{Name: "my-cm", Namespace: ns},
		}
		obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(cm)
		Expect(err).ToNot(HaveOccurred())
		rem := &compv1alpha1.ComplianceRemediation{
			ObjectMeta: metav1.ObjectMeta{
				Name:      remName,
				Namespace: ns,
				Labels:    map[string]string{compv1alpha1.SuiteLabel: suiteName, compv1alpha1.ComplianceScanLabel: scanName},
			},
		}
		rem.Spec.Current.Object = &unstructured.Unstructured{Object: obj}
		scan := &compv1alpha1.ComplianceScan{
			ObjectMeta: metav1.ObjectMeta{
				Name:      scanName,
				Namespace: ns,
				Labels:    map[string]string{compv1alpha1.SuiteLabel: suiteName},
			},
			Status: compv1alpha1.ComplianceScanStatus{Phase: compv1alpha1.PhaseDone},
		}
		return []runtime.Object{rem, scan}
	}

	BeforeEach(func() {
		suite = &compv1alpha1.ComplianceSuite{
			ObjectMeta: metav1.ObjectMeta{Name: suiteName, Namespace: suiteNs},
			Status:     compv1alpha1.ComplianceSuiteStatus{Phase: compv1alpha1.PhaseDone},
		}
		cscheme := scheme.Scheme
		Expect(apis.AddToScheme(cscheme)).To(Succeed())
		Expect(mcfgapi.Install(cscheme)).To(Succeed())
		objs := append(objectsIn(suiteNs), objectsIn(otherNs)...)
		client := fake.NewClientBuilder().
			WithScheme(cscheme).
			WithStatusSubresource(suite, &compv1alpha1.ComplianceRemediation{}, &compv1alpha1.ComplianceScan{}).
			WithRuntimeObjects(append(objs, suite)...).
			Build()
		mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
		Expect(mockMetrics.Register()).To(Succeed())
		reconciler = &ReconcileComplianceSuite{Reader: client, Client: client, Scheme: cscheme, Metrics: mockMetrics,
			Recorder: record.NewFakeRecorder(10)}
		zaplog, _ := zap.NewDevelopment()
		logger = zapr.NewLogger(zaplog)
	})

	It("applies only the remediations of its own namespace", func() {
		suite.Spec.AutoApplyRemediations = true
		_, err := reconciler.reconcileRemediations(suite, logger)
		Expect(err).ToNot(HaveOccurred())
		for ns, want := range map[string]bool{suiteNs: true, otherNs: false} {
			rem := &compv1alpha1.ComplianceRemediation{}
			Expect(reconciler.Client.Get(ctx, types.NamespacedName{Name: remName, Namespace: ns}, rem)).To(Succeed())
			Expect(rem.Spec.Apply).To(Equal(want), "remediation in %s", ns)
		}
	})

	It("deletes only the scans of its own namespace", func() {
		_, err := reconciler.reconcileScans(suite, logger)
		Expect(err).ToNot(HaveOccurred())
		for ns, want := range map[string]bool{suiteNs: false, otherNs: true} {
			err := reconciler.Client.Get(ctx, types.NamespacedName{Name: scanName, Namespace: ns}, &compv1alpha1.ComplianceScan{})
			if want {
				Expect(err).ToNot(HaveOccurred(), "scan in %s", ns)
			} else {
				Expect(kerrors.IsNotFound(err)).To(BeTrue(), "scan in %s", ns)
			}
		}
	})
})
