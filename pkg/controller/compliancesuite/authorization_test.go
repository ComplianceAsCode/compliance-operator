package compliancesuite

import (
	"context"
	"os"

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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

var _ = Describe("Suites of a namespace that isn't authorized", func() {
	const (
		suiteNs   = "tenant-ns"
		suiteName = "my-suite"
		scanName  = "my-scan"
		remName   = "my-rem"
	)
	var (
		reconciler *ReconcileComplianceSuite
		recorder   *record.FakeRecorder
		suite      *compv1alpha1.ComplianceSuite
		logger     logr.Logger
		ctx        = context.TODO()
	)

	BeforeEach(func() {
		Expect(os.Setenv(common.AuthorizedNamespacesEnv, "other-ns")).To(Succeed())

		cm := &corev1.ConfigMap{
			TypeMeta:   metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
			ObjectMeta: metav1.ObjectMeta{Name: "my-cm", Namespace: suiteNs},
		}
		obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(cm)
		Expect(err).ToNot(HaveOccurred())
		rem := &compv1alpha1.ComplianceRemediation{
			ObjectMeta: metav1.ObjectMeta{
				Name:      remName,
				Namespace: suiteNs,
				Labels:    map[string]string{compv1alpha1.SuiteLabel: suiteName, compv1alpha1.ComplianceScanLabel: scanName},
			},
		}
		rem.Spec.Current.Object = &unstructured.Unstructured{Object: obj}
		scan := &compv1alpha1.ComplianceScan{
			ObjectMeta: metav1.ObjectMeta{
				Name:      scanName,
				Namespace: suiteNs,
				Labels:    map[string]string{compv1alpha1.SuiteLabel: suiteName},
			},
			Status: compv1alpha1.ComplianceScanStatus{Phase: compv1alpha1.PhaseDone},
		}
		suite = &compv1alpha1.ComplianceSuite{
			ObjectMeta: metav1.ObjectMeta{Name: suiteName, Namespace: suiteNs},
			Status:     compv1alpha1.ComplianceSuiteStatus{Phase: compv1alpha1.PhaseDone},
		}

		cscheme := scheme.Scheme
		Expect(apis.AddToScheme(cscheme)).To(Succeed())
		Expect(mcfgapi.Install(cscheme)).To(Succeed())
		client := fake.NewClientBuilder().
			WithScheme(cscheme).
			WithStatusSubresource(suite, rem, scan).
			WithRuntimeObjects(suite, rem, scan).
			Build()
		mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
		Expect(mockMetrics.Register()).To(Succeed())
		recorder = record.NewFakeRecorder(10)
		reconciler = &ReconcileComplianceSuite{Reader: client, Client: client, Scheme: cscheme, Metrics: mockMetrics, Recorder: recorder}
		zaplog, _ := zap.NewDevelopment()
		logger = zapr.NewLogger(zaplog)
	})

	AfterEach(func() {
		Expect(os.Unsetenv(common.AuthorizedNamespacesEnv)).To(Succeed())
	})

	It("holds back a suite that applies remediations automatically", func() {
		suite.Spec.AutoApplyRemediations = true
		valid, msg := reconciler.validateSuite(suite)
		Expect(valid).To(BeFalse())
		Expect(msg).To(ContainSubstring(common.AuthorizedNamespacesEnv))
	})

	It("accepts a suite that doesn't apply remediations", func() {
		valid, _ := reconciler.validateSuite(suite)
		Expect(valid).To(BeTrue())
	})

	It("doesn't apply remediations for the apply-remediations annotation", func() {
		suite.Annotations = map[string]string{compv1alpha1.ApplyRemediationsAnnotation: ""}
		_, err := reconciler.reconcileRemediations(suite, logger)
		Expect(err).ToNot(HaveOccurred())
		rem := &compv1alpha1.ComplianceRemediation{}
		Expect(reconciler.Client.Get(ctx, types.NamespacedName{Name: remName, Namespace: suiteNs}, rem)).To(Succeed())
		Expect(rem.Spec.Apply).To(BeFalse())
		Expect(recorder.Events).To(Receive(ContainSubstring("RemediationsNotAuthorized")))
	})

	It("applies remediations once the namespace is authorized", func() {
		Expect(os.Setenv(common.AuthorizedNamespacesEnv, suiteNs)).To(Succeed())
		suite.Spec.AutoApplyRemediations = true
		valid, _ := reconciler.validateSuite(suite)
		Expect(valid).To(BeTrue())
		_, err := reconciler.reconcileRemediations(suite, logger)
		Expect(err).ToNot(HaveOccurred())
		rem := &compv1alpha1.ComplianceRemediation{}
		Expect(reconciler.Client.Get(ctx, types.NamespacedName{Name: remName, Namespace: suiteNs}, rem)).To(Succeed())
		Expect(rem.Spec.Apply).To(BeTrue())
	})

	It("drops the validation message once the suite is valid", func() {
		key := types.NamespacedName{Name: suiteName, Namespace: suiteNs}
		found := &compv1alpha1.ComplianceSuite{}
		Expect(reconciler.Client.Get(ctx, key, found)).To(Succeed())
		found.Finalizers = []string{compv1alpha1.SuiteFinalizer}
		Expect(reconciler.Client.Update(ctx, found)).To(Succeed())
		found.Status.ErrorMessage = suiteInvalidPrefix + "it was"
		found.Status.SetConditionInvalid()
		Expect(reconciler.Client.Status().Update(ctx, found)).To(Succeed())

		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).ToNot(HaveOccurred())
		Expect(reconciler.Client.Get(ctx, key, found)).To(Succeed())
		Expect(found.Status.ErrorMessage).To(BeEmpty())
	})
})
