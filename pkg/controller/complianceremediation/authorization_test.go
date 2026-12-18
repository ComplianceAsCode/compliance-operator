package complianceremediation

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
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

var _ = Describe("Remediations of a namespace that isn't authorized", func() {
	const tenantNs = "tenant-ns"
	var (
		reconciler *ReconcileComplianceRemediation
		rem        *compv1alpha1.ComplianceRemediation
		cm         *corev1.ConfigMap
		logger     logr.Logger
		ctx        = context.TODO()
	)

	BeforeEach(func() {
		Expect(os.Setenv(common.AuthorizedNamespacesEnv, "other-ns")).To(Succeed())

		cm = &corev1.ConfigMap{
			TypeMeta:   metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
			ObjectMeta: metav1.ObjectMeta{Name: "my-cm", Namespace: tenantNs},
			Data:       map[string]string{"key": "val"},
		}
		obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(cm)
		Expect(err).ToNot(HaveOccurred())
		rem = &compv1alpha1.ComplianceRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: "my-rem", Namespace: tenantNs},
		}
		rem.Spec.Apply = true
		rem.Spec.Type = compv1alpha1.ConfigurationRemediation
		rem.Spec.Current.Object = &unstructured.Unstructured{Object: obj}

		cscheme := scheme.Scheme
		Expect(apis.AddToScheme(cscheme)).To(Succeed())
		client := fake.NewClientBuilder().
			WithScheme(cscheme).
			WithStatusSubresource(rem).
			WithRuntimeObjects(rem).
			Build()
		mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
		Expect(mockMetrics.Register()).To(Succeed())
		reconciler = &ReconcileComplianceRemediation{Client: client, Scheme: cscheme, Metrics: mockMetrics}
		zaplog, _ := zap.NewDevelopment()
		logger = zapr.NewLogger(zaplog)
	})

	AfterEach(func() {
		Expect(os.Unsetenv(common.AuthorizedNamespacesEnv)).To(Succeed())
	})

	cmExists := func() bool {
		err := reconciler.Client.Get(ctx, types.NamespacedName{Name: cm.Name, Namespace: cm.Namespace}, &corev1.ConfigMap{})
		if kerrors.IsNotFound(err) {
			return false
		}
		Expect(err).ToNot(HaveOccurred())
		return true
	}

	It("doesn't apply a remediation and says why", func() {
		err := reconciler.reconcileRemediation(rem, logger)
		Expect(err).To(HaveOccurred())
		Expect(common.IsRetriable(err)).To(BeFalse())
		Expect(err.Error()).To(ContainSubstring(common.AuthorizedNamespacesEnv))
		Expect(cmExists()).To(BeFalse())
	})

	It("doesn't remove an applied remediation", func() {
		Expect(reconciler.Client.Create(ctx, cm)).To(Succeed())
		rem.Spec.Apply = false
		rem.Status.ApplicationState = compv1alpha1.RemediationApplied
		Expect(reconciler.reconcileRemediation(rem, logger)).To(HaveOccurred())
		Expect(cmExists()).To(BeTrue())
	})

	It("reports nothing while no change is asked for", func() {
		rem.Spec.Apply = false
		rem.Status.ApplicationState = compv1alpha1.RemediationNotApplied
		Expect(reconciler.reconcileRemediation(rem, logger)).To(Succeed())
		Expect(cmExists()).To(BeFalse())
	})

	It("applies the remediation once the namespace is authorized", func() {
		Expect(os.Setenv(common.AuthorizedNamespacesEnv, "other-ns,"+tenantNs)).To(Succeed())
		Expect(reconciler.reconcileRemediation(rem, logger)).To(Succeed())
		Expect(cmExists()).To(BeTrue())
	})
})
