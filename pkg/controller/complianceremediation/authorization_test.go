package complianceremediation

import (
	"context"
	"os"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics/metricsfakes"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

var _ = Describe("Remediations of a namespace that isn't authorized", func() {
	const tenantNs = "tenant-ns"
	var (
		reconciler *ReconcileComplianceRemediation
		rem        *compv1alpha1.ComplianceRemediation
		cm         *corev1.ConfigMap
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
	})

	AfterEach(func() {
		Expect(os.Unsetenv(common.AuthorizedNamespacesEnv)).To(Succeed())
	})

	start := func(objs ...client.Object) {
		cscheme := scheme.Scheme
		Expect(apis.AddToScheme(cscheme)).To(Succeed())
		c := fake.NewClientBuilder().
			WithScheme(cscheme).
			WithStatusSubresource(rem).
			WithObjects(append(objs, rem)...).
			Build()
		mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
		Expect(mockMetrics.Register()).To(Succeed())
		reconciler = &ReconcileComplianceRemediation{Client: c, Scheme: cscheme, Metrics: mockMetrics,
			Recorder: record.NewFakeRecorder(10)}
	}

	// reconcileRem runs the controller until the remediation settles and returns it.
	reconcileRem := func() *compv1alpha1.ComplianceRemediation {
		req := reconcile.Request{NamespacedName: types.NamespacedName{Name: rem.Name, Namespace: rem.Namespace}}
		for i := 0; i < 4; i++ {
			_, err := reconciler.Reconcile(ctx, req)
			Expect(err).ToNot(HaveOccurred())
		}
		got := &compv1alpha1.ComplianceRemediation{}
		Expect(reconciler.Client.Get(ctx, req.NamespacedName, got)).To(Succeed())
		return got
	}

	cmExists := func() bool {
		err := reconciler.Client.Get(ctx, types.NamespacedName{Name: cm.Name, Namespace: cm.Namespace}, &corev1.ConfigMap{})
		if kerrors.IsNotFound(err) {
			return false
		}
		Expect(err).ToNot(HaveOccurred())
		return true
	}

	It("doesn't apply a remediation and says why", func() {
		start()
		got := reconcileRem()
		Expect(cmExists()).To(BeFalse())
		Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationNotApplied))
		Expect(got.Status.ErrorMessage).To(ContainSubstring(common.AuthorizedNamespacesEnv))
	})

	It("doesn't remove an applied remediation, which stays Applied", func() {
		rem.Spec.Apply = false
		rem.Status.ApplicationState = compv1alpha1.RemediationApplied
		start(cm)
		got := reconcileRem()
		Expect(cmExists()).To(BeTrue())
		Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))
		Expect(got.Status.ErrorMessage).To(ContainSubstring(common.AuthorizedNamespacesEnv))

		By("dropping the message when the change isn't asked for anymore")
		got.Spec.Apply = true
		Expect(reconciler.Client.Update(ctx, got)).To(Succeed())
		got = reconcileRem()
		Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))
		Expect(got.Status.ErrorMessage).To(BeEmpty())
	})

	It("doesn't update an outdated remediation, which stays Outdated, and warns once", func() {
		// The operator kept the previous object applied; spec.outdated was removed to move to spec.current.
		rem.Status.ApplicationState = compv1alpha1.RemediationOutdated
		start(cm)
		got := reconcileRem()
		Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationOutdated))
		Expect(got.Status.ErrorMessage).To(ContainSubstring(common.AuthorizedNamespacesEnv))
		events := reconciler.Recorder.(*record.FakeRecorder).Events
		Expect(events).To(HaveLen(1))
		Expect(<-events).To(ContainSubstring("RemediationNotAuthorized"))
	})

	It("doesn't look up the objects it depends on", func() {
		other := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "other-cm", Namespace: "other-ns"}}
		rem.Annotations = map[string]string{compv1alpha1.RemediationObjectDependencyAnnotation: `[{"apiVersion":"v1","kind":"ConfigMap","name":"other-cm","namespace":"other-ns"}]`}
		start(other)
		got := reconcileRem()
		Expect(got.Annotations).ToNot(HaveKey(compv1alpha1.RemediationDependenciesMetAnnotation))
		Expect(got.Labels).ToNot(HaveKey(compv1alpha1.RemediationHasUnmetDependenciesLabel))
		Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationNotApplied))
	})

	It("applies the remediation once the namespace is authorized", func() {
		start()
		Expect(reconcileRem().Status.ErrorMessage).ToNot(BeEmpty())
		Expect(os.Setenv(common.AuthorizedNamespacesEnv, "other-ns,"+tenantNs)).To(Succeed())
		got := reconcileRem()
		Expect(cmExists()).To(BeTrue())
		Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))
		Expect(got.Status.ErrorMessage).To(BeEmpty())
	})
})
