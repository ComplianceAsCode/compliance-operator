package complianceremediation

import (
	"context"

	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics/metricsfakes"
)

var _ = Describe("Remediations of tenant namespaces", func() {
	const tenantNs = "team-a"

	var (
		reconciler *ReconcileComplianceRemediation
		recorder   *record.FakeRecorder
	)

	// newRemediation returns a remediation of namespace ns whose payload was
	// written by the operator.
	newRemediation := func(ns string, apply bool, state compv1alpha1.RemediationApplicationState) *compv1alpha1.ComplianceRemediation {
		rem := &compv1alpha1.ComplianceRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: "rem", Namespace: ns},
			Spec: compv1alpha1.ComplianceRemediationSpec{
				ComplianceRemediationSpecMeta: compv1alpha1.ComplianceRemediationSpecMeta{
					Apply: apply,
					Type:  compv1alpha1.ConfigurationRemediation,
				},
				Current: compv1alpha1.ComplianceRemediationPayload{Object: configMapPayload("legit-cm", "fixed")},
			},
			Status: compv1alpha1.ComplianceRemediationStatus{ApplicationState: state},
		}
		stampDigests(rem)
		return rem
	}

	// appliedEarlier is the object that a remediation created before tenant
	// namespaces were restricted.
	appliedEarlier := func() *corev1.ConfigMap {
		return &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "legit-cm",
				Namespace:   "test-ns",
				Annotations: map[string]string{compv1alpha1.RemediationCreatedByOperatorAnnotation: ""},
			},
			Data: map[string]string{"key": "earlier"},
		}
	}

	setUp := func(objs ...client.Object) {
		s := runtime.NewScheme()
		Expect(clientgoscheme.AddToScheme(s)).To(Succeed())
		Expect(apis.AddToScheme(s)).To(Succeed())
		c := fake.NewClientBuilder().WithScheme(s).
			WithStatusSubresource(&compv1alpha1.ComplianceRemediation{}).
			WithObjects(objs...).Build()
		mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
		Expect(mockMetrics.Register()).To(Succeed())
		recorder = record.NewFakeRecorder(10)
		reconciler = &ReconcileComplianceRemediation{Client: c, Scheme: s, Recorder: recorder, Metrics: mockMetrics}
	}

	reconcileRemediation := func(ns string) {
		_, err := reconciler.Reconcile(context.TODO(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "rem", Namespace: ns}})
		Expect(err).To(BeNil())
	}

	stored := func(ns string) *compv1alpha1.ComplianceRemediation {
		rem := &compv1alpha1.ComplianceRemediation{}
		Expect(reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: "rem", Namespace: ns}, rem)).To(Succeed())
		return rem
	}

	// appliedObject returns the data of the object of the remediation, or nil
	// if there is none.
	appliedObject := func() map[string]string {
		cm := &corev1.ConfigMap{}
		err := reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: "legit-cm", Namespace: "test-ns"}, cm)
		if kerrors.IsNotFound(err) {
			return nil
		}
		Expect(err).To(BeNil())
		return cm.Data
	}

	// approve sets spec.apply as a user of the namespace would.
	approve := func(ns string, apply bool) {
		rem := stored(ns)
		rem.Spec.Apply = apply
		Expect(reconciler.Client.Update(context.TODO(), rem)).To(Succeed())
	}

	BeforeEach(func() {
		common.ResetTenantNamespacePolicy()
		// OLM role aggregation is on.
		common.SetBuiltinRolesWriteAccess(true, nil)
	})
	AfterEach(common.ResetTenantNamespacePolicy)

	Context("while tenant namespaces are restricted", func() {
		It("set an approval back and apply nothing, and say why, once", func() {
			setUp(newRemediation(tenantNs, true, compv1alpha1.RemediationPending))

			reconcileRemediation(tenantNs)
			Expect(appliedObject()).To(BeNil())
			first := stored(tenantNs)
			Expect(first.Spec.Apply).To(BeFalse())
			Expect(first.Status.ApplicationState).To(Equal(compv1alpha1.RemediationPending))
			Expect(first.Status.ErrorMessage).To(And(
				ContainSubstring("doesn't apply, update or remove the objects of the remediations of tenant namespaces while they are restricted"),
				ContainSubstring("keeps spec.apply at false, which matches the application state Pending"),
				ContainSubstring("Tenant namespaces are restricted because the built-in edit/admin roles can write Compliance Operator resources."),
				ContainSubstring("turn off OLM role aggregation, or set TENANT_NAMESPACE_POLICY=unrestricted")))
			Expect(recorder.Events).To(HaveLen(1))
			Expect(<-recorder.Events).To(And(ContainSubstring("TenantNamespaceRestricted"), ContainSubstring("Set spec.apply back to false.")))

			// Reconciling again doesn't rewrite the remediation or repeat the event.
			reconcileRemediation(tenantNs)
			Expect(stored(tenantNs).ResourceVersion).To(Equal(first.ResourceVersion))
			Expect(recorder.Events).To(BeEmpty())
		})

		It("set an unapproval of an applied remediation back and leave its object", func() {
			setUp(newRemediation(tenantNs, false, compv1alpha1.RemediationApplied), appliedEarlier())

			reconcileRemediation(tenantNs)
			Expect(appliedObject()).To(Equal(map[string]string{"key": "earlier"}))
			Expect(stored(tenantNs).Spec.Apply).To(BeTrue())
			Expect(stored(tenantNs).Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))
			Expect(<-recorder.Events).To(ContainSubstring("Set spec.apply back to true."))
		})

		It("keep an outdated remediation, whose outdated payload is applied, approved", func() {
			setUp(newRemediation(tenantNs, false, compv1alpha1.RemediationOutdated), appliedEarlier())

			reconcileRemediation(tenantNs)
			Expect(stored(tenantNs).Spec.Apply).To(BeTrue())
			Expect(appliedObject()).To(Equal(map[string]string{"key": "earlier"}))
		})

		It("don't update the object of an applied remediation", func() {
			setUp(newRemediation(tenantNs, true, compv1alpha1.RemediationApplied), appliedEarlier())

			reconcileRemediation(tenantNs)
			Expect(appliedObject()).To(Equal(map[string]string{"key": "earlier"}))
			Expect(stored(tenantNs).Spec.Apply).To(BeTrue())
			Expect(stored(tenantNs).Status.ErrorMessage).To(ContainSubstring("leaves objects applied earlier as they are"))
			Expect(recorder.Events).To(BeEmpty())
		})

		It("say when they are restricted because of TENANT_NAMESPACE_POLICY", func() {
			common.SetTenantNamespacePolicy("restricted")
			common.SetBuiltinRolesWriteAccess(false, nil)
			setUp(newRemediation(tenantNs, true, compv1alpha1.RemediationPending))

			reconcileRemediation(tenantNs)
			Expect(stored(tenantNs).Spec.Apply).To(BeFalse())
			Expect(stored(tenantNs).Status.ErrorMessage).To(And(
				ContainSubstring("because TENANT_NAMESPACE_POLICY=restricted."),
				ContainSubstring("set TENANT_NAMESPACE_POLICY to auto or unrestricted")))
		})

		It("restrict tenant namespaces when the built-in roles can't be read", func() {
			common.SetBuiltinRolesWriteAccess(false, kerrors.NewServiceUnavailable("down"))
			setUp(newRemediation(tenantNs, true, compv1alpha1.RemediationPending))

			reconcileRemediation(tenantNs)
			Expect(appliedObject()).To(BeNil())
			Expect(stored(tenantNs).Status.ErrorMessage).To(ContainSubstring("couldn't be read"))
		})
	})

	It("don't apply what was approved while restricted once the restriction lifts, only what is approved after", func() {
		setUp(newRemediation(tenantNs, true, compv1alpha1.RemediationPending))
		reconcileRemediation(tenantNs)
		Expect(stored(tenantNs).Spec.Apply).To(BeFalse())

		// OLM role aggregation is turned off.
		common.SetBuiltinRolesWriteAccess(false, nil)
		reconcileRemediation(tenantNs)
		Expect(appliedObject()).To(BeNil())
		Expect(stored(tenantNs).Status.ApplicationState).To(Equal(compv1alpha1.RemediationNotApplied))
		Expect(stored(tenantNs).Status.ErrorMessage).To(BeEmpty())

		approve(tenantNs, true)
		reconcileRemediation(tenantNs)
		Expect(appliedObject()).To(Equal(map[string]string{"key": "fixed"}))
		Expect(stored(tenantNs).Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))
	})

	It("apply the remediations of tenant namespaces when unrestricted", func() {
		common.SetTenantNamespacePolicy("unrestricted")
		setUp(newRemediation(tenantNs, true, compv1alpha1.RemediationPending))

		reconcileRemediation(tenantNs)
		Expect(appliedObject()).To(Equal(map[string]string{"key": "fixed"}))
		Expect(stored(tenantNs).Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))
		Expect(recorder.Events).To(BeEmpty())
	})

	It("apply and unapply the remediations of the operator namespace, whatever the policy", func() {
		common.SetTenantNamespacePolicy("restricted")
		opNs := common.GetComplianceOperatorNamespace()
		setUp(newRemediation(opNs, true, compv1alpha1.RemediationPending))

		reconcileRemediation(opNs)
		Expect(appliedObject()).To(Equal(map[string]string{"key": "fixed"}))
		Expect(stored(opNs).Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))
		Expect(stored(opNs).Status.ErrorMessage).To(BeEmpty())

		approve(opNs, false)
		reconcileRemediation(opNs)
		Expect(appliedObject()).To(BeNil())
		Expect(recorder.Events).To(BeEmpty())
	})
})
