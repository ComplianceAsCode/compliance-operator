package compliancesuite

import (
	"context"

	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	mcfgapi "github.com/openshift/api/machineconfiguration"
	mcfgv1 "github.com/openshift/api/machineconfiguration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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

var _ = Describe("Suites of tenant namespaces", func() {
	const (
		tenantNs = "team-a"
		poolName = "worker"
	)
	nodeSelector := map[string]string{"node-role.kubernetes.io/worker": ""}

	var (
		reconciler *ReconcileComplianceSuite
		recorder   *record.FakeRecorder
	)

	// objectsOf returns a done suite of namespace ns that applies remediations
	// as configured by mutate, its done scan, a MachineConfig remediation and
	// an outdated generic remediation of that scan.
	objectsOf := func(ns string, mutate func(*compv1alpha1.ComplianceSuite)) []client.Object {
		suite := &compv1alpha1.ComplianceSuite{
			ObjectMeta: metav1.ObjectMeta{Name: "suite", Namespace: ns, Finalizers: []string{compv1alpha1.SuiteFinalizer}, Generation: 1},
			Status:     compv1alpha1.ComplianceSuiteStatus{Phase: compv1alpha1.PhaseDone},
		}
		mutate(suite)
		scan := &compv1alpha1.ComplianceScan{
			ObjectMeta: metav1.ObjectMeta{Name: "scan", Namespace: ns},
			Spec:       compv1alpha1.ComplianceScanSpec{ScanType: compv1alpha1.ScanTypeNode, NodeSelector: nodeSelector},
			Status:     compv1alpha1.ComplianceScanStatus{Phase: compv1alpha1.PhaseDone},
		}
		remLabels := map[string]string{compv1alpha1.SuiteLabel: "suite", compv1alpha1.ComplianceScanLabel: "scan"}
		mcRem := &compv1alpha1.ComplianceRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: "mc-rem", Namespace: ns, Labels: remLabels},
			Spec: compv1alpha1.ComplianceRemediationSpec{
				Current: compv1alpha1.ComplianceRemediationPayload{Object: &unstructured.Unstructured{Object: map[string]interface{}{
					"apiVersion": mcfgapi.GroupName + "/v1",
					"kind":       "MachineConfig",
				}}},
			},
		}
		outdatedRem := &compv1alpha1.ComplianceRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: "outdated-rem", Namespace: ns, Labels: remLabels},
			Spec: compv1alpha1.ComplianceRemediationSpec{
				Current: compv1alpha1.ComplianceRemediationPayload{Object: &unstructured.Unstructured{Object: map[string]interface{}{
					"apiVersion": "v1",
					"kind":       "ConfigMap",
					"data":       map[string]interface{}{"key": "new"},
				}}},
				Outdated: compv1alpha1.ComplianceRemediationPayload{Object: &unstructured.Unstructured{Object: map[string]interface{}{
					"apiVersion": "v1",
					"kind":       "ConfigMap",
					"data":       map[string]interface{}{"key": "old"},
				}}},
			},
			Status: compv1alpha1.ComplianceRemediationStatus{ApplicationState: compv1alpha1.RemediationOutdated},
		}
		return []client.Object{suite, scan, mcRem, outdatedRem}
	}

	setUp := func(objs ...client.Object) {
		s := runtime.NewScheme()
		Expect(clientgoscheme.AddToScheme(s)).To(Succeed())
		Expect(apis.AddToScheme(s)).To(Succeed())
		Expect(mcfgapi.Install(s)).To(Succeed())
		pool := &mcfgv1.MachineConfigPool{
			ObjectMeta: metav1.ObjectMeta{Name: poolName},
			Spec:       mcfgv1.MachineConfigPoolSpec{NodeSelector: &metav1.LabelSelector{MatchLabels: nodeSelector}},
		}
		c := fake.NewClientBuilder().WithScheme(s).
			WithStatusSubresource(&compv1alpha1.ComplianceSuite{}, &compv1alpha1.ComplianceScan{}, &compv1alpha1.ComplianceRemediation{}).
			WithObjects(append(objs, pool)...).Build()
		mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
		Expect(mockMetrics.Register()).To(Succeed())
		recorder = record.NewFakeRecorder(10)
		reconciler = &ReconcileComplianceSuite{Reader: c, Client: c, Scheme: s, Recorder: recorder, Metrics: mockMetrics}
	}

	reconcileSuite := func(ns string) {
		suite := &compv1alpha1.ComplianceSuite{}
		Expect(reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: "suite", Namespace: ns}, suite)).To(Succeed())
		_, err := reconciler.reconcileRemediations(suite, logr.Discard())
		Expect(err).To(BeNil())
	}

	remediation := func(ns, name string) *compv1alpha1.ComplianceRemediation {
		rem := &compv1alpha1.ComplianceRemediation{}
		Expect(reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: name, Namespace: ns}, rem)).To(Succeed())
		return rem
	}

	poolPaused := func() bool {
		pool := &mcfgv1.MachineConfigPool{}
		Expect(reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: poolName}, pool)).To(Succeed())
		return pool.Spec.Paused
	}

	suiteAnnotations := func(ns string) map[string]string {
		suite := &compv1alpha1.ComplianceSuite{}
		Expect(reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: "suite", Namespace: ns}, suite)).To(Succeed())
		return suite.Annotations
	}

	autoApply := func(s *compv1alpha1.ComplianceSuite) {
		s.Spec.AutoApplyRemediations = true
		s.Spec.AutoUpdateRemediations = true
	}
	annotated := func(s *compv1alpha1.ComplianceSuite) {
		s.Annotations = map[string]string{
			compv1alpha1.ApplyRemediationsAnnotation: "",
			compv1alpha1.RemoveOutdatedAnnotation:    "",
		}
	}

	// reconcileWhole runs the whole reconcile of the suite, which handles its
	// annotations first.
	reconcileWhole := func(ns string) {
		_, err := reconciler.Reconcile(context.TODO(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "suite", Namespace: ns}})
		Expect(err).To(BeNil())
	}

	// dropAnnotations runs the handling of the remediation annotations alone.
	dropAnnotations := func(ns string) bool {
		suite := &compv1alpha1.ComplianceSuite{}
		Expect(reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: "suite", Namespace: ns}, suite)).To(Succeed())
		dropped, err := reconciler.dropTenantRemediationAnnotations(suite, logr.Discard())
		Expect(err).To(BeNil())
		return dropped
	}

	BeforeEach(func() {
		common.ResetTenantNamespacePolicy()
		// OLM role aggregation is on.
		common.SetBuiltinRolesWriteAccess(true, nil)
	})
	AfterEach(common.ResetTenantNamespacePolicy)

	Context("while tenant namespaces are restricted", func() {
		It("don't apply remediations, pause pools or remove outdated payloads for autoApplyRemediations", func() {
			setUp(objectsOf(tenantNs, autoApply)...)

			reconcileSuite(tenantNs)
			Expect(remediation(tenantNs, "mc-rem").Spec.Apply).To(BeFalse())
			Expect(remediation(tenantNs, "outdated-rem").Spec.Apply).To(BeFalse())
			Expect(remediation(tenantNs, "outdated-rem").Spec.Outdated.Object).ToNot(BeNil())
			Expect(poolPaused()).To(BeFalse())
			Expect(recorder.Events).To(HaveLen(1))
			Expect(<-recorder.Events).To(And(
				ContainSubstring("TenantNamespaceRestricted"),
				ContainSubstring("autoApplyRemediations and autoUpdateRemediations have no effect"),
				ContainSubstring("Tenant namespaces are restricted because the built-in edit/admin roles can write Compliance Operator resources."),
				ContainSubstring("turn off OLM role aggregation")))
		})

		It("drop the apply-remediations and remove-outdated annotations, and say so", func() {
			setUp(objectsOf(tenantNs, annotated)...)

			reconcileWhole(tenantNs)
			Expect(suiteAnnotations(tenantNs)).ToNot(HaveKey(compv1alpha1.ApplyRemediationsAnnotation))
			Expect(suiteAnnotations(tenantNs)).ToNot(HaveKey(compv1alpha1.RemoveOutdatedAnnotation))
			Expect(<-recorder.Events).To(And(
				ContainSubstring("TenantNamespaceRestricted"),
				ContainSubstring("Removed the "+compv1alpha1.ApplyRemediationsAnnotation+" and "+compv1alpha1.RemoveOutdatedAnnotation+" annotations"),
				ContainSubstring("Tenant namespaces are restricted because")))
			Expect(remediation(tenantNs, "mc-rem").Spec.Apply).To(BeFalse())
			Expect(remediation(tenantNs, "outdated-rem").Spec.Outdated.Object).ToNot(BeNil())
			Expect(poolPaused()).To(BeFalse())

			// Once the restriction lifts, nothing is applied for them.
			common.SetBuiltinRolesWriteAccess(false, nil)
			reconcileSuite(tenantNs)
			Expect(remediation(tenantNs, "mc-rem").Spec.Apply).To(BeFalse())
			Expect(poolPaused()).To(BeFalse())
		})

		It("say nothing until the scans are done", func() {
			setUp(objectsOf(tenantNs, func(s *compv1alpha1.ComplianceSuite) {
				autoApply(s)
				s.Status.Phase = compv1alpha1.PhaseRunning
			})...)

			reconcileSuite(tenantNs)
			Expect(recorder.Events).To(BeEmpty())
		})

		It("say nothing for a suite that doesn't apply remediations", func() {
			setUp(objectsOf(tenantNs, func(*compv1alpha1.ComplianceSuite) {})...)

			reconcileSuite(tenantNs)
			reconcileWhole(tenantNs)
			Expect(recorder.Events).To(BeEmpty())
		})
	})

	Context("once role aggregation is off", func() {
		getSuite := func() *compv1alpha1.ComplianceSuite {
			suite := &compv1alpha1.ComplianceSuite{}
			Expect(reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: "suite", Namespace: tenantNs}, suite)).To(Succeed())
			return suite
		}
		// record runs the recording of held back automatic remediation alone.
		record := func() {
			_, err := reconciler.recordTenantAutoRemediation(getSuite(), logr.Discard())
			Expect(err).To(BeNil())
		}
		// change changes the suite as a user would, which gives it a new
		// generation.
		change := func() {
			suite := getSuite()
			suite.Spec.Schedule = "0 1 * * *"
			suite.Generation++
			Expect(reconciler.Client.Update(context.TODO(), suite)).To(Succeed())
		}

		It("apply remediations for autoApplyRemediations of a suite that wasn't held back", func() {
			common.SetBuiltinRolesWriteAccess(false, nil)
			setUp(objectsOf(tenantNs, autoApply)...)
			record()
			Expect(getSuite().Status.RestrictedGeneration).To(BeZero())
			reconcileSuite(tenantNs)
			Expect(remediation(tenantNs, "mc-rem").Spec.Apply).To(BeTrue())
			Expect(remediation(tenantNs, "outdated-rem").Spec.Outdated.Object).To(BeNil())
			Expect(poolPaused()).To(BeTrue())
		})

		It("hold back autoApplyRemediations held back while restricted until the suite changes, in both directions", func() {
			setUp(objectsOf(tenantNs, autoApply)...)
			record()
			Expect(getSuite().Status.RestrictedGeneration).To(Equal(int64(1)))
			reconcileSuite(tenantNs)
			Expect(remediation(tenantNs, "mc-rem").Spec.Apply).To(BeFalse())
			<-recorder.Events

			// The restriction lifts: the suite hasn't changed since.
			common.SetBuiltinRolesWriteAccess(false, nil)
			record()
			Expect(getSuite().Status.RestrictedGeneration).To(Equal(int64(1)))
			reconcileSuite(tenantNs)
			Expect(remediation(tenantNs, "mc-rem").Spec.Apply).To(BeFalse())
			Expect(remediation(tenantNs, "outdated-rem").Spec.Outdated.Object).ToNot(BeNil())
			Expect(poolPaused()).To(BeFalse())
			Expect(<-recorder.Events).To(And(
				ContainSubstring("ChangedWhileRestricted"),
				ContainSubstring("tenant namespaces are no longer restricted, but the suite hasn't changed since"),
				ContainSubstring("change the suite, or the ScanSetting or ScanSettingBinding that generates it")))

			// An apply-remediations annotation set since still works.
			suite := getSuite()
			suite.Annotations = map[string]string{compv1alpha1.ApplyRemediationsAnnotation: ""}
			Expect(reconciler.Client.Update(context.TODO(), suite)).To(Succeed())
			reconcileSuite(tenantNs)
			Expect(remediation(tenantNs, "mc-rem").Spec.Apply).To(BeTrue())
			// autoUpdateRemediations is still held back.
			Expect(remediation(tenantNs, "outdated-rem").Spec.Outdated.Object).ToNot(BeNil())

			// Once the suite changes, its automatic remediation works.
			change()
			record()
			Expect(getSuite().Status.RestrictedGeneration).To(BeZero())
			reconcileSuite(tenantNs)
			Expect(remediation(tenantNs, "outdated-rem").Spec.Outdated.Object).To(BeNil())

			// Restricted again, and lifted again.
			common.SetBuiltinRolesWriteAccess(true, nil)
			record()
			Expect(getSuite().Status.RestrictedGeneration).To(Equal(int64(2)))
			common.SetBuiltinRolesWriteAccess(false, nil)
			record()
			Expect(getSuite().Status.RestrictedGeneration).To(Equal(int64(2)))
			Expect(autoRemediationHeldBack(getSuite())).To(BeTrue())
		})

		It("record nothing while restricted for a suite without automatic remediation", func() {
			setUp(objectsOf(tenantNs, func(*compv1alpha1.ComplianceSuite) {})...)
			record()
			Expect(getSuite().Status.RestrictedGeneration).To(BeZero())
		})
	})

	It("keep the annotations and apply remediations for them when unrestricted", func() {
		common.SetTenantNamespacePolicy("unrestricted")
		setUp(objectsOf(tenantNs, annotated)...)

		Expect(dropAnnotations(tenantNs)).To(BeFalse())
		reconcileSuite(tenantNs)
		Expect(remediation(tenantNs, "mc-rem").Spec.Apply).To(BeTrue())
		Expect(remediation(tenantNs, "outdated-rem").Spec.Outdated.Object).To(BeNil())
		Expect(poolPaused()).To(BeTrue())
		Expect(recorder.Events).To(BeEmpty())
	})

	It("don't change for the suites of the operator namespace, whatever the policy", func() {
		common.SetTenantNamespacePolicy("restricted")
		opNs := common.GetComplianceOperatorNamespace()
		setUp(objectsOf(opNs, annotated)...)

		Expect(dropAnnotations(opNs)).To(BeFalse())
		Expect(suiteAnnotations(opNs)).To(HaveKey(compv1alpha1.ApplyRemediationsAnnotation))
		reconcileSuite(opNs)
		Expect(remediation(opNs, "mc-rem").Spec.Apply).To(BeTrue())
		Expect(remediation(opNs, "outdated-rem").Spec.Outdated.Object).To(BeNil())
		Expect(poolPaused()).To(BeTrue())
		Expect(recorder.Events).To(BeEmpty())
	})
})
