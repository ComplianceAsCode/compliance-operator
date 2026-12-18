package complianceremediation

import (
	"context"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics/metricsfakes"
	"github.com/go-logr/logr"
	"github.com/go-logr/zapr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// The aggregator generates one remediation per object of a fix: <name>,
// <name>-1, <name>-2, ... Approving or unapproving one of them does the same
// for the others, and for nothing else.
var _ = Describe("Remediations with several parts", func() {
	var (
		reconciler *ReconcileComplianceRemediation
		logger     logr.Logger
	)

	// generated returns a remediation the way the aggregator creates it:
	// labeled with its scan, owned by the check result of its rule, and with
	// its digests recorded.
	generated := func(name, scan, check string, apply bool) *compv1alpha1.ComplianceRemediation {
		isController := true
		rem := &compv1alpha1.ComplianceRemediation{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: "test-ns",
				Labels:    map[string]string{compv1alpha1.ComplianceScanLabel: scan},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: compv1alpha1.SchemeGroupVersion.String(),
					Kind:       "ComplianceCheckResult",
					Name:       check,
					UID:        types.UID(check),
					Controller: &isController,
				}},
			},
			Spec: compv1alpha1.ComplianceRemediationSpec{
				ComplianceRemediationSpecMeta: compv1alpha1.ComplianceRemediationSpecMeta{
					Apply: apply,
					Type:  compv1alpha1.ConfigurationRemediation,
				},
				Current: compv1alpha1.ComplianceRemediationPayload{Object: configMapPayload(name, "fixed")},
			},
		}
		stampDigests(rem)
		return rem
	}

	setup := func(objs ...runtime.Object) {
		cscheme := scheme.Scheme
		Expect(apis.AddToScheme(cscheme)).To(Succeed())
		client := fake.NewClientBuilder().
			WithScheme(cscheme).
			WithStatusSubresource(&compv1alpha1.ComplianceRemediation{}).
			WithRuntimeObjects(objs...).
			Build()
		mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
		reconciler = &ReconcileComplianceRemediation{Client: client, Scheme: cscheme, Metrics: mockMetrics}
		zaplog, _ := zap.NewDevelopment()
		logger = zapr.NewLogger(zaplog)
	}

	approved := func(name string) bool {
		got := &compv1alpha1.ComplianceRemediation{}
		ExpectWithOffset(1, reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: name, Namespace: "test-ns"}, got)).To(Succeed())
		return got.Spec.Apply
	}

	It("approves the other parts of an approved remediation", func() {
		rem := generated("scan-a-rule", "scan-a", "scan-a-rule", true)
		setup(rem,
			generated("scan-a-rule-1", "scan-a", "scan-a-rule", false),
			generated("scan-a-rule-2", "scan-a", "scan-a-rule", false))

		Expect(reconciler.reconcileRemediation(rem, logger)).To(Succeed())

		Expect(approved("scan-a-rule-1")).To(BeTrue())
		Expect(approved("scan-a-rule-2")).To(BeTrue())
	})

	It("approves the first and the other parts when a later part is approved", func() {
		rem := generated("scan-a-rule-1", "scan-a", "scan-a-rule", true)
		setup(rem,
			generated("scan-a-rule", "scan-a", "scan-a-rule", false),
			generated("scan-a-rule-2", "scan-a", "scan-a-rule", false))

		Expect(reconciler.reconcileRemediation(rem, logger)).To(Succeed())

		Expect(approved("scan-a-rule")).To(BeTrue())
		Expect(approved("scan-a-rule-2")).To(BeTrue())
	})

	It("approves the parts of a remediation whose name ends in a number", func() {
		rem := generated("scan-a-rule-0", "scan-a", "scan-a-rule-0", true)
		setup(rem, generated("scan-a-rule-0-1", "scan-a", "scan-a-rule-0", false))

		Expect(reconciler.reconcileRemediation(rem, logger)).To(Succeed())

		Expect(approved("scan-a-rule-0-1")).To(BeTrue())
	})

	It("does not approve a remediation of another scan whose name matches once numbers are removed", func() {
		rem := generated("profile-worker-rule", "profile-worker", "profile-worker-rule", true)
		setup(rem,
			// Scan of a TailoredProfile named profile-1, second object of its fix.
			generated("profile-1-worker-rule-1", "profile-1-worker", "profile-1-worker-rule", false),
			// Scans of two versions of a profile.
			generated("profile-3-2-worker-rule", "profile-3-2-worker", "profile-3-2-worker-rule", false))

		Expect(reconciler.reconcileRemediation(rem, logger)).To(Succeed())

		Expect(approved("profile-1-worker-rule-1")).To(BeFalse())
		Expect(approved("profile-3-2-worker-rule")).To(BeFalse())
	})

	It("does not approve a remediation labeled with another scan, whatever its name", func() {
		rem := generated("scan-a-rule", "scan-a", "scan-a-rule", true)
		setup(rem, generated("scan-a-rule-1", "scan-b", "scan-a-rule", false))

		Expect(reconciler.reconcileRemediation(rem, logger)).To(Succeed())

		Expect(approved("scan-a-rule-1")).To(BeFalse())
	})

	It("does not approve the remediation of another rule of the same scan", func() {
		// Content has rules whose IDs differ only in a trailing number, such
		// as sshd_set_keepalive and sshd_set_keepalive_0.
		rem := generated("scan-a-rule", "scan-a", "scan-a-rule", true)
		setup(rem,
			generated("scan-a-rule-0", "scan-a", "scan-a-rule-0", false),
			generated("scan-a-rule-0-1", "scan-a", "scan-a-rule-0", false))

		Expect(reconciler.reconcileRemediation(rem, logger)).To(Succeed())

		Expect(approved("scan-a-rule-0")).To(BeFalse())
		Expect(approved("scan-a-rule-0-1")).To(BeFalse())
	})

	It("unapproves the other parts of an unapproved remediation, and nothing else", func() {
		rem := generated("scan-a-rule", "scan-a", "scan-a-rule", false)
		// The object the operator created when the remediation was applied.
		applied := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
			Name:        "scan-a-rule",
			Namespace:   "test-ns",
			Annotations: map[string]string{compv1alpha1.RemediationCreatedByOperatorAnnotation: ""},
		}}
		setup(rem, applied,
			generated("scan-a-rule-1", "scan-a", "scan-a-rule", true),
			generated("scan-a-1-rule-1", "scan-a-1", "scan-a-1-rule", true))

		Expect(reconciler.reconcileRemediation(rem, logger)).To(Succeed())

		Expect(approved("scan-a-rule-1")).To(BeFalse())
		Expect(approved("scan-a-1-rule-1")).To(BeTrue())
	})
})
