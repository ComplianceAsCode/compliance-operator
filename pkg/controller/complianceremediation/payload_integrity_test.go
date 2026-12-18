package complianceremediation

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
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// stampDigests records payload digests the way the aggregator does.
func stampDigests(rem *compv1alpha1.ComplianceRemediation) {
	cur, err := rem.Spec.Current.Digest(rem.GetScan())
	Expect(err).To(BeNil())
	out, err := rem.Spec.Outdated.Digest(rem.GetScan())
	Expect(err).To(BeNil())
	rem.Status.CurrentPayloadDigest = cur
	rem.Status.OutdatedPayloadDigest = out
}

// reconcileTrusted reconciles a remediation whose payload was written by the
// operator, which is what the pre-existing controller tests model.
func reconcileTrusted(r *ReconcileComplianceRemediation, rem *compv1alpha1.ComplianceRemediation, l logr.Logger) error {
	stampDigests(rem)
	return r.reconcileRemediation(rem, l)
}

func configMapPayload(name, value string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]interface{}{"name": name, "namespace": "test-ns"},
		"data":       map[string]interface{}{"key": value},
	}}
}

var _ = Describe("Remediation payload integrity", func() {
	var (
		reconciler *ReconcileComplianceRemediation
		rem        *compv1alpha1.ComplianceRemediation
		logger     logr.Logger
	)

	cmExists := func(name string) bool {
		cm := &corev1.ConfigMap{}
		err := reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: name, Namespace: "test-ns"}, cm)
		if kerrors.IsNotFound(err) {
			return false
		}
		Expect(err).To(BeNil())
		return true
	}

	BeforeEach(func() {
		rem = &compv1alpha1.ComplianceRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: "integrity-rem", Namespace: common.GetComplianceOperatorNamespace()},
			Spec: compv1alpha1.ComplianceRemediationSpec{
				ComplianceRemediationSpecMeta: compv1alpha1.ComplianceRemediationSpecMeta{
					Apply: true,
					Type:  compv1alpha1.ConfigurationRemediation,
				},
				Current: compv1alpha1.ComplianceRemediationPayload{Object: configMapPayload("legit-cm", "fixed")},
			},
		}
		stampDigests(rem)

		cscheme := scheme.Scheme
		Expect(apis.AddToScheme(cscheme)).To(Succeed())
		// sentinel-cm was created by the operator (for another remediation), so
		// unapplying a remediation whose payload names it deletes it.
		sentinel := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
			Name:        "sentinel-cm",
			Namespace:   "test-ns",
			Annotations: map[string]string{compv1alpha1.RemediationCreatedByOperatorAnnotation: ""},
		}}
		// user-cm was not created by the operator, which never deletes it.
		userCM := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "user-cm", Namespace: "test-ns"}}
		client := fake.NewClientBuilder().
			WithScheme(cscheme).
			WithStatusSubresource(rem).
			WithRuntimeObjects(rem, sentinel, userCM).
			Build()
		mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
		Expect(mockMetrics.Register()).To(Succeed())
		reconciler = &ReconcileComplianceRemediation{Client: client, Scheme: cscheme, Metrics: mockMetrics}
		zaplog, _ := zap.NewDevelopment()
		logger = zapr.NewLogger(zaplog)
	})

	It("applies a payload whose digest matches", func() {
		Expect(reconciler.reconcileRemediation(rem, logger)).To(Succeed())
		Expect(cmExists("legit-cm")).To(BeTrue())
	})

	It("refuses to apply a tampered current payload, without retrying", func() {
		rem.Spec.Current.Object = configMapPayload("attack-cm", "pwned")
		err := reconciler.reconcileRemediation(rem, logger)
		Expect(err).ToNot(BeNil())
		Expect(err.Error()).To(ContainSubstring(compv1alpha1.ErrPayloadDigestMismatch.Error()))
		Expect(common.IsRetriable(err)).To(BeFalse())
		Expect(cmExists("attack-cm")).To(BeFalse())
	})

	It("refuses a remediation whose scan label was changed after the digest was recorded", func() {
		// The scan label decides which pool a MachineConfig remediation targets.
		rem.Labels = map[string]string{compv1alpha1.ComplianceScanLabel: "scan-a"}
		stampDigests(rem)
		rem.Labels[compv1alpha1.ComplianceScanLabel] = "scan-b"
		err := reconciler.reconcileRemediation(rem, logger)
		Expect(err).ToNot(BeNil())
		Expect(err.Error()).To(ContainSubstring(compv1alpha1.ErrPayloadDigestMismatch.Error()))
		Expect(common.IsRetriable(err)).To(BeFalse())
		Expect(cmExists("legit-cm")).To(BeFalse())
	})

	It("refuses to unapply (delete) through a tampered payload", func() {
		rem.Spec.Apply = false
		rem.Spec.Current.Object = configMapPayload("sentinel-cm", "")
		err := reconciler.reconcileRemediation(rem, logger)
		Expect(err).ToNot(BeNil())
		Expect(common.IsRetriable(err)).To(BeFalse())
		Expect(cmExists("sentinel-cm")).To(BeTrue())
	})

	It("waits, retriably, when no digest has been recorded yet", func() {
		rem.Status.CurrentPayloadDigest = ""
		err := reconciler.reconcileRemediation(rem, logger)
		Expect(err).ToNot(BeNil())
		Expect(common.IsRetriable(err)).To(BeTrue())
		Expect(cmExists("legit-cm")).To(BeFalse())
	})

	It("does not loop on an un-applied remediation that has no digest (nothing to do)", func() {
		// An un-applied remediation whose object is absent mutates nothing, so it
		// must not wait on a digest it may never receive (it would wait forever).
		rem.Spec.Apply = false
		rem.Status.CurrentPayloadDigest = ""
		err := reconciler.reconcileRemediation(rem, logger)
		Expect(err).To(BeNil())
		Expect(cmExists("legit-cm")).To(BeFalse())
	})

	It("waits, retriably, before unapplying when no digest has been recorded yet", func() {
		// Here the operator WOULD act (delete an existing object), so it must still
		// verify and wait for the digest rather than proceed.
		rem.Spec.Apply = false
		rem.Spec.Current.Object = configMapPayload("sentinel-cm", "")
		rem.Status.CurrentPayloadDigest = ""
		err := reconciler.reconcileRemediation(rem, logger)
		Expect(err).ToNot(BeNil())
		Expect(common.IsRetriable(err)).To(BeTrue())
		Expect(cmExists("sentinel-cm")).To(BeTrue())
	})

	It("does not wait for a digest to unapply when nothing would be deleted", func() {
		// The operator does not delete objects it did not create, so there is
		// nothing to verify, and no digest to wait for.
		rem.Spec.Apply = false
		rem.Spec.Current.Object = configMapPayload("user-cm", "")
		rem.Status.CurrentPayloadDigest = ""
		Expect(reconciler.reconcileRemediation(rem, logger)).To(Succeed())
		Expect(cmExists("user-cm")).To(BeTrue())

		got := &compv1alpha1.ComplianceRemediation{}
		Expect(reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: rem.Name, Namespace: rem.Namespace}, got)).To(Succeed())
		Expect(got.Status.ErrorMessage).To(BeEmpty())
	})

	It("refuses an outdated payload injected without a digest", func() {
		rem.Spec.Outdated.Object = configMapPayload("attack-outdated-cm", "pwned")
		err := reconciler.reconcileRemediation(rem, logger)
		Expect(err).ToNot(BeNil())
		Expect(cmExists("attack-outdated-cm")).To(BeFalse())
	})

	It("refuses a tampered outdated payload", func() {
		rem.Spec.Outdated.Object = configMapPayload("old-cm", "old")
		stampDigests(rem)
		rem.Spec.Outdated.Object = configMapPayload("attack-outdated-cm", "pwned")
		err := reconciler.reconcileRemediation(rem, logger)
		Expect(err).ToNot(BeNil())
		Expect(err.Error()).To(ContainSubstring(compv1alpha1.ErrPayloadDigestMismatch.Error()))
		Expect(cmExists("attack-outdated-cm")).To(BeFalse())
	})

	It("still applies current after an admin clears spec.outdated", func() {
		rem.Spec.Outdated.Object = configMapPayload("old-cm", "old")
		stampDigests(rem)
		rem.Spec.Outdated.Object = nil
		Expect(reconciler.reconcileRemediation(rem, logger)).To(Succeed())
		Expect(cmExists("legit-cm")).To(BeTrue())
	})

	Context("when the outdated payload of a remediation is removed", func() {
		req := reconcile.Request{NamespacedName: types.NamespacedName{Name: "integrity-rem", Namespace: common.GetComplianceOperatorNamespace()}}

		stored := func() *compv1alpha1.ComplianceRemediation {
			got := &compv1alpha1.ComplianceRemediation{}
			Expect(reconciler.Client.Get(context.TODO(), req.NamespacedName, got)).To(Succeed())
			return got
		}
		reconcileTimes := func(n int) {
			for i := 0; i < n; i++ {
				_, err := reconciler.Reconcile(context.TODO(), req)
				Expect(err).To(BeNil())
			}
		}
		cmValue := func() string {
			cm := &corev1.ConfigMap{}
			Expect(reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: "legit-cm", Namespace: "test-ns"}, cm)).To(Succeed())
			return cm.Data["key"]
		}

		BeforeEach(func() {
			// A scan replaced the applied payload ("previous") by a new one
			// ("fixed"): the remediation is outdated and both digests are recorded.
			got := stored()
			got.Labels = map[string]string{compv1alpha1.OutdatedRemediationLabel: ""}
			got.Spec.Outdated.Object = configMapPayload("legit-cm", "previous")
			Expect(reconciler.Client.Update(context.TODO(), got)).To(Succeed())
			got = stored()
			stampDigests(got)
			got.Status.ApplicationState = compv1alpha1.RemediationOutdated
			Expect(reconciler.Client.Status().Update(context.TODO(), got)).To(Succeed())

			reconcileTimes(1)
			Expect(cmValue()).To(Equal("previous"))
			Expect(stored().Status.OutdatedPayloadDigest).ToNot(BeEmpty())

			// The admin accepts the current payload.
			got = stored()
			got.Spec.Outdated.Object = nil
			Expect(reconciler.Client.Update(context.TODO(), got)).To(Succeed())
			reconcileTimes(2)
			Expect(cmValue()).To(Equal("fixed"))
			Expect(stored().Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))
		})

		It("drops the digest of the outdated payload with it", func() {
			Expect(stored().Status.OutdatedPayloadDigest).To(BeEmpty())
			Expect(stored().Status.CurrentPayloadDigest).ToNot(BeEmpty())
		})

		It("does not act on the replaced payload if it is put back", func() {
			got := stored()
			got.Spec.Outdated.Object = configMapPayload("legit-cm", "previous")
			Expect(reconciler.Client.Update(context.TODO(), got)).To(Succeed())
			reconcileTimes(2)

			Expect(cmValue()).To(Equal("fixed"))
			Expect(stored().Status.ErrorMessage).To(ContainSubstring("Remove spec.outdated"))
		})
	})

	Context("when the payload has no recorded digest", func() {
		var recorder *record.FakeRecorder

		stored := func() *compv1alpha1.ComplianceRemediation {
			got := &compv1alpha1.ComplianceRemediation{}
			Expect(reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: rem.Name, Namespace: rem.Namespace}, got)).To(Succeed())
			return got
		}

		// strip removes the digest from the stored object, as for a remediation created before digests existed.
		strip := func(mutate func(*compv1alpha1.ComplianceRemediation)) {
			got := stored()
			mutate(got)
			Expect(reconciler.Client.Status().Update(context.TODO(), got)).To(Succeed())
			rem = stored()
		}

		BeforeEach(func() {
			recorder = record.NewFakeRecorder(10)
			reconciler.Recorder = recorder
		})

		It("tells the user to rerun the scan, once", func() {
			strip(func(r *compv1alpha1.ComplianceRemediation) { r.Status.CurrentPayloadDigest = "" })

			Expect(reconciler.reconcileRemediation(rem, logger)).ToNot(BeNil())
			first := stored()
			Expect(first.Status.ErrorMessage).To(ContainSubstring("rerun the scan"))
			Expect(first.Status.ErrorMessage).To(ContainSubstring("stays approved if the scan generates the same payload"))
			Expect(recorder.Events).To(HaveLen(1))
			Expect(<-recorder.Events).To(ContainSubstring("RemediationPayloadDigestMissing"))

			// Waiting again must not rewrite the status or repeat the event.
			Expect(reconciler.reconcileRemediation(first, logger)).ToNot(BeNil())
			Expect(stored().ResourceVersion).To(Equal(first.ResourceVersion))
			Expect(recorder.Events).To(BeEmpty())
		})

		It("does not poll while it waits, and applies once the digest is recorded", func() {
			strip(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.CurrentPayloadDigest = ""
				r.Status.ApplicationState = compv1alpha1.RemediationPending
			})
			req := reconcile.Request{NamespacedName: types.NamespacedName{Name: rem.Name, Namespace: rem.Namespace}}

			res, err := reconciler.Reconcile(context.TODO(), req)
			Expect(err).To(BeNil())
			Expect(res).To(Equal(reconcile.Result{}))
			Expect(stored().Status.ApplicationState).To(Equal(compv1alpha1.RemediationPending))
			Expect(cmExists("legit-cm")).To(BeFalse())

			// The aggregator records the digest; that status update starts the next reconcile.
			got := stored()
			stampDigests(got)
			Expect(reconciler.Client.Status().Update(context.TODO(), got)).To(Succeed())
			_, err = reconciler.Reconcile(context.TODO(), req)
			Expect(err).To(BeNil())
			Expect(cmExists("legit-cm")).To(BeTrue())
		})

		It("tells the user to remove spec.outdated when that is the payload without a digest", func() {
			strip(func(r *compv1alpha1.ComplianceRemediation) {
				r.Spec.Outdated.Object = configMapPayload("old-cm", "old")
			})
			// The spec is not writable through the status client, so set it directly.
			got := stored()
			got.Spec.Outdated.Object = configMapPayload("old-cm", "old")
			Expect(reconciler.Client.Update(context.TODO(), got)).To(Succeed())
			rem = stored()

			Expect(reconciler.reconcileRemediation(rem, logger)).ToNot(BeNil())
			Expect(stored().Status.ErrorMessage).To(ContainSubstring("Remove spec.outdated"))
			Expect(cmExists("old-cm")).To(BeFalse())
		})

		It("tells the user to rerun the scan to unapply, when unapplying would delete an object", func() {
			got := stored()
			got.Spec.Apply = false
			got.Spec.Current.Object = configMapPayload("sentinel-cm", "")
			Expect(reconciler.Client.Update(context.TODO(), got)).To(Succeed())
			strip(func(r *compv1alpha1.ComplianceRemediation) { r.Status.CurrentPayloadDigest = "" })

			err := reconciler.reconcileRemediation(rem, logger)
			Expect(err).ToNot(BeNil())
			Expect(common.IsRetriable(err)).To(BeTrue())
			Expect(stored().Status.ErrorMessage).To(ContainSubstring("rerun the scan to unapply"))
			Expect(cmExists("sentinel-cm")).To(BeTrue())
		})

		It("works without an event recorder", func() {
			reconciler.Recorder = nil
			strip(func(r *compv1alpha1.ComplianceRemediation) { r.Status.CurrentPayloadDigest = "" })
			Expect(reconciler.reconcileRemediation(rem, logger)).ToNot(BeNil())
			Expect(stored().Status.ErrorMessage).ToNot(BeEmpty())
		})
	})
})
