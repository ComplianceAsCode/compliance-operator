package manager

import (
	"context"
	"errors"

	backoff "github.com/cenkalti/backoff/v4"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	fakerec "k8s.io/client-go/tools/record"
	runtimeclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
)

// These tests cover handleRemediation, which is the only writer of the payload
// digests in the remediation status.
var _ = Describe("Aggregator remediation digests", func() {
	const (
		ns       = "bar"
		scanName = "scan-a"
		remName  = "rem-1"
	)

	var (
		ctx      context.Context
		crClient *aggregatorCrClientFake
		scan     *compv1alpha1.ComplianceScan
		cr       *compv1alpha1.ComplianceCheckResult
	)

	payload := func(value string) compv1alpha1.ComplianceRemediationPayload {
		return compv1alpha1.ComplianceRemediationPayload{
			Object: &unstructured.Unstructured{Object: map[string]interface{}{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   map[string]interface{}{"name": "remediated-cm", "namespace": "default"},
				"data":       map[string]interface{}{"key": value},
			}},
		}
	}

	// generated returns the remediation the way the parser hands it to the aggregator.
	generated := func(value string) *compv1alpha1.ComplianceRemediation {
		return &compv1alpha1.ComplianceRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: remName, Namespace: ns},
			Spec: compv1alpha1.ComplianceRemediationSpec{
				ComplianceRemediationSpecMeta: compv1alpha1.ComplianceRemediationSpecMeta{
					Type: compv1alpha1.ConfigurationRemediation,
				},
				Current: payload(value),
			},
		}
	}

	stored := func() *compv1alpha1.ComplianceRemediation {
		got := &compv1alpha1.ComplianceRemediation{}
		ExpectWithOffset(1, crClient.client.Get(ctx, types.NamespacedName{Name: remName, Namespace: ns}, got)).To(Succeed())
		return got
	}

	// setStatus changes the stored status, which only the operator can do in a cluster.
	setStatus := func(mutate func(*compv1alpha1.ComplianceRemediation)) {
		got := stored()
		mutate(got)
		ExpectWithOffset(1, crClient.client.Status().Update(ctx, got)).To(Succeed())
	}

	// setSpec changes the stored spec, which a user with update on the remediation can do.
	setSpec := func(mutate func(*compv1alpha1.ComplianceRemediation)) {
		got := stored()
		mutate(got)
		ExpectWithOffset(1, crClient.client.Update(ctx, got)).To(Succeed())
	}

	digestOf := func(value string) string {
		p := payload(value)
		d, err := p.Digest(scanName)
		ExpectWithOffset(1, err).To(BeNil())
		return d
	}

	// setLabel changes the stored labels, which a user with update on the remediation can do.
	setLabel := func(key, value string) {
		got := stored()
		got.Labels[key] = value
		ExpectWithOffset(1, crClient.client.Update(ctx, got)).To(Succeed())
	}

	BeforeEach(func() {
		ctx = context.Background()
		scheme := getScheme()
		scan = &compv1alpha1.ComplianceScan{
			ObjectMeta: metav1.ObjectMeta{
				Name:      scanName,
				Namespace: ns,
				Labels:    map[string]string{compv1alpha1.SuiteLabel: "suite-a"},
			},
		}
		cr = &compv1alpha1.ComplianceCheckResult{
			ObjectMeta: metav1.ObjectMeta{Name: "check-1", Namespace: ns},
			Status:     compv1alpha1.CheckResultFail,
		}
		client := fake.NewClientBuilder().
			WithScheme(scheme).
			WithStatusSubresource(scan, &compv1alpha1.ComplianceRemediation{}).
			WithRuntimeObjects(scan, cr).
			Build()
		crClient = &aggregatorCrClientFake{
			scheme:      scheme,
			client:      client,
			recorder:    fakerec.NewFakeRecorder(10),
			fakevgetter: &fakeversionget{},
		}
	})

	When("a remediation is generated for the first time", func() {
		It("records a digest that covers the payload and the scan", func() {
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			got := stored()
			p := payload("v1")
			want, err := p.Digest(scanName)
			Expect(err).To(BeNil())
			Expect(got.Status.CurrentPayloadDigest).To(Equal(want))
			Expect(got.Status.OutdatedPayloadDigest).To(BeEmpty())
			Expect(got.Labels[compv1alpha1.ComplianceScanLabel]).To(Equal(scanName))
			Expect(got.Labels[compv1alpha1.SuiteLabel]).To(Equal("suite-a"))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
		})
	})

	When("an applied remediation is generated again with the same payload", func() {
		BeforeEach(func() {
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationApplied
			})
		})

		It("leaves a consistent remediation alone", func() {
			before := stored()
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())
			after := stored()
			Expect(after.ResourceVersion).To(Equal(before.ResourceVersion))
		})

		It("puts the scan label back when it was changed, so the digest verifies again", func() {
			setLabel(compv1alpha1.ComplianceScanLabel, "scan-b")
			Expect(stored().VerifyPayloadIntegrity()).To(MatchError(compv1alpha1.ErrPayloadDigestMismatch))

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Labels[compv1alpha1.ComplianceScanLabel]).To(Equal(scanName))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))
		})

		It("backfills a missing digest from the trusted scan name, not from the stored label", func() {
			setStatus(func(r *compv1alpha1.ComplianceRemediation) { r.Status.CurrentPayloadDigest = "" })
			setLabel(compv1alpha1.ComplianceScanLabel, "scan-b")

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			got := stored()
			p := payload("v1")
			want, err := p.Digest(scanName)
			Expect(err).To(BeNil())
			Expect(got.Labels[compv1alpha1.ComplianceScanLabel]).To(Equal(scanName))
			Expect(got.Status.CurrentPayloadDigest).To(Equal(want))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))
		})
	})

	When("the payload of an applied remediation changes between scans", func() {
		BeforeEach(func() {
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationApplied
			})
		})

		It("keeps the previous payload as outdated and carries its recorded digest over", func() {
			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationOutdated))
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v2")))
			Expect(got.Status.OutdatedPayloadDigest).To(Equal(digestOf("v1")))
			Expect(got.Spec.Outdated.Object).ToNot(BeNil())
			Expect(got.Labels).To(HaveKey(compv1alpha1.OutdatedRemediationLabel))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
		})

		It("leaves the outdated payload without a digest if the applied one had none (created before digests existed)", func() {
			setStatus(func(r *compv1alpha1.ComplianceRemediation) { r.Status.CurrentPayloadDigest = "" })

			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationOutdated))
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v2")))
			Expect(got.Status.OutdatedPayloadDigest).To(BeEmpty())
			Expect(got.Spec.Outdated.Object).ToNot(BeNil())

			// Nothing can vouch for the old payload, so it must stay unusable until
			// an admin removes it; the controller reports that instead of waiting silently.
			var digestErr *compv1alpha1.PayloadDigestError
			err := got.VerifyPayloadIntegrity()
			Expect(err).To(MatchError(compv1alpha1.ErrPayloadDigestMissing))
			Expect(errors.As(err, &digestErr)).To(BeTrue())
			Expect(digestErr.Field).To(Equal("outdated"))
		})
	})

	When("an already outdated remediation changes again and has no digests (created before digests existed)", func() {
		It("records the current digest and leaves the outdated payload without one", func() {
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Outdated = payload("v0") })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationOutdated
				r.Status.CurrentPayloadDigest = ""
				r.Status.OutdatedPayloadDigest = ""
			})

			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationOutdated))
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v2")))
			Expect(got.Status.OutdatedPayloadDigest).To(BeEmpty())
			Expect(got.VerifyPayloadIntegrity()).To(MatchError(compv1alpha1.ErrPayloadDigestMissing))
		})
	})

	When("the outdated payload was removed from an applied remediation", func() {
		BeforeEach(func() {
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())
		})

		It("clears the digest that still vouched for it, so the old payload can't be put back", func() {
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationApplied
				r.Status.OutdatedPayloadDigest = digestOf("v0")
			})
			Expect(stored().Spec.Outdated.Object).To(BeNil())

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Status.OutdatedPayloadDigest).To(BeEmpty())
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v1")))
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))

			// Putting the superseded payload back is now refused.
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Outdated = payload("v0") })
			Expect(stored().VerifyPayloadIntegrity()).To(MatchError(compv1alpha1.ErrPayloadDigestMissing))
		})

		It("keeps the digest while the outdated payload is still there", func() {
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Outdated = payload("v0") })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationOutdated
				r.Status.OutdatedPayloadDigest = digestOf("v0")
			})

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			Expect(stored().Status.OutdatedPayloadDigest).To(Equal(digestOf("v0")))
		})
	})

	// The controller sets Error and says to rerun the scan when the payload or
	// scan label of a remediation changed after its digest was recorded.
	When("the controller refused an approved remediation that was changed", func() {
		BeforeEach(func() {
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Apply = true })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationApplied
			})
		})

		refused := func() {
			ExpectWithOffset(1, stored().VerifyPayloadIntegrity()).To(MatchError(compv1alpha1.ErrPayloadDigestMismatch))
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationError
				r.Status.ErrorMessage = "Refusing to act on remediation"
			})
		}

		currentDigest := func(r *compv1alpha1.ComplianceRemediation) string {
			d, err := r.Spec.Current.Digest(scanName)
			ExpectWithOffset(1, err).To(BeNil())
			return d
		}

		It("keeps the approval and puts the scan label back", func() {
			setLabel(compv1alpha1.ComplianceScanLabel, "scan-b")
			refused()

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeTrue())
			Expect(got.Labels[compv1alpha1.ComplianceScanLabel]).To(Equal(scanName))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationPending))
			Expect(got.Status.ErrorMessage).To(BeEmpty())
		})

		It("keeps the approval and puts the generated payload back", func() {
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Current = payload("changed") })
			refused()

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeTrue())
			Expect(currentDigest(got)).To(Equal(digestOf("v1")))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationPending))
		})

		It("does not carry the approval over to a payload that was not approved", func() {
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Current = payload("changed") })
			refused()

			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeFalse())
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v2")))
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationPending))
		})

		It("keeps an intact outdated payload as the one to apply", func() {
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Outdated = payload("v0") })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationOutdated
				r.Status.OutdatedPayloadDigest = digestOf("v0")
			})
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Current = payload("changed") })
			refused()

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeTrue())
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationOutdated))
			Expect(got.Status.OutdatedPayloadDigest).To(Equal(digestOf("v0")))
			Expect(got.Labels).To(HaveKey(compv1alpha1.OutdatedRemediationLabel))
			Expect(currentDigest(got)).To(Equal(digestOf("v1")))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
		})

		It("applies the current payload when the outdated one was changed", func() {
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Outdated = payload("v0") })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationOutdated
				r.Status.OutdatedPayloadDigest = digestOf("v0")
			})
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Outdated = payload("changed") })
			refused()

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeTrue())
			Expect(got.Spec.Outdated.Object).To(BeNil())
			Expect(got.Status.OutdatedPayloadDigest).To(BeEmpty())
			Expect(got.Labels).ToNot(HaveKey(compv1alpha1.OutdatedRemediationLabel))
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationPending))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
		})

		// In the cases below the scan generates another payload than the one
		// that was approved. What the remediation applied is still in the
		// cluster, and dropping the approval would have the controller delete it.
		It("keeps the approved payload as outdated when only the scan label was changed", func() {
			setLabel(compv1alpha1.ComplianceScanLabel, "scan-b")
			refused()

			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeTrue())
			Expect(got.Labels[compv1alpha1.ComplianceScanLabel]).To(Equal(scanName))
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationOutdated))
			Expect(got.Labels).To(HaveKey(compv1alpha1.OutdatedRemediationLabel))
			Expect(got.Spec.Outdated).To(Equal(payload("v1")))
			Expect(got.Status.OutdatedPayloadDigest).To(Equal(digestOf("v1")))
			Expect(currentDigest(got)).To(Equal(digestOf("v2")))
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v2")))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
		})

		It("keeps an intact outdated payload as the one to apply when the current one was changed", func() {
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Outdated = payload("v0") })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationOutdated
				r.Status.OutdatedPayloadDigest = digestOf("v0")
			})
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Current = payload("changed") })
			refused()

			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeTrue())
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationOutdated))
			Expect(got.Labels).To(HaveKey(compv1alpha1.OutdatedRemediationLabel))
			Expect(got.Spec.Outdated).To(Equal(payload("v0")))
			Expect(got.Status.OutdatedPayloadDigest).To(Equal(digestOf("v0")))
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v2")))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
		})

		It("does not keep an outdated payload that was changed", func() {
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Outdated = payload("v0") })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationOutdated
				r.Status.OutdatedPayloadDigest = digestOf("v0")
			})
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Outdated = payload("changed") })
			refused()

			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeFalse())
			Expect(got.Spec.Outdated.Object).To(BeNil())
			Expect(got.Status.OutdatedPayloadDigest).To(BeEmpty())
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationPending))
		})

		It("does not take an outdated payload that no recorded digest covers", func() {
			// Nothing was outdated: spec.outdated was added by hand, next to a
			// changed current payload.
			setSpec(func(r *compv1alpha1.ComplianceRemediation) {
				r.Spec.Outdated = payload("made-up")
				r.Spec.Current = payload("changed")
			})
			refused()

			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeFalse())
			Expect(got.Spec.Outdated.Object).To(BeNil())
			Expect(got.Status.OutdatedPayloadDigest).To(BeEmpty())
		})

		It("still resets the approval after an error that has another cause", func() {
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationError
			})

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			Expect(stored().Spec.Apply).To(BeFalse())
		})
	})

	// An older operator recorded no digests. After the upgrade, the controller
	// does not apply such a remediation when it is approved: it waits for the
	// digest and says to rerun the scan, which records it.
	When("a remediation created before digests existed is approved", func() {
		BeforeEach(func() {
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationNotApplied
				r.Status.CurrentPayloadDigest = ""
			})
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Apply = true })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ErrorMessage = "Waiting for the compliance-operator to record the digest; rerun the scan to proceed."
			})
		})

		It("keeps the approval when the rerun generates the same payload", func() {
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeTrue())
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v1")))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationPending))
			Expect(got.Status.ErrorMessage).To(BeEmpty())
		})

		It("keeps the approval when an older operator left it in Error", func() {
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationError
			})

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			Expect(stored().Spec.Apply).To(BeTrue())
		})

		It("does not carry the approval over to another payload", func() {
			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeFalse())
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v2")))
		})

		It("does not keep the approval of one with an outdated payload", func() {
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Outdated = payload("v0") })

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			Expect(stored().Spec.Apply).To(BeFalse())
		})

		It("does not keep the approval of one whose payload was changed", func() {
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Current = payload("changed") })

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeFalse())
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v1")))
		})
	})

	// The API server drops a creationTimestamp of null from the metadata of the
	// stored payload; the fake client doesn't, so the stored copy is created
	// without it and the payload is generated again with it.
	When("the content of an applied remediation has a creationTimestamp of null", func() {
		withNullCreationTimestamp := func(r *compv1alpha1.ComplianceRemediation) *compv1alpha1.ComplianceRemediation {
			r.Spec.Current.Object.Object["metadata"].(map[string]interface{})["creationTimestamp"] = nil
			return r
		}

		BeforeEach(func() {
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Apply = true })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationApplied
			})
		})

		It("leaves it applied instead of marking it outdated", func() {
			before := stored()
			Expect(handleRemediation(crClient, withNullCreationTimestamp(generated("v1")), cr, scan)).To(Succeed())
			after := stored()
			Expect(after.ResourceVersion).To(Equal(before.ResourceVersion))
			Expect(after.Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))
		})

		It("records the digest of one applied before digests existed, and leaves it applied", func() {
			setStatus(func(r *compv1alpha1.ComplianceRemediation) { r.Status.CurrentPayloadDigest = "" })

			Expect(handleRemediation(crClient, withNullCreationTimestamp(generated("v1")), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationApplied))
			Expect(got.Spec.Outdated.Object).To(BeNil())
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v1")))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
		})

		It("records both digests of one an older operator marked outdated with an identical copy", func() {
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Outdated = payload("v1") })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationOutdated
				r.Status.CurrentPayloadDigest = ""
				r.Status.OutdatedPayloadDigest = ""
			})

			Expect(handleRemediation(crClient, withNullCreationTimestamp(generated("v1")), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v1")))
			Expect(got.Status.OutdatedPayloadDigest).To(Equal(digestOf("v1")))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
		})

		It("does not vouch for an outdated payload that differs from the current one", func() {
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Outdated = payload("v0") })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationOutdated
				r.Status.CurrentPayloadDigest = ""
				r.Status.OutdatedPayloadDigest = ""
			})

			Expect(handleRemediation(crClient, withNullCreationTimestamp(generated("v1")), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v1")))
			Expect(got.Status.OutdatedPayloadDigest).To(BeEmpty())
			Expect(got.VerifyPayloadIntegrity()).To(MatchError(compv1alpha1.ErrPayloadDigestMissing))
		})

		It("keeps the approval when the scan reruns after a refusal", func() {
			setLabel(compv1alpha1.ComplianceScanLabel, "scan-b")
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationError
			})

			Expect(handleRemediation(crClient, withNullCreationTimestamp(generated("v1")), cr, scan)).To(Succeed())

			Expect(stored().Spec.Apply).To(BeTrue())
		})
	})

	// handleRemediation writes the spec and the status of a remediation in two
	// calls. An aggregator that is stopped in between leaves an applied
	// remediation whose payload changed like this: the generated payload in
	// spec.current, the applied one moved to spec.outdated, and a status that
	// still records the applied payload as the current one. The controller
	// refuses that and says to rerun the scan.
	When("the aggregator was stopped after it wrote a changed payload and before it recorded the digests", func() {
		BeforeEach(func() {
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Apply = true })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationApplied
			})
			setSpec(func(r *compv1alpha1.ComplianceRemediation) {
				r.Spec.Current.DeepCopyInto(&r.Spec.Outdated)
				r.Spec.Current = payload("v2")
				r.Labels[compv1alpha1.OutdatedRemediationLabel] = ""
			})
			Expect(stored().Status.CurrentPayloadDigest).To(Equal(digestOf("v1")))
			Expect(stored().Status.OutdatedPayloadDigest).To(BeEmpty())
			Expect(stored().VerifyPayloadIntegrity()).To(MatchError(compv1alpha1.ErrPayloadDigestMismatch))
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationError
				r.Status.ErrorMessage = "Refusing to act on remediation"
			})
		})

		It("finishes the update on the next run and keeps the remediation applied", func() {
			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeTrue())
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationOutdated))
			Expect(got.Labels).To(HaveKey(compv1alpha1.OutdatedRemediationLabel))
			Expect(got.Spec.Outdated).To(Equal(payload("v1")))
			Expect(got.Status.OutdatedPayloadDigest).To(Equal(digestOf("v1")))
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v2")))
			Expect(got.Status.ErrorMessage).To(BeEmpty())
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
		})

		It("does the same when the scan generates yet another payload", func() {
			Expect(handleRemediation(crClient, generated("v3"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeTrue())
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationOutdated))
			Expect(got.Spec.Outdated).To(Equal(payload("v1")))
			Expect(got.Status.OutdatedPayloadDigest).To(Equal(digestOf("v1")))
			Expect(got.Status.CurrentPayloadDigest).To(Equal(digestOf("v3")))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
		})
	})

	// The lookup misses an existing remediation if another aggregator creates it
	// right after the lookup.
	When("the lookup of an existing remediation misses it or fails", func() {
		// interceptRemediationGets copies the stored objects to a new client that
		// calls get before each Get of the remediation. The Get goes through if
		// get returns true, and fails with the error get returns otherwise.
		interceptRemediationGets := func(get func(key runtimeclient.ObjectKey) (bool, error)) {
			crClient.client = fake.NewClientBuilder().
				WithScheme(getScheme()).
				WithStatusSubresource(scan, &compv1alpha1.ComplianceRemediation{}).
				WithObjects(scan, cr, stored()).
				WithInterceptorFuncs(interceptor.Funcs{
					Get: func(ctx context.Context, c runtimeclient.WithWatch, key runtimeclient.ObjectKey, obj runtimeclient.Object, opts ...runtimeclient.GetOption) error {
						if _, ok := obj.(*compv1alpha1.ComplianceRemediation); ok {
							if pass, err := get(key); !pass {
								return err
							}
						}
						return c.Get(ctx, key, obj, opts...)
					},
				}).
				Build()
		}

		// missFirstLookup makes the first lookup of the remediation miss it.
		missFirstLookup := func() *bool {
			missed := false
			interceptRemediationGets(func(key runtimeclient.ObjectKey) (bool, error) {
				if missed {
					return true, nil
				}
				missed = true
				return false, apierrors.NewNotFound(schema.GroupResource{Group: "compliance.openshift.io", Resource: "complianceremediations"}, key.Name)
			})
			return &missed
		}

		// outdated leaves an approved remediation whose applied payload v1 was
		// replaced by v2, with both digests recorded.
		outdated := func() {
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())
			setSpec(func(r *compv1alpha1.ComplianceRemediation) { r.Spec.Apply = true })
			setStatus(func(r *compv1alpha1.ComplianceRemediation) {
				r.Status.ApplicationState = compv1alpha1.RemediationApplied
			})
			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())
			Expect(stored().Status.ApplicationState).To(Equal(compv1alpha1.RemediationOutdated))
			Expect(stored().Status.OutdatedPayloadDigest).To(Equal(digestOf("v1")))
		}

		It("records the digest when the lookup misses it", func() {
			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())
			setStatus(func(r *compv1alpha1.ComplianceRemediation) { r.Status.CurrentPayloadDigest = "" })
			missed := missFirstLookup()

			Expect(handleRemediation(crClient, generated("v1"), cr, scan)).To(Succeed())
			Expect(*missed).To(BeTrue())
			Expect(stored().Status.CurrentPayloadDigest).To(Equal(digestOf("v1")))
		})

		It("handles it as the existing remediation when the lookup misses it, keeping its state and digests", func() {
			outdated()
			missed := missFirstLookup()

			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())
			Expect(*missed).To(BeTrue())

			got := stored()
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationOutdated))
			Expect(got.Status.OutdatedPayloadDigest).To(Equal(digestOf("v1")))
			Expect(got.VerifyPayloadIntegrity()).To(Succeed())
			Expect(got.Spec.Apply).To(BeTrue())
		})

		It("keeps the approval and the outdated payload on the next scan", func() {
			outdated()
			missFirstLookup()
			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())

			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).To(Succeed())

			got := stored()
			Expect(got.Spec.Apply).To(BeTrue())
			Expect(got.Spec.Outdated).To(Equal(payload("v1")))
			Expect(got.Status.ApplicationState).To(Equal(compv1alpha1.RemediationOutdated))
		})

		It("returns the error of a failed lookup and writes nothing", func() {
			outdated()
			before := stored()
			failed := false
			interceptRemediationGets(func(key runtimeclient.ObjectKey) (bool, error) {
				if failed {
					return true, nil
				}
				failed = true
				// Permanent, so that the lookup is not retried for minutes.
				return false, backoff.Permanent(apierrors.NewServiceUnavailable("unavailable"))
			})

			Expect(handleRemediation(crClient, generated("v2"), cr, scan)).ToNot(Succeed())
			Expect(failed).To(BeTrue())

			got := stored()
			Expect(got.ResourceVersion).To(Equal(before.ResourceVersion))
			Expect(got.Status).To(Equal(before.Status))
		})
	})
})
