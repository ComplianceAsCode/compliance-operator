package v1alpha1

import (
	"encoding/json"
	"reflect"

	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

var _ = Describe("Testing ComplianceRemediation API", func() {
	When("handling ComplianceRemediationPayload sub-API", func() {
		var payload *ComplianceRemediationPayload

		BeforeEach(func() {
			payload = &ComplianceRemediationPayload{}
		})

		It("handles normalizing payload with no object", func() {
			n := payload.normalized()
			Expect(n).ToNot(BeNil())
			Expect(n.Object).To(BeNil())
		})

		It("normalizes missing annotations", func() {
			cm := &corev1.ConfigMap{
				TypeMeta: metav1.TypeMeta{
					Kind:       "ConfigMap",
					APIVersion: "v1",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "my-cm",
					Namespace: "test-ns",
				},
				Data: map[string]string{
					"key": "val",
				},
			}

			unstructuredCM, err := runtime.DefaultUnstructuredConverter.ToUnstructured(cm)
			Expect(err).ToNot(HaveOccurred())
			payload.Object = &unstructured.Unstructured{
				Object: unstructuredCM,
			}
			Expect(payload.Object.GetAnnotations()).To(BeNil())
			n := payload.normalized()
			Expect(n.Object.GetAnnotations()).ToNot(BeNil())

			// ensure that normalized doesn't change more than it needs to
			normalizedCm := corev1.ConfigMap{}
			err = runtime.DefaultUnstructuredConverter.FromUnstructured(n.Object.Object, &normalizedCm)
			Expect(err).ToNot(HaveOccurred())
			// explicitly not comparing the TypeMeta because 1) if it got modified, FromUnstructured would
			// have failed and 2) this is the only nested struct that gets modified by normalize()
			reflect.DeepEqual(cm.ObjectMeta, &normalizedCm.ObjectMeta)
			reflect.DeepEqual(cm.Data, &normalizedCm.Data)
		})
	})

	var rem *ComplianceRemediation
	When("parsing dependency references", func() {
		BeforeEach(func() {
			rem = &ComplianceRemediation{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{},
				},
			}

		})
		It("parses a cluster-scoped resource correctly", func() {
			rem.Annotations[RemediationObjectDependencyAnnotation] = `[{"apiVersion":"templates.gatekeeper.sh/v1beta1","kind":"ConstraintTemplate","name":"etcdencryptedonly"}]`
			deps, err := rem.ParseRemediationDependencyRefs()
			Expect(err).To(BeNil())
			Expect(deps).To(HaveLen(1))
			Expect(deps[0].APIVersion).To(Equal("templates.gatekeeper.sh/v1beta1"))
			Expect(deps[0].Kind).To(Equal("ConstraintTemplate"))
			Expect(deps[0].Name).To(Equal("etcdencryptedonly"))
		})
		It("parses a namespaced-scoped resource correctly", func() {
			rem.Annotations[RemediationObjectDependencyAnnotation] = `[{"apiVersion":"v1","kind":"Secret","name":"foo","namespace":"bar"}]`
			deps, err := rem.ParseRemediationDependencyRefs()
			Expect(err).To(BeNil())
			Expect(deps).To(HaveLen(1))
			Expect(deps[0].APIVersion).To(Equal("v1"))
			Expect(deps[0].Kind).To(Equal("Secret"))
			Expect(deps[0].Name).To(Equal("foo"))
			Expect(deps[0].Namespace).To(Equal("bar"))
		})
		It("returns an empty list if dependency annotation is empty string", func() {
			rem.Annotations[RemediationObjectDependencyAnnotation] = ""
			deps, err := rem.ParseRemediationDependencyRefs()
			Expect(err).To(BeNil())
			Expect(deps).To(HaveLen(0))
		})
		It("returns an error if json is malformed", func() {
			rem.Annotations[RemediationObjectDependencyAnnotation] = `[{"apiVersion":"v1","kind":"Secret","name":"foo","namespace":"bar"]`
			_, err := rem.ParseRemediationDependencyRefs()
			Expect(err).ToNot(BeNil())
		})
		It("returns an error if no annotation is set", func() {
			_, err := rem.ParseRemediationDependencyRefs()
			Expect(err).ToNot(BeNil())
			Expect(err).To(MatchError(KubeDepsNotFound))
		})
	})

	cmPayload := func(name, value string) ComplianceRemediationPayload {
		return ComplianceRemediationPayload{
			Object: &unstructured.Unstructured{
				Object: map[string]interface{}{
					"apiVersion": "v1",
					"kind":       "ConfigMap",
					"metadata":   map[string]interface{}{"name": name, "namespace": "test-ns"},
					"data":       map[string]interface{}{"key": value},
				},
			},
		}
	}

	When("computing a payload Digest", func() {
		It("returns an empty digest for a nil payload", func() {
			var p *ComplianceRemediationPayload
			d, err := p.Digest("scan-a")
			Expect(err).To(BeNil())
			Expect(d).To(Equal(""))
		})

		It("returns an empty digest for a payload with no object", func() {
			p := &ComplianceRemediationPayload{}
			d, err := p.Digest("scan-a")
			Expect(err).To(BeNil())
			Expect(d).To(Equal(""))
		})

		It("is deterministic for the same object", func() {
			p := cmPayload("my-cm", "val")
			d1, err := p.Digest("scan-a")
			Expect(err).To(BeNil())
			d2, err := p.Digest("scan-a")
			Expect(err).To(BeNil())
			Expect(d1).To(Equal(d2))
			Expect(d1).ToNot(BeEmpty())
		})

		It("differs when the object content differs", func() {
			a := cmPayload("my-cm", "val")
			b := cmPayload("my-cm", "other")
			da, err := a.Digest("scan-a")
			Expect(err).To(BeNil())
			db, err := b.Digest("scan-a")
			Expect(err).To(BeNil())
			Expect(da).ToNot(Equal(db))
		})

		It("differs when the scan differs, so relabeling a remediation changes the digest", func() {
			p := cmPayload("my-cm", "val")
			da, err := p.Digest("scan-a")
			Expect(err).To(BeNil())
			db, err := p.Digest("scan-b")
			Expect(err).To(BeNil())
			dNone, err := p.Digest("")
			Expect(err).To(BeNil())
			Expect(da).ToNot(Equal(db))
			Expect(da).ToNot(Equal(dNone))
		})

		It("is stable across annotation normalization", func() {
			// A payload without annotations and the same payload with an
			// empty annotations map must hash the same, because Digest
			// normalizes before marshalling.
			without := cmPayload("my-cm", "val")
			with := cmPayload("my-cm", "val")
			meta := with.Object.Object["metadata"].(map[string]interface{})
			meta["annotations"] = map[string]interface{}{}

			dWithout, err := without.Digest("scan-a")
			Expect(err).To(BeNil())
			dWith, err := with.Digest("scan-a")
			Expect(err).To(BeNil())
			Expect(dWithout).To(Equal(dWith))
		})

		// The API server stores the metadata of the embedded payload as an
		// ObjectMeta: it drops a creationTimestamp of null (which content
		// generated by `oc create --dry-run -o yaml` has) and unknown or empty
		// fields. A payload generated again from the same content must still
		// compare equal to the stored one, or every rescan marks it outdated.
		It("compares a generated payload equal to its stored copy", func() {
			stored := cmPayload("my-cm", "val")
			generated := cmPayload("my-cm", "val")
			meta := generated.Object.Object["metadata"].(map[string]interface{})
			meta["creationTimestamp"] = nil
			meta["labels"] = map[string]interface{}{}
			meta["unknownField"] = "dropped"

			Expect((&ComplianceRemediation{Spec: ComplianceRemediationSpec{Current: stored}}).
				RemediationPayloadDiffers(&ComplianceRemediation{Spec: ComplianceRemediationSpec{Current: generated}})).To(BeFalse())
			ds, err := stored.Digest("scan-a")
			Expect(err).To(BeNil())
			dg, err := generated.Digest("scan-a")
			Expect(err).To(BeNil())
			Expect(dg).To(Equal(ds))
			// Normalizing the stored form adds nothing, so digests recorded from it stay valid.
			Expect(stored.normalized().Object.Object["metadata"]).To(Equal(map[string]interface{}{
				"name": "my-cm", "namespace": "test-ns", "annotations": map[string]interface{}{},
			}))
		})

		It("still tells a generated payload apart from a different stored one", func() {
			stored := cmPayload("my-cm", "val")
			generated := cmPayload("my-cm", "other")
			generated.Object.Object["metadata"].(map[string]interface{})["creationTimestamp"] = nil

			Expect((&ComplianceRemediation{Spec: ComplianceRemediationSpec{Current: stored}}).
				RemediationPayloadDiffers(&ComplianceRemediation{Spec: ComplianceRemediationSpec{Current: generated}})).To(BeTrue())
		})

		It("leaves a creationTimestamp that is set, and the rest of the metadata, alone", func() {
			p := cmPayload("my-cm", "val")
			meta := p.Object.Object["metadata"].(map[string]interface{})
			meta["creationTimestamp"] = "2026-12-18T00:00:00Z"
			meta["labels"] = map[string]interface{}{"app": "x"}

			got := p.normalized().Object.Object["metadata"].(map[string]interface{})
			Expect(got).To(HaveKeyWithValue("creationTimestamp", "2026-12-18T00:00:00Z"))
			Expect(got).To(HaveKeyWithValue("labels", map[string]interface{}{"app": "x"}))
			Expect(got).To(HaveKeyWithValue("name", "my-cm"))
			Expect(got).To(HaveKeyWithValue("namespace", "test-ns"))
		})

		// intPayload has integer-valued fields, which are the ones most likely to
		// change Go representation across an API round-trip (int64 in process,
		// float64 after decoding a server response).
		intPayload := func() ComplianceRemediationPayload {
			return ComplianceRemediationPayload{
				Object: &unstructured.Unstructured{
					Object: map[string]interface{}{
						"apiVersion": "machineconfiguration.openshift.io/v1",
						"kind":       "KubeletConfig",
						"metadata":   map[string]interface{}{"name": "set-max-pods"},
						"spec": map[string]interface{}{
							"kubeletConfig": map[string]interface{}{
								"maxPods":     int64(250),
								"podsPerCore": int64(10),
								"enabled":     true,
							},
						},
					},
				},
			}
		}

		// roundTrip simulates the API server storing and returning the object:
		// json.Unmarshal into interface{} re-types every number as float64, the
		// same normalization a client.Get sees. This is what the digest scheme
		// relies on being transparent; the real apiserver path is also exercised
		// by e2e.
		roundTrip := func(p ComplianceRemediationPayload) ComplianceRemediationPayload {
			raw, err := json.Marshal(p.Object.Object)
			Expect(err).To(BeNil())
			var m map[string]interface{}
			Expect(json.Unmarshal(raw, &m)).To(Succeed())
			return ComplianceRemediationPayload{Object: &unstructured.Unstructured{Object: m}}
		}

		It("is invariant across an API round-trip", func() {
			// The aggregator records the digest from the object as stored by the
			// API server; the controller recomputes it after a Get. If these ever
			// disagreed, every legitimate apply would silently become an Error.
			orig := intPayload()
			before, err := orig.Digest("scan-a")
			Expect(err).To(BeNil())
			rt := roundTrip(orig)
			after, err := rt.Digest("scan-a")
			Expect(err).To(BeNil())
			Expect(after).To(Equal(before))
		})

		It("hashes integer fields the same whether typed as int64 or float64", func() {
			asInt := intPayload()
			asFloat := intPayload()
			kc := asFloat.Object.Object["spec"].(map[string]interface{})["kubeletConfig"].(map[string]interface{})
			kc["maxPods"] = float64(250)
			kc["podsPerCore"] = float64(10)

			di, err := asInt.Digest("scan-a")
			Expect(err).To(BeNil())
			df, err := asFloat.Digest("scan-a")
			Expect(err).To(BeNil())
			Expect(di).To(Equal(df))
		})
	})

	When("verifying payload integrity", func() {
		var cr *ComplianceRemediation

		stamp := func() {
			cur, err := cr.Spec.Current.Digest(cr.GetScan())
			Expect(err).To(BeNil())
			out, err := cr.Spec.Outdated.Digest(cr.GetScan())
			Expect(err).To(BeNil())
			cr.Status.CurrentPayloadDigest = cur
			cr.Status.OutdatedPayloadDigest = out
		}

		BeforeEach(func() {
			cr = &ComplianceRemediation{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{ComplianceScanLabel: "scan-a"},
				},
				Spec: ComplianceRemediationSpec{
					Current: cmPayload("legit-cm", "fixed"),
				},
			}
			stamp()
		})

		It("fails when the scan label was changed after the digest was recorded", func() {
			cr.Labels[ComplianceScanLabel] = "scan-b"
			err := cr.VerifyPayloadIntegrity()
			Expect(err).To(MatchError(ErrPayloadDigestMismatch))
		})

		It("fails when the scan label was removed after the digest was recorded", func() {
			delete(cr.Labels, ComplianceScanLabel)
			err := cr.VerifyPayloadIntegrity()
			Expect(err).To(MatchError(ErrPayloadDigestMismatch))
		})

		It("passes when the current digest matches", func() {
			Expect(cr.VerifyPayloadIntegrity()).To(Succeed())
		})

		It("passes when there is no payload object at all", func() {
			empty := &ComplianceRemediation{}
			Expect(empty.VerifyPayloadIntegrity()).To(Succeed())
		})

		It("reports a missing digest when none was recorded", func() {
			cr.Status.CurrentPayloadDigest = ""
			err := cr.VerifyPayloadIntegrity()
			Expect(err).ToNot(BeNil())
			Expect(err).To(MatchError(ErrPayloadDigestMissing))
			Expect(err.Error()).To(ContainSubstring("spec.current"))
		})

		It("reports a mismatch when the current payload was tampered with", func() {
			cr.Spec.Current = cmPayload("attack-cm", "pwned")
			err := cr.VerifyPayloadIntegrity()
			Expect(err).ToNot(BeNil())
			Expect(err).To(MatchError(ErrPayloadDigestMismatch))
			Expect(err.Error()).To(ContainSubstring("spec.current"))
		})

		It("reports a mismatch when the outdated payload was tampered with", func() {
			cr.Spec.Outdated = cmPayload("old-cm", "old")
			stamp()
			cr.Spec.Outdated = cmPayload("attack-outdated-cm", "pwned")
			err := cr.VerifyPayloadIntegrity()
			Expect(err).ToNot(BeNil())
			Expect(err).To(MatchError(ErrPayloadDigestMismatch))
			Expect(err.Error()).To(ContainSubstring("spec.outdated"))
		})

		It("reports a missing digest for an outdated payload injected without one", func() {
			cr.Spec.Outdated = cmPayload("attack-outdated-cm", "pwned")
			err := cr.VerifyPayloadIntegrity()
			Expect(err).ToNot(BeNil())
			Expect(err).To(MatchError(ErrPayloadDigestMissing))
			Expect(err.Error()).To(ContainSubstring("spec.outdated"))
		})

		It("still passes current after spec.outdated is cleared", func() {
			cr.Spec.Outdated = cmPayload("old-cm", "old")
			stamp()
			cr.Spec.Outdated = ComplianceRemediationPayload{}
			Expect(cr.VerifyPayloadIntegrity()).To(Succeed())
		})
	})
})
