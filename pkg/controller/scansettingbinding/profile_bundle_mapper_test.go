package scansettingbinding

import (
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/ginkgo/extensions/table"
	. "github.com/onsi/gomega"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
)

var _ = Describe("Watching ProfileBundles for ScanSettingBindings", func() {
	bundle := func() *compv1alpha1.ProfileBundle {
		return &compv1alpha1.ProfileBundle{
			ObjectMeta: v1.ObjectMeta{Name: "ocp4", Namespace: "openshift-compliance"},
			Spec: compv1alpha1.ProfileBundleSpec{
				ContentImage: "registry.example.com/content:v1",
				ContentFile:  "ssg-ocp4-ds.xml",
			},
			Status: compv1alpha1.ProfileBundleStatus{
				DataStreamStatus: compv1alpha1.DataStreamValid,
			},
		}
	}

	DescribeTable("only reacts to updates that change what a binding copies from the bundle",
		func(change func(*compv1alpha1.ProfileBundle), expected bool) {
			oldPB, newPB := bundle(), bundle()
			change(newPB)
			Expect(profileBundleContentChanged().Update(event.UpdateEvent{ObjectOld: oldPB, ObjectNew: newPB})).To(Equal(expected))
		},
		Entry("another content image", func(pb *compv1alpha1.ProfileBundle) {
			pb.Spec.ContentImage = "registry.example.com/content:v2"
		}, true),
		Entry("another content file", func(pb *compv1alpha1.ProfileBundle) {
			pb.Spec.ContentFile = "ssg-ocp4-ds-new.xml"
		}, true),
		Entry("the bundle being processed again", func(pb *compv1alpha1.ProfileBundle) {
			pb.Status.DataStreamStatus = compv1alpha1.DataStreamPending
		}, false),
		Entry("a label", func(pb *compv1alpha1.ProfileBundle) {
			pb.Labels = map[string]string{"a": "b"}
		}, false),
		Entry("nothing", func(pb *compv1alpha1.ProfileBundle) {}, false),
	)

	It("reacts to a bundle that is created, since it may replace a deleted one and point at other content", func() {
		// kubectl replace --force and GitOps tools that re-create objects delete a
		// bundle and create it again, which never shows up as an update.
		Expect(profileBundleContentChanged().Create(event.CreateEvent{Object: bundle()})).To(BeTrue())
	})

	It("ignores bundles that are deleted", func() {
		// A binding whose bundle is gone can't be generated.
		p := profileBundleContentChanged()
		Expect(p.Delete(event.DeleteEvent{Object: bundle()})).To(BeFalse())
		Expect(p.Generic(event.GenericEvent{Object: bundle()})).To(BeFalse())
	})
})
