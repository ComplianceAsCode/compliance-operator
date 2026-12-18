package scansettingbinding

import (
	"context"
	"regexp"

	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/errors"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	runtimeclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics/metricsfakes"
)

const (
	tenantNamespace = "team-a"
	operatorImage   = "registry.example.com/trusted/content:v1"
	tenantImage     = "registry.example.com/custom/content:v1"
	rhcosFile       = "ssg-rhcos4-ds.xml"
)

// tenantFixture builds the objects of a binding in namespace ns for a Profile
// of the bundle named bundleName, whose copy in ns points at image.
func tenantFixture(ns, bundleName, image string) []runtimeclient.Object {
	pb := &compv1alpha1.ProfileBundle{
		ObjectMeta: v1.ObjectMeta{Name: bundleName, Namespace: ns},
		Spec:       compv1alpha1.ProfileBundleSpec{ContentImage: image, ContentFile: rhcosFile},
		Status:     compv1alpha1.ProfileBundleStatus{DataStreamStatus: compv1alpha1.DataStreamValid},
	}
	profile := &compv1alpha1.Profile{
		ObjectMeta: v1.ObjectMeta{
			Name:      bundleName + "-e8",
			Namespace: ns,
			Annotations: map[string]string{
				compv1alpha1.ProductTypeAnnotation: string(compv1alpha1.ScanTypeNode),
				compv1alpha1.ProductAnnotation:     "rhcos4",
			},
			OwnerReferences: []v1.OwnerReference{{
				Name: bundleName, Kind: "ProfileBundle", APIVersion: compv1alpha1.SchemeGroupVersion.String(),
			}},
		},
		ProfilePayload: compv1alpha1.ProfilePayload{ID: "xccdf_org.ssgproject.content_profile_e8"},
	}
	setting := &compv1alpha1.ScanSetting{
		ObjectMeta: v1.ObjectMeta{Name: "default", Namespace: ns},
		Roles:      []string{"worker"},
	}
	ssb := &compv1alpha1.ScanSettingBinding{
		ObjectMeta: v1.ObjectMeta{Name: "e8", Namespace: ns},
		Profiles: []compv1alpha1.NamedObjectReference{{
			Name: profile.Name, Kind: "Profile", APIGroup: compv1alpha1.SchemeGroupVersion.String(),
		}},
		SettingsRef: &compv1alpha1.NamedObjectReference{
			Name: setting.Name, Kind: "ScanSetting", APIGroup: compv1alpha1.SchemeGroupVersion.String(),
		},
	}
	ssb.Status.SetConditionPending()
	return []runtimeclient.Object{pb, profile, setting, ssb}
}

func newTenantReconciler(objs ...runtimeclient.Object) *ReconcileScanSettingBinding {
	s := runtime.NewScheme()
	Expect(clientgoscheme.AddToScheme(s)).To(Succeed())
	Expect(apis.AddToScheme(s)).To(Succeed())
	c := fake.NewClientBuilder().WithScheme(s).
		WithStatusSubresource(&compv1alpha1.ScanSettingBinding{}).
		WithObjects(objs...).Build()
	mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
	Expect(mockMetrics.Register()).To(Succeed())
	return &ReconcileScanSettingBinding{
		Client:      c,
		Scheme:      s,
		Recorder:    &common.SafeRecorder{},
		Metrics:     mockMetrics,
		roleVal:     regexp.MustCompile(roleValRegexp),
		invalidRole: regexp.MustCompile(invalidRoleRegexp),
	}
}

func operatorBundle(name, image string, status compv1alpha1.DataStreamStatusType) *compv1alpha1.ProfileBundle {
	return &compv1alpha1.ProfileBundle{
		ObjectMeta: v1.ObjectMeta{Name: name, Namespace: common.GetComplianceOperatorNamespace()},
		Spec:       compv1alpha1.ProfileBundleSpec{ContentImage: image, ContentFile: rhcosFile},
		Status:     compv1alpha1.ProfileBundleStatus{DataStreamStatus: status},
	}
}

func reconcileBinding(r *ReconcileScanSettingBinding, ns string) reconcile.Result {
	res, err := r.Reconcile(context.TODO(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "e8", Namespace: ns}})
	Expect(err).To(BeNil())
	return res
}

func generatedSuite(r *ReconcileScanSettingBinding, ns string) (*compv1alpha1.ComplianceSuite, error) {
	suite := &compv1alpha1.ComplianceSuite{}
	err := r.Client.Get(context.TODO(), types.NamespacedName{Name: "e8", Namespace: ns}, suite)
	return suite, err
}

var _ = Describe("Bindings in tenant namespaces", func() {
	BeforeEach(common.ResetTenantNamespacePolicy)
	AfterEach(common.ResetTenantNamespacePolicy)

	It("take the content of the same-named ProfileBundle in the operator namespace", func() {
		objs := append(tenantFixture(tenantNamespace, "rhcos4", tenantImage),
			operatorBundle("rhcos4", operatorImage, compv1alpha1.DataStreamValid))
		r := newTenantReconciler(objs...)
		reconcileBinding(r, tenantNamespace)

		suite, err := generatedSuite(r, tenantNamespace)
		Expect(err).To(BeNil())
		Expect(suite.Spec.Scans).To(HaveLen(1))
		Expect(suite.Spec.Scans[0].ContentImage).To(Equal(operatorImage))
		Expect(suite.Spec.Scans[0].Content).To(Equal(rhcosFile))
		// The tenant Profile still selects what to check.
		Expect(suite.Spec.Scans[0].Profile).To(Equal("xccdf_org.ssgproject.content_profile_e8"))
	})

	It("wait while the ProfileBundle in the operator namespace is being parsed", func() {
		objs := append(tenantFixture(tenantNamespace, "rhcos4", operatorImage),
			operatorBundle("rhcos4", operatorImage, compv1alpha1.DataStreamPending))
		r := newTenantReconciler(objs...)
		res := reconcileBinding(r, tenantNamespace)
		Expect(res.RequeueAfter).To(Equal(requeueAfterDefault))
		_, err := generatedSuite(r, tenantNamespace)
		Expect(errors.IsNotFound(err)).To(BeTrue())
	})

	It("are invalid when the operator namespace has no ProfileBundle of that name", func() {
		r := newTenantReconciler(tenantFixture(tenantNamespace, "custom", tenantImage)...)
		reconcileBinding(r, tenantNamespace)

		_, err := generatedSuite(r, tenantNamespace)
		Expect(errors.IsNotFound(err)).To(BeTrue())
		ssb := &compv1alpha1.ScanSettingBinding{}
		Expect(r.Client.Get(context.TODO(), types.NamespacedName{Name: "e8", Namespace: tenantNamespace}, ssb)).To(Succeed())
		Expect(ssb.Status.Phase).To(Equal(compv1alpha1.ScanSettingBindingPhaseInvalid))
		cond := ssb.Status.Conditions.GetCondition("Ready")
		Expect(cond).ToNot(BeNil())
		Expect(cond.Message).To(And(
			ContainSubstring("ProfileBundle custom can't be used in namespace "+tenantNamespace+
				": while tenant namespaces are restricted, they use the content of the ProfileBundle of the same name in namespace "+
				common.GetComplianceOperatorNamespace()+", and there is none."),
			ContainSubstring("a cluster administrator creates ProfileBundle custom with that content in namespace "+
				common.GetComplianceOperatorNamespace())))

		// The message is written once.
		rv := ssb.ResourceVersion
		reconcileBinding(r, tenantNamespace)
		Expect(r.Client.Get(context.TODO(), types.NamespacedName{Name: "e8", Namespace: tenantNamespace}, ssb)).To(Succeed())
		Expect(ssb.ResourceVersion).To(Equal(rv))

		// An administrator creates the bundle in the operator namespace.
		Expect(r.Client.Create(context.TODO(), operatorBundle("custom", operatorImage, compv1alpha1.DataStreamValid))).To(Succeed())
		reconcileBinding(r, tenantNamespace)
		suite, err := generatedSuite(r, tenantNamespace)
		Expect(err).To(BeNil())
		Expect(suite.Spec.Scans[0].ContentImage).To(Equal(operatorImage))
	})

	It("follow the restriction: their own content once role aggregation is off, the operator namespace's while it is on", func() {
		common.SetBuiltinRolesWriteAccess(false, nil)
		objs := append(tenantFixture(tenantNamespace, "rhcos4", tenantImage),
			operatorBundle("rhcos4", operatorImage, compv1alpha1.DataStreamValid))
		r := newTenantReconciler(objs...)
		reconcileBinding(r, tenantNamespace)

		suite, err := generatedSuite(r, tenantNamespace)
		Expect(err).To(BeNil())
		Expect(suite.Spec.Scans[0].ContentImage).To(Equal(tenantImage))

		// Role aggregation is turned on again.
		common.SetBuiltinRolesWriteAccess(true, nil)
		reconcileBinding(r, tenantNamespace)
		suite, err = generatedSuite(r, tenantNamespace)
		Expect(err).To(BeNil())
		Expect(suite.Spec.Scans[0].ContentImage).To(Equal(operatorImage))
	})

	It("take the content of their own namespace when unrestricted", func() {
		common.SetTenantNamespacePolicy("unrestricted")
		objs := append(tenantFixture(tenantNamespace, "custom", tenantImage),
			operatorBundle("custom", operatorImage, compv1alpha1.DataStreamValid))
		r := newTenantReconciler(objs...)
		reconcileBinding(r, tenantNamespace)

		suite, err := generatedSuite(r, tenantNamespace)
		Expect(err).To(BeNil())
		Expect(suite.Spec.Scans[0].ContentImage).To(Equal(tenantImage))
	})
})

var _ = Describe("Bindings in the operator namespace", func() {
	AfterEach(common.ResetTenantNamespacePolicy)

	It("take the content of their own namespace, whatever the policy", func() {
		common.SetTenantNamespacePolicy("restricted")
		ns := common.GetComplianceOperatorNamespace()
		r := newTenantReconciler(tenantFixture(ns, "custom", tenantImage)...)
		reconcileBinding(r, ns)

		suite, err := generatedSuite(r, ns)
		Expect(err).To(BeNil())
		Expect(suite.Spec.Scans[0].ContentImage).To(Equal(tenantImage))
	})
})
