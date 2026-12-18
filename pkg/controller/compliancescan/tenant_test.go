package compliancescan

import (
	"context"

	"github.com/go-logr/zapr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	"go.uber.org/zap"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	runtimeclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics/metricsfakes"
)

const (
	tenantNs       = "team-a"
	trustedImage   = "registry.example.com/trusted/content:v1"
	untrustedImage = "registry.example.com/custom/content:v1"
	contentFile    = "ssg-ocp4-ds.xml"
)

func newTenantTestReconciler(objs ...runtimeclient.Object) *ReconcileComplianceScan {
	s := runtime.NewScheme()
	Expect(clientgoscheme.AddToScheme(s)).To(Succeed())
	Expect(apis.AddToScheme(s)).To(Succeed())
	c := fake.NewClientBuilder().WithScheme(s).
		WithStatusSubresource(&compv1alpha1.ComplianceScan{}).
		WithObjects(objs...).Build()
	mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
	Expect(mockMetrics.Register()).To(Succeed())
	return &ReconcileComplianceScan{Client: c, Scheme: s, Recorder: record.NewFakeRecorder(100), Metrics: mockMetrics}
}

// newPendingScan returns a scan in namespace ns that is ready for its
// pre-launch checks.
func newPendingScan(ns, name, image string) *compv1alpha1.ComplianceScan {
	trueValue := true
	return &compv1alpha1.ComplianceScan{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: compv1alpha1.ComplianceScanSpec{
			ScanType:     compv1alpha1.ScanTypePlatform,
			ScannerType:  compv1alpha1.ScannerTypeOpenSCAP,
			ContentImage: image,
			Content:      contentFile,
			Profile:      "xccdf_org.ssgproject.content_profile_cis",
			ComplianceScanSettings: compv1alpha1.ComplianceScanSettings{
				RawResultStorage: compv1alpha1.RawResultStorageSettings{
					Enabled:       &trueValue,
					PVAccessModes: defaultAccessMode,
					Size:          compv1alpha1.DefaultRawStorageSize,
				},
			},
		},
		Status: compv1alpha1.ComplianceScanStatus{Phase: compv1alpha1.PhasePending},
	}
}

func newTestBundle(ns, name, image string, status compv1alpha1.DataStreamStatusType) *compv1alpha1.ProfileBundle {
	return &compv1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec:       compv1alpha1.ProfileBundleSpec{ContentImage: image, ContentFile: contentFile},
		Status:     compv1alpha1.ProfileBundleStatus{DataStreamStatus: status},
	}
}

func getScan(r *ReconcileComplianceScan, scan *compv1alpha1.ComplianceScan) *compv1alpha1.ComplianceScan {
	found := &compv1alpha1.ComplianceScan{}
	ExpectWithOffset(1, r.Client.Get(context.TODO(), types.NamespacedName{Name: scan.Name, Namespace: scan.Namespace}, found)).To(Succeed())
	return found
}

var _ = Describe("Content check of scans in tenant namespaces", func() {
	logger := zapr.NewLogger(zap.NewNop())

	BeforeEach(common.ResetTenantNamespacePolicy)
	AfterEach(common.ResetTenantNamespacePolicy)

	It("accepts the content of a VALID ProfileBundle in the operator namespace", func() {
		scan := newPendingScan(tenantNs, "cis", trustedImage)
		r := newTenantTestReconciler(scan,
			newTestBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, compv1alpha1.DataStreamValid))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})

	It("waits for a ProfileBundle in the operator namespace that is being parsed", func() {
		scan := newPendingScan(tenantNs, "cis", trustedImage)
		r := newTenantTestReconciler(scan,
			newTestBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, compv1alpha1.DataStreamPending))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeFalse())
		Expect(getScan(r, scan).Status.ErrorMessage).To(HavePrefix(contentWaitPrefix))
	})

	It("rejects content that only a ProfileBundle of the scan's namespace provides", func() {
		scan := newPendingScan(tenantNs, "cis", untrustedImage)
		r := newTenantTestReconciler(scan,
			newTestBundle(tenantNs, "ocp4", untrustedImage, compv1alpha1.DataStreamValid),
			newTestBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, compv1alpha1.DataStreamValid))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeFalse())
		found := getScan(r, scan)
		Expect(found.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
		Expect(found.Status.Result).To(Equal(compv1alpha1.ResultError))
		Expect(found.Status.ErrorMessage).To(And(
			ContainSubstring("does not match any ProfileBundle that scans in this namespace may use"),
			ContainSubstring("While tenant namespaces are restricted, their scans run only the content of the ProfileBundles in namespace "+
				common.GetComplianceOperatorNamespace()),
			ContainSubstring("a cluster administrator creates a ProfileBundle with that content in namespace "+common.GetComplianceOperatorNamespace()),
			ContainSubstring("Tenant namespaces are restricted because the built-in edit and admin ClusterRoles were not checked yet")))
	})

	It("accepts content that a ProfileBundle of the scan's namespace provides once role aggregation is off", func() {
		common.SetBuiltinRolesWriteAccess(false, nil)
		scan := newPendingScan(tenantNs, "cis", untrustedImage)
		r := newTenantTestReconciler(scan, newTestBundle(tenantNs, "ocp4", untrustedImage, compv1alpha1.DataStreamValid))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})

	It("rejects content that only the operator namespace provides once role aggregation is off", func() {
		common.SetBuiltinRolesWriteAccess(false, nil)
		scan := newPendingScan(tenantNs, "cis", trustedImage)
		r := newTenantTestReconciler(scan,
			newTestBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, compv1alpha1.DataStreamValid))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeFalse())
		Expect(getScan(r, scan).Status.ErrorMessage).To(ContainSubstring("create a ProfileBundle for this content"))
	})

	It("looks up the Profile of the scan with the bundle it runs, in the operator namespace", func() {
		scan := newPendingScan(tenantNs, "cis", trustedImage)
		deprecated := &compv1alpha1.Profile{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "ocp4-cis",
				Namespace:   common.GetComplianceOperatorNamespace(),
				Annotations: map[string]string{compv1alpha1.ProfileStatusAnnotation: "deprecated"},
			},
			ProfilePayload: compv1alpha1.ProfilePayload{ID: scan.Spec.Profile},
		}
		r := newTenantTestReconciler(scan, deprecated,
			newTestBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, compv1alpha1.DataStreamValid))
		_, err := r.phasePendingHandler(scan, logger)
		Expect(err).To(BeNil())
		found := getScan(r, scan)
		Expect(found.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))
		Expect(r.Recorder.(*record.FakeRecorder).Events).To(Receive(ContainSubstring("DeprecatedProfile")))
	})

	It("accepts the content of the scan's namespace when unrestricted", func() {
		common.SetTenantNamespacePolicy("unrestricted")
		scan := newPendingScan(tenantNs, "cis", untrustedImage)
		r := newTenantTestReconciler(scan, newTestBundle(tenantNs, "ocp4", untrustedImage, compv1alpha1.DataStreamValid))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})
})

var _ = Describe("Content check of scans in the operator namespace", func() {
	logger := zapr.NewLogger(zap.NewNop())

	AfterEach(common.ResetTenantNamespacePolicy)

	It("accepts the content of a ProfileBundle in the operator namespace, whatever the policy", func() {
		common.SetTenantNamespacePolicy("restricted")
		scan := newPendingScan(common.GetComplianceOperatorNamespace(), "cis", untrustedImage)
		r := newTenantTestReconciler(scan,
			newTestBundle(common.GetComplianceOperatorNamespace(), "custom", untrustedImage, compv1alpha1.DataStreamValid))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})
})
