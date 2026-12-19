package compliancescan

import (
	"context"
	"os"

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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

var _ = Describe("Scans of a namespace that isn't authorized", func() {
	const (
		tenantNs = "tenant-ns"
		image    = "registry.example.com/content:latest"
		file     = "ssg-ocp4-ds.xml"
	)
	var (
		reconciler *ReconcileComplianceScan
		logger     logr.Logger
	)

	// validateScan runs validate on a scan in the tenant namespace whose
	// content matches the operator namespace's ProfileBundle, after mutate.
	validateScan := func(mutate func(*compv1alpha1.ComplianceScan)) (bool, *compv1alpha1.ComplianceScan) {
		bundle := &compv1alpha1.ProfileBundle{
			ObjectMeta: metav1.ObjectMeta{Name: "ocp4", Namespace: common.GetComplianceOperatorNamespace()},
			Spec:       compv1alpha1.ProfileBundleSpec{ContentImage: image, ContentFile: file},
		}
		scan := &compv1alpha1.ComplianceScan{
			ObjectMeta: metav1.ObjectMeta{Name: "my-scan", Namespace: tenantNs},
			Spec: compv1alpha1.ComplianceScanSpec{
				ScanType:     compv1alpha1.ScanTypeNode,
				ScannerType:  compv1alpha1.ScannerTypeOpenSCAP,
				ContentImage: image,
				Content:      file,
				Profile:      "xccdf_org.ssgproject.content_profile_cis-node",
				Rule:         "xccdf_org.ssgproject.content_rule_audit_rules",
			},
			Status: compv1alpha1.ComplianceScanStatus{Phase: compv1alpha1.PhasePending},
		}
		scan.Spec.RawResultStorage = compv1alpha1.RawResultStorageSettings{
			Size:          compv1alpha1.DefaultRawStorageSize,
			Enabled:       &trueVal,
			PVAccessModes: defaultAccessMode,
		}
		if mutate != nil {
			mutate(scan)
		}
		cscheme := scheme.Scheme
		Expect(apis.AddToScheme(cscheme)).To(Succeed())
		client := fake.NewClientBuilder().
			WithScheme(cscheme).
			WithStatusSubresource(scan).
			WithRuntimeObjects(bundle, scan).
			Build()
		mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
		Expect(mockMetrics.Register()).To(Succeed())
		reconciler = &ReconcileComplianceScan{Client: client, Scheme: cscheme, Metrics: mockMetrics, Recorder: record.NewFakeRecorder(10)}

		cont, err := reconciler.validate(scan, logger)
		Expect(err).ToNot(HaveOccurred())
		found := &compv1alpha1.ComplianceScan{}
		Expect(client.Get(context.TODO(), types.NamespacedName{Name: scan.Name, Namespace: scan.Namespace}, found)).To(Succeed())
		return cont, found
	}

	expectRefused := func(cont bool, scan *compv1alpha1.ComplianceScan, why string) {
		Expect(cont).To(BeFalse())
		Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
		Expect(scan.Status.Result).To(Equal(compv1alpha1.ResultError))
		Expect(scan.Status.ErrorMessage).To(ContainSubstring(why))
	}

	BeforeEach(func() {
		Expect(os.Setenv(common.AuthorizedNamespacesEnv, "other-ns")).To(Succeed())
		zaplog, _ := zap.NewDevelopment()
		logger = zapr.NewLogger(zaplog)
	})

	AfterEach(func() {
		Expect(os.Unsetenv(common.AuthorizedNamespacesEnv)).To(Succeed())
	})

	It("runs the content of an operator namespace ProfileBundle", func() {
		cont, scan := validateScan(nil)
		Expect(cont).To(BeTrue())
		Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhasePending))
	})

	It("refuses another content image", func() {
		cont, scan := validateScan(func(s *compv1alpha1.ComplianceScan) {
			s.Spec.ContentImage = "registry.example.com/other:latest"
		})
		expectRefused(cont, scan, common.AuthorizedNamespacesEnv)
	})

	It("refuses another content file", func() {
		cont, scan := validateScan(func(s *compv1alpha1.ComplianceScan) { s.Spec.Content = "other-ds.xml" })
		expectRefused(cont, scan, common.AuthorizedNamespacesEnv)
	})

	It("refuses tailoring", func() {
		cont, scan := validateScan(func(s *compv1alpha1.ComplianceScan) {
			s.Spec.TailoringConfigMap = &compv1alpha1.TailoringConfigMapRef{Name: "my-tailoring"}
		})
		expectRefused(cont, scan, "TailoredProfile")
	})

	It("refuses CEL scans", func() {
		cont, scan := validateScan(func(s *compv1alpha1.ComplianceScan) { s.Spec.ScannerType = compv1alpha1.ScannerTypeCEL })
		expectRefused(cont, scan, "CEL")
	})

	It("refuses a profile or rule that isn't an XCCDF ID", func() {
		cont, scan := validateScan(func(s *compv1alpha1.ComplianceScan) { s.Spec.Profile = "a b" })
		expectRefused(cont, scan, "may only contain")
		cont, scan = validateScan(func(s *compv1alpha1.ComplianceScan) { s.Spec.Rule = "a$b" })
		expectRefused(cont, scan, "may only contain")
	})

	It("runs any content once the namespace is authorized", func() {
		Expect(os.Setenv(common.AuthorizedNamespacesEnv, "other-ns,"+tenantNs)).To(Succeed())
		cont, _ := validateScan(func(s *compv1alpha1.ComplianceScan) {
			s.Spec.ContentImage = "registry.example.com/other:latest"
			s.Spec.TailoringConfigMap = &compv1alpha1.TailoringConfigMapRef{Name: "my-tailoring"}
		})
		Expect(cont).To(BeTrue())
	})
})
