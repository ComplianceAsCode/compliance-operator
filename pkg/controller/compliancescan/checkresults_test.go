package compliancescan

import (
	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

var _ = Describe("Check results of a same-named scan of another namespace", func() {
	var (
		r    *ReconcileComplianceScan
		scan *compv1alpha1.ComplianceScan
	)

	BeforeEach(func() {
		scan = &compv1alpha1.ComplianceScan{
			ObjectMeta: metav1.ObjectMeta{Name: "ocp4-cis", Namespace: common.GetComplianceOperatorNamespace()},
			Spec: compv1alpha1.ComplianceScanSpec{
				ScanType:    compv1alpha1.ScanTypePlatform,
				ScannerType: compv1alpha1.ScannerTypeCEL,
			},
		}
		failing := &compv1alpha1.ComplianceCheckResult{
			ObjectMeta: metav1.ObjectMeta{Name: "ocp4-cis-check", Namespace: "tenant-ns", Labels: map[string]string{
				compv1alpha1.ComplianceScanLabel:              scan.Name,
				compv1alpha1.ComplianceCheckInconsistentLabel: "",
			}},
			Status: compv1alpha1.CheckResultFail,
		}
		cscheme := scheme.Scheme
		Expect(apis.AddToScheme(cscheme)).To(Succeed())
		c := fake.NewClientBuilder().WithScheme(cscheme).WithObjects(failing).Build()
		r = &ReconcileComplianceScan{Client: c, Scheme: cscheme, Recorder: record.NewFakeRecorder(10)}
	})

	It("aren't counted", func() {
		n, err := r.fetchResultCounts(scan, logr.Discard())
		Expect(err).ToNot(HaveOccurred())
		Expect(n).To(BeZero())
	})

	It("don't change the scan's result", func() {
		h := &platformScanTypeHandler{r: r, scan: scan, l: logr.Discard()}
		result, _, err := gatherResults(r, h)
		Expect(err).ToNot(HaveOccurred())
		Expect(result).To(Equal(compv1alpha1.ResultCompliant))
	})
})
