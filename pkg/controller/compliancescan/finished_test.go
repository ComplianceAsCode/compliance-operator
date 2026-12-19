package compliancescan

import (
	"context"
	"os"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

var _ = Describe("Scans that finished", func() {
	BeforeEach(func() {
		Expect(os.Setenv(common.AuthorizedNamespacesEnv, "")).To(Succeed())
	})

	AfterEach(func() {
		Expect(os.Unsetenv(common.AuthorizedNamespacesEnv)).To(Succeed())
	})

	It("keep their result when their content is no longer the operator namespace's", func() {
		// E.g. a scan of an older content image, before its suite updates it after an upgrade.
		scan := newTestScan("tenant-ns")
		scan.Status.Phase = compv1alpha1.PhaseDone
		scan.Status.Result = compv1alpha1.ResultNonCompliant
		r := newTestReconciler(scan)
		cont, err := r.validate(scan, logr.Discard())
		Expect(err).ToNot(HaveOccurred())
		Expect(cont).To(BeTrue())
		Expect(objectExists(r, scan)).To(BeTrue())
		Expect(scan.Status.Result).To(Equal(compv1alpha1.ResultNonCompliant))
		Expect(scan.Status.ErrorMessage).To(BeEmpty())
	})

	It("aren't rerun over and over when the rerun is refused", func() {
		scan := newTestScan("tenant-ns")
		scan.Spec.ScanType = compv1alpha1.ScanTypePlatform
		scan.Finalizers = []string{compv1alpha1.ScanFinalizer}
		scan.Annotations = map[string]string{compv1alpha1.ComplianceScanRescanAnnotation: ""}
		scan.Status.Phase = compv1alpha1.PhaseDone
		scan.Status.Result = compv1alpha1.ResultError
		r := newTestReconciler(scan)
		req := reconcile.Request{NamespacedName: types.NamespacedName{Name: scan.Name, Namespace: scan.Namespace}}
		for i := 0; i < 6; i++ {
			_, err := r.Reconcile(context.TODO(), req)
			Expect(err).ToNot(HaveOccurred())
		}
		Expect(objectExists(r, scan)).To(BeTrue())
		Expect(scan.Annotations).ToNot(HaveKey(compv1alpha1.ComplianceScanRescanAnnotation))
		Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
		Expect(scan.Status.Result).To(Equal(compv1alpha1.ResultError))
		Expect(scan.Status.CurrentIndex).To(BeNumerically("<=", 1))
	})

	It("start their next run without the error message of the last one", func() {
		scan := newTestScan(common.GetComplianceOperatorNamespace())
		scan.Status.ErrorMessage = "the last run failed"
		r := newTestReconciler(scan)
		_, err := r.phasePendingHandler(scan, logr.Discard())
		Expect(err).ToNot(HaveOccurred())
		Expect(objectExists(r, scan)).To(BeTrue())
		Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))
		Expect(scan.Status.ErrorMessage).To(BeEmpty())
	})
})
