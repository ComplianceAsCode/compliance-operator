package compliancescan

import (
	"context"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

var _ = Describe("ConfigMaps that earlier scans left", func() {
	const tenantNs = "tenant-ns"
	opNs := common.GetComplianceOperatorNamespace()

	// A result ConfigMap of a scan named testScanName, from scanNs, or from
	// an older operator version if scanNs is empty.
	resultCM := func(name, scanNs string) *corev1.ConfigMap {
		labels := map[string]string{compv1alpha1.ComplianceScanLabel: testScanName, compv1alpha1.ResultLabel: ""}
		if scanNs != "" {
			labels[common.ScanNamespaceLabel] = scanNs
		}
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: opNs, Labels: labels}}
	}

	It("don't reach a new run when they hold results of its namespace or of older versions", func() {
		own, older, other := resultCM("own", opNs), resultCM("older", ""), resultCM("other", tenantNs)
		scan := newTestScan(opNs)
		r := newTestReconciler(scan, own, older, other)
		_, err := r.phasePendingHandler(scan, logr.Discard())
		Expect(err).ToNot(HaveOccurred())
		Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))
		Expect(objectExists(r, own)).To(BeFalse())
		Expect(objectExists(r, older)).To(BeFalse())
		Expect(objectExists(r, other)).To(BeTrue())
	})

	It("stay when a scan of another namespace runs, unless they hold its results", func() {
		own, older, other := resultCM("own", tenantNs), resultCM("older", ""), resultCM("other", opNs)
		scan := newTestScan(tenantNs)
		r := newTestReconciler(scan, own, older, other)
		_, err := r.phasePendingHandler(scan, logr.Discard())
		Expect(err).ToNot(HaveOccurred())
		Expect(objectExists(r, own)).To(BeFalse())
		Expect(objectExists(r, older)).To(BeTrue())
		Expect(objectExists(r, other)).To(BeTrue())
	})

	It("get the environment of the new run", func() {
		scan := newTestScan(opNs)
		stale := defaultOpenScapEnvCm(envCmForScan(scan), scan)
		stale.Data[OpenScapProfileEnvName] = "xccdf_org.ssgproject.content_profile_other"
		stale.Data[OpenScapTailoringDirEnvName] = OpenScapTailoringDir
		r := newTestReconciler(scan, stale)
		Expect(createConfigMaps(r, scriptCmForScan(scan), envCmForScan(scan), envCmForPlatformScan(scan), scan)).To(Succeed())
		found := &corev1.ConfigMap{}
		Expect(r.Client.Get(context.TODO(), types.NamespacedName{Name: stale.Name, Namespace: opNs}, found)).To(Succeed())
		Expect(found.Data).To(Equal(defaultOpenScapEnvCm(envCmForScan(scan), scan).Data))
	})
})
