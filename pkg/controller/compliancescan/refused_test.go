package compliancescan

import (
	"context"
	"os"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var _ = Describe("A refused scan", func() {
	BeforeEach(func() {
		Expect(os.Setenv(common.AuthorizedNamespacesEnv, "")).To(Succeed())
	})

	AfterEach(func() {
		Expect(os.Unsetenv(common.AuthorizedNamespacesEnv)).To(Succeed())
	})

	It("loses its scanner and aggregator pods, not those of the same-named scan of the operator namespace", func() {
		// Started before the upgrade, with content the operator namespace doesn't define.
		scan := newTestScan("tenant-ns")
		scan.Status.Phase = compv1alpha1.PhaseRunning
		opScan := newTestScan(common.GetComplianceOperatorNamespace())
		r := newTestReconciler(scan)
		scanner := newScanPodForNode(scan, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}}, logr.Discard())
		platform := r.newPlatformScanPod(scan, logr.Discard())
		aggregator := r.newAggregatorPod(scan, logr.Discard())
		opScanner := newScanPodForNode(opScan, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-2"}}, logr.Discard())
		for _, pod := range []*corev1.Pod{scanner, platform, aggregator, opScanner} {
			Expect(r.Client.Create(context.TODO(), pod)).To(Succeed())
		}

		cont, err := r.validate(scan, logr.Discard())
		Expect(err).ToNot(HaveOccurred())
		Expect(cont).To(BeFalse())
		Expect(objectExists(r, scanner)).To(BeFalse())
		Expect(objectExists(r, platform)).To(BeFalse())
		Expect(objectExists(r, aggregator)).To(BeFalse())
		Expect(objectExists(r, opScanner)).To(BeTrue())
	})
})
