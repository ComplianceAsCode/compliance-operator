package manager

import (
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	"github.com/spf13/cobra"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

var _ = Describe("The result ConfigMaps of a scan", func() {
	opNs := common.GetComplianceOperatorNamespace()

	resultCM := func(name, scanName, scanNs string) *corev1.ConfigMap {
		labels := map[string]string{
			compv1alpha1.ComplianceScanLabel: scanName,
			compv1alpha1.ResultLabel:         "",
		}
		if scanNs != "" {
			labels[compv1alpha1.ComplianceScanNamespaceLabel] = scanNs
		}
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: opNs, Labels: labels}}
	}

	names := func(cms []corev1.ConfigMap) []string {
		var n []string
		for _, cm := range cms {
			n = append(n, cm.Name)
		}
		return n
	}

	It("leave out the results of the scans of the same name in other namespaces", func() {
		scheme := getScheme()
		client := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
			resultCM("tenant-result", "cis", "team-a"),
			resultCM("operator-result", "cis", opNs),
			resultCM("unlabeled-result", "cis", ""),
			resultCM("other-scan-result", "other", "team-a"),
		).Build()
		crClient := &aggregatorCrClientFake{scheme: scheme, client: client}

		cms, err := getScanConfigMaps(crClient, "cis", "team-a", opNs)
		Expect(err).To(BeNil())
		Expect(names(cms)).To(ConsistOf("tenant-result"))

		// ConfigMaps written before results carried the namespace of their
		// scan belong to the scan of the operator namespace.
		cms, err = getScanConfigMaps(crClient, "cis", opNs, opNs)
		Expect(err).To(BeNil())
		Expect(names(cms)).To(ConsistOf("operator-result", "unlabeled-result"))

		// Without a scan namespace, as with --all-namespaces-results, the
		// results of every scan of that name are taken.
		cms, err = getScanConfigMaps(crClient, "cis", "", opNs)
		Expect(err).To(BeNil())
		Expect(names(cms)).To(ConsistOf("tenant-result", "operator-result", "unlabeled-result"))
	})

	It("are taken from every namespace when the aggregator is told to", func() {
		cmd := &cobra.Command{}
		defineAggregatorFlags(cmd)
		Expect(cmd.Flags().Parse([]string{"--content=c", "--scan=cis", "--namespace=team-a"})).To(Succeed())
		Expect(parseAggregatorConfig(cmd).AllNamespacesResults).To(BeFalse())

		cmd = &cobra.Command{}
		defineAggregatorFlags(cmd)
		Expect(cmd.Flags().Parse([]string{"--content=c", "--scan=cis", "--namespace=team-a", "--all-namespaces-results"})).To(Succeed())
		Expect(parseAggregatorConfig(cmd).AllNamespacesResults).To(BeTrue())
	})
})
