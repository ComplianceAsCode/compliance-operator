package utils_test

import (
	"strings"

	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
)

var _ = Describe("Result ConfigMaps", func() {
	opNs := common.GetComplianceOperatorNamespace()
	scan := &compv1alpha1.ComplianceScan{ObjectMeta: metav1.ObjectMeta{Name: "cis", Namespace: "team-a"}}

	It("carry the name and the namespace of their scan", func() {
		cm := utils.GetResultConfigMap(scan, "cis-node-pod", "results", "node", strings.NewReader("<xml/>"), false, "0", "")
		Expect(cm.Namespace).To(Equal(opNs))
		Expect(cm.Labels).To(HaveKeyWithValue(compv1alpha1.ComplianceScanLabel, "cis"))
		Expect(cm.Labels).To(HaveKeyWithValue(compv1alpha1.ComplianceScanNamespaceLabel, "team-a"))
		Expect(utils.IsResultConfigMapOf(cm, "team-a")).To(BeTrue())
		Expect(utils.IsResultConfigMapOf(cm, opNs)).To(BeFalse())
	})

	It("written before they carried the namespace of their scan belong to the scan of the operator namespace", func() {
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
			Name:      "cis-node-pod",
			Namespace: opNs,
			Labels:    map[string]string{compv1alpha1.ComplianceScanLabel: "cis"},
		}}
		Expect(utils.ResultConfigMapOwnerNamespace(cm)).To(Equal(opNs))
		Expect(utils.IsResultConfigMapOf(cm, opNs)).To(BeTrue())
		Expect(utils.IsResultConfigMapOf(cm, "team-a")).To(BeFalse())
	})
})
