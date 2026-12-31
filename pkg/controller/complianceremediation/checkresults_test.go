package complianceremediation

import (
	"context"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

var _ = Describe("Remediation dependencies on checks", func() {
	It("only count the checks of the remediation's namespace", func() {
		const checkID = "xccdf_org.ssgproject.content_rule_dependency"
		opNs := common.GetComplianceOperatorNamespace()
		check := &compv1alpha1.ComplianceCheckResult{
			ObjectMeta: metav1.ObjectMeta{Name: "dependency", Namespace: "tenant-ns"},
			ID:         checkID,
			Status:     compv1alpha1.CheckResultPass,
		}
		rem := &compv1alpha1.ComplianceRemediation{ObjectMeta: metav1.ObjectMeta{Name: "my-rem", Namespace: opNs}}
		cscheme := scheme.Scheme
		Expect(apis.AddToScheme(cscheme)).To(Succeed())
		c := fake.NewClientBuilder().
			WithScheme(cscheme).
			WithObjects(check, rem).
			WithIndex(&compv1alpha1.ComplianceCheckResult{}, compv1alpha1.ComplianceRemediationDependencyField,
				func(o client.Object) []string { return []string{o.(*compv1alpha1.ComplianceCheckResult).ID} }).
			Build()
		r := &ReconcileComplianceRemediation{Client: c, Scheme: cscheme, Recorder: record.NewFakeRecorder(10)}

		handled, err := isRemDepHandled(r, rem, checkID, logr.Discard())
		Expect(err).ToNot(HaveOccurred())
		Expect(handled).To(BeFalse())

		By("counting the check of its own namespace")
		own := &compv1alpha1.ComplianceCheckResult{
			ObjectMeta: metav1.ObjectMeta{Name: "dependency", Namespace: opNs},
			ID:         checkID,
			Status:     compv1alpha1.CheckResultPass,
		}
		Expect(c.Create(context.TODO(), own)).To(Succeed())
		handled, err = isRemDepHandled(r, rem, checkID, logr.Discard())
		Expect(err).ToNot(HaveOccurred())
		Expect(handled).To(BeTrue())
	})
})
