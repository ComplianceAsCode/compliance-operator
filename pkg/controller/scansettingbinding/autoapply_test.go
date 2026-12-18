package scansettingbinding

import (
	"context"

	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/types"
	runtimeclient "sigs.k8s.io/controller-runtime/pkg/client"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

var _ = Describe("Automatic remediation of the bindings of tenant namespaces", func() {
	BeforeEach(func() {
		common.ResetTenantNamespacePolicy()
		// OLM role aggregation is on.
		common.SetBuiltinRolesWriteAccess(true, nil)
	})
	AfterEach(common.ResetTenantNamespacePolicy)

	// fixture returns the objects of a binding in ns whose ScanSetting asks
	// for automatic remediation, with generations as the API server sets them.
	fixture := func(ns string) []runtimeclient.Object {
		objs := tenantFixture(ns, "rhcos4", operatorImage)
		if common.IsTenantNamespace(ns) {
			objs = append(objs, operatorBundle("rhcos4", operatorImage, compv1alpha1.DataStreamValid))
		}
		for _, obj := range objs {
			obj.SetGeneration(1)
			switch o := obj.(type) {
			case *compv1alpha1.ScanSetting:
				o.UID = "setting-uid-1"
				o.AutoApplyRemediations = true
				o.AutoUpdateRemediations = true
			}
		}
		return objs
	}

	getBinding := func(r *ReconcileScanSettingBinding, ns string) *compv1alpha1.ScanSettingBinding {
		ssb := &compv1alpha1.ScanSettingBinding{}
		ExpectWithOffset(1, r.Client.Get(context.TODO(), types.NamespacedName{Name: "e8", Namespace: ns}, ssb)).To(Succeed())
		return ssb
	}

	// suiteAutoApplies reconciles the binding until its suite is up to date,
	// and returns whether the suite applies and updates remediations
	// automatically.
	suiteAutoApplies := func(r *ReconcileScanSettingBinding, ns string) bool {
		for i := 0; i < 3; i++ {
			reconcileBinding(r, ns)
		}
		suite, err := generatedSuite(r, ns)
		ExpectWithOffset(1, err).To(BeNil())
		ExpectWithOffset(1, suite.Spec.AutoApplyRemediations).To(Equal(suite.Spec.AutoUpdateRemediations))
		return suite.Spec.AutoApplyRemediations
	}

	changeSetting := func(r *ReconcileScanSettingBinding, ns string) {
		setting := &compv1alpha1.ScanSetting{}
		Expect(r.Client.Get(context.TODO(), types.NamespacedName{Name: "default", Namespace: ns}, setting)).To(Succeed())
		setting.Schedule = "0 1 * * *"
		setting.Generation++
		Expect(r.Client.Update(context.TODO(), setting)).To(Succeed())
	}

	It("is held back while restricted and until the ScanSetting or binding changes, in both directions", func() {
		r := newTenantReconciler(fixture(tenantNamespace)...)
		Expect(suiteAutoApplies(r, tenantNamespace)).To(BeFalse())
		ssb := getBinding(r, tenantNamespace)
		Expect(ssb.Status.RestrictedAutoApply).To(Equal(&compv1alpha1.RestrictedAutoApply{
			BindingGeneration: 1, ScanSettingUID: "setting-uid-1", ScanSettingGeneration: 1,
		}))
		cond := ssb.Status.Conditions.GetCondition(autoRemediationHeldBackCondition)
		Expect(cond).ToNot(BeNil())
		Expect(string(cond.Reason)).To(Equal("TenantNamespaceRestricted"))
		Expect(cond.Message).To(And(
			ContainSubstring("autoApplyRemediations and autoUpdateRemediations of ScanSetting default are held back"),
			ContainSubstring("Tenant namespaces are restricted because the built-in edit/admin roles can write Compliance Operator resources")))
		Expect(ssb.Status.Phase).To(Equal(compv1alpha1.ScanSettingBindingPhaseReady))

		// OLM role aggregation is turned off: nothing has changed since.
		common.SetBuiltinRolesWriteAccess(false, nil)
		Expect(suiteAutoApplies(r, tenantNamespace)).To(BeFalse())
		ssb = getBinding(r, tenantNamespace)
		Expect(ssb.Status.RestrictedAutoApply).ToNot(BeNil())
		cond = ssb.Status.Conditions.GetCondition(autoRemediationHeldBackCondition)
		Expect(cond).ToNot(BeNil())
		Expect(string(cond.Reason)).To(Equal("ChangedWhileRestricted"))
		Expect(cond.Message).To(And(
			ContainSubstring("Tenant namespaces are no longer restricted, but ScanSetting default and this ScanSettingBinding haven't changed"),
			ContainSubstring("change the ScanSetting or the ScanSettingBinding")))

		// An administrator changes the ScanSetting.
		changeSetting(r, tenantNamespace)
		Expect(suiteAutoApplies(r, tenantNamespace)).To(BeTrue())
		ssb = getBinding(r, tenantNamespace)
		Expect(ssb.Status.RestrictedAutoApply).To(BeNil())
		Expect(ssb.Status.Conditions.GetCondition(autoRemediationHeldBackCondition)).To(BeNil())

		// Restricted again, and lifted again.
		common.SetBuiltinRolesWriteAccess(true, nil)
		Expect(suiteAutoApplies(r, tenantNamespace)).To(BeFalse())
		Expect(getBinding(r, tenantNamespace).Status.RestrictedAutoApply.ScanSettingGeneration).To(Equal(int64(2)))
		common.SetBuiltinRolesWriteAccess(false, nil)
		Expect(suiteAutoApplies(r, tenantNamespace)).To(BeFalse())

		// The binding changes.
		ssb = getBinding(r, tenantNamespace)
		ssb.Generation++
		Expect(r.Client.Update(context.TODO(), ssb)).To(Succeed())
		Expect(suiteAutoApplies(r, tenantNamespace)).To(BeTrue())
	})

	It("is held back after the lift for a ScanSetting re-created with the same generation", func() {
		r := newTenantReconciler(fixture(tenantNamespace)...)
		Expect(suiteAutoApplies(r, tenantNamespace)).To(BeFalse())
		common.SetBuiltinRolesWriteAccess(false, nil)

		setting := &compv1alpha1.ScanSetting{}
		Expect(r.Client.Get(context.TODO(), types.NamespacedName{Name: "default", Namespace: tenantNamespace}, setting)).To(Succeed())
		setting.UID = "setting-uid-2"
		Expect(r.Client.Delete(context.TODO(), setting)).To(Succeed())
		setting.ResourceVersion = ""
		Expect(r.Client.Create(context.TODO(), setting)).To(Succeed())
		Expect(suiteAutoApplies(r, tenantNamespace)).To(BeTrue())
	})

	It("is not held back for a binding that has only existed since the lift", func() {
		common.SetBuiltinRolesWriteAccess(false, nil)
		r := newTenantReconciler(fixture(tenantNamespace)...)
		Expect(suiteAutoApplies(r, tenantNamespace)).To(BeTrue())
		Expect(getBinding(r, tenantNamespace).Status.RestrictedAutoApply).To(BeNil())
	})

	It("is never held back in the operator namespace", func() {
		common.SetTenantNamespacePolicy("restricted")
		r := newTenantReconciler(fixture(common.GetComplianceOperatorNamespace())...)
		Expect(suiteAutoApplies(r, common.GetComplianceOperatorNamespace())).To(BeTrue())
		Expect(getBinding(r, common.GetComplianceOperatorNamespace()).Status.RestrictedAutoApply).To(BeNil())
	})
})
