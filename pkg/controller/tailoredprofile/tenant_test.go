package tailoredprofile

import (
	"context"

	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	cmpv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics/metricsfakes"
)

var _ = Describe("TailoredProfiles of tenant namespaces", func() {
	const (
		tenantNs      = "team-a"
		keepaliveID   = "xccdf_org.ssgproject.content_value_var_sshd_set_keepalive"
		tenantOnlyVar = "ocp4-var-tenant-only"
	)
	opNs := common.GetComplianceOperatorNamespace()

	var r *ReconcileTailoredProfile

	BeforeEach(func() {
		common.ResetTenantNamespacePolicy()
		// OLM role aggregation is on.
		common.SetBuiltinRolesWriteAccess(true, nil)
	})
	AfterEach(common.ResetTenantNamespacePolicy)

	selections := func(values ...string) []cmpv1alpha1.ValueSelection {
		var s []cmpv1alpha1.ValueSelection
		for _, v := range values {
			s = append(s, cmpv1alpha1.ValueSelection{Description: v, Value: v})
		}
		return s
	}

	// contentOf returns a ProfileBundle of namespace ns with a rule and the
	// given variables, owned by the bundle.
	contentOf := func(s *runtime.Scheme, ns string, variables ...*cmpv1alpha1.Variable) []client.Object {
		pb := &cmpv1alpha1.ProfileBundle{ObjectMeta: metav1.ObjectMeta{Name: "ocp4", Namespace: ns}}
		rule := &cmpv1alpha1.Rule{
			ObjectMeta:  metav1.ObjectMeta{Name: "ocp4-rule", Namespace: ns},
			RulePayload: cmpv1alpha1.RulePayload{ID: "xccdf_org.ssgproject.content_rule_rule", CheckType: cmpv1alpha1.CheckTypeNode},
		}
		Expect(controllerutil.SetControllerReference(pb, rule, s)).To(Succeed())
		objs := []client.Object{pb, rule}
		for _, v := range variables {
			v.Namespace = ns
			Expect(controllerutil.SetControllerReference(pb, v, s)).To(Succeed())
			objs = append(objs, v)
		}
		return objs
	}

	variable := func(name, id string, varType cmpv1alpha1.VariableType, value string, sel []cmpv1alpha1.ValueSelection) *cmpv1alpha1.Variable {
		return &cmpv1alpha1.Variable{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			VariablePayload: cmpv1alpha1.VariablePayload{
				ID: id, Type: varType, Value: value, Selections: sel,
			},
		}
	}

	tailoredProfile := func(ns string, values ...cmpv1alpha1.VariableValueSpec) *cmpv1alpha1.TailoredProfile {
		return &cmpv1alpha1.TailoredProfile{
			ObjectMeta: metav1.ObjectMeta{Name: "custom", Namespace: ns},
			Spec: cmpv1alpha1.TailoredProfileSpec{
				Title:       "Custom",
				Description: "Custom",
				EnableRules: []cmpv1alpha1.RuleReferenceSpec{{Name: "ocp4-rule", Rationale: "Needed"}},
				SetValues:   values,
			},
		}
	}

	set := func(name, value string) cmpv1alpha1.VariableValueSpec {
		return cmpv1alpha1.VariableValueSpec{Name: name, Value: value, Rationale: "Needed"}
	}

	// setUp creates the content of the operator namespace and of the tenant
	// namespace, where the users of the namespace edited the copy of the
	// keepalive variable, plus extra objects.
	setUp := func(extra ...client.Object) {
		s := runtime.NewScheme()
		Expect(clientgoscheme.AddToScheme(s)).To(Succeed())
		Expect(apis.AddToScheme(s)).To(Succeed())
		objs := contentOf(s, opNs,
			variable("ocp4-var-sshd-set-keepalive", keepaliveID, cmpv1alpha1.VarTypeNumber, "0", selections("1", "2", "3")),
			variable("ocp4-var-free", "xccdf_org.ssgproject.content_value_var_free", cmpv1alpha1.VarTypeNumber, "10", nil))
		objs = append(objs, contentOf(s, tenantNs,
			variable("ocp4-var-sshd-set-keepalive", "xccdf_org.ssgproject.content_value_var_other", cmpv1alpha1.VarTypeString, "0",
				selections("1", "2", "3", "999", "anything")),
			variable("ocp4-var-free", "xccdf_org.ssgproject.content_value_var_free", cmpv1alpha1.VarTypeString, "10", nil),
			variable(tenantOnlyVar, "xccdf_org.ssgproject.content_value_var_tenant_only", cmpv1alpha1.VarTypeString, "x", nil))...)
		objs = append(objs, extra...)
		c := fake.NewClientBuilder().WithScheme(s).
			WithStatusSubresource(&cmpv1alpha1.TailoredProfile{}).
			WithObjects(objs...).Build()
		mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
		Expect(mockMetrics.Register()).To(Succeed())
		r = &ReconcileTailoredProfile{Client: c, Scheme: s, Metrics: mockMetrics}
	}

	// reconcileTP reconciles the TailoredProfile of namespace ns until it has
	// a state, and returns it with its tailoring, if any.
	reconcileTP := func(ns string) (*cmpv1alpha1.TailoredProfile, string) {
		key := types.NamespacedName{Name: "custom", Namespace: ns}
		tp := &cmpv1alpha1.TailoredProfile{}
		for i := 0; i < 3; i++ {
			_, err := r.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key})
			Expect(err).To(BeNil())
			Expect(r.Client.Get(context.TODO(), key, tp)).To(Succeed())
			if tp.Status.State != "" {
				break
			}
		}
		if tp.Status.State != cmpv1alpha1.TailoredProfileStateReady {
			return tp, ""
		}
		cm := &corev1.ConfigMap{}
		Expect(r.Client.Get(context.TODO(), types.NamespacedName{Name: tp.Status.OutputRef.Name, Namespace: ns}, cm)).To(Succeed())
		return tp, cm.Data[tailoringFile]
	}

	Context("while tenant namespaces are restricted", func() {
		It("accept a value among the selections of the operator namespace's Variable, with its ID", func() {
			setUp(tailoredProfile(tenantNs, set("ocp4-var-sshd-set-keepalive", "2")))
			tp, tailoring := reconcileTP(tenantNs)
			Expect(tp.Status.State).To(Equal(cmpv1alpha1.TailoredProfileStateReady), tp.Status.ErrorMessage)
			Expect(tailoring).To(ContainSubstring(`idref="` + keepaliveID + `">2<`))
			Expect(tailoring).ToNot(ContainSubstring("var_other"))
		})

		It("accept the default value of the operator namespace's Variable", func() {
			setUp(tailoredProfile(tenantNs, set("ocp4-var-sshd-set-keepalive", "0")))
			tp, _ := reconcileTP(tenantNs)
			Expect(tp.Status.State).To(Equal(cmpv1alpha1.TailoredProfileStateReady), tp.Status.ErrorMessage)
		})

		It("refuse a value that only the namespace's own copy of the Variable offers", func() {
			setUp(tailoredProfile(tenantNs, set("ocp4-var-sshd-set-keepalive", "999")))
			tp, _ := reconcileTP(tenantNs)
			Expect(tp.Status.State).To(Equal(cmpv1alpha1.TailoredProfileStateError))
			Expect(tp.Status.ErrorMessage).To(And(
				ContainSubstring(`setValues can't set variable ocp4-var-sshd-set-keepalive to "999"`),
				ContainSubstring(`while tenant namespaces are restricted, the value must be one of the values of Variable `+
					opNs+`/ocp4-var-sshd-set-keepalive: "0", "1", "2", "3"`),
				ContainSubstring("Tenant namespaces are restricted because the built-in edit/admin roles can write Compliance Operator resources."),
				ContainSubstring("turn off OLM role aggregation, or set TENANT_NAMESPACE_POLICY=unrestricted")))
		})

		It("check the type of a value against the operator namespace's Variable", func() {
			setUp(tailoredProfile(tenantNs, set("ocp4-var-free", "not-a-number")))
			tp, _ := reconcileTP(tenantNs)
			Expect(tp.Status.State).To(Equal(cmpv1alpha1.TailoredProfileStateError))
			Expect(tp.Status.ErrorMessage).To(ContainSubstring("setting variable"))
		})

		It("accept any value of the right type for a Variable without selections", func() {
			setUp(tailoredProfile(tenantNs, set("ocp4-var-free", "42")))
			tp, tailoring := reconcileTP(tenantNs)
			Expect(tp.Status.State).To(Equal(cmpv1alpha1.TailoredProfileStateReady), tp.Status.ErrorMessage)
			Expect(tailoring).To(ContainSubstring(`>42<`))
		})

		It("refuse a variable that the operator namespace doesn't have", func() {
			setUp(tailoredProfile(tenantNs, set(tenantOnlyVar, "y")))
			tp, _ := reconcileTP(tenantNs)
			Expect(tp.Status.State).To(Equal(cmpv1alpha1.TailoredProfileStateError))
			Expect(tp.Status.ErrorMessage).To(ContainSubstring(
				"setValues can't set variable " + tenantOnlyVar + ": while tenant namespaces are restricted, " +
					"their TailoredProfiles can only set the variables that namespace " + opNs + " also has"))
		})

		It("say when they are restricted by TENANT_NAMESPACE_POLICY", func() {
			common.SetTenantNamespacePolicy("restricted")
			common.SetBuiltinRolesWriteAccess(false, nil)
			setUp(tailoredProfile(tenantNs, set("ocp4-var-sshd-set-keepalive", "999")))
			tp, _ := reconcileTP(tenantNs)
			Expect(tp.Status.State).To(Equal(cmpv1alpha1.TailoredProfileStateError))
			Expect(tp.Status.ErrorMessage).To(And(
				ContainSubstring("Tenant namespaces are restricted because TENANT_NAMESPACE_POLICY=restricted."),
				ContainSubstring("set TENANT_NAMESPACE_POLICY to auto or unrestricted")))
		})
	})

	It("use the namespace's own Variables once role aggregation is off", func() {
		setUp(tailoredProfile(tenantNs, set("ocp4-var-sshd-set-keepalive", "999")))
		tp, _ := reconcileTP(tenantNs)
		Expect(tp.Status.State).To(Equal(cmpv1alpha1.TailoredProfileStateError))

		common.SetBuiltinRolesWriteAccess(false, nil)
		tp, tailoring := reconcileTP(tenantNs)
		Expect(tp.Status.State).To(Equal(cmpv1alpha1.TailoredProfileStateReady), tp.Status.ErrorMessage)
		Expect(tailoring).To(ContainSubstring(`idref="xccdf_org.ssgproject.content_value_var_other">999<`))
	})

	It("use the namespace's own Variables when unrestricted", func() {
		common.SetTenantNamespacePolicy("unrestricted")
		setUp(tailoredProfile(tenantNs, set("ocp4-var-sshd-set-keepalive", "999")))
		tp, tailoring := reconcileTP(tenantNs)
		Expect(tp.Status.State).To(Equal(cmpv1alpha1.TailoredProfileStateReady), tp.Status.ErrorMessage)
		Expect(tailoring).To(ContainSubstring(`idref="xccdf_org.ssgproject.content_value_var_other">999<`))
	})

	It("don't change for the TailoredProfiles of the operator namespace", func() {
		common.SetTenantNamespacePolicy("restricted")
		setUp(tailoredProfile(opNs, set("ocp4-var-sshd-set-keepalive", "999")))
		tp, tailoring := reconcileTP(opNs)
		Expect(tp.Status.State).To(Equal(cmpv1alpha1.TailoredProfileStateReady), tp.Status.ErrorMessage)
		Expect(tailoring).To(ContainSubstring(`idref="` + keepaliveID + `">999<`))
	})

	It("of tenant namespaces are all reconciled again when the restriction changes", func() {
		setUp(tailoredProfile(tenantNs), tailoredProfile(opNs))
		mapper := common.TenantObjectsMapper(r.Client, func() client.ObjectList {
			return &cmpv1alpha1.TailoredProfileList{}
		})
		Expect(mapper(context.TODO(), nil)).To(ConsistOf(
			reconcile.Request{NamespacedName: types.NamespacedName{Name: "custom", Namespace: tenantNs}}))
	})
})
