package common_test

import (
	"context"
	"errors"
	"time"

	. "github.com/onsi/ginkgo"
	"github.com/onsi/ginkgo/extensions/table"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

// aggregatedEditRule is what OLM role aggregation adds to the built-in edit
// and admin roles for a CRD.
var aggregatedEditRule = rbacv1.PolicyRule{
	APIGroups: []string{"compliance.openshift.io"},
	Resources: []string{"complianceremediations"},
	Verbs:     []string{"create", "delete", "get", "list", "patch", "update", "watch"},
}

var readOnlyRule = rbacv1.PolicyRule{
	APIGroups: []string{"compliance.openshift.io"},
	Resources: []string{"complianceremediations", "compliancescans"},
	Verbs:     []string{"get", "list", "watch"},
}

func builtinRole(name string, rules ...rbacv1.PolicyRule) *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: rules}
}

func roleClient(objs ...client.Object) client.WithWatch {
	s := runtime.NewScheme()
	Expect(clientgoscheme.AddToScheme(s)).To(Succeed())
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
}

var _ = Describe("The tenant namespace policy", func() {
	tenantNs := "team-a"
	opNs := common.GetComplianceOperatorNamespace()

	BeforeEach(common.ResetTenantNamespacePolicy)
	AfterEach(common.ResetTenantNamespacePolicy)

	table.DescribeTable("is read from the environment variable",
		func(value string, want common.TenantNamespacePolicy, known bool) {
			got, ok := common.ParseTenantNamespacePolicy(value)
			Expect(got).To(Equal(want))
			Expect(ok).To(Equal(known))

			Expect(common.SetTenantNamespacePolicy(value)).To(Equal(want))
			Expect(common.TenantNamespacesUnrestricted()).To(Equal(want == common.TenantNamespacePolicyUnrestricted))
		},
		table.Entry("unset", "", common.TenantNamespacePolicyAuto, true),
		table.Entry("auto", "auto", common.TenantNamespacePolicyAuto, true),
		table.Entry("restricted", "restricted", common.TenantNamespacePolicyRestricted, true),
		table.Entry("unrestricted", "unrestricted", common.TenantNamespacePolicyUnrestricted, true),
		table.Entry("unknown value", "off", common.TenantNamespacePolicyRestricted, false),
		table.Entry("other case", "Unrestricted", common.TenantNamespacePolicyRestricted, false),
	)

	Context("in auto mode", func() {
		It("restricts tenant namespaces until the built-in roles are checked", func() {
			restricted, reason := common.TenantNamespacesRestricted()
			Expect(restricted).To(BeTrue())
			Expect(reason).To(ContainSubstring("were not checked yet"))
		})

		It("restricts tenant namespaces while the built-in roles can write Compliance Operator resources", func() {
			common.SetBuiltinRolesWriteAccess(true, nil)
			Expect(common.IsRestrictedTenantNamespace(tenantNs)).To(BeTrue())
			Expect(common.TenantRestrictionNote()).To(And(
				ContainSubstring("Tenant namespaces are restricted because the built-in edit/admin roles can write Compliance Operator resources."),
				ContainSubstring("turn off OLM role aggregation"),
				ContainSubstring("TENANT_NAMESPACE_POLICY=unrestricted")))
		})

		It("restricts tenant namespaces when the built-in roles can't be read", func() {
			common.SetBuiltinRolesWriteAccess(false, errors.New("forbidden"))
			Expect(common.IsRestrictedTenantNamespace(tenantNs)).To(BeTrue())
			Expect(common.TenantRestrictionNote()).To(ContainSubstring("couldn't be read (forbidden)"))
		})

		It("doesn't restrict tenant namespaces when the built-in roles can't write Compliance Operator resources", func() {
			common.SetBuiltinRolesWriteAccess(false, nil)
			Expect(common.IsRestrictedTenantNamespace(tenantNs)).To(BeFalse())
			Expect(common.TenantRestrictionNote()).To(BeEmpty())
		})

		It("has tenant namespaces use the content of the operator namespace only while they are restricted", func() {
			common.SetBuiltinRolesWriteAccess(true, nil)
			Expect(common.UsesOperatorNamespaceContent(tenantNs)).To(BeTrue())
			common.SetBuiltinRolesWriteAccess(false, nil)
			Expect(common.UsesOperatorNamespaceContent(tenantNs)).To(BeFalse())
			common.SetBuiltinRolesWriteAccess(true, nil)
			Expect(common.UsesOperatorNamespaceContent(tenantNs)).To(BeTrue())
		})
	})

	It("always restricts tenant namespaces when restricted", func() {
		Expect(common.SetTenantNamespacePolicy("restricted")).To(Equal(common.TenantNamespacePolicyRestricted))
		common.SetBuiltinRolesWriteAccess(false, nil)
		Expect(common.IsRestrictedTenantNamespace(tenantNs)).To(BeTrue())
		Expect(common.UsesOperatorNamespaceContent(tenantNs)).To(BeTrue())
		Expect(common.TenantRestrictionNote()).To(And(
			ContainSubstring("because TENANT_NAMESPACE_POLICY=restricted."),
			ContainSubstring("set TENANT_NAMESPACE_POLICY to auto or unrestricted")))
	})

	It("restricts tenant namespaces for an unknown value", func() {
		Expect(common.SetTenantNamespacePolicy("off")).To(Equal(common.TenantNamespacePolicyRestricted))
		common.SetBuiltinRolesWriteAccess(false, nil)
		Expect(common.IsRestrictedTenantNamespace(tenantNs)).To(BeTrue())
		Expect(common.TenantRestrictionNote()).To(ContainSubstring(`TENANT_NAMESPACE_POLICY="off" is not one of auto, restricted and unrestricted`))
	})

	It("never restricts tenant namespaces when unrestricted, and lets them use their own content", func() {
		common.SetTenantNamespacePolicy("unrestricted")
		common.SetBuiltinRolesWriteAccess(true, nil)
		Expect(common.IsRestrictedTenantNamespace(tenantNs)).To(BeFalse())
		Expect(common.UsesOperatorNamespaceContent(tenantNs)).To(BeFalse())
		Expect(common.TenantRestrictionNote()).To(BeEmpty())
	})

	It("has no tenant namespaces in OwnNamespace and AllNamespaces installs", func() {
		common.SetTenantNamespacePolicy("restricted")
		Expect(common.IsTenantNamespace(tenantNs)).To(BeTrue())
		common.SetTenantNamespacesWatched(false)
		Expect(common.IsTenantNamespace(tenantNs)).To(BeFalse())
		Expect(common.IsRestrictedTenantNamespace(tenantNs)).To(BeFalse())
		Expect(common.UsesOperatorNamespaceContent(tenantNs)).To(BeFalse())
		common.SetTenantNamespacesWatched(true)
		Expect(common.IsRestrictedTenantNamespace(tenantNs)).To(BeTrue())
	})

	table.DescribeTable("never applies to the operator namespace",
		func(value string, writable bool) {
			common.SetTenantNamespacePolicy(value)
			common.SetBuiltinRolesWriteAccess(writable, nil)
			Expect(common.IsRestrictedTenantNamespace(opNs)).To(BeFalse())
			Expect(common.UsesOperatorNamespaceContent(opNs)).To(BeFalse())
		},
		table.Entry("auto, roles can write", "auto", true),
		table.Entry("restricted", "restricted", false),
		table.Entry("unknown value", "off", false),
		table.Entry("unrestricted", "unrestricted", true),
	)

	It("tells how to use other content, and why tenant namespaces are restricted", func() {
		common.SetBuiltinRolesWriteAccess(true, nil)
		Expect(common.OperatorNamespaceContentNote("acme")).To(And(
			ContainSubstring("a cluster administrator creates ProfileBundle acme with that content in namespace "+opNs+
				"; the scans of tenant namespaces then use it."),
			ContainSubstring("Tenant namespaces are restricted because the built-in edit/admin roles can write Compliance Operator resources."),
			ContainSubstring("turn off OLM role aggregation")))
	})

	table.DescribeTable("tells whether an object is as it was while tenant namespaces were restricted",
		func(restrictedGeneration, generation int64, want bool) {
			Expect(common.ChangedWhileRestricted(restrictedGeneration, generation)).To(Equal(want))
		},
		table.Entry("nothing recorded", int64(0), int64(1), false),
		table.Entry("unchanged since", int64(2), int64(2), true),
		table.Entry("changed since", int64(2), int64(3), false),
		table.Entry("re-created since", int64(2), int64(1), false),
	)

	It("tells what to do about an object changed while tenant namespaces were restricted", func() {
		Expect(common.ChangedWhileRestrictedNote("change it")).To(And(
			ContainSubstring("wrote while those were restricted doesn't take effect when the restriction lifts"),
			HaveSuffix("To use it, change it.")))
	})

	table.DescribeTable("records what tenant namespaces had while restricted only while it is sure they are",
		func(value string, checked, writable bool, readErr error, want bool) {
			common.SetTenantNamespacePolicy(value)
			if checked {
				common.SetBuiltinRolesWriteAccess(writable, readErr)
			}
			Expect(common.RecordWhileRestricted()).To(Equal(want))
		},
		table.Entry("auto, roles can write", "auto", true, true, nil, true),
		table.Entry("auto, roles can't write", "auto", true, false, nil, false),
		table.Entry("auto, roles not checked yet", "auto", false, false, nil, false),
		table.Entry("auto, roles couldn't be read", "auto", true, false, errors.New("forbidden"), false),
		table.Entry("restricted", "restricted", true, false, nil, true),
		table.Entry("unknown value", "off", true, false, nil, false),
		table.Entry("unrestricted", "unrestricted", true, true, nil, false),
	)

	It("maps a change to the objects of tenant namespaces", func() {
		c := roleClient(
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: tenantNs}},
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: opNs}},
		)
		mapper := common.TenantObjectsMapper(c, func() client.ObjectList { return &corev1.ConfigMapList{} })
		Expect(mapper(context.TODO(), nil)).To(ConsistOf(
			reconcile.Request{NamespacedName: types.NamespacedName{Name: "a", Namespace: tenantNs}}))
	})
})

var _ = Describe("Checking the built-in roles", func() {
	BeforeEach(common.ResetTenantNamespacePolicy)
	AfterEach(common.ResetTenantNamespacePolicy)

	table.DescribeTable("finds write access to Compliance Operator resources",
		func(rule rbacv1.PolicyRule, writable bool) {
			Expect(common.RulesGrantComplianceWrite([]rbacv1.PolicyRule{rule})).To(Equal(writable))
		},
		table.Entry("aggregated edit rule", aggregatedEditRule, true),
		table.Entry("read-only rule", readOnlyRule, false),
		table.Entry("patch on status", rbacv1.PolicyRule{
			APIGroups: []string{"compliance.openshift.io"}, Resources: []string{"compliancescans/status"}, Verbs: []string{"patch"},
		}, true),
		table.Entry("deletecollection", rbacv1.PolicyRule{
			APIGroups: []string{"compliance.openshift.io"}, Resources: []string{"compliancescans"}, Verbs: []string{"deletecollection"},
		}, true),
		table.Entry("any verb", rbacv1.PolicyRule{
			APIGroups: []string{"compliance.openshift.io"}, Resources: []string{"*"}, Verbs: []string{"*"},
		}, true),
		table.Entry("any API group", rbacv1.PolicyRule{
			APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"update"},
		}, true),
		table.Entry("another API group", rbacv1.PolicyRule{
			APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Verbs: []string{"create"},
		}, false),
		table.Entry("non-resource URLs", rbacv1.PolicyRule{
			NonResourceURLs: []string{"/healthz"}, Verbs: []string{"*"},
		}, false),
	)

	It("finds write access in either role", func() {
		writable, err := common.BuiltinRolesGrantComplianceWrite(context.TODO(),
			roleClient(builtinRole("edit", readOnlyRule), builtinRole("admin", readOnlyRule)))
		Expect(err).To(BeNil())
		Expect(writable).To(BeFalse())

		writable, err = common.BuiltinRolesGrantComplianceWrite(context.TODO(),
			roleClient(builtinRole("edit", readOnlyRule), builtinRole("admin", readOnlyRule, aggregatedEditRule)))
		Expect(err).To(BeNil())
		Expect(writable).To(BeTrue())
	})

	It("restricts tenant namespaces when a role is missing", func() {
		common.CheckBuiltinRoles(context.TODO(), roleClient(builtinRole("edit", readOnlyRule)))
		restricted, reason := common.TenantNamespacesRestricted()
		Expect(restricted).To(BeTrue())
		Expect(reason).To(ContainSubstring("reading ClusterRole admin"))
	})

	It("restricts tenant namespaces when the roles can't be read", func() {
		c := interceptor.NewClient(roleClient(builtinRole("edit", readOnlyRule), builtinRole("admin", readOnlyRule)), interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return kerrors.NewForbidden(rbacv1.Resource("clusterroles"), "edit", errors.New("no"))
			},
		})
		common.CheckBuiltinRoles(context.TODO(), c)
		Expect(common.IsRestrictedTenantNamespace("team-a")).To(BeTrue())
	})

	It("follows the roles while it runs", func() {
		c := roleClient(builtinRole("edit", aggregatedEditRule), builtinRole("admin", aggregatedEditRule))
		ctx, cancel := context.WithCancel(context.TODO())
		done := make(chan struct{})
		checker := &common.BuiltinRoleChecker{Reader: c, Interval: 20 * time.Millisecond}
		Expect(checker.NeedLeaderElection()).To(BeFalse())
		go func() {
			defer close(done)
			Expect(checker.Start(ctx)).To(Succeed())
		}()
		defer func() {
			cancel()
			Eventually(done).Should(BeClosed())
		}()

		Eventually(func() string {
			_, reason := common.TenantNamespacesRestricted()
			return reason
		}).Should(ContainSubstring("can write Compliance Operator resources"))

		// Role aggregation is turned off.
		for _, name := range []string{"edit", "admin"} {
			role := &rbacv1.ClusterRole{}
			Expect(c.Get(context.TODO(), types.NamespacedName{Name: name}, role)).To(Succeed())
			role.Rules = []rbacv1.PolicyRule{readOnlyRule}
			Expect(c.Update(context.TODO(), role)).To(Succeed())
		}
		Eventually(func() bool { return common.IsRestrictedTenantNamespace("team-a") }).Should(BeFalse())
	})
})
