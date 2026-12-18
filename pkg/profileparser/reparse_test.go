package profileparser

import (
	"context"

	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	runtimeclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	compapis "github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	cmpv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
)

var _ = Describe("Parsing a bundle again", func() {
	const (
		ns         = "reparse-namespace"
		bundleName = "reparse"
		ruleName   = "reparse-chronyd-or-ntpd-set-maxpoll"
	)

	var (
		c  runtimeclient.Client
		pi *parserInput
	)

	get := func(name string, obj runtimeclient.Object) {
		ExpectWithOffset(1, c.Get(context.TODO(), types.NamespacedName{Name: name, Namespace: ns}, obj)).To(Succeed())
	}

	isBundleController := func(obj metav1.Object) bool {
		ref := metav1.GetControllerOf(obj)
		return ref != nil && ref.Kind == "ProfileBundle" && ref.Name == bundleName
	}

	BeforeEach(func() {
		s := k8sruntime.NewScheme()
		Expect(compapis.AddToScheme(s)).To(Succeed())
		c = fake.NewClientBuilder().WithScheme(s).Build()
		pi = newParserInput(bundleName, ns, "registry.example.com/content:v1", "../../tests/data/ssg-ocp4-ds-new.xml", c, s)
		Expect(ParseBundle(pi.contentDom, pi.pb, pi.pcfg)).To(Succeed())
	})

	It("writes the objects of the bundle again from its content, with their labels and owner", func() {
		rule := &cmpv1alpha1.Rule{}
		get(ruleName, rule)
		parsedRule := rule.RulePayload.DeepCopy()
		// The users of the namespace change the payload, remove the label of
		// the bundle and add a label of their own.
		rule.Description = "changed"
		rule.CheckType = cmpv1alpha1.CheckTypePlatform
		delete(rule.Labels, cmpv1alpha1.ProfileBundleOwnerLabel)
		rule.Labels["business-unit"] = "payments"
		Expect(c.Update(context.TODO(), rule)).To(Succeed())

		profiles := &cmpv1alpha1.ProfileList{}
		Expect(c.List(context.TODO(), profiles, runtimeclient.InNamespace(ns))).To(Succeed())
		Expect(profiles.Items).ToNot(BeEmpty())
		profile := &profiles.Items[0]
		parsedProfile := profile.ProfilePayload.DeepCopy()
		guid := profile.Labels[cmpv1alpha1.ProfileGuidLabel]
		// They change the profile's rules and GUID label, and drop its owner.
		profile.Rules = append(profile.Rules, cmpv1alpha1.NewProfileRule("hand-made-rule"))
		profile.Labels[cmpv1alpha1.ProfileGuidLabel] = "another-guid"
		profile.OwnerReferences = nil
		Expect(c.Update(context.TODO(), profile)).To(Succeed())

		variables := &cmpv1alpha1.VariableList{}
		Expect(c.List(context.TODO(), variables, runtimeclient.InNamespace(ns))).To(Succeed())
		Expect(variables.Items).ToNot(BeEmpty())
		variable := &variables.Items[0]
		parsedVariable := variable.VariablePayload.DeepCopy()
		// They change the variable's value and point its label to another
		// bundle.
		variable.Value = "changed"
		variable.Labels[cmpv1alpha1.ProfileBundleOwnerLabel] = "another-bundle"
		Expect(c.Update(context.TODO(), variable)).To(Succeed())

		Expect(ParseBundle(pi.contentDom, pi.pb, pi.pcfg)).To(Succeed())

		get(ruleName, rule)
		Expect(rule.RulePayload).To(Equal(*parsedRule))
		Expect(rule.Labels).To(HaveKeyWithValue(cmpv1alpha1.ProfileBundleOwnerLabel, bundleName))
		Expect(rule.Labels).To(HaveKeyWithValue("business-unit", "payments"))
		Expect(isBundleController(rule)).To(BeTrue())

		get(profile.Name, profile)
		Expect(profile.ProfilePayload).To(Equal(*parsedProfile))
		Expect(profile.Labels).To(HaveKeyWithValue(cmpv1alpha1.ProfileGuidLabel, guid))
		Expect(isBundleController(profile)).To(BeTrue())

		get(variable.Name, variable)
		Expect(variable.VariablePayload).To(Equal(*parsedVariable))
		Expect(variable.Labels).To(HaveKeyWithValue(cmpv1alpha1.ProfileBundleOwnerLabel, bundleName))
		Expect(isBundleController(variable)).To(BeTrue())
	})

	It("doesn't take over an object of the same name that the bundle doesn't own", func() {
		rule := &cmpv1alpha1.Rule{}
		get(ruleName, rule)
		parsedRule := rule.RulePayload.DeepCopy()
		Expect(c.Delete(context.TODO(), rule)).To(Succeed())
		handMade := &cmpv1alpha1.Rule{
			ObjectMeta:  metav1.ObjectMeta{Name: ruleName, Namespace: ns, Labels: map[string]string{"made-by": "hand"}},
			RulePayload: cmpv1alpha1.RulePayload{ID: "hand-made", Description: "hand-made"},
		}
		Expect(c.Create(context.TODO(), handMade)).To(Succeed())

		Expect(ParseBundle(pi.contentDom, pi.pb, pi.pcfg)).To(Succeed())

		get(ruleName, rule)
		// The payload is written from the content, as before.
		Expect(rule.RulePayload).To(Equal(*parsedRule))
		Expect(rule.Labels).ToNot(HaveKey(cmpv1alpha1.ProfileBundleOwnerLabel))
		Expect(rule.OwnerReferences).To(BeEmpty())
	})
})
