package compliancescan

import (
	"context"

	"github.com/go-logr/zapr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	runtimeclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics/metricsfakes"
)

const (
	tenantNs       = "team-a"
	trustedImage   = "registry.example.com/trusted/content:v1"
	untrustedImage = "registry.example.com/custom/content:v1"
	contentFile    = "ssg-ocp4-ds.xml"
)

func newTenantTestReconciler(objs ...runtimeclient.Object) *ReconcileComplianceScan {
	s := runtime.NewScheme()
	Expect(clientgoscheme.AddToScheme(s)).To(Succeed())
	Expect(apis.AddToScheme(s)).To(Succeed())
	c := fake.NewClientBuilder().WithScheme(s).
		WithStatusSubresource(&compv1alpha1.ComplianceScan{}).
		WithObjects(objs...).Build()
	mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
	Expect(mockMetrics.Register()).To(Succeed())
	return &ReconcileComplianceScan{Client: c, Scheme: s, Recorder: record.NewFakeRecorder(100), Metrics: mockMetrics}
}

// newPendingScan returns a scan in namespace ns that is ready for its
// pre-launch checks.
func newPendingScan(ns, name, image string) *compv1alpha1.ComplianceScan {
	trueValue := true
	return &compv1alpha1.ComplianceScan{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: compv1alpha1.ComplianceScanSpec{
			ScanType:     compv1alpha1.ScanTypePlatform,
			ScannerType:  compv1alpha1.ScannerTypeOpenSCAP,
			ContentImage: image,
			Content:      contentFile,
			Profile:      "xccdf_org.ssgproject.content_profile_cis",
			ComplianceScanSettings: compv1alpha1.ComplianceScanSettings{
				RawResultStorage: compv1alpha1.RawResultStorageSettings{
					Enabled:       &trueValue,
					PVAccessModes: defaultAccessMode,
					Size:          compv1alpha1.DefaultRawStorageSize,
				},
			},
		},
		Status: compv1alpha1.ComplianceScanStatus{Phase: compv1alpha1.PhasePending},
	}
}

func newTestBundle(ns, name, image string, status compv1alpha1.DataStreamStatusType) *compv1alpha1.ProfileBundle {
	return &compv1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec:       compv1alpha1.ProfileBundleSpec{ContentImage: image, ContentFile: contentFile},
		Status:     compv1alpha1.ProfileBundleStatus{DataStreamStatus: status},
	}
}

func getScan(r *ReconcileComplianceScan, scan *compv1alpha1.ComplianceScan) *compv1alpha1.ComplianceScan {
	found := &compv1alpha1.ComplianceScan{}
	ExpectWithOffset(1, r.Client.Get(context.TODO(), types.NamespacedName{Name: scan.Name, Namespace: scan.Namespace}, found)).To(Succeed())
	return found
}

var _ = Describe("Content check of scans in tenant namespaces", func() {
	logger := zapr.NewLogger(zap.NewNop())

	BeforeEach(common.ResetTenantNamespacePolicy)
	AfterEach(common.ResetTenantNamespacePolicy)

	It("accepts the content of a VALID ProfileBundle in the operator namespace", func() {
		scan := newPendingScan(tenantNs, "cis", trustedImage)
		r := newTenantTestReconciler(scan,
			newTestBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, compv1alpha1.DataStreamValid))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})

	It("waits for a ProfileBundle in the operator namespace that is being parsed", func() {
		scan := newPendingScan(tenantNs, "cis", trustedImage)
		r := newTenantTestReconciler(scan,
			newTestBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, compv1alpha1.DataStreamPending))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeFalse())
		Expect(getScan(r, scan).Status.ErrorMessage).To(HavePrefix(contentWaitPrefix))
	})

	It("rejects content that only a ProfileBundle of the scan's namespace provides", func() {
		scan := newPendingScan(tenantNs, "cis", untrustedImage)
		r := newTenantTestReconciler(scan,
			newTestBundle(tenantNs, "ocp4", untrustedImage, compv1alpha1.DataStreamValid),
			newTestBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, compv1alpha1.DataStreamValid))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeFalse())
		found := getScan(r, scan)
		Expect(found.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
		Expect(found.Status.Result).To(Equal(compv1alpha1.ResultError))
		Expect(found.Status.ErrorMessage).To(And(
			ContainSubstring("does not match any ProfileBundle that scans in this namespace may use"),
			ContainSubstring("While tenant namespaces are restricted, their scans run only the content of the ProfileBundles in namespace "+
				common.GetComplianceOperatorNamespace()),
			ContainSubstring("a cluster administrator creates a ProfileBundle with that content in namespace "+common.GetComplianceOperatorNamespace()),
			ContainSubstring("Tenant namespaces are restricted because the built-in edit and admin ClusterRoles were not checked yet")))
	})

	It("accepts content that a ProfileBundle of the scan's namespace provides once role aggregation is off", func() {
		common.SetBuiltinRolesWriteAccess(false, nil)
		scan := newPendingScan(tenantNs, "cis", untrustedImage)
		r := newTenantTestReconciler(scan, newTestBundle(tenantNs, "ocp4", untrustedImage, compv1alpha1.DataStreamValid))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})

	It("rejects content that only the operator namespace provides once role aggregation is off", func() {
		common.SetBuiltinRolesWriteAccess(false, nil)
		scan := newPendingScan(tenantNs, "cis", trustedImage)
		r := newTenantTestReconciler(scan,
			newTestBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, compv1alpha1.DataStreamValid))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeFalse())
		Expect(getScan(r, scan).Status.ErrorMessage).To(ContainSubstring("create a ProfileBundle for this content"))
	})

	It("looks up the Profile of the scan with the bundle it runs, in the operator namespace", func() {
		scan := newPendingScan(tenantNs, "cis", trustedImage)
		deprecated := &compv1alpha1.Profile{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "ocp4-cis",
				Namespace:   common.GetComplianceOperatorNamespace(),
				Annotations: map[string]string{compv1alpha1.ProfileStatusAnnotation: "deprecated"},
			},
			ProfilePayload: compv1alpha1.ProfilePayload{ID: scan.Spec.Profile},
		}
		r := newTenantTestReconciler(scan, deprecated,
			newTestBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, compv1alpha1.DataStreamValid))
		_, err := r.phasePendingHandler(scan, logger)
		Expect(err).To(BeNil())
		found := getScan(r, scan)
		Expect(found.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))
		Expect(r.Recorder.(*record.FakeRecorder).Events).To(Receive(ContainSubstring("DeprecatedProfile")))
	})

	It("accepts the content of the scan's namespace when unrestricted", func() {
		common.SetTenantNamespacePolicy("unrestricted")
		scan := newPendingScan(tenantNs, "cis", untrustedImage)
		r := newTenantTestReconciler(scan, newTestBundle(tenantNs, "ocp4", untrustedImage, compv1alpha1.DataStreamValid))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})
})

var _ = Describe("Content check of scans in the operator namespace", func() {
	logger := zapr.NewLogger(zap.NewNop())

	AfterEach(common.ResetTenantNamespacePolicy)

	It("accepts the content of a ProfileBundle in the operator namespace, whatever the policy", func() {
		common.SetTenantNamespacePolicy("restricted")
		scan := newPendingScan(common.GetComplianceOperatorNamespace(), "cis", untrustedImage)
		r := newTenantTestReconciler(scan,
			newTestBundle(common.GetComplianceOperatorNamespace(), "custom", untrustedImage, compv1alpha1.DataStreamValid))
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})
})

var _ = Describe("CEL scans", func() {
	logger := zapr.NewLogger(zap.NewNop())

	BeforeEach(func() {
		common.ResetTenantNamespacePolicy()
		// OLM role aggregation is on.
		common.SetBuiltinRolesWriteAccess(true, nil)
	})
	AfterEach(common.ResetTenantNamespacePolicy)

	newCELScan := func(ns string, scannerType compv1alpha1.ScannerType) *compv1alpha1.ComplianceScan {
		scan := newPendingScan(ns, "cel", "")
		scan.Spec.ScannerType = scannerType
		scan.Spec.Content = ""
		scan.Spec.Profile = "cel-profile"
		return scan
	}

	It("are refused in tenant namespaces while they are restricted, before any pod is created", func() {
		scan := newCELScan(tenantNs, compv1alpha1.ScannerTypeCEL)
		r := newTenantTestReconciler(scan)
		_, err := r.Reconcile(context.TODO(), reconcile.Request{NamespacedName: types.NamespacedName{Name: scan.Name, Namespace: scan.Namespace}})
		Expect(err).To(BeNil())

		found := getScan(r, scan)
		Expect(found.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
		Expect(found.Status.Result).To(Equal(compv1alpha1.ResultError))
		Expect(found.Status.ErrorMessage).To(And(
			ContainSubstring("Scans with scannerType CEL don't run in tenant namespaces while they are restricted."),
			ContainSubstring("Tenant namespaces are restricted because the built-in edit/admin roles can write Compliance Operator resources."),
			ContainSubstring("turn off OLM role aggregation, or set TENANT_NAMESPACE_POLICY=unrestricted")))
		pods := &corev1.PodList{}
		Expect(r.Client.List(context.TODO(), pods)).To(Succeed())
		Expect(pods.Items).To(BeEmpty())
	})

	It("are refused whatever the case of the scanner type", func() {
		scan := newCELScan(tenantNs, "cel")
		scan.Spec.ScanType = compv1alpha1.ScanTypeNode
		r := newTenantTestReconciler(scan)
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeFalse())
		Expect(getScan(r, scan).Status.ErrorMessage).To(ContainSubstring("while they are restricted"))
	})

	It("are refused when TENANT_NAMESPACE_POLICY is restricted, and say so", func() {
		common.SetTenantNamespacePolicy("restricted")
		common.SetBuiltinRolesWriteAccess(false, nil)
		scan := newCELScan(tenantNs, compv1alpha1.ScannerTypeCEL)
		r := newTenantTestReconciler(scan)
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeFalse())
		Expect(getScan(r, scan).Status.ErrorMessage).To(ContainSubstring("because TENANT_NAMESPACE_POLICY=restricted"))
	})

	It("run in tenant namespaces once role aggregation is off", func() {
		common.SetBuiltinRolesWriteAccess(false, nil)
		scan := newCELScan(tenantNs, compv1alpha1.ScannerTypeCEL)
		r := newTenantTestReconciler(scan)
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})

	It("run in tenant namespaces when unrestricted", func() {
		common.SetTenantNamespacePolicy("unrestricted")
		scan := newCELScan(tenantNs, compv1alpha1.ScannerTypeCEL)
		r := newTenantTestReconciler(scan)
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})

	It("run in other namespaces of an AllNamespaces install, whatever the policy", func() {
		common.SetTenantNamespacePolicy("restricted")
		common.SetTenantNamespacesWatched(false)
		scan := newCELScan(tenantNs, compv1alpha1.ScannerTypeCEL)
		r := newTenantTestReconciler(scan)
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})

	It("run in the operator namespace, whatever the policy", func() {
		common.SetTenantNamespacePolicy("restricted")
		scan := newCELScan(common.GetComplianceOperatorNamespace(), compv1alpha1.ScannerTypeCEL)
		r := newTenantTestReconciler(scan)
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})

	Context("with CustomRules, once role aggregation is off", func() {
		newCustomRuleScan := func(restrictedGeneration, generation int64) (*compv1alpha1.ComplianceScan, []runtimeclient.Object) {
			scan := newCELScan(tenantNs, compv1alpha1.ScannerTypeCEL)
			scan.Spec.TailoringConfigMap = &compv1alpha1.TailoringConfigMapRef{Name: "cel-profile-tp"}
			tp := &compv1alpha1.TailoredProfile{
				ObjectMeta: metav1.ObjectMeta{Name: "cel-profile", Namespace: tenantNs},
				Spec: compv1alpha1.TailoredProfileSpec{EnableRules: []compv1alpha1.RuleReferenceSpec{
					{Name: "other-rule", Kind: compv1alpha1.CustomRuleKind},
					{Name: "my-rule", Kind: compv1alpha1.CustomRuleKind},
				}},
			}
			trusted := &compv1alpha1.CustomRule{ObjectMeta: metav1.ObjectMeta{Name: "other-rule", Namespace: tenantNs, Generation: 1}}
			rule := &compv1alpha1.CustomRule{
				ObjectMeta: metav1.ObjectMeta{Name: "my-rule", Namespace: tenantNs, Generation: generation},
				Status:     compv1alpha1.CustomRuleStatus{RestrictedGeneration: restrictedGeneration},
			}
			return scan, []runtimeclient.Object{scan, tp, trusted, rule}
		}

		BeforeEach(func() {
			common.SetBuiltinRolesWriteAccess(false, nil)
		})

		It("are refused while a CustomRule hasn't changed since tenant namespaces were restricted", func() {
			scan, objs := newCustomRuleScan(2, 2)
			r := newTenantTestReconciler(objs...)
			cont, err := r.validate(scan, logger)
			Expect(err).To(BeNil())
			Expect(cont).To(BeFalse())
			Expect(getScan(r, scan).Status.ErrorMessage).To(And(
				ContainSubstring("CustomRule "+tenantNs+"/my-rule, which TailoredProfile cel-profile enables, hasn't changed since "+
					"tenant namespaces were restricted"),
				ContainSubstring("change the spec of the CustomRule, or delete and re-create it")))
		})

		It("run once the CustomRule changed", func() {
			scan, objs := newCustomRuleScan(2, 3)
			r := newTenantTestReconciler(objs...)
			cont, err := r.validate(scan, logger)
			Expect(err).To(BeNil())
			Expect(cont).To(BeTrue())
		})
	})

	Context("with Rules, once role aggregation is off", func() {
		// newRule returns a CEL Rule of the tenant namespace, which the parser
		// of the ProfileBundle named bundle wrote, or no bundle if "".
		newRule := func(name, bundle string) *compv1alpha1.Rule {
			rule := &compv1alpha1.Rule{
				ObjectMeta:  metav1.ObjectMeta{Name: name, Namespace: tenantNs},
				RulePayload: compv1alpha1.RulePayload{ID: name, ScannerType: compv1alpha1.ScannerTypeCEL},
			}
			if bundle != "" {
				isController := true
				rule.Labels = map[string]string{compv1alpha1.ProfileBundleOwnerLabel: bundle}
				rule.OwnerReferences = []metav1.OwnerReference{{
					APIVersion: compv1alpha1.SchemeGroupVersion.String(),
					Kind:       "ProfileBundle",
					Name:       bundle,
					UID:        "bundle-uid",
					Controller: &isController,
				}}
			}
			return rule
		}
		bundle := func(status compv1alpha1.DataStreamStatusType) *compv1alpha1.ProfileBundle {
			return newTestBundle(tenantNs, "ocp4", untrustedImage, status)
		}
		tailoredScan := func(tp *compv1alpha1.TailoredProfile) *compv1alpha1.ComplianceScan {
			scan := newCELScan(tp.Namespace, compv1alpha1.ScannerTypeCEL)
			scan.Spec.Profile = tp.Name
			scan.Spec.TailoringConfigMap = &compv1alpha1.TailoringConfigMapRef{Name: tp.Name + "-tp"}
			return scan
		}
		enabling := func(rules ...string) *compv1alpha1.TailoredProfile {
			tp := &compv1alpha1.TailoredProfile{ObjectMeta: metav1.ObjectMeta{Name: "cel-tp", Namespace: tenantNs}}
			for _, name := range rules {
				tp.Spec.EnableRules = append(tp.Spec.EnableRules, compv1alpha1.RuleReferenceSpec{Name: name, Kind: compv1alpha1.RuleKind})
			}
			return tp
		}
		profile := func(name string, rules ...string) *compv1alpha1.Profile {
			p := &compv1alpha1.Profile{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: tenantNs}}
			for _, rule := range rules {
				p.Rules = append(p.Rules, compv1alpha1.NewProfileRule(rule))
			}
			return p
		}
		expectRefused := func(r *ReconcileComplianceScan, scan *compv1alpha1.ComplianceScan, want ...string) {
			cont, err := r.validate(scan, logger)
			ExpectWithOffset(1, err).To(BeNil())
			ExpectWithOffset(1, cont).To(BeFalse())
			found := getScan(r, scan)
			ExpectWithOffset(1, found.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
			ExpectWithOffset(1, found.Status.Result).To(Equal(compv1alpha1.ResultError))
			for _, w := range want {
				ExpectWithOffset(1, found.Status.ErrorMessage).To(ContainSubstring(w))
			}
		}

		BeforeEach(func() {
			common.SetBuiltinRolesWriteAccess(false, nil)
		})

		It("are refused when a TailoredProfile enables a Rule that no ProfileBundle owns", func() {
			tp := enabling("ocp4-owned", "hand-made")
			scan := tailoredScan(tp)
			r := newTenantTestReconciler(scan, tp, newRule("ocp4-owned", "ocp4"), newRule("hand-made", ""), bundle(compv1alpha1.DataStreamValid))
			expectRefused(r, scan,
				"Rule "+tenantNs+"/hand-made, which TailoredProfile cel-tp enables, isn't owned by a ProfileBundle",
				"CEL scans only use the Rules that the parser of a ProfileBundle wrote, and CustomRules",
				"create a CustomRule and enable it in a TailoredProfile")
		})

		It("are refused for a Rule with the label of a bundle that doesn't own it", func() {
			tp := enabling("labeled")
			rule := newRule("labeled", "ocp4")
			rule.OwnerReferences = nil
			scan := tailoredScan(tp)
			r := newTenantTestReconciler(scan, tp, rule, bundle(compv1alpha1.DataStreamValid))
			expectRefused(r, scan, "isn't owned by a ProfileBundle")
		})

		It("run with the Rules of a VALID ProfileBundle", func() {
			tp := enabling("ocp4-owned")
			scan := tailoredScan(tp)
			r := newTenantTestReconciler(scan, tp, newRule("ocp4-owned", "ocp4"), bundle(compv1alpha1.DataStreamValid))
			cont, err := r.validate(scan, logger)
			Expect(err).To(BeNil())
			Expect(cont).To(BeTrue())
		})

		It("wait while the ProfileBundle that owns a Rule is parsed again, then run", func() {
			tp := enabling("ocp4-owned")
			scan := tailoredScan(tp)
			pb := bundle(compv1alpha1.DataStreamPending)
			r := newTenantTestReconciler(scan, tp, newRule("ocp4-owned", "ocp4"), pb)
			cont, err := r.validate(scan, logger)
			Expect(err).To(BeNil())
			Expect(cont).To(BeFalse())
			found := getScan(r, scan)
			Expect(found.Status.Phase).To(Equal(compv1alpha1.PhasePending))
			Expect(found.Status.ErrorMessage).To(Equal(contentWaitPrefix +
				"ocp4 to be parsed; the scan continues once the ProfileBundles that own its Rules are VALID"))

			pb.Status.DataStreamStatus = compv1alpha1.DataStreamValid
			Expect(r.Client.Update(context.TODO(), pb)).To(Succeed())
			// The wait message is cleared first, then the scan runs.
			cont, err = r.validate(found, logger)
			Expect(err).To(BeNil())
			Expect(cont).To(BeFalse())
			found = getScan(r, scan)
			Expect(found.Status.ErrorMessage).To(BeEmpty())
			cont, err = r.validate(found, logger)
			Expect(err).To(BeNil())
			Expect(cont).To(BeTrue())
		})

		It("are refused when the ProfileBundle that owns a Rule isn't VALID", func() {
			tp := enabling("ocp4-owned")
			scan := tailoredScan(tp)
			r := newTenantTestReconciler(scan, tp, newRule("ocp4-owned", "ocp4"), bundle(compv1alpha1.DataStreamInvalid))
			expectRefused(r, scan, "Rule "+tenantNs+"/ocp4-owned, which TailoredProfile cel-tp enables, belongs to ProfileBundle "+
				tenantNs+"/ocp4, which is INVALID")
		})

		It("are refused when the ProfileBundle that owns a Rule doesn't exist", func() {
			tp := enabling("ocp4-owned")
			scan := tailoredScan(tp)
			r := newTenantTestReconciler(scan, tp, newRule("ocp4-owned", "ocp4"))
			expectRefused(r, scan, "belongs to ProfileBundle "+tenantNs+"/ocp4, which doesn't exist")
		})

		It("check the CEL Rules that the Profile of the scan lists", func() {
			notCEL := newRule("not-cel", "")
			notCEL.ScannerType = compv1alpha1.ScannerTypeOpenSCAP
			p := profile("cel-profile", "ocp4-owned", "not-cel")
			scan := newCELScan(tenantNs, compv1alpha1.ScannerTypeCEL)
			r := newTenantTestReconciler(scan, p, newRule("ocp4-owned", "ocp4"), notCEL, bundle(compv1alpha1.DataStreamValid))
			// The scanner skips the rules of a Profile that aren't CEL rules.
			cont, err := r.validate(scan, logger)
			Expect(err).To(BeNil())
			Expect(cont).To(BeTrue())

			scan = newCELScan(tenantNs, compv1alpha1.ScannerTypeCEL)
			r = newTenantTestReconciler(scan, profile("cel-profile", "ocp4-owned", "hand-made"),
				newRule("ocp4-owned", "ocp4"), newRule("hand-made", ""), bundle(compv1alpha1.DataStreamValid))
			expectRefused(r, scan, "Rule "+tenantNs+"/hand-made, which Profile cel-profile lists, isn't owned by a ProfileBundle")
		})

		It("check the Rules of the Profile that a TailoredProfile extends, except those it disables", func() {
			tp := enabling()
			tp.Spec.Extends = "base"
			scan := tailoredScan(tp)
			objs := []runtimeclient.Object{scan, tp, profile("base", "hand-made"), newRule("hand-made", ""), bundle(compv1alpha1.DataStreamValid)}
			expectRefused(newTenantTestReconciler(objs...), scan,
				"Rule "+tenantNs+"/hand-made, which Profile base, which TailoredProfile cel-tp extends, lists, isn't owned by a ProfileBundle")

			tp.Spec.DisableRules = []compv1alpha1.RuleReferenceSpec{{Name: "hand-made"}}
			scan = tailoredScan(tp)
			objs[0] = scan
			cont, err := newTenantTestReconciler(objs...).validate(scan, logger)
			Expect(err).To(BeNil())
			Expect(cont).To(BeTrue())
		})

		It("aren't checked in the operator namespace", func() {
			opNs := common.GetComplianceOperatorNamespace()
			tp := enabling("hand-made")
			tp.Namespace = opNs
			rule := newRule("hand-made", "")
			rule.Namespace = opNs
			scan := tailoredScan(tp)
			cont, err := newTenantTestReconciler(scan, tp, rule).validate(scan, logger)
			Expect(err).To(BeNil())
			Expect(cont).To(BeTrue())
		})
	})

	It("are not refused once they run", func() {
		scan := newCELScan(tenantNs, compv1alpha1.ScannerTypeCEL)
		scan.Status.Phase = compv1alpha1.PhaseRunning
		r := newTenantTestReconciler(scan)
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})
})
