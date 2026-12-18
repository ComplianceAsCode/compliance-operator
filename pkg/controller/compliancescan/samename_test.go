package compliancescan

import (
	"context"

	"github.com/go-logr/zapr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	runtimeclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

func reconcileRequest(scan *compv1alpha1.ComplianceScan) reconcile.Request {
	return reconcile.Request{NamespacedName: types.NamespacedName{Name: scan.Name, Namespace: scan.Namespace}}
}

var _ = Describe("Scans of the same name in different namespaces", func() {
	logger := zapr.NewLogger(zap.NewNop())
	opNs := common.GetComplianceOperatorNamespace()

	BeforeEach(func() {
		common.ResetTenantNamespacePolicy()
		// OLM role aggregation is on.
		common.SetBuiltinRolesWriteAccess(true, nil)
	})
	AfterEach(common.ResetTenantNamespacePolicy)

	operatorBundle := func() *compv1alpha1.ProfileBundle {
		return newTestBundle(opNs, "ocp4", trustedImage, compv1alpha1.DataStreamValid)
	}

	// resultCM returns the result ConfigMap of the platform scan named name, as
	// produced for the scan of namespace ownerNs ("" for a ConfigMap written
	// before results carried the namespace of their scan).
	resultCM := func(name, ownerNs string) *corev1.ConfigMap {
		labels := map[string]string{
			compv1alpha1.ComplianceScanLabel: name,
			compv1alpha1.ResultLabel:         "",
		}
		if ownerNs != "" {
			labels[compv1alpha1.ComplianceScanNamespaceLabel] = ownerNs
		}
		return &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:        getConfigMapForNodeName(name, PlatformScanName),
				Namespace:   opNs,
				Labels:      labels,
				Annotations: map[string]string{compv1alpha1.CmScanResultAnnotation: string(compv1alpha1.ResultCompliant)},
			},
			Data: map[string]string{"exit-code": "0", "results": "<xml/>"},
		}
	}

	exists := func(r *ReconcileComplianceScan, obj runtimeclient.Object) bool {
		err := r.Client.Get(context.TODO(), types.NamespacedName{Name: obj.GetName(), Namespace: obj.GetNamespace()}, obj)
		if kerrors.IsNotFound(err) {
			return false
		}
		Expect(err).To(BeNil())
		return true
	}

	Context("a scan of a tenant namespace", func() {
		It("is refused when a scan of the operator namespace has its name", func() {
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			r := newTenantTestReconciler(scan, newPendingScan(opNs, "cis", trustedImage), operatorBundle())
			cont, err := r.validate(scan, logger)
			Expect(err).To(BeNil())
			Expect(cont).To(BeFalse())
			found := getScan(r, scan)
			Expect(found.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
			Expect(found.Status.Result).To(Equal(compv1alpha1.ResultError))
			Expect(found.Status.ErrorMessage).To(And(
				ContainSubstring("Scan "+opNs+"/cis has the same name and takes precedence"),
				ContainSubstring("a scan in a tenant namespace can't have the name of a scan of namespace "+opNs),
				ContainSubstring("use a TailoredProfile with another name")))
		})

		It("is refused when a scan of the operator namespace has its name, also once role aggregation is off", func() {
			common.SetBuiltinRolesWriteAccess(false, nil)
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			r := newTenantTestReconciler(scan, newPendingScan(opNs, "cis", trustedImage), operatorBundle())
			cont, err := r.validate(scan, logger)
			Expect(err).To(BeNil())
			Expect(cont).To(BeFalse())
			Expect(getScan(r, scan).Status.ErrorMessage).To(ContainSubstring("Scan " + opNs + "/cis has the same name"))
		})

		It("is not refused when a scan of the operator namespace has its name and tenant namespaces are unrestricted", func() {
			common.SetTenantNamespacePolicy("unrestricted")
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			// The scans of tenant namespaces then take their content from
			// their own namespace.
			r := newTenantTestReconciler(scan, newPendingScan(opNs, "cis", trustedImage),
				newTestBundle(tenantNs, "ocp4", trustedImage, compv1alpha1.DataStreamValid))
			cont, err := r.validate(scan, logger)
			Expect(err).To(BeNil())
			Expect(getScan(r, scan).Status.ErrorMessage).To(Equal(""))
			Expect(cont).To(BeTrue())
		})

		It("is not refused for a scan of another tenant namespace", func() {
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			r := newTenantTestReconciler(scan, newPendingScan("team-b", "cis", trustedImage), operatorBundle())
			cont, err := r.validate(scan, logger)
			Expect(err).To(BeNil())
			Expect(cont).To(BeTrue())
		})

		It("is refused right before its aggregator pod is created", func() {
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			scan.Status.Phase = compv1alpha1.PhaseAggregating
			r := newTenantTestReconciler(scan, resultCM("cis", tenantNs), newPendingScan(opNs, "cis", trustedImage), operatorBundle())
			h, err := getScanTypeHandler(r, scan, logger)
			Expect(err).To(BeNil())

			_, err = r.phaseAggregatingHandler(h, logger)
			Expect(err).To(BeNil())
			Expect(getScan(r, scan).Status.ErrorMessage).To(ContainSubstring("Scan " + opNs + "/cis has the same name"))
			Expect(exists(r, r.newAggregatorPod(scan, logger))).To(BeFalse())
		})

		It("leaves the objects named after it to the scan that takes precedence when it is done", func() {
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			scan.Status.Phase = compv1alpha1.PhaseDone
			opScan := newPendingScan(opNs, "cis", trustedImage)
			r := newTenantTestReconciler(scan, opScan, operatorBundle())
			scanPod := r.newPlatformScanPod(opScan, logger)
			aggregatorPod := r.newAggregatorPod(opScan, logger)
			Expect(r.Client.Create(context.TODO(), scanPod)).To(Succeed())
			Expect(r.Client.Create(context.TODO(), aggregatorPod)).To(Succeed())
			h, err := getScanTypeHandler(r, scan, logger)
			Expect(err).To(BeNil())

			_, err = r.phaseDoneHandler(h, scan, logger, dontDelete)
			Expect(err).To(BeNil())
			Expect(exists(r, scanPod)).To(BeTrue())
			Expect(exists(r, aggregatorPod)).To(BeTrue())
		})

		It("leaves the objects named after it to the scan that takes precedence when it is deleted", func() {
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			scan.Status.Phase = compv1alpha1.PhaseDone
			scan.Finalizers = []string{compv1alpha1.ScanFinalizer}
			opScan := newPendingScan(opNs, "cis", trustedImage)
			r := newTenantTestReconciler(scan, opScan, operatorBundle(), resultCM("cis", opNs))
			objects := []runtimeclient.Object{
				r.newPlatformScanPod(opScan, logger),
				r.newAggregatorPod(opScan, logger),
				platformOpenScapEnvCm(envCmForPlatformScan(opScan), opScan),
				getPVCForScan(opScan),
			}
			for _, obj := range objects {
				Expect(r.Client.Create(context.TODO(), obj)).To(Succeed())
			}
			Expect(r.Client.Delete(context.TODO(), scan)).To(Succeed())

			_, err := r.Reconcile(context.TODO(), reconcileRequest(scan))
			Expect(err).To(BeNil())
			Expect(exists(r, &compv1alpha1.ComplianceScan{ObjectMeta: scan.ObjectMeta})).To(BeFalse())
			for _, obj := range append(objects, resultCM("cis", opNs)) {
				Expect(exists(r, obj)).To(BeTrue(), "%T %s was deleted", obj, obj.GetName())
			}
		})

		It("cleans up the objects named after it when tenant namespaces are unrestricted, as before", func() {
			common.SetTenantNamespacePolicy("unrestricted")
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			scan.Status.Phase = compv1alpha1.PhaseDone
			opScan := newPendingScan(opNs, "cis", trustedImage)
			r := newTenantTestReconciler(scan, opScan, operatorBundle())
			scanPod := r.newPlatformScanPod(opScan, logger)
			aggregatorPod := r.newAggregatorPod(opScan, logger)
			Expect(r.Client.Create(context.TODO(), scanPod)).To(Succeed())
			Expect(r.Client.Create(context.TODO(), aggregatorPod)).To(Succeed())
			h, err := getScanTypeHandler(r, scan, logger)
			Expect(err).To(BeNil())

			_, err = r.phaseDoneHandler(h, scan, logger, dontDelete)
			Expect(err).To(BeNil())
			Expect(exists(r, scanPod)).To(BeFalse())
			Expect(exists(r, aggregatorPod)).To(BeFalse())
		})

		It("still cleans up the objects named after it when no scan takes precedence", func() {
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			scan.Status.Phase = compv1alpha1.PhaseDone
			scan.Finalizers = []string{compv1alpha1.ScanFinalizer}
			r := newTenantTestReconciler(scan, resultCM("cis", tenantNs))
			objects := []runtimeclient.Object{
				r.newPlatformScanPod(scan, logger),
				r.newAggregatorPod(scan, logger),
				platformOpenScapEnvCm(envCmForPlatformScan(scan), scan),
				getPVCForScan(scan),
			}
			for _, obj := range objects {
				Expect(r.Client.Create(context.TODO(), obj)).To(Succeed())
			}
			Expect(r.Client.Delete(context.TODO(), scan)).To(Succeed())

			_, err := r.Reconcile(context.TODO(), reconcileRequest(scan))
			Expect(err).To(BeNil())
			for _, obj := range append(objects, resultCM("cis", tenantNs)) {
				Expect(exists(r, obj)).To(BeFalse(), "%T %s was not deleted", obj, obj.GetName())
			}
		})
	})

	It("doesn't refuse a scan of the operator namespace for a tenant scan of the same name", func() {
		scan := newPendingScan(opNs, "cis", trustedImage)
		r := newTenantTestReconciler(scan, newPendingScan(tenantNs, "cis", trustedImage), operatorBundle())
		cont, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		Expect(cont).To(BeTrue())
	})

	Context("results", func() {
		It("are not taken from the scan of the same name in another namespace", func() {
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			scan.Status.Phase = compv1alpha1.PhaseAggregating
			r := newTenantTestReconciler(scan, resultCM("cis", opNs), operatorBundle())
			h, err := getScanTypeHandler(r, scan, logger)
			Expect(err).To(BeNil())

			_, err = r.phaseAggregatingHandler(h, logger)
			Expect(err).To(BeNil())
			found := getScan(r, scan)
			Expect(found.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
			Expect(found.Status.Result).To(Equal(compv1alpha1.ResultError))
			Expect(found.Status.ErrorMessage).To(ContainSubstring(
				"holds results of the scan of the same name in namespace " + opNs + ", not of this scan; rerun this scan"))
			Expect(exists(r, r.newAggregatorPod(scan, logger))).To(BeFalse())

			_, _, err = h.gatherResults()
			Expect(isForeignResult(err)).To(BeTrue())
		})

		It("are taken from the scan of the same name in another namespace when tenant namespaces are unrestricted, as before", func() {
			common.SetTenantNamespacePolicy("unrestricted")
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			r := newTenantTestReconciler(scan, resultCM("cis", opNs))
			_, err := getPlatformScanCM(r, scan)
			Expect(err).To(BeNil())

			Expect(r.newAggregatorPod(scan, logger).Spec.Containers[0].Command).To(
				ContainElement("--" + AggregatorAllNamespacesResultsFlag))
		})

		It("are taken by the aggregator from the scan's own namespace only unless tenant namespaces are unrestricted", func() {
			for _, policy := range []string{"auto", "restricted"} {
				common.SetTenantNamespacePolicy(policy)
				for _, ns := range []string{tenantNs, opNs} {
					scan := newPendingScan(ns, "cis", trustedImage)
					r := newTenantTestReconciler(scan)
					Expect(r.newAggregatorPod(scan, logger).Spec.Containers[0].Command).NotTo(
						ContainElement("--"+AggregatorAllNamespacesResultsFlag), "policy %s, namespace %s", policy, ns)
				}
			}
		})

		It("are taken from a ConfigMap of the scan's own namespace", func() {
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			r := newTenantTestReconciler(scan, resultCM("cis", tenantNs))
			_, err := getPlatformScanCM(r, scan)
			Expect(err).To(BeNil())
		})

		It("written before results carried the namespace of their scan belong to the scan of the operator namespace", func() {
			opScan := newPendingScan(opNs, "cis", trustedImage)
			r := newTenantTestReconciler(opScan, resultCM("cis", ""))
			_, err := getPlatformScanCM(r, opScan)
			Expect(err).To(BeNil())

			_, err = getPlatformScanCM(r, newPendingScan(tenantNs, "cis", trustedImage))
			Expect(isForeignResult(err)).To(BeTrue())
			Expect(err.Error()).To(ContainSubstring("in namespace " + opNs))
		})

		It("are counted from the check results of the scan's namespace only", func() {
			scan := newPendingScan(tenantNs, "cis", trustedImage)
			objs := []runtimeclient.Object{scan}
			for i, ns := range []string{tenantNs, tenantNs, opNs, opNs, opNs} {
				objs = append(objs, &compv1alpha1.ComplianceCheckResult{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "cis-check-" + string(rune('a'+i)),
						Namespace: ns,
						Labels:    map[string]string{compv1alpha1.ComplianceScanLabel: "cis"},
					},
				})
			}
			r := newTenantTestReconciler(objs...)
			Expect(r.fetchResultCounts(scan, logger)).To(Equal(2))
		})

		It("of a CEL scan come from the check results of the scan's namespace only", func() {
			scan := newPendingScan(opNs, "cis", "")
			scan.Spec.ScannerType = compv1alpha1.ScannerTypeCEL
			check := func(ns string, status compv1alpha1.ComplianceCheckStatus, inconsistent bool) *compv1alpha1.ComplianceCheckResult {
				labels := map[string]string{compv1alpha1.ComplianceScanLabel: "cis"}
				if inconsistent {
					labels[compv1alpha1.ComplianceCheckInconsistentLabel] = ""
				}
				return &compv1alpha1.ComplianceCheckResult{
					ObjectMeta: metav1.ObjectMeta{Name: "cis-check", Namespace: ns, Labels: labels},
					Status:     status,
				}
			}
			r := newTenantTestReconciler(scan,
				check(opNs, compv1alpha1.CheckResultPass, false),
				check(tenantNs, compv1alpha1.CheckResultFail, true))
			h, err := getScanTypeHandler(r, scan, logger)
			Expect(err).To(BeNil())

			result, ready, err := gatherResults(r, h)
			Expect(err).To(BeNil())
			Expect(ready).To(BeTrue())
			Expect(result).To(Equal(compv1alpha1.ResultCompliant))
		})
	})

	It("brings the script and environment ConfigMaps of a scan in line with the scan", func() {
		opScan := newPendingScan(opNs, "cis", trustedImage)
		tenantScan := newPendingScan(tenantNs, "cis", trustedImage)
		tenantScan.Spec.Profile = "xccdf_org.ssgproject.content_profile_other"
		tenantScan.Spec.Rule = "xccdf_org.ssgproject.content_rule_other"
		r := newTenantTestReconciler(opScan,
			defaultOpenScapScriptCm(scriptCmForScan(tenantScan), tenantScan),
			defaultOpenScapEnvCm(envCmForScan(tenantScan), tenantScan),
			platformOpenScapEnvCm(envCmForPlatformScan(tenantScan), tenantScan))

		Expect(createConfigMaps(r, scriptCmForScan(opScan), envCmForScan(opScan), envCmForPlatformScan(opScan), opScan)).To(Succeed())
		for _, want := range []*corev1.ConfigMap{
			defaultOpenScapScriptCm(scriptCmForScan(opScan), opScan),
			defaultOpenScapEnvCm(envCmForScan(opScan), opScan),
			platformOpenScapEnvCm(envCmForPlatformScan(opScan), opScan),
		} {
			got := &corev1.ConfigMap{}
			Expect(r.Client.Get(context.TODO(), types.NamespacedName{Name: want.Name, Namespace: want.Namespace}, got)).To(Succeed())
			Expect(got.Data).To(Equal(want.Data))
			Expect(got.Labels).To(HaveKeyWithValue(compv1alpha1.ComplianceScanNamespaceLabel, opNs))
		}
	})
})
