package manager

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"runtime"
	"strings"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/ginkgo/extensions/table"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	runtimeclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/yaml"
)

// applyCRDDefaults fills in the defaults of an OpenAPI schema for the fields
// obj does not set, the way the API server does for a stored object: a default
// applies to a missing field, and nested defaults only apply inside an object
// that is there.
func applyCRDDefaults(obj map[string]interface{}, schema map[string]interface{}) {
	props, _ := schema["properties"].(map[string]interface{})
	for name, p := range props {
		prop, ok := p.(map[string]interface{})
		if !ok {
			continue
		}
		if _, set := obj[name]; !set {
			if def, hasDefault := prop["default"]; hasDefault {
				obj[name] = def
			}
		}
		if child, isObject := obj[name].(map[string]interface{}); isObject {
			applyCRDDefaults(child, prop)
		}
	}
}

// scanSettingAsStored returns ss with the defaults of the ScanSetting CRD
// filled in. The fake client applies no CRD defaults, so a test that depends on
// what the API server really stores has to add them.
func scanSettingAsStored(ss *compv1alpha1.ScanSetting) *compv1alpha1.ScanSetting {
	data, err := os.ReadFile("../../config/crd/bases/compliance.openshift.io_scansettings.yaml")
	ExpectWithOffset(1, err).To(BeNil())
	crd := map[string]interface{}{}
	ExpectWithOffset(1, yaml.Unmarshal(data, &crd)).To(Succeed())
	versions := crd["spec"].(map[string]interface{})["versions"].([]interface{})
	schema := versions[0].(map[string]interface{})["schema"].(map[string]interface{})["openAPIV3Schema"].(map[string]interface{})

	raw, err := json.Marshal(ss)
	ExpectWithOffset(1, err).To(BeNil())
	obj := map[string]interface{}{}
	ExpectWithOffset(1, json.Unmarshal(raw, &obj)).To(Succeed())
	applyCRDDefaults(obj, schema)

	raw, err = json.Marshal(obj)
	ExpectWithOffset(1, err).To(BeNil())
	stored := &compv1alpha1.ScanSetting{}
	ExpectWithOffset(1, json.Unmarshal(raw, stored)).To(Succeed())
	return stored
}

var _ = Describe("Operator Startup Function tests", func() {
	Context("Watched namespaces", func() {
		DescribeTable("always include the operator namespace",
			func(watched, want string) {
				Expect(withOperatorNamespace(watched, "openshift-compliance")).To(Equal(want))
			},
			Entry("own namespace", "openshift-compliance", "openshift-compliance"),
			Entry("another namespace", "team-a", "team-a,openshift-compliance"),
			Entry("a list with the operator namespace", "team-a,openshift-compliance", "team-a,openshift-compliance"),
			Entry("a namespace whose name contains the operator namespace's name",
				"openshift-compliance-tenant", "openshift-compliance-tenant,openshift-compliance"),
			Entry("a list of namespaces whose names contain the operator namespace's name",
				"team-openshift-compliance,openshift-compliance-x", "team-openshift-compliance,openshift-compliance-x,openshift-compliance"),
		)
		DescribeTable("have tenant namespaces only besides the operator namespace",
			func(watched []string, want bool) {
				Expect(hasTenantNamespaces(watched)).To(Equal(want))
			},
			Entry("OwnNamespace and AllNamespaces", []string{"openshift-compliance"}, false),
			Entry("SingleNamespace", []string{"team-a", "openshift-compliance"}, true),
			Entry("MultiNamespace", []string{"team-a", "team-b", "openshift-compliance"}, true),
		)
	})
	Context("Operator log format", func() {
		It("logs in the ISO8601TimeEncoder human-readable format", func() {
			encoder := operatorTimeEncoder()
			fullFunctionName := runtime.FuncForPC(reflect.ValueOf(encoder).Pointer()).Name()
			splitFunctionName := strings.Split(fullFunctionName, ".")
			Expect(len(splitFunctionName)).To(BeEquivalentTo(4))
			Expect(splitFunctionName[len(splitFunctionName)-1]).To(BeEquivalentTo("ISO8601TimeEncoder"))
		})
	})
	Context("Service Monitor Creation", func() {
		m := "metrics.foobar.svc"
		When("Installing to non-controlled namespace", func() {
			It("ServiceMonitor is generated with the proper TLSConfig ServerName", func() {
				metricService := operatorMetricService("foobar")
				sm := generateOperatorServiceMonitor(metricService, "foobar")
				controllerMetricServiceFound := false
				for _, ep := range sm.Spec.Endpoints {
					if ep.Port == metrics.ControllerMetricsServiceName && ep.TLSConfig != nil {
						Expect(ep.TLSConfig.ServerName).To(BeEquivalentTo(&m))
						controllerMetricServiceFound = true
					}
				}
				Expect(controllerMetricServiceFound).To(BeTrue())
			})
		})
	})

	Context("Cleanup of tenant default-auto-apply ScanSettings", func() {
		operatorNs := common.GetComplianceOperatorNamespace()
		tenantNs := "tenant-a"

		newClient := func(objs ...runtimeclient.Object) runtimeclient.Client {
			s := scheme.Scheme
			Expect(apis.AddToScheme(s)).To(Succeed())
			return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
		}
		autoApply := func(ns string) *compv1alpha1.ScanSetting {
			return &compv1alpha1.ScanSetting{
				ObjectMeta: metav1.ObjectMeta{Name: defaultAutoApplyScanSettingsName, Namespace: ns},
				ComplianceSuiteSettings: compv1alpha1.ComplianceSuiteSettings{
					AutoApplyRemediations:  true,
					AutoUpdateRemediations: true,
					Schedule:               defaultScanSettingsSchedule,
				},
				Roles: getDefaultRoles(PlatformOpenShift),
			}
		}
		binding := func(ns, settingsName string) *compv1alpha1.ScanSettingBinding {
			return &compv1alpha1.ScanSettingBinding{
				ObjectMeta:  metav1.ObjectMeta{Name: "b", Namespace: ns},
				SettingsRef: &compv1alpha1.NamedObjectReference{Name: settingsName, Kind: "ScanSetting"},
			}
		}
		exists := func(c runtimeclient.Client, ns string) bool {
			return c.Get(context.TODO(), types.NamespacedName{Name: defaultAutoApplyScanSettingsName, Namespace: ns}, &compv1alpha1.ScanSetting{}) == nil
		}

		It("removes an unused copy from a watched namespace", func() {
			c := newClient(autoApply(tenantNs))
			rec := record.NewFakeRecorder(10)
			Expect(cleanupTenantAutoApplyScanSettings(context.TODO(), c, c, rec, []string{tenantNs})).To(Succeed())
			Expect(exists(c, tenantNs)).To(BeFalse())
		})

		It("keeps an in-use copy and emits a Warning event", func() {
			c := newClient(autoApply(tenantNs), binding(tenantNs, defaultAutoApplyScanSettingsName))
			rec := record.NewFakeRecorder(10)
			Expect(cleanupTenantAutoApplyScanSettings(context.TODO(), c, c, rec, []string{tenantNs})).To(Succeed())
			Expect(exists(c, tenantNs)).To(BeTrue())
			Eventually(rec.Events).Should(Receive(ContainSubstring("InsecureAutoApplyScanSetting")))
		})

		DescribeTable("keeps a copy an admin customized, with a Warning event",
			func(customize func(*compv1alpha1.ScanSetting)) {
				ss := autoApply(tenantNs)
				customize(ss)
				c := newClient(ss)
				rec := record.NewFakeRecorder(10)
				Expect(cleanupTenantAutoApplyScanSettings(context.TODO(), c, c, rec, []string{tenantNs})).To(Succeed())
				Expect(exists(c, tenantNs)).To(BeTrue())
				Eventually(rec.Events).Should(Receive(ContainSubstring("InsecureAutoApplyScanSetting")))
			},
			Entry("custom schedule", func(s *compv1alpha1.ScanSetting) { s.Schedule = "0 5 * * 1" }),
			Entry("auto-apply switched off", func(s *compv1alpha1.ScanSetting) { s.AutoApplyRemediations = false }),
			Entry("custom roles", func(s *compv1alpha1.ScanSetting) { s.Roles = []string{"custom-pool"} }),
			Entry("custom storage class", func(s *compv1alpha1.ScanSetting) {
				sc := "fast"
				s.RawResultStorage.StorageClassName = &sc
			}),
			Entry("proxy set", func(s *compv1alpha1.ScanSetting) { s.HTTPSProxy = "http://proxy" }),
			Entry("custom timeout", func(s *compv1alpha1.ScanSetting) { s.Timeout = "2h" }),
			Entry("custom scan tolerations", func(s *compv1alpha1.ScanSetting) {
				s.ScanTolerations = []corev1.Toleration{{Key: "dedicated", Operator: corev1.TolerationOpExists}}
			}),
		)

		It("still removes a copy that only carries the CRD defaults and the cluster's scheduling inputs", func() {
			ss := autoApply(tenantNs)
			enabled := true
			ss.RawResultStorage = compv1alpha1.RawResultStorageSettings{
				Enabled:       &enabled,
				Size:          "1Gi",
				Rotation:      3,
				PVAccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				NodeSelector:  map[string]string{"node-role.kubernetes.io/master": ""},
				Tolerations:   []corev1.Toleration{{Key: "node-role.kubernetes.io/master", Operator: corev1.TolerationOpExists}},
			}
			ss.Timeout = "30m"
			ss.MaxRetryOnTimeout = 3
			c := newClient(ss)
			rec := record.NewFakeRecorder(10)
			Expect(cleanupTenantAutoApplyScanSettings(context.TODO(), c, c, rec, []string{tenantNs})).To(Succeed())
			Expect(exists(c, tenantNs)).To(BeFalse())
		})

		It("removes the copy the operator itself created, as the API server stores it", func() {
			// Create default-auto-apply the way the operator does, then look at it
			// as it comes back from a real API server: with the CRD defaults.
			si := utils.CtlplaneSchedulingInfo{
				Selector:    map[string]string{"node-role.kubernetes.io/master": ""},
				Tolerations: []corev1.Toleration{{Key: "node-role.kubernetes.io/master", Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule}},
			}
			seed := newClient()
			Expect(ensureDefaultScanSettings(context.TODO(), seed, []string{operatorNs}, PlatformOpenShift, si)).To(Succeed())
			created := &compv1alpha1.ScanSetting{}
			Expect(seed.Get(context.TODO(), types.NamespacedName{Name: defaultAutoApplyScanSettingsName, Namespace: operatorNs}, created)).To(Succeed())

			stored := scanSettingAsStored(created)
			// The CRD defaults the scan tolerations, which the operator never sets.
			Expect(stored.ScanTolerations).ToNot(BeEmpty())
			Expect(isOperatorDefaultAutoApply(stored)).To(BeTrue())

			// Earlier versions created the same object in every watched namespace.
			stored.Namespace = tenantNs
			stored.ResourceVersion = ""
			c := newClient(stored)
			rec := record.NewFakeRecorder(10)
			Expect(cleanupTenantAutoApplyScanSettings(context.TODO(), c, c, rec, []string{tenantNs})).To(Succeed())
			Expect(exists(c, tenantNs)).To(BeFalse())
			Expect(rec.Events).To(BeEmpty())
		})

		It("leaves a copy that an admin changes while it is being checked", func() {
			writer := newClient(autoApply(tenantNs))
			// The cleanup reads the object as the operator created it...
			reader := newClient(autoApply(tenantNs))
			// ...and an admin customizes it before the cleanup deletes it.
			ss := &compv1alpha1.ScanSetting{}
			Expect(writer.Get(context.TODO(), types.NamespacedName{Name: defaultAutoApplyScanSettingsName, Namespace: tenantNs}, ss)).To(Succeed())
			ss.Schedule = "0 5 * * 1"
			Expect(writer.Update(context.TODO(), ss)).To(Succeed())

			rec := record.NewFakeRecorder(10)
			Expect(cleanupTenantAutoApplyScanSettings(context.TODO(), reader, writer, rec, []string{tenantNs})).To(Succeed())
			Expect(exists(writer, tenantNs)).To(BeTrue())
		})

		It("never touches the operator-namespace copy", func() {
			c := newClient(autoApply(operatorNs))
			rec := record.NewFakeRecorder(10)
			Expect(cleanupTenantAutoApplyScanSettings(context.TODO(), c, c, rec, []string{operatorNs, tenantNs})).To(Succeed())
			Expect(exists(c, operatorNs)).To(BeTrue())
		})

		It("removes a copy whose only binding references the plain default ScanSetting", func() {
			c := newClient(autoApply(tenantNs), binding(tenantNs, defaultScanSettingsName))
			rec := record.NewFakeRecorder(10)
			Expect(cleanupTenantAutoApplyScanSettings(context.TODO(), c, c, rec, []string{tenantNs})).To(Succeed())
			Expect(exists(c, tenantNs)).To(BeFalse())
		})
	})
})
