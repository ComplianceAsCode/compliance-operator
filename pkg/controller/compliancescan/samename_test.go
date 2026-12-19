package compliancescan

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

func TestEnvConfigMapsOfSameNamedScans(t *testing.T) {
	opScan := &compv1alpha1.ComplianceScan{ObjectMeta: metav1.ObjectMeta{
		Name: "my-scan", Namespace: common.GetComplianceOperatorNamespace(), UID: "op-uid"}}
	tenantScan := &compv1alpha1.ComplianceScan{ObjectMeta: metav1.ObjectMeta{
		Name: "my-scan", Namespace: "tenant-ns", UID: "tenant-uid"}}

	for got, want := range map[string]string{
		envCmForScan(opScan):             "my-scan-" + OpenScapEnvConfigMapName,
		envCmForPlatformScan(opScan):     "my-scan-" + OpenScapPlatformEnvConfigMapName,
		envCmForScan(tenantScan):         "tenant-uid-" + OpenScapEnvConfigMapName,
		envCmForPlatformScan(tenantScan): "tenant-uid-" + OpenScapPlatformEnvConfigMapName,
	} {
		if got != want {
			t.Errorf("got ConfigMap name %q, want %q", got, want)
		}
	}
}
