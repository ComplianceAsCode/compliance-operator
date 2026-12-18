package utils

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

func TestResultConfigMapCarriesScanNamespace(t *testing.T) {
	scan := &compv1alpha1.ComplianceScan{ObjectMeta: metav1.ObjectMeta{Name: "my-scan", Namespace: "tenant-ns"}}
	cm := GetResultConfigMap(scan, "my-cm", "results", "node", strings.NewReader(""), false, "0", "")
	if got := cm.Labels[common.ScanNamespaceLabel]; got != "tenant-ns" {
		t.Errorf("label %s = %q, want tenant-ns", common.ScanNamespaceLabel, got)
	}
}
