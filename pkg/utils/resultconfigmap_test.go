package utils

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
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

func TestIsResultOfNamespace(t *testing.T) {
	opNs := common.GetComplianceOperatorNamespace()
	labeled := func(ns string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{common.ScanNamespaceLabel: ns}}}
	}
	unlabeled := &corev1.ConfigMap{}
	for _, tc := range []struct {
		cm   *corev1.ConfigMap
		ns   string
		want bool
	}{
		{labeled("tenant-ns"), "tenant-ns", true},
		{labeled("tenant-ns"), opNs, false},
		{labeled(opNs), "tenant-ns", false},
		{unlabeled, opNs, true},
		{unlabeled, "tenant-ns", false},
	} {
		if got := IsResultOfNamespace(tc.cm, tc.ns); got != tc.want {
			t.Errorf("IsResultOfNamespace(%v, %s) = %v, want %v", tc.cm.Labels, tc.ns, got, tc.want)
		}
	}
}
