package manager

import (
	"testing"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

func TestResultsOfNamespace(t *testing.T) {
	opNs := common.GetComplianceOperatorNamespace()
	result := func(name string, labels map[string]string) v1.ConfigMap {
		return v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
	}
	cms := []v1.ConfigMap{
		result("op", map[string]string{common.ScanNamespaceLabel: opNs}),
		result("tenant", map[string]string{common.ScanNamespaceLabel: "tenant-ns"}),
		result("unlabeled", map[string]string{}),
	}

	names := func(cms []v1.ConfigMap) []string {
		out := []string{}
		for _, cm := range cms {
			out = append(out, cm.Name)
		}
		return out
	}
	for ns, want := range map[string][]string{
		opNs:        {"op", "unlabeled"},
		"tenant-ns": {"tenant"},
		"other-ns":  {},
	} {
		got := names(resultsOfNamespace(cms, ns))
		if len(got) != len(want) {
			t.Errorf("namespace %s: got %v, want %v", ns, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("namespace %s: got %v, want %v", ns, got, want)
			}
		}
	}
}
