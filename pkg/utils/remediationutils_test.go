package utils

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
)

func TestHaveOutdatedRemediationsInNamespace(t *testing.T) {
	cscheme := scheme.Scheme
	if err := apis.AddToScheme(cscheme); err != nil {
		t.Fatal(err)
	}
	rem := &compv1alpha1.ComplianceRemediation{ObjectMeta: metav1.ObjectMeta{
		Name: "my-rem", Namespace: "tenant-ns", Labels: map[string]string{compv1alpha1.OutdatedRemediationLabel: ""},
	}}
	c := fake.NewClientBuilder().WithScheme(cscheme).WithObjects(rem).Build()
	for ns, want := range map[string]bool{"tenant-ns": true, "other-ns": false} {
		err, got := HaveOutdatedRemediations(c, ns)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("HaveOutdatedRemediations(%s) = %v, want %v", ns, got, want)
		}
	}
}
