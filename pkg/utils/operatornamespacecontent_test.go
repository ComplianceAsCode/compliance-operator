package utils

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

func TestHasOperatorNamespaceBundle(t *testing.T) {
	cscheme := scheme.Scheme
	if err := apis.AddToScheme(cscheme); err != nil {
		t.Fatal(err)
	}
	inNs := func(ns, image string) *compv1alpha1.ProfileBundle {
		return &compv1alpha1.ProfileBundle{
			ObjectMeta: metav1.ObjectMeta{Name: "ocp4", Namespace: ns},
			Spec:       compv1alpha1.ProfileBundleSpec{ContentImage: image},
		}
	}
	client := fake.NewClientBuilder().WithScheme(cscheme).WithRuntimeObjects(
		inNs(common.GetComplianceOperatorNamespace(), "operator-content"),
		inNs("tenant-ns", "tenant-content"),
	).Build()

	for image, want := range map[string]bool{"operator-content": true, "tenant-content": false} {
		got, err := HasOperatorNamespaceBundle(client, func(s compv1alpha1.ProfileBundleSpec) bool {
			return s.ContentImage == image
		})
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("image %s: got %v, want %v", image, got, want)
		}
	}
}
