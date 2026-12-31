package scansettingbinding

import (
	"testing"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compliancev1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
)

func TestReferencesResolveOnlyComplianceKinds(t *testing.T) {
	cscheme := scheme.Scheme
	if err := apis.AddToScheme(cscheme); err != nil {
		t.Fatal(err)
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "some-cm", Namespace: "tenant-ns"}}
	r := &ReconcileScanSettingBinding{Client: fake.NewClientBuilder().WithScheme(cscheme).WithObjects(cm).Build(), Scheme: cscheme}
	ssb := &compliancev1alpha1.ScanSettingBinding{ObjectMeta: metav1.ObjectMeta{Name: "ssb", Namespace: "tenant-ns"}}
	obj, err := getUnstructured(r, ssb, types.NamespacedName{Name: cm.Name, Namespace: cm.Namespace}, "ConfigMap", "v1", logr.Discard())
	if err == nil || obj != nil {
		t.Errorf("a reference to a ConfigMap should fail, got %v, %v", obj, err)
	}
}
