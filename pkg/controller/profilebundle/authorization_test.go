package profilebundle

import (
	"context"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compliancev1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

// reconcileTenantBundle reconciles a ProfileBundle of a tenant namespace with
// spec, next to an operator namespace bundle of the same name, and returns the
// bundle afterwards and whether its parser workload exists.
func reconcileTenantBundle(t *testing.T, spec compliancev1alpha1.ProfileBundleSpec) (*compliancev1alpha1.ProfileBundle, bool) {
	t.Helper()
	opBundle := &compliancev1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{Name: "ocp4", Namespace: common.GetComplianceOperatorNamespace()},
		Spec: compliancev1alpha1.ProfileBundleSpec{
			ContentImage:   "registry.example.com/content:latest",
			ContentFile:    "ssg-ocp4-ds.xml",
			CELContentFile: "ssg-ocp4-cel.yaml",
		},
	}
	tenantBundle := &compliancev1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "ocp4",
			Namespace:  "tenant-ns",
			Finalizers: []string{compliancev1alpha1.ProfileBundleFinalizer},
		},
		Spec:   spec,
		Status: compliancev1alpha1.ProfileBundleStatus{DataStreamStatus: compliancev1alpha1.DataStreamPending},
	}
	cscheme := scheme.Scheme
	if err := apis.AddToScheme(cscheme); err != nil {
		t.Fatal(err)
	}
	client := fake.NewClientBuilder().
		WithScheme(cscheme).
		WithStatusSubresource(tenantBundle).
		WithRuntimeObjects(opBundle, tenantBundle).
		Build()
	r := &ReconcileProfileBundle{Client: client, Scheme: cscheme, reader: client, Recorder: record.NewFakeRecorder(10)}

	key := types.NamespacedName{Name: tenantBundle.Name, Namespace: tenantBundle.Namespace}
	if _, err := r.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key}); err != nil {
		t.Fatal(err)
	}
	found := &compliancev1alpha1.ProfileBundle{}
	if err := client.Get(context.TODO(), key, found); err != nil {
		t.Fatal(err)
	}
	depl := r.newWorkloadForBundle(found, "")
	err := client.Get(context.TODO(), types.NamespacedName{Name: depl.Name, Namespace: depl.Namespace}, &appsv1.Deployment{})
	if err != nil && !kerrors.IsNotFound(err) {
		t.Fatal(err)
	}
	return found, err == nil
}

func TestTenantBundlesWithoutAuthorization(t *testing.T) {
	t.Setenv(common.AuthorizedNamespacesEnv, "other-ns")
	sameSpec := compliancev1alpha1.ProfileBundleSpec{
		ContentImage:   "registry.example.com/content:latest",
		ContentFile:    "ssg-ocp4-ds.xml",
		CELContentFile: "ssg-ocp4-cel.yaml",
	}

	if _, parsed := reconcileTenantBundle(t, sameSpec); !parsed {
		t.Error("a bundle with the operator namespace's content should be parsed")
	}

	for name, mutate := range map[string]func(*compliancev1alpha1.ProfileBundleSpec){
		"image":    func(s *compliancev1alpha1.ProfileBundleSpec) { s.ContentImage = "registry.example.com/other:latest" },
		"file":     func(s *compliancev1alpha1.ProfileBundleSpec) { s.ContentFile = "other-ds.xml" },
		"CEL file": func(s *compliancev1alpha1.ProfileBundleSpec) { s.CELContentFile = "other-cel.yaml" },
	} {
		spec := sameSpec
		mutate(&spec)
		pb, parsed := reconcileTenantBundle(t, spec)
		if parsed {
			t.Errorf("another content %s should not be parsed", name)
		}
		if pb.Status.DataStreamStatus != compliancev1alpha1.DataStreamInvalid ||
			!strings.Contains(pb.Status.ErrorMessage, common.AuthorizedNamespacesEnv) {
			t.Errorf("another content %s: got status %q, %q", name, pb.Status.DataStreamStatus, pb.Status.ErrorMessage)
		}
	}
}

func TestTenantBundlesOfAuthorizedNamespace(t *testing.T) {
	t.Setenv(common.AuthorizedNamespacesEnv, "tenant-ns")
	_, parsed := reconcileTenantBundle(t, compliancev1alpha1.ProfileBundleSpec{
		ContentImage: "registry.example.com/other:latest",
		ContentFile:  "other-ds.xml",
	})
	if !parsed {
		t.Error("a bundle of an authorized namespace should be parsed")
	}
}
