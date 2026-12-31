package profilebundle

import (
	"context"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compliancev1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

func newBundleReconciler(t *testing.T, objs ...client.Object) *ReconcileProfileBundle {
	t.Helper()
	cscheme := scheme.Scheme
	if err := apis.AddToScheme(cscheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(cscheme).WithStatusSubresource(&compliancev1alpha1.ProfileBundle{}).
		WithObjects(objs...).Build()
	return &ReconcileProfileBundle{Client: c, Scheme: cscheme, reader: c, Recorder: record.NewFakeRecorder(10)}
}

func opBundle() *compliancev1alpha1.ProfileBundle {
	return &compliancev1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "ocp4",
			Namespace:  common.GetComplianceOperatorNamespace(),
			Finalizers: []string{compliancev1alpha1.ProfileBundleFinalizer},
		},
		Spec: compliancev1alpha1.ProfileBundleSpec{
			ContentImage: "registry.example.com/content:latest",
			ContentFile:  "ssg-ocp4-ds.xml",
		},
		Status: compliancev1alpha1.ProfileBundleStatus{DataStreamStatus: compliancev1alpha1.DataStreamValid},
	}
}

// parserPod returns a pod of the parser workload of pb, in namespace podNs,
// that can't pull its content image.
func parserPod(pb *compliancev1alpha1.ProfileBundle, name, podNs string) *corev1.Pod {
	tmpl := (&ReconcileProfileBundle{}).newWorkloadForBundle(pb, pb.Spec.ContentImage).Spec.Template
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: podNs, Labels: tmpl.Labels},
		Spec:       tmpl.Spec,
		Status: corev1.PodStatus{InitContainerStatuses: []corev1.ContainerStatus{{
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}},
		}}},
	}
}

// reconcileWithPods reconciles pb, whose up-to-date parser workload exists,
// next to pods, and returns its status.
func reconcileWithPods(t *testing.T, pb *compliancev1alpha1.ProfileBundle, pods ...*corev1.Pod) compliancev1alpha1.ProfileBundleStatus {
	t.Helper()
	objs := []client.Object{pb, (&ReconcileProfileBundle{}).newWorkloadForBundle(pb, pb.Spec.ContentImage)}
	for _, p := range pods {
		objs = append(objs, p)
	}
	r := newBundleReconciler(t, objs...)
	key := types.NamespacedName{Name: pb.Name, Namespace: pb.Namespace}
	if _, err := r.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key}); err != nil {
		t.Fatal(err)
	}
	found := &compliancev1alpha1.ProfileBundle{}
	if err := r.Client.Get(context.TODO(), key, found); err != nil {
		t.Fatal(err)
	}
	return found.Status
}

func TestBundleStatusFollowsItsParserPod(t *testing.T) {
	pb := opBundle()
	status := reconcileWithPods(t, pb, parserPod(pb, "own-parser", pb.Namespace))
	if status.DataStreamStatus != compliancev1alpha1.DataStreamInvalid {
		t.Errorf("a parser pod that can't pull its content image should make the bundle invalid, got %q", status.DataStreamStatus)
	}
}

func TestBundleStatusIgnoresOtherParserPods(t *testing.T) {
	pb := opBundle()
	sameNamed := opBundle()
	sameNamed.Namespace = "tenant-ns"
	status := reconcileWithPods(t, pb,
		// A plain pod in another namespace that copies the bundle's parser.
		parserPod(pb, "plain-pod", "tenant-ns"),
		// The parser of a same-named bundle of another namespace.
		parserPod(sameNamed, "other-parser", pb.Namespace))
	if status.DataStreamStatus != compliancev1alpha1.DataStreamValid {
		t.Errorf("the pods of others changed the bundle to %q: %s", status.DataStreamStatus, status.ErrorMessage)
	}
}

func TestRefusedBundleKeepsSameNamedWorkload(t *testing.T) {
	t.Setenv(common.AuthorizedNamespacesEnv, "")
	pb := opBundle()
	// The collision can be built in any operator namespace: "ocp4" in
	// "ci-op-test" and "ocp4-ci" in "op-test" both name their parser
	// "ocp4-ci-op-test-pp", like "ocp4" in "openshift-compliance" and
	// "ocp4-openshift" in "compliance" both name theirs
	// "ocp4-openshift-compliance-pp".
	head, tail, ok := strings.Cut(pb.Namespace, "-")
	if !ok {
		t.Skip("the operator namespace has no dash to split the names at")
	}
	tenant := &compliancev1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{
			Name:       pb.Name + "-" + head,
			Namespace:  tail,
			Finalizers: []string{compliancev1alpha1.ProfileBundleFinalizer},
		},
		Spec:   compliancev1alpha1.ProfileBundleSpec{ContentImage: "registry.example.com/other:latest", ContentFile: "other-ds.xml"},
		Status: compliancev1alpha1.ProfileBundleStatus{DataStreamStatus: compliancev1alpha1.DataStreamPending},
	}
	r := newBundleReconciler(t, pb, tenant)
	workload := r.newWorkloadForBundle(pb, pb.Spec.ContentImage)
	if err := r.Client.Create(context.TODO(), workload); err != nil {
		t.Fatal(err)
	}

	key := types.NamespacedName{Name: tenant.Name, Namespace: tenant.Namespace}
	if _, err := r.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key}); err != nil {
		t.Fatal(err)
	}
	found := &compliancev1alpha1.ProfileBundle{}
	if err := r.Client.Get(context.TODO(), key, found); err != nil {
		t.Fatal(err)
	}
	if found.Status.DataStreamStatus != compliancev1alpha1.DataStreamInvalid {
		t.Fatalf("the tenant bundle should be refused, got %q", found.Status.DataStreamStatus)
	}
	err := r.Client.Get(context.TODO(), types.NamespacedName{Name: workload.Name, Namespace: workload.Namespace}, &appsv1.Deployment{})
	if err != nil {
		t.Errorf("the operator namespace's parser is gone: %v", err)
	}
}

func TestRefusedBundleWarnsOnce(t *testing.T) {
	t.Setenv(common.AuthorizedNamespacesEnv, "")
	tenant := &compliancev1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{Name: "custom", Namespace: "tenant-ns", Finalizers: []string{compliancev1alpha1.ProfileBundleFinalizer}},
		Spec:       compliancev1alpha1.ProfileBundleSpec{ContentImage: "registry.example.com/other:latest", ContentFile: "other-ds.xml"},
		Status:     compliancev1alpha1.ProfileBundleStatus{DataStreamStatus: compliancev1alpha1.DataStreamPending},
	}
	r := newBundleReconciler(t, opBundle(), tenant)
	key := types.NamespacedName{Name: tenant.Name, Namespace: tenant.Namespace}
	for i := 0; i < 3; i++ {
		if _, err := r.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key}); err != nil {
			t.Fatal(err)
		}
	}
	events := r.Recorder.(*record.FakeRecorder).Events
	if n := len(events); n != 1 {
		t.Fatalf("want 1 event, got %d", n)
	}
	if e := <-events; !strings.Contains(e, "ProfileBundleNotAuthorized") || !strings.Contains(e, common.AuthorizedNamespacesEnv) {
		t.Errorf("unexpected event %q", e)
	}
}
