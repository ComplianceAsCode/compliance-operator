package profilebundle

import (
	"context"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compliancev1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
)

const (
	tenantNs      = "team-a"
	customImage   = "registry.example.com/custom/content:v1"
	trustedImage  = "registry.example.com/trusted/content:v1"
	ocp4File      = "ssg-ocp4-ds.xml"
	untrustedNote = "is not parsed: while tenant namespaces are restricted, they use the content of the ProfileBundle of the same name in namespace "
)

func newTestReconciler(t *testing.T, objs ...client.Object) *ReconcileProfileBundle {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := apis.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).
		WithStatusSubresource(&compliancev1alpha1.ProfileBundle{}).
		WithObjects(objs...).Build()
	return &ReconcileProfileBundle{Client: c, reader: c, Scheme: s}
}

func newBundle(ns, name, image, file string) *compliancev1alpha1.ProfileBundle {
	return &compliancev1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec:       compliancev1alpha1.ProfileBundleSpec{ContentImage: image, ContentFile: file},
	}
}

// withTenantPolicy sets TENANT_NAMESPACE_POLICY to value, and whether the
// built-in roles can write Compliance Operator resources, for the test.
func withTenantPolicy(t *testing.T, value string, rolesWritable bool) {
	t.Helper()
	common.SetTenantNamespacePolicy(value)
	common.SetBuiltinRolesWriteAccess(rolesWritable, nil)
	t.Cleanup(common.ResetTenantNamespacePolicy)
}

// reconcileBundle reconciles pb as many times as it takes the controller to
// get past adding its finalizer and initial status and to act on the content.
func reconcileBundle(t *testing.T, r *ReconcileProfileBundle, pb *compliancev1alpha1.ProfileBundle) {
	t.Helper()
	key := types.NamespacedName{Name: pb.Name, Namespace: pb.Namespace}
	for i := 0; i < 4; i++ {
		if _, err := r.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key}); err != nil {
			t.Fatalf("reconcile %d: %v", i, err)
		}
	}
}

func getBundle(t *testing.T, r *ReconcileProfileBundle, pb *compliancev1alpha1.ProfileBundle) *compliancev1alpha1.ProfileBundle {
	t.Helper()
	found := &compliancev1alpha1.ProfileBundle{}
	if err := r.Client.Get(context.TODO(), types.NamespacedName{Name: pb.Name, Namespace: pb.Namespace}, found); err != nil {
		t.Fatal(err)
	}
	return found
}

// parserWorkload returns the parser workload of pb, or nil if there is none.
func parserWorkload(t *testing.T, r *ReconcileProfileBundle, pb *compliancev1alpha1.ProfileBundle) *appsv1.Deployment {
	t.Helper()
	depl := &appsv1.Deployment{}
	err := r.Client.Get(context.TODO(), types.NamespacedName{
		Name: pb.Name + "-" + pb.Namespace + "-pp", Namespace: common.GetComplianceOperatorNamespace(),
	}, depl)
	if kerrors.IsNotFound(err) {
		return nil
	} else if err != nil {
		t.Fatal(err)
	}
	return depl
}

func contentImageOf(depl *appsv1.Deployment) string {
	for _, c := range depl.Spec.Template.Spec.InitContainers {
		if c.Name == utils.ContentContainerName {
			return c.Image
		}
	}
	return ""
}

func TestTenantBundleIsParsedWithTrustedContent(t *testing.T) {
	anchor := newBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, ocp4File)
	for name, pb := range map[string]*compliancev1alpha1.ProfileBundle{
		"the content of the same-named bundle in the operator namespace": newBundle(tenantNs, "ocp4", trustedImage, ocp4File),
		"the operator's default content image":                           newBundle(tenantNs, "rhel9", utils.GetComponentImage(utils.CONTENT), "ssg-rhel9-ds.xml"),
	} {
		t.Run(name, func(t *testing.T) {
			r := newTestReconciler(t, anchor, pb)
			reconcileBundle(t, r, pb)
			depl := parserWorkload(t, r, pb)
			if depl == nil {
				t.Fatal("the bundle must get a parser workload")
			}
			if got := contentImageOf(depl); got != pb.Spec.ContentImage {
				t.Errorf("the parser must run %s, got %s", pb.Spec.ContentImage, got)
			}
			if got := depl.Spec.Template.Labels[profileBundleNamespaceLabel]; got != tenantNs {
				t.Errorf("the parser pods must carry the bundle's namespace, got %q", got)
			}
			if got := getBundle(t, r, pb).Status.DataStreamStatus; got != compliancev1alpha1.DataStreamPending {
				t.Errorf("the bundle must wait for the parser, got %s", got)
			}
		})
	}
}

func TestTenantBundleWithOtherContentIsNotParsed(t *testing.T) {
	opNs := common.GetComplianceOperatorNamespace()
	anchor := newBundle(opNs, "ocp4", trustedImage, ocp4File)
	for name, tc := range map[string]struct {
		pb     *compliancev1alpha1.ProfileBundle
		policy string
		why    string
	}{
		"another image": {newBundle(tenantNs, "ocp4", customImage, ocp4File), "auto",
			"the spec of ProfileBundle " + opNs + "/ocp4 differs"},
		"another file of the image": {newBundle(tenantNs, "ocp4", trustedImage, "ssg-rhel9-ds.xml"), "auto",
			"the spec of ProfileBundle " + opNs + "/ocp4 differs"},
		"a bundle the operator namespace lacks": {newBundle(tenantNs, "custom", customImage, ocp4File), "auto",
			"there is no ProfileBundle " + opNs + "/custom"},
		"restricted": {newBundle(tenantNs, "custom", customImage, ocp4File), "restricted",
			"there is no ProfileBundle " + opNs + "/custom"},
	} {
		t.Run(name, func(t *testing.T) {
			// Role aggregation is on: tenant namespaces are restricted.
			withTenantPolicy(t, tc.policy, true)
			pb := tc.pb
			r := newTestReconciler(t, anchor, pb)
			reconcileBundle(t, r, pb)
			if parserWorkload(t, r, pb) != nil {
				t.Fatal("untrusted content must get no parser workload")
			}
			found := getBundle(t, r, pb)
			if found.Status.DataStreamStatus != compliancev1alpha1.DataStreamInvalid {
				t.Errorf("the bundle must be INVALID, got %s", found.Status.DataStreamStatus)
			}
			if cond := found.Status.Conditions.GetCondition("Ready"); cond == nil || cond.Reason != untrustedContentReason {
				t.Errorf("the Ready condition must say the content is untrusted, got %+v", cond)
			}
			for _, want := range []string{
				untrustedNote + opNs,
				tc.why,
				"a cluster administrator creates ProfileBundle " + pb.Name + " with that content in namespace " + opNs,
				"Tenant namespaces are restricted because ",
			} {
				if !strings.Contains(found.Status.ErrorMessage, want) {
					t.Errorf("the message must mention %q: %s", want, found.Status.ErrorMessage)
				}
			}
		})
	}
}

func TestUntrustedTenantBundleLosesItsParserWorkload(t *testing.T) {
	pb := newBundle(tenantNs, "custom", customImage, ocp4File)
	pb.Finalizers = []string{compliancev1alpha1.ProfileBundleFinalizer}
	pb.Status.DataStreamStatus = compliancev1alpha1.DataStreamValid
	r := newTestReconciler(t, pb)
	// The workload an earlier release created for the bundle.
	if err := r.Client.Create(context.TODO(), r.newWorkloadForBundle(pb, customImage)); err != nil {
		t.Fatal(err)
	}
	reconcileBundle(t, r, pb)
	if parserWorkload(t, r, pb) != nil {
		t.Fatal("the workload must be deleted, or its pod would run the content again when it restarts")
	}
	if got := getBundle(t, r, pb).Status.DataStreamStatus; got != compliancev1alpha1.DataStreamInvalid {
		t.Errorf("the bundle must be INVALID, got %s", got)
	}
}

func TestBundleWithAnyContentIsParsedInTheOperatorNamespaceOrWhenNotRestricted(t *testing.T) {
	for name, tc := range map[string]struct {
		pb       *compliancev1alpha1.ProfileBundle
		policy   string
		writable bool
	}{
		"the operator namespace":                             {newBundle(common.GetComplianceOperatorNamespace(), "custom", customImage, ocp4File), "auto", true},
		"the operator namespace, when restricted":            {newBundle(common.GetComplianceOperatorNamespace(), "custom", customImage, ocp4File), "restricted", true},
		"a tenant namespace, when unrestricted":              {newBundle(tenantNs, "custom", customImage, ocp4File), "unrestricted", true},
		"a tenant namespace, auto with role aggregation off": {newBundle(tenantNs, "custom", customImage, ocp4File), "auto", false},
	} {
		t.Run(name, func(t *testing.T) {
			withTenantPolicy(t, tc.policy, tc.writable)
			r := newTestReconciler(t, tc.pb)
			reconcileBundle(t, r, tc.pb)
			depl := parserWorkload(t, r, tc.pb)
			if depl == nil {
				t.Fatal("the bundle must get a parser workload")
			}
			if got := contentImageOf(depl); got != customImage {
				t.Errorf("the parser must run %s, got %s", customImage, got)
			}
		})
	}
}

func TestTenantBundleIsParsedOnceItsContentIsTrusted(t *testing.T) {
	pb := newBundle(tenantNs, "custom", customImage, ocp4File)
	r := newTestReconciler(t, pb)
	reconcileBundle(t, r, pb)
	if parserWorkload(t, r, pb) != nil {
		t.Fatal("untrusted content must get no parser workload")
	}

	// An administrator creates the bundle in the operator namespace.
	anchor := newBundle(common.GetComplianceOperatorNamespace(), "custom", customImage, ocp4File)
	if err := r.Client.Create(context.TODO(), anchor); err != nil {
		t.Fatal(err)
	}
	requests := tenantBundlesNamedLike(r.Client)(context.TODO(), anchor)
	if len(requests) != 1 || requests[0].Namespace != tenantNs || requests[0].Name != pb.Name {
		t.Fatalf("the tenant bundle must be reconciled again, got %v", requests)
	}
	reconcileBundle(t, r, pb)
	if parserWorkload(t, r, pb) == nil {
		t.Fatal("the bundle must get a parser workload")
	}
	found := getBundle(t, r, pb)
	if found.Status.DataStreamStatus != compliancev1alpha1.DataStreamPending || found.Status.ErrorMessage != "" {
		t.Errorf("the bundle must wait for the parser, got %s %q", found.Status.DataStreamStatus, found.Status.ErrorMessage)
	}
}

func TestOperatorNamespaceBundleChangesReachTenantBundles(t *testing.T) {
	pred := operatorNamespaceBundleContentChanged()
	opPB := newBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, ocp4File)
	tenantPB := newBundle(tenantNs, "ocp4", trustedImage, ocp4File)
	if !pred.Create(event.CreateEvent{Object: opPB}) || !pred.Delete(event.DeleteEvent{Object: opPB}) {
		t.Error("creating or deleting a bundle in the operator namespace must reconcile the tenant bundles")
	}
	if pred.Create(event.CreateEvent{Object: tenantPB}) {
		t.Error("a tenant bundle is reconciled by its own watch only")
	}
	changed := opPB.DeepCopy()
	changed.Spec.ContentImage = customImage
	if !pred.Update(event.UpdateEvent{ObjectOld: opPB, ObjectNew: changed}) {
		t.Error("a content change in the operator namespace must reconcile the tenant bundles")
	}
	statusOnly := opPB.DeepCopy()
	statusOnly.Status.DataStreamStatus = compliancev1alpha1.DataStreamValid
	if pred.Update(event.UpdateEvent{ObjectOld: opPB, ObjectNew: statusOnly}) {
		t.Error("a status change doesn't change what a tenant bundle may parse")
	}

	r := newTestReconciler(t, opPB, tenantPB, newBundle("team-b", "rhcos4", trustedImage, ocp4File))
	requests := tenantBundlesNamedLike(r.Client)(context.TODO(), opPB)
	if len(requests) != 1 || requests[0].Namespace != tenantNs {
		t.Errorf("only the same-named tenant bundle must be reconciled, got %v", requests)
	}
}

func TestParserPodsOfSameNamedBundleInAnotherNamespaceAreIgnored(t *testing.T) {
	opNs := common.GetComplianceOperatorNamespace()
	pb := newBundle(opNs, "ocp4", trustedImage, ocp4File)
	pb.Finalizers = []string{compliancev1alpha1.ProfileBundleFinalizer}
	pb.Status.DataStreamStatus = compliancev1alpha1.DataStreamValid
	r := newTestReconciler(t, pb)
	if err := r.Client.Create(context.TODO(), r.newWorkloadForBundle(pb, trustedImage)); err != nil {
		t.Fatal(err)
	}
	// The newest parser pod with the bundle's name belongs to a bundle of the
	// same name in another namespace, and its content image can't be pulled.
	other := newBundle(tenantNs, "ocp4", trustedImage, ocp4File)
	otherPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "ocp4-team-a-pp-1", Namespace: opNs,
			Labels:            r.newWorkloadForBundle(other, trustedImage).Spec.Template.Labels,
			CreationTimestamp: metav1.Now(),
		},
		Status: corev1.PodStatus{InitContainerStatuses: []corev1.ContainerStatus{{
			Name:  utils.ContentContainerName,
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}},
		}}},
	}
	ownPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "ocp4-openshift-compliance-pp-1", Namespace: opNs,
			Labels: r.newWorkloadForBundle(pb, trustedImage).Spec.Template.Labels,
		},
	}
	for _, pod := range []*corev1.Pod{otherPod, ownPod} {
		if err := r.Client.Create(context.TODO(), pod); err != nil {
			t.Fatal(err)
		}
	}
	reconcileBundle(t, r, pb)
	if got := getBundle(t, r, pb).Status.DataStreamStatus; got != compliancev1alpha1.DataStreamValid {
		t.Errorf("the pod of the other namespace's bundle must not decide this bundle's status, got %s", got)
	}

	// The other bundle sees its own pod.
	other.Finalizers = []string{compliancev1alpha1.ProfileBundleFinalizer}
	other.Status.DataStreamStatus = compliancev1alpha1.DataStreamPending
	otherAnchorless := newTestReconciler(t, pb, other)
	for _, obj := range []client.Object{otherAnchorless.newWorkloadForBundle(other, trustedImage), otherPod} {
		obj.SetResourceVersion("")
		if err := otherAnchorless.Client.Create(context.TODO(), obj); err != nil {
			t.Fatal(err)
		}
	}
	reconcileBundle(t, otherAnchorless, other)
	if got := getBundle(t, otherAnchorless, other).Status.DataStreamStatus; got != compliancev1alpha1.DataStreamInvalid {
		t.Errorf("the other bundle must be INVALID because of its own pod, got %s", got)
	}
}

func TestBundleDoesNotTakeOverAnotherBundlesWorkload(t *testing.T) {
	opNs := common.GetComplianceOperatorNamespace()
	// "ocp4-openshift" in namespace "compliance" and "ocp4" in namespace
	// "openshift-compliance" both map to the workload name
	// ocp4-openshift-compliance-pp.
	owner := newBundle(opNs, "ocp4", trustedImage, ocp4File)
	pb := newBundle("compliance", "ocp4-openshift", trustedImage, ocp4File)
	pb.Finalizers = []string{compliancev1alpha1.ProfileBundleFinalizer}
	pb.Status.DataStreamStatus = compliancev1alpha1.DataStreamPending
	withTenantPolicy(t, "unrestricted", false)
	r := newTestReconciler(t, owner, pb)
	ownersWorkload := r.newWorkloadForBundle(owner, trustedImage)
	if ownersWorkload.Name != r.newWorkloadForBundle(pb, trustedImage).Name {
		t.Fatal("the test needs two bundles with the same workload name")
	}
	if err := r.Client.Create(context.TODO(), ownersWorkload); err != nil {
		t.Fatal(err)
	}

	pb.Spec.ContentImage = customImage
	if err := r.Client.Update(context.TODO(), pb); err != nil {
		t.Fatal(err)
	}
	reconcileBundle(t, r, pb)
	if got := contentImageOf(parserWorkload(t, r, owner)); got != trustedImage {
		t.Errorf("the workload of the other bundle must be left alone, got image %s", got)
	}
	found := getBundle(t, r, pb)
	if cond := found.Status.Conditions.GetCondition("Ready"); found.Status.DataStreamStatus != compliancev1alpha1.DataStreamInvalid ||
		cond == nil || cond.Reason != workloadConflictReason {
		t.Errorf("the bundle must say its workload name is taken, got %s %+v", found.Status.DataStreamStatus, cond)
	}

	// Deleting the bundle leaves the other bundle's workload alone too.
	if err := r.profileBundleDeleteHandler(found, log); err != nil {
		t.Fatal(err)
	}
	if parserWorkload(t, r, owner) == nil {
		t.Error("deleting a bundle must not delete the workload of another bundle")
	}
}

func TestWorkloadNeedsUpdateWithoutNamespaceLabel(t *testing.T) {
	r := &ReconcileProfileBundle{}
	pb := newBundle(tenantNs, "ocp4", trustedImage, ocp4File)
	depl := r.newWorkloadForBundle(pb, trustedImage)
	if workloadNeedsUpdate(pb, trustedImage, depl) {
		t.Fatal("a current workload must not be updated")
	}
	if _, ok := depl.Spec.Selector.MatchLabels[profileBundleNamespaceLabel]; ok {
		t.Error("the selector of existing workloads can't change, so the new label must not be in it")
	}
	if !ownsWorkload(depl, pb) {
		t.Error("the bundle must own its workload")
	}
	// A workload created before the label existed.
	delete(depl.Spec.Template.Labels, profileBundleNamespaceLabel)
	delete(depl.Labels, profileBundleNamespaceLabel)
	if !workloadNeedsUpdate(pb, trustedImage, depl) {
		t.Error("a workload whose pods don't carry the namespace must be updated")
	}
	if !ownsWorkload(depl, pb) {
		t.Error("the bundle must own its workload from before the label existed")
	}
	if ownsWorkload(depl, newBundle(tenantNs, "rhcos4", trustedImage, ocp4File)) {
		t.Error("a workload belongs to the bundle it is labeled with")
	}
}
