package profilebundle

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	compliancev1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

func reconcileOnce(t *testing.T, r *ReconcileProfileBundle, pb *compliancev1alpha1.ProfileBundle) {
	t.Helper()
	key := types.NamespacedName{Name: pb.Name, Namespace: pb.Namespace}
	if _, err := r.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key}); err != nil {
		t.Fatal(err)
	}
}

// setParsed marks pb VALID, as its parser does when it is done, and adds the
// pod of its parser workload, whose parser finished.
func setParsed(t *testing.T, r *ReconcileProfileBundle, pb *compliancev1alpha1.ProfileBundle) {
	t.Helper()
	found := getBundle(t, r, pb)
	found.Status.DataStreamStatus = compliancev1alpha1.DataStreamValid
	found.Status.SetConditionReady()
	if err := r.Client.Status().Update(context.TODO(), found); err != nil {
		t.Fatal(err)
	}
	labels := getWorkloadLabels(pb)
	labels[profileBundleNamespaceLabel] = pb.Namespace
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: pb.Name + "-" + pb.Namespace + "-pp-pod", Namespace: common.GetComplianceOperatorNamespace(), Labels: labels},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			InitContainerStatuses: []corev1.ContainerStatus{{
				Name:  "profileparser",
				Ready: true,
				State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0}},
			}},
		},
	}
	if err := r.Client.Create(context.TODO(), pod); err != nil {
		t.Fatal(err)
	}
}

func markedForReparse(t *testing.T, r *ReconcileProfileBundle, pb *compliancev1alpha1.ProfileBundle) bool {
	t.Helper()
	depl := parserWorkload(t, r, pb)
	if depl == nil {
		t.Fatal("the bundle must have a parser workload")
	}
	_, ok := depl.Annotations[reparseWhenUnrestrictedAnnotation]
	return ok
}

func expectStatus(t *testing.T, r *ReconcileProfileBundle, pb *compliancev1alpha1.ProfileBundle, want compliancev1alpha1.DataStreamStatusType, why string) {
	t.Helper()
	if got := getBundle(t, r, pb).Status.DataStreamStatus; got != want {
		t.Fatalf("%s: the bundle must be %s, got %s", why, want, got)
	}
}

// TestTenantBundleIsParsedAgainWhenTheRestrictionLifts: the users of a tenant
// namespace can change the Profiles, Rules and Variables of a bundle while
// tenant namespaces are restricted, so a bundle with content tenants may use
// is parsed again when the restriction lifts, which writes them again. Bundles
// that stay inert have no parser workload (see expectRefused).
func TestTenantBundleIsParsedAgainWhenTheRestrictionLifts(t *testing.T) {
	for name, created := range map[string]string{
		"workload created while restricted":       "restricted",
		"workload created before the restriction": "unrestricted",
	} {
		t.Run(name, func(t *testing.T) {
			// OLM role aggregation is on or off.
			withTenantPolicy(t, "auto", created == "restricted")
			anchor := newBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, ocp4File)
			pb := newBundle(tenantNs, "ocp4", trustedImage, ocp4File)
			r := newTestReconciler(t, anchor, pb)
			reconcileBundle(t, r, pb)
			setParsed(t, r, pb)
			reconcileBundle(t, r, pb)
			if created == "unrestricted" {
				if markedForReparse(t, r, pb) {
					t.Fatal("the workload must not be marked while tenant namespaces are not restricted")
				}
				common.SetBuiltinRolesWriteAccess(true, nil)
				reconcileBundle(t, r, pb)
			}
			if !markedForReparse(t, r, pb) {
				t.Fatal("the workload must be marked while tenant namespaces are restricted")
			}
			expectStatus(t, r, pb, compliancev1alpha1.DataStreamValid, "while restricted")

			common.SetBuiltinRolesWriteAccess(false, nil)
			reconcileOnce(t, r, pb)
			expectStatus(t, r, pb, compliancev1alpha1.DataStreamPending, "when the restriction lifts")
			if markedForReparse(t, r, pb) {
				t.Error("the mark must be removed")
			}
			reconcileOnce(t, r, pb)
			if parserWorkload(t, r, pb).Spec.Template.Annotations["compliance.openshift.io/restart"] == "" {
				t.Error("the parser must be restarted")
			}

			// Once parsed, it isn't parsed again.
			found := getBundle(t, r, pb)
			found.Status.DataStreamStatus = compliancev1alpha1.DataStreamValid
			if err := r.Client.Status().Update(context.TODO(), found); err != nil {
				t.Fatal(err)
			}
			reconcileBundle(t, r, pb)
			expectStatus(t, r, pb, compliancev1alpha1.DataStreamValid, "after parsing again")
		})
	}
}

// TestMarkingTheWorkloadGoesOnWithTheReconcile: nothing watches the parser
// workloads, so a workload that is marked when the restriction applies is
// also updated in the same pass if it needs to be, for example after an
// upgrade.
func TestMarkingTheWorkloadGoesOnWithTheReconcile(t *testing.T) {
	withTenantPolicy(t, "auto", true)
	anchor := newBundle(common.GetComplianceOperatorNamespace(), "ocp4", trustedImage, ocp4File)
	pb := newBundle(tenantNs, "ocp4", trustedImage, ocp4File)
	pb.Finalizers = []string{compliancev1alpha1.ProfileBundleFinalizer}
	pb.Status.DataStreamStatus = compliancev1alpha1.DataStreamValid
	r := newTestReconciler(t, anchor, pb)
	// A workload of an earlier release: unmarked, and its pods don't carry
	// the bundle's namespace.
	old := r.newWorkloadForBundle(pb, trustedImage)
	delete(old.Spec.Template.Labels, profileBundleNamespaceLabel)
	if err := r.Client.Create(context.TODO(), old); err != nil {
		t.Fatal(err)
	}

	reconcileOnce(t, r, pb)
	if !markedForReparse(t, r, pb) {
		t.Error("the workload must be marked")
	}
	if got := parserWorkload(t, r, pb).Spec.Template.Labels[profileBundleNamespaceLabel]; got != tenantNs {
		t.Errorf("the workload must be updated in the same pass, got namespace label %q", got)
	}
	expectStatus(t, r, pb, compliancev1alpha1.DataStreamPending, "the workload was updated")
}

func TestBundleIsNotParsedAgainWithoutATenantRestriction(t *testing.T) {
	opNs := common.GetComplianceOperatorNamespace()
	for name, tc := range map[string]struct {
		pb      *compliancev1alpha1.ProfileBundle
		policy  string
		watched bool
	}{
		"operator namespace":             {newBundle(opNs, "ocp4", trustedImage, ocp4File), "restricted", true},
		"tenant namespace, unrestricted": {newBundle(tenantNs, "ocp4", customImage, ocp4File), "unrestricted", true},
		"other namespace, AllNamespaces": {newBundle(tenantNs, "ocp4", customImage, ocp4File), "restricted", false},
	} {
		t.Run(name, func(t *testing.T) {
			withTenantPolicy(t, tc.policy, true)
			common.SetTenantNamespacesWatched(tc.watched)
			r := newTestReconciler(t, tc.pb)
			reconcileBundle(t, r, tc.pb)
			setParsed(t, r, tc.pb)
			reconcileBundle(t, r, tc.pb)
			if markedForReparse(t, r, tc.pb) {
				t.Error("the workload must not be marked")
			}
			common.SetBuiltinRolesWriteAccess(false, nil)
			reconcileBundle(t, r, tc.pb)
			expectStatus(t, r, tc.pb, compliancev1alpha1.DataStreamValid, "the roles changed")
		})
	}
}
