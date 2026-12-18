package profilebundle

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	compliancev1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
)

// TestNewWorkloadForBundleUsesRecreateStrategy guards against the profileparser
// Deployment reverting to the default RollingUpdate strategy. The profileparser
// init container writes the ProfileBundle status; under RollingUpdate the old
// pod (e.g. still crash-looping on a bad content image) keeps running alongside
// the new pod that parses the fixed image, so the two race to set the status
// and can leave the ProfileBundle stuck non-VALID. Recreate guarantees a single
// parser pod at a time.
func TestNewWorkloadForBundleUsesRecreateStrategy(t *testing.T) {
	r := &ReconcileProfileBundle{}
	pb := &compliancev1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-pb",
			Namespace: "openshift-compliance",
		},
		Spec: compliancev1alpha1.ProfileBundleSpec{
			ContentImage: "example.com/content:from",
			ContentFile:  "ssg-ocp4-ds.xml",
		},
	}

	depl := r.newWorkloadForBundle(pb, pb.Spec.ContentImage)

	if got := depl.Spec.Strategy.Type; got != appsv1.RecreateDeploymentStrategyType {
		t.Errorf("expected profileparser Deployment to use %q strategy, got %q",
			appsv1.RecreateDeploymentStrategyType, got)
	}
}

// TestProfileParserPodTemplateCarriesNetworkPolicyMarker verifies the
// profileparser pod template carries the operand NetworkPolicy marker, and that
// the marker does not leak into the immutable Deployment selector.
func TestProfileParserPodTemplateCarriesNetworkPolicyMarker(t *testing.T) {
	r := &ReconcileProfileBundle{}
	pb := &compliancev1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-pb",
			Namespace: "openshift-compliance",
		},
		Spec: compliancev1alpha1.ProfileBundleSpec{
			ContentImage: "example.com/content:v1",
			ContentFile:  "ssg-ocp4-ds.xml",
		},
	}
	depl := r.newWorkloadForBundle(pb, "example.com/content:v1")

	if v, ok := depl.Spec.Template.ObjectMeta.Labels[compliancev1alpha1.NetworkPolicyOperandLabel]; !ok || v != "" {
		t.Errorf("profileparser pod template missing NetworkPolicy marker (labels=%v)",
			depl.Spec.Template.ObjectMeta.Labels)
	}
	if _, ok := depl.Spec.Selector.MatchLabels[compliancev1alpha1.NetworkPolicyOperandLabel]; ok {
		t.Error("profileparser Deployment selector must not carry the NetworkPolicy marker")
	}
}

// TestProfileParserRunsContentImageWithoutToken verifies the content image runs
// without the profileparser service account token, while the parser keeps it.
func TestProfileParserRunsContentImageWithoutToken(t *testing.T) {
	r := &ReconcileProfileBundle{}
	pb := &compliancev1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{Name: "test-pb", Namespace: "openshift-compliance"},
		Spec: compliancev1alpha1.ProfileBundleSpec{
			ContentImage: "example.com/content:v1",
			ContentFile:  "ssg-ocp4-ds.xml",
		},
	}
	spec := r.newWorkloadForBundle(pb, "example.com/content:v1").Spec.Template.Spec

	if spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken {
		t.Error("automatic token mount must be off")
	}
	sawContent := false
	for _, c := range append(append([]corev1.Container{}, spec.InitContainers...), spec.Containers...) {
		hasToken := false
		for _, m := range c.VolumeMounts {
			if m.MountPath == utils.ServiceAccountTokenMountPath {
				hasToken = true
			}
		}
		if c.Name == utils.ContentContainerName {
			sawContent = true
			if hasToken {
				t.Error("the content container must not get the service account token")
			}
		} else if !hasToken {
			t.Errorf("container %q must keep the service account token", c.Name)
		}
	}
	if !sawContent {
		t.Error("no content container found")
	}
}

// TestWorkloadNeedsUpdateDetectsContentContainerWithToken verifies that a
// workload whose content container can still get the token is updated, even
// when its images and commands have not changed.
func TestWorkloadNeedsUpdateDetectsContentContainerWithToken(t *testing.T) {
	r := &ReconcileProfileBundle{}
	image := "example.com/content:v1"
	pb := &compliancev1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{Name: "test-pb", Namespace: "openshift-compliance"},
		Spec: compliancev1alpha1.ProfileBundleSpec{
			ContentImage: image,
			ContentFile:  "ssg-ocp4-ds.xml",
		},
	}
	current := r.newWorkloadForBundle(pb, image)
	if workloadNeedsUpdate(pb, image, current) {
		t.Fatal("a workload built by this operator must not be updated")
	}

	automount := true
	for name, change := range map[string]func(*corev1.PodSpec){
		"automatic token mount unset (as earlier releases created it)": func(s *corev1.PodSpec) {
			s.AutomountServiceAccountToken = nil
		},
		"automatic token mount on": func(s *corev1.PodSpec) {
			s.AutomountServiceAccountToken = &automount
		},
		"token mounted into the content container": func(s *corev1.PodSpec) {
			for i := range s.InitContainers {
				if s.InitContainers[i].Name == utils.ContentContainerName {
					s.InitContainers[i].VolumeMounts = append(s.InitContainers[i].VolumeMounts,
						corev1.VolumeMount{Name: utils.ServiceAccountTokenVolumeName, MountPath: utils.ServiceAccountTokenMountPath})
				}
			}
		},
	} {
		depl := current.DeepCopy()
		change(&depl.Spec.Template.Spec)
		if !workloadNeedsUpdate(pb, image, depl) {
			t.Errorf("%s: the workload must be updated", name)
		}
	}
}

func TestWorkloadNeedsUpdateDetectsCELContentFileChange(t *testing.T) {
	image := "example.com/content:v1"
	operatorImage := utils.GetComponentImage(utils.OPERATOR)

	pbNoCEL := &compliancev1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ocp4",
			Namespace: "openshift-compliance",
		},
		Spec: compliancev1alpha1.ProfileBundleSpec{
			ContentImage: image,
			ContentFile:  "ssg-ocp4-ds.xml",
		},
	}
	pbWithCEL := pbNoCEL.DeepCopy()
	pbWithCEL.Spec.CELContentFile = "ocp4-cel-content.yaml"

	deplFromNoCEL := &appsv1.Deployment{
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{profileBundleNamespaceLabel: pbNoCEL.Namespace},
				},
				Spec: corev1.PodSpec{
					InitContainers: []corev1.Container{
						{
							Name:    utils.ContentContainerName,
							Image:   image,
							Command: []string{"sh", "-c", contentCopyCommand(pbNoCEL)},
						},
						{
							Name:    "profileparser",
							Image:   operatorImage,
							Command: profileparserCommand(pbNoCEL),
						},
					},
				},
			},
		},
	}

	utils.MountServiceAccountTokenExcept(&deplFromNoCEL.Spec.Template.Spec, utils.ContentContainerName)

	if workloadNeedsUpdate(pbNoCEL, image, deplFromNoCEL) {
		t.Error("workloadNeedsUpdate should return false when spec matches deployment")
	}

	if !workloadNeedsUpdate(pbWithCEL, image, deplFromNoCEL) {
		t.Error("workloadNeedsUpdate should return true when celContentFile was added but deployment still has old commands")
	}
}

func TestValidateContentFiles(t *testing.T) {
	tests := []struct {
		name, content, cel string
		wantErr            bool
	}{
		{"plain", "ssg-ocp4-ds.xml", "", false},
		{"plain with cel", "ssg-ocp4-ds.xml", "ocp4-cel-content.yaml", false},
		{"injection in contentFile", "x; id", "", true},
		{"command substitution", "$(id).xml", "", true},
		{"traversal", "../../etc/passwd", "", true},
		{"empty contentFile", "", "", true},
		{"injection in celContentFile", "ssg-ocp4-ds.xml", "a`id`", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pb := &compliancev1alpha1.ProfileBundle{Spec: compliancev1alpha1.ProfileBundleSpec{
				ContentFile: tc.content, CELContentFile: tc.cel}}
			if err := validateContentFiles(pb); (err != nil) != tc.wantErr {
				t.Fatalf("validateContentFiles() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
