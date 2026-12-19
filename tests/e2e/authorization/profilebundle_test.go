package authorization_e2e

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/tests/e2e/framework"
)

// newProfileBundle returns a ProfileBundle that parses the ocp4 content of
// the given image.
func newProfileBundle(ns, name, contentImage string) *compv1alpha1.ProfileBundle {
	return &compv1alpha1.ProfileBundle{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: compv1alpha1.ProfileBundleSpec{
			ContentImage: contentImage,
			ContentFile:  framework.OcpContentFile,
		},
	}
}

// tenantProfileBundleIsRefused checks the ProfileBundle check: a bundle of an
// unauthorized tenant namespace whose content no ProfileBundle of the
// operator namespace defines is not parsed and its parser workload doesn't
// run, while one whose spec matches the operator namespace's bundle is.
func tenantProfileBundleIsRefused(t *testing.T, ns string) {
	f := framework.Global
	pb := newProfileBundle(ns, "custom-content", foreignContentImage())
	if err := f.Client.Create(context.TODO(), pb, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Client.Delete(context.TODO(), pb); err != nil {
			t.Logf("deleting the ProfileBundle: %v", err)
		}
	})
	found, err := f.WaitForProfileBundleMessage(ns, pb.Name, "requires authorization")
	if err != nil {
		t.Fatal(err)
	}
	if found.Status.DataStreamStatus != compv1alpha1.DataStreamInvalid {
		t.Fatalf("the refused ProfileBundle is %s", found.Status.DataStreamStatus)
	}
	if !contains(found.Status.ErrorMessage, "Parsing content that no ProfileBundle of the operator namespace defines") ||
		!contains(found.Status.ErrorMessage, framework.AuthorizedNamespacesEnvVar) {
		t.Fatalf("the refusal doesn't say how to authorize the namespace: %q", found.Status.ErrorMessage)
	}
	if err := f.WaitForEvent(ns, pb.Name, "ProfileBundleNotAuthorized"); err != nil {
		t.Fatal(err)
	}
	f.AssertNoParserDeployment(t, pb.Name, ns)

	// A bundle whose spec matches the operator namespace's is parsed: the
	// users of the tenant namespace can't sneak content past the check.
	same := newProfileBundle(ns, "same-as-ocp4", contentImagePath)
	if err := f.Client.Create(context.TODO(), same, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Client.Delete(context.TODO(), same); err != nil {
			t.Logf("deleting the ProfileBundle: %v", err)
		}
	})
	if err := f.WaitForProfileBundleStatusInNamespace(same.Name, ns, compv1alpha1.DataStreamValid); err != nil {
		t.Fatal(err)
	}
}
