package utils

import (
	"context"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	runtimeclient "sigs.k8s.io/controller-runtime/pkg/client"
)

// HasOperatorNamespaceBundle reports whether a ProfileBundle of the operator
// namespace satisfies match. Namespaces that aren't authorized may only use
// content that such a bundle defines.
func HasOperatorNamespaceBundle(c runtimeclient.Reader, match func(compv1alpha1.ProfileBundleSpec) bool) (bool, error) {
	bundles := &compv1alpha1.ProfileBundleList{}
	if err := c.List(context.TODO(), bundles, runtimeclient.InNamespace(common.GetComplianceOperatorNamespace())); err != nil {
		return false, err
	}
	for i := range bundles.Items {
		if match(bundles.Items[i].Spec) {
			return true, nil
		}
	}
	return false, nil
}
