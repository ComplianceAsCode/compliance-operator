package scansettingbinding

import (
	"context"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// profileBundleMapper maps a ProfileBundle to the ScanSettingBindings in its
// namespace.
//
// A binding copies the content image and content file of the bundle its
// profiles belong to into the ComplianceSuite it generates, and the suite
// passes them on to its scans. A scan is only started if that pair still
// matches a ProfileBundle, so the bindings have to be reconciled when a bundle
// is pointed at other content. Otherwise the scans keep the previous image
// until something else happens to reconcile the binding, and their next run
// is rejected.
//
// All bindings of the namespace are enqueued: one that uses another bundle
// generates the same suite as before and leaves it alone. The bindings of
// tenant namespaces take their content from the bundles of the operator
// namespace, so a bundle there enqueues the bindings of all namespaces.
type profileBundleMapper struct {
	client.Client
}

func (s *profileBundleMapper) Map(ctx context.Context, obj client.Object) []reconcile.Request {
	var requests []reconcile.Request

	var opts []client.ListOption
	if common.IsTenantNamespace(obj.GetNamespace()) {
		opts = append(opts, client.InNamespace(obj.GetNamespace()))
	}
	ssbList := v1alpha1.ScanSettingBindingList{}
	if err := s.List(ctx, &ssbList, opts...); err != nil {
		return requests
	}

	for _, ssb := range ssbList.Items {
		objKey := types.NamespacedName{
			Name:      ssb.GetName(),
			Namespace: ssb.GetNamespace(),
		}
		requests = append(requests, reconcile.Request{NamespacedName: objKey})
	}

	return requests
}

// profileBundleContentChanged lets through the ProfileBundle events that can
// change what a binding copies from the bundle:
//
//   - an update of the content image or the content file,
//   - a bundle that is created. It may replace one that was deleted and point at
//     other content: kubectl replace --force and GitOps tools that re-create
//     objects never show up as an update. The bundles that exist when the
//     operator starts arrive this way too, when every binding is reconciled
//     anyway.
//
// Status updates of the bundle are left out: a binding that finds its bundle
// still being processed, as a new one is, already requeues itself until the
// bundle is valid. A deleted bundle is left out because its bindings can't be
// generated without it.
func profileBundleContentChanged() predicate.Funcs {
	return predicate.Funcs{
		CreateFunc:  func(event.CreateEvent) bool { return true },
		DeleteFunc:  func(event.DeleteEvent) bool { return false },
		GenericFunc: func(event.GenericEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldPB, ok := e.ObjectOld.(*v1alpha1.ProfileBundle)
			if !ok {
				return false
			}
			newPB, ok := e.ObjectNew.(*v1alpha1.ProfileBundle)
			if !ok {
				return false
			}
			return oldPB.Spec.ContentImage != newPB.Spec.ContentImage ||
				oldPB.Spec.ContentFile != newPB.Spec.ContentFile
		},
	}
}
