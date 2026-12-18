package profilebundle

import (
	"context"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"

	// #nosec G505

	"fmt"
	"path"
	"strings"

	compliancev1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
	"github.com/go-logr/logr"
	ocpimg "github.com/openshift/api/image/v1"
	"github.com/openshift/library-go/pkg/image/reference"
	ocptrigger "github.com/openshift/library-go/pkg/image/trigger"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

var log = logf.Log.WithName("profilebundlectrl")

var oneReplica int32 = 1

const (
	// profileBundleNamespaceLabel holds the namespace of the ProfileBundle a
	// parser workload belongs to. The workloads of all namespaces run in the
	// operator namespace, and bundles in two namespaces can have the same name.
	profileBundleNamespaceLabel = "profile-bundle-namespace"

	// untrustedContentReason is the reason of the Ready condition of a
	// ProfileBundle whose content the operator doesn't parse.
	untrustedContentReason compliancev1alpha1.ConditionReason = "UntrustedContent"
	// workloadConflictReason is the reason of the Ready condition of a
	// ProfileBundle whose parser workload name is taken by another bundle.
	workloadConflictReason compliancev1alpha1.ConditionReason = "WorkloadConflict"

	// reparseWhenUnrestrictedAnnotation marks the parser workload of a
	// ProfileBundle in a tenant namespace that exists while tenant namespaces
	// are restricted. The users of the namespace can change the Profiles,
	// Rules and Variables of the bundle then, so it is parsed again when the
	// restriction lifts, which writes them again from its content.
	reparseWhenUnrestrictedAnnotation = "compliance.openshift.io/reparse-when-unrestricted"
)

func (r *ReconcileProfileBundle) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&compliancev1alpha1.ProfileBundle{}).
		Complete(r)
}

// Add creates a new ProfileBundle Controller and adds it to the Manager. The Manager will set fields on the Controller
// and Start it when the Manager is Started.
func Add(mgr manager.Manager, met *metrics.Metrics, si utils.CtlplaneSchedulingInfo, _ *kubernetes.Clientset) error {
	return add(mgr, newReconciler(mgr, met, si))
}

// newReconciler returns a new reconcile.Reconciler
func newReconciler(mgr manager.Manager, met *metrics.Metrics, si utils.CtlplaneSchedulingInfo) reconcile.Reconciler {
	return &ReconcileProfileBundle{
		Client:         mgr.GetClient(),
		Scheme:         mgr.GetScheme(),
		reader:         mgr.GetAPIReader(),
		Metrics:        met,
		schedulingInfo: si,
	}
}

// add adds a new Controller to mgr with r as the reconcile.Reconciler
func add(mgr manager.Manager, r reconcile.Reconciler) error {
	// Whether a bundle in a tenant namespace is parsed depends on the
	// same-named bundle in the operator namespace, so tenant bundles are
	// reconciled again when it changes.
	// Which content they may parse also depends on whether tenant namespaces
	// are restricted.
	return ctrl.NewControllerManagedBy(mgr).
		Named("profilebundle-controller").
		For(&compliancev1alpha1.ProfileBundle{}).
		Watches(&compliancev1alpha1.ProfileBundle{},
			handler.EnqueueRequestsFromMapFunc(tenantBundlesNamedLike(mgr.GetClient())),
			builder.WithPredicates(operatorNamespaceBundleContentChanged())).
		WatchesRawSource(common.TenantRestrictionSource(mgr.GetClient(), func() client.ObjectList {
			return &compliancev1alpha1.ProfileBundleList{}
		})).
		Complete(r)
}

// tenantBundlesNamedLike maps a ProfileBundle to the bundles of the same name
// in the tenant namespaces.
func tenantBundlesNamedLike(c client.Reader) handler.MapFunc {
	return func(ctx context.Context, obj client.Object) []reconcile.Request {
		pbs := &compliancev1alpha1.ProfileBundleList{}
		if err := c.List(ctx, pbs); err != nil {
			log.Error(err, "Couldn't list the ProfileBundles named like a changed ProfileBundle", "ProfileBundle.Name", obj.GetName())
			return nil
		}
		var requests []reconcile.Request
		for _, pb := range pbs.Items {
			if pb.Name == obj.GetName() && common.IsTenantNamespace(pb.Namespace) {
				requests = append(requests, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: pb.Name, Namespace: pb.Namespace},
				})
			}
		}
		return requests
	}
}

// operatorNamespaceBundleContentChanged lets through the events of
// ProfileBundles in the operator namespace that can change which content a
// tenant bundle of the same name may parse.
func operatorNamespaceBundleContentChanged() predicate.Funcs {
	inOperatorNamespace := func(obj client.Object) bool {
		return !common.IsTenantNamespace(obj.GetNamespace())
	}
	return predicate.Funcs{
		CreateFunc:  func(e event.CreateEvent) bool { return inOperatorNamespace(e.Object) },
		DeleteFunc:  func(e event.DeleteEvent) bool { return inOperatorNamespace(e.Object) },
		GenericFunc: func(event.GenericEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldPB, ok := e.ObjectOld.(*compliancev1alpha1.ProfileBundle)
			if !ok {
				return false
			}
			newPB, ok := e.ObjectNew.(*compliancev1alpha1.ProfileBundle)
			if !ok {
				return false
			}
			return inOperatorNamespace(newPB) && oldPB.Spec != newPB.Spec
		},
	}
}

// blank assignment to verify that ReconcileProfileBundle implements reconcile.Reconciler
var _ reconcile.Reconciler = &ReconcileProfileBundle{}

// ReconcileProfileBundle reconciles a ProfileBundle object
type ReconcileProfileBundle struct {
	// Accesses the API server directly
	reader client.Reader
	// This Client, initialized using mgr.Client() above, is a split Client
	// that reads objects from the cache and writes to the apiserver
	Client  client.Client
	Scheme  *runtime.Scheme
	Metrics *metrics.Metrics
	// helps us schedule platform scans on the nodes labeled for the
	// compliance operator's control plane
	schedulingInfo utils.CtlplaneSchedulingInfo
}

// validateContentFiles rejects content file names that are not plain file
// paths, since they are interpolated into a shell command in the parser pod.
func validateContentFiles(pb *compliancev1alpha1.ProfileBundle) error {
	if err := common.ValidateContentPath("spec.contentFile", pb.Spec.ContentFile); err != nil {
		return err
	}
	if pb.Spec.CELContentFile != "" {
		return common.ValidateContentPath("spec.celContentFile", pb.Spec.CELContentFile)
	}
	return nil
}

// Reconcile reads that state of the cluster for a ProfileBundle object and makes changes based on the state read
// and what is in the ProfileBundle.Spec
// The Controller will requeue the Request to be processed again if the returned error is non-nil or
// Result.Requeue is true, otherwise upon completion it will remove the work from the queue.
func (r *ReconcileProfileBundle) Reconcile(ctx context.Context, request reconcile.Request) (reconcile.Result, error) {
	reqLogger := log.WithValues("Request.Namespace", request.Namespace, "Request.Name", request.Name)
	reqLogger.Info("Reconciling ProfileBundle")

	// Fetch the ProfileBundle instance
	instance := &compliancev1alpha1.ProfileBundle{}
	err := r.Client.Get(context.TODO(), request.NamespacedName, instance)
	if err != nil {
		if errors.IsNotFound(err) {
			// Request object not found, could have been deleted after reconcile request.
			// Owned objects are automatically garbage collected. For additional cleanup logic use finalizers.
			// Return and don't requeue
			return reconcile.Result{}, nil
		}
		// Error reading the object - requeue the request.
		return reconcile.Result{}, err
	}

	// examine DeletionTimestamp to determine if object is under deletion
	if instance.ObjectMeta.DeletionTimestamp.IsZero() {
		// The object is not being deleted, so if it does not have our finalizer,
		// then lets add the finalizer and update the object. This is equivalent
		// registering our finalizer.
		if !common.ContainsFinalizer(instance.ObjectMeta.Finalizers, compliancev1alpha1.ProfileBundleFinalizer) {
			pb := instance.DeepCopy()
			pb.ObjectMeta.Finalizers = append(pb.ObjectMeta.Finalizers, compliancev1alpha1.ProfileBundleFinalizer)
			if err := r.Client.Update(context.TODO(), pb); err != nil {
				return reconcile.Result{}, err
			}
			return reconcile.Result{}, nil
		}
	} else {
		// The object is being deleted
		return reconcile.Result{}, r.profileBundleDeleteHandler(instance, reqLogger)
	}

	// We should always start with an appropriate status
	if instance.Status.DataStreamStatus == "" {
		pb := instance.DeepCopy()
		pb.Status.DataStreamStatus = compliancev1alpha1.DataStreamPending
		pb.Status.SetConditionPending()
		err = r.Client.Status().Update(context.TODO(), pb)
		if err != nil {
			reqLogger.Error(err, "Couldn't update ProfileBundle status")
			return reconcile.Result{}, err
		}
		// this was a fatal error, don't requeue
		return reconcile.Result{}, nil
	}

	err = r.deleteNonNamespacedWorkload(instance, reqLogger)
	if err != nil {
		return reconcile.Result{}, err
	}

	// The parser runs the content image, so content that is not trusted gets
	// no parser workload at all. This comes first, so that a workload built
	// from an earlier spec is removed whatever else is wrong with the spec.
	trust, err := r.checkContentTrust(instance)
	if err != nil {
		return reconcile.Result{}, err
	}
	if !trust.trusted {
		reqLogger.Info("Not parsing untrusted content", "reason", trust.msg)
		return reconcile.Result{}, r.refuseToParse(instance, untrustedContentReason, trust.msg, trust.restrictedGeneration, reqLogger)
	}
	if refusedToParse(instance, untrustedContentReason) {
		// The content is trusted now (the same-named bundle in the operator
		// namespace changed, tenant namespaces are no longer restricted, or
		// the bundle changed since they were): parse it.
		return reconcile.Result{}, r.setPendingStatus(instance, trust.restrictedGeneration)
	}
	if instance.Status.RestrictedGeneration != trust.restrictedGeneration {
		pbCopy := instance.DeepCopy()
		pbCopy.Status.RestrictedGeneration = trust.restrictedGeneration
		// The update reconciles the bundle again.
		return reconcile.Result{}, r.Client.Status().Update(context.TODO(), pbCopy)
	}

	// The content file names are interpolated into `sh -c` in
	// the parser pod, so reject anything but a plain file path.
	if pathErr := validateContentFiles(instance); pathErr != nil {
		pbCopy := instance.DeepCopy()
		pbCopy.Status.DataStreamStatus = compliancev1alpha1.DataStreamInvalid
		pbCopy.Status.ErrorMessage = pathErr.Error()
		pbCopy.Status.SetConditionInvalid()
		if err := r.Client.Status().Update(context.TODO(), pbCopy); err != nil {
			reqLogger.Error(err, "Couldn't update ProfileBundle status")
			return reconcile.Result{}, err
		}
		// fatal until the spec is fixed; don't requeue
		return reconcile.Result{}, nil
	}

	annotations := map[string]string{}
	isISTag, isTagImageRef, err := r.pointsToISTag(instance.Spec.ContentImage)
	if err != nil {
		if common.IsRetriable(err) {
			return reconcile.Result{}, err
		}

		pbCopy := instance.DeepCopy()
		pbCopy.Status.DataStreamStatus = compliancev1alpha1.DataStreamInvalid
		pbCopy.Status.ErrorMessage = err.Error()
		pbCopy.Status.SetConditionInvalid()
		err = r.Client.Status().Update(context.TODO(), pbCopy)
		if err != nil {
			reqLogger.Error(err, "Couldn't update ProfileBundle status")
			return reconcile.Result{}, err
		}
		// this was a fatal error, don't requeue
		return reconcile.Result{}, nil
	}

	effectiveImage := instance.Spec.ContentImage
	if isISTag {
		// NOTE(jaosorior): Errors were already checked for in the pointsToISTag function
		ref, _ := reference.Parse(instance.Spec.ContentImage)
		annotations = getISTagAnnotation(ref.NameString(), getISTagNamespace(ref))
		effectiveImage = isTagImageRef
	}

	// Define a new Pod object
	depl := r.newWorkloadForBundle(instance, effectiveImage)

	found := &appsv1.Deployment{}
	err = r.Client.Get(context.TODO(), types.NamespacedName{Name: depl.Name, Namespace: depl.Namespace}, found)
	if err != nil && errors.IsNotFound(err) {
		reqLogger.Info("Creating a new Workload", "Deployment.Namespace", depl.Namespace, "Deployment.Name", depl.Name)
		depl.Annotations = annotations
		if common.IsRestrictedTenantNamespace(instance.Namespace) {
			depl.Annotations[reparseWhenUnrestrictedAnnotation] = "true"
		}
		err = r.Client.Create(context.TODO(), depl)
		if err != nil {
			return reconcile.Result{}, err
		}
		if refusedToParse(instance, workloadConflictReason) {
			// The workload of the other bundle is gone.
			if err := r.setPendingStatus(instance, instance.Status.RestrictedGeneration); err != nil {
				return reconcile.Result{}, err
			}
		}

		return reconcile.Result{Requeue: true, RequeueAfter: 10 * time.Second}, nil
	} else if err != nil {
		return reconcile.Result{}, err
	}

	// The workload name joins the bundle name and namespace, so two bundles
	// can map to the same name (a-b in c, and a in b-c). Never take over the
	// workload of another bundle.
	if !ownsWorkload(found, instance) {
		msg := fmt.Sprintf("The name of the parser workload %s/%s is taken by another ProfileBundle; give this ProfileBundle another name",
			found.Namespace, found.Name)
		reqLogger.Info("Not parsing the bundle", "reason", msg)
		// Nothing watches the workload, so check again later whether it is gone.
		return reconcile.Result{RequeueAfter: time.Minute}, r.setRefusedStatus(instance, workloadConflictReason, msg, instance.Status.RestrictedGeneration)
	}

	if reparse, err := r.reparseAfterRestriction(instance, found, reqLogger); reparse || err != nil {
		// Setting the bundle to pending reconciles it again.
		return reconcile.Result{}, err
	}

	if workloadNeedsUpdate(instance, effectiveImage, found) {
		pbCopy := instance.DeepCopy()
		pbCopy.Status.DataStreamStatus = compliancev1alpha1.DataStreamPending
		pbCopy.Status.ErrorMessage = ""
		pbCopy.Status.SetConditionPending()
		err = r.Client.Status().Update(context.TODO(), pbCopy)
		if err != nil {
			reqLogger.Error(err, "Couldn't update ProfileBundle status")
			return reconcile.Result{}, err
		}

		// This should have a copy of
		updatedDepl := found.DeepCopy()
		updatedDepl.Spec.Template = depl.Spec.Template
		if updatedDepl.Labels == nil {
			updatedDepl.Labels = map[string]string{}
		}
		for key, val := range depl.Labels {
			updatedDepl.Labels[key] = val
		}
		// Copy annotations if needed
		for key, val := range annotations {
			updatedDepl.Annotations[key] = val
		}
		reqLogger.Info("Updating Workload", "Deployment.Namespace", depl.Namespace, "Deployment.Name", depl.Name)
		err = r.Client.Update(context.TODO(), updatedDepl)
		if err != nil {
			return reconcile.Result{}, err
		}

		return reconcile.Result{Requeue: true, RequeueAfter: 10 * time.Second}, nil
	}

	// Only the pods of this bundle's workload: a bundle of the same name in
	// another namespace has its own workload, whose pods must not decide the
	// status of this one.
	labels := getWorkloadLabels(instance)
	labels[profileBundleNamespaceLabel] = instance.Namespace
	foundPods := &corev1.PodList{}
	err = r.Client.List(context.TODO(), foundPods,
		client.InNamespace(common.GetComplianceOperatorNamespace()), client.MatchingLabels(labels))
	if err != nil {
		return reconcile.Result{}, err
	}

	if len(foundPods.Items) == 0 {
		reqLogger.Info("Pod not scheduled yet. Waiting for Deployment to do it.",
			"Deployment.Namespace", depl.Namespace, "Deployment.Name", depl.Name)
		return reconcile.Result{Requeue: true, RequeueAfter: 10 * time.Second}, nil
	}

	// If there was a transcient error such as the image not being
	// fetched (Image pull error) the Deployment will schedule a new
	// pod. So let's find the newest.
	relevantPod := utils.FindNewestPod(foundPods.Items)

	if podStartupError(relevantPod) {
		// report to status
		pbCopy := instance.DeepCopy()
		pbCopy.Status.DataStreamStatus = compliancev1alpha1.DataStreamInvalid
		pbCopy.Status.ErrorMessage = "The init container failed to start. Verify Status.ContentImage."
		pbCopy.Status.SetConditionInvalid()
		err = r.Client.Status().Update(context.TODO(), pbCopy)
		if err != nil {
			reqLogger.Error(err, "Couldn't update ProfileBundle status")
			return reconcile.Result{}, err
		}
		// this was a fatal error, don't requeue
		return reconcile.Result{}, nil
	}

	// Pod already exists and its init container at least ran - don't requeue
	reqLogger.Info("Skip reconcile: Workload already up-to-date", "Deployment.Namespace", found.Namespace, "Deployment.Name", found.Name)

	// If the ProfileBundle is still pending, the profileparser hasn't
	// finished updating the status yet.
	if instance.Status.DataStreamStatus == compliancev1alpha1.DataStreamPending {
		// Check if the profileparser init container already completed.
		// If the pod is Running and the profileparser finished, it means
		// the profileparser ran for a previous content configuration and
		// won't run again. This can happen when the operator restarts
		// after updating the Deployment but before the rollout completes,
		// leaving the old pod as the only one. Force a new rollout so
		// the profileparser re-runs with the current content.
		if profileparserCompleted(relevantPod) {
			reqLogger.Info("ProfileBundle pending but profileparser already completed, forcing rollout",
				"Pod.Name", relevantPod.Name, "Pod.Phase", relevantPod.Status.Phase)
			updatedDepl := found.DeepCopy()
			if updatedDepl.Spec.Template.Annotations == nil {
				updatedDepl.Spec.Template.Annotations = make(map[string]string)
			}
			updatedDepl.Spec.Template.Annotations["compliance.openshift.io/restart"] = time.Now().Format(time.RFC3339)
			err = r.Client.Update(context.TODO(), updatedDepl)
			if err != nil {
				reqLogger.Error(err, "Couldn't force profileparser rollout")
				return reconcile.Result{}, err
			}
		}

		// Requeue using the workqueue's built-in rate limiter, which
		// applies exponential backoff automatically. This avoids
		// flooding the logs when the ProfileBundle is stuck pending
		// (e.g., due to a bad content image).
		//
		// See the TypedReconciler interface documentation for details:
		// sigs.k8s.io/controller-runtime/pkg/reconcile/reconcile.go
		reqLogger.Info("ProfileBundle still pending, requeueing to check status",
			"Pod.Name", relevantPod.Name, "Pod.Phase", relevantPod.Status.Phase)
		return reconcile.Result{Requeue: true}, nil
	}

	// Handle upgrades
	if instance.Status.DataStreamStatus == compliancev1alpha1.DataStreamValid &&
		instance.Status.Conditions.GetCondition("Ready") == nil {
		reqLogger.Info("Updating Profile Bundle condition to valid")
		pbCopy := instance.DeepCopy()
		pbCopy.Status.SetConditionReady()
		err = r.Client.Status().Update(context.TODO(), pbCopy)
		if err != nil {
			reqLogger.Error(err, "Couldn't update ProfileBundle status")
			return reconcile.Result{}, err
		}
	}
	return reconcile.Result{}, nil
}

func (r *ReconcileProfileBundle) profileBundleDeleteHandler(pb *compliancev1alpha1.ProfileBundle, logger logr.Logger) error {
	logger.Info("The ProfileBundle is being deleted")
	if err := r.deleteWorkload(pb, logger); err != nil {
		return err
	}

	pbCopy := pb.DeepCopy()
	// remove our finalizer from the list and update it.
	pbCopy.ObjectMeta.Finalizers = common.RemoveFinalizer(pbCopy.ObjectMeta.Finalizers, compliancev1alpha1.ProfileBundleFinalizer)
	if err := r.Client.Update(context.TODO(), pbCopy); err != nil {
		return err
	}
	return nil
}

// deleteWorkload deletes the parser workload of pb, if there is one and it
// belongs to pb.
func (r *ReconcileProfileBundle) deleteWorkload(pb *compliancev1alpha1.ProfileBundle, logger logr.Logger) error {
	depl := r.newWorkloadForBundle(pb, "")
	found := &appsv1.Deployment{}
	err := r.Client.Get(context.TODO(), types.NamespacedName{Name: depl.Name, Namespace: depl.Namespace}, found)
	if errors.IsNotFound(err) {
		return nil
	} else if err != nil {
		return err
	}
	if !ownsWorkload(found, pb) {
		logger.Info("Not deleting a parser workload that belongs to another ProfileBundle", "Deployment.Name", found.Name)
		return nil
	}
	logger.Info("Deleting profileparser workload", "Deployment.Name", found.Name)
	err = r.Client.Delete(context.TODO(), found)
	if err != nil && !errors.IsNotFound(err) {
		return err
	}
	return nil
}

// contentTrust is whether the parser may run the content of a ProfileBundle.
type contentTrust struct {
	trusted bool
	// msg says why the content is not trusted.
	msg string
	// restrictedGeneration is what status.restrictedGeneration of the bundle
	// must be.
	restrictedGeneration int64
}

// checkContentTrust returns whether the parser may run the content of pb.
//
// Bundles of the operator namespace are always parsed. While tenant
// namespaces are restricted, they use the content of the operator namespace:
// a ProfileBundle there is parsed only if its spec is that of the
// ProfileBundle of the same name in the operator namespace, or its image is
// the operator's default content image (see matchesOperatorContent). If it is
// refused, its generation is recorded in its status (see
// common.RecordWhileRestricted).
//
// Otherwise, tenant bundles are parsed, except one that is still as it was
// when it was refused while tenant namespaces were restricted: its users could
// have written it then, and it must not take effect when the restriction
// lifts. It is parsed again once it changes, or is deleted and re-created,
// and its record is then cleared. Only the operator writes status, so the
// users of the namespace can't clear the record themselves.
func (r *ReconcileProfileBundle) checkContentTrust(pb *compliancev1alpha1.ProfileBundle) (contentTrust, error) {
	if !common.IsTenantNamespace(pb.Namespace) {
		return contentTrust{trusted: true, restrictedGeneration: pb.Status.RestrictedGeneration}, nil
	}
	restricted := common.UsesOperatorNamespaceContent(pb.Namespace)
	leftOver := !restricted && common.ChangedWhileRestricted(pb.Status.RestrictedGeneration, pb.Generation)
	if !restricted && !leftOver {
		return contentTrust{trusted: true}, nil
	}
	matches, why, err := r.matchesOperatorContent(pb)
	if err != nil {
		return contentTrust{}, err
	}
	switch {
	case matches && restricted:
		return contentTrust{trusted: true}, nil
	case matches:
		// Content that tenant namespaces may use even while they are
		// restricted. The record stays: if the content of the operator
		// namespace changes, the bundle is not parsed until it changes too.
		return contentTrust{trusted: true, restrictedGeneration: pb.Status.RestrictedGeneration}, nil
	case restricted:
		recorded := pb.Status.RestrictedGeneration
		if common.RecordWhileRestricted() {
			recorded = pb.Generation
		}
		return contentTrust{msg: untrustedContentMessage(pb, why), restrictedGeneration: recorded}, nil
	}
	return contentTrust{msg: changedWhileRestrictedMessage(pb, why), restrictedGeneration: pb.Status.RestrictedGeneration}, nil
}

// matchesOperatorContent returns whether pb has content that tenant
// namespaces may use while they are restricted: the spec of the ProfileBundle
// of the same name in the operator namespace, or the operator's default
// content image. If not, it says why for messages.
func (r *ReconcileProfileBundle) matchesOperatorContent(pb *compliancev1alpha1.ProfileBundle) (bool, string, error) {
	opNs := common.GetComplianceOperatorNamespace()
	anchor := &compliancev1alpha1.ProfileBundle{}
	err := r.Client.Get(context.TODO(), types.NamespacedName{Name: pb.Name, Namespace: opNs}, anchor)
	if errors.IsNotFound(err) {
		if pb.Spec.ContentImage == utils.GetComponentImage(utils.CONTENT) {
			return true, "", nil
		}
		return false, fmt.Sprintf("there is no ProfileBundle %s/%s", opNs, pb.Name), nil
	} else if err != nil {
		return false, "", err
	}
	if anchor.Spec == pb.Spec || pb.Spec.ContentImage == utils.GetComponentImage(utils.CONTENT) {
		return true, "", nil
	}
	return false, fmt.Sprintf("the spec of ProfileBundle %s/%s differs", opNs, pb.Name), nil
}

// untrustedContentMessage says why the content of pb is not parsed while
// tenant namespaces are restricted.
func untrustedContentMessage(pb *compliancev1alpha1.ProfileBundle, why string) string {
	return fmt.Sprintf("ProfileBundle %s/%s is not parsed: while tenant namespaces are restricted, they use the content of the "+
		"ProfileBundle of the same name in namespace %s, or of the operator's default content image, and %s. %s",
		pb.Namespace, pb.Name, common.GetComplianceOperatorNamespace(), why, common.OperatorNamespaceContentNote(pb.Name))
}

// changedWhileRestrictedMessage says why pb is not parsed although tenant
// namespaces are no longer restricted.
func changedWhileRestrictedMessage(pb *compliancev1alpha1.ProfileBundle, why string) string {
	return fmt.Sprintf("ProfileBundle %s/%s is not parsed: tenant namespaces are no longer restricted, but the bundle hasn't changed "+
		"since its content was refused while they were (its image is not the operator's default content image, and %s). %s",
		pb.Namespace, pb.Name, why, common.ChangedWhileRestrictedNote("change its spec, or delete and re-create it"))
}

// refuseToParse makes sure no parser runs for pb, and records why in its
// status.
func (r *ReconcileProfileBundle) refuseToParse(pb *compliancev1alpha1.ProfileBundle, reason compliancev1alpha1.ConditionReason, msg string,
	restrictedGeneration int64, logger logr.Logger) error {
	// The workload of an earlier spec would run its content again whenever
	// its pod restarts.
	if err := r.deleteWorkload(pb, logger); err != nil {
		return err
	}
	return r.setRefusedStatus(pb, reason, msg, restrictedGeneration)
}

// setRefusedStatus marks pb INVALID with the given reason and message, and
// sets status.restrictedGeneration, unless that is what its status already
// says.
func (r *ReconcileProfileBundle) setRefusedStatus(pb *compliancev1alpha1.ProfileBundle, reason compliancev1alpha1.ConditionReason, msg string,
	restrictedGeneration int64) error {
	cond := pb.Status.Conditions.GetCondition("Ready")
	if pb.Status.DataStreamStatus == compliancev1alpha1.DataStreamInvalid && pb.Status.ErrorMessage == msg &&
		cond != nil && cond.Reason == reason && pb.Status.RestrictedGeneration == restrictedGeneration {
		return nil
	}
	pbCopy := pb.DeepCopy()
	pbCopy.Status.DataStreamStatus = compliancev1alpha1.DataStreamInvalid
	pbCopy.Status.ErrorMessage = msg
	pbCopy.Status.RestrictedGeneration = restrictedGeneration
	pbCopy.Status.Conditions.SetCondition(compliancev1alpha1.Condition{
		Type:    "Ready",
		Status:  corev1.ConditionFalse,
		Reason:  reason,
		Message: msg,
	})
	return r.Client.Status().Update(context.TODO(), pbCopy)
}

// refusedToParse returns whether the status of pb says that the operator
// refused to parse it for the given reason.
func refusedToParse(pb *compliancev1alpha1.ProfileBundle, reason compliancev1alpha1.ConditionReason) bool {
	cond := pb.Status.Conditions.GetCondition("Ready")
	return pb.Status.DataStreamStatus == compliancev1alpha1.DataStreamInvalid && cond != nil && cond.Reason == reason
}

// setPendingStatus marks pb as waiting to be parsed, and sets
// status.restrictedGeneration.
func (r *ReconcileProfileBundle) setPendingStatus(pb *compliancev1alpha1.ProfileBundle, restrictedGeneration int64) error {
	pbCopy := pb.DeepCopy()
	pbCopy.Status.DataStreamStatus = compliancev1alpha1.DataStreamPending
	pbCopy.Status.ErrorMessage = ""
	pbCopy.Status.RestrictedGeneration = restrictedGeneration
	pbCopy.Status.SetConditionPending()
	return r.Client.Status().Update(context.TODO(), pbCopy)
}

// reparseAfterRestriction has a bundle of a tenant namespace parsed again when
// the restriction of tenant namespaces lifts, if its parser workload existed
// while they were restricted: the users of the namespace could change the
// Profiles, Rules and Variables of the bundle then, and parsing writes them
// again from its content. It gets here only with content it may parse; a
// bundle that stays inert after the lift has no parser workload.
//
// While tenant namespaces are restricted, the workload is marked with
// reparseWhenUnrestrictedAnnotation. Nothing watches the workload, so depl is
// updated in place and the reconcile goes on with it. Once tenant namespaces
// are no longer restricted, the bundle is set to pending, which has its parser
// restart (see Reconcile), the mark is removed, and it returns true.
func (r *ReconcileProfileBundle) reparseAfterRestriction(pb *compliancev1alpha1.ProfileBundle, depl *appsv1.Deployment,
	logger logr.Logger) (bool, error) {
	if !common.IsTenantNamespace(pb.Namespace) {
		return false, nil
	}
	_, marked := depl.Annotations[reparseWhenUnrestrictedAnnotation]
	restricted := common.IsRestrictedTenantNamespace(pb.Namespace)
	if restricted == marked {
		return false, nil
	}
	if restricted {
		logger.Info("Marking the parser workload to parse the bundle again when tenant namespaces are no longer restricted",
			"Deployment.Name", depl.Name)
		if depl.Annotations == nil {
			depl.Annotations = map[string]string{}
		}
		depl.Annotations[reparseWhenUnrestrictedAnnotation] = "true"
		return false, r.Client.Update(context.TODO(), depl)
	}
	logger.Info("Parsing the bundle again: tenant namespaces are no longer restricted")
	// The status first: if removing the mark fails, the next pass sets it
	// again and retries.
	if err := r.setPendingStatus(pb, pb.Status.RestrictedGeneration); err != nil {
		return false, err
	}
	updated := depl.DeepCopy()
	delete(updated.Annotations, reparseWhenUnrestrictedAnnotation)
	return true, r.Client.Update(context.TODO(), updated)
}

func (r *ReconcileProfileBundle) pointsToISTag(contentImageRef string) (bool, string, error) {
	ref, err := reference.Parse(contentImageRef)
	if err != nil {
		return false, "", common.NewNonRetriableCtrlError("the 'contentImage' does not appear to be a valid reference to an image: %v", err)
	}
	if len(ref.Registry) > 0 || len(ref.ID) > 0 {
		return false, "", nil
	}
	if len(ref.Tag) == 0 {
		return false, "", common.NewNonRetriableCtrlError("the 'contentImage' must include the tag you wish to pull from")
	}
	imageName := ref.NameString()
	imageNamespace := getISTagNamespace(ref)

	istag := &ocpimg.ImageStreamTag{}
	key := types.NamespacedName{
		Name:      imageName,
		Namespace: imageNamespace,
	}

	// We need to use the API reader here because openshift-apiserver doesn't allow
	// watching for ImageStreamTag resources. Hence, we don't want this to end up
	// with the informer failing to watch the resource.
	if err := r.reader.Get(context.TODO(), key, istag); err != nil {
		if errors.IsNotFound(err) || runtime.IsNotRegisteredError(err) || meta.IsNoMatchError(err) {
			return false, "", nil
		}
		// If you're not allowed access to the image stream, just let the container fail
		// the error will manifest itself as "ImagePullBackOff".
		if errors.IsForbidden(err) {
			return false, "", nil
		}
		return false, "", err
	}
	return true, istag.Image.DockerImageReference, nil

}

// This is temporary code that handles updates from version
// that didn't include https://github.com/ComplianceAsCode/compliance-operator/pull/467
func (r *ReconcileProfileBundle) deleteNonNamespacedWorkload(pb *compliancev1alpha1.ProfileBundle, logger logr.Logger) error {
	oldDeployName := types.NamespacedName{
		Name:      pb.Name + "-pp",
		Namespace: common.GetComplianceOperatorNamespace(),
	}
	nonNamespacedFound := &appsv1.Deployment{}
	err := r.Client.Get(context.TODO(), oldDeployName, nonNamespacedFound)
	if errors.IsNotFound(err) {
		// no such old deployment exists
		return nil
	}
	if err != nil {
		logger.Error(err, "Couldn't retrieve old deployment", "oldDeployNamespacedName", oldDeployName)
		return err
	}

	if !hasWorkloadLabels(nonNamespacedFound, pb) {
		logger.Info("Not deleting deployment that doesn't have the expected labels", "oldDeployNamespacedName", oldDeployName)
		return nil
	}

	logger.Info("Deleting old deployment", "oldDeployNamespacedName", oldDeployName)
	err = r.Client.Delete(context.TODO(), nonNamespacedFound)
	if errors.IsNotFound(err) {
		err = nil
	}

	if err != nil {
		logger.Error(err, "Couldn't delete old deployment", "oldDeployNamespacedName", oldDeployName)
		return err
	}

	// now the error can only be IsNotFound -> no old deploy exists
	return nil
}

// Gets the namespace for the image stream tag. If none is given, it'll use the operator's namespace
func getISTagNamespace(ref reference.DockerImageReference) string {
	if ref.Namespace != "" {
		return ref.Namespace
	}
	return common.GetComplianceOperatorNamespace()
}

// contentCopyCommand builds the shell command for the content-container init container.
// It copies the XCCDF content file and optionally the CEL content file.
func contentCopyCommand(pb *compliancev1alpha1.ProfileBundle) string {
	cmd := fmt.Sprintf("cp %s /content | /bin/true", path.Join("/", pb.Spec.ContentFile))
	if pb.Spec.CELContentFile != "" {
		cmd += fmt.Sprintf(" && cp %s /content | /bin/true", path.Join("/", pb.Spec.CELContentFile))
	}
	return cmd
}

// profileparserCommand builds the command arguments for the profileparser init container.
func profileparserCommand(pb *compliancev1alpha1.ProfileBundle) []string {
	cmd := []string{
		"compliance-operator", "profileparser",
		"--name", pb.Name,
		"--namespace", pb.Namespace,
		"--ds-path", path.Join("/content", pb.Spec.ContentFile),
	}
	if pb.Spec.CELContentFile != "" {
		cmd = append(cmd, "--cel-path", path.Join("/content", pb.Spec.CELContentFile))
	}
	return cmd
}

func getWorkloadLabels(pb *compliancev1alpha1.ProfileBundle) map[string]string {
	return map[string]string{
		"profile-bundle": pb.Name,
		"workload":       "profileparser",
	}
}

// ownsWorkload returns whether the parser workload obj belongs to pb. A
// workload created before the namespace label existed has none; with the name
// it was looked up by, the bundle name then fixes the namespace.
func ownsWorkload(obj metav1.Object, pb *compliancev1alpha1.ProfileBundle) bool {
	if !hasWorkloadLabels(obj, pb) {
		return false
	}
	ns, ok := obj.GetLabels()[profileBundleNamespaceLabel]
	return !ok || ns == pb.Namespace
}

func hasWorkloadLabels(obj metav1.Object, pb *compliancev1alpha1.ProfileBundle) bool {
	labels := obj.GetLabels()
	if labels == nil {
		return false
	}

	if labels["profile-bundle"] == pb.Name && labels["workload"] == "profileparser" {
		return true
	}

	return false
}

// This annotation
func getISTagAnnotation(isTagName, isTagNamespace string) map[string]string {
	annotationFmt := `[{"from":{"kind":"ImageStreamTag","name":"%s","namespace":"%s"},"fieldPath":"spec.template.spec.initContainers[?(@.name==\"content-container\")].image"}]`
	triggerAnn := fmt.Sprintf(annotationFmt, isTagName, isTagNamespace)
	return map[string]string{
		ocptrigger.TriggerAnnotationKey: triggerAnn,
	}
}

func (r *ReconcileProfileBundle) newWorkloadForBundle(pb *compliancev1alpha1.ProfileBundle, image string) *appsv1.Deployment {
	falseP := false
	trueP := true
	labels := getWorkloadLabels(pb)
	// The namespace label and the operand NetworkPolicy marker are not added
	// to the Deployment selector, which can't be changed on the workloads that
	// exist already.
	deploymentLabels := make(map[string]string, len(labels)+1)
	for k, v := range labels {
		deploymentLabels[k] = v
	}
	deploymentLabels[profileBundleNamespaceLabel] = pb.Namespace
	podTemplateLabels := make(map[string]string, len(deploymentLabels)+1)
	for k, v := range deploymentLabels {
		podTemplateLabels[k] = v
	}
	podTemplateLabels[compliancev1alpha1.NetworkPolicyOperandLabel] = ""
	depl := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pb.Name + "-" + pb.Namespace + "-pp",
			Namespace: common.GetComplianceOperatorNamespace(),
			Labels:    deploymentLabels,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &oneReplica,
			Selector: &metav1.LabelSelector{
				MatchLabels: labels,
			},
			// Use Recreate so the previous parser pod is fully torn down
			// before the new one starts. The profileparser writes the
			// ProfileBundle status, so two pods running at once (e.g. the old
			// pod still crash-looping on a bad content image while the new pod
			// parses the fixed image during a RollingUpdate) would race to set
			// the status and clobber each other, leaving the ProfileBundle
			// stuck non-VALID.
			Strategy: appsv1.DeploymentStrategy{
				Type: appsv1.RecreateDeploymentStrategyType,
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: podTemplateLabels,
					Annotations: map[string]string{
						"workload.openshift.io/management": `{"effect": "PreferredDuringScheduling"}`,
					},
				},
				Spec: corev1.PodSpec{
					NodeSelector: r.schedulingInfo.Selector,
					Tolerations:  r.schedulingInfo.Tolerations,
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot: &trueP,
					},
					InitContainers: []corev1.Container{
						{
							Name:  utils.ContentContainerName,
							Image: image,
							Command: []string{
								"sh",
								"-c",
								contentCopyCommand(pb),
							},
							ImagePullPolicy: corev1.PullIfNotPresent,
							SecurityContext: &corev1.SecurityContext{
								AllowPrivilegeEscalation: &falseP,
								ReadOnlyRootFilesystem:   &trueP,
								RunAsNonRoot:             &trueP,
								Capabilities: &corev1.Capabilities{
									Drop: []corev1.Capability{"ALL"},
								},
							},
							Resources: corev1.ResourceRequirements{
								Requests: corev1.ResourceList{
									corev1.ResourceMemory: resource.MustParse("10Mi"),
									corev1.ResourceCPU:    resource.MustParse("10m"),
								},
								Limits: corev1.ResourceList{
									corev1.ResourceMemory: resource.MustParse("50Mi"),
									corev1.ResourceCPU:    resource.MustParse("50m"),
								},
							},
							VolumeMounts: []corev1.VolumeMount{
								{
									Name:      "content-dir",
									MountPath: "/content",
								},
							},
						},
						{
							Name:            "profileparser",
							Image:           utils.GetComponentImage(utils.OPERATOR),
							ImagePullPolicy: corev1.PullIfNotPresent,
							SecurityContext: &corev1.SecurityContext{
								AllowPrivilegeEscalation: &falseP,
								ReadOnlyRootFilesystem:   &trueP,
								RunAsNonRoot:             &trueP,
								Capabilities: &corev1.Capabilities{
									Drop: []corev1.Capability{"ALL"},
								},
							},
							Resources: corev1.ResourceRequirements{
								Requests: corev1.ResourceList{
									corev1.ResourceMemory: resource.MustParse("20Mi"),
									corev1.ResourceCPU:    resource.MustParse("10m"),
								},
								Limits: corev1.ResourceList{
									corev1.ResourceMemory: resource.MustParse("200Mi"),
									corev1.ResourceCPU:    resource.MustParse("100m"),
								},
							},
							Command: profileparserCommand(pb),
							Env: []corev1.EnvVar{
								corev1.EnvVar{Name: "PLATFORM", Value: utils.GetPlatform()},
								corev1.EnvVar{Name: "CONTROL_PLANE_TOPOLOGY", Value: utils.GetControlPlaneTopology()},
							},
							VolumeMounts: []corev1.VolumeMount{
								{
									Name:      "content-dir",
									MountPath: "/content",
									ReadOnly:  true,
								},
							},
						},
					},
					Containers: []corev1.Container{
						{
							Name:            "pauser",
							Image:           utils.GetComponentImage(utils.OPERATOR),
							ImagePullPolicy: corev1.PullIfNotPresent,
							SecurityContext: &corev1.SecurityContext{
								AllowPrivilegeEscalation: &falseP,
								ReadOnlyRootFilesystem:   &trueP,
								RunAsNonRoot:             &trueP,
								Capabilities: &corev1.Capabilities{
									Drop: []corev1.Capability{"ALL"},
								},
							},
							Command: []string{
								"/bin/sh", "-c",
							},
							Args: []string{`
							sleep infinity & PID=$!
							trap "kill $PID" INT TERM

							echo This is merely a pause container. You should instead check the logs of profileparser
							# Waits for the sleep infinity running in the background and always returns zero
							wait
							`},
							Resources: corev1.ResourceRequirements{
								Requests: corev1.ResourceList{
									corev1.ResourceMemory: resource.MustParse("1Mi"),
									corev1.ResourceCPU:    resource.MustParse("10m"),
								},
								Limits: corev1.ResourceList{
									corev1.ResourceMemory: resource.MustParse("30Mi"),
									corev1.ResourceCPU:    resource.MustParse("10m"),
								},
							},
						},
					},
					ServiceAccountName: "profileparser",
					Volumes: []corev1.Volume{
						{
							Name: "content-dir",
							VolumeSource: corev1.VolumeSource{
								EmptyDir: &corev1.EmptyDirVolumeSource{},
							},
						},
					},
				},
			},
		},
	}
	utils.MountServiceAccountTokenExcept(&depl.Spec.Template.Spec, utils.ContentContainerName)
	return depl
}

// podStartupError returns false if for some reason the pod couldn't even
// run. If there's more conditions in the function in the future, let's
// split it
func podStartupError(pod *corev1.Pod) bool {
	// Check if the init container couldn't even run because the content image
	// was wrong
	for _, initStatus := range pod.Status.InitContainerStatuses {
		if initStatus.Ready == true {
			// in case there was a transient error before we reconciled,
			// just shortcut the loop and return false
			break
		}

		if initStatus.State.Waiting == nil {
			continue
		}

		switch initStatus.State.Waiting.Reason {
		case "ImagePullBackOff", "ErrImagePull":
			return true
		}
	}

	return false
}

// profileparserCompleted returns true if the profileparser init container
// has already terminated successfully.
func profileparserCompleted(pod *corev1.Pod) bool {
	for _, initStatus := range pod.Status.InitContainerStatuses {
		if initStatus.Name == "profileparser" {
			return initStatus.State.Terminated != nil && initStatus.State.Terminated.ExitCode == 0
		}
	}
	return false
}

func workloadNeedsUpdate(pb *compliancev1alpha1.ProfileBundle, image string, depl *appsv1.Deployment) bool {
	initContainers := depl.Spec.Template.Spec.InitContainers
	if len(initContainers) != 2 {
		// For some weird reason we don't have the amount of init containers we expect.
		return true
	}

	// A workload created by an operator release whose content container still
	// got the service account token is updated even when its images and
	// commands are the same (for example, with a :latest operator image).
	if utils.ServiceAccountTokenMountedIn(&depl.Spec.Template.Spec, utils.ContentContainerName) {
		return true
	}

	// The status of the bundle is read from the pods that carry its namespace.
	if depl.Spec.Template.Labels[profileBundleNamespaceLabel] != pb.Namespace {
		return true
	}

	isSameContentImage := false
	isSaneProfileparserImage := false
	isSameContentCommand := false
	isSameParserCommand := false

	expectedContentCmd := contentCopyCommand(pb)
	expectedParserCmd := strings.Join(profileparserCommand(pb), "\x00")

	for _, container := range initContainers {
		if container.Name == utils.ContentContainerName {
			isSameContentImage = container.Image == image
			isSameContentCommand = len(container.Command) == 3 &&
				container.Command[2] == expectedContentCmd
		}
		if container.Name == "profileparser" {
			isSaneProfileparserImage = utils.GetComponentImage(utils.OPERATOR) == container.Image
			isSameParserCommand = strings.Join(container.Command, "\x00") == expectedParserCmd
		}
	}

	return !(isSameContentImage && isSaneProfileparserImage && isSameContentCommand && isSameParserCommand)
}
