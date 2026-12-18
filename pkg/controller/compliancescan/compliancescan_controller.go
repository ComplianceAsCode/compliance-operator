package compliancescan

import (
	"context"
	goerrors "errors"
	"fmt"
	"io/ioutil"
	"math"
	"strconv"
	"strings"
	"time"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
	"github.com/ComplianceAsCode/compliance-operator/pkg/xccdf"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

var log = logf.Log.WithName("scanctrl")

var oneReplica int32 = 1

var (
	trueVal     = true
	hostPathDir = corev1.HostPathDirectory
)

const (
	// flag that indicates that deletion should be done
	doDelete = true
	// flag that indicates that no deletion should take place
	dontDelete        = false
	podTimeoutDisable = time.Duration(0)
)

const (
	// OpenSCAPScanContainerName defines the name of the contianer that will run OpenSCAP
	OpenSCAPScanContainerName = "scanner"
	// ContainerName defines the name of the container that will run CEL
	CELScannerContainerName = "cel-scanner"
	// The default time we should wait before requeuing
	requeueAfterDefault = 10 * time.Second
)

func (r *ReconcileComplianceScan) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&compv1alpha1.ComplianceScan{}).
		Complete(r)
}

// Add creates a new ComplianceScan Controller and adds it to the Manager. The Manager will set fields on the Controller
// and Start it when the Manager is Started.
func Add(mgr manager.Manager, met *metrics.Metrics, si utils.CtlplaneSchedulingInfo, kubeClient *kubernetes.Clientset) error {
	return add(mgr, newReconciler(mgr, met, si, kubeClient))
}

// newReconciler returns a new reconcile.Reconciler
func newReconciler(mgr manager.Manager, met *metrics.Metrics, si utils.CtlplaneSchedulingInfo, kubeClient *kubernetes.Clientset) reconcile.Reconciler {
	return &ReconcileComplianceScan{
		Client:         mgr.GetClient(),
		ClientSet:      kubeClient,
		Scheme:         mgr.GetScheme(),
		Recorder:       mgr.GetEventRecorderFor("scanctrl"),
		Metrics:        met,
		schedulingInfo: si,
	}
}

// add adds a new Controller to mgr with r as the reconcile.Reconciler
func add(mgr manager.Manager, r reconcile.Reconciler) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("compliancescan-controller").
		For(&compv1alpha1.ComplianceScan{}).
		// Which scans may run in tenant namespaces depends on whether they
		// are restricted.
		WatchesRawSource(common.TenantRestrictionSource(mgr.GetClient(), func() client.ObjectList {
			return &compv1alpha1.ComplianceScanList{}
		})).
		Complete(r)
}

// blank assignment to verify that ReconcileComplianceScan implements reconcile.Reconciler
var _ reconcile.Reconciler = &ReconcileComplianceScan{}

// ReconcileComplianceScan reconciles a ComplianceScan object
type ReconcileComplianceScan struct {
	// This Client, initialized using mgr.Client() above, is a split Client
	// that reads objects from the cache and writes to the apiserver
	Client    client.Client
	ClientSet *kubernetes.Clientset
	Scheme    *runtime.Scheme
	Recorder  record.EventRecorder
	Metrics   *metrics.Metrics
	// helps us schedule platform scans on the nodes labeled for the
	// compliance operator's control plane
	schedulingInfo utils.CtlplaneSchedulingInfo
}

// Permissions for all controllers (this means the `compliance-operator` roles and SA). When a controller needs permissions,
// add them here and NOT in config/rbac, and controller-gen will update the files based on this.
//
//+kubebuilder:rbac:groups="",resources=persistentvolumeclaims,persistentvolumes,verbs=watch,create,get,list,delete
//+kubebuilder:rbac:groups="",resources=pods,configmaps,events,verbs=create,get,list,watch,patch,update,delete,deletecollection
//+kubebuilder:rbac:groups="",resources=secrets,verbs=create,get,list,update,watch,delete
//+kubebuilder:rbac:groups="",resources=nodes,nodes/proxy,verbs=get,list,watch
//+kubebuilder:rbac:groups=apps,resources=replicasets,deployments,verbs=get,list,watch,create,update,delete
//+kubebuilder:rbac:groups=compliance.openshift.io,resources=compliancescans,verbs=create,watch,patch,get,list
//+kubebuilder:rbac:groups=compliance.openshift.io,resources=*,verbs=*
//+kubebuilder:rbac:groups=apps,resourceNames=compliance-operator,resources=deployments/finalizers,verbs=update
//+kubebuilder:rbac:groups="",resources=services,services/finalizers,verbs=create,get,update,delete
//+kubebuilder:rbac:groups=monitoring.coreos.com,resources=servicemonitors,verbs=get,create,update
//+kubebuilder:rbac:groups=apps,resourceNames=compliance-operator,resources=deployments/finalizers,verbs=update
//+kubebuilder:rbac:groups=batch,resources=cronjobs,verbs=get,list,watch,create,delete,update
//+kubebuilder:rbac:groups=batch,resources=jobs,verbs=deletecollection
//+kubebuilder:rbac:groups=image.openshift.io,resources=imagestreamtags,verbs=get,list,watch
//+kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=create,delete,get,update
//+kubebuilder:rbac:groups=scheduling.k8s.io,resources=priorityclasses,verbs=get,list,watch
//+kubebuilder:rbac:groups=cluster.open-cluster-management.io,resources=clusterclaims,verbs=get,list,watch
//+kubebuilder:rbac:groups=config.openshift.io,resources=infrastructures,verbs=get,list,watch

// Reconcile reads that state of the cluster for a ComplianceScan object and makes changes based on the state read
// and what is in the ComplianceScan.Spec
// Note:
// The Controller will requeue the Request to be processed again if the returned error is non-nil or
// Result.Requeue is true, otherwise upon completion it will remove the work from the queue.
func (r *ReconcileComplianceScan) Reconcile(ctx context.Context, request reconcile.Request) (reconcile.Result, error) {
	reqLogger := log.WithValues("Request.Namespace", request.Namespace, "Request.Name", request.Name)
	reqLogger.Info("Reconciling ComplianceScan")

	// Fetch the ComplianceScan instance
	instance := &compv1alpha1.ComplianceScan{}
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
		if !common.ContainsFinalizer(instance.ObjectMeta.Finalizers, compv1alpha1.ScanFinalizer) {
			instance.ObjectMeta.Finalizers = append(instance.ObjectMeta.Finalizers, compv1alpha1.ScanFinalizer)
			if err := r.Client.Update(context.TODO(), instance); err != nil {
				return reconcile.Result{}, err
			}
		}
	} else {
		// The object is being deleted
		return r.scanDeleteHandler(instance, reqLogger)
	}

	// At this point, we make a copy of the instance, so we can modify it in the functions below.
	scanToBeUpdated := instance.DeepCopy()
	if cont, err := r.validate(instance, reqLogger); !cont || err != nil {
		if err != nil {
			return reconcile.Result{}, err
		}
		return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, nil
	}

	scanTypeHandler, err := getScanTypeHandler(r, scanToBeUpdated, reqLogger)
	if err != nil {
		return reconcile.Result{}, err
	}

	if cont, err := scanTypeHandler.validate(); !cont || err != nil {
		if err != nil {
			return reconcile.Result{}, err
		}
		return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, nil
	}

	switch scanToBeUpdated.Status.Phase {
	case compv1alpha1.PhasePending:
		return r.phasePendingHandler(scanToBeUpdated, reqLogger)
	case compv1alpha1.PhaseLaunching:
		return r.phaseLaunchingHandler(scanTypeHandler, reqLogger)
	case compv1alpha1.PhaseRunning:
		return r.phaseRunningHandler(scanTypeHandler, reqLogger)
	case compv1alpha1.PhaseAggregating:
		return r.phaseAggregatingHandler(scanTypeHandler, reqLogger)
	case compv1alpha1.PhaseDone:
		return r.phaseDoneHandler(scanTypeHandler, scanToBeUpdated, reqLogger, dontDelete)
	}

	// the default catch-all, just remove the request from the queue
	return reconcile.Result{}, nil
}

// validate does validation on the scan and sets some defaults. This is run before any phase to avoid
// folks modifying the scan in the middle of it and the operator not erroring out early enough.
func (r *ReconcileComplianceScan) validate(instance *compv1alpha1.ComplianceScan, logger logr.Logger) (cont bool, valerr error) {
	// If no phase set, default to pending (the initial phase):
	if instance.Status.Phase == "" {
		instanceCopy := instance.DeepCopy()
		if instance.Status.RemainingRetries != instance.Spec.MaxRetryOnTimeout {
			instanceCopy.Status.RemainingRetries = instance.Spec.MaxRetryOnTimeout
		}
		instanceCopy.Status.Phase = compv1alpha1.PhasePending
		instanceCopy.Status.StartTimestamp = &metav1.Time{Time: time.Now()}
		instanceCopy.Status.SetConditionPending()
		updateErr := r.Client.Status().Update(context.TODO(), instanceCopy)
		if updateErr != nil {
			return false, updateErr
		}
		r.Metrics.IncComplianceScanStatus(instanceCopy.Name, instanceCopy.Status)
		return false, nil
	}

	if instance.Spec.ScanType == "" || instance.Spec.ScannerType == "" {
		instanceCopy := instance.DeepCopy()
		// Set default scan type if missing
		if instance.Spec.ScanType == "" {
			instanceCopy.Spec.ScanType = compv1alpha1.ScanTypeNode
		}
		// Set default scanner type if missing
		if instance.Spec.ScannerType == "" {
			instanceCopy.Spec.ScannerType = compv1alpha1.ScannerTypeOpenSCAP
		}
		err := r.Client.Update(context.TODO(), instanceCopy)
		return false, err
	}

	// validate scan type
	if _, err := instance.GetScanTypeIfValid(); err != nil {
		r.Recorder.Event(instance, corev1.EventTypeWarning, "InvalidScanType",
			"The scan type was invalid")
		instanceCopy := instance.DeepCopy()
		instanceCopy.Status.Result = compv1alpha1.ResultError
		instanceCopy.Status.ErrorMessage = fmt.Sprintf("Scan type '%s' is not valid", instance.Spec.ScanType)
		instanceCopy.Status.Phase = compv1alpha1.PhaseDone
		instanceCopy.Status.EndTimestamp = &metav1.Time{Time: time.Now()}
		instanceCopy.Status.SetConditionInvalid()
		updateErr := r.Client.Status().Update(context.TODO(), instanceCopy)
		if updateErr != nil {
			return false, updateErr
		}
		r.Metrics.IncComplianceScanStatus(instanceCopy.Name, instanceCopy.Status)
		return false, nil
	}

	// Set default storage if missing
	if instance.Spec.RawResultStorage.Size == "" {
		instanceCopy := instance.DeepCopy()
		instanceCopy.Spec.RawResultStorage.Size = compv1alpha1.DefaultRawStorageSize
		err := r.Client.Update(context.TODO(), instanceCopy)
		return false, err
	}

	if instance.Spec.RawResultStorage.Enabled == nil {
		instanceCopy := instance.DeepCopy()
		trueValue := true
		instanceCopy.Spec.RawResultStorage.Enabled = &trueValue
		err := r.Client.Update(context.TODO(), instanceCopy)
		return false, err
	}

	if len(instance.Spec.RawResultStorage.PVAccessModes) == 0 {
		instanceCopy := instance.DeepCopy()
		instanceCopy.Spec.RawResultStorage.PVAccessModes = defaultAccessMode
		err := r.Client.Update(context.TODO(), instanceCopy)
		return false, err
	}

	//validate raw storage size
	if _, err := resource.ParseQuantity(instance.Spec.RawResultStorage.Size); err != nil {
		instanceCopy := instance.DeepCopy()
		instanceCopy.Status.ErrorMessage = fmt.Sprintf("Error parsing RawResultsStorageSize: %s", err)
		instanceCopy.Status.Result = compv1alpha1.ResultError
		instanceCopy.Status.Phase = compv1alpha1.PhaseDone
		instanceCopy.Status.EndTimestamp = &metav1.Time{Time: time.Now()}
		instanceCopy.Status.SetConditionInvalid()
		err := r.Client.Status().Update(context.TODO(), instanceCopy)
		if err != nil {
			return false, err
		}
		r.Metrics.IncComplianceScanStatus(instanceCopy.Name, instanceCopy.Status)
		return false, nil
	}

	// The content inputs only matter when the operator is about to create a pod
	// from them, so they are checked in the phases that launch pods (see
	// contentInputsAreChecked) and, for the aggregator pod, right before it is
	// created. Checking them in every phase would rewrite scans that already
	// finished (for example right after an upgrade moved the default
	// ProfileBundles to a new content image) to ERROR.
	if contentInputsAreChecked(instance.Status.Phase) {
		for _, check := range []func(*compv1alpha1.ComplianceScan) (string, error){r.checkScanName, r.checkCELScanAllowed} {
			msg, err := check(instance)
			if err != nil {
				return false, err
			}
			if msg != "" {
				return false, r.rejectScan(instance, msg)
			}
		}
		outcome, msg, err := r.checkContentInputs(instance)
		if err != nil {
			return false, err
		}
		// Reconcile requeues a scan that validation holds back.
		switch outcome {
		case contentRejected:
			return false, r.rejectScan(instance, msg)
		case contentPending:
			logger.Info("Waiting before launching the scan", "reason", msg)
			return false, r.reportContentWait(instance, msg)
		case contentAccepted:
			if waitedForContent(instance) {
				// The scan continues on the next pass.
				return false, r.clearContentWait(instance)
			}
		}
	}

	return true, nil
}

// contentWaitPrefix starts the status message of a scan that waits for a
// matching ProfileBundle to be parsed. The message is cleared before the scan
// continues.
const contentWaitPrefix = "Waiting for ProfileBundle "

// reportContentWait records in the scan status why the scan waits, and emits an
// event. Both happen only when the message changes, so a waiting scan does not
// rewrite its status on every pass.
func (r *ReconcileComplianceScan) reportContentWait(instance *compv1alpha1.ComplianceScan, msg string) error {
	if instance.Status.ErrorMessage == msg {
		return nil
	}
	instanceCopy := instance.DeepCopy()
	instanceCopy.Status.ErrorMessage = msg
	if err := r.Client.Status().Update(context.TODO(), instanceCopy); err != nil {
		return err
	}
	if r.Recorder != nil {
		r.Recorder.Event(instance, corev1.EventTypeNormal, "WaitingForProfileBundle", msg)
	}
	return nil
}

// waitedForContent returns whether the scan status still shows the message of
// reportContentWait.
func waitedForContent(instance *compv1alpha1.ComplianceScan) bool {
	return strings.HasPrefix(instance.Status.ErrorMessage, contentWaitPrefix)
}

// clearContentWait removes the message of reportContentWait from the scan status.
func (r *ReconcileComplianceScan) clearContentWait(instance *compv1alpha1.ComplianceScan) error {
	instanceCopy := instance.DeepCopy()
	instanceCopy.Status.ErrorMessage = ""
	return r.Client.Status().Update(context.TODO(), instanceCopy)
}

// contentCheckOutcome is the decision checkContentInputs takes for a scan.
type contentCheckOutcome int

const (
	// contentAccepted means pods may be created from the scan's content.
	contentAccepted contentCheckOutcome = iota
	// contentPending means the scan has to wait: a ProfileBundle for its
	// content is still being parsed.
	contentPending
	// contentRejected means the scan must not run.
	contentRejected
)

// contentInputsAreChecked returns whether a scan in the given phase is about to
// have pods created from spec.content / spec.contentImage. A finished scan creates
// no pods, and a rescan goes back through PENDING, so the check runs again then.
func contentInputsAreChecked(phase compv1alpha1.ComplianceScanStatusPhase) bool {
	return phase == compv1alpha1.PhasePending || phase == compv1alpha1.PhaseLaunching
}

// checkContentInputs validates the scan inputs that end up in the pods the
// operator launches. Unless the scan is accepted, the returned message says why
// it waits or is rejected.
//
// spec.content is interpolated into `sh -c` command lines of privileged scan
// pods, so anything but a plain file path is rejected. spec.profile and
// spec.rule are passed to the scanner on its command line, so anything but an
// XCCDF ID is rejected.
//
// An OpenSCAP scan runs a privileged, host-mounted pod built from
// spec.contentImage. A principal with patch on compliancescans (for example the
// scan-admin persona role) could otherwise point an existing scan at an
// arbitrary image. So the (contentImage, content) pair must match a
// ProfileBundle in the scan's namespace that was parsed successfully (VALID),
// which is how the operator's own ScanSettingBinding->suite->scan flow always
// derives them. While a matching ProfileBundle is still being parsed (right
// after it is created or changed, and after an operator upgrade, which has every
// ProfileBundle parsed again), the scan waits instead of failing. A scan whose
// only matches are not VALID is rejected.
//
// A scan with no contentImage has nothing to spoof. A Platform scan with the CEL
// scanner runs the operator's own image and reads Rules from the API server, so
// it never runs spec.contentImage and is skipped. Node scans always run the
// content image whatever their scanner type, so they are always checked.
//
// The rules that a CEL scan of a tenant namespace reads from the API server
// are checked first (see checkCELRules).
func (r *ReconcileComplianceScan) checkContentInputs(instance *compv1alpha1.ComplianceScan) (contentCheckOutcome, string, error) {
	if outcome, msg, err := r.checkCELRules(instance); err != nil || outcome != contentAccepted {
		return outcome, msg, err
	}
	if instance.Spec.Content != "" {
		if err := common.ValidateContentPath("spec.content", instance.Spec.Content); err != nil {
			return contentRejected, err.Error(), nil
		}
	}
	for _, id := range []struct{ field, value string }{
		{"spec.profile", instance.Spec.Profile},
		{"spec.rule", instance.Spec.Rule},
	} {
		if id.value == "" {
			continue
		}
		if err := common.ValidateXCCDFID(id.field, id.value); err != nil {
			return contentRejected, err.Error(), nil
		}
	}

	if instance.Spec.ContentImage == "" || !scanRunsContentImage(instance) {
		return contentAccepted, "", nil
	}

	matchingPBs, tenantNote, err := r.matchingProfileBundles(instance)
	if err != nil {
		return contentRejected, "", err
	}
	if len(matchingPBs) == 0 {
		if tenantNote != "" {
			return contentRejected, fmt.Sprintf(
				"contentImage %q / content %q does not match any ProfileBundle that scans in this namespace may use. %s",
				instance.Spec.ContentImage, instance.Spec.Content, tenantNote), nil
		}
		return contentRejected, fmt.Sprintf(
			"contentImage %q / content %q does not match any ProfileBundle; "+
				"create a ProfileBundle for this content before running the scan",
			instance.Spec.ContentImage, instance.Spec.Content), nil
	}

	var parsing, notValid []string
	for _, pb := range matchingPBs {
		switch pb.Status.DataStreamStatus {
		case compv1alpha1.DataStreamValid:
			return contentAccepted, "", nil
		case compv1alpha1.DataStreamPending, "":
			parsing = append(parsing, pb.Name)
		default:
			notValid = append(notValid, fmt.Sprintf("%s is %s", pb.Name, pb.Status.DataStreamStatus))
		}
	}
	if len(parsing) > 0 {
		return contentPending, fmt.Sprintf("%s%s to be parsed; the scan continues once a matching ProfileBundle is VALID",
			contentWaitPrefix, strings.Join(parsing, ", ")), nil
	}
	msg := fmt.Sprintf(
		"contentImage %q / content %q matches no VALID ProfileBundle (%s); "+
			"fix the ProfileBundle before running the scan",
		instance.Spec.ContentImage, instance.Spec.Content, strings.Join(notValid, ", "))
	if tenantNote != "" {
		msg += ". " + tenantNote
	}
	return contentRejected, msg, nil
}

// operatorScanWithSameName returns the namespace/name of the scan of the
// operator namespace that has the name of the scan and takes precedence over
// it, or "".
//
// The pods, ConfigMaps and other objects of a scan are created in the operator
// namespace and named after the scan, so scans of the same name in different
// namespaces would share them. Unless the policy of tenant namespaces is
// unrestricted, a scan of the operator namespace takes precedence over the
// scans of the same name in tenant namespaces, whether or not tenant
// namespaces are restricted.
func (r *ReconcileComplianceScan) operatorScanWithSameName(instance *compv1alpha1.ComplianceScan) (string, error) {
	if !common.IsTenantNamespace(instance.Namespace) || common.TenantNamespacesUnrestricted() {
		return "", nil
	}
	key := types.NamespacedName{Name: instance.Name, Namespace: common.GetComplianceOperatorNamespace()}
	if err := r.Client.Get(context.TODO(), key, &compv1alpha1.ComplianceScan{}); err != nil {
		if errors.IsNotFound(err) {
			return "", nil
		}
		return "", err
	}
	return key.String(), nil
}

// checkScanName returns why the scan must not run because of its name, or ""
// if it may run.
func (r *ReconcileComplianceScan) checkScanName(instance *compv1alpha1.ComplianceScan) (string, error) {
	opScan, err := r.operatorScanWithSameName(instance)
	if err != nil || opScan == "" {
		return "", err
	}
	opNs := common.GetComplianceOperatorNamespace()
	return fmt.Sprintf("Scan %s has the same name and takes precedence: the pods and ConfigMaps of a scan are created "+
		"in namespace %s and named after the scan, so a scan in a tenant namespace can't have the name of a scan of "+
		"namespace %s. Give this scan another name; for the scans of a ScanSettingBinding, use a TailoredProfile with "+
		"another name.", opScan, opNs, opNs), nil
}

// checkCELScanAllowed returns why the scan must not run, or "" if it may.
//
// The CEL scanner evaluates the rules of the scan, CustomRules included,
// against resources of the whole cluster, which it reads with the rights of
// the api-resource-collector service account. In a tenant namespace, the users
// of the namespace choose these rules, so CEL scans don't run there while
// tenant namespaces are restricted. Otherwise, the rules that a CEL scan of a
// tenant namespace reads are checked with its content inputs (see
// checkCELRules).
func (r *ReconcileComplianceScan) checkCELScanAllowed(instance *compv1alpha1.ComplianceScan) (string, error) {
	if !strings.EqualFold(string(instance.Spec.ScannerType), string(compv1alpha1.ScannerTypeCEL)) {
		return "", nil
	}
	if !common.IsRestrictedTenantNamespace(instance.Namespace) {
		return "", nil
	}
	return fmt.Sprintf("Scans with scannerType %s don't run in tenant namespaces while they are restricted. %s",
		compv1alpha1.ScannerTypeCEL, common.TenantRestrictionNote()), nil
}

// celRuleRef is a rule that a CEL scan evaluates.
type celRuleRef struct {
	name   string
	custom bool
	// selectedBy says, for messages, what selects the rule for the scan.
	selectedBy string
	// inProfile is set for the rules that a Profile lists. The CEL scanner
	// skips those that aren't CEL rules.
	inProfile bool
}

// checkCELRules decides whether a CEL scan of a tenant namespace may run with
// the rules it evaluates. The CEL scanner reads them from the API server, and
// evaluates them against resources of the whole cluster with the rights of the
// api-resource-collector service account: the Rules of the Profile of the scan
// or, with a TailoredProfile, the Rules of the Profile it extends and the Rules
// and CustomRules it enables. CEL scans of tenant namespaces don't get here
// while those are restricted (see checkCELScanAllowed).
//
//   - A CustomRule that hasn't changed since tenant namespaces were restricted
//     must not take effect once they no longer are (see the CustomRule
//     controller), so the scan doesn't run with it.
//   - A Rule must have been written by the parser of a VALID ProfileBundle of
//     the namespace, which labels the Rule and owns it. The users of the
//     namespace could write Rules while tenant namespaces were restricted. A
//     bundle is parsed again when the restriction lifts, which writes its
//     Rules again from its content, so the scan waits while a bundle that owns
//     its Rules is being parsed. Rules of one's own belong in CustomRules.
//
// A missing TailoredProfile, Profile, Rule or CustomRule is left to the
// scanner to report.
func (r *ReconcileComplianceScan) checkCELRules(instance *compv1alpha1.ComplianceScan) (contentCheckOutcome, string, error) {
	if !strings.EqualFold(string(instance.Spec.ScannerType), string(compv1alpha1.ScannerTypeCEL)) ||
		!common.IsTenantNamespace(instance.Namespace) {
		return contentAccepted, "", nil
	}
	refs, err := r.celRuleRefs(instance)
	if err != nil {
		return contentRejected, "", err
	}
	var parsing []string
	seen := map[string]bool{}
	for _, ref := range refs {
		outcome, msg, err := r.checkCELRule(instance.Namespace, ref)
		if err != nil || outcome == contentRejected {
			return contentRejected, msg, err
		}
		if outcome == contentPending && !seen[msg] {
			seen[msg] = true
			parsing = append(parsing, msg)
		}
	}
	if len(parsing) > 0 {
		return contentPending, fmt.Sprintf("%s%s to be parsed; the scan continues once the ProfileBundles that own its Rules are VALID",
			contentWaitPrefix, strings.Join(parsing, ", ")), nil
	}
	return contentAccepted, "", nil
}

// celRuleRefs returns the rules that a CEL scan evaluates, as the CEL scanner
// selects them.
func (r *ReconcileComplianceScan) celRuleRefs(instance *compv1alpha1.ComplianceScan) ([]celRuleRef, error) {
	if instance.Spec.TailoringConfigMap == nil {
		return r.profileCELRuleRefs(instance.Namespace, instance.Spec.Profile,
			fmt.Sprintf("Profile %s lists", instance.Spec.Profile), nil)
	}
	tp := &compv1alpha1.TailoredProfile{}
	if err := r.Client.Get(context.TODO(), types.NamespacedName{Name: instance.Spec.Profile, Namespace: instance.Namespace}, tp); err != nil {
		if errors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	var refs []celRuleRef
	if tp.Spec.Extends != "" {
		disabled := make(map[string]bool, len(tp.Spec.DisableRules))
		for _, sel := range tp.Spec.DisableRules {
			disabled[sel.Name] = true
		}
		extended, err := r.profileCELRuleRefs(instance.Namespace, tp.Spec.Extends,
			fmt.Sprintf("Profile %s, which TailoredProfile %s extends, lists", tp.Spec.Extends, tp.Name), disabled)
		if err != nil {
			return nil, err
		}
		refs = extended
	}
	for _, sel := range tp.Spec.EnableRules {
		refs = append(refs, celRuleRef{
			name:       sel.Name,
			custom:     sel.Kind == compv1alpha1.CustomRuleKind,
			selectedBy: fmt.Sprintf("TailoredProfile %s enables", tp.Name),
		})
	}
	return refs, nil
}

// profileCELRuleRefs returns the rules that the Profile named name in
// namespace ns lists, except those in skip.
func (r *ReconcileComplianceScan) profileCELRuleRefs(ns, name, selectedBy string, skip map[string]bool) ([]celRuleRef, error) {
	profile := &compv1alpha1.Profile{}
	if err := r.Client.Get(context.TODO(), types.NamespacedName{Name: name, Namespace: ns}, profile); err != nil {
		if errors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	var refs []celRuleRef
	for _, rule := range profile.Rules {
		if !skip[string(rule)] {
			refs = append(refs, celRuleRef{name: string(rule), selectedBy: selectedBy, inProfile: true})
		}
	}
	return refs, nil
}

// checkCELRule checks a rule that a CEL scan of namespace ns evaluates (see
// checkCELRules). If the scan is rejected, the returned message says why; if
// it waits, the message is the name of the ProfileBundle of the Rule, which is
// being parsed.
func (r *ReconcileComplianceScan) checkCELRule(ns string, ref celRuleRef) (contentCheckOutcome, string, error) {
	key := types.NamespacedName{Name: ref.name, Namespace: ns}
	if ref.custom {
		rule := &compv1alpha1.CustomRule{}
		if err := r.Client.Get(context.TODO(), key, rule); err != nil {
			if errors.IsNotFound(err) {
				return contentAccepted, "", nil
			}
			return contentRejected, "", err
		}
		if common.ChangedWhileRestricted(rule.Status.RestrictedGeneration, rule.Generation) {
			return contentRejected, fmt.Sprintf("CustomRule %s/%s, which %s, hasn't changed since tenant namespaces were "+
				"restricted, so the scan doesn't run with it. %s", ns, rule.Name, ref.selectedBy,
				common.ChangedWhileRestrictedNote("change the spec of the CustomRule, or delete and re-create it, and rerun the scan")), nil
		}
		return contentAccepted, "", nil
	}
	rule := &compv1alpha1.Rule{}
	if err := r.Client.Get(context.TODO(), key, rule); err != nil {
		if errors.IsNotFound(err) {
			return contentAccepted, "", nil
		}
		return contentRejected, "", err
	}
	if ref.inProfile && rule.ScannerType != compv1alpha1.ScannerTypeCEL {
		return contentAccepted, "", nil
	}
	bundle := ruleBundleName(rule)
	if bundle == "" {
		return contentRejected, fmt.Sprintf("Rule %s/%s, which %s, isn't owned by a ProfileBundle, so the scan doesn't run with "+
			"it: in tenant namespaces, CEL scans only use the Rules that the parser of a ProfileBundle wrote, and CustomRules. "+
			"For a rule of your own, create a CustomRule and enable it in a TailoredProfile.", ns, rule.Name, ref.selectedBy), nil
	}
	pb := &compv1alpha1.ProfileBundle{}
	if err := r.Client.Get(context.TODO(), types.NamespacedName{Name: bundle, Namespace: ns}, pb); err != nil {
		if errors.IsNotFound(err) {
			return contentRejected, fmt.Sprintf("Rule %s/%s, which %s, belongs to ProfileBundle %s/%s, which doesn't exist, so the "+
				"scan doesn't run with it.", ns, rule.Name, ref.selectedBy, ns, bundle), nil
		}
		return contentRejected, "", err
	}
	switch pb.Status.DataStreamStatus {
	case compv1alpha1.DataStreamValid:
		return contentAccepted, "", nil
	case compv1alpha1.DataStreamPending, "":
		return contentPending, pb.Name, nil
	}
	return contentRejected, fmt.Sprintf("Rule %s/%s, which %s, belongs to ProfileBundle %s/%s, which is %s, so the scan doesn't "+
		"run with it; see the status of the ProfileBundle.", ns, rule.Name, ref.selectedBy, ns, pb.Name, pb.Status.DataStreamStatus), nil
}

// ruleBundleName returns the name of the ProfileBundle whose parser wrote
// rule: the bundle that its profile-bundle label names and that owns it as its
// controller. It returns "" if there is none.
func ruleBundleName(rule *compv1alpha1.Rule) string {
	name := rule.Labels[compv1alpha1.ProfileBundleOwnerLabel]
	owner := metav1.GetControllerOf(rule)
	if name == "" || owner == nil || owner.Kind != "ProfileBundle" ||
		owner.APIVersion != compv1alpha1.SchemeGroupVersion.String() || owner.Name != name {
		return ""
	}
	return name
}

// scanRunsContentImage returns whether the pods of the scan run spec.contentImage.
func scanRunsContentImage(instance *compv1alpha1.ComplianceScan) bool {
	scannerType, err := instance.GetScannerTypeIfValid()
	if err != nil {
		// Same default as the pod construction.
		scannerType = compv1alpha1.ScannerTypeOpenSCAP
	}
	scanType, err := instance.GetScanTypeIfValid()
	if err != nil {
		// Be conservative with an unknown scan type.
		return true
	}
	return !(scanType == compv1alpha1.ScanTypePlatform && scannerType == compv1alpha1.ScannerTypeCEL)
}

// rejectScan moves the scan to DONE with an ERROR result and the given message.
// It is a no-op if that is already what the scan records, so a rejected scan
// does not keep rewriting its own status.
//
// A pending rescan request is dropped as well. The DONE handler starts a new run
// for any scan that still carries the rescan annotation, and the PENDING handler,
// which normally removes it, is never reached by a scan that is rejected here.
// Left in place, the annotation would have the scan reset and rejected again
// without end.
func (r *ReconcileComplianceScan) rejectScan(instance *compv1alpha1.ComplianceScan, msg string) error {
	if instance.Status.Phase == compv1alpha1.PhaseDone &&
		instance.Status.Result == compv1alpha1.ResultError &&
		instance.Status.ErrorMessage == msg &&
		!instance.NeedsRescan() {
		return nil
	}
	instanceCopy := instance.DeepCopy()
	if instanceCopy.NeedsRescan() {
		delete(instanceCopy.Annotations, compv1alpha1.ComplianceScanRescanAnnotation)
		// Update refreshes instanceCopy, so the status below is written on top
		// of the object without the annotation.
		if err := r.Client.Update(context.TODO(), instanceCopy); err != nil {
			return err
		}
	}
	instanceCopy.Status.Result = compv1alpha1.ResultError
	instanceCopy.Status.ErrorMessage = msg
	instanceCopy.Status.Phase = compv1alpha1.PhaseDone
	instanceCopy.Status.EndTimestamp = &metav1.Time{Time: time.Now()}
	instanceCopy.Status.SetConditionInvalid()
	if err := r.Client.Status().Update(context.TODO(), instanceCopy); err != nil {
		return err
	}
	r.Metrics.IncComplianceScanStatus(instanceCopy.Name, instanceCopy.Status)
	return nil
}

// matchingProfileBundles returns the ProfileBundles whose content image and
// content file both match the scan's, among those whose content the scan may
// run. It is the single source of truth for "this scan's content was
// provisioned by the operator", used both by the content check (to refuse a
// content image that no ProfileBundle provides) and by
// notifyUseOfDeprecatedProfile (to locate the scan's Profile).
//
// A scan in the operator namespace may run the content of the bundles in its
// namespace. While tenant namespaces are restricted, a scan in a tenant
// namespace may only run the content of the bundles in the operator namespace,
// which the users of the tenant namespace can't change; otherwise it runs the
// content of the bundles in its own namespace, as in the operator namespace.
// For a scan that uses the operator namespace's content, the returned note
// explains this for messages.
func (r *ReconcileComplianceScan) matchingProfileBundles(instance *compv1alpha1.ComplianceScan) ([]compv1alpha1.ProfileBundle, string, error) {
	ns := instance.Namespace
	note := ""
	if common.UsesOperatorNamespaceContent(instance.Namespace) {
		ns = common.GetComplianceOperatorNamespace()
		note = fmt.Sprintf("While tenant namespaces are restricted, their scans run only the content of the ProfileBundles in namespace %s. "+
			"For other content, a cluster administrator creates a ProfileBundle with that content in namespace %s, "+
			"with the name of the ProfileBundle of the scan's profile. %s",
			common.GetComplianceOperatorNamespace(), common.GetComplianceOperatorNamespace(), common.TenantRestrictionNote())
	}
	pbs := &compv1alpha1.ProfileBundleList{}
	if err := r.Client.List(context.TODO(), pbs, client.InNamespace(ns)); err != nil {
		return nil, "", err
	}
	var matches []compv1alpha1.ProfileBundle
	for _, pb := range pbs.Items {
		if pb.Spec.ContentFile == instance.Spec.Content && pb.Spec.ContentImage == instance.Spec.ContentImage {
			matches = append(matches, pb)
		}
	}
	return matches, note, nil
}

func (r *ReconcileComplianceScan) notifyUseOfDeprecatedProfile(instance *compv1alpha1.ComplianceScan, logger logr.Logger) error {
	profile := &compv1alpha1.Profile{}
	tp := &compv1alpha1.TailoredProfile{}
	// The Profile to check: the first of these that exists.
	var profileNames []types.NamespacedName

	if instance.Spec.ScannerType == compv1alpha1.ScannerTypeCEL {
		tailoredProfiles := &compv1alpha1.TailoredProfileList{}
		profileGuid := instance.GetLabels()[compv1alpha1.ProfileGuidLabel]
		if err := r.Client.List(context.TODO(), tailoredProfiles, client.InNamespace(instance.Namespace)); err != nil {
			logger.Error(err, "Could not list TailoredProfiles", "ComplianceScan", instance.Name)
			return err
		}
		for _, t := range tailoredProfiles.Items {
			if t.GetLabels()[compv1alpha1.ProfileGuidLabel] == profileGuid {
				if t.GetAnnotations()[compv1alpha1.ProfileStatusAnnotation] == "deprecated" {
					logger.Info("ComplianceScan is running with a deprecated tailored profile", "ComplianceScan", instance.Name, "TailoredProfile", t.Name)
					r.Recorder.Eventf(
						instance, corev1.EventTypeWarning, "DeprecatedTailoredProfile",
						"TailoredProfile %s is deprecated and should be avoided. "+
							"Please consider using another profile", t.Name)
				}
				return nil
			}
		}
		// For CEL scans, we don't need to check ProfileBundles
		// CEL scans use TailoredProfiles with custom rules, not ProfileBundles
		return nil
	}

	if instance.Spec.TailoringConfigMap != nil {
		// The ComplianceScan references a TailoredProfile
		tpName := xccdf.GetNameFromXCCDFTailoredProfileID(instance.Spec.Profile)

		if err := r.Client.Get(context.TODO(), types.NamespacedName{Name: tpName, Namespace: instance.Namespace}, tp); err != nil {
			logger.Error(err, "Could not get TailoredProfile", "TailoredProfile", tpName, "ComplianceScan", instance.Name)
			return err
		}
		if tp.GetAnnotations()[compv1alpha1.ProfileStatusAnnotation] == "deprecated" {
			logger.Info("ComplianceScan is running with a deprecated tailored profile", instance.Name, tp.Name)
			r.Recorder.Eventf(
				instance, corev1.EventTypeWarning, "DeprecatedTailoredProfile",
				"TailoredProfile %s is deprecated and should be avoided. "+
					"Please consider using another profile", tp.Name)
			return nil
		}

		if tp.Spec.Extends == "" {
			return nil
		}
		// The extends field references a profile by its full name
		profileNames = []types.NamespacedName{{Name: tp.Spec.Extends, Namespace: instance.Namespace}}
	} else {
		// We first find the ProfileBundles matching the scan's spec, then we get the profile that matches the scan's Profile ID.
		// We do this because a profile ID is not unique across all PBs, but is unique withing a PB.
		// Several PBs can use the same content, and one that is still being parsed (or deleted) has no
		// Profiles, so we look for the Profile in each of them.
		// We can, but should not, infer the Profile name based on the ComplianceScan name.
		// Advanced users still could create Suites and Scans with arbitrary names, and that is exactly what we do in our tests.
		// The suite controller labels the scans it creates for a Profile with that Profile's name,
		// and we check that Profile first.
		matchingPBs, _, err := r.matchingProfileBundles(instance)
		if err != nil {
			logger.Error(err, "Could not list ProfileBundles")
			return err
		}
		xccdfProfileName := xccdf.GetProfileNameFromID(instance.Spec.Profile)
		for _, pb := range matchingPBs {
			// This is the full profile name,
			// taking into account the possiblity of an 'upstream-' prefix in the PB.
			// A Profile is in the namespace of its bundle.
			key := types.NamespacedName{Name: pb.Name + "-" + xccdfProfileName, Namespace: pb.Namespace}
			if key.Name == instance.GetLabels()[compv1alpha1.ProfileNameLabel] {
				profileNames = append([]types.NamespacedName{key}, profileNames...)
			} else {
				profileNames = append(profileNames, key)
			}
		}
		if len(profileNames) == 0 {
			logger.Info("Could not find ProfileBundle used by scan to check if the Profile is deprecated",
				"ComplianceScan", instance.Name,
				"Profile", instance.Spec.Profile,
				"ContentImage", instance.Spec.ContentImage,
				"Content", instance.Spec.Content)
			return nil
		}
	}

	var err error
	for _, key := range profileNames {
		if err = r.Client.Get(context.TODO(), key, profile); err == nil {
			break
		}
	}
	if err != nil {
		logger.Error(err, "Could not get Profile", "profiles", profileNames, "ns", instance.Namespace)
		return err
	}

	if profile.GetAnnotations()[compv1alpha1.ProfileStatusAnnotation] == "deprecated" {
		logger.Info("ComplianceScan is running with a deprecated profile", instance.Name, profile.Name)
		if instance.Spec.TailoringConfigMap != nil {
			r.Recorder.Eventf(
				instance, corev1.EventTypeWarning, "DeprecatedTailoredProfile",
				"TailoredProfile %s is extending a deprecated Profile (%s) that will be removed in a future version of Compliance Operator. "+
					"Please consider using a newer version of this profile", tp.Name, profile.Name)
		} else {
			r.Recorder.Eventf(
				instance, corev1.EventTypeWarning, "DeprecatedProfile",
				"Profile %s is deprecated and will be removed in a future version of Compliance Operator. "+
					"Please consider using a newer version of this profile", profile.Name)
		}
	}
	return nil
}

func (r *ReconcileComplianceScan) phasePendingHandler(instance *compv1alpha1.ComplianceScan, logger logr.Logger) (reconcile.Result, error) {
	logger.Info("Phase: Pending")

	err := r.notifyUseOfDeprecatedProfile(instance, logger)
	if err != nil {
		logger.Error(err, "Could not check whether the Profile used by ComplianceScan is deprecated", "ComplianceScan", instance.Name)
		instanceCopy := instance.DeepCopy()
		instanceCopy.Status.Phase = compv1alpha1.PhaseDone
		instanceCopy.Status.Result = compv1alpha1.ResultError
		instanceCopy.Status.ErrorMessage = "Could not check whether the Profile used by ComplianceScan is deprecated"
		instanceCopy.Status.StartTimestamp = &metav1.Time{Time: time.Now()}
		instanceCopy.Status.EndTimestamp = &metav1.Time{Time: time.Now()}
		err = r.Client.Status().Update(context.TODO(), instanceCopy)
		if err != nil {
			logger.Error(err, "Cannot update the status")
			return reconcile.Result{}, err
		}
		return reconcile.Result{}, nil
	}

	// Remove annotation if needed
	if instance.NeedsRescan() {
		instanceCopy := instance.DeepCopy()
		delete(instanceCopy.Annotations, compv1alpha1.ComplianceCheckCountAnnotation)
		delete(instanceCopy.Annotations, compv1alpha1.ComplianceScanRescanAnnotation)
		delete(instanceCopy.Annotations, compv1alpha1.ComplianceScanTimeoutAnnotation)
		err := r.Client.Update(context.TODO(), instanceCopy)
		return reconcile.Result{}, err
	}

	if instance.NeedsTimeoutRescan() {
		instanceCopy := instance.DeepCopy()
		delete(instanceCopy.Annotations, compv1alpha1.ComplianceScanTimeoutAnnotation)
		delete(instanceCopy.Annotations, compv1alpha1.ComplianceCheckCountAnnotation)
		err := r.Client.Update(context.TODO(), instanceCopy)
		return reconcile.Result{}, err
	}

	// Update the scan instance, the next phase is running
	instance.Status.Phase = compv1alpha1.PhaseLaunching
	instance.Status.Result = compv1alpha1.ResultNotAvailable
	instance.Status.StartTimestamp = &metav1.Time{Time: time.Now()}
	instance.Status.EndTimestamp = nil
	err = r.Client.Status().Update(context.TODO(), instance)
	if err != nil {
		logger.Error(err, "Cannot update the status")
		return reconcile.Result{}, err
	}

	// TODO: It might be better to store the list of eligible nodes in the CR so that if someone edits the CR or
	// adds/removes nodes while the scan is running, we just work on the same set?

	r.Metrics.IncComplianceScanStatus(instance.Name, instance.Status)
	return reconcile.Result{}, nil
}

func (r *ReconcileComplianceScan) phaseLaunchingHandler(h scanTypeHandler, logger logr.Logger) (reconcile.Result, error) {
	var err error

	logger.Info("Phase: Launching")

	scan := h.getScan()

	// Ensure the operand NetworkPolicies exist before launching any operand
	// pods, so the pods start with their network access already governed.
	if err = r.reconcileNetworkPolicies(context.TODO(), logger); err != nil {
		logger.Error(err, "Cannot reconcile operand NetworkPolicies")
		return reconcile.Result{}, err
	}

	// check the scanner type of the scan
	if scan.Spec.ScannerType == compv1alpha1.ScannerTypeOpenSCAP || scan.Spec.ScannerType == "" {
		err = createConfigMaps(r, scriptCmForScan(scan), envCmForScan(scan), envCmForPlatformScan(scan), scan)
		if err != nil {
			logger.Error(err, "Cannot create the configmaps")
			return reconcile.Result{}, err
		}

		if err = r.handleRootCASecret(scan, logger); err != nil {
			logger.Error(err, "Cannot create CA secret")
			return reconcile.Result{}, err
		}

		if scan.Spec.RawResultStorage.Enabled != nil && *scan.Spec.RawResultStorage.Enabled {
			if err = r.handleResultServerSecret(scan, logger); err != nil {
				logger.Error(err, "Cannot create result server cert secret")
				return reconcile.Result{}, err
			}

			if err = r.handleResultClientSecret(scan, logger); err != nil {
				logger.Error(err, "Cannot create result Client cert secret")
				return reconcile.Result{}, err
			}

			if resume, err := r.handleRawResultsForScan(scan, logger); err != nil || !resume {
				if err != nil {
					logger.Error(err, "Cannot create the PersistentVolumeClaims")
				}
				return reconcile.Result{}, err
			}

			if err = r.createResultServer(scan, logger); err != nil {
				logger.Error(err, "Cannot create result server")
				return reconcile.Result{}, err
			}

		}

		if err = r.handleRuntimeKubeletConfig(scan, logger); err != nil {
			logger.Error(err, "Cannot handle runtime kubelet config")
			return reconcile.Result{}, err
		}
	}

	if err = h.createScanWorkload(); err != nil {
		if !common.IsRetriable(err) {
			// Surface non-retriable errors to the CR
			logger.Info("Updating scan status due to unretriable error")
			scanCopy := scan.DeepCopy()
			scanCopy.Status.ErrorMessage = err.Error()
			scanCopy.Status.Result = compv1alpha1.ResultError
			scanCopy.Status.Phase = compv1alpha1.PhaseDone
			scanCopy.Status.EndTimestamp = &metav1.Time{Time: time.Now()}
			scanCopy.Status.SetConditionInvalid()
			if updateerr := r.Client.Status().Update(context.TODO(), scanCopy); updateerr != nil {
				logger.Error(updateerr, "Failed to update a scan")
				return reconcile.Result{}, updateerr
			}
			r.Metrics.IncComplianceScanStatus(scanCopy.Name, scanCopy.Status)
		}
		return common.ReturnWithRetriableError(logger, err)
	}
	// if we got here, there are no new pods to be created, move to the next phase
	scan.Status.Phase = compv1alpha1.PhaseRunning
	scan.Status.SetConditionsProcessing()
	err = r.Client.Status().Update(context.TODO(), scan)
	if err != nil {
		// metric status update error
		return reconcile.Result{}, err
	}
	r.Metrics.IncComplianceScanStatus(scan.Name, scan.Status)
	return reconcile.Result{}, nil
}

// getRuntimeKubeletConfig gets the runtime kubeletconfig for a node
// by fetching /api/v1/nodes/$nodeName/proxy/configz endpoint use the kubeClientset
// and store it in a configmap for each node
func (r *ReconcileComplianceScan) getRuntimeKubeletConfig(nodeName string) (string, error) {
	// get the runtime kubeletconfig
	kubeletConfigIO, err := r.ClientSet.CoreV1().RESTClient().Get().RequestURI("/api/v1/nodes/" + nodeName + "/proxy/configz").Stream(context.TODO())
	if err != nil {
		return "", fmt.Errorf("cannot get the runtime kubelet config for node %s: %v", nodeName, err)
	}
	defer kubeletConfigIO.Close()
	kubeletConfig, err := ioutil.ReadAll(kubeletConfigIO)
	if err != nil {
		return "", fmt.Errorf("cannot read the runtime kubelet config for node %s: %v", nodeName, err)
	}
	// kubeletConfig is a byte array, we need to convert it to string
	kubeletConfigStr := string(kubeletConfig)
	return kubeletConfigStr, nil
}

func (r *ReconcileComplianceScan) createKubeletConfigCM(instance *compv1alpha1.ComplianceScan, node *corev1.Node) error {
	kubeletConfig, err := r.getRuntimeKubeletConfig(node.Name)
	if err != nil {
		return fmt.Errorf("cannot get the runtime kubelet config for node %s: %v", node.Name, err)
	}
	trueP := true
	// create a configmap for the node
	kubeletConfigCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      getKubeletCMNameForScan(instance, node),
			Namespace: instance.Namespace,
			CreationTimestamp: metav1.Time{
				Time: time.Now(),
			},
			Labels: map[string]string{
				compv1alpha1.ComplianceScanLabel: instance.Name,
				compv1alpha1.KubeletConfigLabel:  "",
			},
		},
		Data: map[string]string{
			KubeletConfigMapName: kubeletConfig,
		},
		Immutable: &trueP,
	}
	err = r.Client.Create(context.TODO(), kubeletConfigCM)
	if err != nil {
		return err
	}
	return nil
}

func (r *ReconcileComplianceScan) getNodesForScan(instance *compv1alpha1.ComplianceScan) (corev1.NodeList, error) {
	nodes := corev1.NodeList{}
	nodeScanSelector := map[string]string{"kubernetes.io/os": "linux"}
	listOpts := client.ListOptions{
		LabelSelector: labels.SelectorFromSet(labels.Merge(instance.Spec.NodeSelector, nodeScanSelector)),
	}

	if err := r.Client.List(context.TODO(), &nodes, &listOpts); err != nil {
		return nodes, err
	}
	return nodes, nil
}

func (r *ReconcileComplianceScan) handleRuntimeKubeletConfig(instance *compv1alpha1.ComplianceScan, logger logr.Logger) error {
	// only handle node scans
	if instance.Spec.ScanType != compv1alpha1.ScanTypeNode {
		return nil
	}
	nodes, err := r.getNodesForScan(instance)
	if err != nil {
		logger.Error(err, "Cannot get the nodes for the scan")
		return err
	}
	for _, node := range nodes.Items {
		// check if the configmap already exists for the node
		kubeletConfigCM := &corev1.ConfigMap{}
		err := r.Client.Get(context.TODO(), types.NamespacedName{Name: getKubeletCMNameForScan(instance, &node), Namespace: instance.Namespace}, kubeletConfigCM)
		if err != nil {
			if !errors.IsNotFound(err) {
				logger.Error(err, "Error getting the configmap for the runtime kubeletconfig", "node", node.Name)
				return err
			}
			// create a configmap for the node
			err = r.createKubeletConfigCM(instance, &node)
			logger.Info("Created a new configmap for the node", "configmap", kubeletConfigCM.Name, "node", node.Name)
			if err != nil {
				logger.Error(err, "Error creating the configmap for the runtime kubeletconfig", "node", node.Name)
				return err
			}
			continue
		}
	}
	return nil
}

func (r *ReconcileComplianceScan) phaseRunningHandler(h scanTypeHandler, logger logr.Logger) (reconcile.Result, error) {
	logger.Info("Phase: Running")

	running, timeoutNodes, err := h.handleRunningScan()

	if err != nil {
		return reconcile.Result{}, err
	}

	if len(timeoutNodes) > 0 {
		scan := h.getScan()
		scan = scan.DeepCopy()

		if scan.NeedsTimeoutRescan() {
			// If we already have rescan annotation, we need to update the scan status
			return r.updateScanStatusOnTimeout(scan, timeoutNodes, logger)
		} else {
			// If we don't have rescan annotation, we need to add them
			return r.setAnnotationOnTimeout(scan, timeoutNodes, logger)
		}
	}

	if running {
		// The platform scan pod is still running, go back to queue.
		return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, nil
	}

	scan := h.getScan()
	// if we got here, there are no pods running, move to the Aggregating phase
	scan.Status.Phase = compv1alpha1.PhaseAggregating
	err = r.Client.Status().Update(context.TODO(), scan)
	if err != nil {
		// metric status update error
		return reconcile.Result{}, err
	}
	r.Metrics.IncComplianceScanStatus(scan.Name, scan.Status)
	return reconcile.Result{}, nil
}

func (r *ReconcileComplianceScan) updateScanStatusOnTimeout(scan *compv1alpha1.ComplianceScan, timeoutNodes []string, logger logr.Logger) (reconcile.Result, error) {
	remRetries := scan.Status.RemainingRetries
	var err error
	// If we have retries left, let's retry the scan
	scan.Status.Phase = compv1alpha1.PhaseDone
	scan.Status.EndTimestamp = &metav1.Time{Time: time.Now()}
	scan.Status.Result = compv1alpha1.ResultError
	scan.Status.ErrorMessage = "Timeout while waiting for the scan pod to be finished."
	scan.Status.SetConditionTimeout()

	if remRetries > 0 {
		logger.Info("Retrying scan", "compliancescan", scan.ObjectMeta.Name, "node", strings.Join(timeoutNodes, ","))
		r.Recorder.Eventf(scan, corev1.EventTypeWarning, "Retrying", "Retrying scan %s due to timeout on %s", scan.ObjectMeta.Name, strings.Join(timeoutNodes, ","))
		scan.Status.RemainingRetries = remRetries - 1
		err = r.Client.Status().Update(context.TODO(), scan)
		if err != nil {
			return reconcile.Result{}, err
		}
	} else {
		logger.Info("No retries left, marking scan as failed", "compliancescan", scan.ObjectMeta.Name, "node", strings.Join(timeoutNodes, ","))
		scan.Status.RemainingRetries = scan.Spec.MaxRetryOnTimeout
		r.generateResultEventForScan(scan, logger)
		err = r.Client.Status().Update(context.TODO(), scan)
		if err != nil {
			return reconcile.Result{}, err
		}
	}
	return reconcile.Result{}, nil
}

func (r *ReconcileComplianceScan) setAnnotationOnTimeout(scan *compv1alpha1.ComplianceScan, timeoutNodes []string, logger logr.Logger) (reconcile.Result, error) {
	if scan.Annotations == nil {
		scan.Annotations = make(map[string]string)
	}
	scan.Annotations[compv1alpha1.ComplianceScanTimeoutAnnotation] = strings.Join(timeoutNodes, ",")
	if scan.Status.RemainingRetries > 0 {
		scan.Annotations[compv1alpha1.ComplianceScanRescanAnnotation] = ""
	}
	err := r.Client.Update(context.TODO(), scan)
	if err != nil {
		return reconcile.Result{}, err
	}
	return reconcile.Result{}, nil
}

func (r *ReconcileComplianceScan) phaseAggregatingHandler(h scanTypeHandler, logger logr.Logger) (reconcile.Result, error) {
	logger.Info("Phase: Aggregating")
	instance := h.getScan()
	// We will skip aggregation if the scan is a CEL scan
	if instance.Spec.ScannerType == compv1alpha1.ScannerTypeOpenSCAP || instance.Spec.ScannerType == "" {
		isReady, warnings, err := h.shouldLaunchAggregator()

		if warnings != "" {
			instance.Status.Warnings = warnings
		}

		// We only wait if there are no errors.
		if err == nil && !isReady {
			logger.Info("ConfigMap missing (not ready). Requeuing.")
			return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, nil
		}

		if err != nil {
			instance.Status.Phase = compv1alpha1.PhaseDone
			instance.Status.EndTimestamp = &metav1.Time{Time: time.Now()}
			instance.Status.Result = compv1alpha1.ResultError
			instance.Status.SetConditionInvalid()
			instance.Status.ErrorMessage = err.Error()
			err = r.updateStatusWithEvent(instance, logger)
			if err != nil {
				// metric status update error
				return reconcile.Result{}, err
			}
			r.Metrics.IncComplianceScanStatus(instance.Name, instance.Status)
			return reconcile.Result{}, nil
		}

		// The aggregator pod runs the content image too, so it is created only
		// here, right after its content inputs are checked. The lookup reads
		// the cache: while the cache still lists a pod that is gone, nothing is
		// created, and the pod is checked and created again once the cache
		// catches up.
		aggregatorExists, err := r.aggregatorPodExists(instance)
		if err != nil {
			logger.Error(err, "Failed to check if the aggregator pod exists")
			return reconcile.Result{}, err
		}
		if !aggregatorExists {
			nameMsg, err := r.checkScanName(instance)
			if err != nil {
				return reconcile.Result{}, err
			}
			if nameMsg != "" {
				logger.Info("Refusing to launch the aggregator pod", "reason", nameMsg)
				if err := r.rejectScan(instance, nameMsg); err != nil {
					return reconcile.Result{}, err
				}
				return reconcile.Result{Requeue: true}, nil
			}
			outcome, msg, err := r.checkContentInputs(instance)
			if err != nil {
				return reconcile.Result{}, err
			}
			switch outcome {
			case contentRejected:
				logger.Info("Refusing to launch the aggregator pod", "reason", msg)
				if err := r.rejectScan(instance, msg); err != nil {
					return reconcile.Result{}, err
				}
				// The DONE phase handler cleans up the scan pods on the next reconcile.
				return reconcile.Result{Requeue: true}, nil
			case contentPending:
				logger.Info("Waiting before launching the aggregator pod", "reason", msg)
				if err := r.reportContentWait(instance, msg); err != nil {
					return reconcile.Result{}, err
				}
				return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, nil
			}
			if waitedForContent(instance) {
				// The pod is created on the next pass.
				return reconcile.Result{Requeue: true}, r.clearContentWait(instance)
			}

			logger.Info("Creating an aggregator pod for scan")
			aggregator := r.newAggregatorPod(instance, logger)
			if priorityClassExist, why := utils.ValidatePriorityClassExist(aggregator.Spec.PriorityClassName, r.Client); !priorityClassExist {
				logger.Info(why, "aggregator", aggregator.Name)
				r.Recorder.Eventf(aggregator, corev1.EventTypeWarning, "PriorityClass", why+" aggregator:"+aggregator.Name)
				aggregator.Spec.PriorityClassName = ""
			}
			if err := r.launchAggregatorPod(instance, aggregator, logger); err != nil {
				logger.Error(err, "Failed to launch aggregator pod", "aggregator", aggregator)
				return reconcile.Result{}, err
			}
		}
		running, err := isAggregatorRunning(r, instance, logger)
		if errors.IsNotFound(err) {
			// Suppress loud error message by requeueing
			return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault / 2}, nil
		} else if err != nil {
			logger.Error(err, "Failed to check if aggregator pod is running", "aggregator", getAggregatorPodName(instance.Name))
			return reconcile.Result{}, err
		}

		if running {
			logger.Info("Remaining in the aggregating phase")
			instance.Status.Phase = compv1alpha1.PhaseAggregating
			err = r.Client.Status().Update(context.TODO(), instance)
			if err != nil {
				logger.Error(err, "Cannot update the status, requeueing")
				return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, nil
			}
			r.Metrics.IncComplianceScanStatus(instance.Name, instance.Status)
			return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, nil
		}
	}

	logger.Info("Moving on to the Done phase")

	result, isReady, err := gatherResults(r, h)

	// We only wait if there are no errors.
	if err == nil && !isReady {
		logger.Info("ConfigMap missing or not ready. Requeuing.")
		return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, nil
	}

	instance.Status.Result = result
	if err != nil {
		instance.Status.ErrorMessage = err.Error()
	}

	// count the number of checks that were run
	checkCount, err := r.fetchResultCounts(instance, logger)
	if err != nil {
		logger.Error(err, "Cannot fetch the number of checks")
		return reconcile.Result{}, err
	}

	// check if instance has any annotation before checking for check count
	// to avoid nil pointer exception in case of missing annotation
	if instance.Annotations == nil {
		instance.Annotations = make(map[string]string)
	}
	if _, ok := instance.Annotations[compv1alpha1.ComplianceCheckCountAnnotation]; !ok {
		instanceCopy := instance.DeepCopy()
		instanceCopy.Annotations[compv1alpha1.ComplianceCheckCountAnnotation] = strconv.Itoa(checkCount)
		if err := r.Client.Update(context.TODO(), instanceCopy); err != nil {
			logger.Error(err, "Cannot update the scan with the check count")
			return reconcile.Result{}, err
		}
		return reconcile.Result{Requeue: true}, nil
	}

	instance.Status.Phase = compv1alpha1.PhaseDone
	instance.Status.EndTimestamp = &metav1.Time{Time: time.Now()}
	instance.Status.SetConditionReady()
	err = r.updateStatusWithEvent(instance, logger)
	if err != nil {
		// metric status update error
		return reconcile.Result{}, err
	}
	r.Metrics.IncComplianceScanStatus(instance.Name, instance.Status)
	return reconcile.Result{}, nil
}

func (r *ReconcileComplianceScan) fetchResultCounts(scan *compv1alpha1.ComplianceScan, logger logr.Logger) (int, error) {
	var checkList compv1alpha1.ComplianceCheckResultList
	checkListOpts := client.MatchingLabels{
		compv1alpha1.ComplianceScanLabel: scan.Name,
	}
	if err := r.Client.List(context.TODO(), &checkList, &checkListOpts, client.InNamespace(scan.Namespace)); err != nil {
		logger.Error(err, "Cannot list the check results")
		return 0, err
	}
	return len(checkList.Items), nil
}

func (r *ReconcileComplianceScan) phaseDoneHandler(h scanTypeHandler, instance *compv1alpha1.ComplianceScan, logger logr.Logger, doDelete bool) (reconcile.Result, error) {
	var err error
	logger.Info("Phase: Done")

	// The objects named after a scan that another scan of the same name takes
	// precedence over are that scan's, so they are left alone.
	opScan, err := r.operatorScanWithSameName(instance)
	if err != nil {
		return reconcile.Result{}, err
	}
	cleanUp := opScan == ""
	if !cleanUp {
		logger.Info("Leaving the objects named after the scan to another scan of the same name", "ComplianceScan", opScan)
	}

	// the scan pods and the aggregator are done at this point and can be cleaned up
	// unless we are running in debug mode and thus requested them to stay
	// around for later inspection
	if cleanUp && (doDelete == true || instance.Spec.Debug == false || instance.NeedsRescan()) {
		// Don't try to clean up scan-type specific resources
		// if it was an unknown scan type
		if h != nil {
			if err := h.cleanup(); err != nil {
				logger.Error(err, "Cannot clean up scan pods")
				return reconcile.Result{}, err
			}
		}

		if err := r.deleteAggregator(instance, logger); err != nil {
			logger.Error(err, "Cannot delete aggregator")
			return reconcile.Result{}, err
		}

	}

	// We need to remove resources before doing a re-scan
	if doDelete || instance.NeedsRescan() {
		logger.Info("Cleaning up scan's resources")
		if cleanUp && (instance.Spec.ScannerType == compv1alpha1.ScannerTypeOpenSCAP || instance.Spec.ScannerType == "") {

			if err := r.deleteResultServer(instance, logger); err != nil {
				logger.Error(err, "Cannot delete result server")
				return reconcile.Result{}, err
			}

			if err = r.deleteResultServerSecret(instance, logger); err != nil {
				logger.Error(err, "Cannot delete result server cert secret")
				return reconcile.Result{}, err
			}

			if err = r.deleteResultClientSecret(instance, logger); err != nil {
				logger.Error(err, "Cannot delete result Client cert secret")
				return reconcile.Result{}, err
			}

			if err = r.deleteRootCASecret(instance, logger); err != nil {
				logger.Error(err, "Cannot delete CA secret")
				return reconcile.Result{}, err
			}

			if err = r.deleteScriptConfigMaps(instance, logger); err != nil {
				logger.Error(err, "Cannot delete script ConfigMaps")
				return reconcile.Result{}, err
			}

			if err := r.deleteKubeletConfigConfigMaps(instance, logger); err != nil {
				logger.Error(err, "Cannot delete KubeletConfig ConfigMaps")
				return reconcile.Result{}, err
			}
		}

		if instance.NeedsRescan() {

			if cleanUp {
				if err = r.deleteResultConfigMaps(instance, logger); err != nil {
					logger.Error(err, "Cannot delete result ConfigMaps")
					return reconcile.Result{}, err
				}
			}

			// reset phase
			logger.Info("Resetting scan")
			instanceCopy := instance.DeepCopy()
			instanceCopy.Status.Phase = compv1alpha1.PhasePending
			instanceCopy.Status.Result = compv1alpha1.ResultNotAvailable
			// The message belongs to the run that is over. Without this, a scan
			// that was rejected or timed out keeps showing that error after a
			// later run succeeded.
			instanceCopy.Status.ErrorMessage = ""
			instanceCopy.Status.StartTimestamp = &metav1.Time{Time: time.Now()}
			if instance.Status.CurrentIndex == math.MaxInt64 {
				instanceCopy.Status.CurrentIndex = 0
			} else {
				instanceCopy.Status.CurrentIndex = instance.Status.CurrentIndex + 1
			}
			err = r.Client.Status().Update(context.TODO(), instanceCopy)
			if err != nil {
				// metric status update error
				return reconcile.Result{}, err
			}
			r.Metrics.IncComplianceScanStatus(instanceCopy.Name, instanceCopy.Status)
			return reconcile.Result{}, nil
		}
	} else if cleanUp {
		// If we're done with the scan but we're not cleaning up just yet.
		if (instance.Spec.RawResultStorage.Enabled != nil && *instance.Spec.RawResultStorage.Enabled) || (instance.Spec.ScannerType == compv1alpha1.ScannerTypeOpenSCAP || instance.Spec.ScannerType == "") {

			// scale down resultserver so it's not still listening for requests.
			if err := r.scaleDownResultServer(instance, logger); err != nil {
				logger.Error(err, "Cannot scale down result server")
				return reconcile.Result{}, err
			}

		}
	}

	return reconcile.Result{}, nil
}

func (r *ReconcileComplianceScan) scanDeleteHandler(instance *compv1alpha1.ComplianceScan, logger logr.Logger) (reconcile.Result, error) {
	if common.ContainsFinalizer(instance.ObjectMeta.Finalizers, compv1alpha1.ScanFinalizer) {
		logger.Info("The scan is being deleted")
		scanToBeDeleted := instance.DeepCopy()

		scanTypeHandler, err := getScanTypeHandler(r, scanToBeDeleted, logger)
		if err != nil && !goerrors.Is(err, compv1alpha1.ErrUnkownScanType) {
			return reconcile.Result{}, err
		}

		// Force remove rescan annotation since we're deleting the scan
		if scanToBeDeleted.NeedsRescan() {
			delete(scanToBeDeleted.Annotations, compv1alpha1.ComplianceScanRescanAnnotation)
		}

		// remove objects by forcing handling of phase DONE
		if _, err := r.phaseDoneHandler(scanTypeHandler, scanToBeDeleted, logger, doDelete); err != nil {
			// if fail to delete the external dependency here, return with error
			// so that it can be retried
			return reconcile.Result{}, err
		}

		opScan, err := r.operatorScanWithSameName(scanToBeDeleted)
		if err != nil {
			return reconcile.Result{}, err
		}
		// As in phaseDoneHandler, the objects named after the scan are left
		// to the scan of the same name that takes precedence.
		if opScan == "" {
			if err := r.deleteResultConfigMaps(scanToBeDeleted, logger); err != nil {
				logger.Error(err, "Cannot delete result ConfigMaps")
				return reconcile.Result{}, err
			}

			if err := r.deleteRawResultsForScan(scanToBeDeleted); err != nil {
				logger.Error(err, "Cannot delete raw results")
				return reconcile.Result{}, err
			}
		}

		// remove our finalizer from the list and update it.
		scanToBeDeleted.ObjectMeta.Finalizers = common.RemoveFinalizer(scanToBeDeleted.ObjectMeta.Finalizers, compv1alpha1.ScanFinalizer)
		if err := r.Client.Update(context.TODO(), scanToBeDeleted); err != nil {
			return reconcile.Result{}, err
		}
	}

	// Stop reconciliation as the item is being deleted
	return reconcile.Result{}, nil
}

func (r *ReconcileComplianceScan) updateStatusWithEvent(scan *compv1alpha1.ComplianceScan, logger logr.Logger) error {
	err := r.Client.Status().Update(context.TODO(), scan)
	if err != nil {
		return err
	}
	if r.Recorder != nil {
		r.generateResultEventForScan(scan, logger)
	}
	return nil
}

func (r *ReconcileComplianceScan) generateResultEventForScan(scan *compv1alpha1.ComplianceScan, logger logr.Logger) {
	logger.Info("Generating result event for scan")

	// Event for Suite
	r.Recorder.Eventf(
		scan, corev1.EventTypeNormal, "ResultAvailable",
		"ComplianceScan's result is: %s", scan.Status.Result,
	)

	if scan.Status.Result == compv1alpha1.ResultNotApplicable {
		r.Recorder.Eventf(
			scan, corev1.EventTypeWarning, "ScanNotApplicable",
			"The scan result is not applicable, please check if you're using the correct platform or if the nodeSelector matches nodes.")
	} else if scan.Status.Result == compv1alpha1.ResultInconsistent {
		r.Recorder.Eventf(
			scan, corev1.EventTypeNormal, "ScanNotConsistent",
			"The scan result is not consistent, please check for scan results labeled with %s",
			compv1alpha1.ComplianceCheckInconsistentLabel)
	}

	err, haveOutdatedRems := utils.HaveOutdatedRemediations(r.Client)
	if err != nil {
		logger.Info("Could not check if there exist any obsolete remediations", "Scan.Name", scan.Name)
	}
	if haveOutdatedRems {
		r.Recorder.Eventf(
			scan, corev1.EventTypeNormal, "HaveOutdatedRemediations",
			"The scan produced outdated remediations, please check for complianceremediation objects labeled with %s",
			compv1alpha1.OutdatedRemediationLabel)
	}
}

func (r *ReconcileComplianceScan) deleteScriptConfigMaps(instance *compv1alpha1.ComplianceScan, logger logr.Logger) error {
	inNs := client.InNamespace(common.GetComplianceOperatorNamespace())
	withLabel := client.MatchingLabels{
		compv1alpha1.ComplianceScanLabel: instance.Name,
		compv1alpha1.ScriptLabel:         "",
	}
	err := r.Client.DeleteAllOf(context.Background(), &corev1.ConfigMap{}, inNs, withLabel)
	if err != nil {
		return err
	}
	return nil
}

func (r *ReconcileComplianceScan) deleteResultConfigMaps(instance *compv1alpha1.ComplianceScan, logger logr.Logger) error {
	inNs := client.InNamespace(common.GetComplianceOperatorNamespace())
	withLabel := client.MatchingLabels{compv1alpha1.ComplianceScanLabel: instance.Name}
	err := r.Client.DeleteAllOf(context.Background(), &corev1.ConfigMap{}, inNs, withLabel)
	if err != nil {
		return err
	}
	return nil
}

func (r *ReconcileComplianceScan) deleteKubeletConfigConfigMaps(instance *compv1alpha1.ComplianceScan, logger logr.Logger) error {
	inNs := client.InNamespace(common.GetComplianceOperatorNamespace())
	withLabel := client.MatchingLabels{
		compv1alpha1.ComplianceScanLabel: instance.Name,
		compv1alpha1.KubeletConfigLabel:  "",
	}
	err := r.Client.DeleteAllOf(context.Background(), &corev1.ConfigMap{}, inNs, withLabel)
	if err != nil {
		return err
	}
	return nil
}

// returns true if the pod is still running, false otherwise
func isPodRunningInNode(r *ReconcileComplianceScan, scanInstance *compv1alpha1.ComplianceScan, node *corev1.Node, timeout time.Duration, logger logr.Logger) (bool, error) {
	podName := getPodForNodeName(scanInstance.Name, node.Name)
	running, err := isPodRunning(r, podName, common.GetComplianceOperatorNamespace(), timeout, logger)
	if !running && err == nil {
		// Pod finished successfully — check init container termination messages
		// for warnings (e.g. sshd config failures) and surface them as events.
		checkInitContainerWarnings(r, scanInstance, podName, logger)
	}
	return running, err
}

// checkInitContainerWarnings inspects init container termination messages and
// emits warning events on the ComplianceScan for any that reported issues.
func checkInitContainerWarnings(r *ReconcileComplianceScan, scan *compv1alpha1.ComplianceScan, podName string, logger logr.Logger) {
	pod := &corev1.Pod{}
	err := r.Client.Get(context.TODO(), types.NamespacedName{
		Name:      podName,
		Namespace: common.GetComplianceOperatorNamespace(),
	}, pod)
	if err != nil {
		return
	}
	for i := range pod.Status.InitContainerStatuses {
		status := &pod.Status.InitContainerStatuses[i]
		if status.State.Terminated != nil && status.State.Terminated.Message != "" {
			logger.Info("Init container reported warning",
				"container", status.Name,
				"message", status.State.Terminated.Message,
				"pod", podName)
			r.Recorder.Eventf(scan, corev1.EventTypeWarning, "InitContainerWarning",
				"Init container %q in pod %s: %s",
				status.Name, podName, status.State.Terminated.Message)
		}
	}
}

// returns true if the pod is still running, false otherwise
func isPlatformScanPodRunning(r *ReconcileComplianceScan, scanInstance *compv1alpha1.ComplianceScan, timeout time.Duration, logger logr.Logger) (bool, error) {
	logger.Info("Retrieving platform scan pod.", "Name", scanInstance.Name+"-"+PlatformScanName)

	podName := getPodForNodeName(scanInstance.Name, PlatformScanName)
	return isPodRunning(r, podName, common.GetComplianceOperatorNamespace(), timeout, logger)
}

func isPodRunning(r *ReconcileComplianceScan, podName, namespace string, timeout time.Duration, logger logr.Logger) (bool, error) {
	podlogger := logger.WithValues("Pod.Name", podName)
	foundPod := &corev1.Pod{}
	err := r.Client.Get(context.TODO(), types.NamespacedName{Name: podName, Namespace: namespace}, foundPod)
	if err != nil {
		podlogger.Error(err, "Cannot retrieve pod")
		return false, err
	} else if foundPod.Status.Phase == corev1.PodSucceeded {
		podlogger.Info("Pod has finished")
		return false, nil
	}

	// Check PodScheduled condition
	for _, condition := range foundPod.Status.Conditions {
		if condition.Type == corev1.PodScheduled {
			if condition.Reason == corev1.PodReasonUnschedulable {
				podlogger.Info("Pod unschedulable")
				return false, newPodUnschedulableError(foundPod.Name, condition.Message)
			}
			break
		}
	}

	// We check for failured in the end, as we want to make sure that conditions
	// are checked first.
	if foundPod.Status.Phase == corev1.PodFailed {
		podlogger.Info("Pod failed. It should be restarted.", "Reason", foundPod.Status.Reason, "Message", foundPod.Status.Message)
		// We mark this as if the pod is still running, as it should be
		// restarted by the kubelet due to the restart policy
		return true, nil
	}

	// the pod is still running or being created etc
	podlogger.Info("Pod still running")

	// if timeout is not set, we don't check for timeout
	if timeout == podTimeoutDisable {
		return true, nil
	}

	podCreatiopnTime := foundPod.CreationTimestamp.Time
	if time.Since(podCreatiopnTime) > timeout {
		podlogger.Info("Pod timed out")
		timeoutErr := common.NewTimeoutError("Timeout reached while waiting for the scan to finish in the pod: %s", podName)
		return true, timeoutErr
	}

	return true, nil
}

func getPlatformScanCM(r *ReconcileComplianceScan, instance *compv1alpha1.ComplianceScan) (*corev1.ConfigMap, error) {
	return getResultCM(r, instance, getConfigMapForNodeName(instance.Name, PlatformScanName))
}

func getNodeScanCM(r *ReconcileComplianceScan, instance *compv1alpha1.ComplianceScan, nodeName string) (*corev1.ConfigMap, error) {
	return getResultCM(r, instance, getConfigMapForNodeName(instance.Name, nodeName))
}

// foreignResultError means that a result ConfigMap of a scan was produced for
// the scan of the same name in another namespace.
type foreignResultError struct {
	msg string
}

func (e *foreignResultError) Error() string {
	return e.msg
}

func isForeignResult(err error) bool {
	var foreign *foreignResultError
	return goerrors.As(err, &foreign)
}

// getResultCM returns the result ConfigMap named name of the scan. If the
// ConfigMap holds the results of the scan of the same name in another
// namespace, it returns a foreignResultError: the result of the scan can't be
// told, and the scan has to run again. When the policy of tenant namespaces is
// unrestricted, the ConfigMap is returned whichever scan it holds the results
// of, as before scans of the same name were kept apart.
func getResultCM(r *ReconcileComplianceScan, instance *compv1alpha1.ComplianceScan, name string) (*corev1.ConfigMap, error) {
	targetCM := types.NamespacedName{
		Name:      name,
		Namespace: common.GetComplianceOperatorNamespace(),
	}

	foundCM := &corev1.ConfigMap{}
	if err := r.Client.Get(context.TODO(), targetCM, foundCM); err != nil {
		return foundCM, err
	}
	if !common.TenantNamespacesUnrestricted() && !utils.IsResultConfigMapOf(foundCM, instance.Namespace) {
		return foundCM, &foreignResultError{msg: fmt.Sprintf(
			"ConfigMap %s/%s holds results of the scan of the same name in namespace %s, not of this scan; "+
				"rerun this scan, and if this happens again, give it a name that no scan in another namespace has",
			targetCM.Namespace, targetCM.Name, utils.ResultConfigMapOwnerNamespace(foundCM))}
	}
	return foundCM, nil
}

// gatherResults will iterate the nodes in the scan and get the results
// for the OpenSCAP check. If the results haven't yet been persisted in
// the relevant ConfigMap, the a requeue will be requested since the
// results are not ready.
func gatherResults(r *ReconcileComplianceScan, h scanTypeHandler) (compv1alpha1.ComplianceScanStatusResult, bool, error) {
	instance := h.getScan()

	result, isReady, err := h.gatherResults()

	if err != nil {
		return result, isReady, err
	}

	// If there are any inconsistent results, always just return
	// the state as inconsistent unless there was an error earlier
	var checkList compv1alpha1.ComplianceCheckResultList
	checkListOpts := client.MatchingLabels{
		compv1alpha1.ComplianceCheckInconsistentLabel: "",
		compv1alpha1.ComplianceScanLabel:              instance.Name,
	}
	if err := r.Client.List(context.TODO(), &checkList, &checkListOpts, client.InNamespace(instance.Namespace)); err != nil {
		isReady = false
	}
	if len(checkList.Items) > 0 {
		return compv1alpha1.ResultInconsistent, isReady,
			fmt.Errorf("results were not consistent, search for compliancecheckresults labeled with %s",
				compv1alpha1.ComplianceCheckInconsistentLabel)
	}

	return result, isReady, nil
}

// pod names are limited to 63 chars, inclusive. Try to use a friendly name, if that can't be done,
// just use a hash. Either way, the node would be present in a label of the pod.
func getPodForNodeName(scanName, nodeName string) string {
	return utils.DNSLengthName("openscap-pod-", "%s-%s-pod", scanName, nodeName)
}

func getConfigMapForNodeName(scanName, nodeName string) string {
	return utils.DNSLengthName("openscap-pod-", "%s-%s-pod", scanName, nodeName)
}

func getInitContainerImage(scanSpec *compv1alpha1.ComplianceScanSpec, logger logr.Logger) string {
	image := utils.GetComponentImage(utils.CONTENT)

	if scanSpec.ContentImage != "" {
		image = scanSpec.ContentImage
	}

	logger.Info("Content image", "image", image)
	return image
}
