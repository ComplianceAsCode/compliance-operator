package scansettingbinding

import (
	"context"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"

	compliancev1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const (
	// The default time we should wait before requeuing
	requeueAfterDefault = 10 * time.Second
	// roleValRegexp evaluates role values. The limit comes
	// from the label limit (63) minus the length of
	// "node-role.kubernetes.io/".
	roleValRegexp     = `^([a-zA-Z0-9-]){1,39}$`
	invalidRoleRegexp = `[^a-zA-Z0-9-]+`
)

var log = logf.Log.WithName("scansettingbindingctrl")

func (r *ReconcileScanSettingBinding) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&compliancev1alpha1.ScanSettingBinding{}).
		Complete(r)
}

func Add(mgr manager.Manager, met *metrics.Metrics, _ utils.CtlplaneSchedulingInfo, _ *kubernetes.Clientset) error {
	return add(mgr, newReconciler(mgr, met))
}

// newReconciler returns a new reconcile.Reconciler
func newReconciler(mgr manager.Manager, met *metrics.Metrics) reconcile.Reconciler {
	return &ReconcileScanSettingBinding{Client: mgr.GetClient(), Scheme: mgr.GetScheme(),
		Recorder:    common.NewSafeRecorder("scansettingbindingctrl", mgr),
		Metrics:     met,
		roleVal:     regexp.MustCompile(roleValRegexp),
		invalidRole: regexp.MustCompile(invalidRoleRegexp),
	}
}

// add adds a new Controller to mgr with r as the reconcile.Reconciler
func add(mgr manager.Manager, r reconcile.Reconciler) error {
	ssMapper := &scanSettingMapper{mgr.GetClient()}
	tpMapper := &tailoredProfileMapper{mgr.GetClient()}
	pbMapper := &profileBundleMapper{mgr.GetClient()}

	return ctrl.NewControllerManagedBy(mgr).
		Named("scansettingbinding-controller").
		For(&compliancev1alpha1.ScanSettingBinding{}).
		Owns(&compliancev1alpha1.ComplianceSuite{}).
		Watches(&compliancev1alpha1.ScanSetting{}, handler.EnqueueRequestsFromMapFunc(ssMapper.Map)).
		Watches(&compliancev1alpha1.TailoredProfile{}, handler.EnqueueRequestsFromMapFunc(tpMapper.Map)).
		Watches(&compliancev1alpha1.ProfileBundle{}, handler.EnqueueRequestsFromMapFunc(pbMapper.Map),
			builder.WithPredicates(profileBundleContentChanged())).
		// The bindings of tenant namespaces take their content from the
		// operator namespace while tenant namespaces are restricted.
		WatchesRawSource(common.TenantRestrictionSource(mgr.GetClient(), func() client.ObjectList {
			return &compliancev1alpha1.ScanSettingBindingList{}
		})).
		Complete(r)
}

// blank assignment to verify that ReconcileScanSettingBinding implements reconcile.Reconciler
var _ reconcile.Reconciler = &ReconcileScanSettingBinding{}

// ReconcileScanSettingBinding reconciles a ScanSettingBinding object
type ReconcileScanSettingBinding struct {
	Client      client.Client
	Scheme      *runtime.Scheme
	Recorder    *common.SafeRecorder
	Metrics     *metrics.Metrics
	roleVal     *regexp.Regexp
	invalidRole *regexp.Regexp
}

// FIXME: generalize for other controllers?
func (r *ReconcileScanSettingBinding) Eventf(object runtime.Object, eventtype, reason, messageFmt string, args ...interface{}) {
	if r.Recorder == nil {
		return
	}

	r.Recorder.Eventf(object, eventtype, reason, messageFmt, args...)
}

func (r *ReconcileScanSettingBinding) Reconcile(ctx context.Context, request reconcile.Request) (reconcile.Result, error) {
	reqLogger := log.WithValues("Request.Namespace", request.Namespace, "Request.Name", request.Name)
	reqLogger.Info("Reconciling ScanSettingBinding")

	// Fetch the ScanSettingBinding instance
	instance := &compliancev1alpha1.ScanSettingBinding{}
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

	// We should always have a condition here
	if instance.Status.Conditions.GetCondition("Ready") == nil {
		ssb := instance.DeepCopy()
		ssb.Status.SetConditionPending()
		ssb.Status.Phase = compliancev1alpha1.ScanSettingBindingPhasePending
		err := r.Client.Status().Update(context.TODO(), ssb)
		if err != nil {
			return reconcile.Result{}, fmt.Errorf("Couldn't update ScanSettingBinding status: %s", err)
		}
		// this was a fatal error, don't requeue
		return reconcile.Result{}, nil
	}

	suite := compliancev1alpha1.ComplianceSuite{
		TypeMeta: metav1.TypeMeta{
			Kind:       "ComplianceSuite",
			APIVersion: compliancev1alpha1.SchemeGroupVersion.String(),
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      instance.Name,
			Namespace: instance.Namespace,
		},
		Spec: compliancev1alpha1.ComplianceSuiteSpec{},
	}

	// Set SettingBinding as the owner of the Suite
	if err := controllerutil.SetControllerReference(instance, &suite, r.Scheme); err != nil {
		return reconcile.Result{}, err
	}

	for i := range instance.Profiles {
		ss := &instance.Profiles[i]

		key := types.NamespacedName{Namespace: instance.Namespace, Name: ss.Name}
		profileObj, geterr := getUnstructured(r, instance, key, ss.Kind, ss.APIGroup, reqLogger)
		if geterr != nil {
			return reconcile.Result{}, geterr
		}

		if profileObj.GetKind() == "TailoredProfile" {
			val, found, nsErr := unstructured.NestedString(
				profileObj.Object, "status", "state")
			if nsErr != nil {
				reqLogger.Error(nsErr, "Fetching state of tailored profile",
					"TailoredProfile", profileObj.GetName())
			}
			if !found {
				reqLogger.Info("Requeuing as TailoredProfile hasn't been processed",
					"TailoredProfile", profileObj.GetName())
				return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, nil
			}
			if val == string(compliancev1alpha1.TailoredProfileStateError) {
				msg := "The TailoredProfile referenced has an error and is not usable"
				ssb := instance.DeepCopy()
				ssb.Status.SetConditionInvalid(msg)
				ssb.Status.Phase = compliancev1alpha1.ScanSettingBindingPhaseInvalid
				if updateErr := r.Client.Status().Update(context.TODO(), ssb); updateErr != nil {
					return reconcile.Result{}, fmt.Errorf("couldn't update ScanSettingBinding condition: %w", updateErr)
				}
				return reconcile.Result{}, nil
			}
			if val != string(compliancev1alpha1.TailoredProfileStateReady) {
				reqLogger.Info("Requeuing as TailoredProfile isn't yet ready",
					"TailoredProfile", profileObj.GetName())
				return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, nil
			}
		}

		scan, _, err := newCompScanFromBindingProfile(r, instance, profileObj, log)
		if err != nil {
			return common.ReturnWithRetriableError(reqLogger, err)
		}

		suite.Spec.Scans = append(suite.Spec.Scans, *scan)
	}

	if instance.SettingsRef != nil {
		setting, err := r.applyConstraint(instance, &suite, instance.SettingsRef, log)
		if err != nil {
			return common.ReturnWithRetriableError(reqLogger, err)
		}
		if updated, err := r.holdBackTenantAutoRemediation(instance, &suite, setting, reqLogger); updated || err != nil {
			// The status update reconciles the binding again.
			return reconcile.Result{}, err
		}
	}

	if instance.SettingsRef != nil {
		if err != nil {
			return reconcile.Result{}, fmt.Errorf("Failed to get ScanSetting: %s", err)
		}
		if suite.Spec.ComplianceSuiteSettings.Suspend {
			if !scanSettingBindingHasSuspendedCondition(instance) {
				err = r.setSuspendedCondition(instance)
				if err != nil {
					return reconcile.Result{}, fmt.Errorf("Failed to update ScanSettingBinding status: %s", err)
				}
				return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, nil
			}
			cs := compliancev1alpha1.ComplianceSuite{}
			err = r.Client.Get(context.TODO(), types.NamespacedName{Name: instance.Name, Namespace: request.Namespace}, &cs)
			// If the ComplianceSuite doesn't exist, then we should
			// return and not requeue the request because the
			// ScanSettingBinding is being created from a suspended
			// state and we don't want to create the
			// ComplianceSuite or kick off any scans, yet. If or
			// when the ScanSetting is activated, we will proceed
			// like normal and create the ComplianceSuite and its
			// ComplianceScans.
			if errors.IsNotFound(err) {
				return reconcile.Result{}, nil
			}
		} else if !suite.Spec.ComplianceSuiteSettings.Suspend {
			if scanSettingBindingHasSuspendedCondition(instance) {
				if err = r.removeSuspendedCondition(instance); err != nil {
					return reconcile.Result{}, fmt.Errorf("Failed to update ScanSettingBinding status: %s", err)
				}
				return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, nil
			}
		}
	}

	found := compliancev1alpha1.ComplianceSuite{}
	err = r.Client.Get(context.TODO(), types.NamespacedName{Namespace: suite.Namespace, Name: suite.Name}, &found)
	if errors.IsNotFound(err) {
		err = r.Client.Create(context.TODO(), &suite)
		if err == nil {
			reqLogger.Info("Suite created", "suite.Name", suite.Name)
			r.Eventf(
				instance, corev1.EventTypeNormal, "SuiteCreated",
				"ComplianceSuite %s/%s created", suite.Namespace, suite.Name,
			)

			ssb := instance.DeepCopy()
			ssb.Status.SetConditionReady()
			ssb.Status.Phase = compliancev1alpha1.ScanSettingBindingPhaseReady
			ssb.Status.OutputRef = &corev1.TypedLocalObjectReference{
				APIGroup: &compliancev1alpha1.SchemeGroupVersion.Group,
				Kind:     "ComplianceSuite",
				Name:     suite.GetName(),
			}
			if updateErr := r.Client.Status().Update(context.TODO(), ssb); updateErr != nil {
				return reconcile.Result{}, fmt.Errorf("couldn't update ScanSettingBinding condition: %w", updateErr)
			}
			return reconcile.Result{}, nil
		}

		reqLogger.Error(err, "Suite failed to create", "suite.Name", suite.Name)
		r.Eventf(
			instance, corev1.EventTypeWarning, "SuiteNotCreated",
			"ComplianceSuite %s/%s could not be created: %s", suite.Namespace, suite.Name, err,
		)
		return reconcile.Result{}, err
	} else if err != nil {
		return reconcile.Result{}, nil
	}

	// The suite already exists, should we update?
	if suiteNeedsUpdate(&suite, &found) {
		found.Spec = suite.Spec
		err = r.Client.Update(context.TODO(), &found)
		if err == nil {
			reqLogger.Info("Suite updated", "suite.Name", suite.Name)
			r.Eventf(
				instance, corev1.EventTypeNormal, "SuiteUpdated",
				"ComplianceSuite %s/%s updated", suite.Namespace, suite.Name,
			)
		} else {
			reqLogger.Error(err, "Suite failed to update", "suite.Name", suite.Name)
			r.Eventf(
				instance, corev1.EventTypeWarning, "SuiteNotUpdated",
				"ComplianceSuite %s/%s could not be updated: %s", suite.Namespace, suite.Name, err,
			)
		}
		return reconcile.Result{}, err
	}

	if scanSettingBindingStatusNeedsUpdate(instance) {
		ssb := instance.DeepCopy()
		ssb.Status.SetConditionReady()
		ssb.Status.Phase = compliancev1alpha1.ScanSettingBindingPhaseReady
		group := found.GroupVersionKind().Group
		ssb.Status.OutputRef = &corev1.TypedLocalObjectReference{
			APIGroup: &group,
			Kind:     found.GroupVersionKind().Kind,
			Name:     found.GetName(),
		}
		if updateErr := r.Client.Status().Update(context.TODO(), ssb); updateErr != nil {
			return reconcile.Result{}, fmt.Errorf("couldn't update ScanSettingBinding condition: %w", updateErr)
		}
	} else {
		reqLogger.Info("Suite does not need update", "suite.Name", suite.Name)
	}

	if found.Status.Phase == compliancev1alpha1.PhaseDone {
		reqLogger.Info("Generating events for scansettingbinding")
		common.GenerateEventForResult(r.Recorder, instance, instance, found.Status.Result)
	}

	return reconcile.Result{}, nil
}

func getRelevantProduct(nodeProduct, incomingProduct string) string {
	// Initialize
	if nodeProduct == "" && incomingProduct != "" {
		return incomingProduct
	}
	return nodeProduct
}

func isDifferentProduct(nodeProduct, incomingProduct string) bool {
	return incomingProduct != "" && incomingProduct != nodeProduct
}

func (r *ReconcileScanSettingBinding) applyConstraint(
	instance *compliancev1alpha1.ScanSettingBinding,
	suite *compliancev1alpha1.ComplianceSuite,
	constraintRef *compliancev1alpha1.NamedObjectReference,
	logger logr.Logger,
) (*compliancev1alpha1.ScanSetting, error) {
	key := types.NamespacedName{Namespace: instance.Namespace, Name: constraintRef.Name}
	constraint, err := getUnstructured(r, instance, key, constraintRef.Kind, constraintRef.APIGroup, logger)
	if err != nil {
		return nil, err
	}

	if err := isCmpv1Alpha1Gvk(constraint, "ScanSetting"); err != nil {
		return nil, err
	}
	v1setting := compliancev1alpha1.ScanSetting{}

	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(constraint.Object, &v1setting); err != nil {
		return nil, common.WrapNonRetriableCtrlError(err)
	}

	if valErr := r.validateRoles(&v1setting); valErr != nil {
		return nil, common.NewRetriableCtrlErrorWithCustomHandler(
			func() (reconcile.Result, error) {
				return reconcile.Result{}, nil
			}, "error validating ScanSetting '%s' roles: %w", v1setting.GetName(), valErr)
	}

	// create per-role scans
	suite.Spec.Scans = r.createScansWithSelector(suite, &v1setting, logger)
	// apply settings for suite - deep copy to future proof in case there are any slices or so later
	suite.Spec.ComplianceSuiteSettings = *v1setting.ComplianceSuiteSettings.DeepCopy()
	// apply settings for scans, need to DeepCopy as ScanSetting contains a slice
	for i := range suite.Spec.Scans {
		scan := &suite.Spec.Scans[i]
		scan.ComplianceScanSettings = *v1setting.ComplianceScanSettings.DeepCopy()
	}

	return &v1setting, nil
}

// autoRemediationHeldBackCondition is the type of the condition of a binding
// whose autoApplyRemediations and autoUpdateRemediations are held back.
const autoRemediationHeldBackCondition compliancev1alpha1.ConditionType = "AutoRemediationHeldBack"

// holdBackTenantAutoRemediation decides whether the suite of a binding of a
// tenant namespace may apply and update remediations automatically, as its
// ScanSetting asks, and records that in the status of the binding. If not,
// it turns autoApplyRemediations and autoUpdateRemediations off in suite. It
// returns whether it updated the status.
//
// While tenant namespaces are restricted, they are held back, and the binding
// records the generations of the ScanSetting and the binding (and the UID of
// the ScanSetting). The suite then never asks for them, so nothing is applied
// automatically the moment the restriction lifts. Once tenant namespaces are
// no longer restricted, they stay held back until the ScanSetting or the
// binding changes: the users of the namespace could set them while
// restricted. Only the operator writes status.
func (r *ReconcileScanSettingBinding) holdBackTenantAutoRemediation(instance *compliancev1alpha1.ScanSettingBinding,
	suite *compliancev1alpha1.ComplianceSuite, setting *compliancev1alpha1.ScanSetting, logger logr.Logger) (bool, error) {
	if !common.IsTenantNamespace(instance.Namespace) {
		return false, nil
	}
	current := compliancev1alpha1.RestrictedAutoApply{
		BindingGeneration:     instance.Generation,
		ScanSettingUID:        setting.UID,
		ScanSettingGeneration: setting.Generation,
	}
	requested := suite.Spec.AutoApplyRemediations || suite.Spec.AutoUpdateRemediations
	var want *compliancev1alpha1.RestrictedAutoApply
	var cond *compliancev1alpha1.Condition
	holdBack := false
	recorded := instance.Status.RestrictedAutoApply
	switch {
	case common.IsRestrictedTenantNamespace(instance.Namespace):
		// See common.RecordWhileRestricted.
		want = recorded
		if requested {
			holdBack = true
			if common.RecordWhileRestricted() {
				want = &current
			}
			cond = &compliancev1alpha1.Condition{
				Type:   autoRemediationHeldBackCondition,
				Status: corev1.ConditionTrue,
				Reason: "TenantNamespaceRestricted",
				Message: fmt.Sprintf("The compliance-operator doesn't apply or update remediations automatically for the suites of "+
					"tenant namespaces while they are restricted, so autoApplyRemediations and autoUpdateRemediations of "+
					"ScanSetting %s are held back. %s", setting.Name, common.TenantRestrictionNote()),
			}
		}
	case recorded != nil && *recorded == current:
		want = recorded
		holdBack = true
		if requested {
			cond = &compliancev1alpha1.Condition{
				Type:   autoRemediationHeldBackCondition,
				Status: corev1.ConditionTrue,
				Reason: "ChangedWhileRestricted",
				Message: fmt.Sprintf("Tenant namespaces are no longer restricted, but ScanSetting %s and this ScanSettingBinding "+
					"haven't changed since autoApplyRemediations and autoUpdateRemediations were held back while they were, so "+
					"they still are. %s", setting.Name,
					common.ChangedWhileRestrictedNote("change the ScanSetting or the ScanSettingBinding")),
			}
		}
	}
	if holdBack {
		suite.Spec.AutoApplyRemediations = false
		suite.Spec.AutoUpdateRemediations = false
	}

	ssb := instance.DeepCopy()
	ssb.Status.RestrictedAutoApply = want
	if cond != nil {
		if old := ssb.Status.Conditions.GetCondition(cond.Type); old == nil || old.Reason != cond.Reason || old.Message != cond.Message {
			ssb.Status.Conditions.SetCondition(*cond)
		}
	} else {
		ssb.Status.Conditions.RemoveCondition(autoRemediationHeldBackCondition)
	}
	if reflect.DeepEqual(ssb.Status, instance.Status) {
		return false, nil
	}
	logger.Info("Updating the automatic remediation held back for a binding of a tenant namespace", "heldBack", holdBack)
	if cond != nil {
		r.Eventf(instance, corev1.EventTypeWarning, string(cond.Reason), "%s", cond.Message)
	}
	if err := r.Client.Status().Update(context.TODO(), ssb); err != nil {
		return false, err
	}
	return true, nil
}

func (r *ReconcileScanSettingBinding) validateRoles(setting *compliancev1alpha1.ScanSetting) error {
	if len(setting.Roles) == 0 {
		r.Eventf(setting, corev1.EventTypeWarning, "EmptyRoles",
			"The ScanSetting's roles are empty. Node scans won't be scheduled.")
		return nil
	}
	// This is fine and expected
	if len(setting.Roles) == 1 && setting.Roles[0] == compliancev1alpha1.AllRoles {
		return nil
	}
	for _, role := range setting.Roles {
		if role == compliancev1alpha1.AllRoles {
			return fmt.Errorf("role %s cannot be used alongside other roles", compliancev1alpha1.AllRoles)
		}
		if !r.roleVal.MatchString(role) {
			return fmt.Errorf("role %s is invalid", role)
		}
	}
	return nil
}

func (r *ReconcileScanSettingBinding) createScansWithSelector(
	suite *compliancev1alpha1.ComplianceSuite,
	v1setting *compliancev1alpha1.ScanSetting,
	logger logr.Logger,
) []compliancev1alpha1.ComplianceScanSpecWrapper {
	scansWithSelector := make([]compliancev1alpha1.ComplianceScanSpecWrapper, 0)
	for _, scan := range suite.Spec.Scans {
		logger.Info("Processing original scan", "scan.Name", scan.Name)
		if strings.ToLower(string(scan.ScanType)) == "node" {
			for _, role := range v1setting.Roles {
				scanCopy := scan.DeepCopy()
				scanCopy.Name = scan.Name + "-" + r.sanitizeRoleForName(role)
				scanCopy.NodeSelector = utils.GetNodeRoleSelector(role)
				logger.Info("Adding per-role scan", "scanCopy.Name", scanCopy.Name)
				scansWithSelector = append(scansWithSelector, *scanCopy)
			}
		} else {
			scanCopy := scan.DeepCopy()
			logger.Info("Adding platform scan", "scanCopy.Name", scanCopy.Name)
			scansWithSelector = append(scansWithSelector, *scanCopy)
		}

	}

	return scansWithSelector
}

// returns a sanitized role name that can be used
// for a name. Note that it is also assumed that validation
// has already taken place.
func (r *ReconcileScanSettingBinding) sanitizeRoleForName(roleName string) string {
	if roleName == compliancev1alpha1.AllRoles {
		return "a-all"
	}
	// Remove all invalid characters if anything slips through
	// here. This should be a no-op since validation
	// has already happened.
	return r.invalidRole.ReplaceAllString(roleName, "")

}

func newCompScanFromBindingProfile(r *ReconcileScanSettingBinding, instance *compliancev1alpha1.ScanSettingBinding, profile *unstructured.Unstructured, logger logr.Logger) (*compliancev1alpha1.ComplianceScanSpecWrapper, string, error) {
	parsedProfReference, err := resolveProfileReference(r, instance, profile, logger)
	if err != nil {
		return nil, "", err
	}

	if err := r.useTrustedContent(instance, parsedProfReference); err != nil {
		return nil, "", err
	}

	scan, platform, err := profileReferenceToScan(parsedProfReference)
	if err != nil {
		r.Eventf(
			instance, corev1.EventTypeWarning, "ScanCreateError",
			"Cannot create scan: %v", err,
		)
		return nil, "", err
	}

	return scan, platform, nil
}

// useTrustedContent makes a binding in a tenant namespace take its content
// from the ProfileBundle of the same name in the operator namespace while
// tenant namespaces are restricted. Anyone who can edit the bundles of the
// tenant namespace could otherwise choose the content image that scans run. The bundle of the binding's namespace only names the content to use;
// its Profiles and Rules still select what to check. In the operator
// namespace, the binding takes the content of its own namespace's bundle.
func (r *ReconcileScanSettingBinding) useTrustedContent(instance *compliancev1alpha1.ScanSettingBinding, ref *profileReference) error {
	if ref.profileBundle == nil {
		// CEL profiles run no content image.
		return nil
	}
	if !common.UsesOperatorNamespaceContent(instance.Namespace) {
		return nil
	}
	name := ref.profileBundle.GetName()
	anchor := &compliancev1alpha1.ProfileBundle{}
	err := r.Client.Get(context.TODO(), types.NamespacedName{Name: name, Namespace: common.GetComplianceOperatorNamespace()}, anchor)
	if errors.IsNotFound(err) {
		msg := fmt.Sprintf("ProfileBundle %s can't be used in namespace %s: while tenant namespaces are restricted, they use "+
			"the content of the ProfileBundle of the same name in namespace %s, and there is none. %s",
			name, instance.Namespace, common.GetComplianceOperatorNamespace(), common.OperatorNamespaceContentNote(name))
		return r.untrustedContentError(instance, msg)
	} else if err != nil {
		return err
	}
	obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(anchor)
	if err != nil {
		return err
	}
	ref.profileBundle = &unstructured.Unstructured{Object: obj}
	ref.profileBundle.SetGroupVersionKind(newCmpv1Alpha1Gvk("ProfileBundle"))
	return nil
}

// untrustedContentError returns an error that marks the binding invalid with
// msg. The binding is not requeued: a change of the bundles reconciles it
// again.
func (r *ReconcileScanSettingBinding) untrustedContentError(instance *compliancev1alpha1.ScanSettingBinding, msg string) error {
	return common.NewRetriableCtrlErrorWithCustomHandler(func() (reconcile.Result, error) {
		cond := instance.Status.Conditions.GetCondition("Ready")
		if instance.Status.Phase == compliancev1alpha1.ScanSettingBindingPhaseInvalid && cond != nil && cond.Message == msg {
			return reconcile.Result{}, nil
		}
		r.Eventf(instance, corev1.EventTypeWarning, "UntrustedContent", "%s", msg)
		ssb := instance.DeepCopy()
		ssb.Status.SetConditionInvalid(msg)
		ssb.Status.Phase = compliancev1alpha1.ScanSettingBindingPhaseInvalid
		return reconcile.Result{}, r.Client.Status().Update(context.TODO(), ssb)
	}, "%s", msg)
}

type profileReference struct {
	name string

	tailoredProfile *unstructured.Unstructured
	profile         *unstructured.Unstructured
	profileBundle   *unstructured.Unstructured
}

func profileReferenceToScan(reference *profileReference) (*compliancev1alpha1.ComplianceScanSpecWrapper, string, error) {
	var err error

	scan := compliancev1alpha1.ComplianceScanSpecWrapper{
		ComplianceScanSpec: compliancev1alpha1.ComplianceScanSpec{},
		Name:               reference.name,
	}

	// Determine if this is a CEL-based scan (CustomRule TP, CEL TP, or CEL Profile).
	// CEL scans do not use XCCDF content from the ProfileBundle.
	isCELScan := false
	if reference.tailoredProfile != nil {
		isCELScan = hasCustomRule(reference.tailoredProfile) || isCELObject(reference.tailoredProfile)
	} else if reference.profile != nil {
		isCELScan = isCELObject(reference.profile)
	}

	if !isCELScan {
		err = fillContentData(reference.profileBundle, &scan)
		if err != nil {
			return nil, "", err
		}
	}

	if reference.tailoredProfile != nil {
		err = fillTailoredProfileData(reference.tailoredProfile, &scan)
		if err != nil {
			return nil, "", err
		}
	} else if reference.profile != nil {
		err = fillProfileData(reference.profile, &scan)
		if err != nil {
			return nil, "", err
		}
	} else {
		return nil, "", fmt.Errorf("neither profile nor tailoredProfile are known")
	}

	var product string
	if reference.profile != nil {
		err = setScanType(&scan, reference.profile.GetAnnotations())
		if err != nil {
			return nil, "", fmt.Errorf("cannot infer scan type from %s: %v", reference.profile.GetName(), err)
		}
		if scan.ScanType == compliancev1alpha1.ScanTypeNode {
			product = reference.profile.GetAnnotations()[compliancev1alpha1.ProductAnnotation]
		}
		err = setScannerType(&scan, reference.profile.GetAnnotations())
		if err != nil {
			return nil, "", fmt.Errorf("cannot infer scanner type from %s: %v", reference.tailoredProfile.GetName(), err)
		}
	} else if reference.tailoredProfile != nil {
		err = setScanType(&scan, reference.tailoredProfile.GetAnnotations())
		if err != nil {
			return nil, "", fmt.Errorf("cannot infer scan type from %s: %v", reference.tailoredProfile.GetName(), err)
		}
		err = setScannerType(&scan, reference.tailoredProfile.GetAnnotations())
		if err != nil {
			return nil, "", fmt.Errorf("cannot infer scanner type from %s: %v", reference.tailoredProfile.GetName(), err)
		}
	}

	return &scan, product, nil
}

func fillContentData(bundle *unstructured.Unstructured, scan *compliancev1alpha1.ComplianceScanSpecWrapper) error {
	if err := isCmpv1Alpha1Gvk(bundle, "ProfileBundle"); err != nil {
		return common.WrapNonRetriableCtrlError(err)
	}

	v1alphaBundle := compliancev1alpha1.ProfileBundle{}
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(bundle.Object, &v1alphaBundle)
	if err != nil {
		return common.WrapNonRetriableCtrlError(err)
	}

	// make sure the bundle is not yet being processed, especially when we support updates
	if v1alphaBundle.Status.DataStreamStatus != compliancev1alpha1.DataStreamValid {
		return common.NewRetriableCtrlErrorWithCustomHandler(func() (reconcile.Result, error) {
			return reconcile.Result{RequeueAfter: requeueAfterDefault, Requeue: true}, nil
		}, "ProfileBundle '%s' is still being processed", v1alphaBundle.GetName())
	}

	scan.Content = v1alphaBundle.Spec.ContentFile
	scan.ContentImage = v1alphaBundle.Spec.ContentImage
	return nil
}

func fillTailoredProfileData(tp *unstructured.Unstructured, scan *compliancev1alpha1.ComplianceScanSpecWrapper) error {
	if err := isCmpv1Alpha1Gvk(tp, "TailoredProfile"); err != nil {
		return common.WrapNonRetriableCtrlError(err)
	}

	v1alphaTp := compliancev1alpha1.TailoredProfile{}
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(tp.Object, &v1alphaTp)
	if err != nil {
		return common.WrapNonRetriableCtrlError(err)
	}

	// CEL-based TailoredProfiles (CustomRule or CEL Rule) use the TP name directly
	// as the profile identifier since there's no XCCDF tailoring involved.
	// We also set TailoringConfigMap with the TP name so the cel-scanner knows
	// this is a TailoredProfile-based scan (as opposed to a direct Profile scan).
	if hasCustomRule(tp) || isCELObject(tp) {
		scan.Profile = tp.GetName()
		scan.TailoringConfigMap = &compliancev1alpha1.TailoringConfigMapRef{Name: tp.GetName()}
	} else {
		scan.Profile = v1alphaTp.Status.ID
		if v1alphaTp.Status.OutputRef.Name != "" {
			// FIXME: OutputRef also has a namespace, but tailorringCofnigMapRef not?
			scan.TailoringConfigMap = &compliancev1alpha1.TailoringConfigMapRef{Name: v1alphaTp.Status.OutputRef.Name}
		}
	}

	return nil
}

func fillProfileData(p *unstructured.Unstructured, scan *compliancev1alpha1.ComplianceScanSpecWrapper) error {
	if err := isCmpv1Alpha1Gvk(p, "Profile"); err != nil {
		return common.WrapNonRetriableCtrlError(err)
	}

	v1alphaProfile := compliancev1alpha1.Profile{}
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(p.Object, &v1alphaProfile)
	if err != nil {
		return common.WrapNonRetriableCtrlError(err)
	}

	// CEL Profiles use the CR name directly as the profile identifier
	// since they don't have XCCDF profile IDs.
	if isCELObject(p) {
		scan.Profile = p.GetName()
	} else {
		scan.Profile = v1alphaProfile.ID
	}

	return nil
}

func setScanType(scan *compliancev1alpha1.ComplianceScanSpecWrapper, annotations map[string]string) error {
	var err error

	scan.ComplianceScanSpec.ScanType, err = getScanType(annotations)
	return err
}

func setScannerType(scan *compliancev1alpha1.ComplianceScanSpecWrapper, annotations map[string]string) error {
	var err error
	scan.ComplianceScanSpec.ScannerType, err = getScannerType(annotations)
	return err
}

func getScannerType(annotations map[string]string) (compliancev1alpha1.ScannerType, error) {
	scannerType, ok := annotations[compliancev1alpha1.ScannerTypeAnnotation]
	if !ok {
		// we will default to OpenSCAP
		return compliancev1alpha1.ScannerTypeOpenSCAP, nil
	}
	switch strings.ToLower(scannerType) {
	case strings.ToLower(string(compliancev1alpha1.ScannerTypeOpenSCAP)):
		return compliancev1alpha1.ScannerTypeOpenSCAP, nil
	case strings.ToLower(string(compliancev1alpha1.ScannerTypeCEL)):
		return compliancev1alpha1.ScannerTypeCEL, nil
	default:
		break
	}
	return compliancev1alpha1.ScannerTypeOpenSCAP, nil
}

func getScanType(annotations map[string]string) (compliancev1alpha1.ComplianceScanType, error) {
	platformType, ok := annotations[compliancev1alpha1.ProductTypeAnnotation]
	if !ok {
		return compliancev1alpha1.ScanTypeNode, fmt.Errorf("no %s label found", compliancev1alpha1.ProductTypeAnnotation)
	}

	switch strings.ToLower(platformType) {
	case strings.ToLower(string(compliancev1alpha1.ScanTypeNode)):
		return compliancev1alpha1.ScanTypeNode, nil
	default:
		break
	}

	return compliancev1alpha1.ScanTypePlatform, nil
}

func getTpScanType(
	r *ReconcileScanSettingBinding,
	binding *compliancev1alpha1.ScanSettingBinding,
	apiGroup string,
	prfObj *unstructured.Unstructured,
	logger logr.Logger,
) (compliancev1alpha1.ComplianceScanType, error) {
	profileType, err := getScanType(prfObj.GetAnnotations())
	if err == nil {
		return profileType, nil
	} else if prfObj.GetKind() != "TailoredProfile" {
		// profiles are pretty much always annotated. If not, let's just assume it's a platform scan. If not,
		// the scan would just fail later..
		logger.Info("error getting profile scan type, assuming Platform", "profile", prfObj.GetName(), "error", err)
		return compliancev1alpha1.ScanTypePlatform, nil
	}

	logger.Info("TailoredProfile had no annotation, trying the parent profile", "tailoredProfile", prfObj.GetName())
	val, found, nsErr := unstructured.NestedString(prfObj.Object, "spec", "extends")
	if nsErr != nil {
		logger.Error(nsErr, "Fetching state of tailored profile",
			"TailoredProfile", prfObj.GetName())
		return compliancev1alpha1.ScanTypePlatform, nsErr
	} else if !found {
		// if there is no extends, then this is a custom-created profile. Custom profiles would indicate that they
		// are node profiles either by using the -node suffix or by being properly annotated. Otherwise, even
		// the plain scan profile would assume platform, so let's do the same here.
		logger.Info("No extends field found in tailored profile", "TailoredProfile", prfObj.GetName())
		return compliancev1alpha1.ScanTypePlatform, nil
	}

	key := types.NamespacedName{Namespace: prfObj.GetNamespace(), Name: val}
	extendsObj, err := getUnstructured(r, binding, key, "Profile", apiGroup, logger)
	if err != nil {
		return compliancev1alpha1.ScanTypePlatform, fmt.Errorf("error getting Profile %s: %w", val, err)
	}

	extendsType, err := getScanType(extendsObj.GetAnnotations())
	if err != nil {
		return extendsType, common.NewNonRetriableCtrlError("error getting scan type for profile %s: %w", extendsObj.GetName(), err)
	}

	logger.Info("Got scan type from parent profile", "tailoredProfile", prfObj.GetName(), "profile", extendsObj.GetName(), "type", extendsType)
	return extendsType, nil
}

func resolveProfileReference(r *ReconcileScanSettingBinding, instance *compliancev1alpha1.ScanSettingBinding, profile *unstructured.Unstructured, logger logr.Logger) (*profileReference, error) {
	var profReference profileReference
	var err error

	profReference.name = profile.GetName()

	if profile.GetKind() == "Profile" {
		profReference.profile = profile
		profReference.tailoredProfile = nil

		profReference.profileBundle, err = resolveTypedParent(r, instance, "ProfileBundle", profReference.profile, logger)
		if err != nil {
			return nil, err
		}
	} else if profile.GetKind() == "TailoredProfile" {
		logger.Info("Retrieved a TailoredProfile, must also retrieve a Profile it points to")
		profReference.tailoredProfile = profile

		if ownerReferenceWithKind(profile, "Profile") != nil {
			profReference.profile, err = resolveProfile(r, instance, &profReference, logger)
			if err != nil {
				return nil, err
			}

			profReference.profileBundle, err = resolveTypedParent(r, instance, "ProfileBundle", profReference.profile, logger)
			if err != nil {
				return nil, err
			}
		} else if ownerReferenceWithKind(profile, "ProfileBundle") != nil {
			profReference.profileBundle, err = resolveTypedParent(r, instance, "ProfileBundle", profReference.tailoredProfile, logger)
			if err != nil {
				return nil, err
			}

		} else if hasCustomRule(profile) {
			// we do not need to do anything here, as customRules based TailoredProfiles do not need
			// a Profile or ProfileBundle
		} else if isCELObject(profile) {
			// CEL Rule-based TailoredProfiles without a ProfileBundle owner
			// don't need a Profile or ProfileBundle for content resolution
		} else {
			return nil, common.NewNonRetriableCtrlError("TailoredProfile must be owned by a Profile or ProfileBundle")
		}
	} else {
		r.Recorder.Eventf(
			instance, corev1.EventTypeWarning, "ReferenceError",
			"unsupported Kind %s, use one of Profile, TailoredProfile", profile.GetKind(),
		)
		return nil, common.NewNonRetriableCtrlError("unsupported Kind %s, use one of Profile, TailoredProfile", profile.GetKind())
	}

	return &profReference, nil
}

func hasCustomRule(object metav1.Object) bool {
	// check if the object has CustomRuleProfileAnnotation to be true
	// if it does, then we can assume that the object has custom rules
	// if it doesn't, then we can assume that the object does not have custom rules
	if object.GetAnnotations() == nil {
		return false
	}
	if object.GetAnnotations()[compliancev1alpha1.CustomRuleProfileAnnotation] == "true" {
		return true
	}
	return false
}

// isCELObject checks if a Profile or TailoredProfile has scanner-type=CEL.
// This covers CEL Rule-based objects that don't use the CustomRuleProfileAnnotation.
func isCELObject(object metav1.Object) bool {
	if object.GetAnnotations() == nil {
		return false
	}
	return strings.EqualFold(
		object.GetAnnotations()[compliancev1alpha1.ScannerTypeAnnotation],
		string(compliancev1alpha1.ScannerTypeCEL),
	)
}

func resolveProfile(r *ReconcileScanSettingBinding, instance *compliancev1alpha1.ScanSettingBinding, profReference *profileReference, logger logr.Logger) (*unstructured.Unstructured, error) {
	return resolveTypedParent(r, instance, "Profile", profReference.tailoredProfile, logger)
}

func resolveTypedParent(r *ReconcileScanSettingBinding, instance *compliancev1alpha1.ScanSettingBinding, expectedKind string, child *unstructured.Unstructured, logger logr.Logger) (*unstructured.Unstructured, error) {
	parentReference := ownerReferenceWithKind(child, expectedKind)
	if parentReference == nil {
		r.Recorder.Eventf(
			instance, corev1.EventTypeWarning, "BadReference",
			"Couldn't find a %s owning %s %s", expectedKind, child.GetKind(), child.GetName(),
		)
		return nil, common.NewNonRetriableCtrlError("couldn't find an owner for %s %s owner", child.GetKind(), child.GetName())
	}

	logger.Info("Retrieving parent object",
		"child.Kind", child.GetKind(), "child.Name", child.GetName(),
		"parent.Name", parentReference.Name, "parent.Kind", expectedKind)

	key := types.NamespacedName{Namespace: instance.Namespace, Name: parentReference.Name}
	parentObj, err := getUnstructured(r, instance, key, parentReference.Kind, parentReference.APIVersion, logger)
	if err != nil {
		return nil, err
	}

	if parentObj.GetKind() != expectedKind {
		return nil, common.NewNonRetriableCtrlError("expected a %s, got %s", expectedKind, parentObj.GetKind())
	}

	return parentObj, nil

}

func ownerReferenceWithKind(object metav1.Object, kind string) *metav1.OwnerReference {
	for _, ref := range object.GetOwnerReferences() {
		if ref.Kind == kind {
			return &ref
		}
	}

	return nil
}

func getUnstructured(r *ReconcileScanSettingBinding, instance *compliancev1alpha1.ScanSettingBinding, key types.NamespacedName, kind, apiGroup string, logger logr.Logger) (*unstructured.Unstructured, error) {
	logger.Info("Resolving object", "kind", kind, "api", apiGroup)

	// Use typed Gets and convert to Unstructured to avoid fake client issues
	var obj runtime.Object
	var err error

	switch kind {
	case "Profile":
		profile := &compliancev1alpha1.Profile{}
		err = r.Client.Get(context.TODO(), key, profile)
		obj = profile
	case "TailoredProfile":
		tp := &compliancev1alpha1.TailoredProfile{}
		err = r.Client.Get(context.TODO(), key, tp)
		obj = tp
	case "ScanSetting":
		setting := &compliancev1alpha1.ScanSetting{}
		err = r.Client.Get(context.TODO(), key, setting)
		obj = setting
	default:
		// Fallback to generic unstructured for unknown types
		gv, parseErr := schema.ParseGroupVersion(apiGroup)
		if parseErr != nil {
			logger.Error(parseErr, "error parsing API group/version", "apiGroup", apiGroup)
			return nil, parseErr
		}
		o := &unstructured.Unstructured{}
		o.SetGroupVersionKind(schema.GroupVersionKind{
			Group:   gv.Group,
			Version: gv.Version,
			Kind:    kind,
		})
		err = r.Client.Get(context.TODO(), key, o)
		if err == nil {
			return o, nil
		}
	}

	if errors.IsNotFound(err) {
		return nil, common.NewRetriableCtrlErrorWithCustomHandler(func() (reconcile.Result, error) {
			r.Eventf(
				instance, corev1.EventTypeWarning, "NamedReferenceLookupError",
				"NamedObjectReference %s %s not found", kind, key,
			)
			return reconcile.Result{RequeueAfter: requeueAfterDefault, Requeue: true}, nil
		}, "NamedObjectReference %s not found", key)
	} else if err != nil {
		logger.Error(err, "error looking up NamedObjectReference", "kind", kind, "key", key)
		return nil, err
	}

	// Convert typed object to Unstructured
	unstrObj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		logger.Error(err, "error converting to unstructured", "kind", kind)
		return nil, err
	}

	result := &unstructured.Unstructured{Object: unstrObj}
	// Explicitly set GVK on the Unstructured object
	gv, _ := schema.ParseGroupVersion(apiGroup)
	result.SetGroupVersionKind(schema.GroupVersionKind{
		Group:   gv.Group,
		Version: gv.Version,
		Kind:    kind,
	})
	return result, nil
}

func newCmpv1Alpha1Gvk(kind string) schema.GroupVersionKind {
	return schema.GroupVersionKind{
		Group:   compliancev1alpha1.SchemeGroupVersion.Group,
		Version: compliancev1alpha1.SchemeGroupVersion.Version,
		Kind:    kind,
	}
}

// TODO: if we even support multiple versions, add an array of gvk:handler_fn tuples
func isCmpv1Alpha1Gvk(obj *unstructured.Unstructured, kind string) error {
	expGvk := newCmpv1Alpha1Gvk(kind)
	return isGvk(obj, &expGvk)
}

func isGvk(obj *unstructured.Unstructured, expectGvk *schema.GroupVersionKind) error {
	if obj == nil {
		return fmt.Errorf("nil object to check")
	}

	objGvk := obj.GetObjectKind().GroupVersionKind()

	if objGvk.Kind != expectGvk.Kind {
		return fmt.Errorf("expected Kind %s, received %s", expectGvk.Kind, objGvk.Kind)
	}

	if objGvk.Version != expectGvk.Version {
		return fmt.Errorf("expected Version %s, received %s", expectGvk.Version, objGvk.Version)
	}

	if objGvk.Group != expectGvk.Group {
		return fmt.Errorf("expected Group %s, received %s", expectGvk.Group, objGvk.Group)
	}

	return nil
}

func suiteNeedsUpdate(have, found *compliancev1alpha1.ComplianceSuite) bool {
	// comparing spec would miss rename but we probably don't care
	return !reflect.DeepEqual(have.Spec, found.Spec)
}

func scanSettingBindingStatusNeedsUpdate(ssb *compliancev1alpha1.ScanSettingBinding) bool {
	// Check if we need to initialize the condition or set the output reference
	if ssb.Status.Conditions.GetCondition("Ready") == nil || ssb.Status.OutputRef == nil || ssb.Status.OutputRef.Name == "" {
		return true
	}

	// Check if we need to transition from Invalid to Ready
	// This happens when a TailoredProfile was in error state (making SSB Invalid)
	// but has now been fixed and is Ready
	readyCondition := ssb.Status.Conditions.GetCondition("Ready")
	if readyCondition != nil && readyCondition.Reason == "Invalid" && ssb.Status.Phase == compliancev1alpha1.ScanSettingBindingPhaseInvalid {
		// The SSB is currently Invalid, but we've passed all the profile checks
		// (otherwise we would have returned early in the reconcile loop)
		// So we need to update the status back to Ready
		return true
	}

	return false
}

func scanSettingBindingHasSuspendedCondition(ssb *compliancev1alpha1.ScanSettingBinding) bool {
	c := ssb.Status.Conditions.GetCondition("Ready")
	return c != nil && c.Status == "False" && c.Reason == "Suspended"
}

func (r *ReconcileScanSettingBinding) setSuspendedCondition(ssb *compliancev1alpha1.ScanSettingBinding) error {
	log.Info("Suspending ScanSettingBinding", "ScanSettingBinding", ssb.Name)
	c := ssb.DeepCopy()
	c.Status.SetConditionSuspended()
	c.Status.Phase = compliancev1alpha1.ScanSettingBindingPhaseSuspended
	if err := r.Client.Status().Update(context.TODO(), c); err != nil {
		return err
	}
	return nil
}

func (r *ReconcileScanSettingBinding) removeSuspendedCondition(ssb *compliancev1alpha1.ScanSettingBinding) error {
	log.Info("Resuming ScanSettingBinding", "ScanSettingBinding", ssb.Name)
	c := ssb.DeepCopy()
	c.Status.SetConditionReady()
	c.Status.Phase = compliancev1alpha1.ScanSettingBindingPhaseReady
	if err := r.Client.Status().Update(context.TODO(), c); err != nil {
		return err
	}
	return nil
}
