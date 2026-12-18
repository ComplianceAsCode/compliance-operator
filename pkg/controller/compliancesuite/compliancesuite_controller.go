package compliancesuite

import (
	"context"
	"fmt"
	"time"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
	"github.com/ComplianceAsCode/compliance-operator/pkg/xccdf"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/go-logr/logr"
	mcfgv1 "github.com/openshift/api/machineconfiguration/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

var log = logf.Log.WithName("suitectrl")

const (
	// The default time we should wait before requeuing
	requeueAfterDefault = 10 * time.Second
)

func (r *ReconcileComplianceSuite) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&compv1alpha1.ComplianceSuite{}).
		Complete(r)
}

// Add creates a new ComplianceSuite Controller and adds it to the Manager. The Manager will set fields on the Controller
// and Start it when the Manager is Started.
func Add(mgr manager.Manager, met *metrics.Metrics, si utils.CtlplaneSchedulingInfo, _ *kubernetes.Clientset) error {
	return add(mgr, newReconciler(mgr, met, si))
}

// newReconciler returns a new reconcile.Reconciler
func newReconciler(mgr manager.Manager, met *metrics.Metrics, si utils.CtlplaneSchedulingInfo) reconcile.Reconciler {
	return &ReconcileComplianceSuite{
		Reader:         mgr.GetAPIReader(),
		Client:         mgr.GetClient(),
		Scheme:         mgr.GetScheme(),
		Recorder:       mgr.GetEventRecorderFor("suitectrl"),
		Metrics:        met,
		schedulingInfo: si,
	}
}

// add adds a new Controller to mgr with r as the reconcile.Reconciler
func add(mgr manager.Manager, r reconcile.Reconciler) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("compliancesuite-controller").
		For(&compv1alpha1.ComplianceSuite{}).
		Owns(&compv1alpha1.ComplianceScan{}).
		// Whether the remediations of a tenant suite are applied depends on
		// whether tenant namespaces are restricted.
		WatchesRawSource(common.TenantRestrictionSource(mgr.GetClient(), func() client.ObjectList {
			return &compv1alpha1.ComplianceSuiteList{}
		})).
		Complete(r)
}

// blank assignment to verify that ReconcileComplianceSuite implements reconcile.Reconciler
var _ reconcile.Reconciler = &ReconcileComplianceSuite{}

// ReconcileComplianceSuite reconciles a ComplianceSuite object
type ReconcileComplianceSuite struct {
	// Accesses the API server directly
	Reader client.Reader
	// This Client, initialized using mgr.Client() above, is a split Client
	// that reads objects from the cache and writes to the apiserver
	Client   client.Client
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder
	Metrics  *metrics.Metrics
	// helps us schedule platform scans on the nodes labeled for the
	// compliance operator's control plane
	schedulingInfo utils.CtlplaneSchedulingInfo
}

// Reconcile reads that state of the cluster for a ComplianceSuite object and makes changes based on the state read
// and what is in the ComplianceSuite.Spec
// The Controller will requeue the Request to be processed again if the returned error is non-nil or
// Result.Requeue is true, otherwise upon completion it will remove the work from the queue.
func (r *ReconcileComplianceSuite) Reconcile(ctx context.Context, request reconcile.Request) (reconcile.Result, error) {
	reqLogger := log.WithValues("Request.Namespace", request.Namespace, "Request.Name", request.Name)
	reqLogger.Info("Reconciling ComplianceSuite")

	// Fetch the ComplianceSuite suite
	suite := &compv1alpha1.ComplianceSuite{}
	err := r.Client.Get(context.TODO(), request.NamespacedName, suite)
	if err != nil {
		if errors.IsNotFound(err) {
			// Request object not found, could have been deleted after reconcile request.
			// Owned objects are automatically garbage collected. For additional cleanup logic use finalizers.
			// Return and don't requeue
			return reconcile.Result{}, nil
		}
		// Error reading the object - requeue the request.
		reqLogger.Error(err, "Cannot get the suite")
		return reconcile.Result{}, err
	}

	// examine DeletionTimestamp to determine if object is under deletion
	if suite.ObjectMeta.DeletionTimestamp.IsZero() {
		// The object is not being deleted, so if it does not have our finalizer,
		// then lets add the finalizer and update the object. This is equivalent
		// registering our finalizer.
		if !common.ContainsFinalizer(suite.ObjectMeta.Finalizers, compv1alpha1.SuiteFinalizer) {
			suite.ObjectMeta.Finalizers = append(suite.ObjectMeta.Finalizers, compv1alpha1.SuiteFinalizer)
			if err := r.Client.Update(context.TODO(), suite); err != nil {
				return reconcile.Result{}, err
			}
			return reconcile.Result{}, nil
		}
	} else {
		// The object is being deleted
		return reconcile.Result{}, r.suiteDeleteHandler(suite, reqLogger)
	}

	if dropped, err := r.dropTenantRemediationAnnotations(suite, reqLogger); dropped || err != nil {
		// The update reconciles the suite again.
		return reconcile.Result{}, err
	}
	if updated, err := r.recordTenantAutoRemediation(suite, reqLogger); updated || err != nil {
		// The update reconciles the suite again.
		return reconcile.Result{}, err
	}

	// We only update the status to pending if there isn't a result already.
	if suite.Status.Phase == "" || (suite.Status.Conditions.GetCondition("Ready") == nil && !suite.IsResultAvailable()) {
		sCopy := suite.DeepCopy()
		sCopy.Status.Phase = compv1alpha1.PhasePending
		sCopy.Status.SetConditionPending()
		// ScanStatuses was initially marked as required. We create it here
		// for cases whent he CRD is cached.
		if sCopy.Status.ScanStatuses == nil {
			sCopy.Status.ScanStatuses = make([]compv1alpha1.ComplianceScanStatusWrapper, 0)
		}
		updateErr := r.Client.Status().Update(context.TODO(), sCopy)
		if updateErr != nil {
			return reconcile.Result{}, fmt.Errorf("Error setting initial status for suite: %w", updateErr)
		}
		return reconcile.Result{}, nil
	}

	if isValid, errorMsg := r.validateSuite(suite); !isValid {
		// return immediately and don't schedule nor reconcile scans
		return reconcile.Result{}, r.issueValidationError(suite, errorMsg, reqLogger)
	}

	if suite.Status.Conditions.GetCondition("Processing") == nil {
		sCopy := suite.DeepCopy()
		sCopy.Status.SetConditionsProcessing()
		updateErr := r.Client.Status().Update(context.TODO(), sCopy)
		if updateErr != nil {
			return reconcile.Result{}, fmt.Errorf("Error setting processing status for suite: %w", updateErr)
		}
		return reconcile.Result{}, nil
	}

	suiteCopy := suite.DeepCopy()
	rescheduleWithDelay, err := r.reconcileScans(suiteCopy, reqLogger)
	if err != nil {
		return common.ReturnWithRetriableError(reqLogger, err)
	} else if rescheduleWithDelay {
		return reconcile.Result{Requeue: true, RequeueAfter: requeueAfterDefault}, err
	}

	var res reconcile.Result
	if res, err = r.reconcileRemediations(suiteCopy, reqLogger); err != nil {
		return common.ReturnWithRetriableError(reqLogger, err)
	}

	if suiteCopy.IsResultAvailable() {
		// Re-assert the compliance_state metric from the authoritative suite
		// result on every reconcile. The gauge lives only in the operator's
		// in-memory registry, so without this it goes missing after an operator
		// restart until the next scan phase transition re-emits it (CMP-4373).
		if err := r.setSuiteMetric(suiteCopy); err != nil {
			return reconcile.Result{}, err
		}
		sCopy := suite.DeepCopy()
		sCopy.Status.SetConditionReady()
		updateErr := r.Client.Status().Update(context.TODO(), sCopy)
		if updateErr != nil {
			return reconcile.Result{}, fmt.Errorf("Error setting ready status for suite: %w", updateErr)
		}
		return res, r.reconcileScanRerunnerCronJob(suiteCopy, reqLogger)
	}

	return res, nil
}

func (r *ReconcileComplianceSuite) suiteDeleteHandler(suite *compv1alpha1.ComplianceSuite, logger logr.Logger) error {
	if err := r.handleRerunnerDelete(suite, logger); err != nil {
		return err
	}

	// Drop the compliance_state series for this suite so a deleted suite stops
	// being reported. The gauge is keyed by suite name and is otherwise never
	// cleared, leaving stale series (e.g. a NON-COMPLIANT value) firing alerts
	// indefinitely after the suite is gone (CMP-4373).
	r.Metrics.DeleteComplianceStateMetric(suite.Name)

	suiteCopy := suite.DeepCopy()
	// remove our finalizer from the list and update it.
	suiteCopy.ObjectMeta.Finalizers = common.RemoveFinalizer(suiteCopy.ObjectMeta.Finalizers, compv1alpha1.SuiteFinalizer)
	if err := r.Client.Update(context.TODO(), suiteCopy); err != nil {
		return err
	}
	return nil
}

func (r *ReconcileComplianceSuite) validateSuite(suite *compv1alpha1.ComplianceSuite) (bool, string) {
	if isValid, errorMsg := r.validateSchedule(suite); !isValid {
		return isValid, errorMsg
	}
	return true, ""
}

func (r *ReconcileComplianceSuite) issueValidationError(suite *compv1alpha1.ComplianceSuite, errorMsg string, logger logr.Logger) error {
	enhancedMessage := fmt.Sprintf("Suite was invalid: %s", errorMsg)
	logger.Info(enhancedMessage)

	// Issue event
	r.Recorder.Event(
		suite,
		corev1.EventTypeWarning,
		"SuiteValidationError",
		errorMsg,
	)

	// Update status
	suiteCopy := suite.DeepCopy()
	suiteCopy.Status.Phase = compv1alpha1.PhaseDone
	suiteCopy.Status.Result = compv1alpha1.ResultError
	suiteCopy.Status.ErrorMessage = enhancedMessage
	suiteCopy.Status.SetConditionInvalid()
	if suiteCopy.Status.ScanStatuses == nil {
		suiteCopy.Status.ScanStatuses = make([]compv1alpha1.ComplianceScanStatusWrapper, 0)
	}
	return r.Client.Status().Update(context.TODO(), suiteCopy)
}

func (r *ReconcileComplianceSuite) reconcileScans(suite *compv1alpha1.ComplianceSuite, logger logr.Logger) (bool, error) {
	requiredScansNames := make(map[string]bool)
	for idx := range suite.Spec.Scans {
		scanWrap := &suite.Spec.Scans[idx]
		scan := &compv1alpha1.ComplianceScan{}
		err := r.Client.Get(context.TODO(), types.NamespacedName{Name: scanWrap.Name, Namespace: suite.Namespace}, scan)
		if err != nil && errors.IsNotFound(err) {
			// If the scan was not found, launch it
			logger.Info("Scan not found, launching..", "ComplianceScan.Name", scanWrap.Name)
			if err = launchScanForSuite(r, suite, scanWrap, logger); err != nil {
				return false, err
			}
			logger.Info("Scan created", "ComplianceScan.Name", scanWrap.Name)
			// No point in reconciling status yet
			continue
		} else if err != nil {
			logger.Error(err, "Cannot get the scan for a suite", "ComplianceScan.Name", scanWrap.Name)
			return false, err
		}

		// The scan already exists and is up to date, let's just make sure its status is reflected
		if err := r.reconcileScanStatus(suite, scan, logger); err != nil {
			return false, err
		}

		// Update the scan spec (last becuase it's a corner case)
		rescheduleWithDelay, err := r.reconcileScanSpec(scanWrap, scan, logger)
		if rescheduleWithDelay || err != nil {
			return rescheduleWithDelay, err
		}
		requiredScansNames[scan.Name] = true
	}

	// check all the scans owned by the suite and see if they are still in the spec
	// if not, delete them. A suite creates its scans in its own namespace; a
	// suite of the same name in another namespace owns the scans there.
	scanList := &compv1alpha1.ComplianceScanList{}
	listOpts := client.ListOptions{
		LabelSelector: labels.SelectorFromSet(labels.Set{compv1alpha1.SuiteLabel: suite.Name}),
		Namespace:     suite.Namespace,
	}
	if err := r.Client.List(context.TODO(), scanList, &listOpts); err != nil {
		return false, err
	}

	for _, scan := range scanList.Items {
		if _, ok := requiredScansNames[scan.Name]; !ok {
			logger.Info("Deleting scan due to it no longer being in the suite", "ComplianceScan.Name", scan.Name)
			r.Recorder.Eventf(
				suite, corev1.EventTypeNormal, "SuiteScanDeleted",
				"Scan %s is being deleted due to it no longer being in the suite", scan.Name)
			// delete the scan
			if err := r.Client.Delete(context.TODO(), &scan); err != nil {
				return false, err
			}
		}
	}

	return false, nil
}

func (r *ReconcileComplianceSuite) reconcileScanStatus(suite *compv1alpha1.ComplianceSuite, scan *compv1alpha1.ComplianceScan, logger logr.Logger) error {
	// See if we already have a ScanStatusWrapper for this name
	for idx := range suite.Status.ScanStatuses {
		scanStatusWrap := suite.Status.ScanStatuses[idx]
		if scan.Name == scanStatusWrap.Name {
			err := r.updateScanStatus(suite, idx, &scanStatusWrap, scan, logger)
			if err != nil {
				logger.Error(err, "Could not update scan status")
				return err
			}
			if r.Recorder != nil && suite.IsResultAvailable() {
				r.generateEventsForSuite(suite, logger)
			}
			return nil
		}
	}

	err := r.addScanStatus(suite, scan, logger)
	if err != nil {
		logger.Error(err, "Could not add scan status")
		return err
	}

	return nil
}

func (r *ReconcileComplianceSuite) reconcileScanSpec(scanWrap *compv1alpha1.ComplianceScanSpecWrapper, origScan *compv1alpha1.ComplianceScan, logger logr.Logger) (bool, error) {
	// Do we need to update the scan?
	if scanWrap.ScanSpecDiffers(origScan) == false {
		logger.Info("Scan is up to date", "ComplianceScan.Name", origScan.Name)
		return false, nil
	}

	// Fetch the scan again in case the status is updated. Updating the scan spec
	// is so rare that the extra API server round-trip shouldn't matter
	foundScan := &compv1alpha1.ComplianceScan{}
	err := r.Client.Get(context.TODO(), types.NamespacedName{Name: origScan.Name, Namespace: origScan.Namespace}, foundScan)
	if err != nil {
		return false, err
	}

	// We only update scans that are in DONE, because otherwise we might end up
	// with inconsistencies (scan pods running where they shouldn't run, checks
	// or remediations might be already created for the old content etc...)
	if foundScan.Status.Phase != compv1alpha1.PhaseDone {
		logger.Info("Refusing to update a scan that is not done, retrying later")
		return true, nil
	}

	scanWrap.ComplianceScanSpec.DeepCopyInto(&foundScan.Spec)
	err = r.Client.Update(context.TODO(), foundScan)
	if err != nil {
		logger.Error(err, "Cannot update scan spec", "ComplianceScan.Name", origScan.Name)
		return false, err
	}
	logger.Info("Scan updated", "ComplianceScan.Name", origScan.Name)
	return false, nil
}

// updates the status of a scan in the compliance suite. Note that the suite that this takes is already a copy, so it's safe to modify
func (r *ReconcileComplianceSuite) updateScanStatus(suite *compv1alpha1.ComplianceSuite, idx int, scanStatusWrap *compv1alpha1.ComplianceScanStatusWrapper, scan *compv1alpha1.ComplianceScan, logger logr.Logger) error {
	// if yes, update it, if the status differs. We compare both the phase and
	// the result: a rescan returns a scan to the same terminal phase (DONE) it
	// started from but may carry a different result, so a phase-only check would
	// miss the change and leave the suite status, events, and the
	// compliance_state metric stale (CMP-4373).
	if scanStatusWrap.Phase == scan.Status.Phase && scanStatusWrap.Result == scan.Status.Result {
		logger.Info("Not updating scan, the phase and result are the same", "ComplianceScan.Name", scanStatusWrap.Name, "ComplianceScan.Phase", scanStatusWrap.Phase, "ComplianceScan.Result", scanStatusWrap.Result)
		return nil
	}
	modScanStatus := compv1alpha1.ScanStatusWrapperFromScan(scan)

	// Replace the copy so we use fresh metadata
	suite = suite.DeepCopy()
	suite.Status.ScanStatuses[idx] = modScanStatus
	suite.Status.Phase = suite.LowestCommonState()
	suite.Status.Result = suite.LowestCommonResult()

	if suite.Status.Result == compv1alpha1.ResultNotApplicable {
		suite.Status.ErrorMessage = "The suite result is not applicable, please check if you're using the correct platform"
	} else if suite.Status.Result == compv1alpha1.ResultInconsistent {
		suite.Status.ErrorMessage = fmt.Sprintf("results were not consistent, search for compliancecheckresults labeled with %s",
			compv1alpha1.ComplianceCheckInconsistentLabel)
	} else {
		suite.Status.SetConditionsProcessing()
	}

	logger.Info("Updating scan status", "ComplianceScan.Name", modScanStatus.Name, "ComplianceScan.Phase", modScanStatus.Phase)
	if err := r.Client.Status().Update(context.TODO(), suite); err != nil {
		return err
	}
	return r.setSuiteMetric(suite)
}

func (r *ReconcileComplianceSuite) generateEventsForSuite(suite *compv1alpha1.ComplianceSuite, logger logr.Logger) {
	logger.Info("Generating events for suite")

	if suite.Status.Result == compv1alpha1.ResultNotApplicable {
		r.Recorder.Eventf(
			suite, corev1.EventTypeNormal, "SuiteNotApplicable",
			"The suite result is not applicable, please check if you're using the correct platform")
	} else if suite.Status.Result == compv1alpha1.ResultInconsistent {
		r.Recorder.Eventf(
			suite, corev1.EventTypeNormal, "SuiteNotConsistent",
			"The suite result is not consistent, please check for scan results labeled with %s",
			compv1alpha1.ComplianceCheckInconsistentLabel)
	}

	err, haveOutdatedRems := utils.HaveOutdatedRemediations(r.Client)
	if err != nil {
		logger.Info("Could not check if there exist any obsolete remediations", "Suite.Name", suite.Name)
	}
	if haveOutdatedRems {
		r.Recorder.Eventf(
			suite, corev1.EventTypeNormal, "HaveOutdatedRemediations",
			"One of suite's scans produced outdated remediations, please check for complianceremediation objects labeled with %s",
			compv1alpha1.OutdatedRemediationLabel)
	}
	common.GenerateEventForResult(r.Recorder, suite, suite, suite.Status.Result)
}

func (r *ReconcileComplianceSuite) addScanStatus(suite *compv1alpha1.ComplianceSuite, scan *compv1alpha1.ComplianceScan, logger logr.Logger) error {
	// if not, create the scan status with the name and the current state
	newScanStatus := compv1alpha1.ScanStatusWrapperFromScan(scan)

	// Replace the copy so we use fresh metadata
	suite = suite.DeepCopy()
	suite.Status.ScanStatuses = append(suite.Status.ScanStatuses, newScanStatus)
	logger.Info("Adding scan status", "ComplianceScan.Name", newScanStatus.Name, "ComplianceScan.Phase", newScanStatus.Phase)
	suite.Status.Phase = suite.LowestCommonState()
	suite.Status.Result = suite.LowestCommonResult()
	if err := r.Client.Status().Update(context.TODO(), suite); err != nil {
		return err
	}
	return r.setSuiteMetric(suite)
}

func launchScanForSuite(r *ReconcileComplianceSuite, suite *compv1alpha1.ComplianceSuite, scanWrap *compv1alpha1.ComplianceScanSpecWrapper, logger logr.Logger) error {
	scanProfile := scanWrap.Profile
	profileUniqueID := ""
	profileName := ""
	if scanWrap.TailoringConfigMap != nil || scanWrap.ComplianceScanSpec.ScannerType == compv1alpha1.ScannerTypeCEL {
		profileUniqueID = xccdf.GetProfileUniqueIDFromTP(scanWrap.Profile)
	} else {
		profiles := &compv1alpha1.ProfileList{}
		// list all profiles in namespace
		if err := r.Client.List(context.TODO(), profiles, client.InNamespace(suite.Namespace)); err != nil {
			return err
		}
		for _, profile := range profiles.Items {
			if profile.ID == scanProfile {
				if scanWrap.Name == utils.GetScanNameFromProfile(profile.Name, scanWrap.NodeSelector) {
					profileUniqueID = profile.GetLabels()[compv1alpha1.ProfileGuidLabel]
					profileName = profile.Name
					break
				}
			}
		}
	}

	scan := newScanForSuite(suite, scanWrap, profileUniqueID, profileName)
	if scan == nil {
		return fmt.Errorf("cannot create ComplianceScan for %s:%s", suite.Name, scanWrap.Name)
	}

	if err := controllerutil.SetControllerReference(suite, scan, r.Scheme); err != nil {
		log.Error(err, "Failed to set scan ownership", "ComplianceScan.Name", scan.Name)
		return err
	}

	err := r.Client.Create(context.TODO(), scan)
	if errors.IsAlreadyExists(err) {
		// Was there a race that created the scan in the meantime?
		return nil
	} else if err != nil {
		log.Error(err, "Failed to launch scan", "ComplianceScan.Name", scan.Name)
		return err
	}

	return nil
}

func newScanForSuite(suite *compv1alpha1.ComplianceSuite, scanWrap *compv1alpha1.ComplianceScanSpecWrapper, profileUniqueID, profileName string) *compv1alpha1.ComplianceScan {
	scan := compv1alpha1.ComplianceScanFromWrapper(scanWrap)
	scanLabels := map[string]string{
		compv1alpha1.SuiteLabel:       suite.Name,
		compv1alpha1.ProfileGuidLabel: profileUniqueID,
	}
	// Bundles with the same content have Profiles with the same GUID, so
	// the Profile's name is what traces the scan to its bundle.
	if profileName != "" {
		scanLabels[compv1alpha1.ProfileNameLabel] = profileName
	}
	scan.SetLabels(scanLabels)

	scan.SetNamespace(suite.Namespace)
	return scan
}

// Reconcile the remediation application in the suite. Note that the suite that this takes is already
// a copy, so it's safe to modify.
func (r *ReconcileComplianceSuite) reconcileRemediations(suite *compv1alpha1.ComplianceSuite, logger logr.Logger) (reconcile.Result, error) {
	// We don't need to do anything else unless auto-applied is enabled
	if !shouldApplyRemediations(suite) {
		if suite.ShouldApplyRemediations() && suite.Status.Phase == compv1alpha1.PhaseDone {
			logger.Info("Not applying the remediations of a suite that hasn't changed since tenant namespaces were restricted")
			r.Recorder.Event(suite, corev1.EventTypeWarning, "ChangedWhileRestricted", fmt.Sprintf(
				"The compliance-operator doesn't apply or update remediations automatically for this suite: tenant namespaces "+
					"are no longer restricted, but the suite hasn't changed since autoApplyRemediations or autoUpdateRemediations "+
					"was held back while they were. %s",
				common.ChangedWhileRestrictedNote("change the suite, or the ScanSetting or ScanSettingBinding that generates it")))
		}
		return reconcile.Result{}, nil
	}

	// Applying remediations changes cluster configuration, and pausing a
	// MachineConfigPool holds back its updates. Neither is done for the
	// suites of tenant namespaces while they are restricted: whoever can edit
	// suites or ScanSettings there would decide it.
	if common.IsRestrictedTenantNamespace(suite.Namespace) {
		// Tell once the scans are done, which is when the remediations
		// would otherwise be applied.
		if suite.Status.Phase == compv1alpha1.PhaseDone {
			logger.Info("Not applying the remediations of a suite of a restricted tenant namespace")
			r.Recorder.Event(suite, corev1.EventTypeWarning, "TenantNamespaceRestricted", fmt.Sprintf(
				"The compliance-operator doesn't apply remediations or pause MachineConfigPools for the suites of tenant namespaces "+
					"while they are restricted, so autoApplyRemediations and autoUpdateRemediations have no effect. %s",
				common.TenantRestrictionNote()))
		}
		return reconcile.Result{}, nil
	}

	// Get all the remediations of the suite's scans, which are in the suite's
	// namespace. Remediations of a suite of the same name in another namespace
	// are not this suite's to apply.
	remList := &compv1alpha1.ComplianceRemediationList{}
	mcfgpools := &mcfgv1.MachineConfigPoolList{}
	affectedMcfgPools := map[string]*mcfgv1.MachineConfigPool{}
	listOpts := client.ListOptions{
		LabelSelector: labels.SelectorFromSet(labels.Set{compv1alpha1.SuiteLabel: suite.Name}),
		Namespace:     suite.Namespace,
	}

	if err := r.Client.List(context.TODO(), remList, &listOpts); err != nil {
		log.Error(err, "Failed to list remediations")
		return reconcile.Result{}, err
	}

	if err := r.Client.List(context.TODO(), mcfgpools); err != nil {
		log.Error(err, "Failed to list pools")
		return reconcile.Result{}, err
	}

	// We only post-process when everything is done.
	// This is to prevent unabled to unpause the MachineConfigPool
	// when there are stucked scans.
	if suite.Status.Phase != compv1alpha1.PhaseDone {
		logger.Info("Waiting until all scans are in Done phase before post-processing remediations")
		return reconcile.Result{}, nil
	}

	// Construct the list of the statuses
	for _, rem := range remList.Items {
		// get relevant scan
		scan := &compv1alpha1.ComplianceScan{}
		scanKey := types.NamespacedName{Name: rem.Labels[compv1alpha1.ComplianceScanLabel], Namespace: rem.Namespace}
		if err := r.Client.Get(context.TODO(), scanKey, scan); err != nil {
			return reconcile.Result{}, err
		}

		// Only apply remediations once the scan is done. This hopefully ensures
		// that we already have all the relevant remediations in place.
		// We only care for remediations that haven't been applied
		if scan.Status.Phase != compv1alpha1.PhaseDone {
			continue
		}

		if err := r.applyRemediation(rem, suite, scan, mcfgpools, affectedMcfgPools, logger); err != nil {
			return reconcile.Result{}, err
		}
	}

	logger.Info("All scans are in Done phase. Post-processing remediations")
	// refresh remediationList
	postProcessRemList := &compv1alpha1.ComplianceRemediationList{}
	if err := r.Client.List(context.TODO(), postProcessRemList, &listOpts); err != nil {
		return reconcile.Result{}, err
	}

	// Check that all remediations have been applied yet. If not, requeue.
	for _, rem := range postProcessRemList.Items {
		if !rem.IsApplied() {
			if rem.Status.ApplicationState == compv1alpha1.RemediationNeedsReview {
				r.Recorder.Event(suite, corev1.EventTypeWarning, "CannotRemediate", "Remediation needs-review. Values not set"+" Remediation:"+rem.Name)
				continue
			}
			logger.Info("Remediation not applied yet. Skipping post-processing", "ComplianceRemediation.Name", rem.Name)
			return reconcile.Result{Requeue: true, RequeueAfter: 10 * time.Second}, nil
		}
	}

	// Only un-pause MachineConfigPools once the remediations have been applied
	for idx := range affectedMcfgPools {
		pool := affectedMcfgPools[idx]
		poolKey := types.NamespacedName{Name: pool.GetName()}
		// refresh pool reference directly from the API Server
		if getErr := r.Reader.Get(context.TODO(), poolKey, pool); getErr != nil {
			logger.Error(getErr, "Could get newer machine config pool reference", "MachineConfigPool.Name", poolKey.Name)
			return reconcile.Result{}, getErr
		}
		if pool.Spec.Paused {
			logger.Info("Unpausing pool", "MachineConfigPool.Name", pool.Name)
			poolCopy := pool.DeepCopy()
			poolCopy.Spec.Paused = false
			if err := r.Client.Update(context.TODO(), poolCopy); err != nil {
				logger.Error(err, "Could not unpause pool", "MachineConfigPool.Name", pool.Name)
				return reconcile.Result{}, err
			}
		}
	}

	if suite.ApplyRemediationsAnnotationSet() || suite.RemoveOutdatedAnnotationSet() {
		suiteCopy := suite.DeepCopy()
		if suite.ApplyRemediationsAnnotationSet() {
			delete(suiteCopy.Annotations, compv1alpha1.ApplyRemediationsAnnotation)
		}
		if suite.RemoveOutdatedAnnotationSet() {
			delete(suiteCopy.Annotations, compv1alpha1.RemoveOutdatedAnnotation)
		}
		updateErr := r.Client.Update(context.TODO(), suiteCopy)
		return reconcile.Result{}, updateErr
	}
	return reconcile.Result{}, nil
}

// autoRemediationHeldBack returns whether the autoApplyRemediations and
// autoUpdateRemediations of suite are held back although tenant namespaces
// are no longer restricted: the suite is a tenant suite that hasn't changed
// since the operator held them back while tenant namespaces were restricted.
// The users of the namespace could set them then, and they must not take
// effect when the restriction lifts. The apply-remediations and
// remove-outdated annotations still work: they are removed while tenant
// namespaces are restricted, so they were set since.
func autoRemediationHeldBack(suite *compv1alpha1.ComplianceSuite) bool {
	return common.IsTenantNamespace(suite.Namespace) && common.ChangedWhileRestricted(suite.Status.RestrictedGeneration, suite.Generation)
}

// shouldApplyRemediations is suite.ShouldApplyRemediations, except that
// autoApplyRemediations doesn't count while it is held back.
func shouldApplyRemediations(suite *compv1alpha1.ComplianceSuite) bool {
	if autoRemediationHeldBack(suite) {
		return suite.ApplyRemediationsAnnotationSet()
	}
	return suite.ShouldApplyRemediations()
}

// shouldRemoveOutdated is suite.ShouldRemoveOutdated, except that
// autoUpdateRemediations doesn't count while it is held back.
func shouldRemoveOutdated(suite *compv1alpha1.ComplianceSuite) bool {
	if autoRemediationHeldBack(suite) {
		return suite.RemoveOutdatedAnnotationSet()
	}
	return suite.ShouldRemoveOutdated()
}

// recordTenantAutoRemediation keeps status.restrictedGeneration of a suite of a
// tenant namespace up to date: while tenant namespaces are restricted, the
// generation of a suite with autoApplyRemediations or autoUpdateRemediations,
// whose remediations are not applied then; once they no longer are, the
// record stays until the suite changes (see autoRemediationHeldBack). It
// returns whether it updated the status.
func (r *ReconcileComplianceSuite) recordTenantAutoRemediation(suite *compv1alpha1.ComplianceSuite, logger logr.Logger) (bool, error) {
	if !common.IsTenantNamespace(suite.Namespace) {
		return false, nil
	}
	var want int64
	switch {
	case common.IsRestrictedTenantNamespace(suite.Namespace):
		if !common.RecordWhileRestricted() {
			return false, nil
		}
		if suite.Spec.AutoApplyRemediations || suite.Spec.AutoUpdateRemediations {
			want = suite.Generation
		}
	case autoRemediationHeldBack(suite):
		want = suite.Status.RestrictedGeneration
	}
	if suite.Status.RestrictedGeneration == want {
		return false, nil
	}
	logger.Info("Recording the generation of a tenant suite whose automatic remediation is held back", "generation", want)
	suiteCopy := suite.DeepCopy()
	suiteCopy.Status.RestrictedGeneration = want
	if err := r.Client.Status().Update(context.TODO(), suiteCopy); err != nil {
		return false, err
	}
	return true, nil
}

// dropTenantRemediationAnnotations removes the apply-remediations and
// remove-outdated annotations from a suite of a tenant namespace while tenant
// namespaces are restricted, with an event: what they ask for must not happen
// once the restriction lifts. It returns whether it removed any.
func (r *ReconcileComplianceSuite) dropTenantRemediationAnnotations(suite *compv1alpha1.ComplianceSuite, logger logr.Logger) (bool, error) {
	if !suite.ApplyRemediationsAnnotationSet() && !suite.RemoveOutdatedAnnotationSet() {
		return false, nil
	}
	if !common.IsRestrictedTenantNamespace(suite.Namespace) {
		return false, nil
	}
	logger.Info("Removing the remediation annotations of a suite of a restricted tenant namespace")
	suiteCopy := suite.DeepCopy()
	delete(suiteCopy.Annotations, compv1alpha1.ApplyRemediationsAnnotation)
	delete(suiteCopy.Annotations, compv1alpha1.RemoveOutdatedAnnotation)
	if err := r.Client.Update(context.TODO(), suiteCopy); err != nil {
		return false, err
	}
	if r.Recorder != nil {
		r.Recorder.Event(suite, corev1.EventTypeWarning, "TenantNamespaceRestricted", fmt.Sprintf(
			"Removed the %s and %s annotations: the compliance-operator doesn't apply remediations for the suites of tenant "+
				"namespaces while they are restricted. %s",
			compv1alpha1.ApplyRemediationsAnnotation, compv1alpha1.RemoveOutdatedAnnotation, common.TenantRestrictionNote()))
	}
	return true, nil
}

func (r *ReconcileComplianceSuite) applyRemediation(rem compv1alpha1.ComplianceRemediation,
	suite *compv1alpha1.ComplianceSuite,
	scan *compv1alpha1.ComplianceScan,
	mcfgpools *mcfgv1.MachineConfigPoolList,
	affectedMcfgPools map[string]*mcfgv1.MachineConfigPool,
	logger logr.Logger) error {
	if utils.IsMachineConfig(rem.Spec.Current.Object) || utils.IsKubeletConfig(rem.Spec.Current.Object) {
		// get affected pool
		pool := r.getAffectedMcfgPool(scan, mcfgpools)
		// we only need to operate on pools that are affected
		if pool != nil {
			foundPool, poolIsTracked := affectedMcfgPools[pool.Name]
			if !poolIsTracked {
				foundPool = pool.DeepCopy()
				affectedMcfgPools[pool.Name] = foundPool
			}
			// we will use the same logic here for Kubelet Config remediation
			if err := r.applyMcfgRemediationAndPausePool(rem, suite, foundPool, logger); err != nil {
				return err
			}
		}

		return nil
	}

	if err := r.applyGenericRemediation(rem, suite, logger); err != nil {
		return err
	}
	return nil
}

func (r *ReconcileComplianceSuite) applyGenericRemediation(rem compv1alpha1.ComplianceRemediation,
	suite *compv1alpha1.ComplianceSuite,
	logger logr.Logger) error {
	remCopy := rem.DeepCopy()
	remCopy.Spec.Apply = true
	if remediationNeedsOutdatedRemoval(remCopy, suite) {
		logger.Info("Updating Outdated Remediation", "Remediation.Name", remCopy.Name)
		remCopy.Spec.Outdated.Object = nil
	}
	logger.Info("Setting Remediation to applied", "ComplianceRemediation.Name", rem.Name)
	if err := r.Client.Update(context.TODO(), remCopy); err != nil {
		return err
	}
	return nil
}

// This gets the remediation to be applied. Note that before being able to do that, the machineConfigPool is
// paused in order to reduce restarts of nodes.
func (r *ReconcileComplianceSuite) applyMcfgRemediationAndPausePool(rem compv1alpha1.ComplianceRemediation,
	suite *compv1alpha1.ComplianceSuite,
	pool *mcfgv1.MachineConfigPool, logger logr.Logger) error {
	remCopy := rem.DeepCopy()
	// Only pause pools where the pool wasn't paused before and
	// the remediation hasn't been applied
	if !pool.Spec.Paused {
		logger.Info("Pausing pool", "MachineConfigPool.Name", pool.Name)
		pool.Spec.Paused = true
		if err := r.Client.Update(context.TODO(), pool); err != nil {
			logger.Error(err, "Could not pause pool", "MachineConfigPool.Name", pool.Name)
			return err
		}
	}

	remCopy.Spec.Apply = true
	if remediationNeedsOutdatedRemoval(remCopy, suite) {
		logger.Info("Updating Outdated Remediation", "Remediation.Name", remCopy.Name)
		remCopy.Spec.Outdated.Object = nil
	}
	if err := r.Client.Update(context.TODO(), remCopy); err != nil {
		return err
	}
	return nil
}

func (r *ReconcileComplianceSuite) getAffectedMcfgPool(scan *compv1alpha1.ComplianceScan, mcfgpools *mcfgv1.MachineConfigPoolList) *mcfgv1.MachineConfigPool {
	for i := range mcfgpools.Items {
		pool := &mcfgpools.Items[i]
		if utils.McfgPoolLabelMatches(scan.Spec.NodeSelector, pool) {
			return pool
		}
	}
	return nil
}

func remediationNeedsOutdatedRemoval(rem *compv1alpha1.ComplianceRemediation, suite *compv1alpha1.ComplianceSuite) bool {
	return shouldRemoveOutdated(suite) && rem.Status.ApplicationState == compv1alpha1.RemediationOutdated
}

func (r *ReconcileComplianceSuite) setSuiteMetric(suite *compv1alpha1.ComplianceSuite) error {
	if suite.Status.Result == compv1alpha1.ResultCompliant {
		r.Metrics.SetComplianceStateInCompliance(suite.Name)
	} else if suite.Status.Result == compv1alpha1.ResultNonCompliant {
		r.Metrics.SetComplianceStateOutOfCompliance(suite.Name)
	} else if suite.Status.Result == compv1alpha1.ResultInconsistent {
		r.Metrics.SetComplianceStateInconsistent(suite.Name)
	} else if suite.Status.Result == compv1alpha1.ResultError {
		r.Metrics.SetComplianceStateError(suite.Name)
	}
	return nil
}
