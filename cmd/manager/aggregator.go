/*
Copyright © 2020 Red Hat Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
package manager

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	goerrors "errors"
	"flag"
	"fmt"
	"html"
	"io"
	"os"
	"strings"
	"time"

	"github.com/antchfx/xmlquery"
	semver "github.com/blang/semver/v4"
	backoff "github.com/cenkalti/backoff/v4"
	"github.com/dsnet/compress/bzip2"
	ocpcfgv1 "github.com/openshift/api/config/v1"
	"github.com/spf13/cobra"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/version"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	runtimeclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/config"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/compliancescan"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
	"github.com/ComplianceAsCode/compliance-operator/pkg/xccdf"
)

const (
	configMapRemediationsProcessed = "compliance-remediations/processed"
	configMapCompressed            = "openscap-scan-result/compressed"
	apiserverOperatorName          = "openshift-apiserver"
	tailoredProfileSuffix          = "-tp"
)

var AggregatorCmd = &cobra.Command{
	Use:   "aggregator",
	Short: "Aggregate configMaps complianceRemediations",
	Long:  "A tool to aggregate configMaps with scan results to complianceRemediation types",
	Run:   aggregator,
}

func init() {
	defineAggregatorFlags(AggregatorCmd)
}

type aggregatorConfig struct {
	Content   string
	ScanName  string
	Namespace string
	// AllNamespacesResults makes the aggregator take the results of the
	// scans of the same name in other namespaces too.
	AllNamespacesResults bool
}

type aggregatorCrClient interface {
	useEventRecorder(source string, config *rest.Config) error
	getClient() runtimeclient.Client
	getRecorder() record.EventRecorder
	getScheme() *runtime.Scheme
	getClientset() *kubernetes.Clientset
	versionGetter() discovery.ServerVersionInterface
}

type aggregatorCrClientImpl struct {
	complianceCrClient
}

func (accri *aggregatorCrClientImpl) versionGetter() discovery.ServerVersionInterface {
	return accri.clientset
}

func createAggregatorCrClient(config *rest.Config) (aggregatorCrClient, error) {
	crclient, err := createCrClient(config)
	if err != nil {
		return nil, err
	}
	return &aggregatorCrClientImpl{*crclient}, nil
}

func defineAggregatorFlags(cmd *cobra.Command) {
	cmd.Flags().String("content", "", "The path to the OpenScap content")
	cmd.Flags().String("scan", "", "The compliance scan that owns the configMap objects.")
	cmd.Flags().String("namespace", "openshift-compliance", "Running pod namespace.")
	cmd.Flags().Bool(compliancescan.AggregatorAllNamespacesResultsFlag, false,
		"Take the results of the scans of the same name in other namespaces too, as before they were kept apart.")

	flags := cmd.Flags()

	// Add flags registered by imported packages (e.g. glog and
	// controller-runtime)
	flags.AddGoFlagSet(flag.CommandLine)
}

func parseAggregatorConfig(cmd *cobra.Command) *aggregatorConfig {
	var conf aggregatorConfig
	conf.Content = getValidStringArg(cmd, "content")
	conf.ScanName = getValidStringArg(cmd, "scan")
	conf.Namespace = getValidStringArg(cmd, "namespace")
	conf.AllNamespacesResults, _ = cmd.Flags().GetBool(compliancescan.AggregatorAllNamespacesResultsFlag)

	logf.SetLogger(zap.New())

	return &conf
}

// getScanConfigMaps returns the result ConfigMaps, in namespace, of the scan
// named scan in namespace scanNamespace. The results of a scan of the same
// name in another namespace are left out, unless scanNamespace is "".
func getScanConfigMaps(crClient aggregatorCrClient, scan, scanNamespace, namespace string) ([]v1.ConfigMap, error) {
	cMapList := &v1.ConfigMapList{}
	var err error

	// Look for configMap with this scan label
	inNs := client.InNamespace(namespace)
	withLabel := client.MatchingLabels{
		compv1alpha1.ComplianceScanLabel: scan,
		compv1alpha1.ResultLabel:         "",
	}

	err = crClient.getClient().List(context.TODO(), cMapList, inNs, withLabel)
	if err != nil {
		cmdLog.Error(err, "Error waiting for CMs of scan", "ComplianceScan.Name", scan)
		return nil, err
	}

	results := make([]v1.ConfigMap, 0, len(cMapList.Items))
	for i := range cMapList.Items {
		cm := &cMapList.Items[i]
		if scanNamespace != "" && !utils.IsResultConfigMapOf(cm, scanNamespace) {
			cmdLog.Info("Skipping the results of a scan of the same name in another namespace",
				"ConfigMap.Name", cm.Name, "ComplianceScan.Namespace", utils.ResultConfigMapOwnerNamespace(cm))
			continue
		}
		results = append(results, *cm)
	}

	if len(results) == 0 {
		cmdLog.Info("Scan has no results", "ComplianceScan.Name", scan)
		return results, nil
	}

	cmdLog.Info("Scan has results", "ComplianceScan.Name", scan, "results-length", len(results))
	return results, nil
}

func readCompressedData(compressed string) (*bzip2.Reader, error) {
	decoded, err := base64.StdEncoding.DecodeString(compressed)
	if err != nil {
		return nil, err
	}

	compressedReader := bytes.NewReader(decoded)
	return bzip2.NewReader(compressedReader, &bzip2.ReaderConfig{})
}

// parseResultRemediations parses scan results from a configMap with the help of DS provided in the
// content parameter.
// Returns a triple of (array-of-ParseResults, source, error) where source identifies the entity whose
// scan produced this configMap -- typically a nodeName for node scans. For platform scans, the source
// is empty. The source is used later when reconciling inconsistent results
func parseResultRemediations(client runtimeclient.Client, scheme *runtime.Scheme, scanName, namespace string, content *xmlquery.Node, cm *v1.ConfigMap) ([]*utils.ParseResult, string, error) {
	var scanReader io.Reader

	_, ok := cm.Annotations[configMapRemediationsProcessed]
	if ok {
		cmdLog.Info("ConfigMap already processed", "ConfigMap.Name", cm.Name)
		return nil, "", nil
	}

	cmScanResult, ok := cm.Data["results"]
	if !ok {
		return nil, "", fmt.Errorf("no results in configmap %s", cm.Name)
	}

	_, ok = cm.Annotations[configMapCompressed]
	if ok {
		cmdLog.Info("Results are compressed\n")
		scanResult, err := readCompressedData(cmScanResult)
		if err != nil {
			return nil, "", err
		}
		defer scanResult.Close()
		scanReader = scanResult
	} else {
		scanReader = strings.NewReader(cmScanResult)
	}

	// This would return an empty string for a platform check that is handled later explicitly
	nodeName := cm.Annotations["openscap-scan-result/node"]
	manualRules := []string{}

	//get all manual rules from tailored profile
	scan := &compv1alpha1.ComplianceScan{}

	err := client.Get(context.TODO(), types.NamespacedName{Name: scanName, Namespace: namespace}, scan)
	if err != nil {
		errStr := "ErrorGettingTailoredProfileScan." + err.Error() + "\n"
		return nil, nodeName, fmt.Errorf("%s", errStr)
	}
	// scan has tailored profile CM
	if scan.Spec.TailoringConfigMap != nil {
		tailoredProfileName := strings.TrimSuffix(scan.Spec.TailoringConfigMap.Name, tailoredProfileSuffix)
		tp := &compv1alpha1.TailoredProfile{}
		err = client.Get(context.TODO(), types.NamespacedName{Name: tailoredProfileName, Namespace: namespace}, tp)
		if err != nil {
			cmdLog.Info("GettingTailoredProfile", "TailoredProfile.Name", tailoredProfileName, "error", err.Error())
		}
		manualRules = xccdf.GetManualRules(tp)
	}

	table, err := utils.ParseResultsFromContentAndXccdf(scheme, scanName, namespace, content, scanReader, manualRules)
	return table, nodeName, nil
}

func getScanResult(cm *v1.ConfigMap) (compv1alpha1.ComplianceScanStatusResult, string) {
	exitcode, ok := cm.Data["exit-code"]
	if ok {
		switch exitcode {
		case common.OpenSCAPExitCodeCompliant:
			return compv1alpha1.ResultCompliant, ""
		case common.OpenSCAPExitCodeNonCompliant:
			return compv1alpha1.ResultNonCompliant, ""
		default:
			errorMsg, ok := cm.Data["error-msg"]
			if ok {
				return compv1alpha1.ResultError, errorMsg
			}
			return compv1alpha1.ResultError, fmt.Sprintf("The ConfigMap '%s' was missing 'error-msg'", cm.Name)
		}
	}
	return compv1alpha1.ResultError, fmt.Sprintf("The ConfigMap '%s' was missing 'exit-code'", cm.Name)
}

func annotateCMWithScanResult(cm *v1.ConfigMap, cmParsedResults []*utils.ParseResult) *v1.ConfigMap {
	scanResult, errMsg := getScanResult(cm)
	if scanResult == compv1alpha1.ResultCompliant {
		// Special case: If the OS didn't match at all and SCAP skipped all the tests,
		// then we would have gotten COMPLIANT. Let's make sure that at least one
		// rule passed in this case
		gotPass := false
		for i := range cmParsedResults {
			if cmParsedResults[i] == nil || cmParsedResults[i].CheckResult == nil {
				continue
			}

			if cmParsedResults[i].CheckResult.Status == compv1alpha1.CheckResultPass {
				gotPass = true
				break
			}
		}

		if gotPass == false {
			scanResult = compv1alpha1.ResultNotApplicable
			errMsg = "The scan did not produce any results, maybe an OS/platform mismatch?"
		}
	}

	// Finally annotate the CM with the result. The CM will be deep-copied prior to the
	// update anyway
	if cm.Annotations == nil {
		cm.Annotations = make(map[string]string)
	}
	cm.Annotations[compv1alpha1.CmScanResultAnnotation] = string(scanResult)
	cm.Annotations[compv1alpha1.CmScanResultErrMsg] = errMsg
	return cm.DeepCopy()
}

func markConfigMapAsProcessed(crClient aggregatorCrClient, cm *v1.ConfigMap) error {
	cmCopy := cm.DeepCopy()

	if cmCopy.Annotations == nil {
		cmCopy.Annotations = make(map[string]string)
	}
	cmCopy.Annotations[configMapRemediationsProcessed] = ""

	err := backoff.Retry(func() error {
		return crClient.getClient().Update(context.TODO(), cmCopy)
	}, backoff.WithMaxRetries(backoff.NewExponentialBackOff(), maxRetries))
	return err
}

type compResultIface interface {
	metav1.Object
	runtime.Object
}

func createOrUpdateOneResult(crClient aggregatorCrClient, owner metav1.Object, labels map[string]string, annotations map[string]string, exists bool, res compResultIface) error {
	kind := res.GetObjectKind()

	if err := controllerutil.SetControllerReference(owner, res, crClient.getScheme()); err != nil {
		cmdLog.Error(err, "Failed to set ownership", "kind", kind.GroupVersionKind().Kind)
		return err
	}

	res.SetLabels(labels)

	name := res.GetName()

	err := backoff.Retry(func() error {
		var err error
		if !exists {
			cmdLog.Info("Creating object", "kind", kind, "name", name)
			annotations = setTimestampAnnotations(owner, annotations)
			if annotations != nil {
				res.SetAnnotations(annotations)
			}
			err = crClient.getClient().Create(context.TODO(), res)
		} else {
			cmdLog.Info("Updating object", "kind", kind, "name", name)
			annotations = setTimestampAnnotations(owner, annotations)
			if annotations != nil {
				res.SetAnnotations(annotations)
			}
			err = crClient.getClient().Update(context.TODO(), res)
		}
		if errors.IsAlreadyExists(err) {
			// The object was created after the caller looked it up. Retrying
			// doesn't change that; the caller decides what to do.
			return backoff.Permanent(err)
		}
		if err != nil {
			cmdLog.Error(err, "Retrying with a backoff because of an error while creating or updating object")
			return err
		}
		return nil
	}, backoff.WithMaxRetries(backoff.NewExponentialBackOff(), maxRetries))
	if err != nil {
		if !errors.IsAlreadyExists(err) {
			cmdLog.Error(err, "Failed to create an object", "kind", kind.GroupVersionKind().Kind)
		}
		return err
	}
	return nil
}

func setTimestampAnnotations(owner metav1.Object, annotations map[string]string) map[string]string {
	// If the owner is a scan, we should set the last scanned timestamp
	if scan, ok := owner.(*compv1alpha1.ComplianceScan); ok {
		if annotations == nil {
			annotations = make(map[string]string)
		}
		annotations[compv1alpha1.LastScannedTimestampAnnotation] = scan.Status.StartTimestamp.Format(time.RFC3339)
	}
	return annotations
}

func shouldSkipRemediation(
	scan *compv1alpha1.ComplianceScan,
	rem *compv1alpha1.ComplianceRemediation,
	crClient aggregatorCrClient,
) (bool, string) {
	if rem.Spec.Type == compv1alpha1.EnforcementRemediation {
		if scan.RemediationEnforcementIsOff() {
			return true, "Enforcement remediations are off"
		}

		if !scan.RemediationEnforcementTypeMatches(rem.GetEnforcementType()) {
			return true, fmt.Sprintf("Remediation is of unselected type: %s", rem.GetEnforcementType())
		}
	}

	if rem.HasAnnotation(compv1alpha1.OCPVersionDependencyAnnotation) {
		vrange := rem.GetAnnotations()[compv1alpha1.OCPVersionDependencyAnnotation]

		version, getVersErr := getOpenShiftVersion(rem, crClient)
		if getVersErr != nil {
			crClient.getRecorder().Event(scan, v1.EventTypeWarning, "SkippingRemediation", getVersErr.Error())
			return true, getVersErr.Error()
		}

		if skip, why := versionShouldBeSkipped(version, vrange, rem); skip {
			crClient.getRecorder().Event(scan, v1.EventTypeWarning, "SkippingRemediation", why)
			return true, why
		}
	}

	if rem.HasAnnotation(compv1alpha1.K8SVersionDependencyAnnotation) {
		vrange := rem.GetAnnotations()[compv1alpha1.K8SVersionDependencyAnnotation]

		version, getVersErr := getKubernetesVersion(rem, crClient)
		if getVersErr != nil {
			crClient.getRecorder().Event(scan, v1.EventTypeWarning, "SkippingRemediation", getVersErr.Error())
			return true, getVersErr.Error()
		}

		if skip, why := versionShouldBeSkipped(version, vrange, rem); skip {
			crClient.getRecorder().Event(scan, v1.EventTypeWarning, "SkippingRemediation", why)
			return true, why
		}
	}
	return false, ""
}

func versionShouldBeSkipped(
	version *semver.Version,
	vrange string,
	rem *compv1alpha1.ComplianceRemediation,
) (bool, string) {
	// The Datastream has the range encoded since it's XML
	parsedVRange := html.UnescapeString(vrange)

	expectedRange, rangeErr := semver.ParseRange(parsedVRange)
	if rangeErr != nil {
		why := fmt.Sprintf("Range in ComplianceRemediation '%s/%s' is invalid: %s",
			rem.GetNamespace(), rem.GetName(), rangeErr)
		return true, why
	}

	if !expectedRange(*version) {
		why := fmt.Sprintf("Skipping ComplianceRemediation '%s/%s'. Cluster doesn't match version range %s",
			rem.GetNamespace(), rem.GetName(), vrange)
		return true, why
	}
	return false, ""
}

func getOpenShiftVersion(
	rem *compv1alpha1.ComplianceRemediation,
	crClient aggregatorCrClient,
) (*semver.Version, error) {
	var versionStr string
	var found bool
	key := types.NamespacedName{
		Name: apiserverOperatorName,
	}
	clusterOp := &ocpcfgv1.ClusterOperator{}
	vGetErr := backoff.RetryNotify(
		func() error {
			err := crClient.getClient().Get(context.TODO(), key, clusterOp)
			// let's not keep trying if the object isn't there
			if err != nil && errors.IsNotFound(err) {
				return backoff.Permanent(err)
			}
			return err
		},
		backoff.WithMaxRetries(backoff.NewExponentialBackOff(), maxRetries),
		func(err error, in time.Duration) {
			cmdLog.Info(fmt.Sprintf("Errored while getting OCP version: %s. Retrying in %s", err, in))
		})

	if vGetErr != nil {
		return nil, fmt.Errorf(
			"Unable to get OCP Version for ComplianceRemediation '%s/%s' GET error: %w",
			rem.GetNamespace(), rem.GetName(), vGetErr)
	}

	for _, versionEntry := range clusterOp.Status.Versions {
		if versionEntry.Name == apiserverOperatorName {
			versionStr = versionEntry.Version
			found = true
		}
	}

	if !found {
		return nil, fmt.Errorf(
			"Unable to find OCP Version for ComplianceRemediation '%s/%s': Version not found",
			rem.GetNamespace(), rem.GetName())
	}

	version, versionErr := semver.Make(versionStr)
	if versionErr != nil {
		return nil, fmt.Errorf("Unable to parse version for ComplianceRemediation '%s/%s' error: %w",
			rem.GetNamespace(), rem.GetName(), versionErr)
	}

	return &version, nil
}

func getKubernetesVersion(
	rem *compv1alpha1.ComplianceRemediation,
	crClient aggregatorCrClient,
) (*semver.Version, error) {
	var versionInfo *version.Info
	getVersionErr := backoff.Retry(func() error {
		var getErr error
		versionInfo, getErr = crClient.versionGetter().ServerVersion()
		return getErr
	}, backoff.WithMaxRetries(backoff.NewExponentialBackOff(), maxRetries))

	if getVersionErr != nil || versionInfo == nil {
		return nil, fmt.Errorf(
			"Unable probe Kubernetes API Version endpoint for ComplianceRemediation '%s/%s' GET error: %w",
			rem.GetNamespace(), rem.GetName(), getVersionErr)
	}

	versionStr := versionInfo.String()
	// Remove 'v' prefix
	if len(versionStr) > 0 && versionStr[0] == 'v' {
		versionStr = versionStr[1:]
	}

	version, versionErr := semver.Make(versionStr)
	if versionErr != nil {
		return nil, fmt.Errorf("Unable to parse version for ComplianceRemediation '%s/%s' error: %w",
			rem.GetNamespace(), rem.GetName(), versionErr)
	}
	return &version, nil
}

func canCreateRemediationObject(scan *compv1alpha1.ComplianceScan, obj *unstructured.Unstructured) (bool, string) {
	// FIXME(jaosorior): Figure out a more pluggable way of adding these sorts of special cases
	if obj == nil || len(obj.Object) == 0 {
		return false, "The remediation yaml file is empty"
	}

	return true, ""
}

func getRemediationLabels(scan *compv1alpha1.ComplianceScan, obj runtime.Object) map[string]string {
	labels := make(map[string]string)
	labels[compv1alpha1.ComplianceScanLabel] = scan.Name
	labels[compv1alpha1.SuiteLabel] = scan.Labels[compv1alpha1.SuiteLabel]

	return labels
}

func getCheckResultLabels(pr *utils.ParseResult, resultLabels map[string]string, scan *compv1alpha1.ComplianceScan) map[string]string {
	labels := make(map[string]string)
	labels[compv1alpha1.ComplianceScanLabel] = scan.Name
	labels[compv1alpha1.ProfileGuidLabel] = scan.Labels[compv1alpha1.ProfileGuidLabel]
	labels[compv1alpha1.SuiteLabel] = scan.Labels[compv1alpha1.SuiteLabel]
	labels[compv1alpha1.ComplianceCheckResultStatusLabel] = string(pr.CheckResult.Status)
	labels[compv1alpha1.ComplianceCheckResultSeverityLabel] = string(pr.CheckResult.Severity)
	if len(pr.CheckResult.ValuesUsed) > 0 {
		labels[compv1alpha1.ComplianceCheckResultValueLabel] = ""
	}

	if pr.Remediations != nil {
		labels[compv1alpha1.ComplianceCheckResultHasRemediation] = ""
	}

	for k, v := range resultLabels {
		labels[k] = v
	}

	return labels
}

func getCheckResultAnnotations(cr *compv1alpha1.ComplianceCheckResult, resultAnnotations map[string]string) map[string]string {
	annotations := make(map[string]string)
	annotations[compv1alpha1.ComplianceCheckResultRuleAnnotation] = utils.IDToDNSFriendlyName(cr.ID)
	for k, v := range resultAnnotations {
		annotations[k] = v
	}

	return annotations
}

func createResults(crClient aggregatorCrClient, scan *compv1alpha1.ComplianceScan, consistentResults []*utils.ParseResultContextItem) error {
	cmdLog.Info("Will create result objects", "objects", len(consistentResults))
	if len(consistentResults) == 0 {
		cmdLog.Info("Nothing to create")
		return nil
	}

	// This feels like an appropriate seam to implementing forwarding since
	// we have a list of consistent results and remediations. Determine if
	// we're configured to forward results to an external system and
	// establish that connection here.
	//
	f := compliancescan.NewForwarder(scan)
	//
	// The NewForwarder() function is a factory that returns the
	// appropriate forwarding client based on the configuration supplied in
	// the `ScanSetting`. This should keep forwarding implementation
	// details (e.g., gRPC) decoupled from the aggregator (e.g., does the
	// aggregator need to know it's using gRPC under the hood, probably
	// not).

	// Build a cache of custom labels/annotations from Rule objects so that
	// we can propagate user-defined metadata to ComplianceCheckResults.
	ruleMetadataCache, err := utils.NewRuleMetadataCache(crClient.getClient(), scan.Namespace)
	if err != nil {
		// Non-fatal: if we can't build the cache, we just won't propagate custom metadata.
		cmdLog.Info("Warning: could not build rule metadata cache, custom labels/annotations will not be propagated", "error", err)
	}

	// Find all the existing scan results. As we iterate through the list
	// of the most recent results below, we should remove entries from the
	// list of existing results. By the end of the loop, we should have a
	// list of results that are effectively stale. For example, checks that
	// have been disabled through a tailored profile. If we don't clean
	// these up during the aggregation phase, it will look like they're
	// still valid, even though they're from an old scan.
	staleComplianceCheckResults := make(map[string]compv1alpha1.ComplianceCheckResult)
	complianceCheckResults := compv1alpha1.ComplianceCheckResultList{}
	withLabel := map[string]string{
		compv1alpha1.ComplianceScanLabel: scan.Name,
	}
	lo := runtimeclient.ListOptions{
		Namespace:     scan.Namespace,
		LabelSelector: labels.SelectorFromSet(withLabel),
	}
	err = crClient.getClient().List(context.TODO(), &complianceCheckResults, &lo)
	if err != nil {
		return fmt.Errorf("Unable to fetch existing ComplianceCheckResultList: %w", err)
	}
	for _, r := range complianceCheckResults.Items {
		// Use a map so that we can find specific
		// ComplianceCheckResults without iterating over the list for
		// every new result from the latest scan.
		staleComplianceCheckResults[r.Name] = r
	}

	for _, pr := range consistentResults {
		if pr == nil || pr.CheckResult == nil {
			cmdLog.Info("nil result or result.check, this shouldn't happen")
			continue
		}
		_, hasHiddenAnnotation := pr.CheckResult.Annotations[compv1alpha1.RuleHideTagAnnotationKey]

		if hasHiddenAnnotation {
			cmdLog.Info("Skipping result as has hidden annotation", "result", pr.CheckResult)
			continue
		}

		checkResultLabels := getCheckResultLabels(&pr.ParseResult, pr.Labels, scan)
		checkResultAnnotations := getCheckResultAnnotations(pr.CheckResult, pr.Annotations)

		// Propagate custom labels/annotations from the corresponding Rule object
		ruleDNSName := utils.IDToDNSFriendlyName(pr.CheckResult.ID)
		customLabels, customAnnotations := ruleMetadataCache.GetCustomMetadataForRule(ruleDNSName)
		checkResultLabels, checkResultAnnotations = utils.MergeCustomMetadata(checkResultLabels, customLabels, checkResultAnnotations, customAnnotations)

		crkey := getObjKey(pr.CheckResult.GetName(), pr.CheckResult.GetNamespace())
		foundCheckResult := &compv1alpha1.ComplianceCheckResult{}
		// Copy type metadata so dynamic client copies data correctly
		foundCheckResult.TypeMeta = pr.CheckResult.TypeMeta
		cmdLog.Info("Getting ComplianceCheckResult", "ComplianceCheckResult.Name", crkey.Name,
			"ComplianceCheckResult.Namespace", crkey.Namespace)
		checkResultExists, err := getObjectIfFound(crClient, crkey, foundCheckResult)
		if err != nil {
			return fmt.Errorf("cannot get checkResult %s: %w", crkey.Name, err)
		}
		if checkResultExists {
			// Copy resource version and other metadata needed for update
			foundCheckResult.ObjectMeta.DeepCopyInto(&pr.CheckResult.ObjectMeta)
		} else if !scan.Spec.ShowNotApplicable && pr.CheckResult.Status == compv1alpha1.CheckResultNotApplicable {
			// If the result is not applicable we skip creation
			// Note that updating a not-applicable result should still
			// work in order to get older deployments to keep working.
			continue
		}
		// check is owned by the scan. If another aggregator created it since
		// it was looked up, that one wrote it.
		if err := createOrUpdateOneResult(crClient, scan, checkResultLabels, checkResultAnnotations, checkResultExists, pr.CheckResult); err != nil && !errors.IsAlreadyExists(err) {
			return fmt.Errorf("cannot create or update checkResult %s: %v", pr.CheckResult.Name, err)
		}

		// Remove the ComplianceCheckResult from the list of stale
		// results so we don't delete it later.
		_, ok := staleComplianceCheckResults[foundCheckResult.Name]
		if ok {
			delete(staleComplianceCheckResults, foundCheckResult.Name)
		}

		// Handle forwarding.
		f.SendComplianceCheckResult(pr.CheckResult)

		if pr.RemediationError != "" {
			why := fmt.Sprintf("The remediation for %s was not created: %s", pr.CheckResult.Name, pr.RemediationError)
			cmdLog.Info(why, "ComplianceCheckResult.Name", pr.CheckResult.Name)
			crClient.getRecorder().Event(scan, v1.EventTypeWarning, "CannotRemediate", why)
		}

		if pr.Remediations == nil ||
			(pr.CheckResult.Status != compv1alpha1.CheckResultFail &&
				pr.CheckResult.Status != compv1alpha1.CheckResultInfo &&
				pr.CheckResult.Status != compv1alpha1.CheckResultPass && /* even passing remediations might need to be updated */
				pr.CheckResult.Status != compv1alpha1.CheckResultInconsistent) {
			continue
		}
		for _, r := range pr.Remediations {
			// Handle forwarding.
			f.SendComplianceRemediation(r)
		}

		for idx := range pr.Remediations {
			rem := pr.Remediations[idx]
			if remErr := handleRemediation(crClient, rem, pr.CheckResult, scan); remErr != nil {
				return remErr
			}
		}
	}

	// If there are any ComplianceCheckResults left in
	// staleComplianceCheckResults, they were from previous scans and we
	// should delete them. Otherwise, we give users the impression changes
	// they've made to their scans, profiles, or settings haven't taken
	// effect.
	for _, result := range staleComplianceCheckResults {
		err := crClient.getClient().Delete(context.TODO(), &result)
		if err != nil {
			return fmt.Errorf("Unable to delete stale ComplianceCheckResult %s: %w", result.Name, err)
		}
	}

	return nil
}

func handleRemediation(crClient aggregatorCrClient, rem *compv1alpha1.ComplianceRemediation, cr *compv1alpha1.ComplianceCheckResult, scan *compv1alpha1.ComplianceScan) error {
	crkey := getObjKey(cr.GetName(), cr.GetNamespace())
	remTargetObj := rem.Spec.Current.Object
	// Skipping is harmless
	if skip, why := shouldSkipRemediation(scan, rem, crClient); skip {
		cmdLog.Info(why, "Remediation", crkey.Name)
		return nil
	}

	// this is a validation and should warn the user
	if canCreate, why := canCreateRemediationObject(scan, remTargetObj); !canCreate {
		cmdLog.Info(why, "Remediation", crkey.Name)
		crClient.getRecorder().Event(scan, v1.EventTypeWarning, "CannotRemediate", why+" Remediation:"+crkey.Name)
		return nil
	}

	generated := rem.DeepCopy()
	err := createOrUpdateRemediation(crClient, rem, cr, scan)
	if errors.IsAlreadyExists(err) {
		// The remediation was created after it was looked up, so this call
		// wrote neither its spec nor its status. Handle it as the existing
		// remediation it is.
		cmdLog.Info("The remediation was created after it was looked up, updating it instead",
			"ComplianceRemediation.Name", rem.Name)
		err = createOrUpdateRemediation(crClient, generated, cr, scan)
	}
	return err
}

// createOrUpdateRemediation creates the remediation that the scan generated, or
// updates the existing one, and records its state and payload digests. If the
// remediation is created after it was looked up, it returns the AlreadyExists
// error and writes nothing.
func createOrUpdateRemediation(crClient aggregatorCrClient, rem *compv1alpha1.ComplianceRemediation, cr *compv1alpha1.ComplianceCheckResult, scan *compv1alpha1.ComplianceScan) error {
	crkey := getObjKey(cr.GetName(), cr.GetNamespace())
	remLabels := getRemediationLabels(scan, rem.Spec.Current.Object)

	// The state even if set in the object would have been overwritten by the call to
	// spec update, so we keep the state separately in a variable
	stateUpdate := compv1alpha1.RemediationPending
	outdatedDigest := ""

	remkey := getObjKey(rem.GetName(), rem.GetNamespace())
	foundRemediation := &compv1alpha1.ComplianceRemediation{}
	// Copy type metadata so dynamic client copies data correctly
	foundRemediation.TypeMeta = rem.TypeMeta
	cmdLog.Info("Getting ComplianceRemediation", "ComplianceRemediation.Name", crkey.Name,
		"ComplianceRemediation.Namespace", crkey.Namespace)
	remExists, err := getObjectIfFound(crClient, remkey, foundRemediation)
	if err != nil {
		return fmt.Errorf("cannot get remediation %s: %w", rem.Name, err)
	}
	if remExists {
		// If the remediation is already applied and the status of the check is compliant, only update
		// the remediation if the payload differs. Let's not create remediations for checks that are passing
		// needlessly and let's not trigger the remediation controller needlessly
		if foundRemediation.Status.ApplicationState == compv1alpha1.RemediationApplied ||
			foundRemediation.Status.ApplicationState == compv1alpha1.RemediationOutdated {
			if !foundRemediation.RemediationPayloadDiffers(rem) {
				cmdLog.Info("Not updating passing remediation that was the same between runs", "ComplianceRemediation.Name", foundRemediation.Name)
				// The labels say which scan (and so which pool) the remediation
				// is applied for, and the digest covers the scan. Put them back
				// if someone changed them, so the remediation does not stay
				// refused until the next time its payload changes.
				if err := restoreRemediationLabels(crClient, foundRemediation, remLabels); err != nil {
					return err
				}
				return syncRemediationDigests(crClient, foundRemediation, scan.Name)
			}

			// Applied remediation that differs must be updated, let's set the appropriate state
			stateUpdate = compv1alpha1.RemediationOutdated
			// The outdated digest is carried over from the status, never
			// computed from the stored spec, so a payload edited by a user
			// can't be promoted into a trusted outdated payload.
			if foundRemediation.Status.ApplicationState == compv1alpha1.RemediationApplied {
				// For applied remediations, the old state must be kept in the outdated field
				// so that the admin can switch to the current state at their own pace
				foundRemediation.Spec.Current.DeepCopyInto(&rem.Spec.Outdated)
				outdatedDigest = foundRemediation.Status.CurrentPayloadDigest
			} else {
				// For remediations that were already outdated, keep the outdated data there
				foundRemediation.Spec.Outdated.DeepCopyInto(&rem.Spec.Outdated)
				outdatedDigest = foundRemediation.Status.OutdatedPayloadDigest
			}
			// The application state must be preserved or else we'd un-apply the remediation
			// once it's updated
			rem.Spec.Apply = foundRemediation.Spec.Apply
			// Also label the outdated remediations so that the admin can find them
			remLabels[compv1alpha1.OutdatedRemediationLabel] = ""
		} else if foundRemediation.Status.ApplicationState == compv1alpha1.RemediationError &&
			foundRemediation.Spec.Apply &&
			goerrors.Is(foundRemediation.VerifyPayloadIntegrity(), compv1alpha1.ErrPayloadDigestMismatch) {
			// The controller refused to act on this approved remediation because
			// its payload or scan label changed after the operator recorded the
			// digests, and said to rerun the scan. Keep the approval if this scan
			// generates the payload that was approved; otherwise rerunning the
			// scan would unapply the remediation.
			generatedDigest, err := rem.Spec.Current.Digest(scan.Name)
			if err != nil {
				return fmt.Errorf("cannot compute digest for remediation %s: %w", rem.Name, err)
			}
			if generatedDigest == foundRemediation.Status.CurrentPayloadDigest {
				rem.Spec.Apply = true
				// If the outdated payload is intact, it is still the one to apply.
				// If it was changed, it can't be restored, and the current payload
				// is applied instead.
				recorded := foundRemediation.Status.OutdatedPayloadDigest
				if d, err := foundRemediation.Spec.Outdated.Digest(scan.Name); err == nil && recorded != "" && d == recorded {
					foundRemediation.Spec.Outdated.DeepCopyInto(&rem.Spec.Outdated)
					outdatedDigest = recorded
					stateUpdate = compv1alpha1.RemediationOutdated
					remLabels[compv1alpha1.OutdatedRemediationLabel] = ""
				}
			} else if applied, digest := appliedPayloadOfRefused(foundRemediation, scan.Name); applied != nil {
				// This scan generates another payload than the one that was
				// approved, and the remediation still holds, unchanged, the
				// payload it has applied. Keep that one as the outdated
				// payload, as for an applied remediation above: the approval
				// stays with the payload it was given for, and the admin
				// decides when to move to the generated one. Otherwise the
				// remediation would be unapplied here as well.
				rem.Spec.Apply = true
				applied.DeepCopyInto(&rem.Spec.Outdated)
				outdatedDigest = digest
				stateUpdate = compv1alpha1.RemediationOutdated
				remLabels[compv1alpha1.OutdatedRemediationLabel] = ""
			}
		} else if foundRemediation.Spec.Apply &&
			foundRemediation.Status.CurrentPayloadDigest == "" &&
			foundRemediation.Spec.Outdated.Object == nil &&
			!foundRemediation.RemediationPayloadDiffers(rem) {
			// An older operator created this remediation, so no digest was
			// recorded for it, and it was approved since. The controller
			// waits for this scan to record the digest and said to rerun the
			// scan. Keep the approval: the scan generates the payload that
			// was approved.
			rem.Spec.Apply = true
		}

		// Copy resource version and other metadata needed for update
		foundRemediation.ObjectMeta.DeepCopyInto(&rem.ObjectMeta)
	} else if cr.Status == compv1alpha1.CheckResultPass {
		// If the remediation was not created earlier (e.g. the check was always passing), don't bother
		// creating it now
		return nil
	}

	// remediation is owned by the check
	if err := createOrUpdateOneResult(crClient, cr, remLabels, nil, remExists, rem); err != nil {
		return fmt.Errorf("cannot create or update remediation %s: %w", rem.Name, err)
	}

	// rem now holds the payload as stored by the API server, so its digest is
	// stable when the controller recomputes it from the stored object. This
	// call wrote it, so the state and digests below describe it.
	currentDigest, err := rem.Spec.Current.Digest(scan.Name)
	if err != nil {
		return fmt.Errorf("cannot compute digest for remediation %s: %w", rem.Name, err)
	}

	// Always record the digests. Before this change new remediations got
	// their initial status from the remediation controller instead.
	return updateRemediationStatus(crClient, rem, stateUpdate, currentDigest, outdatedDigest)
}

// appliedPayloadOfRefused returns the payload that a remediation the controller
// refused has applied, together with its digest, if the remediation still holds
// that payload as the operator wrote it. It returns nil if a recorded digest
// does not vouch for it, so a payload that was edited is never kept.
func appliedPayloadOfRefused(found *compv1alpha1.ComplianceRemediation, scanName string) (*compv1alpha1.ComplianceRemediationPayload, string) {
	if found.Spec.Outdated.Object != nil {
		// A remediation with an outdated payload applies that one.
		digest, err := found.Spec.Outdated.Digest(scanName)
		if err != nil || digest == "" {
			return nil, ""
		}
		if digest == found.Status.OutdatedPayloadDigest {
			return &found.Spec.Outdated, digest
		}
		// handleRemediation moves an applied payload to spec.outdated in one
		// call and records the digests in a second one. If it was stopped in
		// between, the outdated payload has no digest of its own yet, and it
		// is the payload the current digest was recorded for.
		if found.Status.OutdatedPayloadDigest == "" && digest == found.Status.CurrentPayloadDigest {
			return &found.Spec.Outdated, digest
		}
		return nil, ""
	}
	// Otherwise it applies its current payload, which is unchanged if the
	// controller refused the remediation because of its scan label.
	digest, err := found.Spec.Current.Digest(scanName)
	if err != nil || digest == "" || digest != found.Status.CurrentPayloadDigest {
		return nil, ""
	}
	return &found.Spec.Current, digest
}

// syncRemediationDigests brings the digests in the status of a remediation whose
// payload did not change in line with its spec, without changing its application state:
//   - A missing current digest is backfilled, for remediations created before
//     digests existed. This is safe because the stored payload was just shown to
//     equal the one this scan generated.
//   - The outdated digest is cleared once there is no outdated payload. Otherwise
//     it would keep vouching for a payload that was removed, and the
//     controller would apply that superseded payload again if it were put back.
//   - A missing outdated digest is backfilled if the outdated payload equals the
//     current one, so it too is the payload this scan generated. Older
//     operators left such copies: they marked a remediation outdated on every
//     scan when the API server had dropped a field (for example a
//     creationTimestamp of null) from its stored payload.
func syncRemediationDigests(crClient aggregatorCrClient, found *compv1alpha1.ComplianceRemediation, scanName string) error {
	stored, err := found.Spec.Current.Digest(scanName)
	if err != nil {
		return fmt.Errorf("cannot compute digest for remediation %s: %w", found.Name, err)
	}
	current := found.Status.CurrentPayloadDigest
	if current == "" {
		cmdLog.Info("Backfilling remediation payload digest", "ComplianceRemediation.Name", found.Name)
		current = stored
	}
	outdated := found.Status.OutdatedPayloadDigest
	if found.Spec.Outdated.Object == nil && outdated != "" {
		cmdLog.Info("Clearing the digest of the removed outdated payload", "ComplianceRemediation.Name", found.Name)
		outdated = ""
	} else if found.Spec.Outdated.Object != nil && outdated == "" {
		digest, err := found.Spec.Outdated.Digest(scanName)
		if err != nil {
			return fmt.Errorf("cannot compute digest for remediation %s: %w", found.Name, err)
		}
		if digest == stored {
			cmdLog.Info("Backfilling the digest of an outdated payload equal to the current one", "ComplianceRemediation.Name", found.Name)
			outdated = digest
		}
	}
	if current == found.Status.CurrentPayloadDigest && outdated == found.Status.OutdatedPayloadDigest {
		return nil
	}
	return updateRemediationStatus(crClient, found, found.Status.ApplicationState, current, outdated)
}

// restoreRemediationLabels sets the labels the operator generated for the
// remediation (scan and suite) back on the stored object if they differ.
func restoreRemediationLabels(crClient aggregatorCrClient, found *compv1alpha1.ComplianceRemediation, want map[string]string) error {
	differs := false
	for k, v := range want {
		if found.Labels[k] != v {
			differs = true
			break
		}
	}
	if !differs {
		return nil
	}
	remkey := getObjKey(found.GetName(), found.GetNamespace())
	cmdLog.Info("Restoring remediation labels", "ComplianceRemediation.Name", remkey.Name)
	return backoff.Retry(func() error {
		current := &compv1alpha1.ComplianceRemediation{}
		if err := crClient.getClient().Get(context.TODO(), remkey, current); err != nil {
			return fmt.Errorf("cannot restore remediation labels %s: %v", remkey.Name, err)
		}
		if current.Labels == nil {
			current.Labels = map[string]string{}
		}
		for k, v := range want {
			current.Labels[k] = v
		}
		if err := crClient.getClient().Update(context.TODO(), current); err != nil {
			return fmt.Errorf("cannot restore remediation labels %s: %v", remkey.Name, err)
		}
		return nil
	}, backoff.WithMaxRetries(backoff.NewExponentialBackOff(), maxRetries))
}

func updateRemediationStatus(crClient aggregatorCrClient, parsedRemediation *compv1alpha1.ComplianceRemediation, state compv1alpha1.RemediationApplicationState, currentDigest, outdatedDigest string) error {
	remkey := getObjKey(parsedRemediation.GetName(), parsedRemediation.GetNamespace())
	foundRemediation := &compv1alpha1.ComplianceRemediation{}
	// Copy type metadata so dynamic client copies data correctly
	cmdLog.Info("Updating remediation status", "ComplianceRemediation.Name", remkey.Name,
		"ComplianceRemediation.Namespace", remkey.Namespace)

	return backoff.Retry(func() error {
		if err := crClient.getClient().Get(context.TODO(), remkey, foundRemediation); err != nil {
			return fmt.Errorf("cannot update remediation status %s: %v", parsedRemediation.Name, err)

		}
		foundRemediation.Status.ErrorMessage = ""
		foundRemediation.Status.ApplicationState = state
		foundRemediation.Status.CurrentPayloadDigest = currentDigest
		foundRemediation.Status.OutdatedPayloadDigest = outdatedDigest
		err := crClient.getClient().Status().Update(context.TODO(), foundRemediation)
		if err != nil {
			return fmt.Errorf("cannot update remediation status %s: %v", parsedRemediation.Name, err)
		}
		return nil
	}, backoff.WithMaxRetries(backoff.NewExponentialBackOff(), maxRetries))
}

func getObjKey(name, ns string) types.NamespacedName {
	return types.NamespacedName{Name: name, Namespace: ns}
}

// Returns whether or not an object exists, and updates the data in the obj.
// Errors other than NotFound are retried, and returned if they persist: the
// object may exist, so the caller must not handle it as a new one.
func getObjectIfFound(crClient aggregatorCrClient, key types.NamespacedName, obj runtimeclient.Object) (bool, error) {
	var found bool
	err := backoff.Retry(func() error {
		err := crClient.getClient().Get(context.TODO(), key, obj)
		if errors.IsNotFound(err) {
			return nil
		} else if err != nil {
			cmdLog.Error(err, "Retrying with a backoff because of an error while getting object")
			return err
		}
		found = true
		return nil
	}, backoff.WithMaxRetries(backoff.NewExponentialBackOff(), maxRetries))

	if err != nil {
		cmdLog.Error(err, "Couldn't get object", "Name", key.Name, "Namespace", key.Namespace)
		return false, err
	}
	return found, nil
}

func aggregator(cmd *cobra.Command, args []string) {
	aggregatorConf := parseAggregatorConfig(cmd)

	cfg, err := config.GetConfig()
	if err != nil {
		cmdLog.Error(err, "")
		os.Exit(1)
	}

	crclient, err := createAggregatorCrClient(cfg)
	if err != nil {
		cmdLog.Error(err, "Cannot create kube client for compliance-operator types")
		os.Exit(1)
	}

	err = crclient.useEventRecorder("aggregator", cfg)
	if err != nil {
		cmdLog.Error(err, "Cannot create event recorder")
		os.Exit(1)
	}

	var scan = &compv1alpha1.ComplianceScan{}
	err = crclient.getClient().Get(context.TODO(), types.NamespacedName{
		Namespace: aggregatorConf.Namespace,
		Name:      aggregatorConf.ScanName,
	}, scan)
	if err != nil {
		cmdLog.Error(err, "Cannot retrieve the scan instance",
			"ComplianceScan.Name", aggregatorConf.ScanName,
			"ComplianceScan.Namespace", aggregatorConf.Namespace,
		)
		os.Exit(1)
	}

	// Find all the configmaps for a scan
	resultsNamespace := aggregatorConf.Namespace
	if aggregatorConf.AllNamespacesResults {
		resultsNamespace = ""
	}
	configMaps, err := getScanConfigMaps(crclient, aggregatorConf.ScanName, resultsNamespace, common.GetComplianceOperatorNamespace())
	if err != nil {
		cmdLog.Error(err, "getScanConfigMaps failed")
		os.Exit(1)
	}

	contentFile, err := readContent(aggregatorConf.Content)
	if err != nil {
		cmdLog.Error(err, "Cannot read the content")
		os.Exit(1)
	}
	// #nosec
	defer contentFile.Close()
	bufContentFile := bufio.NewReader(contentFile)
	contentDom, err := utils.ParseContent(bufContentFile)
	if err != nil {
		cmdLog.Error(err, "Cannot parse the content")
		os.Exit(1)
	}

	prCtx := utils.NewParseResultContext()

	// For each configmap, create a list of remediations
	for i := range configMaps {
		cm := &configMaps[i]
		cmdLog.Info("processing ConfigMap", "ConfigMap.Name", cm.Name)

		cmParsedResults, source, err := parseResultRemediations(crclient.getClient(), crclient.getScheme(), aggregatorConf.ScanName, aggregatorConf.Namespace, contentDom, cm)
		if err != nil {
			cmdLog.Error(err, "Cannot parse ConfigMap into remediations", "ConfigMap.Name", cm.Name)
		} else if cmParsedResults == nil {
			cmdLog.Info("Either no parsed results found in result or result already processed")
			continue
		}
		cmdLog.Info("ConfigMap contained parsed results", "ConfigMap.Name", cm.Name, "results", len(cmParsedResults))

		prCtx.AddResults(source, cmParsedResults)
		// If the CM was processed, annotate it with the result
		annotateCMWithScanResult(&configMaps[i], cmParsedResults)
	}

	// Once we gathered all results, try to reconcile those that are inconsistent
	consistentParsedResults := prCtx.GetConsistentResults()

	// At this point either scanRemediations is nil or contains a list
	// of remediations for this scan
	// Create the remediations
	cmdLog.Info("Creating result objects")
	if err := createResults(crclient, scan, consistentParsedResults); err != nil {
		cmdLog.Error(err, "Could not create remediation objects")
		os.Exit(1)
	}

	// Annotate configMaps, so we don't need to re-parse them
	cmdLog.Info("Annotating ConfigMaps")
	for idx := range configMaps {
		err = markConfigMapAsProcessed(crclient, &configMaps[idx])
		if err != nil {
			cmdLog.Error(err, "Cannot annotate the ConfigMap")
			os.Exit(1)
		}
	}
}
