package compliancescan

import (
	"context"
	"os"
	"reflect"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
)

const (
	// configMap that contains the default script
	OpenScapScriptConfigMapName = "openscap-container-entrypoint"
	// This is how the script would be mounted
	OpenScapScriptPath = "/scripts/openscap-container-entrypoint"

	// configMap that contains the runtime kubeletconfig
	KubeletConfigMapName = "openscap-kubeletconfig"
	// This is how the kubeletconfig configMap is mounted (read-only source for the copy)
	KubeletConfigMapPath = "/kubeletconfig"

	// Runtime SSH configuration constants
	RuntimeConfigVolumeName       = "runtime-config"
	RuntimeConfigFolder           = "/host/tmp/runtime"
	RuntimeSSHConfigPath          = "/host/tmp/runtime/sshd_effective_config"
	RuntimeSSHConfigInitContainer = "runtime-sshd-config-helper"
	// RuntimeKubeletConfigPath is where the runtime kubeletconfig is published for
	// the scanner, inside the shared runtime-config emptyDir (mirrors the runtime
	// SSH config approach). This avoids creating a host symlink under the
	// read-only /var/run, which is non-idempotent and fails on re-scans.
	RuntimeKubeletConfigPath = "/host/tmp/runtime/openscap-kubeletconfig"

	// a configMap with env vars for the script
	OpenScapEnvConfigMapName = "openscap-env-map"
	// A configMap same as above but minus hostroot
	OpenScapPlatformEnvConfigMapName = "openscap-env-map-platform"

	// environment variables the default script consumes
	OpenScapHostRootEnvName     = "HOSTROOT"
	OpenScapProfileEnvName      = "PROFILE"
	OpenScapContentEnvName      = "CONTENT"
	OpenScapReportDirEnvName    = "REPORT_DIR"
	OpenScapRuleEnvName         = "RULE"
	OpenScapVerbosityeEnvName   = "VERBOSITY"
	OpenScapTailoringDirEnvName = "TAILORING_DIR"
	HTTPSProxyEnvName           = "HTTPS_PROXY"
	DisconnectedInstallEnvName  = "DISCONNECTED"

	ResultServerPort = int32(8443)

	// WorkloadLabel identifies which operand workload a pod belongs to. Its
	// value is one of the Workload* constants below. NetworkPolicies select
	// operands by this label, so the values must stay in sync with the pod
	// templates that set them.
	WorkloadLabel        = "workload"
	WorkloadResultServer = "resultserver"
	WorkloadScanner      = "scanner"
	WorkloadAggregator   = "aggregator"

	// Tailoring constants
	OpenScapTailoringDir = "/tailoring"

	PlatformScanName                  = "api-checks"
	PlatformScanResourceCollectorName = "api-resource-collector"
	// This coincides with the default ocp_data_root var in CaC.
	PlatformScanDataRoot = "/kubernetes-api-resources"
)

var defaultOpenScapScriptContents = `#!/bin/bash

ARF_REPORT=/tmp/report-arf.xml

if [ -z "$PROFILE" ]; then
    echo "profile not set"
    exit 1
fi

if [ -z "$CONTENT" ]; then
    echo "content not set"
    exit 1
fi

if [ -z "$REPORT_DIR" ]; then
    echo "report_dir not set"
    exit 1
fi

if [ -f "$REPORT_DIR/exit_code" ]; then
	echo "$REPORT_DIR/exit_code file found. Scan had already been run before."
	exit 0
fi

if [ -z "$HOSTROOT" ]; then
	echo "HOSTROOT not set, using normal oscap"
	cmd=(
		oscap xccdf eval \
	)
else
	export OSCAP_PROBE_ROOT="$HOSTROOT"
	cmd=(
		oscap xccdf eval \
	)
fi

if [ ! -z "$VERBOSITY" ]; then
    cmd+=(--verbose "$VERBOSITY")
fi

if [ ! -z "$TAILORING_DIR" ]; then
	cmd+=(--tailoring-file "$TAILORING_DIR/tailoring.xml")
fi

if [ ! -z "$HTTPS_PROXY" ]; then
	export http_proxy="$HTTPS_PROXY"
fi

if [ -z "$DISCONNECTED" ]; then
	cmd+=(--fetch-remote-resources)
fi

cmd+=(
    --profile "$PROFILE" \
    --results-arf "$ARF_REPORT"
)

if [ ! -z "$RULE" ]; then
    cmd+=(--rule "$RULE")
fi

cmd+=("$CONTENT")

# The whole purpose of the shell entrypoint is to semi-atomically
# move the results file when the command is done so the log collector
# picks up the whole thing and not a partial file
echo "Running oscap-chroot $(cat /app/scap_version) as ${cmd[@]}"
"${cmd[@]}" &> $REPORT_DIR/cmd_output 
rv=$?
echo "The scanner returned $rv"
cat $REPORT_DIR/cmd_output 

# Split the ARF so that we can only process the results
SPLIT_DIR=/tmp/split
# The XCCDF result file has a well-known name report.xml under the
# split directory
XCCDF_PATH=$SPLIT_DIR/report.xml

# The rds-split command splits the ARF into the DS part and the
# XCCDF result. At the moment we need to use the --skip-valid option
# because at the moment oscap-chroot uses chroot://host as the hostname
# and that makes the rds-split command puke.
oscap ds rds-split --skip-valid $ARF_REPORT $SPLIT_DIR
split_rv=$?
echo "The rds-split operation returned $split_rv"

# Put both the XCCDF result and the full ARF result into the report
# directory.
if [ -f "$XCCDF_PATH" ]; then
	if [ ! -z "$OVERRIDE_TARGET" ]; then
		sed -i "s/\(<target>\)[^<>]*\(<\/target\)/\1$OVERRIDE_TARGET\2/" "$XCCDF_PATH"
	fi

	mv $XCCDF_PATH $REPORT_DIR
fi

if [ -f "$ARF_REPORT" ]; then
	if [ ! -z "$OVERRIDE_TARGET" ]; then
		sed -i "s/\(<target>\)[^<>]*\(<\/target\)/\1$OVERRIDE_TARGET\2/" "$ARF_REPORT"
	fi

	mv $ARF_REPORT $REPORT_DIR
fi
echo "$rv" > $REPORT_DIR/exit_code

# Return success
exit 0
`

// createConfigMaps creates the script and environment ConfigMaps of the scan
// pods, or brings them in line with the scan. They are named after the scan,
// so they may have been created for the scan of the same name in another
// namespace, with its profile, rule and settings.
func createConfigMaps(r *ReconcileComplianceScan, scriptCmName, envCmName, platformEnvCmName string, scan *compv1alpha1.ComplianceScan) error {
	for _, want := range []*corev1.ConfigMap{
		defaultOpenScapScriptCm(scriptCmName, scan),
		defaultOpenScapEnvCm(envCmName, scan),
		platformOpenScapEnvCm(platformEnvCmName, scan),
	} {
		if err := createOrUpdateScanConfigMap(r, want); err != nil {
			return err
		}
	}
	return nil
}

func createOrUpdateScanConfigMap(r *ReconcileComplianceScan, want *corev1.ConfigMap) error {
	found := &corev1.ConfigMap{}
	if err := r.Client.Get(context.TODO(), types.NamespacedName{Name: want.Name, Namespace: want.Namespace}, found); err != nil {
		if !errors.IsNotFound(err) {
			return err
		}
		return r.Client.Create(context.TODO(), want)
	}
	if reflect.DeepEqual(found.Data, want.Data) && labelsInclude(found.Labels, want.Labels) {
		return nil
	}
	updated := found.DeepCopy()
	updated.Data = want.Data
	if updated.Labels == nil {
		updated.Labels = map[string]string{}
	}
	for k, v := range want.Labels {
		updated.Labels[k] = v
	}
	return r.Client.Update(context.TODO(), updated)
}

// labelsInclude returns whether labels has all the labels in want.
func labelsInclude(labels, want map[string]string) bool {
	for k, v := range want {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

func defaultOpenScapScriptCm(name string, scan *compv1alpha1.ComplianceScan) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: common.GetComplianceOperatorNamespace(),
			Labels: map[string]string{
				compv1alpha1.ComplianceScanLabel:          scan.Name,
				compv1alpha1.ComplianceScanNamespaceLabel: scan.Namespace,
				compv1alpha1.ScriptLabel:                  "",
			},
		},
		Data: map[string]string{
			OpenScapScriptConfigMapName: defaultOpenScapScriptContents,
		},
	}
}

func commonOpenScapEnvCm(name string, scan *compv1alpha1.ComplianceScan) *corev1.ConfigMap {
	content := absContentPath(scan.Spec.Content)

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: common.GetComplianceOperatorNamespace(),
			Labels: map[string]string{
				compv1alpha1.ComplianceScanLabel:          scan.Name,
				compv1alpha1.ComplianceScanNamespaceLabel: scan.Namespace,
				compv1alpha1.ScriptLabel:                  "",
			},
		},
		Data: map[string]string{
			OpenScapProfileEnvName:   scan.Spec.Profile,
			OpenScapContentEnvName:   content,
			OpenScapReportDirEnvName: "/reports",
		},
	}

	if scan.Spec.Rule != "" {
		cm.Data[OpenScapRuleEnvName] = scan.Spec.Rule
	}

	cm.Data[OpenScapVerbosityeEnvName] = getLogLevel(scan)

	// the env var takes precedence
	if debugEnvVar := getOscapDebugLevel(); debugEnvVar != "" {
		cm.Data[OpenScapVerbosityeEnvName] = debugEnvVar
	}

	if scan.Spec.TailoringConfigMap != nil {
		cm.Data[OpenScapTailoringDirEnvName] = OpenScapTailoringDir
	}

	proxy := getHttpsProxy(scan)
	if proxy != "" {
		cm.Data[HTTPSProxyEnvName] = proxy
	}

	if scan.Spec.NoExternalResources {
		cm.Data[DisconnectedInstallEnvName] = "true"
	}

	return cm
}

func getOscapDebugLevel() string {
	switch envVar := os.Getenv("OSCAP_DEBUG_LEVEL"); envVar {
	case "DEVEL", "INFO", "WARNING", "ERROR":
		return envVar
	}

	return ""
}

func getLogLevel(scan *compv1alpha1.ComplianceScan) string {
	envVar, ok := os.LookupEnv("OSCAP_DEBUG_LEVEL")
	if ok {
		switch envVar {
		case "DEVEL", "INFO", "WARNING", "ERROR":
			return envVar
		default:
			// invalid value, assume warning which is the default in openscap
			return "WARNING"
		}
	}

	if scan.Spec.Debug {
		return "INFO"
	}

	return "WARNING"
}

func getHttpsProxy(scan *compv1alpha1.ComplianceScan) string {
	if scan.Spec.HTTPSProxy != "" {
		return scan.Spec.HTTPSProxy
	}

	return os.Getenv("HTTPS_PROXY")
}

func defaultOpenScapEnvCm(name string, scan *compv1alpha1.ComplianceScan) *corev1.ConfigMap {
	cm := commonOpenScapEnvCm(name, scan)
	cm.Data[OpenScapHostRootEnvName] = "/host"
	return cm
}

// Same as above but without hostroot.
func platformOpenScapEnvCm(name string, scan *compv1alpha1.ComplianceScan) *corev1.ConfigMap {
	return commonOpenScapEnvCm(name, scan)
}

func scriptCmForScan(scan *compv1alpha1.ComplianceScan) string {
	return utils.DNSLengthName("scap-entrypoint-", "%s-%s", scan.Name, OpenScapScriptConfigMapName)
}

func envCmForScan(scan *compv1alpha1.ComplianceScan) string {
	return utils.DNSLengthName("scap-env-", "%s-%s", scan.Name, OpenScapEnvConfigMapName)
}

func envCmForPlatformScan(scan *compv1alpha1.ComplianceScan) string {
	return utils.DNSLengthName("scap-env-", "%s-%s", scan.Name, OpenScapPlatformEnvConfigMapName)
}
