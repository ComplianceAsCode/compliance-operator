package manager

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"os"
	"reflect"
	goruntime "runtime"
	"strings"

	"github.com/go-logr/logr"
	configv1 "github.com/openshift/api/config/v1"
	tlspkg "github.com/openshift/controller-runtime-common/pkg/tls"
	log "github.com/sirupsen/logrus"
	"go.uber.org/zap/zapcore"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/healthz"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis"
	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	ctrlMetrics "github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
	"github.com/ComplianceAsCode/compliance-operator/pkg/xccdf"
	"github.com/ComplianceAsCode/compliance-operator/version"
	ocpapi "github.com/openshift/api"
	mcfgapi "github.com/openshift/api/machineconfiguration"
	libgocrypto "github.com/openshift/library-go/pkg/crypto"
	monitoring "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	monclientv1 "github.com/prometheus-operator/prometheus-operator/pkg/client/versioned/typed/monitoring/v1"
	"github.com/spf13/cobra"
	corev1 "k8s.io/api/core/v1"
	v1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	kerr "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes"
	_ "k8s.io/client-go/plugin/pkg/client/auth"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/record"
	clusterv1alpha1 "open-cluster-management.io/api/cluster/v1alpha1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/config"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
)

var OperatorCmd = &cobra.Command{
	Use:   "operator",
	Short: "The compliance-operator command",
	Long:  `An operator that issues compliance checks and their lifecycle.`,
	Run:   RunOperator,
}

var (
	operatorScheme = runtime.NewScheme()
)

func init() {
	defineOperatorFlags(OperatorCmd)
	utilruntime.Must(clientgoscheme.AddToScheme(operatorScheme))

	utilruntime.Must(compv1alpha1.SchemeBuilder.AddToScheme(operatorScheme))
	utilruntime.Must(configv1.Install(operatorScheme))
	//+kubebuilder:scaffold:scheme
}

type PlatformType string

const (
	PlatformOpenShift        PlatformType = "OpenShift"
	PlatformEKS              PlatformType = "EKS"
	PlatformROSA             PlatformType = "ROSA"
	PlatformGeneric          PlatformType = "Generic"
	PlatformHyperShift       PlatformType = "HyperShift"
	PlatformOpenShiftOnPower PlatformType = "OpenShiftOnPower"
	PlatformOpenShiftOnZ     PlatformType = "OpenShiftOnZ"
	PlatformUnknown          PlatformType = "Unknown"
)

// Change below variables to serve metrics on different host or port.
var (
	setupLog                   = logf.Log.WithName("setup")
	metricsAddr                string
	enableLeaderElection       bool
	probeAddr                  string
	metricsHost                      = "0.0.0.0"
	metricsServiceName               = "metrics"
	metricsPort                int32 = 8383
	defaultProductsPerPlatform       = map[PlatformType][]string{
		PlatformOpenShift: {
			"rhcos4",
			"ocp4",
		},
		PlatformOpenShiftOnPower: {
			"rhcos4",
			"ocp4",
		},
		PlatformOpenShiftOnZ: {"ocp4"},
		PlatformEKS: {
			"eks",
		},
		PlatformHyperShift: {
			"rhcos4",
			"ocp4",
		},
		PlatformROSA: {
			"rhcos4",
			"ocp4",
		},
	}

	defaultRolesPerPlatform = map[PlatformType][]string{
		PlatformOpenShift: {
			"master",
			"worker",
		},
		PlatformOpenShiftOnPower: {
			"master",
			"worker",
		},
		PlatformOpenShiftOnZ: {
			"master",
			"worker",
		},
		PlatformGeneric: {
			compv1alpha1.AllRoles,
		},
		PlatformHyperShift: {
			"worker",
		},
		PlatformROSA: {
			"worker",
		},
	}

	defaultAutoRemediationPerPlatform = map[PlatformType]bool{
		PlatformOpenShift:        true,
		PlatformOpenShiftOnPower: true,
		PlatformOpenShiftOnZ:     true,
		PlatformEKS:              false,
		PlatformGeneric:          false,
		PlatformHyperShift:       true,
		PlatformROSA:             false,
	}
	serviceMonitorBearerTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	serviceMonitorTLSCAFile       = "/etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt"
	alertName                     = "compliance"
)

const (
	defaultScanSettingsName          = "default"
	defaultAutoApplyScanSettingsName = "default-auto-apply"
	// Run scan every day at 1am
	defaultScanSettingsSchedule = "0 1 * * *"
)

func defineOperatorFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("skip-metrics", false,
		"Skips adding metrics.")
	cmd.Flags().String("platform", "OpenShift",
		"Specifies the Platform the Compliance Operator is running on. "+
			"This will affect the defaults created.")
	flag.StringVar(&metricsAddr, "metrics-bind-address", fmt.Sprintf(":%d", metricsPort), "The address the metric endpoint binds to. This option is hard-coded to the default and is left for compatibility.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")

	// Add the zap logger flag set to the CLI. The flag set must
	// be added before calling pflag.Parse().
	flags := cmd.Flags()

	// Add flags registered by imported packages (e.g. glog and
	// controller-runtime)
	flags.AddGoFlagSet(flag.CommandLine)

}

func printVersion() {
	setupLog.Info(fmt.Sprintf("Go Version: %s", goruntime.Version()))
	setupLog.Info(fmt.Sprintf("Go OS/Arch: %s/%s", goruntime.GOOS, goruntime.GOARCH))
	setupLog.Info(fmt.Sprintf("Compliance Operator Version: %v", version.Version))
}

func operatorTimeEncoder() zapcore.TimeEncoder {
	return zapcore.ISO8601TimeEncoder
}

func operatorLogger() logr.Logger {
	return zap.New(zap.UseFlagOptions(&zap.Options{
		TimeEncoder: operatorTimeEncoder(),
	}))
}

func RunOperator(cmd *cobra.Command, args []string) {
	flags := cmd.Flags()
	flags.AddGoFlagSet(flag.CommandLine)
	flags.Parse(args)

	logf.SetLogger(operatorLogger())

	printVersion()

	namespace, err := common.GetWatchNamespace()
	if err != nil {
		setupLog.Error(err, "Failed to get watch namespace")
		os.Exit(1)
	}
	if namespace != "" {
		setupLog.Info("Watching", "namespace", namespace)
		// Force watch of compliance-operator-namespace so it gets added to the cache
		namespace = withOperatorNamespace(namespace, common.GetComplianceOperatorNamespace())
	} else {
		setupLog.Info("Watching all namespaces")
	}

	// Unused, but kept until we decide what to do with multi-namespace support. See the creation of `mgr` below for
	// the actual operator options configuration.
	c := cache.Options{DefaultNamespaces: map[string]cache.Config{namespace: {}}}
	options := manager.Options{
		Cache:   c,
		Metrics: metricsserver.Options{BindAddress: fmt.Sprintf("%s:%d", metricsHost, metricsPort)},
	}
	var namespaceList []string

	if namespace != "" {
		namespaceList = strings.Split(namespace, ",")
		// Add support for MultiNamespace set in WATCH_NAMESPACE (e.g ns1,ns2)
		// Note that this is not intended to be used for excluding namespaces, this is better done via a Predicate
		// Also note that you may face performance issues when using this with a high number of namespaces.
		// More Info: https://godoc.org/github.com/kubernetes-sigs/controller-runtime/pkg/cache#MultiNamespacedCacheBuilder
		if strings.Contains(namespace, ",") {
			// These are not applied because of the non-use of the `options` variable, so multi-namespace is probably non-functional.
			for _, ns := range namespaceList {
				options.Cache.DefaultNamespaces[ns] = cache.Config{}
			}
		}
	} else {
		// NOTE(jaosorior): This will be used to set up the needed defaults
		namespaceList = []string{common.GetComplianceOperatorNamespace()}
	}

	// Get a config to talk to the apiserver
	cfg, err := config.GetConfig()
	if err != nil {
		setupLog.Error(err, "")
		os.Exit(1)
	}

	ctx, cancel := context.WithCancel(context.TODO())
	defer cancel()
	kubeClient := kubernetes.NewForConfigOrDie(cfg)
	monitoringClient := monclientv1.NewForConfigOrDie(cfg)

	// Build a client for fetching the cluster TLS profile and adherence
	// policy before the manager is started.
	preStartClient, err := client.New(cfg, client.Options{Scheme: operatorScheme})
	if err != nil {
		setupLog.Error(err, "Failed to create pre-start client for TLS profile lookup")
		os.Exit(1)
	}

	// Fetch the initial TLS profile and adherence policy from the APIServer
	// resource. These are used to configure all TLS endpoints at startup and
	// to detect changes later via the SecurityProfileWatcher. The lookups are
	// bounded by a timeout and fall back to secure defaults on error.
	initialTLSProfile, initialTLSAdherencePolicy := fetchClusterTLSState(ctx, preStartClient)

	// Build webhook TLS options from the cluster profile.
	webhookTLSOpts := []func(config *tls.Config){
		func(c *tls.Config) {
			c.NextProtos = []string{"http/1.1"}
		},
		func(c *tls.Config) {
			if unsupported := applyClusterTLSProfile(c, initialTLSProfile, initialTLSAdherencePolicy); len(unsupported) > 0 {
				setupLog.Info("TLS profile contains ciphers or groups unsupported by Go", "unsupported", unsupported)
			}
		},
	}
	webhookServerOptions := webhook.Options{
		Port:    9443,
		TLSOpts: webhookTLSOpts,
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Cache: c,
		// Operand NetworkPolicies are read by name during reconcile. The
		// operator's namespaced Role grants get/create/update/delete but not
		// list/watch; reading NetworkPolicy through the informer cache would
		// start a list+watch and fail, so read it directly from the API server.
		Client: client.Options{
			Cache: &client.CacheOptions{
				DisableFor: []client.Object{&networkingv1.NetworkPolicy{}},
			},
		},
		Scheme:                 operatorScheme,
		Metrics:                metricsserver.Options{BindAddress: fmt.Sprintf("%s:%d", metricsHost, metricsPort)},
		WebhookServer:          webhook.NewServer(webhookServerOptions),
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "81473831.openshift.io", // operator-sdk generated this for us
	})
	if err != nil {
		setupLog.Error(err, "unable to create manager")
		os.Exit(1)
	}

	setupLog.Info("Registering Components.")
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	mgrscheme := mgr.GetScheme()
	// Setup Scheme for all resources
	if err := apis.AddToScheme(mgrscheme); err != nil {
		setupLog.Error(err, "")
		os.Exit(1)
	}
	if err := mcfgapi.Install(mgrscheme); err != nil {
		setupLog.Error(err, "")
		os.Exit(1)
	}

	if err := ocpapi.Install(mgrscheme); err != nil {
		setupLog.Info("Couldn't install OCP API. This is not fatal though.")
		setupLog.Error(err, "")
	}

	// Index the ID field of Checks
	if err := mgr.GetFieldIndexer().IndexField(ctx, &compv1alpha1.ComplianceCheckResult{}, compv1alpha1.ComplianceRemediationDependencyField, func(rawObj client.Object) []string {
		check, ok := rawObj.(*compv1alpha1.ComplianceCheckResult)
		if !ok {
			return []string{}
		}
		return []string{check.ID}
	}); err != nil {
		setupLog.Error(err, "Error indexing the ID field of ComplianceCheckResult")
		os.Exit(1)
	}

	met := ctrlMetrics.New()
	if err := met.Register(); err != nil {
		setupLog.Error(err, "Error registering metrics")
		os.Exit(1)
	}

	// If the tlsAdherence policy requires strict adherence, configure the
	// metrics server to use the cluster's TLS security profile.
	if libgocrypto.ShouldHonorClusterTLSProfile(initialTLSAdherencePolicy) {
		met.SetTLSProfileSpec(initialTLSProfile)
	}

	// Set up the SecurityProfileWatcher to detect APIServer TLS profile
	// and adherence policy changes. On change, cancel the context so the
	// manager shuts down gracefully and the pod restarts with the new
	// TLS configuration applied.
	watcher := &tlspkg.SecurityProfileWatcher{
		Client:                    mgr.GetClient(),
		InitialTLSProfileSpec:     initialTLSProfile,
		InitialTLSAdherencePolicy: initialTLSAdherencePolicy,
		OnProfileChange: func(_ context.Context, oldProfile, newProfile configv1.TLSProfileSpec) {
			setupLog.Info("Cluster TLS profile changed, initiating graceful shutdown to reload",
				"oldMinTLSVersion", oldProfile.MinTLSVersion,
				"newMinTLSVersion", newProfile.MinTLSVersion,
			)
			cancel()
		},
		OnAdherencePolicyChange: func(_ context.Context, oldPolicy, newPolicy configv1.TLSAdherencePolicy) {
			setupLog.Info("Cluster TLS adherence policy changed, initiating graceful shutdown to reload",
				"oldPolicy", oldPolicy,
				"newPolicy", newPolicy,
			)
			cancel()
		},
	}
	if err := watcher.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Unable to set up TLS security profile watcher")
		os.Exit(1)
	}

	si, getSIErr := getSchedulingInfo(ctx, mgr.GetAPIReader())
	if getSIErr != nil {
		setupLog.Error(getSIErr, "Getting control plane scheduling info")
		os.Exit(1)
	}

	// Setup all Controllers
	// Before the controllers are added: they subscribe to the changes of the
	// restriction of tenant namespaces, and they must not act on tenant
	// namespaces before it is decided.
	if err := setUpTenantNamespacePolicy(ctx, mgr, preStartClient, namespaceList); err != nil {
		setupLog.Error(err, "unable to set up the tenant namespace policy")
		os.Exit(1)
	}

	if err := controller.AddToManager(mgr, met, si, kubeClient); err != nil {
		setupLog.Error(err, "")
		os.Exit(1)
	}

	infra := &configv1.Infrastructure{}
	if err := kubeClient.RESTClient().Get().RequestURI("/apis/config.openshift.io/v1/infrastructures/cluster").Do(ctx).Into(infra); err != nil {
		setupLog.Info("Couldn't get Infrastructure. This is not fatal though.")
		setupLog.Error(err, "")
	} else {
		// Set environment variables for the controlPlaneTopology
		os.Setenv("CONTROL_PLANE_TOPOLOGY", string(infra.Status.ControlPlaneTopology))
	}

	// We need to set PLATFORM env var if the PLATFORM flag is set
	pflag := os.Getenv("PLATFORM")
	if pflag == "" {
		clusterClaim := &clusterv1alpha1.ClusterClaim{}
		if err := kubeClient.RESTClient().Get().RequestURI("/apis/cluster.open-cluster-management.io/v1alpha1/clusterclaims/product.open-cluster-management.io").Do(ctx).Into(clusterClaim); err != nil {
			setupLog.Info("Couldn't get ClusterClaim. This is not fatal though.")
			setupLog.Error(err, "")
		} else {
			// check the value of the clusterClaim
			if clusterClaim.Spec.Value != "" {
				pflag = clusterClaim.Spec.Value
				os.Setenv("PLATFORM", pflag)
			}
		}
	}

	if pflag == "" {
		pflag, _ = flags.GetString("platform")
		os.Setenv("PLATFORM", pflag)
	}

	platform := getValidPlatform(pflag)

	skipMetrics, _ := flags.GetBool("skip-metrics")
	// We only support these metrics in OpenShift (at the moment)
	if (platform == PlatformOpenShift || platform == PlatformOpenShiftOnPower || platform == PlatformOpenShiftOnZ) && !skipMetrics {
		// Add the Metrics Service
		addMetrics(ctx, cfg, kubeClient, monitoringClient)
	}

	if err := ensureDefaultProfileBundles(ctx, mgr.GetClient(), namespaceList, platform); err != nil {
		setupLog.Error(err, "Error creating default ProfileBundles.")
		os.Exit(1)
	}

	if err := ensureDefaultScanSettings(ctx, mgr.GetClient(), namespaceList, platform, si); err != nil {
		setupLog.Error(err, "Error creating default ScanSettings.")
		os.Exit(1)
	}

	// Best-effort cleanup of default-auto-apply ScanSettings a
	// prior version left in watched namespaces. Non-fatal -- a failure here must
	// not stop the operator from starting.
	if err := cleanupTenantAutoApplyScanSettings(ctx, mgr.GetAPIReader(), mgr.GetClient(), mgr.GetEventRecorderFor("compliance-operator"), namespaceList); err != nil {
		setupLog.Error(err, "Error cleaning up tenant default-auto-apply ScanSettings; continuing.")
	}

	setupLog.Info("Starting the Cmd.")

	// Start the Cmd. The context is cancelled either by OS signals or by
	// the SecurityProfileWatcher when TLS configuration changes, causing
	// a graceful shutdown so the pod restarts with updated TLS settings.
	sigCtx := ctrl.SetupSignalHandler()
	go func() {
		<-sigCtx.Done()
		cancel()
	}()
	if err := mgr.Start(ctx); err != nil {
		setupLog.Error(err, "Manager exited non-zero")
		os.Exit(1)
	}
}

// setUpTenantNamespacePolicy reads how tenant namespaces are treated from the
// environment and, in the auto mode, checks the built-in edit and admin
// ClusterRoles now and then while the manager runs. OwnNamespace and
// AllNamespaces installs have no tenant namespaces, so nothing is checked, and
// the objects of every namespace are treated as before.
func setUpTenantNamespacePolicy(ctx context.Context, mgr manager.Manager, reader client.Reader, namespaces []string) error {
	policy := common.SetTenantNamespacePolicy(os.Getenv(common.TenantNamespacePolicyEnvVar))
	common.SetTenantNamespacesWatched(hasTenantNamespaces(namespaces))
	if !hasTenantNamespaces(namespaces) {
		return nil
	}
	setupLog.Info("Watching tenant namespaces", "policy", policy, "variable", common.TenantNamespacePolicyEnvVar)
	if policy != common.TenantNamespacePolicyAuto {
		return nil
	}
	// Until this check, tenant namespaces are restricted.
	checkCtx, cancel := context.WithTimeout(ctx, common.BuiltinRoleCheckInterval)
	defer cancel()
	common.CheckBuiltinRoles(checkCtx, reader)
	return mgr.Add(&common.BuiltinRoleChecker{Reader: mgr.GetAPIReader(), Interval: common.BuiltinRoleCheckInterval})
}

// hasTenantNamespaces returns whether namespaces has a namespace other than
// the operator namespace.
func hasTenantNamespaces(namespaces []string) bool {
	for _, ns := range namespaces {
		if common.IsTenantNamespace(ns) {
			return true
		}
	}
	return false
}

// withOperatorNamespace returns the comma-separated list of watched namespaces
// with the operator namespace added, unless the list has it already. The
// list is compared by name: a watched namespace whose name contains the
// operator namespace's name is another namespace.
func withOperatorNamespace(watchNamespaces, operatorNamespace string) string {
	for _, ns := range strings.Split(watchNamespaces, ",") {
		if ns == operatorNamespace {
			return watchNamespaces
		}
	}
	return watchNamespaces + "," + operatorNamespace
}

func getValidPlatform(p string) PlatformType {
	arch := goruntime.GOARCH
	switch {
	case strings.EqualFold(p, string(PlatformOpenShift)):
		switch {
		case strings.EqualFold(arch, "ppc64le"):
			return PlatformOpenShiftOnPower
		case strings.EqualFold(arch, "s390x"):
			return PlatformOpenShiftOnZ
		default:
			return PlatformOpenShift
		}
	case strings.EqualFold(p, string(PlatformROSA)):
		return PlatformROSA
	case strings.EqualFold(p, string(PlatformEKS)):
		return PlatformEKS
	case strings.EqualFold(p, string(PlatformHyperShift)):
		return PlatformHyperShift
	case strings.EqualFold(p, string(PlatformROSA)):
		return PlatformROSA
	case strings.EqualFold(p, string(PlatformGeneric)):
		return PlatformGeneric

	default:
		return PlatformUnknown
	}
}

// addMetrics will create the Services and Service Monitors to allow the operator export the metrics by using
// the Prometheus operator
func addMetrics(ctx context.Context, cfg *rest.Config, kClient *kubernetes.Clientset,
	mClient *monclientv1.MonitoringV1Client) {
	// Get the namespace the operator is currently deployed in.
	operatorNs := common.GetComplianceOperatorNamespace()

	// Create the metrics service and make sure the service-secret is available
	metricsService, err := ensureMetricsServiceAndSecret(ctx, kClient, operatorNs)
	if err != nil {
		setupLog.Error(err, "Error creating metrics service/secret")
		os.Exit(1)
	}

	if err := handleServiceMonitor(ctx, cfg, mClient, operatorNs, metricsService); err != nil {
		log.Error(err, "Error creating ServiceMonitor")
		os.Exit(1)
	}

	if err := createNonComplianceAlert(ctx, mClient, operatorNs); err != nil {
		setupLog.Error(err, "Error creating PrometheusRule")
		os.Exit(1)
	}
}

func operatorMetricService(ns string) *v1.Service {
	return &v1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Labels: map[string]string{
				"name": "compliance-operator",
			},
			Annotations: map[string]string{
				"service.beta.openshift.io/serving-cert-secret-name": "compliance-operator-serving-cert",
			},
			Name:      metricsServiceName,
			Namespace: ns,
		},
		Spec: v1.ServiceSpec{
			Ports: []v1.ServicePort{
				{
					Name:       metricsServiceName,
					Port:       metricsPort,
					TargetPort: intstr.FromInt(int(metricsPort)),
					Protocol:   v1.ProtocolTCP,
				},
				{
					Name:       ctrlMetrics.ControllerMetricsServiceName,
					Port:       ctrlMetrics.ControllerMetricsPort,
					TargetPort: intstr.FromInt(ctrlMetrics.ControllerMetricsPort),
					Protocol:   v1.ProtocolTCP,
				},
			},
			Selector: map[string]string{
				"name": "compliance-operator",
			},
			Type: v1.ServiceTypeClusterIP,
		},
	}
}

func ensureMetricsServiceAndSecret(ctx context.Context, kClient *kubernetes.Clientset, ns string) (*v1.Service, error) {
	var returnService *v1.Service
	var err error
	newService := operatorMetricService(ns)
	createdService, err := kClient.CoreV1().Services(ns).Create(ctx, newService, metav1.CreateOptions{})
	if err != nil && !kerr.IsAlreadyExists(err) {
		return nil, err
	}
	if kerr.IsAlreadyExists(err) {
		curService, getErr := kClient.CoreV1().Services(ns).Get(ctx, newService.Name, metav1.GetOptions{})
		if getErr != nil {
			return nil, getErr
		}
		returnService = curService

		// Needs update?
		if !reflect.DeepEqual(curService.Spec, newService.Spec) {
			serviceCopy := curService.DeepCopy()
			serviceCopy.Spec = newService.Spec

			// OCP-4.6 only - Retain ClusterIP from the current service in case we overwrite it when copying the updated
			// service. Avoids "Error creating metrics service/secret","error":"Service \"metrics\" is invalid: spec.clusterIP:
			// Invalid value: \"\": field is immutable","stacktrace"...
			if len(serviceCopy.Spec.ClusterIP) == 0 {
				serviceCopy.Spec.ClusterIP = curService.Spec.ClusterIP
			}

			updatedService, updateErr := kClient.CoreV1().Services(ns).Update(ctx, serviceCopy, metav1.UpdateOptions{})
			if updateErr != nil {
				return nil, updateErr
			}
			returnService = updatedService
		}
	} else {
		returnService = createdService
	}

	// Ensure the serving-cert secret for metrics is available, we have to exit and restart if not
	if _, err := kClient.CoreV1().Secrets(ns).Get(ctx, "compliance-operator-serving-cert", metav1.GetOptions{}); err != nil {
		if kerr.IsNotFound(err) {
			return nil, errors.New("compliance-operator-serving-cert not found - restarting, as the service may have just been created")
		} else {
			return nil, err
		}
	}

	return returnService, nil
}

func getSchedulingInfo(ctx context.Context, cli client.Reader) (utils.CtlplaneSchedulingInfo, error) {
	key := types.NamespacedName{
		Name:      common.GetComplianceOperatorName(),
		Namespace: common.GetComplianceOperatorNamespace(),
	}
	pod := corev1.Pod{}
	setupLog.Info("Deriving scheduling info from pod",
		"Pod.Name", key.Name, "Pod.Namespace", key.Namespace)
	if err := cli.Get(ctx, key, &pod); err != nil {
		return utils.CtlplaneSchedulingInfo{}, err
	}

	sel := pod.Spec.NodeSelector
	if sel == nil {
		sel = map[string]string{}
	}
	tol := pod.Spec.Tolerations
	if tol == nil {
		tol = []corev1.Toleration{}
	}

	return utils.CtlplaneSchedulingInfo{
		Selector:    sel,
		Tolerations: tol,
	}, nil
}

func ensureDefaultProfileBundles(
	ctx context.Context,
	crclient client.Client,
	namespaceList []string,
	platform PlatformType,
) error {
	pbimg := utils.GetComponentImage(utils.CONTENT)
	var lastErr error
	defaultProducts, isSupported := defaultProductsPerPlatform[platform]
	if !isSupported {
		setupLog.Info("No ProfileBundle defaults for unknown product." +
			" Skipping defaults creation.")
		return nil
	}
	for _, prod := range defaultProducts {
		for _, ns := range namespaceList {
			pb := &compv1alpha1.ProfileBundle{
				ObjectMeta: metav1.ObjectMeta{
					Name:      prod,
					Namespace: ns,
				},
				Spec: compv1alpha1.ProfileBundleSpec{
					ContentImage: pbimg,
					ContentFile:  xccdf.GetContentFileName(prod),
				},
			}
			// CEL content is currently built for the ocp4 product only. The
			// profileparser skips a celContentFile that is absent from the
			// content image, so this default is safe with images that do not
			// ship CEL content.
			if prod == "ocp4" {
				pb.Spec.CELContentFile = xccdf.GetCELContentFileName(prod)
			}
			setupLog.Info("Ensuring ProfileBundle is available",
				"ProfileBundle.Name", pb.GetName(),
				"ProfileBundle.Namespace", pb.GetNamespace())
			if err := ensureSupportedProfileBundle(ctx, crclient, pb); err != nil {
				lastErr = err
			}
		}
	}
	return lastErr
}

func ensureSupportedProfileBundle(ctx context.Context, crclient client.Client, pb *compv1alpha1.ProfileBundle) error {
	createErr := crclient.Create(ctx, pb)
	if k8serrors.IsAlreadyExists(createErr) {
		return crclient.Patch(ctx, pb, client.Merge)
	} else if createErr != nil {
		return createErr
	}
	return nil
}

func ensureDefaultScanSettings(
	ctx context.Context,
	crclient client.Client,
	namespaceList []string,
	platform PlatformType,
	si utils.CtlplaneSchedulingInfo,
) error {
	var lastErr error
	operatorNs := common.GetComplianceOperatorNamespace()
	for _, ns := range namespaceList {
		roles := getDefaultRoles(platform)
		// The default-auto-apply ScanSetting enables bulk
		// auto-remediation (which can reboot nodes and change shared
		// infrastructure). A ScanSettingBinding references a ScanSetting by
		// name, which RBAC cannot restrict, so if default-auto-apply existed in
		// a watched (tenant) namespace, a scan-admin there could bind to it and
		// bulk-apply remediations. Only create it in the operator namespace, so
		// the apply flow stays with principals who hold the operator-namespace
		// remediation-approver role. The plain default ScanSetting is still
		// created in every watched namespace.
		autoRemediationEnabled := defaultAutoRemediationPerPlatform[platform] && ns == operatorNs
		d := &compv1alpha1.ScanSetting{
			ObjectMeta: metav1.ObjectMeta{
				Name:      defaultScanSettingsName,
				Namespace: ns,
			},
			ComplianceScanSettings: compv1alpha1.ComplianceScanSettings{
				RawResultStorage: compv1alpha1.RawResultStorageSettings{
					NodeSelector: si.Selector,
					Tolerations:  si.Tolerations,
				},
			},
			ComplianceSuiteSettings: compv1alpha1.ComplianceSuiteSettings{
				Schedule: defaultScanSettingsSchedule,
			},
			Roles: roles,
		}
		setupLog.Info("Ensuring ScanSetting is available",
			"ScanSetting.Name", d.GetName(),
			"ScanSetting.Namespace", d.GetNamespace())
		derr := crclient.Create(ctx, d)
		if !k8serrors.IsAlreadyExists(derr) {
			lastErr = derr
		}
		if autoRemediationEnabled {
			a := &compv1alpha1.ScanSetting{
				ObjectMeta: metav1.ObjectMeta{
					Name:      defaultAutoApplyScanSettingsName,
					Namespace: ns,
				},
				ComplianceScanSettings: compv1alpha1.ComplianceScanSettings{
					RawResultStorage: compv1alpha1.RawResultStorageSettings{
						NodeSelector: si.Selector,
						Tolerations:  si.Tolerations,
					},
				},
				ComplianceSuiteSettings: compv1alpha1.ComplianceSuiteSettings{
					AutoApplyRemediations:  true,
					AutoUpdateRemediations: true,
					Schedule:               defaultScanSettingsSchedule,
				},
				Roles: roles,
			}
			setupLog.Info("Ensuring ScanSetting is available",
				"ScanSetting.Name", a.GetName(),
				"ScanSetting.Namespace", a.GetNamespace())
			aerr := crclient.Create(ctx, a)
			if !k8serrors.IsAlreadyExists(aerr) {
				lastErr = aerr
			}
		}
	}
	return lastErr
}

// cleanupTenantAutoApplyScanSettings handles the upgrade case.
// Earlier versions provisioned a default-auto-apply ScanSetting in every watched
// namespace; this version only creates it in the operator namespace (a scan-admin
// in a watched namespace could otherwise bind to it and trigger bulk
// auto-remediation). On upgrade, a copy left behind in a watched (tenant)
// namespace is removed when nothing uses it and it still has the settings the
// operator gave it. It is flagged with a Warning Event instead when a
// ScanSettingBinding still references it or an admin customized it -- so a
// cluster that actively relies on it keeps working and the admin is told to
// migrate.
//
// Reads go through the APIReader, not the manager's cache: this runs before
// mgr.Start, so the cache is not synced yet (writes/deletes on the cached client
// go straight to the API server and are fine).
func cleanupTenantAutoApplyScanSettings(
	ctx context.Context,
	reader client.Reader,
	writer client.Client,
	recorder record.EventRecorder,
	namespaceList []string,
) error {
	operatorNs := common.GetComplianceOperatorNamespace()
	var lastErr error
	for _, ns := range namespaceList {
		if ns == operatorNs {
			continue
		}
		ss := &compv1alpha1.ScanSetting{}
		err := reader.Get(ctx, types.NamespacedName{Name: defaultAutoApplyScanSettingsName, Namespace: ns}, ss)
		if k8serrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			lastErr = err
			continue
		}

		inUse, err := autoApplyScanSettingInUse(ctx, reader, ns)
		if err != nil {
			lastErr = err
			continue
		}
		if inUse {
			setupLog.Info("Leaving in-use default-auto-apply ScanSetting in watched namespace; migrate auto-apply to the operator namespace",
				"ScanSetting.Namespace", ns, "ScanSetting.Name", defaultAutoApplyScanSettingsName)
			recorder.Event(ss, corev1.EventTypeWarning, "InsecureAutoApplyScanSetting",
				"This default-auto-apply ScanSetting lives in a watched namespace, where a non-operator-namespace user can "+
					"bind it to trigger bulk auto-remediation. It is still referenced by a ScanSettingBinding, so it was not "+
					"removed. Move the auto-apply workflow to the operator namespace and delete this ScanSetting.")
			continue
		}

		if !isOperatorDefaultAutoApply(ss) {
			// The name alone doesn't prove the operator created it: an admin may
			// have made their own ScanSetting with this name. Never delete that.
			setupLog.Info("Leaving customized default-auto-apply ScanSetting in watched namespace; it no longer matches the operator default",
				"ScanSetting.Namespace", ns, "ScanSetting.Name", defaultAutoApplyScanSettingsName)
			recorder.Event(ss, corev1.EventTypeWarning, "InsecureAutoApplyScanSetting",
				"This default-auto-apply ScanSetting lives in a watched namespace, where a non-operator-namespace user can "+
					"bind it to trigger bulk auto-remediation. It was modified after the operator created it, so it was not "+
					"removed. Move the auto-apply workflow to the operator namespace and delete this ScanSetting.")
			continue
		}

		setupLog.Info("Removing unused default-auto-apply ScanSetting from watched namespace",
			"ScanSetting.Namespace", ns, "ScanSetting.Name", defaultAutoApplyScanSettingsName)
		// The checks above looked at the object as it was read. Delete only that
		// version of it, so a change made in the meantime (an admin customizing
		// it) is not deleted unseen.
		uid, rv := ss.UID, ss.ResourceVersion
		err = writer.Delete(ctx, ss, client.Preconditions{UID: &uid, ResourceVersion: &rv})
		if k8serrors.IsConflict(err) {
			setupLog.Info("Leaving default-auto-apply ScanSetting in watched namespace; it changed while it was being checked",
				"ScanSetting.Namespace", ns, "ScanSetting.Name", defaultAutoApplyScanSettingsName)
			continue
		}
		if err != nil && !k8serrors.IsNotFound(err) {
			lastErr = err
		}
	}
	return lastErr
}

// isOperatorDefaultAutoApply reports whether ss still looks like the
// default-auto-apply ScanSetting that earlier versions created: the fields the
// operator set have its values, and every other field is unset or at its CRD
// default. The scheduling inputs (roles, node selector, tolerations) differ per
// cluster, so they are not compared, except that roles must be ones the
// operator itself defaults to.
func isOperatorDefaultAutoApply(ss *compv1alpha1.ScanSetting) bool {
	if !ss.AutoApplyRemediations || !ss.AutoUpdateRemediations ||
		ss.Schedule != defaultScanSettingsSchedule || ss.Suspend {
		return false
	}
	known := map[string]bool{}
	for _, roles := range defaultRolesPerPlatform {
		for _, r := range roles {
			known[r] = true
		}
	}
	for _, r := range ss.Roles {
		if !known[r] {
			return false
		}
	}

	st := ss.RawResultStorage
	if (st.Enabled != nil && !*st.Enabled) ||
		(st.Size != "" && st.Size != "1Gi") ||
		(st.Rotation != 0 && st.Rotation != 3) ||
		st.StorageClassName != nil {
		return false
	}
	if len(st.PVAccessModes) > 1 || (len(st.PVAccessModes) == 1 && st.PVAccessModes[0] != corev1.ReadWriteOnce) {
		return false
	}

	return !ss.Debug && !ss.NoExternalResources && ss.HTTPSProxy == "" &&
		isDefaultScanTolerations(ss.ScanTolerations) &&
		(ss.StrictNodeScan == nil || *ss.StrictNodeScan) &&
		ss.RemediationEnforcement == "" && !ss.ShowNotApplicable &&
		ss.PriorityClass == "" && len(ss.ScanLimits) == 0 &&
		(ss.Timeout == "" || ss.Timeout == "30m") &&
		(ss.MaxRetryOnTimeout == 0 || ss.MaxRetryOnTimeout == 3)
}

// isDefaultScanTolerations reports whether the scan tolerations are unset or
// the CRD default. The operator never sets them, but the API server fills in
// the CRD default (tolerate everything) for every ScanSetting that leaves them
// out, so every copy the operator created carries it.
func isDefaultScanTolerations(tolerations []corev1.Toleration) bool {
	if len(tolerations) == 0 {
		return true
	}
	return len(tolerations) == 1 &&
		tolerations[0] == corev1.Toleration{Operator: corev1.TolerationOpExists}
}

// autoApplyScanSettingInUse reports whether any ScanSettingBinding in ns
// references the default-auto-apply ScanSetting by name.
func autoApplyScanSettingInUse(ctx context.Context, reader client.Reader, ns string) (bool, error) {
	ssbs := &compv1alpha1.ScanSettingBindingList{}
	if err := reader.List(ctx, ssbs, client.InNamespace(ns)); err != nil {
		return false, err
	}
	for i := range ssbs.Items {
		ref := ssbs.Items[i].SettingsRef
		if ref == nil {
			continue
		}
		if ref.Name == defaultAutoApplyScanSettingsName && (ref.Kind == "" || ref.Kind == "ScanSetting") {
			return true, nil
		}
	}
	return false, nil
}

func getDefaultRoles(platform PlatformType) []string {
	roles, hasSpecific := defaultRolesPerPlatform[platform]
	if hasSpecific {
		return roles
	}
	return defaultRolesPerPlatform[PlatformGeneric]
}

func generateOperatorServiceMonitor(service *v1.Service, namespace string) *monitoring.ServiceMonitor {
	serviceMonitor := GenerateServiceMonitor(service)
	m := "metrics." + namespace + ".svc"
	scheme := monitoring.Scheme("https")
	for i := range serviceMonitor.Spec.Endpoints {
		if serviceMonitor.Spec.Endpoints[i].Port == ctrlMetrics.ControllerMetricsServiceName {
			serviceMonitor.Spec.Endpoints[i].Path = ctrlMetrics.HandlerPath
			serviceMonitor.Spec.Endpoints[i].Scheme = &scheme
			tlsConfig := &monitoring.TLSConfig{
				SafeTLSConfig: monitoring.SafeTLSConfig{
					ServerName: &m,
				},
			}
			tlsConfig.CAFile = serviceMonitorTLSCAFile
			serviceMonitor.Spec.Endpoints[i].TLSConfig = tlsConfig
		}
	}
	return serviceMonitor
}

// createOrUpdateServiceMonitor creates or updates the ServiceMonitor if it already exists.
func createOrUpdateServiceMonitor(ctx context.Context, mClient *monclientv1.MonitoringV1Client,
	namespace string, serviceMonitor *monitoring.ServiceMonitor) error {
	_, err := mClient.ServiceMonitors(namespace).Create(ctx, serviceMonitor, metav1.CreateOptions{})
	if err != nil && !kerr.IsAlreadyExists(err) {
		return err
	}
	if kerr.IsAlreadyExists(err) {
		currentServiceMonitor, getErr := mClient.ServiceMonitors(namespace).Get(ctx, serviceMonitor.Name,
			metav1.GetOptions{})
		if getErr != nil {
			return getErr
		}
		serviceMonitorCopy := currentServiceMonitor.DeepCopy()
		serviceMonitorCopy.Spec = serviceMonitor.Spec
		if _, updateErr := mClient.ServiceMonitors(namespace).Update(ctx, serviceMonitorCopy,
			metav1.UpdateOptions{}); updateErr != nil {
			return updateErr
		}
	}
	return nil
}

// handleServiceMonitor attempts to create a ServiceMonitor out of service, and updates it to include the controller
// metrics paths.
func handleServiceMonitor(ctx context.Context, cfg *rest.Config, mClient *monclientv1.MonitoringV1Client,
	namespace string, service *v1.Service) error {
	ok, err := ResourceExists(discovery.NewDiscoveryClientForConfigOrDie(cfg),
		"monitoring.coreos.com/v1", "ServiceMonitor")
	if err != nil {
		return err
	}
	if !ok {
		log.Info("Install prometheus-operator in your cluster to create ServiceMonitor objects")
		return nil
	}

	serviceMonitor := generateOperatorServiceMonitor(service, namespace)

	return createOrUpdateServiceMonitor(ctx, mClient, namespace, serviceMonitor)
}

// createNonComplianceAlert tries to create the default PrometheusRule. Returns nil.
func createNonComplianceAlert(ctx context.Context, client *monclientv1.MonitoringV1Client, namespace string) error {
	duration := monitoring.Duration("1s")
	rule := monitoring.Rule{
		Alert: "NonCompliant",
		Expr:  intstr.FromString(`compliance_operator_compliance_state{name=~".+"} > 0`),
		For:   &duration,
		Labels: map[string]string{
			"severity": "warning",
		},
		Annotations: map[string]string{
			"summary":     "The cluster is out-of-compliance",
			"description": "The compliance suite {{ $labels.name }} returned as NON-COMPLIANT, ERROR, or INCONSISTENT",
		},
	}
	_, createErr := client.PrometheusRules(namespace).Create(ctx, &monitoring.PrometheusRule{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      alertName,
		},
		Spec: monitoring.PrometheusRuleSpec{
			Groups: []monitoring.RuleGroup{
				{
					Name: "compliance",
					Rules: []monitoring.Rule{
						rule,
					},
				},
			},
		},
	}, metav1.CreateOptions{})
	if createErr != nil && !kerr.IsAlreadyExists(createErr) {
		setupLog.Info("could not create prometheus rule for alert", createErr)
	}
	return nil
}
