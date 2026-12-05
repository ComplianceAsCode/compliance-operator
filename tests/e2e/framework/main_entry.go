package framework

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/go-logr/logr"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func NewFramework(opts ...Option) *Framework {
	fopts := &frameworkOpts{}
	fopts.addToFlagSet(flag.CommandLine)

	kcFlag := flag.Lookup(KubeConfigFlag)
	if kcFlag == nil {
		flag.StringVar(&fopts.kubeconfigPath, KubeConfigFlag, "", "path to kubeconfig")
	}

	flag.Parse()

	if kcFlag != nil {
		fopts.kubeconfigPath = kcFlag.Value.String()
	}

	f, err := newFramework(fopts)
	if err != nil {
		log.Fatalf("Failed to create framework: %v", err)
	}
	for _, opt := range opts {
		opt(f)
	}
	f.scanPhase = newScanPhase()
	Global = f

	// This is required because controller-runtime expects its consumers to
	// set a logger through log.SetLogger within 30 seconds of the program's
	// initalization. If not set, the entire debug stack is printed as an
	// error, see: https://github.com/kubernetes-sigs/controller-runtime/blob/ed8be90/pkg/log/log.go#L59
	// Since we have our own logging and don't care about controller-runtime's
	// logger, we configure it's logger to do nothing.
	ctrllog.SetLogger(logr.New(ctrllog.NullLogSink{}))

	return f
}

func (f *Framework) CleanUpOnError() bool {
	return f.cleanupOnError
}

// operatorSource is where SetUp gets the operator from.
type operatorSource int

const (
	// operatorFromManifests deploys the operator from the e2e manifests.
	operatorFromManifests operatorSource = iota
	// operatorInstalled uses the operator already running in
	// TEST_OPERATOR_NAMESPACE (E2E_SKIP_FRAMEWORK_SETUP=true).
	operatorInstalled
	// operatorFromCatalog installs the operator through OLM
	// (E2E_INSTALL_METHOD=subscription).
	operatorFromCatalog
)

// chooseOperatorSource picks where SetUp gets the operator from, given the
// values of E2E_SKIP_FRAMEWORK_SETUP, E2E_INSTALL_METHOD and
// TEST_OPERATOR_NAMESPACE.
func chooseOperatorSource(skipSetup bool, installMethod, operatorNamespace string) (operatorSource, error) {
	switch installMethod {
	case "", InstallMethodManifest:
		if !skipSetup {
			return operatorFromManifests, nil
		}
		if operatorNamespace == "" {
			return 0, fmt.Errorf("%s=true needs %s, the namespace the installed operator runs in",
				SkipFrameworkSetupEnv, TestOperatorNamespaceEnv)
		}
		return operatorInstalled, nil
	case InstallMethodSubscription:
		if skipSetup {
			return 0, fmt.Errorf("%s=true uses an operator that is already installed, so it doesn't combine with %s=%s",
				SkipFrameworkSetupEnv, InstallMethodEnv, InstallMethodSubscription)
		}
		return operatorFromCatalog, nil
	default:
		return 0, fmt.Errorf("unknown %s %q, want %q or %q",
			InstallMethodEnv, installMethod, InstallMethodManifest, InstallMethodSubscription)
	}
}

// SetUp prepares the cluster for a suite. It deploys the operator from the e2e
// manifests, waits for it and its default ProfileBundles and, unless
// SKIP_MCP_SETUP is set, creates the e2e MachineConfigPools and ScanSettings.
//
// With E2E_INSTALL_METHOD=subscription it installs the operator through OLM
// from the CatalogSource that E2E_OLM_SOURCE names instead (see
// OLMInstallOptionsFromEnv), and goes on as after a manifest deploy. TearDown
// uninstalls it.
//
// With E2E_SKIP_FRAMEWORK_SETUP=true it uses the operator already running in
// TEST_OPERATOR_NAMESPACE instead, and changes nothing about it: it waits for
// the operator and its default ProfileBundles, but creates no MachineConfigPools
// or ScanSettings and leaves the operator's default ScanSettings alone.
// TearDown then leaves the operator and its namespace in place.
func (f *Framework) SetUp() error {
	source, err := chooseOperatorSource(SkipFrameworkSetup(), os.Getenv(InstallMethodEnv), os.Getenv(TestOperatorNamespaceEnv))
	if err != nil {
		return err
	}
	if source != operatorFromManifests && f.useTestPools {
		return fmt.Errorf("the suite's MachineConfigPool lanes need the operator deployed from the manifests, unset %s and %s",
			SkipFrameworkSetupEnv, InstallMethodEnv)
	}
	var olmOpts OLMInstallOptions
	if source == operatorFromCatalog {
		olmOpts, err = OLMInstallOptionsFromEnv()
		if err != nil {
			return err
		}
	}
	f.operatorSource = source

	log.Printf("switching to %s directory to setup and execute tests", f.projectRoot)
	err = os.Chdir(f.projectRoot)
	if err != nil {
		return fmt.Errorf("failed to change directory to project root: %w", err)
	}

	if source == operatorInstalled {
		log.Printf("%s=true: running against the operator installed in %s", SkipFrameworkSetupEnv, f.OperatorNamespace)
		err = f.checkInstalledOperator()
		if err != nil {
			return err
		}
	} else {
		err = f.ensureTestNamespaceExists()
		if err != nil {
			return fmt.Errorf("unable to create or use namespace %s for testing: %w", f.OperatorNamespace, err)
		}
	}

	// Start streaming pod logs to $ARTIFACT_DIR as early as possible so that
	// short-lived scan pods are captured before the operator reaps them. No-op
	// when ARTIFACT_DIR is unset (local runs).
	f.stopPodLogs = f.StartPodLogCollector()

	switch source {
	case operatorFromManifests:
		log.Printf("creating cluster resources in %s", f.globalManPath)
		err = f.createFromYAMLFile(&f.globalManPath)
		if err != nil {
			return fmt.Errorf("failed to setup test resources: %w", err)
		}
	case operatorFromCatalog:
		// The install brings the operator's CRDs, which addFrameworks needs.
		err = f.installOperator(olmOpts)
		if err != nil {
			return err
		}
	}

	err = f.addFrameworks()
	if err != nil {
		return err
	}

	// Start creating the MachineConfigPool lanes now, if the suite asked for
	// them (WithTestPools). MCO takes about 30s to roll a node into each new
	// pool and that doesn't depend on the operator, so it overlaps with the
	// operator deployment and ProfileBundle parsing below. finishTestPools
	// joins it once the operator is up. See testpools.go.
	if f.useTestPools && os.Getenv("SKIP_MCP_SETUP") == "" {
		if err := f.startTestPools(); err != nil {
			return fmt.Errorf("failed to set up test pools: %w", err)
		}
	}

	if source == operatorFromManifests {
		err = f.replaceNamespaceFromManifest()
		if err != nil {
			return err
		}

		if f.useTestPools {
			f.pinOperatorToMasters, err = f.shouldPinOperatorToMasters()
			if err != nil {
				return err
			}
		}

		log.Printf("creating namespaced resources in %s", *f.NamespacedManPath)
		err = f.createFromYAMLFile(f.NamespacedManPath)
		if err != nil {
			return fmt.Errorf("failed to setup test resources: %w", err)
		}
	}

	err = f.initializeMetricsTestResources()
	if err != nil {
		return fmt.Errorf("failed to initialize cluster resources for metrics: %v", err)
	}

	retryInterval := time.Second * 5
	timeout := time.Minute * 30
	err = f.WaitForDeployment("compliance-operator", 1, retryInterval, timeout)
	if err != nil {
		return fmt.Errorf("timed out waiting for deployment to become available: %w", err)
	}

	arch := f.ClusterArchitecture()

	if ExpectsRhcos4ProfileBundle(arch) {
		err = f.WaitForProfileBundleStatus("rhcos4", compv1alpha1.DataStreamValid)
		if err != nil {
			return err
		}
	} else {
		log.Printf("skipping rhcos4 ProfileBundle wait for architecture %s", arch.String())
	}

	err = f.WaitForProfileBundleStatus("ocp4", compv1alpha1.DataStreamValid)
	if err != nil {
		return err
	}

	if source == operatorInstalled {
		log.Printf("%s=true: skipping e2e ScanSettings and MachineConfigPool setup", SkipFrameworkSetupEnv)
		return nil
	}

	if os.Getenv("SKIP_MCP_SETUP") != "" {
		log.Println("SKIP_MCP_SETUP is set, skipping e2e ScanSettings and MachineConfigPool setup")
		return nil
	}

	err = f.updateScanSettingsForDebug()
	if err != nil {
		return fmt.Errorf("failed to set scan setting bindings to debug: %w", err)
	}

	if f.useTestPools {
		// Wait for the MachineConfigPool lanes started above and create their
		// ScanSettings, so the destructive/reboot tests can run in parallel,
		// each against its own pool and node. See testpools.go.
		err = f.finishTestPools()
		if err != nil {
			return fmt.Errorf("failed to set up test pools: %w", err)
		}
	} else {
		err = f.ensureE2EScanSettings()
		if err != nil {
			return fmt.Errorf("failed to configure scan settings for tests: %w", err)
		}

		err = f.createMachineConfigPool("e2e")
		if err != nil {
			return fmt.Errorf("failed to create Machine Config Pool %s: %w", "e2e", err)
		}
	}
	err = f.createInvalidMachineConfigPool("e2e-invalid")
	if err != nil {
		return fmt.Errorf("failed to create Machine Config Pool %s: %w", "e2e-invalid", err)
	}

	return nil
}

// tearDown performs any tasks necessary to cleanup resources leftover from testing
// and assumes a specific order. All namespaced resources must be cleaned up before
// deleting the cluster-wide resources, like roles, service accounts, or the deployment.
// If we don't properly cleanup resources before deleting CRDs, it leaves resources in a
// terminating state, making them harder to cleanup. When SetUp installed the
// operator through OLM, it uninstalls the operator through OLM instead of
// deleting the manifests. After a SetUp with E2E_SKIP_FRAMEWORK_SETUP=true it
// leaves the operator and its namespace in place.
func (f *Framework) TearDown() error {
	// Stop the pod-log collector first so its log files are flushed and closed
	// before we start deleting resources.
	if f.stopPodLogs != nil {
		f.stopPodLogs()
	}

	if f.operatorSource == operatorInstalled {
		log.Printf("%s=true: leaving the operator in %s in place", SkipFrameworkSetupEnv, f.OperatorNamespace)
		return nil
	}

	// Make sure all scans are cleaned up before we delete the CRDs. Scans should be cleaned up
	// because they're owned by ScanSettingBindings or ScanSuites, which should be cleaned up
	// by each individual test either directly or through deferred cleanup. If the test fails
	// because there are scans that haven't been cleaned up, we could have a bug in the
	// tests.
	err := f.WaitForScanCleanup()
	if err != nil {
		return err
	}

	log.Printf("cleaning up Profile Bundles")
	arch := f.ClusterArchitecture()
	if ExpectsRhcos4ProfileBundle(arch) {
		err = f.cleanUpProfileBundle("rhcos4")
		if err != nil {
			return fmt.Errorf("failed to cleanup rhcos4 profile bundle: %w", err)
		}
	} else {
		log.Printf("skipping rhcos4 ProfileBundle cleanup for architecture %s", arch.String())
	}

	err = f.cleanUpProfileBundle("ocp4")
	if err != nil {
		return fmt.Errorf("failed to cleanup ocp4 profile bundle: %w", err)
	}

	if os.Getenv("SKIP_MCP_SETUP") != "" {
		log.Println("SKIP_MCP_SETUP is set, skipping e2e ScanSettings and MachineConfigPool cleanup")
	} else {
		if f.useTestPools {
			// Delete the lanes' ScanSettings. With -restoreTestPools, also move
			// the lane nodes back to the worker pool and delete the lanes. See
			// tearDownTestPools.
			err = f.tearDownTestPools()
			if err != nil {
				return err
			}
		} else {
			err = f.deleteScanSettings("e2e-default")
			if err != nil {
				return err
			}
			err = f.deleteScanSettings("e2e-default-auto-apply")
			if err != nil {
				return err
			}
			// unlabel nodes
			err = f.restoreNodeLabelsForPool("e2e")
			if err != nil {
				return err
			}
			err = f.cleanUpMachineConfigPool("e2e")
			if err != nil {
				return err
			}
		}
		// e2e-invalid mcp
		err = f.cleanUpMachineConfigPool("e2e-invalid")
		if err != nil {
			return err
		}
	}

	if f.operatorSource == operatorFromCatalog {
		err = f.uninstallOperatorFromCatalog()
		if err != nil {
			return err
		}
	} else {
		// Clean up these resources explicitly in this method because it's guaranteed to run
		// after all the tests execute. It's also safer to clean up resources that require
		// a specific cleanup order explicitly than to rely on Go's defer function. Defer
		// is implemented as a stack, and doesn't guarantee safety across go routines
		// (which may be the case with parallel tests), making it possible for some
		// resources to get cleaned up before others. We don't want that to happen with
		// cluster resources like CRDs, because it will orphan custom resource instances
		// that haven't been cleaned up, yet.
		log.Printf("cleaning up namespaced resources in %s\n", f.OperatorNamespace)
		err = f.cleanUpFromYAMLFile(f.NamespacedManPath)
		if err != nil {
			return err
		}

		log.Println("cleaning up cluster resources")
		err = f.cleanUpFromYAMLFile(&f.globalManPath)
		if err != nil {
			return err
		}
	}

	log.Printf("cleaning up namespace %s\n", f.OperatorNamespace)
	err = f.KubeClient.CoreV1().Namespaces().Delete(context.TODO(), f.OperatorNamespace, metav1.DeleteOptions{})
	if err != nil {
		return fmt.Errorf("failed to cleanup namespace %s: %w", f.OperatorNamespace, err)
	}

	// Verify namespace deletion completes successfully
	// This ensures that all resources, including those with finalizers, are properly cleaned up
	// and that the operator can be deleted without resources getting stuck in terminating state
	log.Printf("Verifying namespace %s deletion \n", f.OperatorNamespace)
	err = f.waitForNamespaceDeletion(f.OperatorNamespace, time.Second*5, time.Minute*5)
	if err != nil {
		return fmt.Errorf("namespace %s deletion did not complete: %w", f.OperatorNamespace, err)
	}
	log.Printf("Namespace %s successfully deleted\n", f.OperatorNamespace)

	return nil
}

// checkInstalledOperator fails right away when f.OperatorNamespace has no
// compliance-operator Deployment to run the suite against.
func (f *Framework) checkInstalledOperator() error {
	const name = "compliance-operator"
	_, err := f.KubeClient.AppsV1().Deployments(f.OperatorNamespace).Get(context.TODO(), name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return fmt.Errorf("no %s Deployment in namespace %s, set %s to the namespace the operator is installed in",
			name, f.OperatorNamespace, TestOperatorNamespaceEnv)
	}
	if err != nil {
		return fmt.Errorf("failed to get the %s Deployment in namespace %s: %w", name, f.OperatorNamespace, err)
	}
	return nil
}

// installOperator installs the operator through OLM and records the install
// for TearDown. When the install fails, it uninstalls through the Subscription
// the install applied, as TearDown would, before it returns the error.
func (f *Framework) installOperator(opts OLMInstallOptions) error {
	inst, err := f.InstallOperatorFromCatalog(opts)
	if err != nil {
		err = fmt.Errorf("failed to install the operator through OLM: %w", err)
		if uerr := f.UninstallOperator(inst); uerr != nil {
			err = errors.Join(err, fmt.Errorf("failed to remove the failed install: %w", uerr))
		}
		return err
	}
	f.olmInstallation = inst
	return nil
}

// uninstallOperatorFromCatalog removes the operator SetUp installed through
// OLM. The operator removes the default ProfileBundles' finalizers, so the
// ProfileBundles have to be gone before it is.
func (f *Framework) uninstallOperatorFromCatalog() error {
	for _, name := range []string{"rhcos4", "ocp4"} {
		pb := &compv1alpha1.ProfileBundle{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: f.OperatorNamespace}}
		if err := f.waitForDeletion(pb, cleanupTimeout); err != nil {
			return err
		}
	}
	return f.UninstallOperator(f.olmInstallation)
}
