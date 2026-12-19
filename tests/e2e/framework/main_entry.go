package framework

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/go-logr/logr"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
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

func (f *Framework) SetUp() error {
	log.Printf("switching to %s directory to setup and execute tests", f.projectRoot)
	err := os.Chdir(f.projectRoot)
	if err != nil {
		return fmt.Errorf("failed to change directory to project root: %w", err)
	}

	err = f.ensureTestNamespaceExists()
	if err != nil {
		return fmt.Errorf("unable to create or use namespace %s for testing: %w", f.OperatorNamespace, err)
	}

	// Start streaming pod logs to $ARTIFACT_DIR as early as possible so that
	// short-lived scan pods are captured before the operator reaps them. No-op
	// when ARTIFACT_DIR is unset (local runs).
	f.stopPodLogs = f.StartPodLogCollector()

	log.Printf("creating cluster resources in %s", f.globalManPath)
	err = f.createFromYAMLFile(&f.globalManPath)
	if err != nil {
		return fmt.Errorf("failed to setup test resources: %w", err)
	}

	// The operator's TLS security profile watcher watches the APIServer
	// resource of config.openshift.io, which a plain Kubernetes cluster
	// doesn't serve; a stub of it keeps the operator running there.
	if !f.isOnOpenShift() {
		if err := f.ensureStubAPIServer(); err != nil {
			return fmt.Errorf("creating the stub APIServer resource: %w", err)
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

	if ExpectsRhcos4ProfileBundle(arch) && f.isOnOpenShift() {
		err = f.WaitForProfileBundleStatus("rhcos4", compv1alpha1.DataStreamValid)
		if err != nil {
			return err
		}
	} else {
		log.Printf("skipping rhcos4 ProfileBundle wait for architecture %s", arch.String())
	}

	if !f.isOnOpenShift() {
		// The operator's generic platform creates no default ProfileBundles,
		// so the tests provide the ocp4 bundle themselves, with the content
		// image the run was given.
		contentImage := os.Getenv("CONTENT_IMAGE")
		if contentImage == "" {
			return fmt.Errorf("the CONTENT_IMAGE environment variable is not set")
		}
		if err := f.ensureProfileBundle("ocp4", f.OperatorNamespace, contentImage); err != nil {
			return err
		}
	}

	err = f.WaitForProfileBundleStatus("ocp4", compv1alpha1.DataStreamValid)
	if err != nil {
		return err
	}

	// With WithTenantNamespaces, make the operator watch the tenant
	// namespaces now that it runs and its own ProfileBundles are parsed.
	if len(f.tenantNamespaceNames) > 0 {
		if err := f.setupTenantNamespaces(); err != nil {
			return err
		}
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

// stubAPIServerCRDYAML is a minimal APIServer CRD of config.openshift.io:
// enough for the operator's TLS security profile watcher to watch something
// on a plain Kubernetes cluster, where the real API doesn't exist. Everything
// the operator reads from it falls back to secure defaults on an empty spec.
const stubAPIServerCRDYAML = `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: apiservers.config.openshift.io
spec:
  group: config.openshift.io
  scope: Cluster
  names:
    plural: apiservers
    singular: apiserver
    kind: APIServer
  versions:
    - name: v1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          x-kubernetes-preserve-unknown-fields: true
      subresources:
        status: {}
`

// stubAPIServerYAML is the cluster object of the stub APIServer resource.
const stubAPIServerYAML = `
apiVersion: config.openshift.io/v1
kind: APIServer
metadata:
  name: cluster
spec: {}
`

// ensureStubAPIServer applies the stub APIServer resource, waiting for its
// CRD to be established before creating the object, and ignoring whether they
// exist already.
func (f *Framework) ensureStubAPIServer() error {
	log.Print("creating the stub APIServer resource of config.openshift.io")
	if _, err := f.applyYAMLTolerantly(stubAPIServerCRDYAML); err != nil {
		return err
	}
	// The object can only be created once the API server serves the CRD,
	// which takes a moment after the CRD is created.
	err := wait.PollImmediate(time.Second, time.Minute, func() (bool, error) {
		return f.applyYAMLTolerantly(stubAPIServerYAML)
	})
	if err != nil {
		return fmt.Errorf("waiting for the stub APIServer to be servable: %w", err)
	}
	return nil
}

// applyYAMLTolerantly applies a YAML string and reports whether every document
// exists now: a document that exists already counts as applied, and one whose
// kind the API server doesn't serve yet (a CRD that isn't established) just
// isn't applied yet.
func (f *Framework) applyYAMLTolerantly(y string) (bool, error) {
	documents, err := f.readYAML([]byte(y))
	if err != nil {
		return false, err
	}
	for _, d := range documents {
		obj, err := unmarshalJSON(d)
		if err != nil {
			return false, err
		}
		obj.SetNamespace(f.OperatorNamespace)
		err = f.Client.CreateWithoutCleanup(context.TODO(), obj)
		if err == nil || apierrors.IsAlreadyExists(err) {
			continue
		}
		if runtime.IsNotRegisteredError(err) || meta.IsNoMatchError(err) ||
			strings.Contains(err.Error(), "the server could not find the requested resource") {
			// The kind isn't served yet, or the client's cached discovery
			// hasn't seen it; forget the cache so the next attempt sees it.
			f.schemeMutex.Lock()
			f.restMapper.Reset()
			f.schemeMutex.Unlock()
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// deleteStubAPIServer removes the stub APIServer resource. Deleting its CRD
// removes the cluster object with it. It ignores whether they exist: on a
// plain Kubernetes cluster only SetUp creates them.
func (f *Framework) deleteStubAPIServer() {
	documents, err := f.readYAML([]byte(stubAPIServerCRDYAML))
	if err != nil {
		log.Printf("reading the stub APIServer CRD: %v", err)
		return
	}
	for _, d := range documents {
		obj, err := unmarshalJSON(d)
		if err != nil {
			log.Printf("reading the stub APIServer CRD: %v", err)
			continue
		}
		obj.SetNamespace(f.OperatorNamespace)
		if err := f.Client.Delete(context.TODO(), obj); err != nil && !apierrors.IsNotFound(err) {
			log.Printf("deleting the stub APIServer CRD: %v", err)
		}
	}
}

// TearDown performs any tasks necessary to cleanup resources leftover from testing
// and assumes a specific order. All namespaced resources must be cleaned up before
// deleting the cluster-wide resources, like roles, service accounts, or the deployment.
// If we don't properly cleanup resources before deleting CRDs, it leaves resources in a
// terminating state, making them harder to cleanup.
func (f *Framework) TearDown() error {
	// Stop the pod-log collector first so its log files are flushed and closed
	// before we start deleting resources.
	if f.stopPodLogs != nil {
		f.stopPodLogs()
	}

	// Delete the tenant namespaces while the operator still runs: their
	// objects' finalizers need it to clean up the workloads it created in
	// the operator namespace.
	if err := f.teardownTenantNamespaces(); err != nil {
		return err
	}

	// Undo what SetUp did outside the operator namespace on a plain
	// Kubernetes cluster, best effort: the stub APIServer resource is only
	// there for the operator's TLS watcher.
	if !f.isOnOpenShift() {
		f.deleteStubAPIServer()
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
