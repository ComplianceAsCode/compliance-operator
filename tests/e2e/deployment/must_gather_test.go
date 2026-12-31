package deployment_e2e

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/tests/e2e/framework"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestMustGatherImageWorksAsExpected(t *testing.T) {
	t.Parallel()
	f := framework.Global

	suiteName := framework.GetObjNameFromTest(t)
	scanSettingBindingName := suiteName

	// must-gather only needs some scans and results: bind TailoredProfiles of
	// the small E8 profiles, named after this test.
	tpPlatform := f.ExtendingTailoredProfile(t, suiteName+"-ocp4-e8", "ocp4-e8")
	tpNode := f.ExtendingTailoredProfile(t, suiteName+"-rhcos4-e8", "rhcos4-e8")

	// Create ScanSettingBinding to trigger compliance scans
	scanSettingBinding := &compv1alpha1.ScanSettingBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      scanSettingBindingName,
			Namespace: f.OperatorNamespace,
		},
		Profiles: []compv1alpha1.NamedObjectReference{
			{
				Name:     tpPlatform.Name,
				Kind:     "TailoredProfile",
				APIGroup: "compliance.openshift.io/v1alpha1",
			},
			{
				Name:     tpNode.Name,
				Kind:     "TailoredProfile",
				APIGroup: "compliance.openshift.io/v1alpha1",
			},
		},
		SettingsRef: &compv1alpha1.NamedObjectReference{
			Name:     "default",
			Kind:     "ScanSetting",
			APIGroup: "compliance.openshift.io/v1alpha1",
		},
	}

	err := f.Client.Create(context.TODO(), scanSettingBinding, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Client.Delete(context.TODO(), scanSettingBinding)

	// Wait for the ComplianceSuite scans to complete
	log.Printf("Waiting for ComplianceSuite scans to complete...")
	err = f.WaitForSuiteScansStatusAnyResult(f.OperatorNamespace, scanSettingBindingName, compv1alpha1.PhaseDone, compv1alpha1.ResultNonCompliant, compv1alpha1.ResultInconsistent)
	if err != nil {
		t.Fatalf("Scan did not complete successfully: %v", err)
	}
	log.Printf("ComplianceSuite scans completed")

	// Verify that compliance resources exist before running must-gather
	// If these resources don't exist, must-gather will fail or produce incomplete results
	log.Printf("Verifying compliance resources exist in namespace %s...", f.OperatorNamespace)

	var scans compv1alpha1.ComplianceScanList
	if err := f.Client.List(context.TODO(), &scans, &client.ListOptions{Namespace: f.OperatorNamespace}); err != nil {
		t.Fatalf("Failed to list ComplianceScans: %v", err)
	}
	log.Printf("Found %d ComplianceScans in namespace", len(scans.Items))
	if len(scans.Items) == 0 {
		t.Fatal("No ComplianceScans found - cannot verify must-gather functionality")
	}

	var suites compv1alpha1.ComplianceSuiteList
	if err := f.Client.List(context.TODO(), &suites, &client.ListOptions{Namespace: f.OperatorNamespace}); err != nil {
		t.Fatalf("Failed to list ComplianceSuites: %v", err)
	}
	log.Printf("Found %d ComplianceSuites in namespace", len(suites.Items))
	if len(suites.Items) == 0 {
		t.Fatal("No ComplianceSuites found - cannot verify must-gather functionality")
	}

	var checkResults compv1alpha1.ComplianceCheckResultList
	if err := f.Client.List(context.TODO(), &checkResults, &client.ListOptions{Namespace: f.OperatorNamespace}); err != nil {
		t.Fatalf("Failed to list ComplianceCheckResults: %v", err)
	}
	log.Printf("Found %d ComplianceCheckResults in namespace", len(checkResults.Items))
	if len(checkResults.Items) == 0 {
		t.Fatal("No ComplianceCheckResults found - cannot verify must-gather functionality")
	}

	// Get the must-gather image
	// In upstream, we use an environment variable or default image since there's no CSV
	mustGatherImage := getMustGatherImage(f)
	log.Printf("Must-gather image: %s", mustGatherImage)

	// Create a temporary directory for must-gather output
	mustGatherDir := fmt.Sprintf("/tmp/must-gather-%s", suiteName)
	defer os.RemoveAll(mustGatherDir)

	// Execute must-gather
	log.Printf("Executing must-gather with image %s to directory %s...", mustGatherImage, mustGatherDir)
	mustGatherOutput, err := runOCandGetOutput([]string{
		"adm", "must-gather",
		"--image=" + mustGatherImage,
		"--dest-dir=" + mustGatherDir,
	})
	if err != nil {
		t.Fatalf("Failed to execute must-gather: %v\nOutput: %s", err, mustGatherOutput)
	}

	log.Printf("Must-gather completed successfully")

	// Verify the must-gather output directory exists
	if _, err := os.Stat(mustGatherDir); os.IsNotExist(err) {
		t.Fatalf("Must-gather directory does not exist: %s", mustGatherDir)
	}

	// Verify essential files and directories are present in must-gather output
	failureCount := verifyMustGatherContents(mustGatherDir, f.OperatorNamespace, t)
	if failureCount > 0 {
		t.Fatalf("%d must-gather content verification failures", failureCount)
	}

	log.Printf("Must-gather content verification passed")
}

// getMustGatherImage retrieves the must-gather image to use for the test
// It tries the following in order:
// 1. MUST_GATHER_IMAGE environment variable
// 2. Try to get it from CSV (if OLM is being used)
// 3. Fall back to the default upstream image
func getMustGatherImage(f *framework.Framework) string {
	// Check for environment variable first
	if mgImage := os.Getenv("MUST_GATHER_IMAGE"); mgImage != "" {
		log.Printf("Using must-gather image from MUST_GATHER_IMAGE env var: %s", mgImage)
		return mgImage
	}

	// Try to get from CSV if OLM is present (for OLM deployments)
	if isOLMPresent(f) {
		log.Printf("OLM detected, attempting to get must-gather image from CSV...")
		csvImage, err := getMustGatherImageFromCSV(f)
		if err != nil {
			log.Printf("Failed to get must-gather image from CSV: %v, falling back to default", err)
		} else if csvImage != "" {
			log.Printf("Using must-gather image from CSV: %s", csvImage)
			return csvImage
		}
	} else {
		log.Printf("OLM not detected, skipping CSV image lookup")
	}

	// Fall back to default upstream image
	defaultImage := "quay.io/redhat-user-workloads/ocp-isc-tenant/compliance-operator-must-gather-dev:master"
	log.Printf("Using default must-gather image: %s", defaultImage)
	return defaultImage
}

// isOLMPresent checks if OLM is available in the cluster
// by attempting to list ClusterServiceVersions using the API
func isOLMPresent(f *framework.Framework) bool {
	csvList := &unstructured.UnstructuredList{}
	csvList.SetGroupVersionKind(schema.GroupVersionKind{
		Group:   "operators.coreos.com",
		Version: "v1alpha1",
		Kind:    "ClusterServiceVersionList",
	})

	err := f.Client.List(context.TODO(), csvList, &client.ListOptions{Namespace: f.OperatorNamespace})
	return err == nil
}

// getMustGatherImageFromCSV retrieves the must-gather image reference from the CSV
// Returns an error if CSV doesn't exist or doesn't have the must-gather image
func getMustGatherImageFromCSV(f *framework.Framework) (string, error) {
	// List all CSVs in the operator namespace
	csvList := &unstructured.UnstructuredList{}
	csvList.SetGroupVersionKind(schema.GroupVersionKind{
		Group:   "operators.coreos.com",
		Version: "v1alpha1",
		Kind:    "ClusterServiceVersionList",
	})

	err := f.Client.List(context.TODO(), csvList, &client.ListOptions{Namespace: f.OperatorNamespace})
	if err != nil {
		return "", fmt.Errorf("failed to list CSVs: %w", err)
	}

	if len(csvList.Items) == 0 {
		return "", fmt.Errorf("no CSV found in namespace %s", f.OperatorNamespace)
	}

	// Find the compliance-operator CSV by checking the name prefix
	var csv *unstructured.Unstructured
	for i := range csvList.Items {
		csvItem := &csvList.Items[i]
		if name := csvItem.GetName(); name != "" {
			// CSVs typically have names like "compliance-operator.vX.Y.Z"
			if strings.HasPrefix(name, "compliance-operator") {
				csv = csvItem
				break
			}
		}
	}

	if csv == nil {
		return "", fmt.Errorf("no compliance-operator CSV found in namespace %s", f.OperatorNamespace)
	}

	// Extract the must-gather image from relatedImages
	relatedImages, found, err := unstructured.NestedSlice(csv.Object, "spec", "relatedImages")
	if err != nil {
		return "", fmt.Errorf("failed to get relatedImages from CSV: %w", err)
	}
	if !found {
		return "", fmt.Errorf("relatedImages not found in CSV %s", csv.GetName())
	}

	// Find the must-gather image
	for _, imgObj := range relatedImages {
		img, ok := imgObj.(map[string]interface{})
		if !ok {
			continue
		}
		name, found, err := unstructured.NestedString(img, "name")
		if err != nil || !found {
			continue
		}
		if name == "must-gather" {
			image, found, err := unstructured.NestedString(img, "image")
			if err != nil {
				return "", fmt.Errorf("failed to get image field: %w", err)
			}
			if !found || image == "" {
				return "", fmt.Errorf("must-gather image field is empty in CSV %s", csv.GetName())
			}
			return image, nil
		}
	}

	return "", fmt.Errorf("must-gather image not found in CSV %s relatedImages", csv.GetName())
}

// runOCandGetOutput runs an oc command and returns the output
func runOCandGetOutput(args []string) (string, error) {
	ocPath, err := exec.LookPath("oc")
	if err != nil {
		return "", fmt.Errorf("failed to find oc binary: %v", err)
	}

	cmd := exec.Command(ocPath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("failed to run oc command: %v", err)
	}
	return string(out), nil
}

// findGatherRoot locates the directory that holds the inspect tree. oc adm
// must-gather copies /must-gather into a subdirectory named after the image,
// and that copy is what contains namespaces/.
func findGatherRoot(dir string, depth int) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() == "namespaces" {
			return dir, nil
		}
	}
	if depth == 0 {
		return "", fmt.Errorf("namespaces directory not found under %s", dir)
	}
	var lastErr error
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		found, ferr := findGatherRoot(filepath.Join(dir, entry.Name()), depth-1)
		if ferr == nil {
			return found, nil
		}
		lastErr = ferr
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", fmt.Errorf("namespaces directory not found under %s", dir)
}

// verifyMustGatherContents verifies the gather wrote the standard inspect
// layout: namespaced objects under namespaces/<ns>/<group>/<plural>.yaml.
func verifyMustGatherContents(mustGatherDir, namespace string, t *testing.T) int {
	failureCount := 0

	log.Printf("Verifying must-gather contents in %s", mustGatherDir)

	root, err := findGatherRoot(mustGatherDir, 4)
	if err != nil {
		t.Logf("Failed to locate must-gather resource root: %v", err)
		return 1
	}
	log.Printf("Must-gather resource root: %s", root)

	required := []string{
		fmt.Sprintf("namespaces/%s/core/pods.yaml", namespace),
		fmt.Sprintf("namespaces/%s/core/configmaps.yaml", namespace),
		fmt.Sprintf("namespaces/%s/compliance.openshift.io/compliancescans.yaml", namespace),
		fmt.Sprintf("namespaces/%s/compliance.openshift.io/compliancesuites.yaml", namespace),
		fmt.Sprintf("namespaces/%s/compliance.openshift.io/compliancecheckresults.yaml", namespace),
		"cluster-scoped-resources/apiextensions.k8s.io/customresourcedefinitions/compliancescans.compliance.openshift.io.yaml",
	}
	for _, rel := range required {
		path := filepath.Join(root, rel)
		if _, err := os.Stat(path); err != nil {
			t.Logf("Expected must-gather file %s not found", path)
			failureCount++
			continue
		}
		log.Printf("Found %s", rel)
	}

	return failureCount
}
