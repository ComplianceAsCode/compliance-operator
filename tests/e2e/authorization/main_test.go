package authorization_e2e

import (
	"fmt"
	"log"
	"os"
	"testing"

	"github.com/ComplianceAsCode/compliance-operator/tests/e2e/framework"
)

var contentImagePath string
var foreignContentImagePath string
var ctrlContentImagePath string

// The foreign and control content images of the tests: content images that
// no ProfileBundle of the operator namespace provides by default, one for
// the bundles and scans of the tenant namespaces and one for the control
// bundles and scans of the operator namespace. They must differ from each
// other and from CONTENT_IMAGE; their content needn't differ, because what
// the operator checks is which image provides it. The defaults are two
// published content images; when the content image is the CI-built test
// content, all three differ. The control image may equal either of the
// others: the control it feeds then degrades to a scan of the default
// content, which the case logs.
const (
	defaultForeignContentImage = "ghcr.io/complianceascode/k8scontent:latest"
	defaultCtrlContentImage    = "quay.io/redhat-user-workloads/ocp-isc-tenant/compliance-operator-content-dev:master"
)

// readContentImages reads and validates the content images before the
// fixture changes anything: exiting after SetUp would leave the cluster
// changed with nothing cleaning it up.
func readContentImages() {
	contentImagePath = os.Getenv("CONTENT_IMAGE")
	if contentImagePath == "" {
		fmt.Println("Please set the 'CONTENT_IMAGE' environment variable")
		os.Exit(1)
	}

	foreignContentImagePath = os.Getenv("FOREIGN_CONTENT_IMAGE")
	if foreignContentImagePath == "" {
		foreignContentImagePath = defaultForeignContentImage
	}
	if foreignContentImagePath == contentImagePath {
		fmt.Println("FOREIGN_CONTENT_IMAGE must differ from CONTENT_IMAGE;" +
			" the tests need a content image no ProfileBundle of the operator namespace provides by default")
		os.Exit(1)
	}

	ctrlContentImagePath = os.Getenv("CTRL_CONTENT_IMAGE")
	if ctrlContentImagePath == "" {
		ctrlContentImagePath = defaultCtrlContentImage
	}
}

// TestMain sets the operator up to watch two tenant namespaces besides its
// own, like a MultiNamespace install, and runs the authorization tests
// against it. See framework.WithTenantNamespaces for what the fixture does.
func TestMain(m *testing.M) {
	readContentImages()

	f := framework.NewFramework(framework.WithTenantNamespaces("tenant-a", "tenant-b"))
	err := f.SetUp()
	if err != nil {
		log.Fatal(err)
	}

	exitCode := m.Run()

	// Leave the operator as the manifests deploy it, even when the run fails
	// and the fixtures stay for debugging. TearDown repeats this, but only
	// runs when the run passed or cleanupOnError is set.
	if err := f.SetAuthorizedNamespaces(); err != nil {
		log.Printf("unsetting %s failed: %v", framework.AuthorizedNamespacesEnvVar, err)
	}

	if exitCode == 0 || (exitCode > 0 && f.CleanUpOnError()) {
		if err = f.TearDown(); err != nil {
			log.Fatal(err)
		}
	}
	os.Exit(exitCode)
}
