package framework

import "time"

const (
	RetryInterval                 = time.Second * 5
	Timeout                       = time.Minute * 30
	TestPoolName                  = "e2e"
	maxRetries                    = 5
	cleanupTimeout                = time.Minute * 5
	cleanupRetryInterval          = time.Second * 1
	workerPoolName                = "worker"
	testInvalidPoolName           = "e2e-invalid"
	machineOperationRetryInterval = time.Second * 10
	machineOperationTimeout       = time.Minute * 25
	RhcosContentFile              = "ssg-rhcos4-ds.xml"
	OcpContentFile                = "ssg-ocp4-ds.xml"
	UnexistentResourceContentFile = "ocp4-unexistent-resource.xml"
	CelContentFile                = "cel-content.yaml"
	PrometheusTestSA              = "prometheus-query-sa"
	FedoraTestImage               = "registry.fedoraproject.org/fedora:latest"
	// clusterSingletonName is the name of OpenShift's cluster-scoped config
	// and operator singletons, such as the APIServer and the KubeAPIServer.
	clusterSingletonName = "cluster"
)
