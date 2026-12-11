# End to end test documentation

Running e2e ensures various parts of the Compliance Operator are working correctly in a real cluster environment. And we are able to test out new rules and new features using e2e test.
The tests file directories for e2e are under tests/e2e/

`tests/e2e/e2e-tests.go` - contains all the tests we have, we can add new tests to that file.

## How to add a new test

First, the structure for the test is following:

```go
	testExecution{
			Name:       "TestKubeletConfigRemediation",
			IsParallel: false,
			TestFn: func(t *testing.T, f *framework.Framework, ctx *framework.Context, mcTctx *mcTestCtx, namespace string) error {
            ...
            }
    }
```
We can set `IsParallel` to instruct the test run as Parallel or Serial.
Usually, we would set "read-only" tests as parallel and anything that modifies the cluster state as serial.

### Build Content image and create `ProfileBundle`

And then, we will need to have a content image to create a `ProfileBundle` for the e2e test, and we
can either use an existing content image or build one ourselves from your repo.

To build and use your content image, you need go to ComplianceAsCode/content repository.[1]
From the project’s root directory, execute the following command to build the container:

`podman build --no-cache --file Dockerfiles/ocp4_content --tag testcontent .`

You might need build dependencies in [2]
And then, you will need to login and push the built image to your repo, for example:

`podman push testcontent quay.io/username/content_repo:testcontent`

[1] https://github.com/openshift/compliance-operator/stargazers
[2] https://complianceascode.readthedocs.io/en/latest/manual/developer/02_building_complianceascode.html#installing-build-dependencies

Now we have the content image in a public repository on `quay.io/username/content_repo:testcontent`.

We can have following code to create ProfileBundle:

```go
                const baselineImage = "quay.io/username/content_repo:testcontent"
				pbName := getObjNameFromTest(t)
				prefixName := func(profName, ruleBaseName string) string { return profName + "-" + ruleBaseName }

				ocpPb := &compv1alpha1.ProfileBundle{
					ObjectMeta: metav1.ObjectMeta{
						Name:      pbName,
						Namespace: namespace,
					},
					Spec: compv1alpha1.ProfileBundleSpec{
						ContentImage: baselineImage,
						ContentFile:  ocpContentFile,
					},
				}
				if err := f.Client.Create(goctx.TODO(), ocpPb, getCleanupOpts(ctx)); err != nil {
					return err
				}
				if err := waitForProfileBundleStatus(t, f, namespace, pbName, compv1alpha1.DataStreamValid); err != nil {
					return err
				}

```

### Create `TailoredProfile`

Now we have the profile bundle ready, let's create an `TailoredProfile` as well.
We have following code for example to create a `TailoredProfile`:

```go
				suiteName := "kubeletconfig-test-node"
				scanName := "kubeletconfig-test-node-e2e"

				tp := &compv1alpha1.TailoredProfile{
					ObjectMeta: metav1.ObjectMeta{
						Name:      suiteName,
						Namespace: namespace,
					},
					Spec: compv1alpha1.TailoredProfileSpec{
						Title:       "kubeletconfig-Test",
						Description: "A test tailored profile to kubeletconfig remediation",
						EnableRules: []compv1alpha1.RuleReferenceSpec{
							{
								Name:      prefixName(pbName, requiredRule),
								Rationale: "To be tested",
							},
						},
						SetValues: []compv1alpha1.VariableValueSpec{
							{
								Name:      prefixName(pbName, "var-kubelet-evictionhard-imagefs-available"),
								Rationale: "Value to be set",
								Value:     "20%",
							},
						},
					},
				}
				mcTctx.ensureE2EPool()
				createTPErr := f.Client.Create(goctx.TODO(), tp, getCleanupOpts(ctx))
				if createTPErr != nil {
					return createTPErr
				}
```

If you notice the code above, `mcTctx.ensureE2EPool()` is optional, 
so this creates a single node sub-pool and labled as `pools.operator.machineconfiguration.openshift.io/e2e`
from a random worker node. This will significantly speed up the e2e 
testing time if the test contains remediations that will cause the node
to reboot, such as A machine config remediation as there is only one 
node that needs to be rebooted.


### Create `ScanSettingBinding`

Then we can create an `ScanSettingBinding`, the code is as following:

```go
				ssb := &compv1alpha1.ScanSettingBinding{
					ObjectMeta: metav1.ObjectMeta{
						Name:      suiteName,
						Namespace: namespace,
					},
					Profiles: []compv1alpha1.NamedObjectReference{
						{
							APIGroup: "compliance.openshift.io/v1alpha1",
							Kind:     "TailoredProfile",
							Name:     suiteName,
						},
					},
					SettingsRef: &compv1alpha1.NamedObjectReference{
						APIGroup: "compliance.openshift.io/v1alpha1",
						Kind:     "ScanSetting",
						Name:     "e2e-default-auto-apply",
					},
				}
    			err = f.Client.Create(goctx.TODO(), ssb, getCleanupOpts(ctx))
				if err != nil {
					return err
				}
```

Because in the last section, we created sub `MachineConfigPool`, we 
need to use `e2e-default-auto-apply` as our `ScanSetting`, if there wasn't a
sub `MachineConfigPool`, we can use `default-auto-apply` as our  
`ScanSetting` instead.


### Run the test and wait for the remediation to be applied

Finally, we have following code to check if the test has been successfully run:

```go
	// Ensure that all the scans in the suite have finished and are marked as Done
				err = waitForSuiteScansStatus(t, f, namespace, suiteName, compv1alpha1.PhaseDone, compv1alpha1.ResultNonCompliant)
				if err != nil {
					return err
				}

				// We need to check that the remediation is auto-applied and save
				// the object so we can delete it later
				remName := prefixName(scanName, requiredRule)
				waitForGenericRemediationToBeAutoApplied(t, f, remName, namespace)

				err = reRunScan(t, f, scanName, namespace)
				if err != nil {
					return err
				}

				// Scan has been re-started
				E2ELogf(t, "Scan phase should be reset")
				err = waitForSuiteScansStatus(t, f, namespace, suiteName, compv1alpha1.PhaseRunning, compv1alpha1.ResultNotAvailable)
				if err != nil {
					return err
				}

				// Ensure that all the scans in the suite have finished and are marked as Done
				E2ELogf(t, "Let's wait for it to be done now")
				err = waitForSuiteScansStatus(t, f, namespace, suiteName, compv1alpha1.PhaseDone, compv1alpha1.ResultCompliant)
				if err != nil {
					return err
				}
				E2ELogf(t, "scan re-run has finished")

				// Now the check should be passing
				checkResult := compv1alpha1.ComplianceCheckResult{
					ObjectMeta: metav1.ObjectMeta{
						Name:      fmt.Sprintf("%s-kubelet-eviction-thresholds-set-hard-imagefs-available", scanName),
						Namespace: namespace,
					},
					ID:       "xccdf_org.ssgproject.content_rule_kubelet_eviction_thresholds_set_hard_imagefs_available",
					Status:   compv1alpha1.CheckResultPass,
					Severity: compv1alpha1.CheckResultSeverityMedium,
				}
				err = assertHasCheck(f, suiteName, scanName, checkResult)
				if err != nil {
					return err
				}

				E2ELogf(t, "The test succeeded!")
```

Noted that, in the example we used `waitForGenericRemediationToBeAutoApplied(t, f, remName, namespace)`, 
this will check if the remediation is auto-applied, and it will also wait for the `MachineConfigPool` to get updated. If the the remediaiton you are testing is a `MachineConfig` remediation, you can also use
`waitForRemediationToBeAutoApplied`. This will the correct `MachineConfig` object has been generated
by the remediaiton.

## How to run e2e test on your local cluster

In order to run e2e test on your local cluster, from the project’s root directory,
execute the following command:

`make e2e E2E_GO_TEST_FLAGS="-v -timeout 45m -run TestE2E/Parallel_tests/<testname>"`

## Running suites against an operator installed through OLM

Release testing installs the operator from an index (FBC) image through OLM
instead of from the manifests in this repository. The framework's `SetUp` and
`TearDown` can run a suite against such an operator: they read the variables
below in every suite, and `make` passes them to the tests whether you set them
on its command line or in the environment. The scan-config, tailoring and
parsing suites (`make e2e-scan-config`, `make e2e-tailoring`,
`make e2e-parsing` and the `-critical` variants) need nothing else from a
manifest deploy, so they are the ones to run this way. The remediation suite
refuses the variables for now: its MachineConfigPool lanes need the operator
on nodes the tests don't reboot, and `SetUp` arranges that by editing the
Deployment in the manifests. An OLM install would have to do it through the
Subscription, which is left for a follow-up.

Pull request CI does not set these variables: its jobs keep deploying the
operator built from the pull request with the manifests, once per job. The
variables are for jobs that test an operator from a catalog, such as release
testing from an index image, and such a job installs what the catalog carries
rather than a pull request build.

### Use an operator that is already installed

Set `E2E_SKIP_FRAMEWORK_SETUP=true` and `TEST_OPERATOR_NAMESPACE` to the
namespace the operator runs in:

```console
$ make e2e-scan-config E2E_SKIP_FRAMEWORK_SETUP=true TEST_OPERATOR_NAMESPACE=openshift-compliance
```

`SetUp` never deploys, changes or deletes the operator. Before the tests it
checks that the `compliance-operator` Deployment exists in that namespace (and
fails right away if there is none), creates the `co-metrics-client`
ClusterRole and ClusterRoleBinding and the `metrics-token` Secret the metrics
tests use, waits for the Deployment to be available, and waits for the `ocp4`
ProfileBundle, and `rhcos4` on architectures that ship it, to be `VALID`. It
doesn't create the e2e MachineConfigPools or ScanSettings, and doesn't turn on
`debug` in the operator's default ScanSettings, so scan pods go away when their
scan is done. After the tests, `TearDown` leaves the operator, its namespace
and the metrics resources in place.

The cluster needs:

* the operator running in `TEST_OPERATOR_NAMESPACE`, with the ProfileBundles
  and the `default` ScanSetting it creates at startup;
* that namespace labeled like [config/ns/ns.yaml](../config/ns/ns.yaml)
  (privileged pod security, `openshift.io/cluster-monitoring: "true"`), as
  the operator's install instructions ask;
* `CONTENT_IMAGE` and `BROKEN_CONTENT_IMAGE` in the environment of the test
  run, which the `make` targets set, since the tests create their own
  ProfileBundles from them.

`TestSingleScanSucceeds` in scan-config checks exact per-scan metric counters,
which only hold the first time it runs against an operator process. On a
cluster you keep, restart the operator pod before running scan-config again.

The rosa and upgrade suites read `E2E_SKIP_FRAMEWORK_SETUP` too, with their
own meaning: see their `TestMain`.

### Install the operator through OLM first

Set `E2E_INSTALL_METHOD=subscription` and `E2E_OLM_SOURCE` to the name of a
CatalogSource, for example one created from the index image under test:

```console
$ cat <<EOF | oc apply -f -
apiVersion: operators.coreos.com/v1alpha1
kind: CatalogSource
metadata:
  name: compliance-operator-index
  namespace: openshift-marketplace
spec:
  sourceType: grpc
  image: <index image>
EOF
$ oc wait catalogsource/compliance-operator-index -n openshift-marketplace \
    --for=jsonpath='{.status.connectionState.lastObservedState}'=READY --timeout=10m
$ make e2e-scan-config E2E_INSTALL_METHOD=subscription E2E_OLM_SOURCE=compliance-operator-index \
    E2E_OLM_CHANNEL=stable TEST_OPERATOR_NAMESPACE=openshift-compliance
```

Instead of deploying the manifests, `SetUp` creates the namespace if needed,
an OperatorGroup unless the namespace has one, and a `compliance-operator`
Subscription to the CatalogSource in `E2E_OLM_SOURCE_NAMESPACE` (default
`openshift-marketplace`) on the channel `E2E_OLM_CHANNEL` (default: the
package's default channel). It waits up to 30 minutes, as for a manifest
install, for the CSV the Subscription installed to reach `Succeeded` and for
that CSV's Deployments to be available, and then goes on as after a manifest
deploy: unless `SKIP_MCP_SETUP` is set, it creates the e2e MachineConfigPools
and ScanSettings and turns on `debug` in the default ScanSettings. `SetUp`
checks `E2E_OLM_SOURCE` before it changes anything, and if the install fails
it uninstalls through the Subscription, as `TearDown` would, before it fails.

`TearDown` cleans up the same way as after a manifest deploy, except that it
uninstalls the operator through OLM instead of deleting the manifests: it
deletes the default ProfileBundles, the Subscription, the CSV, the
OperatorGroup if `SetUp` created it, and the namespace, even if the namespace
existed before `SetUp`. OLM leaves the CRDs in place, so a later run that
deploys the manifests on the same cluster fails to create them
(`AlreadyExists`): delete the `compliance.openshift.io` CRDs before such a run.

Like a manifest deploy, each suite installs and removes its own operator. When
several suites run one after the other on the same cluster, set
`E2E_CLEANUP_ON_ERROR=true` so that a failed suite removes its operator too.
To install once for several suites, install the operator with any tool and run
each suite with `E2E_SKIP_FRAMEWORK_SETUP=true`.

Tests that install the operator themselves can use the framework's
`InstallOperatorFromCatalog` and `UninstallOperator`.
