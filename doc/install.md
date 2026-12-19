# Installation Guide

[Operators](https://kubernetes.io/docs/concepts/extend-kubernetes/operator/)
extend Kubernetes functionality and must be installed after the cluster is
deployed.

This guide provides multiple ways to install the compliance-operator in an
OpenShift or Kubernetes cluster and assumes you have adminsitrative privileges
on the cluster to create the necessary resources.

By default, the compliance-operator is installed in the `openshift-compliance`
namespace. This guide assumes all required resources are also installed within
that namespace. You may run the operator in another namespace, but you need to
ensure all subsequent resources, like service accounts, operator groups, and
subscriptions also use the same namespace as the operator.

### Deploying:

To deploy the operator using the latest released compliance-operator images available on quay.io, run:
```
$ make deploy
```
Alternately, to deploy the latest release through OLM, run:
```
$ make catalog-deploy
```

### Building and deploying from source:

First set an image repo and tag to use. Make sure that you have permissions to push `compliance-operator*` images (and relevant tag) to the repo.
```
$ export IMAGE_REPO=quay.io/myrepo
$ export TAG=mytag
```
With these set, they will apply to the rest of the Makefile targets. Next, build and push the operator and bundle images by running:
```
$ make images && make push
```
Finally, deploy the operator with the built images,
```
$ make deploy
```
or build a catalog and deploy from OLM:
```
$ make catalog && make catalog-deploy
```

## Deploying with Helm

The repository contains a [Helm](https://helm.sh/) chart that deploys the
compliance-operator. This chart is currently not published to any official
registries and requires that you [install](https://helm.sh/docs/intro/install/)
Helm version v3.0.0 or greater. You're required to run the chart from this
repository.

Make sure you create the namespace prior to running `helm install`:

```
$ kubectl create -f config/ns/ns.yaml
```

Next, deploy a release of the compliance-operator using `helm install` from
`config/helm/`:

```
$ cd config/helm
$ helm install --namespace openshift-compliance --generate-name .
```

The chart defines defaults values in `values.yaml`. You can override these
values in a specific file or supply them to helm using `--set`. For example,
you can run the compliance-operator on EKS using the EKS-specific overrides in
`eks-values.yaml`:

```
$ helm install . --namespace openshift-compliance --generate-name -f eks-values.yaml
```

You can use Helm to uninstall, or delete a release, but Helm does not cleanup
[custom resource
definitions](https://helm.sh/docs/chart_best_practices/custom_resource_definitions/#helm).
You must do this manually if you want to remove the custom resource definitions
required by the compliance-operator.

## Verifying the installation

You can verify the operator deployed successfully by inspecting the cluster service version:

```
$ kubectl get csv --namespace openshift-compliance
```

You should also see a running deployment and pods within the namespace you
created prior to the installation:

```
$ oc get deploy --namespace openshift-compliance
$ oc get pods --namespace openshift-compliance
```

## Watching other namespaces

When its OperatorGroup targets namespaces other than its own
(SingleNamespace and MultiNamespace installs), the operator also handles its
resources in those namespaces. It acts on them with its own service account,
so by default it only scans there and doesn't change the cluster:

| Resource in a watched namespace other than the operator's | Unless the namespace is authorized |
|---|---|
| ComplianceRemediation | not applied, updated or removed; it keeps its state, and its `status.errorMessage` and a warning event say why a change asked through `spec.apply` or `spec.outdated` doesn't happen |
| ComplianceSuite, or ScanSetting, with `autoApplyRemediations` | the suite doesn't run; its status says why |
| `compliance.openshift.io/apply-remediations` annotation on a suite, with or without `remove-outdated` | ignored, with a warning event |
| ComplianceScan | runs only OpenSCAP content of a ProfileBundle in the operator namespace (same image and file), without a TailoredProfile, and with profile and rule IDs made of letters, digits, `_`, `.` and `-`. Other scans end with an error, and the operator deletes the scanner and aggregator pods they started. A scan that already finished keeps its result until it runs again |
| ProfileBundle | parsed only if a ProfileBundle in the operator namespace has the same spec, like the default `ocp4` and `rhcos4` bundles; otherwise it is invalid, with a warning event |

To authorize namespaces, list them in the `AUTHORIZED_NAMESPACES` environment
variable of the operator, separated by commas, or set it to `*` for all the
watched namespaces. With OLM, set it in the Subscription; OLM then restarts the
operator:

```yaml
apiVersion: operators.coreos.com/v1alpha1
kind: Subscription
metadata:
  name: compliance-operator-sub
  namespace: openshift-compliance
spec:
  # ...
  config:
    env:
    - name: AUTHORIZED_NAMESPACES
      value: "team-a,team-b"
```

Without OLM, set it on the operator's Deployment.

Only authorize a namespace if you trust everyone who can create or edit
Compliance Operator resources or ConfigMaps in it, because the operator applies
the remediations of that namespace to the whole cluster. When OLM aggregates the
operator's roles into the `edit` and `admin` roles, that includes every user
with those roles in the namespace. Before authorizing a namespace, review its
ComplianceRemediations, ComplianceSuites, ScanSettings and ProfileBundles: they
take effect once it is authorized. Authorization goes by name: it carries over
to a namespace that is deleted and created again, and `*` also covers
namespaces added to the OperatorGroup later.

When a namespace loses authorization, including when the operator is upgraded
from a version without it, the remediations that the namespace applied stay
applied. So do MachineConfigPools that one of its suites paused to apply
remediations; unpause such a pool with
`oc patch mcp <pool> --type merge -p '{"spec":{"paused":false}}'`. Set the
variable before upgrading if the other namespaces rely on remediations or
tailoring. Scans of other watched namespaces, authorized or not, that are
running during the upgrade may not finish; delete them and their suite creates
them again. Scans refused before their namespace was authorized run again at
their next scheduled run, or when you rerun them with the
`compliance.openshift.io/rescan` annotation.

The operator namespace is always authorized, so OwnNamespace and AllNamespaces
installs are not affected.

## Namespace removal

Many custom resources deployed with the compliance operators use finalizers
to handle dependencies between objects. If the whole operator namespace gets
deleted (e.g., with `oc delete ns openshift-compliance`), the order of deleting
objects in the namespace is not guaranteed. What can happen is that the
operator itself is removed before the finalizers are processed which would
manifest as the namespace being stuck in the `Terminating` state.

It is recommended to remove all custom resources and custom resource defintions
prior to removing the namespace to avoid this issue. The `Makefile` provides a
`tear-down` target that does exactly that.

If the namespace is stuck, you can work around by the issue by hand-editing or
patching any custom resources and removing the `finalizers` attributes
manually.
