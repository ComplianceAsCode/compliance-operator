# Access Control (RBAC)

The Compliance Operator (CO) acts on its custom resources with its own
privileged ServiceAccount. Anyone who can write some of these CRs can therefore
trigger cluster-wide actions. CO ships persona ClusterRoles so admins can grant
access deliberately.

## Persona roles

| ClusterRole | Grants | Escalating | Aggregated |
|---|---|---|---|
| `compliance-operator-viewer` | Read all CO CRs | No | `view` → `edit` → `admin` |
| `compliance-operator-scan-admin` | Manage ScanSettingBindings, TailoredProfiles; patch scans (rescan); read ScanSettings | **Yes** (scans run privileged pods) | No |
| `compliance-operator-remediation-approver` | Approve (`spec.apply`) existing remediations; manage ScanSettings/Bindings | **Yes** (can reboot nodes, change shared infra) | No |
| `compliance-operator-content-admin` | Manage ProfileBundles and CustomRules | **Yes** (its content image runs on every scanned node; its content decides which remediations are generated) | No |

None of the personas can create remediations or write `*/status`.

## Risks of the escalating roles

Binding any escalating role lets the subject influence cluster-wide behavior.
Bind them **only** to trusted users, with a `RoleBinding` in the operator
namespace (plus watched namespaces for Single/MultiNamespace installs). Never
use a `ClusterRoleBinding` and never bind them to cluster `edit`/`admin`.
Do not combine `content-admin` with the other two.

```
oc create rolebinding co-approvers -n openshift-compliance \
  --clusterrole=compliance-operator-remediation-approver --user=<user>
```

Notes:

- `scan-admin` cannot write ScanSettings, but a ScanSettingBinding references one
  by name, and scans bound to a ScanSetting with `autoApplyRemediations` apply
  their remediations without approval. The operator creates one,
  `default-auto-apply`, only in the operator namespace; `remediation-approver`
  can create more. In a namespace with such a ScanSetting, bind `scan-admin`
  only to users trusted with auto-apply.
- `scan-admin` can patch any field of a scan, not only the rescan annotation
  (RBAC can't limit a patch to annotations). The operator checks the content
  fields before it starts pods. A scan's `nodeSelector`, however, decides which
  pool its approved MachineConfig and KubeletConfig remediations go to, so
  changing it moves them to another pool.
- `content-admin` can point a ProfileBundle at any image. The operator runs it
  (without a service account token) in the pods of every scan that uses the
  bundle, including node scan pods, which use the host network of each scanned
  node. The content decides which host files the scanner reads and which
  remediations are generated, and those carry valid digests. Scans bound
  to a ScanSetting with `autoApplyRemediations` (such as `default-auto-apply`)
  apply them without anyone approving them, and a changed ProfileBundle reaches
  the scans of existing bindings. Treat the holder as having node-level access.
- The suite annotations `compliance.openshift.io/apply-remediations` and
  `remove-outdated` need `patch` on `compliancesuites`, which no persona has
  (RBAC can't limit a patch to annotations). The approver applies remediations
  one by one through `spec.apply`. For MachineConfig remediations that means one
  node rollout per change unless the pool is paused first.

## Deprecated per-CRD roles

`<crd>-editor-role` / `<crd>-viewer-role` remain for backwards compatibility,
carry a `compliance.openshift.io/deprecated` annotation and are not aggregated.
The editor roles grant write on CO CRs and are as escalating as the personas
above, so bind them with the same care or, better, migrate to the persona roles.

## OLM v0 role aggregation

OLM v0 generates `<crd>-<version>-admin|edit|view` roles and aggregates them
into `edit`/`admin`. **While this is on, anyone with `edit` or `admin` in a
namespace can write CO CRs there. Installing the persona roles does not take
that access away.**

To remove it, disable aggregation:

```
oc patch olmconfig cluster --type=merge \
  -p '{"spec":{"features":{"roleAggregation":{"disable":true}}}}'
```

Then grant the persona roles explicitly. Check what a namespace editor can do:

```
oc auth can-i create scansettingbindings.compliance.openshift.io -n <ns> --as=<editor>
oc auth can-i patch complianceremediations.compliance.openshift.io -n <ns> --as=<editor>
```

With aggregation off, `edit`/`admin` keep read access to CO CRs through the
aggregated viewer role, and lose write access.

## Tenant namespaces

In SingleNamespace and MultiNamespace installs, the operator also watches
namespaces other than its own: tenant namespaces. OwnNamespace and
AllNamespaces installs have none; this section doesn't apply to them, whatever
the policy.

### Policy

The operator's environment variable `TENANT_NAMESPACE_POLICY` sets when tenant
namespaces are restricted:

| Value | Restricted |
|---|---|
| `auto` (default, also when unset) | While the built-in `edit` or `admin` ClusterRole can write CO resources |
| `restricted` | Always |
| `unrestricted` | Never |
| Any other value | Always. The operator logs the value. |

With `auto`:

- "Can write" means a rule of `edit` or `admin` grants `create`, `update`,
  `patch`, `delete`, `deletecollection` or `*` on a `compliance.openshift.io`
  resource or subresource. OLM v0 role aggregation adds such rules (see
  [OLM v0 role aggregation](#olm-v0-role-aggregation)).
- Tenant namespaces are also restricted until the first check, and while the
  roles can't be read or don't exist.
- The operator reads both roles at start-up and every 30 seconds. It can `get`
  only these two ClusterRoles. When tenant namespaces become restricted or stop
  being restricted (the lift), it reconciles their objects again.

### While restricted

| Object | In tenant namespaces |
|---|---|
| ProfileBundle | Parsed only if its spec equals that of the ProfileBundle of the same name in the operator namespace, or its `contentImage` is the operator's default content image. Otherwise its status says why. |
| ScanSettingBinding | Takes `contentImage` and `contentFile` from the ProfileBundle of the same name in the operator namespace. `autoApplyRemediations` and `autoUpdateRemediations` of its ScanSetting are held back: the generated suite doesn't get them, and the `AutoRemediationHeldBack` condition says why. |
| ComplianceScan | Runs only the content of `VALID` ProfileBundles of the operator namespace. Refused with `scannerType: CEL` (CEL rules and CustomRules). |
| ComplianceRemediation | Not applied, updated or removed. Objects applied earlier stay. `spec.apply` is kept at the application state (`true` if `Applied` or `Outdated`, else `false`): a change is set back, with a `TenantNamespaceRestricted` event. `status.errorMessage` says so. |
| ComplianceSuite | The `apply-remediations` and `remove-outdated` annotations are removed, with an event. `autoApplyRemediations` and `autoUpdateRemediations` have no effect, and no MachineConfigPool is paused. |
| TailoredProfile | `setValues` are checked against the Variable of the same name in the operator namespace: its type, and, if it has selections, the value must be one of them or its default value. The tailoring uses that Variable's ID. Variables the operator namespace doesn't have can't be set. |

Each refusal and revert says why tenant namespaces are restricted, and what to
change.

### When not restricted

Tenant namespaces work like the operator namespace: their scans and bindings
use the ProfileBundles of their own namespace, CEL scans run, and remediations
are applied as approved. Three things stay:

- A scan of a tenant namespace can't have the name of a scan of the operator
  namespace, and takes only the results of its own namespace (not with
  `unrestricted`).
- CEL scans use only CustomRules and the Rules that the parser of a `VALID`
  ProfileBundle of the namespace wrote (the bundle labels and owns them). A
  scan whose TailoredProfile or Profile selects another Rule is refused; a scan
  waits while the bundle of its Rules is being parsed.
- Leftovers from while restricted stay inert (below).

### Leftovers from while restricted

What the users of a tenant namespace wrote while it was restricted doesn't take
effect at the lift. While restricted, the operator records in the object's
status, which only it can write, what it refused or held back:

| Object | Recorded while restricted | After the lift |
|---|---|---|
| ProfileBundle | `status.restrictedGeneration`, if its content was refused | Not parsed or used until its spec changes or it is re-created. |
| CustomRule | `status.restrictedGeneration` | Phase `Error`; CEL scans whose TailoredProfile enables it are refused, until it changes or is re-created. |
| ScanSettingBinding | `status.restrictedAutoApply`: the generations of the binding and its ScanSetting, and the ScanSetting's UID, if auto-apply was held back | Auto-apply stays held back until the ScanSetting or the binding changes. |
| ComplianceSuite | `status.restrictedGeneration`, if it has `autoApplyRemediations` or `autoUpdateRemediations` | They have no effect until the suite changes. The annotations, set since, work. |

- Objects created or changed after the lift are used; the record is cleared.
- At the lift, the ProfileBundles that tenant namespaces may use are parsed
  again, which writes their Profiles, Rules and Variables again from their
  content, with the bundle's label and owner; labels and annotations that users
  added are kept.
- Changing only labels or annotations doesn't count: change the spec (for a
  binding, `profiles` or `settingsRef`), or delete and re-create the object.
- When tenant namespaces are restricted again, the operator records again.
- Nothing is recorded while the roles can't be read or weren't checked yet, or
  for an unknown policy value: tenant namespaces are restricted then, but a
  passing failure or a typo doesn't leave content inert.
- Approvals set back while restricted stay unset: approve the remediation again.

### Custom content for tenant namespaces

- While restricted, tenant namespaces run only content that a cluster
  administrator put in the operator namespace:
  1. Create the ProfileBundle in the operator namespace.
  2. Create a ProfileBundle with the same name and spec in the tenant
     namespace. It is parsed there, so its profiles can be bound, and the scans
     of the namespace run the content of the operator namespace's bundle.
- When not restricted, a user with `compliance-operator-content-admin` in the
  tenant namespace creates ProfileBundles and CustomRules there.

### Setting the policy

The operator reads the variable at start-up.

- OLM: add it to `spec.config.env` of the Subscription, next to any entries
  already there. OLM then restarts the operator with it.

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
      - name: TENANT_NAMESPACE_POLICY
        value: restricted
  ```

- Helm: `--set tenantNamespacePolicy=restricted`.

Notes:

- With `unrestricted`, anyone who can write CO resources in a tenant namespace
  can do there what `content-admin` and `remediation-approver` do, until role
  aggregation is off (see [Limitations](#limitations)).
- If tenant namespaces become restricted while a suite of a tenant namespace
  applies remediations, a MachineConfigPool can stay paused. Unpause it by
  hand.

## Integrity checks

- **Remediation payloads.** The operator records a digest of `spec.current`
  (and `spec.outdated`) together with the scan name in
  `status.currentPayloadDigest` / `outdatedPayloadDigest`. Only the operator can
  write `status`. Apply and unapply are refused (`Error`) if the payload or the
  scan label changed after the digest was recorded. Rerunning the scan puts the
  generated payload and labels back, and an approved remediation stays approved
  if the scan still generates the payload that was approved. If the scan
  generates another payload, the approval stays as long as the payload the
  remediation applies is unchanged; the remediation then becomes
  `Outdated`, as on any content update. A remediation
  without a digest (for example one created by hand, or created by an older
  operator and not yet re-scanned) is not applied; `status.errorMessage` says
  what to do. Rerun the scan to get a digest recorded. An approved remediation
  stays approved if the rerun generates the same payload; otherwise approve it
  again. Unapplying needs the digest too when it deletes an object the operator
  created (KubeletConfigs and objects the operator did not create are never
  deleted). A remediation that an older operator applied and that the scan no
  longer generates (its rule or fix was removed) never gets a digest, so the
  operator doesn't unapply it: delete the object it created by hand.
- **Remediation parts.** A rule whose fix has several objects gets one
  remediation per object: `<name>`, `<name>-1`, `<name>-2`, …. Approving or
  unapproving one does the same for the others, and for no other remediation.
- **Values.** A TailoredProfile value can't change which objects a remediation
  creates (their number, kind, name or namespace): if it would, the scan
  generates no remediation for the rule and records a `CannotRemediate` event.
  A value does change what the objects contain, so review the remediation
  before approving it.
- **Scan content.** A scan's `contentImage` and `content` must match a
  ProfileBundle in the scan's namespace that is `VALID` (parsed successfully).
  This is checked before the scan pods are started and again before the
  aggregator pod is. While a matching bundle is still being parsed, the scan
  waits; `status.errormsg` and a `WaitingForProfileBundle` event name the
  bundle. A scan whose matching bundles are all `INVALID`, or that matches none,
  is set to `ERROR`, and no pod is started from content that fails the check.
  Scans that already finished are not rechecked. A scan that is running when an
  operator upgrade moves the default ProfileBundles to a new content image no
  longer matches them, and ends in `ERROR` instead of starting its next pod. A
  scheduled scan runs again at its next scheduled time; to rerun a scan sooner,
  annotate it with `compliance.openshift.io/rescan=`.
  `content` may contain only letters, digits and `.`, `_`, `/`, `-`, with no `..`.
  `profile` and `rule` may contain only letters, digits and `.`, `_`, `-`, and
  can't start with `.` or `-`. In tenant namespaces, see
  [Tenant namespaces](#tenant-namespaces) for which bundles count.
- **Content images** run (as the `content-container` init container of scan,
  aggregator and ProfileBundle parser pods) without the pod's service account
  token.

## Limitations

- While aggregation is on, an editor of the operator namespace (and, with
  `TENANT_NAMESPACE_POLICY=unrestricted`, of a tenant namespace) can do what
  `content-admin` and `remediation-approver` do together there: create a
  ProfileBundle with their own content, which then passes the scan content
  check, and approve the remediations generated from it, which carry valid
  digests. Neither integrity check stops that. Disable role aggregation, or
  don't give namespace editors write access to CO CRs there.
- Use `unrestricted` only if you trust the editors of all tenant namespaces
  with the above, until aggregation is turned off.
- A scan is named after the profile or TailoredProfile it runs (plus the node
  role), not after its namespace. The objects the operator creates for a scan
  in its own namespace (pods, ConfigMaps, Secrets) are named after the scan.
  Unless the policy is `unrestricted`, a scan only takes the results of its own
  namespace, and a scan of a tenant namespace can't have the name of a scan of
  the operator namespace. Other scans with the same name in two watched
  namespaces still share those objects, and their remediations act on the same
  cluster-scoped objects, so either namespace can change or delete what was
  created for the other. Keep scan names unique across watched namespaces (to
  scan the same profile in a second namespace, bind a TailoredProfile with
  another name), or grant `scan-admin` there only to users you trust with the
  other namespaces' scans.

## Migrating custom content

Scans that named a `contentImage` directly (without a ProfileBundle) now fail the
content check. Create a ProfileBundle for the image, wait until it is `VALID`,
and scan through a ScanSettingBinding that references its profiles:

```yaml
apiVersion: compliance.openshift.io/v1alpha1
kind: ProfileBundle
metadata:
  name: my-content
  namespace: openshift-compliance
spec:
  contentImage: registry.example.com/my-content:1.0
  contentFile: ssg-ocp4-ds.xml
```

```
oc wait profilebundle/my-content -n openshift-compliance \
  --for=jsonpath='{.status.dataStreamStatus}'=VALID
```

`oc get profilebundle -n openshift-compliance` shows the images that are
accepted (status `VALID`).

For tenant namespaces, unless the policy is `unrestricted`, create the bundle in
the operator namespace (see
[Custom content for tenant namespaces](#custom-content-for-tenant-namespaces)).
