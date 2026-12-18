package common

import (
	"context"
	"fmt"
	"sync"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

// TenantNamespacePolicyEnvVar is the environment variable of the operator that
// sets how it treats tenant namespaces: the watched namespaces other than its
// own, which only SingleNamespace and MultiNamespace installs have.
const TenantNamespacePolicyEnvVar = "TENANT_NAMESPACE_POLICY"

// TenantNamespacePolicy is a value of TenantNamespacePolicyEnvVar.
type TenantNamespacePolicy string

const (
	// TenantNamespacePolicyAuto restricts tenant namespaces while the built-in
	// edit or admin ClusterRole can write Compliance Operator resources, which
	// OLM role aggregation grants. This is the default.
	TenantNamespacePolicyAuto TenantNamespacePolicy = "auto"
	// TenantNamespacePolicyRestricted always restricts tenant namespaces.
	TenantNamespacePolicyRestricted TenantNamespacePolicy = "restricted"
	// TenantNamespacePolicyUnrestricted treats tenant namespaces like the
	// operator namespace.
	TenantNamespacePolicyUnrestricted TenantNamespacePolicy = "unrestricted"
)

// BuiltinRoleNames are the built-in ClusterRoles that OLM role aggregation
// extends with write access to the custom resources of an operator.
var BuiltinRoleNames = []string{"edit", "admin"}

// BuiltinRoleCheckInterval is how often the built-in roles are checked.
const BuiltinRoleCheckInterval = 30 * time.Second

const complianceAPIGroup = "compliance.openshift.io"

var tenantPolicyLog = logf.Log.WithName("tenantpolicy")

// IsTenantNamespace returns whether ns is a tenant namespace: a namespace
// other than the operator namespace, in an install that watches such
// namespaces (SingleNamespace or MultiNamespace). OwnNamespace and
// AllNamespaces installs have none (see SetTenantNamespacesWatched): an
// AllNamespaces install caches every namespace, but treats the objects of
// other namespaces as it did before tenant namespaces were told apart.
func IsTenantNamespace(ns string) bool {
	if ns == GetComplianceOperatorNamespace() {
		return false
	}
	s := tenantPolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.noTenantNamespaces
}

// SetTenantNamespacesWatched records whether the install watches namespaces
// other than the operator namespace by name (SingleNamespace and
// MultiNamespace installs). The operator calls it when it starts; until then,
// and in tests, every other namespace is a tenant namespace.
func SetTenantNamespacesWatched(watched bool) {
	s := tenantPolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noTenantNamespaces = !watched
}

// tenantPolicyState is how the operator treats tenant namespaces. The policy
// comes from the environment when the operator starts; whether the built-in
// roles can write Compliance Operator resources is checked while it runs.
type tenantPolicyState struct {
	mu sync.Mutex
	// value is the value of TenantNamespacePolicyEnvVar.
	value  string
	policy TenantNamespacePolicy
	// rolesChecked is false until the built-in roles were checked once.
	rolesChecked  bool
	rolesWritable bool
	rolesErr      error
	// logged is the decision that was logged last.
	logged string
	// noTenantNamespaces is set in OwnNamespace and AllNamespaces installs.
	noTenantNamespaces bool
	// subscribers are notified when the decision whether tenant namespaces
	// are restricted changes.
	subscribers []chan event.GenericEvent
}

var tenantPolicy = &tenantPolicyState{policy: TenantNamespacePolicyAuto}

// ParseTenantNamespacePolicy returns the policy that value sets, and whether
// value is known. An empty value means auto. An unknown value means
// restricted.
func ParseTenantNamespacePolicy(value string) (TenantNamespacePolicy, bool) {
	switch p := TenantNamespacePolicy(value); p {
	case "":
		return TenantNamespacePolicyAuto, true
	case TenantNamespacePolicyAuto, TenantNamespacePolicyRestricted, TenantNamespacePolicyUnrestricted:
		return p, true
	}
	return TenantNamespacePolicyRestricted, false
}

// SetTenantNamespacePolicy sets the policy from value, the value of
// TenantNamespacePolicyEnvVar, and returns it. The operator calls it when it
// starts.
func SetTenantNamespacePolicy(value string) TenantNamespacePolicy {
	policy, known := ParseTenantNamespacePolicy(value)
	if !known {
		tenantPolicyLog.Error(nil, "Unknown value, so tenant namespaces are restricted; the values are auto, restricted and unrestricted",
			"variable", TenantNamespacePolicyEnvVar, "value", value)
	}
	s := tenantPolicy
	s.mu.Lock()
	s.value = value
	s.policy = policy
	s.mu.Unlock()
	return policy
}

// GetTenantNamespacePolicy returns the policy of tenant namespaces.
func GetTenantNamespacePolicy() TenantNamespacePolicy {
	s := tenantPolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policy
}

// TenantNamespacesUnrestricted returns whether the policy is unrestricted: the
// operator then treats tenant namespaces as it did before the policy existed.
func TenantNamespacesUnrestricted() bool {
	return GetTenantNamespacePolicy() == TenantNamespacePolicyUnrestricted
}

// ResetTenantNamespacePolicy brings back the state the operator starts with:
// the auto policy, with the built-in roles not checked yet. It is meant for
// tests.
func ResetTenantNamespacePolicy() {
	s := tenantPolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	s.value = ""
	s.policy = TenantNamespacePolicyAuto
	s.rolesChecked = false
	s.rolesWritable = false
	s.rolesErr = nil
	s.logged = ""
	s.noTenantNamespaces = false
}

// SetBuiltinRolesWriteAccess records whether the built-in edit and admin
// ClusterRoles grant write access to Compliance Operator resources; a non-nil
// err means they couldn't be read. If this changes whether tenant namespaces
// are restricted, the controllers that watch TenantRestrictionSource reconcile
// the objects of tenant namespaces.
func SetBuiltinRolesWriteAccess(writable bool, err error) {
	s := tenantPolicy
	s.mu.Lock()
	before, _ := s.restrictionLocked()
	s.rolesChecked = true
	s.rolesWritable = writable
	s.rolesErr = err
	after, reason := s.restrictionLocked()
	logIt := s.policy == TenantNamespacePolicyAuto && s.logged != reason
	s.logged = reason
	var subscribers []chan event.GenericEvent
	if before != after {
		subscribers = append(subscribers, s.subscribers...)
	}
	s.mu.Unlock()

	if logIt {
		if after {
			tenantPolicyLog.Info("Tenant namespaces are restricted", "reason", reason)
		} else {
			tenantPolicyLog.Info("Tenant namespaces are not restricted: the built-in edit and admin ClusterRoles can't write Compliance Operator resources")
		}
	}
	for _, ch := range subscribers {
		select {
		case ch <- event.GenericEvent{Object: &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: BuiltinRoleNames[0]}}}:
		default:
			// An event is pending already; it reconciles everything.
		}
	}
}

// restrictionLocked returns whether tenant namespaces are restricted and why.
func (s *tenantPolicyState) restrictionLocked() (bool, string) {
	switch s.policy {
	case TenantNamespacePolicyUnrestricted:
		return false, ""
	case TenantNamespacePolicyRestricted:
		if s.value == string(TenantNamespacePolicyRestricted) {
			return true, fmt.Sprintf("%s=%s", TenantNamespacePolicyEnvVar, TenantNamespacePolicyRestricted)
		}
		return true, fmt.Sprintf("%s=%q is not one of auto, restricted and unrestricted", TenantNamespacePolicyEnvVar, s.value)
	}
	switch {
	case !s.rolesChecked:
		return true, "the built-in edit and admin ClusterRoles were not checked yet"
	case s.rolesErr != nil:
		return true, fmt.Sprintf("the built-in edit and admin ClusterRoles couldn't be read (%v)", s.rolesErr)
	case s.rolesWritable:
		return true, "the built-in edit/admin roles can write Compliance Operator resources"
	}
	return false, ""
}

// TenantNamespacesRestricted returns whether the operator restricts what it
// does for tenant namespaces and, if so, why.
func TenantNamespacesRestricted() (bool, string) {
	s := tenantPolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restrictionLocked()
}

// IsRestrictedTenantNamespace returns whether ns is a tenant namespace and
// tenant namespaces are restricted.
func IsRestrictedTenantNamespace(ns string) bool {
	if !IsTenantNamespace(ns) {
		return false
	}
	restricted, _ := TenantNamespacesRestricted()
	return restricted
}

// TenantRestrictionNote returns, for the message of something the operator
// refuses or reverts in a tenant namespace, why tenant namespaces are
// restricted and how to change that. It returns "" if they are not.
func TenantRestrictionNote() string {
	s := tenantPolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	restricted, reason := s.restrictionLocked()
	if !restricted {
		return ""
	}
	var how string
	switch {
	case s.policy == TenantNamespacePolicyRestricted && s.value == string(TenantNamespacePolicyRestricted):
		how = fmt.Sprintf("To change this, set %s to auto or unrestricted on the operator.", TenantNamespacePolicyEnvVar)
	case s.policy == TenantNamespacePolicyRestricted:
		how = fmt.Sprintf("Set %s to auto, restricted or unrestricted on the operator.", TenantNamespacePolicyEnvVar)
	case s.rolesWritable && s.rolesErr == nil:
		how = fmt.Sprintf("To change this, turn off OLM role aggregation, or set %s=unrestricted on the operator.", TenantNamespacePolicyEnvVar)
	default:
		how = fmt.Sprintf("To change this, let the operator read them and turn off OLM role aggregation, or set %s=unrestricted on the operator.",
			TenantNamespacePolicyEnvVar)
	}
	return fmt.Sprintf("Tenant namespaces are restricted because %s. %s", reason, how)
}

// subscribeTenantRestrictionChanges returns a channel that gets an event when
// the decision whether tenant namespaces are restricted changes.
func subscribeTenantRestrictionChanges() <-chan event.GenericEvent {
	ch := make(chan event.GenericEvent, 1)
	s := tenantPolicy
	s.mu.Lock()
	s.subscribers = append(s.subscribers, ch)
	s.mu.Unlock()
	return ch
}

// TenantRestrictionSource returns a source for a controller that reconciles
// every object of the kind of newList in the tenant namespaces when the
// decision whether tenant namespaces are restricted changes, so the
// restrictions apply or lift without waiting for another change.
func TenantRestrictionSource(c client.Reader, newList func() client.ObjectList) source.Source {
	return source.Channel(subscribeTenantRestrictionChanges(), handler.EnqueueRequestsFromMapFunc(TenantObjectsMapper(c, newList)))
}

// TenantObjectsMapper returns a map function that enqueues every object of
// the kind of newList outside the operator namespace.
func TenantObjectsMapper(c client.Reader, newList func() client.ObjectList) handler.MapFunc {
	return func(ctx context.Context, _ client.Object) []reconcile.Request {
		list := newList()
		if err := c.List(ctx, list); err != nil {
			tenantPolicyLog.Error(err, "Couldn't list the objects of tenant namespaces to reconcile")
			return nil
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			tenantPolicyLog.Error(err, "Couldn't read the objects of tenant namespaces to reconcile")
			return nil
		}
		var requests []reconcile.Request
		for _, item := range items {
			obj, err := meta.Accessor(item)
			if err != nil || !IsTenantNamespace(obj.GetNamespace()) {
				continue
			}
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: obj.GetName(), Namespace: obj.GetNamespace()},
			})
		}
		return requests
	}
}

// RulesGrantComplianceWrite returns whether rules grant a write verb on a
// resource of the Compliance Operator API group, subresources such as /status
// included.
func RulesGrantComplianceWrite(rules []rbacv1.PolicyRule) bool {
	for _, rule := range rules {
		if len(rule.Resources) == 0 || !(containsString(rule.APIGroups, complianceAPIGroup) || containsString(rule.APIGroups, "*")) {
			continue
		}
		for _, verb := range rule.Verbs {
			switch verb {
			case "create", "update", "patch", "delete", "deletecollection", "*":
				return true
			}
		}
	}
	return false
}

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// BuiltinRolesGrantComplianceWrite reads the built-in edit and admin
// ClusterRoles and returns whether either grants write access to Compliance
// Operator resources. Their rules include the rules aggregated into them.
func BuiltinRolesGrantComplianceWrite(ctx context.Context, c client.Reader) (bool, error) {
	for _, name := range BuiltinRoleNames {
		role := &rbacv1.ClusterRole{}
		if err := c.Get(ctx, types.NamespacedName{Name: name}, role); err != nil {
			return false, fmt.Errorf("reading ClusterRole %s: %w", name, err)
		}
		if RulesGrantComplianceWrite(role.Rules) {
			return true, nil
		}
	}
	return false, nil
}

// CheckBuiltinRoles checks the built-in roles and records the result.
func CheckBuiltinRoles(ctx context.Context, c client.Reader) {
	writable, err := BuiltinRolesGrantComplianceWrite(ctx, c)
	SetBuiltinRolesWriteAccess(writable, err)
}

// BuiltinRoleChecker checks the built-in roles when it starts and then every
// Interval. It runs in every replica of the operator, so a replica that
// becomes the leader decides with a recent result.
type BuiltinRoleChecker struct {
	// Reader reads the ClusterRoles from the API server; the operator may only
	// get the two built-in roles, so it can't watch them.
	Reader   client.Reader
	Interval time.Duration
}

// Start implements manager.Runnable.
func (c *BuiltinRoleChecker) Start(ctx context.Context) error {
	ticker := time.NewTicker(c.Interval)
	defer ticker.Stop()
	for {
		checkCtx, cancel := context.WithTimeout(ctx, c.Interval)
		CheckBuiltinRoles(checkCtx, c.Reader)
		cancel()
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// NeedLeaderElection implements manager.LeaderElectionRunnable.
func (c *BuiltinRoleChecker) NeedLeaderElection() bool {
	return false
}
