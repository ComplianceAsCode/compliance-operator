package common

import (
	"fmt"
	"os"
	"strings"
)

// AuthorizedNamespacesEnv is the operator environment variable that lists
// the watched namespaces, besides the operator namespace, whose Compliance
// Operator resources may change the cluster. "*" authorizes every watched
// namespace.
const AuthorizedNamespacesEnv = "AUTHORIZED_NAMESPACES"

// IsNamespaceAuthorized reports whether the Compliance Operator resources of
// namespace ns may change the cluster: apply or remove remediations, pause
// MachineConfigPools, and run content that the operator namespace doesn't
// define. The operator namespace always may.
func IsNamespaceAuthorized(ns string) bool {
	if ns == GetComplianceOperatorNamespace() {
		return true
	}
	for _, n := range strings.Split(os.Getenv(AuthorizedNamespacesEnv), ",") {
		n = strings.TrimSpace(n)
		if n == "*" || (n != "" && n == ns) {
			return true
		}
	}
	return false
}

// NotAuthorizedMessage explains that action needs the namespace to be
// authorized.
func NotAuthorizedMessage(action, ns string) string {
	return fmt.Sprintf("%s in namespace %s requires authorization: add %s to the %s environment variable of the Compliance Operator, "+
		"for example in its Subscription: spec.config.env: [{name: %s, value: %q}]",
		action, ns, ns, AuthorizedNamespacesEnv, AuthorizedNamespacesEnv, ns)
}
