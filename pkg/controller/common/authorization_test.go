package common

import (
	"strings"
	"testing"
)

func TestIsNamespaceAuthorized(t *testing.T) {
	opNs := GetComplianceOperatorNamespace()
	tests := []struct {
		env  string
		ns   string
		want bool
	}{
		{env: "", ns: opNs, want: true},
		{env: "", ns: "tenant-a", want: false},
		{env: "tenant-a", ns: "tenant-a", want: true},
		{env: " tenant-b , tenant-a ", ns: "tenant-a", want: true},
		{env: "tenant-a", ns: "tenant-b", want: false},
		{env: "tenant-a,", ns: "", want: false},
		{env: "*", ns: "tenant-b", want: true},
	}
	for _, tt := range tests {
		t.Setenv(AuthorizedNamespacesEnv, tt.env)
		if got := IsNamespaceAuthorized(tt.ns); got != tt.want {
			t.Errorf("%s=%q: IsNamespaceAuthorized(%q) = %v, want %v", AuthorizedNamespacesEnv, tt.env, tt.ns, got, tt.want)
		}
	}
}

func TestNotAuthorizedMessage(t *testing.T) {
	msg := NotAuthorizedMessage("Running CEL scans", "tenant-a")
	for _, part := range []string{"Running CEL scans", "tenant-a", AuthorizedNamespacesEnv} {
		if !strings.Contains(msg, part) {
			t.Errorf("message %q doesn't mention %q", msg, part)
		}
	}
}

func TestNotAuthorizedMessageSaysHow(t *testing.T) {
	msg := NotAuthorizedMessage("Applying remediations", "team-a")
	for _, want := range []string{"team-a", AuthorizedNamespacesEnv, "Subscription", `spec.config.env: [{name: AUTHORIZED_NAMESPACES, value: "team-a"}]`} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}
}
