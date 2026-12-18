package common

import (
	"errors"
	"testing"
)

// TestSubscribersAreNotifiedWhenTheRestrictionChanges: controllers reconcile
// the objects of tenant namespaces when the decision whether tenant
// namespaces are restricted changes, and only then.
func TestSubscribersAreNotifiedWhenTheRestrictionChanges(t *testing.T) {
	ResetTenantNamespacePolicy()
	defer ResetTenantNamespacePolicy()
	ch := subscribeTenantRestrictionChanges()
	pending := func() bool {
		select {
		case <-ch:
			return true
		default:
			return false
		}
	}

	steps := []struct {
		name     string
		writable bool
		err      error
		notified bool
	}{
		// Not checked yet counts as restricted.
		{"roles can write", true, nil, false},
		{"role aggregation turned off", false, nil, true},
		{"checked again", false, nil, false},
		{"roles can't be read", false, errors.New("forbidden"), true},
		{"read again, can write", true, nil, false},
		{"role aggregation turned off again", false, nil, true},
	}
	for _, step := range steps {
		SetBuiltinRolesWriteAccess(step.writable, step.err)
		if got := pending(); got != step.notified {
			t.Errorf("%s: notified %t, want %t", step.name, got, step.notified)
		}
	}

	// Changes that nobody consumed yet are coalesced into one event.
	SetBuiltinRolesWriteAccess(true, nil)
	SetBuiltinRolesWriteAccess(false, nil)
	SetBuiltinRolesWriteAccess(true, nil)
	if !pending() || pending() {
		t.Errorf("changes nobody consumed should leave exactly one event")
	}
}

// TestPolicyChangesNothingButTheDecision: in the restricted and unrestricted
// modes, checking the built-in roles doesn't change the decision.
func TestPolicyChangesNothingButTheDecision(t *testing.T) {
	defer ResetTenantNamespacePolicy()
	for _, value := range []string{"restricted", "unrestricted"} {
		ResetTenantNamespacePolicy()
		SetTenantNamespacePolicy(value)
		ch := subscribeTenantRestrictionChanges()
		SetBuiltinRolesWriteAccess(false, nil)
		SetBuiltinRolesWriteAccess(true, nil)
		select {
		case <-ch:
			t.Errorf("%s: the roles changed the decision", value)
		default:
		}
	}
}
