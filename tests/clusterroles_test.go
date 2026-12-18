// Package tests contains static guardrails for the shipped RBAC ClusterRoles.
// The persona ClusterRoles (compliance-operator-*) replace the access that OLM
// aggregates into the built-in edit/admin roles once role aggregation is turned
// off, so this test fails the build if any of their invariants regress.
package tests

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

// rbacDir is the kustomize RBAC source dir, relative to this package (tests/).
const rbacDir = "../config/rbac"

// personaPrefix identifies the four new persona roles.
const personaPrefix = "compliance-operator-"

// escalatingPersonaRoles must never be aggregated.
var escalatingPersonaRoles = map[string]bool{
	"compliance-operator-remediation-approver": true,
	"compliance-operator-scan-admin":           true,
	"compliance-operator-content-admin":        true,
}

// olmGeneratedRoleName matches OLM's aggregated per-CRD role naming pattern,
// e.g. complianceremediations.compliance.openshift.io-v1alpha1-edit. Persona
// role names must NOT collide with this pattern, or OLM's generated roles could
// shadow or be confused with them.
var olmGeneratedRoleName = regexp.MustCompile(`^[a-z0-9-]+\.[a-z0-9.]+-v[a-z0-9]+-(admin|edit|view)$`)

var aggregationLabelPrefix = "rbac.authorization.k8s.io/aggregate-to-"

func loadClusterRoles(t *testing.T) map[string]rbacv1.ClusterRole {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(rbacDir, "*.yaml"))
	if err != nil {
		t.Fatalf("globbing %s: %v", rbacDir, err)
	}
	roles := map[string]rbacv1.ClusterRole{}
	for _, m := range matches {
		data, err := os.ReadFile(m)
		if err != nil {
			t.Fatalf("reading %s: %v", m, err)
		}
		var cr rbacv1.ClusterRole
		if err := yaml.Unmarshal(data, &cr); err != nil {
			// Not every file in config/rbac is a ClusterRole; skip
			// anything that doesn't decode into one.
			continue
		}
		if cr.Kind != "ClusterRole" {
			continue
		}
		roles[cr.Name] = cr
	}
	if len(roles) == 0 {
		t.Fatalf("no ClusterRoles parsed from %s", rbacDir)
	}
	return roles
}

func personaRoles(t *testing.T) map[string]rbacv1.ClusterRole {
	t.Helper()
	all := loadClusterRoles(t)
	personas := map[string]rbacv1.ClusterRole{}
	for name, cr := range all {
		if strings.HasPrefix(name, personaPrefix) {
			personas[name] = cr
		}
	}
	// Sanity: the four personas must all be present.
	for _, want := range []string{
		"compliance-operator-viewer",
		"compliance-operator-remediation-approver",
		"compliance-operator-scan-admin",
		"compliance-operator-content-admin",
	} {
		if _, ok := personas[want]; !ok {
			t.Fatalf("expected persona ClusterRole %q not found in %s", want, rbacDir)
		}
	}
	return personas
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// TestPersonaRolesNoWildcards: no persona role may use "*" in apiGroups,
// resources or verbs (every resource and verb is listed explicitly, so a review sees exactly what is granted).
func TestPersonaRolesNoWildcards(t *testing.T) {
	for name, cr := range personaRoles(t) {
		for i, rule := range cr.Rules {
			if contains(rule.APIGroups, "*") {
				t.Errorf("%s rule[%d]: wildcard apiGroup not allowed", name, i)
			}
			if contains(rule.Resources, "*") {
				t.Errorf("%s rule[%d]: wildcard resource not allowed", name, i)
			}
			if contains(rule.Verbs, "*") {
				t.Errorf("%s rule[%d]: wildcard verb not allowed", name, i)
			}
		}
	}
}

// TestEscalatingPersonaRolesNotAggregated: the three escalating persona roles
// must not carry any aggregate-to-* label.
func TestEscalatingPersonaRolesNotAggregated(t *testing.T) {
	for name, cr := range personaRoles(t) {
		if !escalatingPersonaRoles[name] {
			continue
		}
		for label := range cr.Labels {
			if strings.HasPrefix(label, aggregationLabelPrefix) {
				t.Errorf("escalating role %s must not be aggregated, found label %q", name, label)
			}
		}
	}
}

// TestPersonaRolesNoStatusWrite: no persona role may grant a write verb on any
// */status subresource (only the operator writes status, which is where it
// records the remediation payload digests).
func TestPersonaRolesNoStatusWrite(t *testing.T) {
	writeVerbs := map[string]bool{"create": true, "update": true, "patch": true, "delete": true}
	for name, cr := range personaRoles(t) {
		for i, rule := range cr.Rules {
			hasStatus := false
			for _, r := range rule.Resources {
				if strings.HasSuffix(r, "/status") {
					hasStatus = true
					break
				}
			}
			if !hasStatus {
				continue
			}
			for _, v := range rule.Verbs {
				if writeVerbs[v] {
					t.Errorf("%s rule[%d]: write verb %q on a */status subresource not allowed", name, i, v)
				}
			}
		}
	}
}

// TestPersonaRolesNoRemediationCreate: no persona role may grant create on
// complianceremediations (only the operator creates remediations).
func TestPersonaRolesNoRemediationCreate(t *testing.T) {
	for name, cr := range personaRoles(t) {
		for i, rule := range cr.Rules {
			if !contains(rule.Resources, "complianceremediations") {
				continue
			}
			if contains(rule.Verbs, "create") {
				t.Errorf("%s rule[%d]: create on complianceremediations not allowed", name, i)
			}
		}
	}
}

// TestNoRoleMatchesOLMPattern: no shipped ClusterRole name may collide with
// OLM's generated aggregated-role pattern.
func TestNoRoleMatchesOLMPattern(t *testing.T) {
	for name := range loadClusterRoles(t) {
		if olmGeneratedRoleName.MatchString(name) {
			t.Errorf("ClusterRole %q matches the OLM generated role pattern", name)
		}
	}
}

func writes(verbs []string) []string {
	var out []string
	for _, v := range verbs {
		switch v {
		case "create", "update", "patch", "delete", "deletecollection", "*":
			out = append(out, v)
		}
	}
	return out
}

// canWrite reports whether the role grants any write verb on the resource.
func canWrite(cr rbacv1.ClusterRole, resource string) []string {
	var out []string
	for _, rule := range cr.Rules {
		if contains(rule.Resources, resource) {
			out = append(out, writes(rule.Verbs)...)
		}
	}
	return out
}

func hasVerb(cr rbacv1.ClusterRole, resource, verb string) bool {
	for _, rule := range cr.Rules {
		if contains(rule.Resources, resource) && contains(rule.Verbs, verb) {
			return true
		}
	}
	return false
}

// TestAggregatedRolesAreReadOnly: a role carrying an aggregate-to-* label is
// merged into the built-in view/edit/admin roles, so it reaches every user who
// holds those. Anything aggregated must therefore be read-only, and the viewer
// is the only persona that may be aggregated.
func TestAggregatedRolesAreReadOnly(t *testing.T) {
	for name, cr := range loadClusterRoles(t) {
		aggregated := false
		for label := range cr.Labels {
			if strings.HasPrefix(label, aggregationLabelPrefix) {
				aggregated = true
			}
		}
		if !aggregated {
			continue
		}
		if strings.HasPrefix(name, personaPrefix) && name != "compliance-operator-viewer" {
			t.Errorf("%s is aggregated; only compliance-operator-viewer may be", name)
		}
		for i, rule := range cr.Rules {
			for _, v := range rule.Verbs {
				if v != "get" && v != "list" && v != "watch" {
					t.Errorf("aggregated role %s rule[%d] grants %q; aggregated roles must be read-only", name, i, v)
				}
			}
		}
	}
}

// TestPersonaSeparation pins what each persona must not be able to do, so that
// widening one role to cover another's job fails the build.
func TestPersonaSeparation(t *testing.T) {
	roles := personaRoles(t)
	scanAdmin := roles["compliance-operator-scan-admin"]
	approver := roles["compliance-operator-remediation-approver"]
	content := roles["compliance-operator-content-admin"]
	viewer := roles["compliance-operator-viewer"]

	for _, res := range []string{"scansettings", "complianceremediations", "compliancesuites", "profilebundles", "customrules"} {
		if w := canWrite(scanAdmin, res); len(w) > 0 {
			t.Errorf("scan-admin must not write %s, has %v", res, w)
		}
	}
	for _, res := range []string{"compliancesuites", "profilebundles", "customrules", "tailoredprofiles", "compliancescans"} {
		if w := canWrite(approver, res); len(w) > 0 {
			t.Errorf("remediation-approver must not write %s, has %v", res, w)
		}
	}
	for _, verb := range []string{"create", "delete", "deletecollection"} {
		if hasVerb(approver, "complianceremediations", verb) {
			t.Errorf("remediation-approver must not %s complianceremediations", verb)
		}
	}
	if !hasVerb(approver, "complianceremediations", "patch") {
		t.Errorf("remediation-approver must be able to patch complianceremediations (spec.apply)")
	}
	for _, res := range []string{"scansettingbindings", "scansettings", "tailoredprofiles", "complianceremediations", "compliancesuites", "compliancescans"} {
		if w := canWrite(content, res); len(w) > 0 {
			t.Errorf("content-admin must not write %s, has %v", res, w)
		}
	}
	for _, cr := range []rbacv1.ClusterRole{viewer} {
		for _, rule := range cr.Rules {
			if len(writes(rule.Verbs)) > 0 {
				t.Errorf("%s must be read-only", cr.Name)
			}
		}
	}
}

// TestNoStatusEntriesForCRDsWithoutStatus: a /status rule only means something
// for a CRD that has a status subresource; listing others is dead weight that
// hides what the role really covers.
func TestNoStatusEntriesForCRDsWithoutStatus(t *testing.T) {
	crds, err := filepath.Glob("../config/crd/bases/*.yaml")
	if err != nil || len(crds) == 0 {
		t.Fatalf("no CRDs found: %v", err)
	}
	hasStatus := map[string]bool{}
	for _, f := range crds {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var crd struct {
			Spec struct {
				Names struct {
					Plural string `json:"plural"`
				} `json:"names"`
				Versions []struct {
					Subresources struct {
						Status *struct{} `json:"status"`
					} `json:"subresources"`
				} `json:"versions"`
			} `json:"spec"`
		}
		if err := yaml.Unmarshal(data, &crd); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, v := range crd.Spec.Versions {
			if v.Subresources.Status != nil {
				hasStatus[crd.Spec.Names.Plural] = true
			}
		}
	}
	for name, cr := range personaRoles(t) {
		for i, rule := range cr.Rules {
			for _, r := range rule.Resources {
				if res, ok := strings.CutSuffix(r, "/status"); ok && !hasStatus[res] {
					t.Errorf("%s rule[%d]: %s has no status subresource", name, i, r)
				}
			}
		}
	}
}

// TestBundleMatchesConfigRBAC: the persona roles are shipped from
// config/rbac (kustomize, Helm) and bundle/manifests (OLM). The bundle is
// generated, so a stale copy means OLM installs different roles than the source.
func TestBundleMatchesConfigRBAC(t *testing.T) {
	for name, want := range personaRoles(t) {
		path := filepath.Join("..", "bundle", "manifests", name+"_rbac.authorization.k8s.io_v1_clusterrole.yaml")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("%s: %v (run make bundle)", name, err)
			continue
		}
		var got rbacv1.ClusterRole
		if err := yaml.Unmarshal(data, &got); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if !reflect.DeepEqual(got.Rules, want.Rules) {
			t.Errorf("%s: rules in bundle/manifests differ from config/rbac (run make bundle)", name)
		}
		if !reflect.DeepEqual(got.Labels, want.Labels) {
			t.Errorf("%s: labels in bundle/manifests (%v) differ from config/rbac (%v)", name, got.Labels, want.Labels)
		}
	}
}

// operatorRoleRulesOn returns the rules of the operator's ClusterRole (from
// config/rbac, which the Helm chart links to) that cover resource.
func operatorRoleRulesOn(t *testing.T, resource string) []rbacv1.PolicyRule {
	t.Helper()
	operator, ok := loadClusterRoles(t)["compliance-operator"]
	if !ok {
		t.Fatalf("ClusterRole compliance-operator not found in %s", rbacDir)
	}
	var rules []rbacv1.PolicyRule
	for _, rule := range operator.Rules {
		if contains(rule.Resources, resource) {
			rules = append(rules, rule)
		}
	}
	return rules
}

// TestOperatorOnlyGetsTheBuiltinEditAndAdminRoles: to decide how it treats
// tenant namespaces, the operator checks whether the built-in edit and admin
// ClusterRoles can write CO resources. It may get those two roles and nothing
// else about ClusterRoles, and the OLM bundle grants the same.
func TestOperatorOnlyGetsTheBuiltinEditAndAdminRoles(t *testing.T) {
	want := []rbacv1.PolicyRule{{
		APIGroups:     []string{"rbac.authorization.k8s.io"},
		Resources:     []string{"clusterroles"},
		ResourceNames: []string{"edit", "admin"},
		Verbs:         []string{"get"},
	}}
	if got := operatorRoleRulesOn(t, "clusterroles"); !reflect.DeepEqual(got, want) {
		t.Errorf("rules of ClusterRole compliance-operator on clusterroles in %s: got %+v, want %+v", rbacDir, got, want)
	}

	path := filepath.Join("..", "bundle", "manifests", "compliance-operator.clusterserviceversion.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var csv struct {
		Spec struct {
			Install struct {
				Spec struct {
					ClusterPermissions []struct {
						ServiceAccountName string              `json:"serviceAccountName"`
						Rules              []rbacv1.PolicyRule `json:"rules"`
					} `json:"clusterPermissions"`
				} `json:"spec"`
			} `json:"install"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(data, &csv); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	found := false
	for _, perm := range csv.Spec.Install.Spec.ClusterPermissions {
		if perm.ServiceAccountName != "compliance-operator" {
			continue
		}
		found = true
		var got []rbacv1.PolicyRule
		for _, rule := range perm.Rules {
			if contains(rule.Resources, "clusterroles") {
				got = append(got, rule)
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("cluster permissions of compliance-operator on clusterroles in %s: got %+v, want %+v (run make bundle)", path, got, want)
		}
	}
	if !found {
		t.Errorf("%s: no cluster permissions for the compliance-operator service account", path)
	}
}
