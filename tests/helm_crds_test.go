package tests

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// schemaPaths returns every property path in an OpenAPI schema, e.g.
// "status.currentPayloadDigest".
func schemaPaths(schema map[string]interface{}, prefix string, out map[string]bool) {
	if props, ok := schema["properties"].(map[string]interface{}); ok {
		for name, v := range props {
			path := name
			if prefix != "" {
				path = prefix + "." + name
			}
			out[path] = true
			if child, ok := v.(map[string]interface{}); ok {
				schemaPaths(child, path, out)
			}
		}
	}
	if items, ok := schema["items"].(map[string]interface{}); ok {
		schemaPaths(items, prefix+"[]", out)
	}
}

func crdPaths(t *testing.T, file string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Name   string `json:"name"`
				Schema struct {
					OpenAPIV3Schema map[string]interface{} `json:"openAPIV3Schema"`
				} `json:"schema"`
			} `json:"versions"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(data, &crd); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	out := map[string]bool{}
	for _, v := range crd.Spec.Versions {
		schemaPaths(v.Schema.OpenAPIV3Schema, v.Name, out)
	}
	return out
}

// strictHelmCRDs are the Helm CRDs that must match the generated ones exactly.
// The other Helm CRDs have drifted from the Go types over several releases
// (missing newer fields, and no CustomRule CRD at all); until that is cleaned up
// they are only reported, not enforced. Add a file here once it is in sync.
var strictHelmCRDs = map[string]bool{
	// A field missing from the Helm copy is pruned by the API server. For the
	// payload digests that means no remediation is ever applied on a Helm install.
	"compliance.openshift.io_complianceremediations_crd.yaml": true,
}

// TestHelmCRDsMatchGeneratedCRDs: config/helm/crds is maintained by hand, while
// config/crd/bases is generated from the Go types.
func TestHelmCRDsMatchGeneratedCRDs(t *testing.T) {
	helm, err := filepath.Glob("../config/helm/crds/*_crd.yaml")
	if err != nil || len(helm) == 0 {
		t.Fatalf("no Helm CRDs found: %v", err)
	}
	for _, h := range helm {
		base := filepath.Join("../config/crd/bases", strings.TrimSuffix(filepath.Base(h), "_crd.yaml")+".yaml")
		if _, err := os.Stat(base); err != nil {
			t.Errorf("%s has no generated counterpart %s", h, base)
			continue
		}
		want, got := crdPaths(t, base), crdPaths(t, h)
		var missing, extra []string
		for p := range want {
			if !got[p] {
				missing = append(missing, p)
			}
		}
		for p := range got {
			if !want[p] {
				extra = append(extra, p)
			}
		}
		sort.Strings(missing)
		sort.Strings(extra)
		report := t.Logf
		if strictHelmCRDs[filepath.Base(h)] {
			report = t.Errorf
		}
		if len(missing) > 0 {
			report("%s lacks fields present in %s: %v", filepath.Base(h), filepath.Base(base), missing)
		}
		if len(extra) > 0 {
			report("%s has fields not in %s: %v", filepath.Base(h), filepath.Base(base), extra)
		}
	}
}
