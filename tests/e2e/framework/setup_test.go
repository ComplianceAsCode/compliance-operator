package framework

import (
	"strings"
	"testing"
)

func TestSkipFrameworkSetup(t *testing.T) {
	for value, want := range map[string]bool{"true": true, "": false, "false": false, "1": false, "TRUE": false} {
		t.Setenv(SkipFrameworkSetupEnv, value)
		if got := SkipFrameworkSetup(); got != want {
			t.Errorf("%s=%q: want %t, got %t", SkipFrameworkSetupEnv, value, want, got)
		}
	}
}

func TestChooseOperatorSource(t *testing.T) {
	tests := []struct {
		name      string
		skip      bool
		namespace string
		want      operatorSource
		wantErr   string
	}{
		{name: "default", want: operatorFromManifests},
		{name: "manifests ignore the namespace", namespace: testNamespace, want: operatorFromManifests},
		{name: "skip setup", skip: true, namespace: testNamespace, want: operatorInstalled},
		{name: "skip setup needs the namespace", skip: true, wantErr: "TEST_OPERATOR_NAMESPACE"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := chooseOperatorSource(tc.skip, tc.namespace)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want an error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("want source %d, got %d", tc.want, got)
			}
		})
	}
}
