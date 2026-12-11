package framework

import (
	"reflect"
	"strings"
	"testing"
	"time"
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
		method    string
		namespace string
		want      operatorSource
		wantErr   string
	}{
		{name: "default", want: operatorFromManifests},
		{name: "manifest", method: "manifest", want: operatorFromManifests},
		{name: "manifests ignore the namespace", namespace: testNamespace, want: operatorFromManifests},
		{name: "skip setup", skip: true, namespace: testNamespace, want: operatorInstalled},
		{name: "skip setup with manifest", skip: true, method: "manifest", namespace: testNamespace, want: operatorInstalled},
		{name: "skip setup needs the namespace", skip: true, wantErr: "TEST_OPERATOR_NAMESPACE"},
		{name: "subscription", method: "subscription", want: operatorFromCatalog},
		{name: "subscription with a namespace", method: "subscription", namespace: testNamespace, want: operatorFromCatalog},
		{name: "subscription and skip setup", skip: true, method: "subscription", namespace: testNamespace, wantErr: "E2E_INSTALL_METHOD=subscription"},
		{name: "unknown method", method: "helm", wantErr: `unknown E2E_INSTALL_METHOD "helm"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := chooseOperatorSource(tc.skip, tc.method, tc.namespace)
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

func TestOLMInstallOptionsFromEnv(t *testing.T) {
	t.Setenv(OLMSourceEnv, "")
	t.Setenv(OLMSourceNamespaceEnv, "")
	t.Setenv(OLMChannelEnv, "")
	if _, err := OLMInstallOptionsFromEnv(); err == nil || !strings.Contains(err.Error(), OLMSourceEnv) {
		t.Fatalf("want an error naming %s, got %v", OLMSourceEnv, err)
	}

	t.Setenv(OLMSourceEnv, "co-index")
	t.Setenv(OLMSourceNamespaceEnv, "olm-catalogs")
	t.Setenv(OLMChannelEnv, "stable")
	got, err := OLMInstallOptionsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	want := OLMInstallOptions{CatalogSource: "co-index", CatalogSourceNamespace: "olm-catalogs", Channel: "stable"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("want %+v, got %+v", want, got)
	}
}

func TestInstallOperatorRemovesAFailedInstall(t *testing.T) {
	f := fakeFramework(t)
	// No CSV ever shows up, so the install times out after creating the
	// OperatorGroup and the Subscription.
	err := f.installOperator(OLMInstallOptions{CatalogSource: "co-index", Timeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "failed to install the operator through OLM") {
		t.Fatalf("want an install error, got %v", err)
	}
	if f.olmInstallation != nil {
		t.Fatalf("want no recorded install, got %+v", f.olmInstallation)
	}
	sub := newUnstructured(subscriptionGVK)
	sub.SetNamespace(testNamespace)
	sub.SetName(defaultOLMPackage)
	if exists(t, f, sub) {
		t.Error("the failed install's Subscription is still there")
	}
	if exists(t, f, newOperatorGroup(testNamespace, testNamespace)) {
		t.Error("the OperatorGroup the failed install created is still there")
	}
}

func TestInstallOperatorLeavesWhatItDidNotApply(t *testing.T) {
	// The namespace already runs an operator through OLM and has a second
	// OperatorGroup, so the install is refused before it gets to the
	// Subscription.
	const csvName = "compliance-operator.v1.10.1"
	f := fakeFramework(t,
		newOperatorGroup("one", testNamespace),
		newOperatorGroup("two", testNamespace),
		newTestSubscription(defaultOLMPackage, map[string]interface{}{"currentCSV": csvName, "installedCSV": csvName}),
		newTestCSV(csvName, csvPhaseSucceeded, "compliance-operator"),
	)
	err := f.installOperator(OLMInstallOptions{CatalogSource: "co-index", Timeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "OperatorGroups") {
		t.Fatalf("want an error about the OperatorGroups, got %v", err)
	}
	if f.olmInstallation != nil {
		t.Fatalf("want no recorded install, got %+v", f.olmInstallation)
	}
	if !exists(t, f, newTestSubscription(defaultOLMPackage, nil)) {
		t.Error("the Subscription the install never applied was deleted")
	}
	if !exists(t, f, newTestCSV(csvName, "")) {
		t.Error("the CSV of the Subscription the install never applied was deleted")
	}
}
