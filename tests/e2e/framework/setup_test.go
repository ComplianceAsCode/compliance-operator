package framework

import (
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
