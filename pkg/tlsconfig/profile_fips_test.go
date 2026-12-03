//go:build !boringcrypto

package tlsconfig

import (
	"context"
	"crypto/fips140"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	configv1 "github.com/openshift/api/config/v1"
	"github.com/stretchr/testify/require"
)

func TestFIPSGroupPolicy(t *testing.T) {
	if !fips140.Enabled() {
		// FIPS mode is fixed at process startup, so exercise it in a child.
		require.NotEqual(t, "1", os.Getenv("CO_TLS_FIPS_TEST"), "FIPS mode was not enabled in the child")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFIPSGroupPolicy$", "-test.v")
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=on", "CO_TLS_FIPS_TEST=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		t.Logf("%s", output)
		return
	}

	for name, tc := range map[string]struct {
		groups []configv1.TLSGroup
		curve  tls.CurveID
	}{
		"mixed groups retain the approved group": {
			groups: []configv1.TLSGroup{configv1.TLSGroupX25519, configv1.TLSGroupSecP256r1},
			curve:  tls.CurveP256,
		},
		"NIST group": {
			groups: []configv1.TLSGroup{configv1.TLSGroupSecP384r1},
			curve:  tls.CurveP384,
		},
		"disallowed-only groups do not fall back to defaults": {
			groups: []configv1.TLSGroup{configv1.TLSGroupX25519},
		},
	} {
		t.Run(name, func(t *testing.T) {
			configure, unsupported := NewTLSConfigFromProfile(configv1.TLSProfileSpec{
				MinTLSVersion: configv1.VersionTLS13,
				Groups:        tc.groups,
			})
			require.Empty(t, unsupported)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			server.TLS = &tls.Config{}
			configure(server.TLS)
			server.StartTLS()
			t.Cleanup(server.Close)

			client := server.Client()
			client.Timeout = 5 * time.Second
			config := client.Transport.(*http.Transport).TLSClientConfig
			config.MinVersion, config.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
			response, err := client.Get(server.URL)
			if tc.curve == 0 {
				require.ErrorContains(t, err, "remote error: tls: handshake failure")
				return
			}
			require.NoError(t, err)
			t.Cleanup(func() { _ = response.Body.Close() })
			require.Equal(t, http.StatusNoContent, response.StatusCode)
			require.Equal(t, uint16(tls.VersionTLS13), response.TLS.Version)
			require.Equal(t, tc.curve, response.TLS.CurveID)
		})
	}
}
