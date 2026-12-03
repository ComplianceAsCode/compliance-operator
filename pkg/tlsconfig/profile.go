// Package tlsconfig adapts OpenShift TLS profiles to CO's TLS servers.
package tlsconfig

import (
	"crypto/tls"

	configv1 "github.com/openshift/api/config/v1"
	tlspkg "github.com/openshift/controller-runtime-common/pkg/tls"
)

var curveIDs = map[configv1.TLSGroup]tls.CurveID{
	configv1.TLSGroupSecP256r1:          tls.CurveP256,
	configv1.TLSGroupSecP384r1:          tls.CurveP384,
	configv1.TLSGroupSecP521r1:          tls.CurveP521,
	configv1.TLSGroupX25519:             tls.X25519,
	configv1.TLSGroupX25519MLKEM768:     tls.X25519MLKEM768,
	configv1.TLSGroupSecP256r1MLKEM768:  tls.SecP256r1MLKEM768,
	configv1.TLSGroupSecP384r1MLKEM1024: tls.SecP384r1MLKEM1024,
}

// NewTLSConfigFromProfile adds group conversion to the shared TLS helper.
// Unsupported ciphers and groups are returned for logging; empty groups preserve
// existing curve preferences.
// crypto/tls filters configured groups against its active FIPS policy.
//
// TODO: Remove this adapter in favor of the group-aware shared helper once CO
// updates to Kubernetes 1.36.
func NewTLSConfigFromProfile(profile configv1.TLSProfileSpec) (func(*tls.Config), []string) {
	configure, unsupported := tlspkg.NewTLSConfigFromProfile(profile)
	var curves []tls.CurveID
	for _, group := range profile.Groups {
		curve, ok := curveIDs[group]
		if !ok {
			unsupported = append(unsupported, string(group))
			continue
		}
		curves = append(curves, curve)
	}

	return func(c *tls.Config) {
		configure(c)
		if len(curves) > 0 {
			c.CurvePreferences = curves
		}
	}, unsupported
}
