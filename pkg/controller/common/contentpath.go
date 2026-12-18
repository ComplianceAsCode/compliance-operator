package common

import (
	"fmt"
	"regexp"
	"strings"
)

// contentPathRegexp is the set of characters allowed in a content file path
// (ProfileBundle.spec.contentFile/celContentFile, ComplianceScan.spec.content).
// These values end up in `sh -c` command lines of privileged or content pods,
// so anything that could act as a shell metacharacter is rejected.
var contentPathRegexp = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

// ValidateContentPath returns an error if value is not a safe, relative-looking
// content file path: it must match [A-Za-z0-9._/-]+ and must not contain a ".."
// path element. field is only used in the error message.
func ValidateContentPath(field, value string) error {
	if !contentPathRegexp.MatchString(value) {
		return fmt.Errorf("%s %q is invalid: only letters, digits, '.', '_', '-' and '/' are allowed", field, value)
	}
	for _, elem := range strings.Split(value, "/") {
		if elem == ".." {
			return fmt.Errorf("%s %q is invalid: '..' path elements are not allowed", field, value)
		}
	}
	return nil
}
