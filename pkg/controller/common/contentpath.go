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

// xccdfIDRegexp is what the profile and rule of a scan
// (ComplianceScan.spec.profile and spec.rule) may be. XCCDF IDs are XML names
// without colons, and the IDs of the profiles and rules of the compliance
// content only use these characters; the profile of a CEL scan is the name of
// a Kubernetes object. The values end up in the command line of the scanner,
// so anything else is rejected, including a leading '-'.
var xccdfIDRegexp = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

// ValidateXCCDFID returns an error if value is not a safe XCCDF ID or object
// name: it must match [A-Za-z0-9_][A-Za-z0-9._-]*. field is only used in the
// error message.
func ValidateXCCDFID(field, value string) error {
	if !xccdfIDRegexp.MatchString(value) {
		return fmt.Errorf("%s %q is invalid: only letters, digits, '.', '_' and '-' are allowed, "+
			"and it can't start with '.' or '-'", field, value)
	}
	return nil
}
