package common_test

import (
	. "github.com/onsi/ginkgo"
	"github.com/onsi/ginkgo/extensions/table"
	. "github.com/onsi/gomega"

	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

var _ = Describe("ValidateContentPath", func() {
	table.DescribeTable("accepts safe paths",
		func(v string) { Expect(common.ValidateContentPath("f", v)).To(Succeed()) },
		table.Entry("plain", "ssg-ocp4-ds.xml"),
		table.Entry("underscore", "my_content.xml"),
		table.Entry("subdir", "dir/ssg-ocp4-ds.xml"),
		table.Entry("leading slash", "/ssg-ocp4-ds.xml"),
		table.Entry("dots in name", "a..b.xml"),
	)
	table.DescribeTable("rejects unsafe paths",
		func(v string) { Expect(common.ValidateContentPath("f", v)).ToNot(Succeed()) },
		table.Entry("empty", ""),
		table.Entry("semicolon", "x; id"),
		table.Entry("pipe", "x|id"),
		table.Entry("command substitution", "$(id)"),
		table.Entry("backtick", "`id`"),
		table.Entry("space", "a b"),
		table.Entry("ampersand", "a&&b"),
		table.Entry("newline", "a\nb"),
		table.Entry("quote", "a'b"),
		table.Entry("parent traversal", "../etc/passwd"),
		table.Entry("embedded traversal", "a/../../b"),
	)
})

var _ = Describe("ValidateXCCDFID", func() {
	table.DescribeTable("accepts the IDs of profiles and rules, and object names",
		func(v string) { Expect(common.ValidateXCCDFID("f", v)).To(Succeed()) },
		table.Entry("profile", "xccdf_org.ssgproject.content_profile_cis-node"),
		table.Entry("rule", "xccdf_org.ssgproject.content_rule_audit_rules_dac_modification_chmod"),
		table.Entry("tailored profile", "xccdf_compliance.openshift.io_profile_my-tailored-profile"),
		table.Entry("other vendor", "xccdf_mil.disa.stig_profile_MAC-1_Classified"),
		table.Entry("short name", "e8"),
		table.Entry("object name starting with a digit", "1-custom.cel"),
	)
	table.DescribeTable("rejects anything else",
		func(v string) { Expect(common.ValidateXCCDFID("f", v)).ToNot(Succeed()) },
		table.Entry("empty", ""),
		table.Entry("space", "xccdf_org.ssgproject.content_profile_cis --results /x"),
		table.Entry("leading dash", "--results"),
		table.Entry("leading dot", ".hidden"),
		table.Entry("semicolon", "x;id"),
		table.Entry("command substitution", "$(id)"),
		table.Entry("backtick", "`id`"),
		table.Entry("quote", "a'b"),
		table.Entry("newline", "a\nb"),
		table.Entry("colon", "a:b"),
		table.Entry("slash", "a/b"),
		table.Entry("glob", "a*"),
	)
})
