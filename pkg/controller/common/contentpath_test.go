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
