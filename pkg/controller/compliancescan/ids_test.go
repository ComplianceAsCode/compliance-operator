package compliancescan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/go-logr/zapr"
	. "github.com/onsi/ginkgo"
	"github.com/onsi/ginkgo/extensions/table"
	. "github.com/onsi/gomega"
	"go.uber.org/zap"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

var _ = Describe("The profile and rule of a scan", func() {
	logger := zapr.NewLogger(zap.NewNop())
	opNs := common.GetComplianceOperatorNamespace()

	validate := func(mutate func(*compv1alpha1.ComplianceScan)) *compv1alpha1.ComplianceScan {
		scan := newPendingScan(opNs, "cis", trustedImage)
		mutate(scan)
		r := newTenantTestReconciler(scan, newTestBundle(opNs, "ocp4", trustedImage, compv1alpha1.DataStreamValid))
		_, err := r.validate(scan, logger)
		Expect(err).To(BeNil())
		return getScan(r, scan)
	}

	table.DescribeTable("make the scan be refused unless they are XCCDF IDs, in any namespace",
		func(mutate func(*compv1alpha1.ComplianceScan), field string) {
			found := validate(mutate)
			Expect(found.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
			Expect(found.Status.Result).To(Equal(compv1alpha1.ResultError))
			Expect(found.Status.ErrorMessage).To(And(
				HavePrefix(field+" "),
				ContainSubstring("only letters, digits, '.', '_' and '-' are allowed")))
		},
		table.Entry("profile with an option", func(s *compv1alpha1.ComplianceScan) {
			s.Spec.Profile = "xccdf_org.ssgproject.content_profile_cis --results /host/x"
		}, "spec.profile"),
		table.Entry("profile starting with a dash", func(s *compv1alpha1.ComplianceScan) {
			s.Spec.Profile = "--results"
		}, "spec.profile"),
		table.Entry("rule with a shell character", func(s *compv1alpha1.ComplianceScan) {
			s.Spec.Rule = "xccdf_org.ssgproject.content_rule_x;id"
		}, "spec.rule"),
		table.Entry("profile of a CEL scan", func(s *compv1alpha1.ComplianceScan) {
			s.Spec.ScannerType = compv1alpha1.ScannerTypeCEL
			s.Spec.ContentImage = ""
			s.Spec.Content = ""
			s.Spec.Profile = "cel profile"
		}, "spec.profile"),
	)

	table.DescribeTable("let a scan run when they are XCCDF IDs or object names",
		func(mutate func(*compv1alpha1.ComplianceScan)) {
			found := validate(mutate)
			Expect(found.Status.Phase).To(Equal(compv1alpha1.PhasePending))
			Expect(found.Status.ErrorMessage).To(BeEmpty())
		},
		table.Entry("profile and rule", func(s *compv1alpha1.ComplianceScan) {
			s.Spec.Rule = "xccdf_org.ssgproject.content_rule_audit_rules_dac_modification_chmod"
		}),
		table.Entry("tailored profile", func(s *compv1alpha1.ComplianceScan) {
			s.Spec.Profile = "xccdf_compliance.openshift.io_profile_my-tailored-profile"
		}),
		table.Entry("profile of a CEL scan", func(s *compv1alpha1.ComplianceScan) {
			s.Spec.ScannerType = compv1alpha1.ScannerTypeCEL
			s.Spec.ContentImage = ""
			s.Spec.Content = ""
			s.Spec.Profile = "1-custom-cel-profile"
		}),
	)

	It("are passed to the scanner as single arguments", func() {
		bash, err := exec.LookPath("bash")
		if err != nil {
			Skip("bash is not available")
		}
		dir, err := os.MkdirTemp("", "scan-script")
		Expect(err).To(BeNil())
		defer os.RemoveAll(dir)
		binDir := filepath.Join(dir, "bin")
		reportDir := filepath.Join(dir, "reports")
		argsFile := filepath.Join(dir, "args")
		Expect(os.MkdirAll(binDir, 0o755)).To(Succeed())
		Expect(os.MkdirAll(reportDir, 0o755)).To(Succeed())
		// The stub records the arguments of oscap, one per line.
		stub := "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\" >> " + argsFile + "; done\n"
		Expect(os.WriteFile(filepath.Join(binDir, "oscap"), []byte(stub), 0o755)).To(Succeed())
		script := filepath.Join(dir, "entrypoint")
		Expect(os.WriteFile(script, []byte(defaultOpenScapScriptContents), 0o755)).To(Succeed())

		cmd := exec.Command(bash, script)
		cmd.Env = []string{
			"PATH=" + binDir + ":/usr/bin:/bin",
			"PROFILE=xccdf_org.ssgproject.content_profile_cis --results /x",
			"RULE=xccdf_org.ssgproject.content_rule_a xccdf_org.ssgproject.content_rule_b",
			"CONTENT=/content/ssg-ocp4-ds.xml",
			"REPORT_DIR=" + reportDir,
			"DISCONNECTED=true",
		}
		out, err := cmd.CombinedOutput()
		Expect(err).To(BeNil(), string(out))

		recorded, err := os.ReadFile(argsFile)
		Expect(err).To(BeNil())
		args := strings.Split(strings.TrimSpace(string(recorded)), "\n")
		Expect(args).To(ContainElement("xccdf_org.ssgproject.content_profile_cis --results /x"))
		Expect(args).To(ContainElement("xccdf_org.ssgproject.content_rule_a xccdf_org.ssgproject.content_rule_b"))
		Expect(args).ToNot(ContainElement("--results"))
	})
})
