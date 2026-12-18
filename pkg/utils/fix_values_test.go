package utils

import (
	"fmt"
	"strings"

	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
)

// A KubeletConfig fix that pastes a value as a plain YAML scalar, as the
// kubelet eviction threshold rules do.
const kubeletEvictionFix = `---
apiVersion: machineconfiguration.openshift.io/v1
kind: KubeletConfig
spec:
  kubeletConfig:
    evictionHard:
      memory.available: {{.var_kubelet_evictionhard_memory_available}}
`

const kubeletEvictionVar = "var_kubelet_evictionhard_memory_available"

// The login banner fix, which encodes the value.
const loginBannerFix = `---
apiVersion: machineconfiguration.openshift.io/v1
kind: MachineConfig
spec:
  config:
    ignition:
      version: 3.1.0
    storage:
      files:
        - contents:
            source: data:,{{.login_banner_contents | unescapeNewlines | urlencode}}
          mode: 0644
          path: /etc/issue.d/legal-notice
          overwrite: true
`

const twoObjectFix = `---
apiVersion: v1
kind: ConfigMap
metadata:
  name: first
  namespace: default
data:
  key: {{.var_first}}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: prefix-{{.var_name}}
  namespace: default
data:
  ciphers: [{{.var_list}}]
`

// A minimal data stream with the kubelet eviction rule, in the form the parser
// reads it.
const evictionDataStream = `<?xml version="1.0" encoding="UTF-8"?>
<ds:data-stream-collection xmlns:ds="http://scap.nist.gov/schema/scap/source/1.2" xmlns:xccdf-1.2="http://checklists.nist.gov/xccdf/1.2" xmlns:oval-def="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:ocil="http://scap.nist.gov/schema/ocil/2.0">
  <ds:component id="xccdf">
    <xccdf-1.2:Benchmark id="xccdf_org.ssgproject.content_benchmark_TEST">
      <xccdf-1.2:Value id="xccdf_org.ssgproject.content_value_var_kubelet_evictionhard_memory_available" type="string">
        <xccdf-1.2:value>200Mi</xccdf-1.2:value>
      </xccdf-1.2:Value>
      <xccdf-1.2:Rule id="xccdf_org.ssgproject.content_rule_kubelet_eviction_thresholds_set_hard_memory_available" severity="medium">
        <xccdf-1.2:title>Ensure Eviction threshold Settings Are Set - evictionHard: memory.available</xccdf-1.2:title>
        <xccdf-1.2:fix id="kubelet_eviction_thresholds_set_hard_memory_available" system="urn:xccdf:fix:script:kubernetes">` + kubeletEvictionFix + `</xccdf-1.2:fix>
      </xccdf-1.2:Rule>
    </xccdf-1.2:Benchmark>
  </ds:component>
  <ds:component id="oval">
    <oval-def:oval_definitions>
      <oval-def:definitions/>
      <oval-def:tests/>
      <oval-def:objects/>
      <oval-def:states/>
    </oval-def:oval_definitions>
  </ds:component>
  <ds:component id="ocil">
    <ocil:ocil><ocil:questions/></ocil:ocil>
  </ds:component>
</ds:data-stream-collection>`

// Scan results for the rule above, as the scanner writes them: the value from
// the tailoring, with its line breaks, and a failed check.
const evictionResultsFormat = `<?xml version="1.0" encoding="UTF-8"?>
<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_org.open-scap_testresult_test">
  <set-value idref="xccdf_org.ssgproject.content_value_var_kubelet_evictionhard_memory_available">%s</set-value>
  <rule-result idref="xccdf_org.ssgproject.content_rule_kubelet_eviction_thresholds_set_hard_memory_available" severity="medium">
    <result>fail</result>
  </rule-result>
</TestResult>`

// A second object, as a value would have to bring it into a fix.
const extraObject = "\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: extra\n  namespace: default\n"

var _ = Describe("Values used in a fix", func() {
	render := func(fix string, values map[string]string) ([]*unstructured.Unstructured, error) {
		rems, err := remediationsFromString(scheme.Scheme, "scan-a-rule", "test-ns", fix, values)
		objs := make([]*unstructured.Unstructured, 0, len(rems))
		for _, rem := range rems {
			objs = append(objs, rem.Spec.Current.Object)
		}
		return objs, err
	}

	evictionValue := func(value string) ([]*unstructured.Unstructured, error) {
		return render(kubeletEvictionFix, map[string]string{kubeletEvictionVar: value})
	}

	It("are pasted into the objects of the fix", func() {
		objs, err := evictionValue("200Mi")
		Expect(err).To(BeNil())
		Expect(objs).To(HaveLen(1))
		got, _, _ := unstructured.NestedString(objs[0].Object, "spec", "kubeletConfig", "evictionHard", "memory.available")
		Expect(got).To(Equal("200Mi"))
	})

	It("can't add an object to the fix", func() {
		objs, err := evictionValue("200Mi" + extraObject)
		Expect(err).To(MatchError(ErrRemediationStructureChanged))
		Expect(err.Error()).To(ContainSubstring("var-kubelet-evictionhard-memory-available"))
		Expect(objs).To(BeEmpty())
	})

	It("can't change the kind of an object", func() {
		for _, lineBreak := range []string{"\n", "\r", "\u2028"} {
			objs, err := evictionValue("200Mi" + lineBreak + "kind: ConfigMap")
			Expect(err).To(MatchError(ErrRemediationStructureChanged), "line break %q", lineBreak)
			Expect(objs).To(BeEmpty())
		}
	})

	It("can't give an object a name or a namespace", func() {
		_, err := evictionValue("200Mi\nmetadata:\n  name: extra")
		Expect(err).To(MatchError(ErrRemediationStructureChanged))
		_, err = evictionValue("200Mi\nmetadata:\n  namespace: default")
		Expect(err).To(MatchError(ErrRemediationStructureChanged))
	})

	It("can't add an object through escaped line breaks", func() {
		fix := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: banner\n  namespace: default\n" +
			"data:\n  banner: {{.var_banner | unescapeNewlines}}\n"
		value := strings.ReplaceAll("text"+extraObject, "\n", `\n`)

		objs, err := render(fix, map[string]string{"var_banner": value})
		Expect(err).To(MatchError(ErrRemediationStructureChanged))
		Expect(objs).To(BeEmpty())
	})

	It("may have line breaks where the fix encodes them", func() {
		value := `Authorized users only.\nAll activity may be monitored.` + extraObject

		objs, err := render(loginBannerFix, map[string]string{"login_banner_contents": value})
		Expect(err).To(BeNil())
		Expect(objs).To(HaveLen(1))
		Expect(objs[0].GetKind()).To(Equal("MachineConfig"))
	})

	It("keep working in a fix with several objects, lists and a name taken from a value", func() {
		objs, err := render(twoObjectFix, map[string]string{
			"var_first": "1",
			"var_name":  "second",
			"var_list":  "TLS_A,TLS_B",
		})
		Expect(err).To(BeNil())
		Expect(objs).To(HaveLen(2))
		Expect(objs[1].GetName()).To(Equal("prefix-second"))
		ciphers, _, _ := unstructured.NestedStringSlice(objs[1].Object, "data", "ciphers")
		Expect(ciphers).To(Equal([]string{"TLS_A", "TLS_B"}))
	})

	It("leave a fix whose values are not set as it was", func() {
		objs, err := render(kubeletEvictionFix, map[string]string{})
		Expect(err).To(BeNil())
		Expect(objs).To(HaveLen(1))
	})

	Context("when the scan results are parsed", func() {
		parse := func(value string) ([]*ParseResult, error) {
			dsDom, err := ParseContent(strings.NewReader(evictionDataStream))
			Expect(err).To(BeNil())
			results := strings.NewReader(fmt.Sprintf(evictionResultsFormat, value))
			return ParseResultsFromContentAndXccdf(scheme.Scheme, "scan-a", "test-ns", dsDom, results, nil)
		}

		It("generates the remediation of a failed check", func() {
			results, err := parse("200Mi")
			Expect(err).To(BeNil())
			Expect(results).To(HaveLen(1))
			Expect(results[0].Remediations).To(HaveLen(1))
			Expect(results[0].RemediationError).To(BeEmpty())
		})

		It("generates no remediation, and says why, if a value changes the objects of the fix", func() {
			results, err := parse("200Mi" + extraObject)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("kubelet_eviction_thresholds_set_hard_memory_available"))
			Expect(results).To(HaveLen(1))
			Expect(results[0].CheckResult).ToNot(BeNil())
			Expect(results[0].Remediations).To(BeEmpty())
			Expect(results[0].RemediationError).To(ContainSubstring(ErrRemediationStructureChanged.Error()))
		})
	})
})
