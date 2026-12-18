package utils

import (
	"bytes"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"text/template"
	"text/template/parse"

	"github.com/antchfx/xmlquery"
	"github.com/pkg/errors"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/xccdf"
)

const (
	machineConfigFixType = "urn:xccdf:fix:script:ignition"
	kubernetesFixType    = "urn:xccdf:fix:script:kubernetes"
	ocilCheckType        = "http://scap.nist.gov/schema/ocil/2"
	rulePrefix           = "xccdf_org.ssgproject.content_rule_"
	valuePrefix          = "xccdf_org.ssgproject.content_value_"
	ruleValueSuffix      = ":var:1"
	questionnaireSuffix  = "_ocil:questionnaire:1"
	questionSuffix       = "_question:question:1"
	ovalCheckPrefix      = "oval:ssg-"
	objValuePrefix       = "oval:ssg-variable"
	ovalCheckType        = "http://oval.mitre.org/XMLSchema/oval-definitions-5"
	//index to trim `{{`and`}}`
	trimStartIndex = 2
	trimEndIndex   = 2
)

// ComplianceAsCode annotations
const (
	// Establishes that a remediation depends on an XCCDF check
	dependencyAnnotationKey = "complianceascode.io/depends-on"
	// Establishes that a remediation is applicable to specific node role
	nodeRoleAnnotationKey = "complianceascode.io/node-role"
	// Establishes that is meant for policy enforcement of a certain type
	enforcementTypeAnnotationKey = "complianceascode.io/enforcement-type"
	// Establishes that a remediation is applicable to a certain range of Kubernetes version
	k8sVersionAnnotationKey = "complianceascode.io/k8s-version"
	// Establishes that a remediation depends on another Kubernetes object
	kubeDependencyAnnotationKey = "complianceascode.io/depends-on-obj"
	// Establishes that a remediation is applicable to a certain range of OpenShift version
	ocpVersionAnnotationKey = "complianceascode.io/ocp-version"
	// Establishes that a remediation is optional; thus errors applying won't be reflected
	optionalAnnotationKey = "complianceascode.io/optional"
	// Establishes the type of remediation; could be enforcement or configuration
	remediationTypeAnnotationKey = "complianceascode.io/remediation-type"
	// Establishes that a remediation needs a value to be defined
	valueInputRequiredAnnotationKey = "complianceascode.io/value-input-required"
)

// Constants useful for parsing warnings
const (
	endPointTag              = "ocp-api-endpoint"
	hideTag                  = "ocp-hide-rule"
	endPointTagKubeletconfig = "ocp-api-endpoint-kubeletconfig"
	dumpLocationClass        = "ocp-dump-location"
	filterTypeClass          = "ocp-api-filter"
	filteredEndpointClass    = "filtered"
)

type ParseResult struct {
	Id           string
	CheckResult  *compv1alpha1.ComplianceCheckResult
	Remediations []*compv1alpha1.ComplianceRemediation
	// RemediationError says why no remediation was generated from the fix of
	// the rule when the values used in the fix changed the objects it creates
	// (see ErrRemediationStructureChanged). It is empty otherwise.
	RemediationError string
}

// ErrRemediationStructureChanged means that the values substituted into a fix
// changed the objects it creates: their number, API version, kind, name or
// namespace. No remediation is generated from such a fix.
var ErrRemediationStructureChanged = errors.New("the values used in the fix change the objects it creates")

// valuePlaceholder replaces every value when a fix is rendered to find the
// objects it creates by itself. It is a plain YAML scalar wherever a value can
// be, and URL encoding leaves it as it is.
const valuePlaceholder = "compliance-operator-value"

type ResourcePath struct {
	ObjPath         string
	DumpPath        string
	Filter          string
	SuppressWarning bool
}

// getPathsFromRuleWarning finds the API endpoint from in. The expected structure is:
//
//	<warning category="general" lang="en-US"><code class="ocp-api-endpoint">/apis/config.openshift.io/v1/oauths/cluster
//	</code></warning>
func GetPathFromWarningXML(in *xmlquery.Node, valuesList map[string]string) ([]ResourcePath, error) {
	apiPaths := []ResourcePath{}

	codeNodes := in.SelectElements("//html:code")
	errMsgs := []string{}

	for _, codeNode := range codeNodes {
		if strings.Contains(codeNode.SelectAttr("class"), endPointTag) {
			path, _, err := RenderValues(XmlNodeAsMarkdown(codeNode), valuesList)
			if len(path) == 0 {
				continue
			}
			if err != nil {
				errMsgs = append(errMsgs, err.Error())
				continue
			}
			dumpPath := path
			var filter string
			pathID := codeNode.SelectAttr("id")
			if pathID != "" {
				filterNode := in.SelectElement(fmt.Sprintf(`//*[@id="filter-%s"]`, pathID))
				dumpNode := in.SelectElement(fmt.Sprintf(`//*[@id="dump-%s"]`, pathID))
				if filterNode != nil && dumpNode != nil {
					filter, _, err = RenderValues(XmlNodeAsMarkdown(filterNode), valuesList)
					if err != nil {
						errMsgs = append(errMsgs, err.Error())
						continue
					}
					dumpPath, _, err = RenderValues(XmlNodeAsMarkdown(dumpNode), valuesList)
				}
			}
			apiPaths = append(apiPaths, ResourcePath{ObjPath: path, DumpPath: dumpPath, Filter: filter, SuppressWarning: warningHasSuppressTag(in)})
		}
	}
	if len(errMsgs) > 0 {
		return apiPaths, errors.New(strings.Join(errMsgs, "\n"))
	} else {
		return apiPaths, nil
	}
}

func warningHasApiObjects(in *xmlquery.Node) bool {
	codeNodes := in.SelectElements("//html:code")

	for _, codeNode := range codeNodes {
		if codeNode.SelectAttr("class") == endPointTag || codeNode.SelectAttr("class") == endPointTagKubeletconfig {
			return true
		}
	}

	return false
}

func warningHasHideTag(in *xmlquery.Node) bool {
	codeNodes := in.SelectElements("//html:code")

	for _, codeNode := range codeNodes {
		if codeNode.SelectAttr("class") == hideTag {
			return true
		}
	}

	return false
}

func warningHasSuppressTag(in *xmlquery.Node) bool {
	codeNodes := in.SelectElements("//html:code")

	for _, codeNode := range codeNodes {
		if codeNode.SelectAttr("class") == "ocp-suppress-warning" {
			return true
		}
	}

	return false
}

type NodeByIdHashTable map[string]*xmlquery.Node
type nodeByIdHashVariablesTable map[string][]string

func newByIdHashTable(nodes []*xmlquery.Node) NodeByIdHashTable {
	table := make(NodeByIdHashTable)
	for i := range nodes {
		ruleDefinition := nodes[i]
		ruleId := ruleDefinition.SelectAttr("id")

		table[ruleId] = ruleDefinition
	}

	return table
}

func newHashTableFromRootAndQuery(dsDom *xmlquery.Node, root, query string) NodeByIdHashTable {
	benchmarkDom := dsDom.SelectElement(root)
	rules := benchmarkDom.SelectElements(query)
	return newByIdHashTable(rules)
}

func newRuleHashTable(dsDom *xmlquery.Node) NodeByIdHashTable {
	return newHashTableFromRootAndQuery(dsDom, "//ds:component/xccdf-1.2:Benchmark", "//xccdf-1.2:Rule")
}

func NewOcilQuestionTable(dsDom *xmlquery.Node) NodeByIdHashTable {
	return newHashTableFromRootAndQuery(dsDom, "//ds:component/ocil:ocil", "//ocil:boolean_question")
}

func NewProfileTable(dsDom *xmlquery.Node) NodeByIdHashTable {
	return newHashTableFromRootAndQuery(dsDom, "//ds:component/xccdf-1.2:Benchmark", "//xccdf-1.2:Profile")
}

func newStateHashTable(dsDom *xmlquery.Node) NodeByIdHashTable {
	return newHashTableFromRootAndQuery(dsDom, "//ds:component/oval-def:oval_definitions/oval-def:states", "*")
}

func newObjHashTable(dsDom *xmlquery.Node) NodeByIdHashTable {
	return newHashTableFromRootAndQuery(dsDom, "//ds:component/oval-def:oval_definitions/oval-def:objects", "*")
}

func NewDefHashTable(dsDom *xmlquery.Node) NodeByIdHashTable {
	return newHashTableFromRootAndQuery(dsDom, "//ds:component/oval-def:oval_definitions/oval-def:definitions", "*")
}

func newValueListTable(dsDom *xmlquery.Node, statesTable, objectsTable NodeByIdHashTable) nodeByIdHashVariablesTable {
	root := "//ds:component/oval-def:oval_definitions/oval-def:tests"
	testsDom := dsDom.SelectElement(root).SelectElements("*")
	table := make(nodeByIdHashVariablesTable)

	for i := range testsDom {
		testDefinition := testsDom[i]
		testId := testDefinition.SelectAttr("id")
		var valueListState []string
		var valueListObject []string
		var valueList []string

		states := testDefinition.SelectElements("//ind:state")
		if len(states) > 0 {
			for i := range states {
				if states[i] == nil {
					continue
				}

				state, ok := statesTable[states[i].SelectAttr("state_ref")]
				if !ok {
					continue
				}
				valueListStateTemp, hasList := findAllVariablesFromState(state)
				if hasList {
					valueListState = append(valueListState, valueListStateTemp...)
				}

			}
		}

		objects := testDefinition.SelectElements("//ind:object")

		if len(objects) > 0 {
			for i := range objects {
				if objects[i] == nil {
					continue
				}

				object, ok := objectsTable[objects[i].SelectAttr("object_ref")]
				if !ok {
					continue
				}
				valueListObjectTemp, hasList := findAllVariablesFromObject(object)
				if hasList {
					valueListObject = append(valueListState, valueListObjectTemp...)
				}

			}
		}

		if len(valueListState) > 0 {
			valueList = append(valueList, valueListState...)

		}
		if len(valueListObject) > 0 {
			valueList = append(valueList, valueListObject...)
		}
		if len(valueList) > 0 {
			table[testId] = valueList
		}
	}

	return table
}

func findAllVariablesFromState(node *xmlquery.Node) ([]string, bool) {
	var valueList []string
	// Search for all descendants with var_ref attribute, not just direct children
	nodes := node.SelectElements("//*[@var_ref]")

	for i := range nodes {
		varRef := nodes[i].SelectAttr("var_ref")
		if varRef != "" {
			dnsFriendlyFixId := strings.ReplaceAll(varRef, "_", "-")
			valueFormatted := strings.TrimPrefix(dnsFriendlyFixId, ovalCheckPrefix)
			valueFormatted = strings.TrimSuffix(valueFormatted, ruleValueSuffix)

			// Only include variables that start with "var-" (after underscore replacement)
			// This filters out internal variables like ocp-data-root, filepath-suffix, etc.
			if strings.HasPrefix(valueFormatted, "var-") {
				valueList = append(valueList, valueFormatted)
			}
		}
	}
	if len(valueList) > 0 {
		return valueList, true
	} else {
		return valueList, false
	}

}

func findAllVariablesFromObject(node *xmlquery.Node) ([]string, bool) {
	var valueList []string
	nodes := node.SelectElements("//ind:var_ref")
	for i := range nodes {
		if nodes[i].InnerText() != "" {
			dnsFriendlyFixId := strings.ReplaceAll(nodes[i].InnerText(), "_", "-")
			valueFormatted := strings.TrimPrefix(dnsFriendlyFixId, ovalCheckPrefix)
			valueFormatted = strings.TrimSuffix(valueFormatted, ruleValueSuffix)

			// Only include variables that start with "var-" (after underscore replacement)
			// This filters out internal variables like ocp-data-root, filepath-suffix, etc.
			if strings.HasPrefix(valueFormatted, "var-") {
				valueList = append(valueList, valueFormatted)
			}
		}
	}
	if len(valueList) > 0 {
		return valueList, true
	} else {
		return valueList, false
	}
}

func GetRuleProfile(rule *xmlquery.Node, profileTable NodeByIdHashTable) NodeByIdHashTable {
	// loop through profile table to find which profile uses the rule
	ruleProfile := make(NodeByIdHashTable)
	for _, profile := range profileTable {
		for _, selectRule := range profile.SelectElements("//xccdf-1.2:select") {
			if selectRule.SelectAttr("idref") == rule.SelectAttr("id") {
				if selectRule.SelectAttr("selected") == "true" {
					ruleProfile[profile.SelectAttr("id")] = profile
				}
			}
		}
	}
	return ruleProfile
}

func GetRuleOvalTest(rule *xmlquery.Node, defTable NodeByIdHashTable) NodeByIdHashTable {
	var ovalRefEl *xmlquery.Node
	testList := make(map[string]*xmlquery.Node)
	for _, check := range rule.SelectElements("//xccdf-1.2:check") {
		if check.SelectAttr("system") == ovalCheckType {
			ovalRefEl = check.SelectElement("xccdf-1.2:check-content-ref")
			break
		}
	}

	if ovalRefEl == nil {
		return testList
	}

	ovalCheckName := strings.TrimSpace(ovalRefEl.SelectAttr("name"))
	ovalTest, ok := defTable[ovalCheckName]
	if !ok {
		return testList
	}

	// For default case where there isn't logic operator
	ovalTests := ovalTest.SelectElements("//oval-def:criterion")
	for i := range ovalTests {
		if ovalTests[i].SelectAttr("test_ref") == "" {
			continue
		}
		testList[ovalTests[i].SelectAttr("test_ref")] = ovalTests[i]
	}

	// For cases where there are extend definitions
	extendDef := ovalTest.SelectElements("//oval-def:extend_definition")

	if len(extendDef) == 0 {
		return testList
	}

	for i := range extendDef {
		if extendDef[i].SelectAttr("definition_ref") == "" {
			continue
		}
		testList[extendDef[i].SelectAttr("definition_ref")] = extendDef[i]
	}
	return testList
}

// GetVariablesFromCheckExport extracts variable names from XCCDF check-export elements
// Returns a list of DNS-friendly variable names (with underscores replaced by hyphens)
// Only returns variables with the "var_" or "var-" prefix, filtering out internal variables
// like ocp_data_root, filepath_suffix, etc.
func GetVariablesFromCheckExport(rule *xmlquery.Node) []string {
	var variables []string

	// Look for all check elements in the rule
	for _, check := range rule.SelectElements("//xccdf-1.2:check") {
		// Find all check-export elements within this check
		checkExports := check.SelectElements("xccdf-1.2:check-export")
		for _, exportEl := range checkExports {
			// Get the value-id attribute which references the XCCDF variable
			// Format: "xccdf_org.ssgproject.content_value_<variable_name>"
			valueID := exportEl.SelectAttr("value-id")
			if valueID == "" {
				continue
			}

			// Extract the variable name from the value-id
			if strings.HasPrefix(valueID, valuePrefix) {
				varName := strings.TrimPrefix(valueID, valuePrefix)

				// Only include variables that start with "var_" prefix
				// This filters out internal variables like ocp_data_root, filepath_suffix, etc.
				if !strings.HasPrefix(varName, "var_") {
					continue
				}

				// Convert to DNS-friendly format (replace underscores with hyphens)
				dnsFriendlyVarName := strings.ReplaceAll(varName, "_", "-")
				variables = append(variables, dnsFriendlyVarName)
			}
		}
	}

	return RemoveDuplicate(variables)
}

func RemoveDuplicate(input []string) []string {
	if len(input) <= 1 {
		return input // No duplicates possible with 0 or 1 element
	}

	// More efficient to use struct{} as map value since it doesn't use additional memory
	seen := make(map[string]struct{}, len(input))
	result := make([]string, 0, len(input))

	for _, item := range input {
		if _, exists := seen[item]; !exists {
			seen[item] = struct{}{}
			result = append(result, item)
		}
	}

	return result
}

func getValueListUsedForRule(rule *xmlquery.Node, ovalTable nodeByIdHashVariablesTable, defTable NodeByIdHashTable, ocilTable NodeByIdHashTable, variableList map[string]string, warningVariables []string) []string {
	var valueList []string
	ruleTests := GetRuleOvalTest(rule, defTable)
	// Extract variables from OVAL tests
	for test := range ruleTests {
		valueListTemp, ok := ovalTable[test]
		if !ok {
			continue
		}
		valueList = append(valueList, valueListTemp...)

	}
	// Extract variables from OCIL instructions
	_, valueListInstruct := GetInstructionsForRule(rule, ocilTable, variableList)
	if len(valueListInstruct) > 0 {
		valueList = append(valueList, valueListInstruct...)
	}
	// Add variables from warnings (already extracted)
	if len(warningVariables) > 0 {
		valueList = append(valueList, warningVariables...)
	}
	// Extract variables from check-export elements
	checkExportVars := GetVariablesFromCheckExport(rule)
	if len(checkExportVars) > 0 {
		valueList = append(valueList, checkExportVars...)
	}
	if len(valueList) == 0 {
		return valueList
	}
	valueList = RemoveDuplicate(valueList)
	//remove duplicate because one rule can have different tests that use same variable, so we want to remove the extra variable since we
	//want to associate rule with value not specify check
	valueList = sort.StringSlice(valueList)
	var settableValueList []string
	for i := range valueList {
		if _, ok := variableList[strings.ReplaceAll(valueList[i], "-", "_")]; ok {
			settableValueList = append(settableValueList, valueList[i])
		}
	}

	return settableValueList
}
func getRuleOcilQuestionID(rule *xmlquery.Node) string {
	var ocilRefEl *xmlquery.Node

	for _, check := range rule.SelectElements("//xccdf-1.2:check") {
		if check.SelectAttr("system") == ocilCheckType {
			ocilRefEl = check.SelectElement("xccdf-1.2:check-content-ref")
			break
		}
	}

	if ocilRefEl == nil {
		return ""
	}

	questionnareName := ocilRefEl.SelectAttr("name")
	if strings.HasSuffix(questionnareName, questionnaireSuffix) == false {
		return ""
	}

	return strings.TrimSuffix(questionnareName, questionnaireSuffix) + questionSuffix
}

func GetInstructionsForRule(rule *xmlquery.Node, ocilTable NodeByIdHashTable, valuesList map[string]string) (instructionText string, valuesRendered []string) {
	// convert rule's questionnaire ID to question ID
	ruleQuestionId := getRuleOcilQuestionID(rule)

	// look up the node
	questionNode, ok := ocilTable[ruleQuestionId]
	if !ok {
		return "", nil
	}

	// if not found, return empty string
	textNode := questionNode.SelectElement("ocil:question_text")
	if textNode == nil {
		return "", nil
	}

	if textNode.InnerText() == "" {
		return "", nil
	}

	textNodeStr, valuesRendered, err := RenderValues(textNode.InnerText(), valuesList)
	if err != nil {
		return "", nil
	}

	// if found, strip the last line
	textSlice := strings.Split(textNodeStr, "\n")
	for i, line := range textSlice {
		textSlice[i] = strings.TrimSpace(line)
	}
	if len(textSlice) > 1 {
		textSlice = textSlice[:len(textSlice)-1]
	}

	return strings.Join(textSlice, "\n"), valuesRendered
}

// ParseContent parses the DataStream and returns the XML document
func ParseContent(dsReader io.Reader) (*xmlquery.Node, error) {
	dsDom, err := xmlquery.Parse(dsReader)
	if err != nil {
		return nil, err
	}
	return dsDom, nil
}

func ParseResultsFromContentAndXccdf(scheme *runtime.Scheme, scanName string, namespace string,
	dsDom *xmlquery.Node, resultsReader io.Reader, manualRules []string) ([]*ParseResult, error) {

	resultsDom, err := xmlquery.Parse(resultsReader)
	if err != nil {
		return nil, err
	}
	allValues := xmlquery.Find(resultsDom, "//set-value")
	valuesList := make(map[string]string)

	for _, codeNode := range allValues {
		valuesList[strings.TrimPrefix(codeNode.SelectAttr("idref"), valuePrefix)] = codeNode.InnerText()
	}

	ruleTable := newRuleHashTable(dsDom)
	questionsTable := NewOcilQuestionTable(dsDom)
	statesTable := newStateHashTable(dsDom)
	objsTable := newObjHashTable(dsDom)
	defTable := NewDefHashTable(dsDom)
	ovalTestVarTable := newValueListTable(dsDom, statesTable, objsTable)
	results := resultsDom.SelectElements("//rule-result")
	parsedResults := make([]*ParseResult, 0)
	var remErrs string

	for i := range results {
		result := results[i]
		ruleIDRef := result.SelectAttr("idref")
		if ruleIDRef == "" {
			continue
		}

		resultRule := ruleTable[ruleIDRef]
		if resultRule == nil {
			continue
		}

		instructions, _ := GetInstructionsForRule(resultRule, questionsTable, valuesList)
		warnings, warningVariables := GetWarningsForRule(resultRule, valuesList)
		ruleValues := getValueListUsedForRule(resultRule, ovalTestVarTable, defTable, questionsTable, valuesList, warningVariables)
		resCheck, err := newComplianceCheckResult(result, resultRule, ruleIDRef, instructions, warnings, scanName, namespace, ruleValues, manualRules, valuesList)
		if err != nil {
			continue
		}

		if resCheck != nil {
			pr := &ParseResult{
				Id:          ruleIDRef,
				CheckResult: resCheck,
			}
			pr.Remediations, err = newComplianceRemediation(scheme, scanName, namespace, resultRule, valuesList)
			if err != nil {
				remErrs = "CheckID." + ruleIDRef + err.Error() + "\n"
				if errors.Is(err, ErrRemediationStructureChanged) {
					pr.RemediationError = err.Error()
				}
			}
			parsedResults = append(parsedResults, pr)
		}
	}
	if remErrs != "" {
		return parsedResults, errors.New(remErrs)
	}
	return parsedResults, nil

}

// Returns a new complianceCheckResult if the check data is usable
func newComplianceCheckResult(result *xmlquery.Node, rule *xmlquery.Node, ruleIdRef, instructions string, warnings []string, scanName, namespace string, ruleValues []string, manualRules []string, valuesList map[string]string) (*compv1alpha1.ComplianceCheckResult, error) {
	name := nameFromId(scanName, ruleIdRef)
	mappedStatus, err := mapComplianceCheckResultStatus(result)
	if err != nil {
		return nil, err
	}
	if mappedStatus == compv1alpha1.CheckResultNoResult {
		return nil, nil
	}

	mappedSeverity, err := mapComplianceCheckResultSeverity(rule)
	if err != nil {
		return nil, err
	}

	// check if rule is set as manual rules in TailoredProfile
	if xccdf.IsManualRule(IDToDNSFriendlyName(ruleIdRef), manualRules) {
		mappedStatus = compv1alpha1.CheckResultManual
	}

	annotations := make(map[string]string)

	if RuleHasHideTagWarning(rule) {
		annotations[compv1alpha1.RuleHideTagAnnotationKey] = "true"
	}

	var renderError error

	description, err := complianceCheckResultDescription(rule, valuesList)
	if err != nil {
		renderError = fmt.Errorf("error rendering description: %w", err)
	}
	rationale, err := complianceCheckResultRationale(rule, valuesList)
	if err != nil {
		err = fmt.Errorf("error rendering rationale: %w", err)
		if renderError != nil {
			renderError = fmt.Errorf("%w; %v", renderError, err)
		} else {
			renderError = err
		}
	}
	return &compv1alpha1.ComplianceCheckResult{
		ObjectMeta: v1.ObjectMeta{
			Name:        name,
			Namespace:   namespace,
			Annotations: annotations,
		},
		ID:           ruleIdRef,
		Status:       mappedStatus,
		Severity:     mappedSeverity,
		Instructions: instructions,
		Description:  description,
		Rationale:    rationale,
		Warnings:     warnings,
		ValuesUsed:   ruleValues,
	}, renderError
}

func getSafeText(nptr *xmlquery.Node, elem string) string {
	elemNode := nptr.SelectElement(elem)
	if elemNode == nil {
		return ""
	}

	return elemNode.InnerText()
}

func complianceCheckResultDescription(rule *xmlquery.Node, valuesList map[string]string) (string, error) {
	title := getSafeText(rule, "xccdf-1.2:title")
	if title != "" {
		title = title + "\n"
	}
	description, err := getElementText(rule, "xccdf-1.2:description", valuesList)
	return title + description, err
}

func complianceCheckResultRationale(rule *xmlquery.Node, valuesList map[string]string) (string, error) {
	return getElementText(rule, "xccdf-1.2:rationale", valuesList)
}

func getElementText(nptr *xmlquery.Node, elem string, valuesList map[string]string) (string, error) {
	elemSelected := nptr.SelectElement(elem)
	if elemSelected != nil {
		elemRendered, _, err := RenderValues(XmlNodeAsMarkdownPreRender(elemSelected, true), valuesList)
		if err != nil {
			return "", fmt.Errorf("error rendering element: %v", err)
		}
		return elemRendered, nil
	}
	return "", nil
}

func GetWarningsForRule(rule *xmlquery.Node, valuesList map[string]string) ([]string, []string) {
	warningObjs := rule.SelectElements("//xccdf-1.2:warning")
	warnings := []string{}
	warningText := ""
	for _, warn := range warningObjs {
		if warn == nil {
			continue
		}
		warningText += warn.InnerText()
		// We skip this warning if it's relevant
		// to parsing the API paths.
		if warningHasApiObjects(warn) {
			continue
		}
		warnings = append(warnings, XmlNodeAsMarkdown(warn))
	}
	_, valuesRendered, _ := RenderValues(warningText, valuesList)
	if len(warnings) == 0 {
		return nil, valuesRendered
	}
	return warnings, valuesRendered
}

func RuleHasApiObjectWarning(rule *xmlquery.Node) bool {
	warningObjs := rule.SelectElements("//xccdf-1.2:warning")

	for _, warn := range warningObjs {
		if warn == nil {
			continue
		}
		if warningHasApiObjects(warn) {
			return true
		}
	}

	return false
}

func RuleHasHideTagWarning(rule *xmlquery.Node) bool {
	warningObjs := rule.SelectElements("//xccdf-1.2:warning")

	for _, warn := range warningObjs {
		if warn == nil {
			continue
		}
		if warningHasHideTag(warn) {
			return true
		}
	}

	return false
}

func mapComplianceCheckResultSeverity(result *xmlquery.Node) (compv1alpha1.ComplianceCheckResultSeverity, error) {
	severityAttr := result.SelectAttr("severity")
	if severityAttr == "" {
		return "", errors.New("result node has no 'severity' attribute")
	}

	// All severities can be found in https://csrc.nist.gov/CSRC/media/Publications/nistir/7275/rev-4/final/documents/nistir-7275r4_updated-march-2012_clean.pdf
	// section 6.6.4.2 table 9
	switch severityAttr {
	case "unknown":
		return compv1alpha1.CheckResultSeverityUnknown, nil
	case "info":
		return compv1alpha1.CheckResultSeverityInfo, nil
	case "low":
		return compv1alpha1.CheckResultSeverityLow, nil
	case "medium":
		return compv1alpha1.CheckResultSeverityMedium, nil
	case "high":
		return compv1alpha1.CheckResultSeverityHigh, nil
	}

	return compv1alpha1.CheckResultSeverityUnknown, nil
}

func mapComplianceCheckResultStatus(result *xmlquery.Node) (compv1alpha1.ComplianceCheckStatus, error) {
	resultEl := result.SelectElement("result")
	if resultEl == nil {
		return "", errors.New("result node has no 'result' attribute")
	}

	// All states can be found at https://csrc.nist.gov/CSRC/media/Publications/nistir/7275/rev-4/final/documents/nistir-7275r4_updated-march-2012_clean.pdf
	// section 6.6.4.2, table 26
	switch resultEl.InnerText() {
	// The standard says that "Fixed means the rule failed initially but was then fixed"
	case "pass", "fixed":
		return compv1alpha1.CheckResultPass, nil
	case "fail":
		return compv1alpha1.CheckResultFail, nil
		// Unknown state is when the rule runs to completion, but then the results can't be interpreted
	case "error", "unknown":
		return compv1alpha1.CheckResultError, nil
		// Notchecked means the rule does not even have a check,
		// and the administrators must inspect the rule manually (e.g. disable something in BIOS),
	case "notchecked":
		return compv1alpha1.CheckResultManual, nil
		// informational means that the rule has a check which failed, but the severity is low, depending
		// on the environment (e.g. disable USB support completely from the kernel cmdline)
	case "informational":
		return compv1alpha1.CheckResultInfo, nil
		// We map notapplicable to Skipped. Notapplicable means the rule was selected
		// but does not apply to the current configuration (e.g. arch-specific),
	case "notapplicable":
		return compv1alpha1.CheckResultNotApplicable, nil
	case "notselected":
		// We map notselected to nothing, as the test wasn't included in the benchmark
		return compv1alpha1.CheckResultNoResult, nil
	}

	return compv1alpha1.CheckResultNoResult, fmt.Errorf("couldn't match %s to a known state", resultEl.InnerText())
}

func newComplianceRemediation(scheme *runtime.Scheme, scanName, namespace string, rule *xmlquery.Node, resultValues map[string]string) ([]*compv1alpha1.ComplianceRemediation, error) {
	for _, fix := range rule.SelectElements("//xccdf-1.2:fix") {
		if isRelevantFix(fix) {
			return remediationFromFixElement(scheme, fix, scanName, namespace, resultValues)
		}
	}

	return nil, nil
}

func isRelevantFix(fix *xmlquery.Node) bool {
	if fix.SelectAttr("system") == machineConfigFixType {
		return true
	}
	if fix.SelectAttr("system") == kubernetesFixType {
		return true
	}
	return false
}

func nameFromId(scanName, ruleIdRef string) string {
	return fmt.Sprintf("%s-%s", scanName, IDToDNSFriendlyName(ruleIdRef))
}

func remediationFromFixElement(scheme *runtime.Scheme, fix *xmlquery.Node, scanName, namespace string, resultValues map[string]string) ([]*compv1alpha1.ComplianceRemediation, error) {
	fixId := fix.SelectAttr("id")
	if fixId == "" {
		return nil, errors.New("there is no fix-ID attribute")
	}

	dnsFriendlyFixId := strings.ReplaceAll(fixId, "_", "-")
	remName := fmt.Sprintf("%s-%s", scanName, dnsFriendlyFixId)
	// TODO(OZZ) fix text
	return remediationsFromString(scheme, remName, namespace, fix.InnerText(), resultValues)
}

func remediationsFromString(scheme *runtime.Scheme, name string, namespace string, fixContent string, resultValues map[string]string) ([]*compv1alpha1.ComplianceRemediation, error) {
	//ToDO find and substitute the value
	fixWithValue, valuesUsedList, notFoundValueList, parsingError := parseValues(fixContent, resultValues)
	if parsingError != nil {
		return nil, parsingError
	}

	objs, err := ReadObjectsFromYAML(strings.NewReader(fixWithValue))
	if err != nil {
		return nil, err
	}
	if fixWithValue != fixContent {
		// The values were pasted into the fix as text. Make sure they did not
		// change which objects it creates.
		if err := checkFixObjects(fixContent, resultValues, objs); err != nil {
			if len(valuesUsedList) > 0 {
				err = fmt.Errorf("%w (values used: %s)", err, strings.Join(valuesUsedList, ","))
			}
			return nil, err
		}
	}
	rems := make([]*compv1alpha1.ComplianceRemediation, 0, len(objs))
	for idx := range objs {
		obj := objs[idx]
		annotations := make(map[string]string)

		if len(notFoundValueList) > 0 {
			annotations = handleNotFoundValue(notFoundValueList, annotations)
		}
		if len(valuesUsedList) > 0 {
			annotations = handleValueUsed(valuesUsedList, annotations)
		}

		if hasValueRequiredAnnotation(obj) {
			if (len(notFoundValueList) == 0) && (len(valuesUsedList) == 0) {
				return nil, errors.New("do not have any parsed xccdf variable, shoudn't any required values")
			} else {
				annotations = handleValueRequiredAnnotation(obj, annotations)
			}
		}

		if hasDependencyAnnotation(obj) {
			annotations = handleDependencyAnnotation(obj, annotations)
		}

		if hasNodeRoleAnnotation(obj) {
			annotations = handleNodeRoleAnnotation(obj, annotations)
		}

		if hasOptionalAnnotation(obj) {
			annotations = handleOptionalAnnotation(obj, annotations)
		}

		if hasVersionDependencyAnnotation(obj) {
			annotations = handleVersionDependencyAnnotation(obj, annotations)
		}

		remType := compv1alpha1.ConfigurationRemediation
		if hasTypeAnnotation(obj) {
			remType = handleRemediationTypeAnnotation(obj)
		}

		if remType == compv1alpha1.EnforcementRemediation &&
			hasEnforcementTypeAnnotation(obj) {
			annotations = handleEnforcementTypeAnnotation(obj, annotations)
		}

		var remName string
		if idx == 0 {
			// Use result's name
			remName = name
		} else {
			remName = fmt.Sprintf("%s-%d", name, idx)
		}

		rems = append(rems, &compv1alpha1.ComplianceRemediation{
			ObjectMeta: v1.ObjectMeta{
				Name:        remName,
				Namespace:   namespace,
				Annotations: annotations,
			},
			Spec: compv1alpha1.ComplianceRemediationSpec{
				ComplianceRemediationSpecMeta: compv1alpha1.ComplianceRemediationSpecMeta{
					Apply: false,
					Type:  remType,
				},
				Current: compv1alpha1.ComplianceRemediationPayload{
					Object: obj,
				},
			},
			Status: compv1alpha1.ComplianceRemediationStatus{
				ApplicationState: compv1alpha1.RemediationPending,
			},
		})
	}

	return rems, nil
}

// checkFixObjects compares objs, the objects of the fix rendered with the scan's
// values, with the objects of the fix rendered with a placeholder for every
// value. If a value added or removed an object, or changed the API version,
// kind, name or namespace of one, it returns an error that wraps
// ErrRemediationStructureChanged. A field that the fix itself takes from a
// value may differ.
func checkFixObjects(fixContent string, resultValues map[string]string, objs []*unstructured.Unstructured) error {
	placeholders := make(map[string]string, len(resultValues))
	for name := range resultValues {
		placeholders[name] = valuePlaceholder
	}
	fixWithPlaceholders, _, _, err := parseValues(fixContent, placeholders)
	if err != nil {
		return err
	}
	want, err := ReadObjectsFromYAML(strings.NewReader(fixWithPlaceholders))
	if err != nil {
		return fmt.Errorf("cannot read the objects of the fix without its values: %w", err)
	}
	if len(objs) != len(want) {
		return fmt.Errorf("%w: %d objects instead of %d", ErrRemediationStructureChanged, len(objs), len(want))
	}
	for i := range want {
		fields := []struct{ name, want, got string }{
			{"apiVersion", want[i].GetAPIVersion(), objs[i].GetAPIVersion()},
			{"kind", want[i].GetKind(), objs[i].GetKind()},
			{"name", want[i].GetName(), objs[i].GetName()},
			{"namespace", want[i].GetNamespace(), objs[i].GetNamespace()},
		}
		for _, f := range fields {
			if f.got != f.want && !strings.Contains(f.want, valuePlaceholder) {
				return fmt.Errorf("%w: the %s of object %d changed", ErrRemediationStructureChanged, f.name, i+1)
			}
		}
	}
	return nil
}

func toArrayByComma(format string) []string {
	return strings.Split(format, ",")
}

func urlEncode(s string) string {
	return url.PathEscape(s)
}

func unescapeNewlines(s string) string {
	return strings.ReplaceAll(s, "\\n", "\n")
}

// This function will take original remediation content, and a list of all values found in the configMap
// It will processed and substitue the value in remediation content, and return processed Remediation content
// The return will be Processed-Remdiation Content, Value-Used List, Un-Set List, and err if possible
func parseValues(remContent string, resultValues map[string]string) (string, []string, []string, error) {
	var valuesUsedList []string
	var valuesMissingList []string
	//find everything start and end with {{}}
	re := regexp.MustCompile(`\{\{[^}]*\}\}`)
	contentList := re.FindAllString(remContent, -1)
	fixedText := remContent
	if len(contentList) == 0 {
		return remContent, valuesUsedList, valuesMissingList, nil
	}
	// there are two types of content we need to process, one is url-encoded machine config source ex. {{ -a%20always0-F%20di }},
	// the other one is not url_encoded ex. {{.var_some_value}}, we are going to take care of url-encoded content first, and then
	// feed the processed content to template again

	for _, content := range contentList {

		// take out `{{ `,' }}' out from content
		trimmedContent := content[trimStartIndex:][:len(content)-trimStartIndex-trimEndIndex]
		// take out leading and tailling spaces
		trimmedContent = strings.TrimSpace(trimmedContent)

		var decodeErr error
		preProcessedContent, decodeErr := url.QueryUnescape(trimmedContent)
		if decodeErr != nil {
			// skip contents like {{ .<some-var> }}
			continue
		}

		// we don't need special processing if preProcessedContent is same as orginal content
		if preProcessedContent == trimmedContent {
			continue
		}
		fixedContent, usedVals, missingVals, err := processContent(preProcessedContent, resultValues)
		if err != nil {
			return remContent, valuesUsedList, valuesMissingList, errors.Wrap(err, "error while processing remediation context: ")
		}
		valuesUsedList = append(valuesUsedList, usedVals...)
		valuesMissingList = append(valuesMissingList, missingVals...)
		fixedText = strings.ReplaceAll(fixedText, content, url.PathEscape(fixedContent))

	}

	// now the content is free of url-encoded string, we can feed the fixedContent to template to process the general case content.
	// ex. {{.<variable name>}}
	fixedText, usedVals, missingVals, err := processContent(fixedText, resultValues)
	if err != nil {
		return remContent, valuesUsedList, valuesMissingList, errors.Wrap(err, "error while processing remediation context: ")
	}
	valuesUsedList = RemoveDuplicate(append(valuesUsedList, usedVals...))
	valuesMissingList = RemoveDuplicate(append(valuesMissingList, missingVals...))

	return fixedText, valuesUsedList, valuesMissingList, nil
}

func processContent(preProcessedContent string, resultValues map[string]string) (string, []string, []string, error) {
	var valuesUsedList []string
	var valuesMissingList []string
	var valuesParsedList []string
	t, err := template.New("").Option("missingkey=zero").Funcs(template.FuncMap{
		"toArrayByComma":   toArrayByComma,
		"urlencode":        urlEncode,
		"unescapeNewlines": unescapeNewlines,
	}).Parse(preProcessedContent)
	if err != nil {
		return preProcessedContent, valuesUsedList, valuesMissingList, errors.Wrap(err, "wrongly formatted remediation context: ") //Error creating template // Wrongly formatted remediation context
	}

	buf := &bytes.Buffer{}
	err = t.Execute(buf, resultValues)
	if err != nil {
		return preProcessedContent, valuesUsedList, valuesMissingList, errors.Wrap(err, "error while parsing variables into values: ")
	}
	fixedContent := buf.String()

	//Iterate through template tree to get all parsed variable
	valuesParsedList = getParsedValueName(t)
	for _, parsedVariable := range valuesParsedList {
		_, found := resultValues[parsedVariable]
		if found {
			dnsFriendlyParsedVariable := strings.ReplaceAll(parsedVariable, "_", "-")
			valuesUsedList = append(valuesUsedList, dnsFriendlyParsedVariable)
		} else {
			dnsFriendlyParsedVariable := strings.ReplaceAll(parsedVariable, "_", "-")
			valuesMissingList = append(valuesMissingList, dnsFriendlyParsedVariable)
		}
	}
	return fixedContent, valuesUsedList, valuesMissingList, nil
}

func getParsedValueName(t *template.Template) []string {
	valueToBeTrimmed := listNodeFields(t.Tree.Root, nil)
	return trimToValue(valueToBeTrimmed)
}

// trim {{value | urlquery}} list to value list
func trimToValue(listToBeTrimmed []string) []string {
	// Use map to track seen variables and prevent duplicates
	seen := make(map[string]struct{})
	var trimmedValuesList []string

	for _, oriVal := range listToBeTrimmed {
		// Match variable names in templates like .var_name or .var_value_1
		// Only match those that start with var_ to filter out internal variables
		re := regexp.MustCompile(`\.(var_[a-zA-Z0-9_-]+)`)
		matches := re.FindAllStringSubmatch(oriVal, -1)
		for _, match := range matches {
			if len(match) > 1 {
				// Extract the variable name from capture group (without the dot)
				varName := match[1]

				// Only include variables that start with "var_"
				// This filters out internal variables like ocp_data_root, filepath_suffix, etc.
				if strings.HasPrefix(varName, "var_") {
					// Only add if we haven't seen this variable before
					if _, exists := seen[varName]; !exists {
						seen[varName] = struct{}{}
						trimmedValuesList = append(trimmedValuesList, varName)
					}
				}
			}
		}
	}
	return trimmedValuesList
}

func listNodeFields(node parse.Node, res []string) []string {
	if node == nil {
		return res
	}

	if node.Type() != parse.NodeNil {
		res = append(res, node.String())
	}

	if ln, ok := node.(*parse.ListNode); ok {
		for _, n := range ln.Nodes {
			res = listNodeFields(n, res)
		}
	}
	return res
}

func hasDependencyAnnotation(u *unstructured.Unstructured) bool {
	return hasAnnotation(u, dependencyAnnotationKey) || hasAnnotation(u, kubeDependencyAnnotationKey)
}

func hasNodeRoleAnnotation(u *unstructured.Unstructured) bool {
	return hasAnnotation(u, nodeRoleAnnotationKey)
}

func hasValueRequiredAnnotation(u *unstructured.Unstructured) bool {
	return hasAnnotation(u, valueInputRequiredAnnotationKey)
}

func hasOptionalAnnotation(u *unstructured.Unstructured) bool {
	return hasAnnotation(u, optionalAnnotationKey)
}

func hasTypeAnnotation(u *unstructured.Unstructured) bool {
	return hasAnnotation(u, remediationTypeAnnotationKey)
}

func hasEnforcementTypeAnnotation(u *unstructured.Unstructured) bool {
	return hasAnnotation(u, enforcementTypeAnnotationKey)
}

func hasVersionDependencyAnnotation(u *unstructured.Unstructured) bool {
	return hasAnnotation(u, ocpVersionAnnotationKey) || hasAnnotation(u, k8sVersionAnnotationKey)
}

func hasAnnotation(u *unstructured.Unstructured, annotation string) bool {
	annotations := u.GetAnnotations()
	if annotations == nil {
		return false
	}

	_, hasAnn := annotations[annotation]
	return hasAnn
}

func handleDependencyAnnotation(u *unstructured.Unstructured, annotations map[string]string) map[string]string {
	// We already assume this has some annotation
	inAnns := u.GetAnnotations()

	// parse

	if dependencies, hasDepKey := inAnns[dependencyAnnotationKey]; hasDepKey {
		// set dependencies
		annotations[compv1alpha1.RemediationDependencyAnnotation] = dependencies

		// reset metadata of output object
		delete(inAnns, dependencyAnnotationKey)
	}

	if objDeps, hasKubeDepKey := inAnns[kubeDependencyAnnotationKey]; hasKubeDepKey {
		// set dependencies
		annotations[compv1alpha1.RemediationObjectDependencyAnnotation] = objDeps

		// reset metadata of output object
		delete(inAnns, kubeDependencyAnnotationKey)
	}

	u.SetAnnotations(inAnns)

	return annotations
}

func handleNodeRoleAnnotation(u *unstructured.Unstructured, annotations map[string]string) map[string]string {
	// We already assume this has some annotation
	inAnns := u.GetAnnotations()

	// parse
	if nodeRole, hasNodeRoleKey := inAnns[nodeRoleAnnotationKey]; hasNodeRoleKey {
		// set node role
		annotations[compv1alpha1.RemediationNodeRoleAnnotation] = nodeRole
		// reset metadata of output object
		delete(inAnns, nodeRoleAnnotationKey)
	}
	u.SetAnnotations(inAnns)
	return annotations
}

func handleVersionDependencyAnnotation(u *unstructured.Unstructured, annotations map[string]string) map[string]string {
	// We already assume this has some annotation
	inAnns := u.GetAnnotations()

	// parse

	if ocpvrange, hasDepKey := inAnns[ocpVersionAnnotationKey]; hasDepKey {
		// set dependencies
		annotations[compv1alpha1.OCPVersionDependencyAnnotation] = ocpvrange

		// reset metadata of output object
		delete(inAnns, ocpVersionAnnotationKey)
	}

	if k8svrange, hasKubeDepKey := inAnns[k8sVersionAnnotationKey]; hasKubeDepKey {
		// set dependencies
		annotations[compv1alpha1.K8SVersionDependencyAnnotation] = k8svrange

		// reset metadata of output object
		delete(inAnns, k8sVersionAnnotationKey)
	}

	u.SetAnnotations(inAnns)

	return annotations
}

func handleValueUsed(valuesList []string, annotations map[string]string) map[string]string {

	annotations[compv1alpha1.RemediationValueUsedAnnotation] = strings.Join(valuesList, ",")

	return annotations
}

func handleNotFoundValue(notFoundValues []string, annotations map[string]string) map[string]string {

	annotations[compv1alpha1.RemediationUnsetValueAnnotation] = strings.Join(notFoundValues, ",")
	return annotations
}

func handleValueRequiredAnnotation(u *unstructured.Unstructured, annotations map[string]string) map[string]string {
	// We already assume this has some annotation
	inAnns := u.GetAnnotations()

	// parse
	if valueRequired, hasValueReqKey := inAnns[valueInputRequiredAnnotationKey]; hasValueReqKey {
		// set required custom variable names
		dnsFriendlyRequiredVariable := strings.ReplaceAll(valueRequired, "_", "-")
		annotations[compv1alpha1.RemediationValueRequiredAnnotation] = dnsFriendlyRequiredVariable

		// reset metadata of output object
		delete(inAnns, valueInputRequiredAnnotationKey)
	}

	u.SetAnnotations(inAnns)

	return annotations
}

func handleOptionalAnnotation(u *unstructured.Unstructured, annotations map[string]string) map[string]string {
	// We already assume this has some annotation
	inAnns := u.GetAnnotations()

	// parse

	if _, hasKey := inAnns[optionalAnnotationKey]; hasKey {
		// set dependencies
		annotations[compv1alpha1.RemediationOptionalAnnotation] = ""

		// reset metadata of output object
		delete(inAnns, optionalAnnotationKey)
	}

	u.SetAnnotations(inAnns)

	return annotations
}

func handleRemediationTypeAnnotation(u *unstructured.Unstructured) compv1alpha1.RemediationType {
	// We already assume this has some annotation
	inAnns := u.GetAnnotations()

	// parse
	remType := inAnns[remediationTypeAnnotationKey]
	// reset metadata of output object
	delete(inAnns, enforcementTypeAnnotationKey)

	u.SetAnnotations(inAnns)
	return compv1alpha1.RemediationType(remType)
}

func handleEnforcementTypeAnnotation(u *unstructured.Unstructured, annotations map[string]string) map[string]string {
	// We already assume this has some annotation
	inAnns := u.GetAnnotations()

	// parse
	typeAnn, hasKey := inAnns[enforcementTypeAnnotationKey]
	if hasKey {
		// set dependencies
		annotations[compv1alpha1.RemediationEnforcementTypeAnnotation] = typeAnn

		// reset metadata of output object
		delete(inAnns, enforcementTypeAnnotationKey)
	}

	u.SetAnnotations(inAnns)

	return annotations
}
