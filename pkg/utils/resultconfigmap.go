package utils

import (
	"encoding/base64"
	"io"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
)

func encodetoBase64(src io.Reader) string {
	pr, pw := io.Pipe()
	enc := base64.NewEncoder(base64.StdEncoding, pw)
	go func() {
		_, err := io.Copy(enc, src)
		enc.Close()

		if err != nil {
			pw.CloseWithError(err)
		} else {
			pw.Close()
		}
	}()
	out, _ := io.ReadAll(pr)
	return string(out)
}

// GetResultConfigMap gets a configmap that reflects a result or an error for a scan
func GetResultConfigMap(owner metav1.Object, configMapName, filename, nodeName string, contents io.Reader, compressed bool, exitcode string, warnings string) *corev1.ConfigMap {
	var strcontents string
	annotations := map[string]string{}
	if compressed {
		annotations = map[string]string{
			"openscap-scan-result/compressed": "",
		}
		strcontents = encodetoBase64(contents)
	} else {
		contentBytes, _ := io.ReadAll(contents)
		strcontents = string(contentBytes)
	}
	if nodeName != "" {
		annotations["openscap-scan-result/node"] = nodeName
	}

	return &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "v1",
			Kind:       "ConfigMap",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:        configMapName,
			Namespace:   common.GetComplianceOperatorNamespace(),
			Annotations: annotations,
			Labels: map[string]string{
				compv1alpha1.ComplianceScanLabel:          owner.GetName(),
				compv1alpha1.ComplianceScanNamespaceLabel: owner.GetNamespace(),
				compv1alpha1.ResultLabel:                  "",
			},
		},
		Data: map[string]string{
			"exit-code": exitcode,
			filename:    strcontents,
			"warnings":  warnings,
		},
	}
}

// ResultConfigMapOwnerNamespace returns the namespace of the scan that the
// result ConfigMap cm was produced for. A ConfigMap written before results
// carried the namespace of their scan is taken as a result of the scan of the
// operator namespace, which was the only namespace with scans in most installs.
func ResultConfigMapOwnerNamespace(cm metav1.Object) string {
	if ns, ok := cm.GetLabels()[compv1alpha1.ComplianceScanNamespaceLabel]; ok {
		return ns
	}
	return common.GetComplianceOperatorNamespace()
}

// IsResultConfigMapOf returns whether the result ConfigMap cm was produced for
// the scan of the namespace scanNamespace. Result ConfigMaps are named after
// the scan, so a scan of the same name in another namespace has ConfigMaps of
// the same names.
func IsResultConfigMapOf(cm metav1.Object, scanNamespace string) bool {
	return ResultConfigMapOwnerNamespace(cm) == scanNamespace
}
