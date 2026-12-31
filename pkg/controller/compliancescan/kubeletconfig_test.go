package compliancescan

import (
	"bytes"
	"io"
	"net/http"

	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kube "k8s.io/client-go/kubernetes"
	restclient "k8s.io/client-go/rest/fake"
)

var _ = Describe("The kubelet configuration of a node scan of another namespace", func() {
	It("is stored next to the scanner pods", func() {
		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1", Labels: map[string]string{"kubernetes.io/os": "linux"}}}
		scan := newTestScan("tenant-ns")
		r := newTestReconciler(scan, node)
		r.ClientSet = kube.New(&restclient.RESTClient{
			Client: restclient.CreateHTTPClient(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewBufferString(`{"kubeletconfig": {}}`))}, nil
			}),
		})
		Expect(r.handleRuntimeKubeletConfig(scan, logr.Discard())).To(Succeed())
		name := getKubeletCMNameForScan(scan, node)
		Expect(objectExists(r, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: common.GetComplianceOperatorNamespace()}})).To(BeTrue())
		Expect(objectExists(r, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "tenant-ns"}})).To(BeFalse())
	})
})
