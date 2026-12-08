package manager

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	monitoring "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	monclientv1 "github.com/prometheus-operator/prometheus-operator/pkg/client/versioned/typed/monitoring/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	restfake "k8s.io/client-go/rest/fake"
)

var _ = Describe("Operator Startup Function tests", func() {
	Context("Operator log format", func() {
		It("logs in the ISO8601TimeEncoder human-readable format", func() {
			encoder := operatorTimeEncoder()
			fullFunctionName := runtime.FuncForPC(reflect.ValueOf(encoder).Pointer()).Name()
			splitFunctionName := strings.Split(fullFunctionName, ".")
			Expect(len(splitFunctionName)).To(BeEquivalentTo(4))
			Expect(splitFunctionName[len(splitFunctionName)-1]).To(BeEquivalentTo("ISO8601TimeEncoder"))
		})
	})
	Context("Service Monitor Creation", func() {
		m := "metrics.foobar.svc"
		When("Installing to non-controlled namespace", func() {
			It("ServiceMonitor is generated with the proper TLSConfig ServerName", func() {
				metricService := operatorMetricService("foobar")
				sm := generateOperatorServiceMonitor(metricService, "foobar")
				controllerMetricServiceFound := false
				for _, ep := range sm.Spec.Endpoints {
					if ep.Port == metrics.ControllerMetricsServiceName && ep.TLSConfig != nil {
						Expect(ep.TLSConfig.ServerName).To(BeEquivalentTo(&m))
						controllerMetricServiceFound = true
					}
				}
				Expect(controllerMetricServiceFound).To(BeTrue())
			})
		})
	})
})

func TestCreateOrUpdateServiceMonitorUserMonitoringLabel(t *testing.T) {
	const namespace = "openshift-compliance"
	const monitoringLabel = "openshift.io/user-monitoring"

	for _, tt := range []struct {
		name           string
		existing       bool
		existingLabels map[string]string
		expectedLabels map[string]string
	}{
		{
			name:           "new ServiceMonitor",
			expectedLabels: map[string]string{"name": "compliance-operator", monitoringLabel: "false"},
		},
		{
			name:           "existing ServiceMonitor with no labels",
			existing:       true,
			expectedLabels: map[string]string{monitoringLabel: "false"},
		},
		{
			name:           "existing ServiceMonitor with extra labels",
			existing:       true,
			existingLabels: map[string]string{"custom": "retained", monitoringLabel: "true"},
			expectedLabels: map[string]string{"custom": "retained", monitoringLabel: "false"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			service := operatorMetricService(namespace)
			desired := generateOperatorServiceMonitor(service, namespace)
			previous := GenerateServiceMonitor(service)
			previous.Labels = tt.existingLabels
			previous.ResourceVersion = "1"

			var written monitoring.ServiceMonitor
			var methods []string
			httpClient := restfake.CreateHTTPClient(func(req *http.Request) (*http.Response, error) {
				methods = append(methods, req.Method)
				status := http.StatusOK
				var body any
				switch {
				case req.Method == http.MethodPost && tt.existing:
					status = http.StatusConflict
					body = metav1.Status{Status: metav1.StatusFailure, Reason: metav1.StatusReasonAlreadyExists, Code: http.StatusConflict}
				case req.Method == http.MethodGet:
					body = previous
				default:
					g.Expect(json.NewDecoder(req.Body).Decode(&written)).To(Succeed())
					body = &written
				}
				encoded, err := json.Marshal(body)
				g.Expect(err).NotTo(HaveOccurred())
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(bytes.NewReader(encoded)),
				}, nil
			})
			client, err := monclientv1.NewForConfigAndClient(&rest.Config{Host: "https://api.example.com"}, httpClient)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(createOrUpdateServiceMonitor(t.Context(), client, namespace, desired)).To(Succeed())

			if tt.existing {
				g.Expect(methods).To(Equal([]string{http.MethodPost, http.MethodGet, http.MethodPut}))
				g.Expect(written.ResourceVersion).To(Equal(previous.ResourceVersion))
			} else {
				g.Expect(methods).To(Equal([]string{http.MethodPost}))
			}
			g.Expect(written.Labels).To(Equal(tt.expectedLabels))
			g.Expect(written.Spec.Selector.MatchLabels).To(Equal(service.Labels))
			g.Expect(written.Spec.Endpoints).To(Equal(desired.Spec.Endpoints))
		})
	}
}
