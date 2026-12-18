package compliancescan

import (
	"bytes"
	"context"
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/metrics/metricsfakes"
	"github.com/go-logr/logr"
	"github.com/go-logr/zapr"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kube "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	restclient "k8s.io/client-go/rest/fake"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	runtimeclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

func createFakeScanPods(reconciler ReconcileComplianceScan, scanName string, nodeNames ...string) {
	for _, nodeName := range nodeNames {
		podName1 := fmt.Sprintf("%s-%s-pod", scanName, nodeName)
		reconciler.Client.Create(context.TODO(), &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      podName1,
				Namespace: common.GetComplianceOperatorNamespace(),
			},
		})
	}
}

func createFakeRsSecret(reconciler ReconcileComplianceScan, scanName string) {
	// simulate result server secret as one of the resources that is cleaned up
	// based on the value of the doDelete flag
	secretName := fmt.Sprintf("%s%s", ServerCertPrefix, scanName)
	reconciler.Client.Create(context.TODO(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: common.GetComplianceOperatorNamespace(),
		},
	})
}

func createFakeKubletConfigCM(reconciler ReconcileComplianceScan, scanInstance *compv1alpha1.ComplianceScan, nodeinstance *corev1.Node) {
	// simulate kubelet config cm as one of the resources that is cleaned up
	// based on the value of the doDelete flag
	cmName := getKubeletCMNameForScan(scanInstance, nodeinstance)
	reconciler.Client.Create(context.TODO(), &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      cmName,
			Namespace: common.GetComplianceOperatorNamespace(),
			Labels: map[string]string{
				compv1alpha1.ComplianceScanLabel: scanInstance.Name,
				compv1alpha1.KubeletConfigLabel:  "",
			},
		},
	})
}

func createFakeConfigMapForAggregator(reconciler ReconcileComplianceScan, s *compv1alpha1.ComplianceScan) {
	n := getConfigMapForNodeName(s.Name, PlatformScanName)
	reconciler.Client.Create(context.TODO(), &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      n,
			Namespace: common.GetComplianceOperatorNamespace(),
			Labels: map[string]string{
				compv1alpha1.ComplianceScanLabel: s.Name,
				compv1alpha1.KubeletConfigLabel:  "",
			},
			Annotations: map[string]string{
				compv1alpha1.CmScanResultAnnotation: "COMPLIANT",
			},
		},
		Data: map[string]string{
			"exit-code": "0",
		},
	})

}

func createFakeAggregatorPod(reconciler ReconcileComplianceScan, s *compv1alpha1.ComplianceScan) {
	n := getAggregatorPodName(s.Name)
	reconciler.Client.Create(context.TODO(), &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      n,
			Namespace: common.GetComplianceOperatorNamespace(),
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodSucceeded,
		},
	})
}

// setProfileBundleStatus sets the parse status of a ProfileBundle in the
// operator namespace. The test client stores ProfileBundles without a status
// subresource, so a plain Update writes the status.
func setProfileBundleStatus(reconciler ReconcileComplianceScan, name string, status compv1alpha1.DataStreamStatusType) {
	pb := &compv1alpha1.ProfileBundle{}
	key := types.NamespacedName{Name: name, Namespace: common.GetComplianceOperatorNamespace()}
	Expect(reconciler.Client.Get(context.TODO(), key, pb)).To(Succeed())
	pb.Status.DataStreamStatus = status
	Expect(reconciler.Client.Update(context.TODO(), pb)).To(Succeed())
}

var _ = Describe("Testing compliancescan controller phases", func() {

	var (
		compliancescaninstance *compv1alpha1.ComplianceScan
		platformscaninstance   *compv1alpha1.ComplianceScan
		handler                scanTypeHandler
		platformHandler        scanTypeHandler
		reconciler             ReconcileComplianceScan
		logger                 logr.Logger
		nodeinstance1          *corev1.Node
		nodeinstance2          *corev1.Node
	)

	BeforeEach(func() {
		// Uncomment these lines if you need to debug the controller's output.
		// dev, _ := zap.NewDevelopment()
		// logger = zapr.NewLogger(dev)
		logger = zapr.NewLogger(zap.NewNop())
		objs := []runtime.Object{}
		trueValue := true
		// test instance
		compliancescaninstance = &compv1alpha1.ComplianceScan{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test",
				Namespace: common.GetComplianceOperatorNamespace(),
			},
			Spec: compv1alpha1.ComplianceScanSpec{
				ScanType:    compv1alpha1.ScanTypeNode,
				ScannerType: compv1alpha1.ScannerTypeOpenSCAP,
				ComplianceScanSettings: compv1alpha1.ComplianceScanSettings{
					RawResultStorage: compv1alpha1.RawResultStorageSettings{
						Enabled:       &trueValue,
						PVAccessModes: defaultAccessMode,
						Size:          compv1alpha1.DefaultRawStorageSize,
					},
				},
				ContentImage: "MyContentImage",
				Content:      "MyContentFile",
				Profile:      "xccdf_org.ssgproject.content_profile_unmoderate",
			},
		}
		platformscaninstance = &compv1alpha1.ComplianceScan{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "platform-scan",
				Namespace: common.GetComplianceOperatorNamespace(),
			},
			Spec: compv1alpha1.ComplianceScanSpec{
				ScanType: compv1alpha1.ScanTypePlatform,
				ComplianceScanSettings: compv1alpha1.ComplianceScanSettings{
					RawResultStorage: compv1alpha1.RawResultStorageSettings{
						Enabled:       &trueValue,
						PVAccessModes: defaultAccessMode,
						Size:          compv1alpha1.DefaultRawStorageSize,
					},
				},
			},
		}
		results := &compv1alpha1.ComplianceCheckResultList{}
		objs = append(objs, compliancescaninstance, platformscaninstance)

		// Nodes in the deployment
		nodeinstance1 = &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "node-1",
				Labels: map[string]string{"kubernetes.io/os": "linux"},
			},
		}
		nodeinstance2 = &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "node-2",
				Labels: map[string]string{"kubernetes.io/os": "linux"},
			},
		}

		// Create a fake rest client to mock /api/v1/nodes/$nodeName/proxy/configz call

		restFake := &restclient.RESTClient{
			Client: restclient.CreateHTTPClient(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/api/v1/nodes/"+nodeinstance1.Name+"/proxy/configz" {
					return &http.Response{
						StatusCode: 200,
						Body:       ioutil.NopCloser(bytes.NewBuffer([]byte(`{"kubeletconfig": {"kind": "KubeletConfiguration", "apiVersion": "kubelet.config.k8s.io/v1beta1", "authentication": {"x509": {"clientCAFile": "/etc/kubernetes/ca.crt"}}}}`))),
					}, nil
				}
				if req.URL.Path == "/api/v1/nodes/"+nodeinstance2.Name+"/proxy/configz" {
					return &http.Response{
						StatusCode: 200,
						Body:       ioutil.NopCloser(bytes.NewBuffer([]byte(`{"kubeletconfig": {"kind": "KubeletConfiguration", "apiVersion": "kubelet.config.k8s.io/v1beta1"}}`))),
					}, nil
				}
				return &http.Response{
					StatusCode: 404,
					Body:       ioutil.NopCloser(bytes.NewBuffer([]byte(`{"error": "not found"}`))),
				}, nil
			}),
		}

		kubeClient := kube.New(restFake)
		caSecret, _ := makeCASecret(compliancescaninstance, common.GetComplianceOperatorNamespace())
		serverSecret, _ := serverCertSecret(compliancescaninstance, caSecret.Data[corev1.TLSCertKey], caSecret.Data[corev1.TLSPrivateKeyKey], common.GetComplianceOperatorNamespace())
		clientSecret, _ := clientCertSecret(compliancescaninstance, caSecret.Data[corev1.TLSCertKey], caSecret.Data[corev1.TLSPrivateKeyKey], common.GetComplianceOperatorNamespace())

		ns := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name: common.GetComplianceOperatorNamespace(),
			},
		}

		profileList := &compv1alpha1.ProfileList{}
		profile := &compv1alpha1.Profile{
			TypeMeta: metav1.TypeMeta{
				Kind:       "Profile",
				APIVersion: compv1alpha1.SchemeGroupVersion.String(),
			},
			ObjectMeta: metav1.ObjectMeta{
				Name:      "some-product-unmoderate",
				Namespace: common.GetComplianceOperatorNamespace(),
			},
			ProfilePayload: compv1alpha1.ProfilePayload{
				Title:       "Unmoderate setteings",
				Description: "Describes obnoxious recommendations",
				ID:          "xccdf_org.ssgproject.content_profile_unmoderate",
			},
		}
		profileBundleList := &compv1alpha1.ProfileBundleList{}
		profileBundle := &compv1alpha1.ProfileBundle{
			TypeMeta: metav1.TypeMeta{
				Kind:       "ProfileBundle",
				APIVersion: compv1alpha1.SchemeGroupVersion.String(),
			},
			ObjectMeta: metav1.ObjectMeta{
				Name:      "some-product",
				Namespace: common.GetComplianceOperatorNamespace(),
			},
			Spec: compv1alpha1.ProfileBundleSpec{
				ContentImage: "MyContentImage",
				ContentFile:  "MyContentFile",
			},
			Status: compv1alpha1.ProfileBundleStatus{
				DataStreamStatus: compv1alpha1.DataStreamValid,
			},
		}

		objs = append(objs, nodeinstance1, nodeinstance2, caSecret, serverSecret, clientSecret, ns, profile, profileBundle)
		scheme := scheme.Scheme
		scheme.AddKnownTypes(compv1alpha1.SchemeGroupVersion, compliancescaninstance, results, profile, profileList, profileBundle, profileBundleList)

		statusObjs := []runtimeclient.Object{}
		statusObjs = append(statusObjs, compliancescaninstance, profile)

		client := fake.NewClientBuilder().
			WithScheme(scheme).
			WithStatusSubresource(statusObjs...).
			WithRuntimeObjects(objs...).
			Build()

		var err error
		mockMetrics := metrics.NewMetrics(&metricsfakes.FakeImpl{})
		err = mockMetrics.Register()
		Expect(err).To(BeNil())

		reconciler = ReconcileComplianceScan{Client: client, ClientSet: kubeClient, Scheme: scheme, Metrics: mockMetrics}
		handler, err = getScanTypeHandler(&reconciler, compliancescaninstance, logger)
		Expect(err).To(BeNil())
		_, err = handler.validate()
		Expect(err).To(BeNil())

		platformHandler, err = getScanTypeHandler(&reconciler, platformscaninstance, logger)
		Expect(err).To(BeNil())
		_, err = platformHandler.validate()
		Expect(err).To(BeNil())
	})

	Context("On validations", func() {
		Context("With missing phase", func() {
			It("should update the compliancescan phase to pending", func() {
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(cont).To(BeFalse())
				Expect(err).To(BeNil())

				scan := &compv1alpha1.ComplianceScan{}
				key := types.NamespacedName{
					Name:      compliancescaninstance.Name,
					Namespace: compliancescaninstance.Namespace,
				}
				err = reconciler.Client.Get(context.TODO(), key, scan)
				Expect(err).To(BeNil())
				Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhasePending))
			})
		})
		Context("With missing RawResultStorage.Size", func() {
			It("should update the compliancescan instance with the default size", func() {
				compliancescaninstance.Spec.RawResultStorage.Size = ""
				compliancescaninstance.Status.Phase = "PENDING"
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(cont).To(BeFalse())
				Expect(err).To(BeNil())

				scan := &compv1alpha1.ComplianceScan{}
				key := types.NamespacedName{
					Name:      compliancescaninstance.Name,
					Namespace: compliancescaninstance.Namespace,
				}
				err = reconciler.Client.Get(context.TODO(), key, scan)
				Expect(err).To(BeNil())
				Expect(scan.Spec.RawResultStorage.Size).To(Equal(compv1alpha1.DefaultRawStorageSize))
			})
		})

		Context("With invalid RawResultStorage.Size", func() {
			It("report an error and move to phase DONE", func() {
				compliancescaninstance.Spec.RawResultStorage.Size = "invalid"
				compliancescaninstance.Status.Phase = "PENDING"
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(cont).To(BeFalse())
				Expect(err).To(BeNil())

				scan := &compv1alpha1.ComplianceScan{}
				key := types.NamespacedName{
					Name:      compliancescaninstance.Name,
					Namespace: compliancescaninstance.Namespace,
				}
				err = reconciler.Client.Get(context.TODO(), key, scan)
				Expect(err).To(BeNil())
				Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
				Expect(scan.Status.Result).To(Equal(compv1alpha1.ResultError))
			})
		})

		Context("With a contentImage matching a ProfileBundle", func() {
			It("should allow the scan to continue", func() {
				compliancescaninstance.Status.Phase = "PENDING"
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(cont).To(BeTrue())
			})
		})

		Context("With a contentImage matching no ProfileBundle", func() {
			It("should report an error and move to phase DONE without launching", func() {
				compliancescaninstance.Spec.ContentImage = "attacker.example.com/evil:latest"
				compliancescaninstance.Status.Phase = "PENDING"
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(cont).To(BeFalse())

				scan := &compv1alpha1.ComplianceScan{}
				key := types.NamespacedName{
					Name:      compliancescaninstance.Name,
					Namespace: compliancescaninstance.Namespace,
				}
				err = reconciler.Client.Get(context.TODO(), key, scan)
				Expect(err).To(BeNil())
				Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
				Expect(scan.Status.Result).To(Equal(compv1alpha1.ResultError))
				Expect(scan.Status.ErrorMessage).To(ContainSubstring("does not match any ProfileBundle"))
			})
		})

		Context("With a contentImage matching a ProfileBundle that is still being parsed", func() {
			for _, status := range []compv1alpha1.DataStreamStatusType{compv1alpha1.DataStreamPending, ""} {
				status := status
				It("should wait, saying once which bundle it waits for, while the status is '"+string(status)+"', and start once it is VALID", func() {
					recorder := record.NewFakeRecorder(10)
					reconciler.Recorder = recorder
					setProfileBundleStatus(reconciler, "some-product", status)
					compliancescaninstance.Status.Phase = compv1alpha1.PhasePending
					Expect(reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)).To(Succeed())

					key := types.NamespacedName{Name: compliancescaninstance.Name, Namespace: compliancescaninstance.Namespace}
					// The first reconcile also adds the scan's finalizer.
					result, err := reconciler.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key})
					Expect(err).To(BeNil())
					Expect(result.RequeueAfter).To(Equal(requeueAfterDefault))
					before := &compv1alpha1.ComplianceScan{}
					Expect(reconciler.Client.Get(context.TODO(), key, before)).To(Succeed())
					Expect(before.Status.Phase).To(Equal(compv1alpha1.PhasePending))
					Expect(before.Status.ErrorMessage).To(Equal(
						"Waiting for ProfileBundle some-product to be parsed; the scan continues once a matching ProfileBundle is VALID"))
					Expect(recorder.Events).To(Receive(HavePrefix("Normal WaitingForProfileBundle Waiting for ProfileBundle some-product")))

					// Waiting longer writes nothing and emits no other event.
					result, err = reconciler.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key})
					Expect(err).To(BeNil())
					Expect(result.RequeueAfter).To(Equal(requeueAfterDefault))
					after := &compv1alpha1.ComplianceScan{}
					Expect(reconciler.Client.Get(context.TODO(), key, after)).To(Succeed())
					Expect(after.ResourceVersion).To(Equal(before.ResourceVersion))
					Expect(recorder.Events).NotTo(Receive())

					// Once the bundle is VALID, the message is cleared, then the scan starts.
					setProfileBundleStatus(reconciler, "some-product", compv1alpha1.DataStreamValid)
					_, err = reconciler.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key})
					Expect(err).To(BeNil())
					Expect(reconciler.Client.Get(context.TODO(), key, after)).To(Succeed())
					Expect(after.Status.Phase).To(Equal(compv1alpha1.PhasePending))
					Expect(after.Status.ErrorMessage).To(BeEmpty())

					_, err = reconciler.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key})
					Expect(err).To(BeNil())
					Expect(reconciler.Client.Get(context.TODO(), key, after)).To(Succeed())
					Expect(after.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))
				})
			}
		})

		Context("With a contentImage matching only a ProfileBundle that is not VALID", func() {
			It("should report an error and move to phase DONE without launching", func() {
				setProfileBundleStatus(reconciler, "some-product", compv1alpha1.DataStreamInvalid)
				compliancescaninstance.Status.Phase = compv1alpha1.PhasePending
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(cont).To(BeFalse())

				scan := &compv1alpha1.ComplianceScan{}
				key := types.NamespacedName{Name: compliancescaninstance.Name, Namespace: compliancescaninstance.Namespace}
				Expect(reconciler.Client.Get(context.TODO(), key, scan)).To(Succeed())
				Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
				Expect(scan.Status.Result).To(Equal(compv1alpha1.ResultError))
				Expect(scan.Status.ErrorMessage).To(ContainSubstring("matches no VALID ProfileBundle (some-product is INVALID)"))
			})
		})

		Context("With several ProfileBundles for the scan's content", func() {
			createBundle := func(name string, status compv1alpha1.DataStreamStatusType) {
				Expect(reconciler.Client.Create(context.TODO(), &compv1alpha1.ProfileBundle{
					ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: common.GetComplianceOperatorNamespace()},
					Spec: compv1alpha1.ProfileBundleSpec{
						ContentImage: "MyContentImage",
						ContentFile:  "MyContentFile",
					},
					Status: compv1alpha1.ProfileBundleStatus{DataStreamStatus: status},
				})).To(Succeed())
			}

			It("should let the scan continue if one of them is VALID", func() {
				createBundle("a-product", compv1alpha1.DataStreamInvalid)
				compliancescaninstance.Status.Phase = compv1alpha1.PhasePending
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(cont).To(BeTrue())
			})

			It("should wait if none is VALID but one is still being parsed", func() {
				setProfileBundleStatus(reconciler, "some-product", compv1alpha1.DataStreamInvalid)
				createBundle("a-product", compv1alpha1.DataStreamPending)
				compliancescaninstance.Status.Phase = compv1alpha1.PhaseLaunching
				Expect(reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)).To(Succeed())
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(cont).To(BeFalse())

				scan := &compv1alpha1.ComplianceScan{}
				key := types.NamespacedName{Name: compliancescaninstance.Name, Namespace: compliancescaninstance.Namespace}
				Expect(reconciler.Client.Get(context.TODO(), key, scan)).To(Succeed())
				Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))
				Expect(scan.Status.ErrorMessage).To(HavePrefix("Waiting for ProfileBundle a-product to be parsed"))
			})
		})

		Context("With a spec.content containing shell metacharacters", func() {
			It("should report an error and move to phase DONE without launching", func() {
				compliancescaninstance.Spec.Content = "ssg-ocp4-ds.xml; touch /host/pwned"
				compliancescaninstance.Status.Phase = "PENDING"
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(cont).To(BeFalse())

				scan := &compv1alpha1.ComplianceScan{}
				key := types.NamespacedName{
					Name:      compliancescaninstance.Name,
					Namespace: compliancescaninstance.Namespace,
				}
				Expect(reconciler.Client.Get(context.TODO(), key, scan)).To(Succeed())
				Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
				Expect(scan.Status.Result).To(Equal(compv1alpha1.ResultError))
				Expect(scan.Status.ErrorMessage).To(ContainSubstring("spec.content"))
			})
		})

		Context("With a Platform CEL scan whose contentImage matches no ProfileBundle", func() {
			It("should not be affected by the ProfileBundle content check, as its pod never runs the image", func() {
				compliancescaninstance.Spec.ScanType = compv1alpha1.ScanTypePlatform
				compliancescaninstance.Spec.ScannerType = compv1alpha1.ScannerTypeCEL
				compliancescaninstance.Spec.ContentImage = "attacker.example.com/evil:latest"
				compliancescaninstance.Status.Phase = "PENDING"
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(cont).To(BeTrue())
			})
		})

		Context("With a Platform CEL scan that carries a ProfileBundle's content, as a CEL Profile scan does", func() {
			It("should allow the scan to continue", func() {
				compliancescaninstance.Spec.ScanType = compv1alpha1.ScanTypePlatform
				compliancescaninstance.Spec.ScannerType = compv1alpha1.ScannerTypeCEL
				compliancescaninstance.Status.Phase = "LAUNCHING"
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(cont).To(BeTrue())
			})
		})

		Context("With a Node CEL scan whose contentImage matches no ProfileBundle", func() {
			It("should be rejected, since Node scan pods always run the content image", func() {
				compliancescaninstance.Spec.ScanType = compv1alpha1.ScanTypeNode
				compliancescaninstance.Spec.ScannerType = compv1alpha1.ScannerTypeCEL
				compliancescaninstance.Spec.ContentImage = "attacker.example.com/evil:latest"
				compliancescaninstance.Status.Phase = "PENDING"
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(cont).To(BeFalse())

				scan := &compv1alpha1.ComplianceScan{}
				key := types.NamespacedName{Name: compliancescaninstance.Name, Namespace: compliancescaninstance.Namespace}
				Expect(reconciler.Client.Get(context.TODO(), key, scan)).To(Succeed())
				Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
				Expect(scan.Status.Result).To(Equal(compv1alpha1.ResultError))
				Expect(scan.Status.ErrorMessage).To(ContainSubstring("does not match any ProfileBundle"))
			})
		})

		Context("With a scan that is already past the pod-launching phases and a contentImage that no longer matches a ProfileBundle", func() {
			// This is what an upgrade looks like: the default ProfileBundles move to a new
			// content image while existing scans still carry the previous one.
			for _, phase := range []compv1alpha1.ComplianceScanStatusPhase{
				compv1alpha1.PhaseRunning, compv1alpha1.PhaseAggregating, compv1alpha1.PhaseDone,
			} {
				phase := phase
				It("should leave a scan in phase "+string(phase)+" alone", func() {
					compliancescaninstance.Spec.ContentImage = "registry.example.com/previous-content:latest"
					compliancescaninstance.Status.Phase = phase
					compliancescaninstance.Status.Result = compv1alpha1.ResultCompliant
					Expect(reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)).To(Succeed())

					key := types.NamespacedName{Name: compliancescaninstance.Name, Namespace: compliancescaninstance.Namespace}
					before := &compv1alpha1.ComplianceScan{}
					Expect(reconciler.Client.Get(context.TODO(), key, before)).To(Succeed())

					cont, err := reconciler.validate(compliancescaninstance, logger)
					Expect(err).To(BeNil())
					Expect(cont).To(BeTrue())

					after := &compv1alpha1.ComplianceScan{}
					Expect(reconciler.Client.Get(context.TODO(), key, after)).To(Succeed())
					Expect(after.ResourceVersion).To(Equal(before.ResourceVersion))
					Expect(after.Status.Result).To(Equal(compv1alpha1.ResultCompliant))
				})
			}
		})

		Context("With a rejected scan", func() {
			It("should record the error once and not rewrite the status again", func() {
				compliancescaninstance.Spec.ContentImage = "attacker.example.com/evil:latest"
				compliancescaninstance.Status.Phase = compv1alpha1.PhaseLaunching
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(cont).To(BeFalse())

				key := types.NamespacedName{Name: compliancescaninstance.Name, Namespace: compliancescaninstance.Namespace}
				rejected := &compv1alpha1.ComplianceScan{}
				Expect(reconciler.Client.Get(context.TODO(), key, rejected)).To(Succeed())
				Expect(rejected.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
				Expect(rejected.Status.Result).To(Equal(compv1alpha1.ResultError))

				// The next reconcile sees a DONE scan: it must pass validation (so the DONE
				// handler can clean up the pods) and must not write the status again.
				cont, err = reconciler.validate(rejected, logger)
				Expect(err).To(BeNil())
				Expect(cont).To(BeTrue())

				// Rejecting with the same message is also a no-op.
				Expect(reconciler.rejectScan(rejected, rejected.Status.ErrorMessage)).To(Succeed())
				again := &compv1alpha1.ComplianceScan{}
				Expect(reconciler.Client.Get(context.TODO(), key, again)).To(Succeed())
				Expect(again.ResourceVersion).To(Equal(rejected.ResourceVersion))
			})
		})

		Context("With a rejected scan that carries a rescan request", func() {
			// The DONE handler resets every scan that still has the rescan annotation,
			// and the PENDING handler, which removes the annotation, is never reached
			// by a scan that validation rejects. The request has to be dropped with the
			// rejection, or the scan goes PENDING -> DONE -> PENDING for ever.
			It("should end in DONE/ERROR and not be started again", func() {
				key := types.NamespacedName{Name: compliancescaninstance.Name, Namespace: compliancescaninstance.Namespace}

				compliancescaninstance.Spec.ContentImage = "registry.example.com/no-such-bundle:latest"
				compliancescaninstance.Annotations = map[string]string{
					compv1alpha1.ComplianceScanRescanAnnotation: "",
				}
				Expect(reconciler.Client.Update(context.TODO(), compliancescaninstance)).To(Succeed())
				compliancescaninstance.Status.Phase = compv1alpha1.PhasePending
				Expect(reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)).To(Succeed())

				// Reconcile as often as the manager would after the status writes below.
				for i := 0; i < 6; i++ {
					_, err := reconciler.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key})
					Expect(err).To(BeNil())
				}

				scan := &compv1alpha1.ComplianceScan{}
				Expect(reconciler.Client.Get(context.TODO(), key, scan)).To(Succeed())
				Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
				Expect(scan.Status.Result).To(Equal(compv1alpha1.ResultError))
				Expect(scan.Status.ErrorMessage).To(ContainSubstring("does not match any ProfileBundle"))
				Expect(scan.Annotations).ToNot(HaveKey(compv1alpha1.ComplianceScanRescanAnnotation))
				// CurrentIndex counts the runs that were started: none was.
				Expect(scan.Status.CurrentIndex).To(BeZero())
			})

			It("should still let a later rescan request through once the content matches again", func() {
				key := types.NamespacedName{Name: compliancescaninstance.Name, Namespace: compliancescaninstance.Namespace}

				compliancescaninstance.Spec.ContentImage = "registry.example.com/no-such-bundle:latest"
				compliancescaninstance.Annotations = map[string]string{
					compv1alpha1.ComplianceScanRescanAnnotation: "",
				}
				Expect(reconciler.Client.Update(context.TODO(), compliancescaninstance)).To(Succeed())
				compliancescaninstance.Status.Phase = compv1alpha1.PhasePending
				Expect(reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)).To(Succeed())
				for i := 0; i < 3; i++ {
					_, err := reconciler.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key})
					Expect(err).To(BeNil())
				}

				// The content is fixed and a new rescan is requested.
				scan := &compv1alpha1.ComplianceScan{}
				Expect(reconciler.Client.Get(context.TODO(), key, scan)).To(Succeed())
				Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
				scan.Spec.ContentImage = "MyContentImage"
				scan.Annotations = map[string]string{compv1alpha1.ComplianceScanRescanAnnotation: ""}
				Expect(reconciler.Client.Update(context.TODO(), scan)).To(Succeed())

				_, err := reconciler.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key})
				Expect(err).To(BeNil())

				Expect(reconciler.Client.Get(context.TODO(), key, scan)).To(Succeed())
				Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhasePending))
				Expect(scan.Status.CurrentIndex).To(Equal(int64(1)))
				// The new run must not carry the error of the rejected one.
				Expect(scan.Status.ErrorMessage).To(BeEmpty())
			})
		})

		Context("With a scan that has no contentImage", func() {
			It("should not be affected by the ProfileBundle content check", func() {
				compliancescaninstance.Spec.ContentImage = ""
				compliancescaninstance.Status.Phase = "PENDING"
				cont, err := reconciler.validate(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(cont).To(BeTrue())
			})
		})
	})
	Context("On the PENDING phase", func() {
		It("should update the compliancescan instance to phase LAUNCHING", func() {
			result, err := reconciler.phasePendingHandler(compliancescaninstance, logger)
			Expect(result).NotTo(BeNil())
			Expect(err).To(BeNil())
			Expect(compliancescaninstance.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))
			Expect(compliancescaninstance.Status.Result).To(Equal(compv1alpha1.ResultNotAvailable))
		})

		Context("With correct custom RawResultStorage.Size", func() {
			It("should update the compliancescan instance to phase LAUNCHING", func() {
				compliancescaninstance.Spec.RawResultStorage.Size = "2Gi"
				result, err := reconciler.phasePendingHandler(compliancescaninstance, logger)
				Expect(result).NotTo(BeNil())
				Expect(err).To(BeNil())
				Expect(compliancescaninstance.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))
				Expect(compliancescaninstance.Status.Result).To(Equal(compv1alpha1.ResultNotAvailable))
			})
		})

		Context("With another ProfileBundle for the same content that has no Profiles yet", func() {
			It("should update the compliancescan instance to phase LAUNCHING", func() {
				// A bundle that is still being parsed has no Profiles. This one
				// is listed before the bundle that has the scan's Profile.
				err := reconciler.Client.Create(context.TODO(), &compv1alpha1.ProfileBundle{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "a-product",
						Namespace: common.GetComplianceOperatorNamespace(),
					},
					Spec: compv1alpha1.ProfileBundleSpec{
						ContentImage: "MyContentImage",
						ContentFile:  "MyContentFile",
					},
				})
				Expect(err).To(BeNil())
				result, err := reconciler.phasePendingHandler(compliancescaninstance, logger)
				Expect(result).NotTo(BeNil())
				Expect(err).To(BeNil())
				Expect(compliancescaninstance.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))
				Expect(compliancescaninstance.Status.Result).To(Equal(compv1alpha1.ResultNotAvailable))
			})
		})

		Context("With no ProfileBundle for the scan's content having its Profile", func() {
			It("should update the compliancescan instance to phase DONE with result ERROR", func() {
				profile := &compv1alpha1.Profile{}
				key := types.NamespacedName{Name: "some-product-unmoderate", Namespace: common.GetComplianceOperatorNamespace()}
				Expect(reconciler.Client.Get(context.TODO(), key, profile)).To(Succeed())
				Expect(reconciler.Client.Delete(context.TODO(), profile)).To(Succeed())
				result, err := reconciler.phasePendingHandler(compliancescaninstance, logger)
				Expect(result).NotTo(BeNil())
				Expect(err).To(BeNil())
				scan := &compv1alpha1.ComplianceScan{}
				Expect(reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: compliancescaninstance.Name, Namespace: compliancescaninstance.Namespace}, scan)).To(Succeed())
				Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
				Expect(scan.Status.Result).To(Equal(compv1alpha1.ResultError))
			})
		})

		Context("With the scan labeled with its Profile and another bundle for the same content", func() {
			var recorder *record.FakeRecorder

			BeforeEach(func() {
				// Both bundles have the content's deprecated Profile, and
				// a-product is listed first.
				ns := common.GetComplianceOperatorNamespace()
				Expect(reconciler.Client.Create(context.TODO(), &compv1alpha1.ProfileBundle{
					ObjectMeta: metav1.ObjectMeta{Name: "a-product", Namespace: ns},
					Spec: compv1alpha1.ProfileBundleSpec{
						ContentImage: "MyContentImage",
						ContentFile:  "MyContentFile",
					},
				})).To(Succeed())
				deprecated := map[string]string{compv1alpha1.ProfileStatusAnnotation: "deprecated"}
				Expect(reconciler.Client.Create(context.TODO(), &compv1alpha1.Profile{
					ObjectMeta: metav1.ObjectMeta{Name: "a-product-unmoderate", Namespace: ns, Annotations: deprecated},
					ProfilePayload: compv1alpha1.ProfilePayload{
						ID: "xccdf_org.ssgproject.content_profile_unmoderate",
					},
				})).To(Succeed())
				profile := &compv1alpha1.Profile{}
				Expect(reconciler.Client.Get(context.TODO(), types.NamespacedName{Name: "some-product-unmoderate", Namespace: ns}, profile)).To(Succeed())
				profile.Annotations = deprecated
				Expect(reconciler.Client.Update(context.TODO(), profile)).To(Succeed())

				compliancescaninstance.Labels = map[string]string{compv1alpha1.ProfileNameLabel: "some-product-unmoderate"}
				recorder = record.NewFakeRecorder(10)
				reconciler.Recorder = recorder
			})

			It("should warn that the scan's own Profile is deprecated", func() {
				_, err := reconciler.phasePendingHandler(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(compliancescaninstance.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))
				Expect(recorder.Events).To(Receive(ContainSubstring("Profile some-product-unmoderate is deprecated")))
			})

			It("should use the other bundle's Profile when the scan's Profile is gone", func() {
				profile := &compv1alpha1.Profile{}
				key := types.NamespacedName{Name: "some-product-unmoderate", Namespace: common.GetComplianceOperatorNamespace()}
				Expect(reconciler.Client.Get(context.TODO(), key, profile)).To(Succeed())
				Expect(reconciler.Client.Delete(context.TODO(), profile)).To(Succeed())
				_, err := reconciler.phasePendingHandler(compliancescaninstance, logger)
				Expect(err).To(BeNil())
				Expect(compliancescaninstance.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))
				Expect(recorder.Events).To(Receive(ContainSubstring("Profile a-product-unmoderate is deprecated")))
			})
		})

	})

	Context("On the LAUNCHING phase", func() {
		BeforeEach(func() {
			// Set state to RUNNING
			compliancescaninstance.Status.Phase = compv1alpha1.PhaseLaunching
			compliancescaninstance.Status.StartTimestamp = &metav1.Time{Time: time.Now()}
			err := reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)
			Expect(err).To(BeNil())
		})
		Context("With no PVC", func() {
			It("should create PVC and stay on the same phase", func() {
				result, err := reconciler.phaseLaunchingHandler(handler, logger)
				Expect(result).ToNot(BeNil())
				Expect(err).To(BeNil())
				Expect(compliancescaninstance.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))

				// We should have scheduled a pod per node
				scan := &compv1alpha1.ComplianceScan{}
				key := types.NamespacedName{
					Name:      compliancescaninstance.Name,
					Namespace: compliancescaninstance.Namespace,
				}
				err = reconciler.Client.Get(context.TODO(), key, scan)
				Expect(err).To(BeNil())
				Expect(scan.Status.ResultsStorage.Name).To(Equal(getPVCForScanName(key.Name)))
			})
		})

		Context("With the PVC set and no Kubelet ConfigMap", func() {
			BeforeEach(func() {
				compliancescaninstance.Status.ResultsStorage.Name = getPVCForScanName(compliancescaninstance.Name)
				compliancescaninstance.Status.ResultsStorage.Namespace = common.GetComplianceOperatorNamespace()
				err := reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)
				Expect(err).To(BeNil())
			})
			It("should create ConfigMap and go to phase RUNNING", func() {
				result, err := reconciler.phaseLaunchingHandler(handler, logger)
				Expect(result).ToNot(BeNil())
				Expect(err).To(BeNil())
				Expect(compliancescaninstance.Status.Phase).To(Equal(compv1alpha1.PhaseRunning))
				// Check if Kubelet ConfigMap was created
				cm := &corev1.ConfigMap{}
				cmKey := types.NamespacedName{
					Name:      getKubeletCMNameForScan(compliancescaninstance, nodeinstance1),
					Namespace: compliancescaninstance.Namespace,
				}
				err = reconciler.Client.Get(context.TODO(), cmKey, cm)
				Expect(err).To(BeNil())
				Expect(cm.Data[KubeletConfigMapName]).To(Equal(`{"kubeletconfig": {"kind": "KubeletConfiguration", "apiVersion": "kubelet.config.k8s.io/v1beta1", "authentication": {"x509": {"clientCAFile": "/etc/kubernetes/ca.crt"}}}}`))
				cmKey = types.NamespacedName{
					Name:      getKubeletCMNameForScan(compliancescaninstance, nodeinstance2),
					Namespace: compliancescaninstance.Namespace,
				}
				err = reconciler.Client.Get(context.TODO(), cmKey, cm)
				Expect(err).To(BeNil())
				Expect(cm.Data[KubeletConfigMapName]).To(Equal(`{"kubeletconfig": {"kind": "KubeletConfiguration", "apiVersion": "kubelet.config.k8s.io/v1beta1"}}`))
			})
		})

		Context("with the PVC set", func() {
			BeforeEach(func() {
				compliancescaninstance.Status.ResultsStorage.Name = getPVCForScanName(compliancescaninstance.Name)
				compliancescaninstance.Status.ResultsStorage.Namespace = common.GetComplianceOperatorNamespace()
				err := reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)
				Expect(err).To(BeNil())
			})
			It("should update the compliancescan instance to phase RUNNING", func() {
				result, err := reconciler.phaseLaunchingHandler(handler, logger)
				Expect(result).ToNot(BeNil())
				Expect(err).To(BeNil())
				Expect(compliancescaninstance.Status.Phase).To(Equal(compv1alpha1.PhaseRunning))
			})
			It("should create scan pods with the runtime SSH config init container", func() {
				_, err := reconciler.phaseLaunchingHandler(handler, logger)
				Expect(err).To(BeNil())

				pods := &corev1.PodList{}
				err = reconciler.Client.List(context.TODO(), pods, client.MatchingLabels{
					compv1alpha1.ComplianceScanLabel: compliancescaninstance.Name,
				})
				Expect(err).To(BeNil())
				Expect(pods.Items).ToNot(BeEmpty())

				for _, pod := range pods.Items {
					var initContainer *corev1.Container
					for i := range pod.Spec.InitContainers {
						if pod.Spec.InitContainers[i].Name == RuntimeSSHConfigInitContainer {
							initContainer = &pod.Spec.InitContainers[i]
							break
						}
					}
					Expect(initContainer).ToNot(BeNil(),
						"expected init container %s in pod %s", RuntimeSSHConfigInitContainer, pod.Name)

					var hasRuntimeVol, hasHostVol bool
					for _, vm := range initContainer.VolumeMounts {
						if vm.Name == RuntimeConfigVolumeName && vm.MountPath == RuntimeConfigFolder {
							hasRuntimeVol = true
						}
						if vm.Name == "host" && vm.MountPath == "/host" {
							hasHostVol = true
						}
					}
					Expect(hasRuntimeVol).To(BeTrue(), "expected runtime config volume mount in pod %s", pod.Name)
					Expect(hasHostVol).To(BeTrue(), "expected host volume mount in pod %s", pod.Name)

					var scanner *corev1.Container
					for i := range pod.Spec.Containers {
						if pod.Spec.Containers[i].Name == OpenSCAPScanContainerName {
							scanner = &pod.Spec.Containers[i]
							break
						}
					}
					Expect(scanner).ToNot(BeNil())

					var readOnlyMount bool
					for _, vm := range scanner.VolumeMounts {
						if vm.Name == RuntimeConfigVolumeName && vm.MountPath == RuntimeConfigFolder && vm.ReadOnly {
							readOnlyMount = true
							break
						}
					}
					Expect(readOnlyMount).To(BeTrue(),
						"expected runtime config volume to be mounted read-only in scanner container of pod %s", pod.Name)
				}
			})

			// runInitScript runs a script that mirrors the init container logic
			// using the provided sshdBin path instead of chroot /host/usr/sbin/sshd.
			// Uses terminationLog as a stand-in for /dev/termination-log (not writable in tests).
			// Returns combined stdout/stderr output and any exec error.
			runInitScript := func(runtimeDir, configPath, sshdBin, terminationLog string) (string, error) {
				script := fmt.Sprintf(`mkdir -p %[1]s && \
if [ -x %[3]s ]; then \
  %[3]s -T > /tmp/sshd_out 2>/tmp/sshd_err; \
  SSHD_EXIT=$?; \
  if [ $SSHD_EXIT -eq 0 ] && [ -s /tmp/sshd_out ]; then \
    tr '[:upper:]' '[:lower:]' < /tmp/sshd_out > %[2]s && \
    chmod 644 %[2]s 2>/dev/null || true; \
    echo "INFO: Successfully generated effective SSH configuration"; \
  else \
    MSG="sshd -T failed (exit code: $SSHD_EXIT). $(cat /tmp/sshd_err 2>/dev/null)"; \
    echo "WARNING: $MSG"; \
    echo "$MSG" > %[4]s; \
  fi; \
else \
  echo "INFO: sshd not found at %[3]s, skipping runtime SSH config generation"; \
fi`, runtimeDir, configPath, sshdBin, terminationLog)
				cmd := exec.Command("bash", "-c", script)
				out, err := cmd.CombinedOutput()
				return string(out), err
			}

			// Observed on RHCOS 9.6 node:
			//   - sshd binary missing:  no output, pod exits 0, no config file created
			//   - sshd -T bad config:   exit 255, stderr e.g. "line 1: Bad configuration option: InvalidDirective"
			//                           no config file created, termination message written
			//   - sshd -T valid config: exit 0, 94 lines of lowercase effective config

			It("should not create config file when sshd binary does not exist", func() {
				tmpDir, err := os.MkdirTemp("", "sshd-test-*")
				Expect(err).ToNot(HaveOccurred())
				defer os.RemoveAll(tmpDir)

				runtimeDir := filepath.Join(tmpDir, "runtime")
				configPath := filepath.Join(runtimeDir, "sshd_effective_config")
				terminationLog := filepath.Join(tmpDir, "termination-log")

				output, err := runInitScript(runtimeDir, configPath,
					filepath.Join(tmpDir, "usr", "sbin", "sshd"), terminationLog)
				Expect(err).ToNot(HaveOccurred(), "script must not crash, output: %s", output)
				Expect(output).To(ContainSubstring("sshd not found"))

				// Config file should NOT be created
				_, err = os.Stat(configPath)
				Expect(os.IsNotExist(err)).To(BeTrue(), "config file should not exist when sshd is missing")

				// No termination message for missing binary (this is expected, not an error)
				_, err = os.Stat(terminationLog)
				Expect(os.IsNotExist(err)).To(BeTrue(), "no termination message for missing sshd")
			})

			It("should not create config file and write termination message when sshd -T fails (exit 255)", func() {
				tmpDir, err := os.MkdirTemp("", "sshd-test-*")
				Expect(err).ToNot(HaveOccurred())
				defer os.RemoveAll(tmpDir)

				runtimeDir := filepath.Join(tmpDir, "runtime")
				configPath := filepath.Join(runtimeDir, "sshd_effective_config")
				terminationLog := filepath.Join(tmpDir, "termination-log")

				// Fake sshd that mimics real sshd behavior with a bad drop-in config:
				//   exit 255, stderr shows file:line and "Bad configuration option"
				sshdDir := filepath.Join(tmpDir, "usr", "sbin")
				Expect(os.MkdirAll(sshdDir, 0755)).To(Succeed())
				fakeSshd := filepath.Join(sshdDir, "sshd")
				Expect(os.WriteFile(fakeSshd, []byte(
					"#!/bin/sh\n"+
						"echo '/etc/ssh/sshd_config.d/99-bad.conf: line 1: Bad configuration option: InvalidDirective' >&2\n"+
						"echo '/etc/ssh/sshd_config.d/99-bad.conf: terminating, 1 bad configuration options' >&2\n"+
						"exit 255\n",
				), 0755)).To(Succeed())

				output, err := runInitScript(runtimeDir, configPath, fakeSshd, terminationLog)
				Expect(err).ToNot(HaveOccurred(), "script must not crash, output: %s", output)
				Expect(output).To(ContainSubstring("WARNING:"))
				Expect(output).To(ContainSubstring("sshd -T failed (exit code: 255)"))
				Expect(output).To(ContainSubstring("Bad configuration option: InvalidDirective"))

				// Config file should NOT be created
				_, err = os.Stat(configPath)
				Expect(os.IsNotExist(err)).To(BeTrue(), "config file should not exist when sshd -T fails")

				// Termination message should contain the error details
				termMsg, err := os.ReadFile(terminationLog)
				Expect(err).ToNot(HaveOccurred(), "termination log should exist")
				Expect(string(termMsg)).To(ContainSubstring("sshd -T failed (exit code: 255)"))
				Expect(string(termMsg)).To(ContainSubstring("Bad configuration option: InvalidDirective"))
			})

			It("should generate lowercase effective config when sshd -T succeeds", func() {
				tmpDir, err := os.MkdirTemp("", "sshd-test-*")
				Expect(err).ToNot(HaveOccurred())
				defer os.RemoveAll(tmpDir)

				runtimeDir := filepath.Join(tmpDir, "runtime")
				configPath := filepath.Join(runtimeDir, "sshd_effective_config")
				terminationLog := filepath.Join(tmpDir, "termination-log")

				// Fake sshd that outputs config matching real RHCOS sshd -T output
				sshdDir := filepath.Join(tmpDir, "usr", "sbin")
				Expect(os.MkdirAll(sshdDir, 0755)).To(Succeed())
				fakeSshd := filepath.Join(sshdDir, "sshd")
				Expect(os.WriteFile(fakeSshd, []byte(
					"#!/bin/sh\n"+
						"echo 'Port 22'\n"+
						"echo 'AddressFamily any'\n"+
						"echo 'PermitRootLogin no'\n"+
						"echo 'PasswordAuthentication no'\n"+
						"echo 'GSSAPIAuthentication yes'\n"+
						"echo 'ClientAliveInterval 180'\n"+
						"echo 'UsePAM yes'\n"+
						"echo 'X11Forwarding yes'\n",
				), 0755)).To(Succeed())

				output, err := runInitScript(runtimeDir, configPath, fakeSshd, terminationLog)
				Expect(err).ToNot(HaveOccurred(), "script must not crash, output: %s", output)
				Expect(output).To(ContainSubstring("Successfully generated effective SSH configuration"))

				content, err := os.ReadFile(configPath)
				Expect(err).ToNot(HaveOccurred())
				contentStr := strings.TrimSpace(string(content))
				// All values must be lowercased
				Expect(contentStr).To(ContainSubstring("port 22"))
				Expect(contentStr).To(ContainSubstring("addressfamily any"))
				Expect(contentStr).To(ContainSubstring("permitrootlogin no"))
				Expect(contentStr).To(ContainSubstring("passwordauthentication no"))
				Expect(contentStr).To(ContainSubstring("gssapiauthentication yes"))
				Expect(contentStr).To(ContainSubstring("clientaliveinterval 180"))
				Expect(contentStr).To(ContainSubstring("usepam yes"))
				Expect(contentStr).To(ContainSubstring("x11forwarding yes"))

				info, err := os.Stat(configPath)
				Expect(err).ToNot(HaveOccurred())
				Expect(info.Size()).To(BeNumerically(">", 0), "config file should not be empty")

				// No termination message on success
				_, err = os.Stat(terminationLog)
				Expect(os.IsNotExist(err)).To(BeTrue(), "no termination message on success")
			})
		})
	})

	Context("On the RUNNING phase", func() {
		Context("With no pods in the cluster", func() {
			It("should update the compliancescan instance to phase LAUNCHING", func() {
				result, err := reconciler.phaseRunningHandler(handler, logger)
				Expect(result).ToNot(BeNil())
				Expect(err).To(BeNil())
				Expect(compliancescaninstance.Status.Phase).To(Equal(compv1alpha1.PhaseLaunching))
			})
		})

		Context("With two pods in the cluster", func() {
			BeforeEach(func() {
				// Create the pods for the test
				podName1 := getPodForNodeName(compliancescaninstance.Name, nodeinstance1.Name)
				reconciler.Client.Create(context.TODO(), &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Name:      podName1,
						Namespace: common.GetComplianceOperatorNamespace(),
					},
				})

				podName2 := getPodForNodeName(compliancescaninstance.Name, nodeinstance2.Name)
				reconciler.Client.Create(context.TODO(), &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Name:      podName2,
						Namespace: common.GetComplianceOperatorNamespace(),
					},
				})

				err := reconciler.Client.Update(context.TODO(), compliancescaninstance)
				Expect(err).To(BeNil())

				// Set state to RUNNING
				compliancescaninstance.Status.Phase = compv1alpha1.PhaseRunning
				err = reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)
				Expect(err).To(BeNil())
			})

			It("should stay in RUNNING state", func() {
				result, err := reconciler.phaseRunningHandler(handler, logger)
				Expect(err).To(BeNil())
				Expect(result).ToNot(BeNil())

				pods := &corev1.PodList{}
				err = reconciler.Client.List(context.TODO(), pods)
				Expect(err).To(BeNil())
				Expect(compliancescaninstance.Status.Phase).To(Equal(compv1alpha1.PhaseRunning))
			})
		})

		Context("With two pods that succeeded in the cluster", func() {
			BeforeEach(func() {
				// Create the pods for the test
				podName1 := getPodForNodeName(compliancescaninstance.Name, nodeinstance1.Name)
				reconciler.Client.Create(context.TODO(), &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Name:      podName1,
						Namespace: common.GetComplianceOperatorNamespace(),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodSucceeded,
					},
				})

				podName2 := getPodForNodeName(compliancescaninstance.Name, nodeinstance2.Name)
				reconciler.Client.Create(context.TODO(), &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Name:      podName2,
						Namespace: common.GetComplianceOperatorNamespace(),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodSucceeded,
					},
				})

				err := reconciler.Client.Update(context.TODO(), compliancescaninstance)
				Expect(err).To(BeNil())

				// Set state to RUNNING
				compliancescaninstance.Status.Phase = compv1alpha1.PhaseRunning
				err = reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)
				Expect(err).To(BeNil())
			})

			It("should move to AGGREGATING state", func() {
				result, err := reconciler.phaseRunningHandler(handler, logger)
				Expect(result).ToNot(BeNil())
				Expect(err).To(BeNil())
				Expect(compliancescaninstance.Status.Phase).To(Equal(compv1alpha1.PhaseAggregating))
			})
		})
	})

	Context("On the AGGREGATING phase", func() {
		BeforeEach(func() {
			// Create the pods and the secret for the test
			createFakeScanPods(reconciler, platformscaninstance.Name, nodeinstance1.Name, nodeinstance2.Name)
			createFakeRsSecret(reconciler, platformscaninstance.Name)
			createFakeConfigMapForAggregator(reconciler, platformscaninstance)
			createFakeAggregatorPod(reconciler, platformscaninstance)

			platformscaninstance.Status.Phase = compv1alpha1.PhaseAggregating
			err := reconciler.Client.Status().Update(context.TODO(), platformscaninstance)
			Expect(err).To(BeNil())
		})
		It("should refuse to launch the aggregator pod when the contentImage matches no ProfileBundle", func() {
			aggregatorKey := types.NamespacedName{
				Name:      getAggregatorPodName(platformscaninstance.Name),
				Namespace: common.GetComplianceOperatorNamespace(),
			}
			aggregatorPod := &corev1.Pod{}
			Expect(reconciler.Client.Get(context.TODO(), aggregatorKey, aggregatorPod)).To(Succeed())
			Expect(reconciler.Client.Delete(context.TODO(), aggregatorPod)).To(Succeed())

			platformscaninstance.Spec.ContentImage = "attacker.example.com/evil:latest"
			result, err := reconciler.phaseAggregatingHandler(platformHandler, logger)
			Expect(err).To(BeNil())
			// The scan must be reconciled again so the DONE handler cleans up its pods
			Expect(result.IsZero()).To(BeFalse())

			scan := &compv1alpha1.ComplianceScan{}
			key := types.NamespacedName{Name: platformscaninstance.Name, Namespace: platformscaninstance.Namespace}
			Expect(reconciler.Client.Get(context.TODO(), key, scan)).To(Succeed())
			Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
			Expect(scan.Status.Result).To(Equal(compv1alpha1.ResultError))
			Expect(scan.Status.ErrorMessage).To(ContainSubstring("does not match any ProfileBundle"))

			// No aggregator pod must have been created
			err = reconciler.Client.Get(context.TODO(), aggregatorKey, &corev1.Pod{})
			Expect(err).To(HaveOccurred())
		})
		It("should wait, without launching the aggregator pod, while the ProfileBundle is being parsed", func() {
			aggregatorKey := types.NamespacedName{
				Name:      getAggregatorPodName(platformscaninstance.Name),
				Namespace: common.GetComplianceOperatorNamespace(),
			}
			aggregatorPod := &corev1.Pod{}
			Expect(reconciler.Client.Get(context.TODO(), aggregatorKey, aggregatorPod)).To(Succeed())
			Expect(reconciler.Client.Delete(context.TODO(), aggregatorPod)).To(Succeed())

			// An operator upgrade has every ProfileBundle parsed again, also
			// under scans that are running.
			platformscaninstance.Spec.ContentImage = "MyContentImage"
			platformscaninstance.Spec.Content = "MyContentFile"
			Expect(reconciler.Client.Update(context.TODO(), platformscaninstance)).To(Succeed())
			setProfileBundleStatus(reconciler, "some-product", compv1alpha1.DataStreamPending)
			result, err := reconciler.phaseAggregatingHandler(platformHandler, logger)
			Expect(err).To(BeNil())
			Expect(result.RequeueAfter).To(Equal(requeueAfterDefault))

			// Each reconcile reads the scan again (the handler holds this object).
			key := types.NamespacedName{Name: platformscaninstance.Name, Namespace: platformscaninstance.Namespace}
			Expect(reconciler.Client.Get(context.TODO(), key, platformscaninstance)).To(Succeed())
			Expect(platformscaninstance.Status.Phase).To(Equal(compv1alpha1.PhaseAggregating))
			Expect(platformscaninstance.Status.ErrorMessage).To(HavePrefix("Waiting for ProfileBundle some-product to be parsed"))
			err = reconciler.Client.Get(context.TODO(), aggregatorKey, &corev1.Pod{})
			Expect(k8serrors.IsNotFound(err)).To(BeTrue(), "got %v", err)

			// Once the bundle is VALID, the message is cleared, then the pod is created.
			setProfileBundleStatus(reconciler, "some-product", compv1alpha1.DataStreamValid)
			_, err = reconciler.phaseAggregatingHandler(platformHandler, logger)
			Expect(err).To(BeNil())
			Expect(reconciler.Client.Get(context.TODO(), key, platformscaninstance)).To(Succeed())
			Expect(platformscaninstance.Status.ErrorMessage).To(BeEmpty())
			err = reconciler.Client.Get(context.TODO(), aggregatorKey, &corev1.Pod{})
			Expect(k8serrors.IsNotFound(err)).To(BeTrue(), "got %v", err)

			_, err = reconciler.phaseAggregatingHandler(platformHandler, logger)
			Expect(err).To(BeNil())
			Expect(reconciler.Client.Get(context.TODO(), aggregatorKey, &corev1.Pod{})).To(Succeed())
		})
		It("should drop a rescan request when it refuses to launch the aggregator pod", func() {
			// A rescan requested while the scan was running is still on the scan
			// here. Left in place, it would restart the rejected scan for ever.
			aggregatorPod := &corev1.Pod{}
			aggregatorKey := types.NamespacedName{
				Name:      getAggregatorPodName(platformscaninstance.Name),
				Namespace: common.GetComplianceOperatorNamespace(),
			}
			Expect(reconciler.Client.Get(context.TODO(), aggregatorKey, aggregatorPod)).To(Succeed())
			Expect(reconciler.Client.Delete(context.TODO(), aggregatorPod)).To(Succeed())

			platformscaninstance.Spec.ContentImage = "registry.example.com/no-such-bundle:latest"
			platformscaninstance.Annotations = map[string]string{
				compv1alpha1.ComplianceScanRescanAnnotation: "",
			}
			Expect(reconciler.Client.Update(context.TODO(), platformscaninstance)).To(Succeed())

			key := types.NamespacedName{Name: platformscaninstance.Name, Namespace: platformscaninstance.Namespace}
			// Reconcile as often as the manager would after the status writes below.
			for i := 0; i < 6; i++ {
				_, err := reconciler.Reconcile(context.TODO(), reconcile.Request{NamespacedName: key})
				Expect(err).To(BeNil())
			}

			scan := &compv1alpha1.ComplianceScan{}
			Expect(reconciler.Client.Get(context.TODO(), key, scan)).To(Succeed())
			Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseDone))
			Expect(scan.Status.Result).To(Equal(compv1alpha1.ResultError))
			Expect(scan.Status.ErrorMessage).To(ContainSubstring("does not match any ProfileBundle"))
			Expect(scan.Annotations).ToNot(HaveKey(compv1alpha1.ComplianceScanRescanAnnotation))
			Expect(scan.Status.CurrentIndex).To(BeZero())
		})
		It("should not re-check the contentImage once the aggregator pod already exists", func() {
			platformscaninstance.Spec.ContentImage = "registry.example.com/previous-content:latest"
			_, err := reconciler.phaseAggregatingHandler(platformHandler, logger)
			Expect(err).To(BeNil())

			scan := &compv1alpha1.ComplianceScan{}
			key := types.NamespacedName{Name: platformscaninstance.Name, Namespace: platformscaninstance.Namespace}
			Expect(reconciler.Client.Get(context.TODO(), key, scan)).To(Succeed())
			Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseAggregating))
			Expect(scan.Status.Result).ToNot(Equal(compv1alpha1.ResultError))
		})
		It("should not create an aggregator pod while the cache still lists one that is gone", func() {
			aggregatorKey := types.NamespacedName{
				Name:      getAggregatorPodName(platformscaninstance.Name),
				Namespace: common.GetComplianceOperatorNamespace(),
			}
			gonePod := &corev1.Pod{}
			Expect(reconciler.Client.Get(context.TODO(), aggregatorKey, gonePod)).To(Succeed())
			Expect(reconciler.Client.Delete(context.TODO(), gonePod)).To(Succeed())
			gonePod.Status.Phase = corev1.PodRunning

			// Reads of the aggregator pod still return the deleted pod, as a
			// cache does until it sees the deletion.
			store := reconciler.Client.(runtimeclient.WithWatch)
			reconciler.Client = interceptor.NewClient(store, interceptor.Funcs{
				Get: func(ctx context.Context, c runtimeclient.WithWatch, key runtimeclient.ObjectKey, obj runtimeclient.Object, opts ...runtimeclient.GetOption) error {
					if pod, ok := obj.(*corev1.Pod); ok && key == aggregatorKey {
						gonePod.DeepCopyInto(pod)
						return nil
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})

			platformscaninstance.Spec.ContentImage = "attacker.example.com/evil:latest"
			_, err := reconciler.phaseAggregatingHandler(platformHandler, logger)
			Expect(err).To(BeNil())

			// No pod may be created from a contentImage that was not checked.
			err = store.Get(context.TODO(), aggregatorKey, &corev1.Pod{})
			Expect(k8serrors.IsNotFound(err)).To(BeTrue(), "got %v", err)
		})
		It("Should always set check count annotations", func() {
			result, err := reconciler.phaseAggregatingHandler(platformHandler, logger)
			scan := &compv1alpha1.ComplianceScan{}
			key := types.NamespacedName{
				Name:      platformscaninstance.Name,
				Namespace: platformscaninstance.Namespace,
			}
			if err = reconciler.Client.Get(context.TODO(), key, scan); err != nil {
				Fail("failed to get Platform scan instance")
			}
			Expect(err).To(BeNil())
			Expect(result).ToNot(BeNil())
			Expect(scan.Status.Phase).To(Equal(compv1alpha1.PhaseAggregating))
			Expect(scan.Spec.ScanType).To(Equal(compv1alpha1.ScanTypePlatform))
			Expect(scan.Annotations[compv1alpha1.ComplianceCheckCountAnnotation]).To(Equal("0"))
		})
	})

	Context("On the DONE phase", func() {
		Context("with delete flag off", func() {
			BeforeEach(func() {
				// Create the pods and the secret for the test
				createFakeScanPods(reconciler, compliancescaninstance.Name, nodeinstance1.Name, nodeinstance2.Name)
				createFakeRsSecret(reconciler, compliancescaninstance.Name)

				// Set state to DONE
				compliancescaninstance.Status.Phase = compv1alpha1.PhaseDone
				err := reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)
				Expect(err).To(BeNil())
			})
			It("Should return success & preserve resources", func() {
				result, err := reconciler.phaseDoneHandler(handler, compliancescaninstance, logger, dontDelete)
				Expect(err).To(BeNil())
				Expect(result).ToNot(BeNil())

				// scan pods are cleaned up regardless
				var pods corev1.PodList
				err = reconciler.Client.List(context.TODO(), &pods)
				Expect(err).To(BeNil())
				Expect(pods.Items).To(BeEmpty())

				// but other resources should be preserved
				var secrets corev1.SecretList
				err = reconciler.Client.List(context.TODO(), &secrets)
				Expect(err).To(BeNil())
				Expect(secrets.Items).ToNot(BeEmpty())
			})
		})
		Context("with delete flag on", func() {
			BeforeEach(func() {
				// Create the pods and the secret for the test
				createFakeScanPods(reconciler, compliancescaninstance.Name, nodeinstance1.Name, nodeinstance2.Name)
				createFakeRsSecret(reconciler, compliancescaninstance.Name)
				createFakeKubletConfigCM(reconciler, compliancescaninstance, nodeinstance1)
				createFakeKubletConfigCM(reconciler, compliancescaninstance, nodeinstance2)

				// Set state to DONE
				compliancescaninstance.Status.Phase = compv1alpha1.PhaseDone
				err := reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)
				Expect(err).To(BeNil())
			})
			It("Should return success & clean up resources", func() {
				result, err := reconciler.phaseDoneHandler(handler, compliancescaninstance, logger, doDelete)
				Expect(err).To(BeNil())
				Expect(result).ToNot(BeNil())

				var pods corev1.PodList
				err = reconciler.Client.List(context.TODO(), &pods)
				Expect(err).To(BeNil())
				Expect(pods.Items).To(BeEmpty())

				// also other resources should be gone
				var secrets corev1.SecretList
				err = reconciler.Client.List(context.TODO(), &secrets)
				Expect(err).To(BeNil())
				Expect(secrets.Items).To(BeEmpty())

				var kubeletConfigCM corev1.ConfigMapList
				err = reconciler.Client.List(context.TODO(), &kubeletConfigCM, &client.ListOptions{
					LabelSelector: labels.SelectorFromSet(map[string]string{
						compv1alpha1.KubeletConfigLabel: "",
					}),
				})
				Expect(err).To(BeNil())
				Expect(kubeletConfigCM.Items).To(BeEmpty())

			})
		})
		Context("with delete flag off but debug on as well", func() {
			BeforeEach(func() {
				// Create the pods for the test
				createFakeScanPods(reconciler, compliancescaninstance.Name, nodeinstance1.Name, nodeinstance2.Name)
				createFakeRsSecret(reconciler, compliancescaninstance.Name)

				// Set state to DONE
				compliancescaninstance.Status.Phase = compv1alpha1.PhaseDone
				err := reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)
				Expect(err).To(BeNil())
				compliancescaninstance.Spec.Debug = true
				err = reconciler.Client.Update(context.TODO(), compliancescaninstance)
				Expect(err).To(BeNil())
			})
			It("Should return success & not delete the scan pods or secrets (doDelete=false)", func() {
				result, err := reconciler.phaseDoneHandler(handler, compliancescaninstance, logger, dontDelete)
				Expect(err).To(BeNil())
				Expect(result).ToNot(BeNil())

				var pods corev1.PodList
				err = reconciler.Client.List(context.TODO(), &pods)
				Expect(err).To(BeNil())
				Expect(pods.Items).ToNot(BeEmpty())

				var secrets corev1.SecretList
				err = reconciler.Client.List(context.TODO(), &secrets)
				Expect(err).To(BeNil())
				Expect(secrets.Items).ToNot(BeEmpty())
			})
		})
		Context("with delete flag on but debug on as well", func() {
			BeforeEach(func() {
				// Create the pods for the test
				createFakeScanPods(reconciler, compliancescaninstance.Name, nodeinstance1.Name, nodeinstance2.Name)
				createFakeRsSecret(reconciler, compliancescaninstance.Name)

				// Set state to DONE
				compliancescaninstance.Status.Phase = compv1alpha1.PhaseDone
				compliancescaninstance.Spec.Debug = true
				err := reconciler.Client.Status().Update(context.TODO(), compliancescaninstance)
				Expect(err).To(BeNil())
			})
			It("Should return success & delete the scan pods (doDelete=true)", func() {
				result, err := reconciler.phaseDoneHandler(handler, compliancescaninstance, logger, doDelete)
				Expect(err).To(BeNil())
				Expect(result).ToNot(BeNil())

				var pods corev1.PodList
				err = reconciler.Client.List(context.TODO(), &pods)
				Expect(err).To(BeNil())
				Expect(pods.Items).To(BeEmpty())

				var secrets corev1.SecretList
				err = reconciler.Client.List(context.TODO(), &secrets)
				Expect(err).To(BeNil())
				Expect(secrets.Items).To(BeEmpty())
			})
		})
	})
})
