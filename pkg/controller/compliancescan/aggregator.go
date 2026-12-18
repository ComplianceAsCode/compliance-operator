package compliancescan

import (
	"context"
	"fmt"
	"path"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils"
)

const aggregatorSA = "remediation-aggregator"

// AggregatorAllNamespacesResultsFlag is the flag of the aggregator that makes
// it take the results of the scans of the same name in every namespace, as
// before they were kept apart. The operator passes it when the policy of
// tenant namespaces is unrestricted.
const AggregatorAllNamespacesResultsFlag = "all-namespaces-results"

func getAggregatorPodName(scanName string) string {
	return utils.DNSLengthName("aggregator-pod-", "aggregator-pod-%s", scanName)
}

func (r *ReconcileComplianceScan) newAggregatorPod(scanInstance *compv1alpha1.ComplianceScan, logger logr.Logger) *corev1.Pod {
	podName := getAggregatorPodName(scanInstance.Name)

	podLabels := map[string]string{
		compv1alpha1.ComplianceScanLabel:       scanInstance.Name,
		compv1alpha1.NetworkPolicyOperandLabel: "",
		WorkloadLabel:                          WorkloadAggregator,
	}

	falseP := false
	trueP := true

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podName,
			Namespace: common.GetComplianceOperatorNamespace(),
			Labels:    podLabels,
			Annotations: map[string]string{
				"workload.openshift.io/management": `{"effect": "PreferredDuringScheduling"}`,
			},
		},
		Spec: corev1.PodSpec{
			NodeSelector:       r.schedulingInfo.Selector,
			Tolerations:        r.schedulingInfo.Tolerations,
			ServiceAccountName: aggregatorSA,
			PriorityClassName:  scanInstance.Spec.PriorityClass,
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot: &trueP,
			},
			InitContainers: []corev1.Container{
				{
					Name:  utils.ContentContainerName,
					Image: getInitContainerImage(&scanInstance.Spec, logger),
					Command: []string{
						"sh",
						"-c",
						fmt.Sprintf("cp %s /content | /bin/true", path.Join("/", scanInstance.Spec.Content)),
					},
					ImagePullPolicy: corev1.PullIfNotPresent,
					SecurityContext: &corev1.SecurityContext{
						AllowPrivilegeEscalation: &falseP,
						ReadOnlyRootFilesystem:   &trueP,
						Capabilities: &corev1.Capabilities{
							Drop: []corev1.Capability{"ALL"},
						},
					},
					VolumeMounts: []corev1.VolumeMount{
						{
							Name:      "content-dir",
							MountPath: "/content",
						},
					},
				},
			},
			Containers: []corev1.Container{
				{
					Name:            "aggregator",
					Image:           utils.GetComponentImage(utils.OPERATOR),
					ImagePullPolicy: corev1.PullIfNotPresent,
					Command: []string{
						"compliance-operator", "aggregator",
						"--content=" + absContentPath(scanInstance.Spec.Content),
						"--scan=" + scanInstance.Name,
						"--namespace=" + scanInstance.Namespace,
					},
					SecurityContext: &corev1.SecurityContext{
						AllowPrivilegeEscalation: &falseP,
						ReadOnlyRootFilesystem:   &trueP,
						Capabilities: &corev1.Capabilities{
							Drop: []corev1.Capability{"ALL"},
						},
					},
					VolumeMounts: []corev1.VolumeMount{
						{
							Name:      "content-dir",
							MountPath: "/content",
							ReadOnly:  true,
						},
					},
				},
			},
			RestartPolicy: corev1.RestartPolicyOnFailure,
			Volumes: []corev1.Volume{
				{
					Name: "content-dir",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{},
					},
				},
			},
		},
	}
	if common.TenantNamespacesUnrestricted() {
		// As before the scans of the same name in different namespaces were
		// kept apart.
		pod.Spec.Containers[0].Command = append(pod.Spec.Containers[0].Command, "--"+AggregatorAllNamespacesResultsFlag)
	}
	utils.MountServiceAccountTokenExcept(&pod.Spec, utils.ContentContainerName)
	return pod
}

func (r *ReconcileComplianceScan) launchAggregatorPod(scanInstance *compv1alpha1.ComplianceScan, pod *corev1.Pod, logger logr.Logger) error {
	// Make use of optimistic concurrency and just try creating the pod
	err := r.Client.Create(context.TODO(), pod)
	if err != nil && !errors.IsAlreadyExists(err) {
		logger.Error(err, "Cannot launch pod", "pod", pod)
		return err
	}

	// If the pod was already created, just return
	return nil
}

func (r *ReconcileComplianceScan) deleteAggregator(instance *compv1alpha1.ComplianceScan, logger logr.Logger) error {
	logger.Info("Deleting aggregator pod")
	aggregator := r.newAggregatorPod(instance, logger)
	err := r.Client.Delete(context.TODO(), aggregator)
	if err != nil && !errors.IsNotFound(err) {
		logger.Error(err, "Cannot delete aggregator pod", "pod", aggregator)
		return err
	}

	return nil
}

// aggregatorPodExists returns whether the aggregator pod of the scan was already created.
func (r *ReconcileComplianceScan) aggregatorPodExists(scanInstance *compv1alpha1.ComplianceScan) (bool, error) {
	key := types.NamespacedName{
		Name:      getAggregatorPodName(scanInstance.Name),
		Namespace: common.GetComplianceOperatorNamespace(),
	}
	err := r.Client.Get(context.TODO(), key, &corev1.Pod{})
	if errors.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

func isAggregatorRunning(r *ReconcileComplianceScan, scanInstance *compv1alpha1.ComplianceScan, logger logr.Logger) (bool, error) {
	logger.Info("Checking aggregator pod for scan", "ComplianceScan.Name", scanInstance.Name)
	podName := getAggregatorPodName(scanInstance.Name)
	return isPodRunning(r, podName, common.GetComplianceOperatorNamespace(), podTimeoutDisable, logger)
}
