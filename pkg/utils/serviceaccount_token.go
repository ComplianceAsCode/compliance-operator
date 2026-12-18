package utils

import (
	"path"

	corev1 "k8s.io/api/core/v1"
)

const (
	// ServiceAccountTokenVolumeName is the projected volume that carries the
	// pod's service account token when MountServiceAccountTokenExcept is used.
	ServiceAccountTokenVolumeName = "co-kube-api-access"
	// ServiceAccountTokenMountPath is where Kubernetes mounts the service
	// account token, and where client-go looks for it.
	ServiceAccountTokenMountPath = "/var/run/secrets/kubernetes.io/serviceaccount"
	// ContentContainerName is the init container that copies the content of a
	// ProfileBundle or scan out of its content image.
	ContentContainerName = "content-container"
)

// MountServiceAccountTokenExcept turns off the automatic service account token
// mount of the pod and mounts the same token, CA and namespace into every
// container except the named ones.
//
// The content image of a ProfileBundle or scan is data to the operator: its
// container only copies content files, so it must not get the credentials of
// the pod it runs in (which can write scan results, profiles or remediations).
func MountServiceAccountTokenExcept(spec *corev1.PodSpec, without ...string) {
	automount := false
	spec.AutomountServiceAccountToken = &automount
	spec.Volumes = append(spec.Volumes, serviceAccountTokenVolume())

	skip := make(map[string]bool, len(without))
	for _, name := range without {
		skip[name] = true
	}
	mount := corev1.VolumeMount{
		Name:      ServiceAccountTokenVolumeName,
		MountPath: ServiceAccountTokenMountPath,
		ReadOnly:  true,
	}
	for i := range spec.InitContainers {
		if !skip[spec.InitContainers[i].Name] {
			spec.InitContainers[i].VolumeMounts = append(spec.InitContainers[i].VolumeMounts, mount)
		}
	}
	for i := range spec.Containers {
		if !skip[spec.Containers[i].Name] {
			spec.Containers[i].VolumeMounts = append(spec.Containers[i].VolumeMounts, mount)
		}
	}
}

// ServiceAccountTokenMountedIn returns whether the named container of the pod
// can get the pod's service account token: through the automatic token mount,
// which applies unless the pod turns it off (when the pod leaves it unset, its
// service account decides), or through a mount of the token volume or path.
func ServiceAccountTokenMountedIn(spec *corev1.PodSpec, container string) bool {
	if spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken {
		return true
	}
	for _, c := range append(append([]corev1.Container{}, spec.InitContainers...), spec.Containers...) {
		if c.Name != container {
			continue
		}
		for _, m := range c.VolumeMounts {
			if m.Name == ServiceAccountTokenVolumeName || path.Clean(m.MountPath) == ServiceAccountTokenMountPath {
				return true
			}
		}
	}
	return false
}

// serviceAccountTokenVolume mirrors the volume Kubernetes (and OpenShift, which
// adds the service CA) projects for an automatically mounted token.
func serviceAccountTokenVolume() corev1.Volume {
	expiration := int64(3607)
	mode := int32(0644)
	optional := true
	return corev1.Volume{
		Name: ServiceAccountTokenVolumeName,
		VolumeSource: corev1.VolumeSource{
			Projected: &corev1.ProjectedVolumeSource{
				DefaultMode: &mode,
				Sources: []corev1.VolumeProjection{
					{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
						Path:              "token",
						ExpirationSeconds: &expiration,
					}},
					{ConfigMap: &corev1.ConfigMapProjection{
						LocalObjectReference: corev1.LocalObjectReference{Name: "kube-root-ca.crt"},
						Items:                []corev1.KeyToPath{{Key: "ca.crt", Path: "ca.crt"}},
					}},
					{DownwardAPI: &corev1.DownwardAPIProjection{
						Items: []corev1.DownwardAPIVolumeFile{{
							Path:     "namespace",
							FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.namespace"},
						}},
					}},
					{ConfigMap: &corev1.ConfigMapProjection{
						LocalObjectReference: corev1.LocalObjectReference{Name: "openshift-service-ca.crt"},
						Items:                []corev1.KeyToPath{{Key: "service-ca.crt", Path: "service-ca.crt"}},
						Optional:             &optional,
					}},
				},
			},
		},
	}
}
