package utils

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestMountServiceAccountTokenExcept(t *testing.T) {
	spec := &corev1.PodSpec{
		InitContainers: []corev1.Container{{Name: ContentContainerName}, {Name: "api-resource-collector"}},
		Containers:     []corev1.Container{{Name: "scanner"}, {Name: "log-collector"}},
	}
	MountServiceAccountTokenExcept(spec, ContentContainerName)

	if spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken {
		t.Fatal("automatic token mount must be off")
	}
	hasToken := func(c corev1.Container) bool {
		for _, m := range c.VolumeMounts {
			if m.MountPath == ServiceAccountTokenMountPath && m.Name == ServiceAccountTokenVolumeName {
				return true
			}
		}
		return false
	}
	if hasToken(spec.InitContainers[0]) {
		t.Error("the content container must not get the service account token")
	}
	for _, c := range append(spec.InitContainers[1:], spec.Containers...) {
		if !hasToken(c) {
			t.Errorf("container %q lost the service account token", c.Name)
		}
	}

	var vol *corev1.Volume
	for i := range spec.Volumes {
		if spec.Volumes[i].Name == ServiceAccountTokenVolumeName {
			vol = &spec.Volumes[i]
		}
	}
	if vol == nil || vol.Projected == nil {
		t.Fatal("projected token volume missing")
	}
	var token, ca, ns, serviceCA bool
	for _, s := range vol.Projected.Sources {
		switch {
		case s.ServiceAccountToken != nil && s.ServiceAccountToken.Path == "token":
			token = true
		case s.ConfigMap != nil && s.ConfigMap.Name == "kube-root-ca.crt":
			ca = true
		case s.DownwardAPI != nil && len(s.DownwardAPI.Items) == 1 && s.DownwardAPI.Items[0].Path == "namespace":
			ns = true
		case s.ConfigMap != nil && s.ConfigMap.Name == "openshift-service-ca.crt":
			// Optional, so pods also start where the ConfigMap does not exist
			// (outside OpenShift).
			serviceCA = s.ConfigMap.Optional != nil && *s.ConfigMap.Optional &&
				len(s.ConfigMap.Items) == 1 && s.ConfigMap.Items[0].Path == "service-ca.crt"
		}
	}
	if !token || !ca || !ns {
		t.Errorf("projected volume must carry token, ca.crt and namespace (token=%v ca=%v namespace=%v)", token, ca, ns)
	}
	if !serviceCA {
		t.Error("projected volume must carry service-ca.crt from the optional openshift-service-ca.crt ConfigMap")
	}

	if ServiceAccountTokenMountedIn(spec, ContentContainerName) {
		t.Error("ServiceAccountTokenMountedIn: the content container must not get the token")
	}
	if !ServiceAccountTokenMountedIn(spec, "scanner") {
		t.Error("ServiceAccountTokenMountedIn: the scanner must get the token")
	}
}

func TestServiceAccountTokenMountedIn(t *testing.T) {
	off, on := false, true
	for _, tc := range []struct {
		name      string
		automount *bool
		mounts    []corev1.VolumeMount
		want      bool
	}{
		{"automatic mount unset", nil, nil, true},
		{"automatic mount on", &on, nil, true},
		{"automatic mount off, no mounts", &off, nil, false},
		{"automatic mount off, other mount", &off, []corev1.VolumeMount{{Name: "content-dir", MountPath: "/content"}}, false},
		{"automatic mount off, token path", &off, []corev1.VolumeMount{{Name: "other", MountPath: ServiceAccountTokenMountPath + "/"}}, true},
		{"automatic mount off, token volume", &off, []corev1.VolumeMount{{Name: ServiceAccountTokenVolumeName, MountPath: "/elsewhere"}}, true},
	} {
		spec := &corev1.PodSpec{
			AutomountServiceAccountToken: tc.automount,
			InitContainers:               []corev1.Container{{Name: ContentContainerName, VolumeMounts: tc.mounts}},
		}
		if got := ServiceAccountTokenMountedIn(spec, ContentContainerName); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
