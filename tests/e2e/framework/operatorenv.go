package framework

import (
	"context"
	"fmt"
	"log"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/util/retry"
)

// operatorDeploymentName is the name of the operator Deployment the e2e
// manifests deploy.
const operatorDeploymentName = "compliance-operator"

// operatorContainerName is the name of the container of the operator
// Deployment.
const operatorContainerName = "compliance-operator"

// SetOperatorEnv sets the environment variable name of the operator container
// to value, replacing valueFrom with a literal value if it had one, and waits
// for the rollout: the operator only reads most of its environment when it
// starts, so the pod must be recreated for the change to take effect.
//
// Nothing reconciles the Deployment in the e2e setup (there is no OLM
// Subscription), so the change stays until the next call. See
// deployment/resource_limits_test.go for the precedent of patching it.
func (f *Framework) SetOperatorEnv(name, value string) error {
	return f.updateOperatorEnv(name, &value)
}

// UnsetOperatorEnv removes the environment variable name from the operator
// container, and waits for the rollout when the variable was set. It is a
// no-op when the variable isn't set.
func (f *Framework) UnsetOperatorEnv(name string) error {
	return f.updateOperatorEnv(name, nil)
}

// SetAuthorizedNamespaces sets the AUTHORIZED_NAMESPACES environment
// variable of the operator to the comma-separated list of the given
// namespaces, and restarts it: the operator reads the variable when it
// starts. No names unset it, so every watched namespace other than the
// operator's own is unauthorized; "*" authorizes all of them.
func (f *Framework) SetAuthorizedNamespaces(names ...string) error {
	return f.SetOperatorEnv(AuthorizedNamespacesEnvVar, strings.Join(names, ","))
}

// updateOperatorEnv sets the environment variable name of the operator
// container to value, or removes it when value is nil, and waits for the
// rollout when that changes the pod template.
func (f *Framework) updateOperatorEnv(name string, value *string) error {
	changed := false
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		deployment, err := f.getOperatorDeployment()
		if err != nil {
			return err
		}
		container := operatorContainer(deployment)
		updated := false
		for i := range container.Env {
			if container.Env[i].Name != name {
				continue
			}
			if value == nil {
				container.Env = append(container.Env[:i], container.Env[i+1:]...)
			} else {
				container.Env[i].Value = *value
				container.Env[i].ValueFrom = nil
			}
			updated = true
			break
		}
		if !updated {
			if value == nil {
				// Nothing to remove.
				return nil
			}
			container.Env = append(container.Env, corev1.EnvVar{Name: name, Value: *value})
		}
		changed = true
		_, err = f.KubeClient.AppsV1().Deployments(f.OperatorNamespace).Update(context.TODO(), deployment, metav1.UpdateOptions{})
		return err
	})
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	log.Printf("waiting for the operator to roll out with %s=%v", name, derefString(value))
	return f.WaitForDeploymentRollout(operatorDeploymentName, RetryInterval, Timeout)
}

// getOperatorDeployment returns the operator Deployment.
func (f *Framework) getOperatorDeployment() (*appsv1.Deployment, error) {
	return f.KubeClient.AppsV1().Deployments(f.OperatorNamespace).Get(
		context.TODO(), operatorDeploymentName, metav1.GetOptions{})
}

// injectDeploymentEnv sets the environment variables of env on the operator
// container of the unstructured operator Deployment, before it is applied.
func injectDeploymentEnv(u *unstructured.Unstructured, env map[string]string) error {
	containers, _, err := unstructured.NestedSlice(u.Object, "spec", "template", "spec", "containers")
	if err != nil {
		return err
	}
	for i := range containers {
		container, ok := containers[i].(map[string]interface{})
		if !ok {
			return fmt.Errorf("container %d of the operator Deployment isn't a map", i)
		}
		if name, _, _ := unstructured.NestedString(container, "name"); name != operatorContainerName {
			continue
		}
		existing, _, err := unstructured.NestedSlice(container, "env")
		if err != nil {
			return err
		}
		for _, name := range sortedKeys(env) {
			replaced := false
			for j := range existing {
				entry, ok := existing[j].(map[string]interface{})
				if !ok {
					return fmt.Errorf("env entry %d of the operator container isn't a map", j)
				}
				if entryName, _, _ := unstructured.NestedString(entry, "name"); entryName == name {
					entry["value"] = env[name]
					delete(entry, "valueFrom")
					replaced = true
					break
				}
			}
			if !replaced {
				existing = append(existing, map[string]interface{}{"name": name, "value": env[name]})
			}
		}
		if err := unstructured.SetNestedSlice(container, existing, "env"); err != nil {
			return err
		}
		containers[i] = container
		return unstructured.SetNestedSlice(u.Object, containers, "spec", "template", "spec", "containers")
	}
	return fmt.Errorf("the operator Deployment has no %s container", operatorContainerName)
}

// sortedKeys returns the keys of the map in a stable order.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// operatorContainer returns the operator container of the deployment.
func operatorContainer(deployment *appsv1.Deployment) *corev1.Container {
	for i := range deployment.Spec.Template.Spec.Containers {
		if deployment.Spec.Template.Spec.Containers[i].Name == operatorContainerName {
			return &deployment.Spec.Template.Spec.Containers[i]
		}
	}
	return &deployment.Spec.Template.Spec.Containers[0]
}

func derefString(s *string) string {
	if s == nil {
		return "<unset>"
	}
	return *s
}
