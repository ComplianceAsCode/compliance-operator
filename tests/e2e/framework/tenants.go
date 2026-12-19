package framework

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	dynclient "sigs.k8s.io/controller-runtime/pkg/client"

	compv1alpha1 "github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
)

// AuthorizedNamespacesEnvVar is the environment variable of the operator
// deployment that lists the watched namespaces, other than its own, whose
// objects the operator treats as authorized: a comma-separated list, or *
// for all of them. See pkg/controller/common/constants.go.
const AuthorizedNamespacesEnvVar = "AUTHORIZED_NAMESPACES"

// WithTenantNamespaces makes SetUp watch tenant namespaces besides the
// operator namespace, like a MultiNamespace install: it creates a namespace
// for every given name (prefixed with the operator namespace to keep runs
// apart), copies the operator's namespaced RBAC into each of them as OLM
// does, and sets WATCH_NAMESPACE to the comma-separated list. Tests then have
// f.TenantNamespaces to create objects in.
//
// The roles and role bindings of the namespaced manifest are cloned into every
// tenant namespace with their service-account subjects pointed at the operator
// namespace: the scan workloads (scanner, aggregator, collector) run in the
// operator namespace and are named after the scan, but write CRs and
// ConfigMaps in the scan's namespace. No pod is scheduled in a tenant
// namespace.
func WithTenantNamespaces(names ...string) Option {
	return func(f *Framework) {
		f.tenantNamespaceNames = names
	}
}

// TenantNamespaces returns the tenant namespaces the fixture created.
func (f *Framework) TenantNamespaces() []string {
	return f.tenantNamespaces
}

// TenantNamespace returns the tenant namespace the fixture created for name.
func (f *Framework) TenantNamespace(name string) string {
	for i, n := range f.tenantNamespaceNames {
		if n == name {
			return f.tenantNamespaces[i]
		}
	}
	return ""
}

// WatchedNamespaces returns the namespaces the operator watches: the operator
// namespace first, then the tenant namespaces.
func (f *Framework) WatchedNamespaces() []string {
	return append([]string{f.OperatorNamespace}, f.tenantNamespaces...)
}

// setupTenantNamespaces creates the tenant namespaces, the operator's RBAC in
// them, and makes the operator watch them. SetUp calls it after the operator
// deployment is available and its default ProfileBundles are parsed.
func (f *Framework) setupTenantNamespaces() error {
	for _, name := range f.tenantNamespaceNames {
		ns := fmt.Sprintf("%s-%s", f.OperatorNamespace, name)
		if err := f.createTenantNamespace(ns); err != nil {
			return fmt.Errorf("creating tenant namespace %s: %w", ns, err)
		}
		f.tenantNamespaces = append(f.tenantNamespaces, ns)
	}

	roles, bindings, err := f.namespacedRBACFromManifest()
	if err != nil {
		return err
	}
	for _, ns := range f.tenantNamespaces {
		if err := f.cloneRBACIntoTenant(ns, roles, bindings); err != nil {
			return fmt.Errorf("cloning the operator RBAC into %s: %w", ns, err)
		}
	}

	watchList := strings.Join(f.WatchedNamespaces(), ",")
	log.Printf("setting WATCH_NAMESPACE of the operator to %s", watchList)
	if err := f.SetOperatorEnv("WATCH_NAMESPACE", watchList); err != nil {
		return fmt.Errorf("setting WATCH_NAMESPACE: %w", err)
	}

	// The operator creates the default ProfileBundles of every watched
	// namespace when it starts, except on the generic platform, where it
	// creates none; make sure the ocp4 bundle exists everywhere (the tests
	// use its content) and wait until it is parsed.
	contentImage := os.Getenv("CONTENT_IMAGE")
	if contentImage == "" {
		return fmt.Errorf("the CONTENT_IMAGE environment variable is not set")
	}
	for _, ns := range f.WatchedNamespaces() {
		if err := f.ensureProfileBundle("ocp4", ns, contentImage); err != nil {
			return err
		}
		if err := f.WaitForProfileBundleStatusInNamespace("ocp4", ns, compv1alpha1.DataStreamValid); err != nil {
			return err
		}
	}
	return nil
}

// ensureProfileBundle creates the ProfileBundle named name in ns with the
// given content when it doesn't exist. On OpenShift the operator's own
// defaults are the same, so this is a no-op there once they are created.
func (f *Framework) ensureProfileBundle(name, ns, contentImage string) error {
	key := types.NamespacedName{Name: name, Namespace: ns}
	if err := f.Client.Get(context.TODO(), key, &compv1alpha1.ProfileBundle{}); err != nil {
		if !apierrors.IsNotFound(err) {
			return err
		}
		log.Printf("creating ProfileBundle %s/%s", ns, name)
		pb := &compv1alpha1.ProfileBundle{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: compv1alpha1.ProfileBundleSpec{
				ContentImage: contentImage,
				ContentFile:  OcpContentFile,
			},
		}
		if err := f.Client.Create(context.TODO(), pb, nil); err != nil && !apierrors.IsAlreadyExists(err) {
			return err
		}
	}
	return nil
}

// createTenantNamespace creates ns. No pod is scheduled in a tenant
// namespace, so it needs none of the operator namespace's Pod Security
// Admission labels. A namespace left behind by an earlier run that failed
// before its cleanup is deleted first.
func (f *Framework) createTenantNamespace(ns string) error {
	_, err := f.KubeClient.CoreV1().Namespaces().Get(context.TODO(), ns, metav1.GetOptions{})
	if err == nil {
		log.Printf("namespace %s exists already; deleting it before creating it anew", ns)
		if err := f.KubeClient.CoreV1().Namespaces().Delete(context.TODO(), ns, metav1.DeleteOptions{}); err != nil {
			return err
		}
		if err := f.waitForNamespaceDeletion(ns, time.Second*5, time.Minute*5); err != nil {
			return fmt.Errorf("waiting for the stale tenant namespace %s to be deleted: %w", ns, err)
		}
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	log.Printf("creating tenant namespace %s", ns)
	_, err = f.KubeClient.CoreV1().Namespaces().Create(context.TODO(), &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: ns},
	}, metav1.CreateOptions{})
	return err
}

// namespacedRBACFromManifest reads the Roles and RoleBindings of the
// namespaced manifest the operator was deployed with, already rewritten for
// the operator namespace.
func (f *Framework) namespacedRBACFromManifest() (roles []*rbacv1.Role, bindings []*rbacv1.RoleBinding, err error) {
	if f.NamespacedManPath == nil {
		return nil, nil, fmt.Errorf("no namespaced manifest given as test argument")
	}
	content, err := f.readFile(f.NamespacedManPath)
	if err != nil {
		return nil, nil, err
	}
	documents, err := f.readYAML(content)
	if err != nil {
		return nil, nil, err
	}
	for _, doc := range documents {
		var meta struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(doc, &meta); err != nil {
			return nil, nil, err
		}
		switch meta.Kind {
		case "Role":
			role := &rbacv1.Role{}
			if err := json.Unmarshal(doc, role); err != nil {
				return nil, nil, fmt.Errorf("reading Role from the namespaced manifest: %w", err)
			}
			roles = append(roles, role)
		case "RoleBinding":
			binding := &rbacv1.RoleBinding{}
			if err := json.Unmarshal(doc, binding); err != nil {
				return nil, nil, fmt.Errorf("reading RoleBinding from the namespaced manifest: %w", err)
			}
			bindings = append(bindings, binding)
		}
	}
	return roles, bindings, nil
}

// cloneRBACIntoTenant copies roles and bindings into ns, pointing the
// service-account subjects of the bindings at the operator namespace, so the
// workloads that run there act in the tenant namespace.
func (f *Framework) cloneRBACIntoTenant(ns string, roles []*rbacv1.Role, bindings []*rbacv1.RoleBinding) error {
	for _, role := range roles {
		clone := role.DeepCopy()
		clone.ObjectMeta = metav1.ObjectMeta{Name: clone.Name, Namespace: ns, Labels: clone.Labels}
		if err := f.Client.Create(context.TODO(), clone, nil); err != nil && !apierrors.IsAlreadyExists(err) {
			return err
		}
	}
	for _, binding := range bindings {
		clone := binding.DeepCopy()
		clone.ObjectMeta = metav1.ObjectMeta{Name: clone.Name, Namespace: ns, Labels: clone.Labels}
		for i := range clone.Subjects {
			if clone.Subjects[i].Kind == rbacv1.ServiceAccountKind {
				clone.Subjects[i].Namespace = f.OperatorNamespace
			}
		}
		if err := f.Client.Create(context.TODO(), clone, nil); err != nil && !apierrors.IsAlreadyExists(err) {
			return err
		}
	}
	return nil
}

// teardownTenantNamespaces undoes what the tests changed outside the tenant
// namespaces and deletes them. TearDown calls it first: the operator, still
// running, must process the finalizers of the tenant objects (they own
// workloads that live in the operator namespace) before it is deleted itself.
func (f *Framework) teardownTenantNamespaces() error {
	if len(f.tenantNamespaces) == 0 {
		return nil
	}
	log.Printf("cleaning up the tenant namespaces %v", f.tenantNamespaces)

	// Leave the operator as the manifests deploy it, so the finalizer
	// cleanup below runs the same way it does for the operator namespace.
	if err := f.UnsetOperatorEnv(AuthorizedNamespacesEnvVar); err != nil {
		log.Printf("unsetting %s failed: %v", AuthorizedNamespacesEnvVar, err)
	}

	// Delete the namespaced objects with finalizers first, as TearDown does
	// for the operator namespace: a namespace deleted with them inside can
	// hang, because the operator cannot write the objects anymore.
	if err := f.deleteTenantObjects("ComplianceScan",
		func() dynclient.Object { return &compv1alpha1.ComplianceScan{} },
		func() dynclient.ObjectList { return &compv1alpha1.ComplianceScanList{} },
		3*time.Minute); err != nil {
		log.Printf("cleaning up the tenant scans failed: %v", err)
	}
	if err := f.deleteTenantObjects("ProfileBundle",
		func() dynclient.Object { return &compv1alpha1.ProfileBundle{} },
		func() dynclient.ObjectList { return &compv1alpha1.ProfileBundleList{} },
		3*time.Minute); err != nil {
		log.Printf("cleaning up the tenant ProfileBundles failed: %v", err)
	}

	for _, ns := range f.tenantNamespaces {
		log.Printf("deleting tenant namespace %s", ns)
		if err := f.KubeClient.CoreV1().Namespaces().Delete(context.TODO(), ns, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			log.Printf("deleting namespace %s failed: %v", ns, err)
		}
	}
	for _, ns := range f.tenantNamespaces {
		if err := f.waitForNamespaceDeletion(ns, time.Second*5, time.Minute*5); err != nil {
			log.Printf("namespace %s deletion did not complete: %v", ns, err)
		} else {
			log.Printf("tenant namespace %s deleted", ns)
		}
	}
	return nil
}

// deleteTenantObjects deletes every object of the tenant namespaces of the
// kind that newObj and newList return, and waits until they are gone.
func (f *Framework) deleteTenantObjects(kind string, newObj func() dynclient.Object, newList func() dynclient.ObjectList, timeout time.Duration) error {
	for _, ns := range f.tenantNamespaces {
		if err := f.Client.DeleteAllOf(context.TODO(), newObj(), dynclient.InNamespace(ns)); err != nil {
			return err
		}
	}
	return wait.PollImmediate(time.Second*5, timeout, func() (bool, error) {
		for _, ns := range f.tenantNamespaces {
			list := newList()
			if err := f.Client.List(context.TODO(), list, dynclient.InNamespace(ns)); err != nil {
				return false, nil
			}
			items, err := meta.ExtractList(list)
			if err != nil {
				return false, nil
			}
			if len(items) > 0 {
				log.Printf("waiting for %d %s in %s to be deleted", len(items), kind, ns)
				return false, nil
			}
		}
		return true, nil
	})
}

// WaitForProfileBundleStatusInNamespace waits until the ProfileBundle named
// name in namespace reaches status, logging what it is waiting for.
func (f *Framework) WaitForProfileBundleStatusInNamespace(name, namespace string, status compv1alpha1.DataStreamStatusType) error {
	pb := &compv1alpha1.ProfileBundle{}
	err := wait.PollImmediate(RetryInterval, Timeout, func() (bool, error) {
		getErr := f.Client.Get(context.TODO(), types.NamespacedName{Name: name, Namespace: namespace}, pb)
		if getErr != nil {
			if apierrors.IsNotFound(getErr) {
				log.Printf("waiting for availability of %s/%s ProfileBundle", namespace, name)
				return false, nil
			}
			log.Printf("retrying due to error: %v", getErr)
			return false, nil
		}
		if pb.Status.DataStreamStatus == status {
			return true, nil
		}
		log.Printf("waiting for ProfileBundle %s/%s to become %s (%s)", namespace, name, status, pb.Status.DataStreamStatus)
		return false, nil
	})
	if err != nil {
		return fmt.Errorf("ProfileBundle %s/%s failed to reach state %s", namespace, name, status)
	}
	return nil
}
