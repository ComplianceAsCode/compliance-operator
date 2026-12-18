/*
Copyright © 2024 Red Hat Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package customrule

import (
	"context"
	"fmt"
	"time"

	"github.com/ComplianceAsCode/compliance-operator/pkg/apis/compliance/v1alpha1"
	"github.com/ComplianceAsCode/compliance-operator/pkg/controller/common"
	"github.com/ComplianceAsCode/compliance-operator/pkg/utils/celvalidation"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// CustomRuleReconciler reconciles a CustomRule object
type CustomRuleReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// +kubebuilder:rbac:groups=compliance.openshift.io,resources=customrules,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=compliance.openshift.io,resources=customrules/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=compliance.openshift.io,resources=customrules/finalizers,verbs=update

// Reconcile is the main reconciliation loop for CustomRule resources
func (r *CustomRuleReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := log.FromContext(ctx)
	log.Info("Reconciling CustomRule")

	// Fetch the CustomRule instance
	rule := &v1alpha1.CustomRule{}
	err := r.Get(ctx, req.NamespacedName, rule)
	if err != nil {
		if errors.IsNotFound(err) {
			// Request object not found, could have been deleted after reconcile request.
			// Return and don't requeue
			log.Info("CustomRule resource not found. Ignoring since object must be deleted")
			return ctrl.Result{}, nil
		}
		// Error reading the object - requeue the request.
		log.Error(err, "Failed to get CustomRule")
		return ctrl.Result{}, err
	}

	restrictedGeneration, untrustedMsg := restrictionState(rule)

	if untrustedMsg != "" {
		if rule.Status.Phase == v1alpha1.CustomRulePhaseError && rule.Status.ErrorMessage == untrustedMsg &&
			rule.Status.ObservedGeneration == rule.Generation && rule.Status.RestrictedGeneration == restrictedGeneration {
			return ctrl.Result{}, nil
		}
		log.Info("Not using a CustomRule that hasn't changed since tenant namespaces were restricted")
		now := metav1.NewTime(time.Now())
		rule.Status.LastValidationTime = &now
		rule.Status.ObservedGeneration = rule.Generation
		rule.Status.RestrictedGeneration = restrictedGeneration
		rule.Status.Phase = v1alpha1.CustomRulePhaseError
		rule.Status.ErrorMessage = untrustedMsg
		// A change of the rule or of the restriction reconciles it again.
		return ctrl.Result{}, r.Status().Update(ctx, rule)
	}

	// Check if the rule has already been validated for the current generation
	if rule.Status.ObservedGeneration == rule.Generation && rule.Status.Phase == v1alpha1.CustomRulePhaseReady &&
		rule.Status.RestrictedGeneration == restrictedGeneration {
		log.Info("CustomRule already validated for current generation", "generation", rule.Generation)
		return ctrl.Result{}, nil
	}

	var validationErr error
	if err := rule.Validate(); err != nil {
		validationErr = fmt.Errorf("CustomRule validation failed: %w", err)
	} else if err := celvalidation.ValidateCELRule(rule.Name, &rule.Spec.RulePayload); err != nil {
		validationErr = err
	}

	// Update status based on validation results
	now := metav1.NewTime(time.Now())
	rule.Status.LastValidationTime = &now
	rule.Status.ObservedGeneration = rule.Generation
	rule.Status.RestrictedGeneration = restrictedGeneration

	if validationErr != nil {
		// Validation failed
		rule.Status.Phase = v1alpha1.CustomRulePhaseError
		rule.Status.ErrorMessage = validationErr.Error()
	} else {
		// Validation succeeded
		rule.Status.Phase = v1alpha1.CustomRulePhaseReady
		rule.Status.ErrorMessage = ""
	}

	// Update the status
	if err := r.Status().Update(ctx, rule); err != nil {
		log.Error(err, "Failed to update CustomRule status")
		return ctrl.Result{}, err
	}

	log.Info("Successfully reconciled CustomRule", "phase", rule.Status.Phase)

	// If there was a validation error, requeue after a delay to retry
	if validationErr != nil {
		return ctrl.Result{RequeueAfter: 5 * time.Minute}, nil
	}

	return ctrl.Result{}, nil
}

// restrictionState returns what status.restrictedGeneration of rule must be
// and, if scans must not use rule, why.
//
// CEL scans don't run in tenant namespaces while they are restricted, so the
// CustomRules there are recorded as they are then. Once tenant namespaces are
// no longer restricted, a CustomRule that hasn't changed since must not take
// effect: the users of the namespace could write it while restricted. Changing
// it, or re-creating it, clears the record. Only the operator writes status.
func restrictionState(rule *v1alpha1.CustomRule) (int64, string) {
	if !common.IsTenantNamespace(rule.Namespace) {
		return 0, ""
	}
	if common.IsRestrictedTenantNamespace(rule.Namespace) {
		if !common.RecordWhileRestricted() {
			return rule.Status.RestrictedGeneration, ""
		}
		return rule.Generation, ""
	}
	if common.ChangedWhileRestricted(rule.Status.RestrictedGeneration, rule.Generation) {
		return rule.Status.RestrictedGeneration, UntrustedMessage(rule)
	}
	return 0, ""
}

// UntrustedMessage says why scans don't use rule, a CustomRule that hasn't
// changed since tenant namespaces were restricted.
func UntrustedMessage(rule *v1alpha1.CustomRule) string {
	return fmt.Sprintf("CustomRule %s/%s is not used: tenant namespaces are no longer restricted, but the CustomRule hasn't "+
		"changed since they were. %s", rule.Namespace, rule.Name, common.ChangedWhileRestrictedNote("change its spec, or delete and re-create it"))
}

// SetupWithManager sets up the controller with the Manager
func (r *CustomRuleReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.CustomRule{}).
		// Whether scans may use the CustomRules of tenant namespaces depends
		// on whether they are restricted.
		WatchesRawSource(common.TenantRestrictionSource(mgr.GetClient(), func() client.ObjectList {
			return &v1alpha1.CustomRuleList{}
		})).
		WithOptions(controller.Options{
			MaxConcurrentReconciles: 1, // Process one at a time for now
		}).
		Complete(r)
}

// Add creates a new CustomRule Controller and adds it to the Manager
func Add(mgr ctrl.Manager) error {
	return (&CustomRuleReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr)
}
