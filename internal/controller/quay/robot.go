package quay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	ctrlreconcile "sigs.k8s.io/controller-runtime/pkg/reconcile"

	quayv1alpha1 "go.holos.run/controller/api/quay/v1alpha1"
	securityv1alpha1 "go.holos.run/controller/api/security/v1alpha1"
	ctrlshared "go.holos.run/controller/internal/controller/shared"
	"go.holos.run/controller/internal/quay"
	"go.holos.run/controller/internal/referencegrant"
)

// robotOwnerAnnotation marks a robot Secret with the Organization it was
// written for, as "<namespace>/<name>/<uid>". Owner references cannot cross
// namespaces, so this annotation is the ownership record: the controller
// updates or deletes a Secret only when the annotation carries exactly this
// Organization's value, UID included, so a Secret it did not write, or one a
// previous Organization of the same name wrote, is never overwritten.
const robotOwnerAnnotation = "quay.holos.run/robot-owner"

// robotSecretLabel labels every robot Secret so an operator can find them. It
// is informational: ownership is decided by robotOwnerAnnotation alone.
const robotSecretLabel = "quay.holos.run/robot-secret"

// Keys of the robot Secret besides .dockerconfigjson, for a consumer that
// wants the parts without parsing the Docker config.
const (
	robotSecretKeyRegistry = "registry"
	robotSecretKeyUsername = "username"
	robotSecretKeyToken    = "token"
)

// robotMarkerPrefix starts the description of every spec.robot robot the
// controller creates; the full marker appends the Organization's UID, so a
// robot created for another Organization, or by hand, is never claimed.
const robotMarkerPrefix = "managed by holos-controller robot "

func robotMarker(org *quayv1alpha1.Organization) string {
	return robotMarkerPrefix + ownerToken(org)
}

func robotOwnerValue(org *quayv1alpha1.Organization) string {
	return org.Namespace + "/" + org.Name + "/" + string(org.UID)
}

// robotUsername is the Quay username of a robot: "<org>+<shortname>".
func robotUsername(orgName, shortname string) string {
	return orgName + "+" + shortname
}

// robotShortname returns the short name from a "<org>+<shortname>" username.
func robotShortname(username string) string {
	if _, short, ok := strings.Cut(username, "+"); ok {
		return short
	}
	return username
}

// registryHostKey carries the registry host, derived from the Quay API URL in
// the resolved credential, from reconcileNormal down to the robot reconcile.
type registryHostKey struct{}

func withRegistryHost(ctx context.Context, apiURL string) context.Context {
	host := apiURL
	if u, err := url.Parse(apiURL); err == nil && u.Host != "" {
		host = u.Host
	}
	return context.WithValue(ctx, registryHostKey{}, host)
}

func registryHostFrom(ctx context.Context) string {
	host, _ := ctx.Value(registryHostKey{}).(string)
	return host
}

// robotNotReady is a robot outcome that leaves RobotReady (and Ready) False
// without being a retryable error: a missing grant, or a conflict.
type robotNotReady struct {
	reason  string
	message string
	// dependency is true for a missing grant: the reconcile waits on the
	// ReferenceGrant watch with requeueDependency as the backstop.
	dependency bool
}

func (e *robotNotReady) Error() string { return e.message }

// robotError wraps a retryable failure of the robot reconcile.
type robotError struct{ err error }

func (e *robotError) Error() string { return e.err.Error() }
func (e *robotError) Unwrap() error { return e.err }

func robotErrorf(format string, args ...any) error {
	return &robotError{err: fmt.Errorf(format, args...)}
}

func isRobotOutcome(err error) bool {
	var nr *robotNotReady
	var re *robotError
	return errors.As(err, &nr) || errors.As(err, &re)
}

// notGrantedError is the robotNotReady outcome of a missing grant.
func notGrantedError(org *quayv1alpha1.Organization, ref quayv1alpha1.RobotSecretReference) *robotNotReady {
	return &robotNotReady{
		reason:     quayv1alpha1.ReasonRobotSecretNotGranted,
		dependency: true,
		message: fmt.Sprintf("writing robot Secret %s/%s is not authorized: it needs a security.holos.run ReferenceGrant in namespace %s with from {group: %s, kind: Organization, namespace: %s} and to {group: \"\", kind: Secret, name: %s}",
			ref.Namespace, ref.Name, ref.Namespace, quayv1alpha1.GroupVersion.Group, org.Namespace, ref.Name),
	}
}

// withdrawRobotSecrets is the Kubernetes-only half of the robot reconcile. It
// runs at the top of every reconcile, before the Quay credential is resolved
// or Quay is called, so a withdrawn credential never waits on Quay: it
// deletes the Secret this Organization owns at status.robot.secretRef when
// spec.robot is gone or names another Secret, and the Secret at
// spec.robot.secretRef when no ReferenceGrant allows it. A withdrawn Secret
// that carried a token marks status.robot.tokenRevocationPending, which the
// Quay half honors by regenerating the token. It reports whether status
// changed, for the caller to persist.
func (r *OrganizationReconciler) withdrawRobotSecrets(ctx context.Context, org *quayv1alpha1.Organization) (bool, error) {
	changed := false
	desired := org.Spec.Robot
	markRevoke := func(st *quayv1alpha1.RobotStatus) {
		if !st.TokenRevocationPending || st.Delivered {
			st.Delivered = false
			st.TokenRevocationPending = true
			changed = true
		}
	}

	if prev := org.Status.Robot; prev != nil && (desired == nil || prev.SecretRef != desired.SecretRef) {
		deleted, err := r.deleteRobotSecret(ctx, org, prev.SecretRef)
		if err != nil {
			return changed, err
		}
		if deleted || prev.Delivered {
			markRevoke(prev)
		}
	}
	if desired == nil {
		return changed, nil
	}

	ref := desired.SecretRef
	allowed, err := r.robotSecretGranted(ctx, org, ref)
	if err != nil {
		return changed, err
	}
	if allowed {
		return changed, nil
	}
	deleted, err := r.deleteRobotSecret(ctx, org, ref)
	if err != nil {
		return changed, err
	}
	prev := org.Status.Robot
	if deleted || (prev != nil && prev.SecretRef == ref && prev.Delivered) {
		if prev == nil {
			// The record was lost; the Secret was ours, so its robot is the
			// one spec.robot names.
			prev = &quayv1alpha1.RobotStatus{Name: robotUsername(org.Spec.Name, desired.Name), SecretRef: ref}
			org.Status.Robot = prev
		}
		markRevoke(prev)
	}
	nr := notGrantedError(org, ref)
	if setCondition(&org.Status.Conditions, quayv1alpha1.ConditionRobotReady, string(metav1.ConditionFalse), nr.reason, nr.message, org.Generation) {
		changed = true
	}
	return changed, nil
}

// reconcileRobot is the Quay half of the robot reconcile, run once the org
// and its teams are in hand. It deletes a robot an earlier spec named,
// regenerates the token of a robot whose Secret was withdrawn, records
// status.robot (persisting it before any Quay robot or Secret is created),
// checks the ReferenceGrant and the target Secret's ownership, ensures the
// robot, grants its role on every repository and in a default permission, and
// writes its credential to the Secret. It returns the Quay mutations it made;
// a *robotNotReady error is a non-Ready outcome and a *robotError is a
// retryable failure.
func (r *OrganizationReconciler) reconcileRobot(ctx context.Context, qc OrgClient, org *quayv1alpha1.Organization) (quayMutation, error) {
	mutation := quayMutation{}
	desired := org.Spec.Robot
	recorded := org.Status.Robot.DeepCopy()

	var username string
	var ref quayv1alpha1.RobotSecretReference
	if desired != nil {
		username = robotUsername(org.Spec.Name, desired.Name)
		ref = desired.SecretRef
	}

	// A Secret an earlier spec named was withdrawn by withdrawRobotSecrets;
	// deleting it again here is idempotent and covers a Secret that reappeared.
	prev := org.Status.Robot
	if prev != nil && (desired == nil || prev.SecretRef != ref) {
		deleted, err := r.deleteRobotSecret(ctx, org, prev.SecretRef)
		if err != nil {
			return mutation, &robotError{err: err}
		}
		if deleted {
			prev.TokenRevocationPending = true
		}
	}
	if prev != nil && (desired == nil || prev.Name != username) {
		if specRobotsHas(org, prev.Name) {
			// Handed over to spec.robots, which manages the robot from here;
			// a token whose Secret was withdrawn is still regenerated.
			if prev.TokenRevocationPending {
				m, err := r.revokeRobotToken(ctx, qc, org, prev.Name)
				mutation = mutation.or(m)
				if err != nil {
					return mutation, &robotError{err: err}
				}
				prev.TokenRevocationPending = false
			}
		} else {
			// Deleting the robot revokes its token too.
			m, err := r.deleteRobot(ctx, qc, org, prev.Name)
			mutation = mutation.or(m)
			if err != nil {
				return mutation, &robotError{err: err}
			}
		}
		prev = nil
	} else if prev != nil && prev.TokenRevocationPending {
		m, err := r.revokeRobotToken(ctx, qc, org, prev.Name)
		mutation = mutation.or(m)
		if err != nil {
			return mutation, &robotError{err: err}
		}
		prev.TokenRevocationPending = false
		prev.Delivered = false
	}
	if desired == nil {
		org.Status.Robot = nil
		meta.RemoveStatusCondition(&org.Status.Conditions, quayv1alpha1.ConditionRobotReady)
		return mutation, nil
	}

	next := &quayv1alpha1.RobotStatus{Name: username, SecretRef: ref}
	if prev != nil && prev.SecretRef == ref {
		next.Delivered = prev.Delivered
	}
	org.Status.Robot = next
	// Persist the record before creating anything it names, so a later
	// change to spec.robot finds the robot and Secret to clean up even when
	// this reconcile's final status write is lost.
	if !equality.Semantic.DeepEqual(recorded, org.Status.Robot) {
		if err := r.persistStatus(ctx, org); err != nil {
			return mutation, &robotError{err: fmt.Errorf("recording status.robot: %w", err)}
		}
	}

	// The grant authorizes the write. Without it nothing is delivered; a
	// Secret delivered earlier is withdrawn and its token regenerated.
	allowed, err := r.robotSecretGranted(ctx, org, ref)
	if err != nil {
		return mutation, &robotError{err: err}
	}
	if !allowed {
		deleted, err := r.deleteRobotSecret(ctx, org, ref)
		if err != nil {
			return mutation, &robotError{err: err}
		}
		if deleted || next.Delivered {
			m, err := r.revokeRobotToken(ctx, qc, org, username)
			mutation = mutation.or(m)
			if err != nil {
				next.Delivered = false
				next.TokenRevocationPending = true
				return mutation, &robotError{err: err}
			}
			next.Delivered = false
		}
		return mutation, notGrantedError(org, ref)
	}

	// Refuse a Secret this Organization did not write before making a
	// credential it could not deliver.
	existing, err := r.getRobotSecret(ctx, ref)
	if ctrlshared.IsSecretNamespaceError(err) {
		return mutation, secretNamespaceError(ref, err)
	}
	if err != nil {
		return mutation, &robotError{err: err}
	}
	if existing != nil && !robotSecretOwned(existing, org) {
		return mutation, &robotNotReady{
			reason:  quayv1alpha1.ReasonRobotSecretConflict,
			message: fmt.Sprintf("Secret %s/%s exists and was not written for this Organization (annotation %s does not name it); refusing to overwrite it", ref.Namespace, ref.Name, robotOwnerAnnotation),
		}
	}

	robot, m, err := r.ensureRobot(ctx, qc, org, desired.Name)
	mutation = mutation.or(m)
	if err != nil {
		return mutation, err
	}

	m, err = r.ensureRobotRepositoryGrants(ctx, qc, org, username, string(desired.Role))
	mutation = mutation.or(m)
	if err != nil {
		return mutation, &robotError{err: err}
	}

	m, err = r.ensureRobotPrototype(ctx, qc, org, username, string(desired.Role))
	mutation = mutation.or(m)
	if err != nil {
		return mutation, &robotError{err: err}
	}

	if err := r.writeRobotSecret(ctx, org, ref, existing, username, robot.Token); err != nil {
		var nr *robotNotReady
		if errors.As(err, &nr) {
			return mutation, err
		}
		return mutation, &robotError{err: err}
	}
	next.Delivered = true
	return mutation, nil
}

// revokeRobotToken regenerates the token of the robot username when it
// carries this Organization's marker, so a copy of a withdrawn Secret stops
// working. An absent robot has no token to revoke.
func (r *OrganizationReconciler) revokeRobotToken(ctx context.Context, qc OrgClient, org *quayv1alpha1.Organization, username string) (quayMutation, error) {
	shortname := robotShortname(username)
	robot, err := qc.GetOrganizationRobot(ctx, org.Spec.Name, shortname)
	recordQuayAPI(opGetOrganizationRobot, ignoreNotFound(err))
	if quay.IsNotFound(err) {
		return quayMutation{}, nil
	}
	if err != nil {
		return quayMutation{}, fmt.Errorf("reading Quay robot %q: %w", username, err)
	}
	if robot.Description != robotMarker(org) {
		return quayMutation{}, nil
	}
	_, err = qc.RegenerateOrganizationRobotToken(ctx, org.Spec.Name, shortname)
	recordQuayAPI(opRegenerateRobotToken, ignoreNotFound(err))
	if err != nil && !quay.IsNotFound(err) {
		return quayMutation{}, fmt.Errorf("regenerating the token of Quay robot %q after its Secret was withdrawn: %w", username, err)
	}
	log.FromContext(ctx).Info("regenerated robot token after its Secret was withdrawn", "robot", username)
	return quayMutation{Mutated: true}, nil
}

// persistStatus writes status without stamping observedGeneration, for a
// record that must be durable before the reconcile finishes.
func (r *OrganizationReconciler) persistStatus(ctx context.Context, org *quayv1alpha1.Organization) error {
	base := org.DeepCopy()
	org.Status.ManagedTeams = normalizeManagedTeams(org.Status.ManagedTeams)
	return ctrlshared.PatchStatusFrom(ctx, r.APIReader, r.Client, base, org, "Organization")
}

// markRobotUnknown sets a True RobotReady to Unknown on a reconcile that
// failed before the robot was checked, so it does not report a stale True.
// It reports whether the condition changed.
func markRobotUnknown(org *quayv1alpha1.Organization) bool {
	changed := false
	if org.Spec.Robot != nil {
		changed = markConditionUnknown(org, quayv1alpha1.ConditionRobotReady, "the robot was not checked because the organization did not reconcile")
	}
	if len(org.Spec.Robots) > 0 {
		changed = markConditionUnknown(org, quayv1alpha1.ConditionRobotsReady, "the robots were not checked because the organization did not reconcile") || changed
	}
	return changed
}

func markConditionUnknown(org *quayv1alpha1.Organization, conditionType, message string) bool {
	c := meta.FindStatusCondition(org.Status.Conditions, conditionType)
	if c == nil || c.Status != metav1.ConditionTrue {
		return false
	}
	return setCondition(&org.Status.Conditions, conditionType, string(metav1.ConditionUnknown), quayv1alpha1.ReasonOrganizationNotReady, message, org.Generation)
}

// secretNamespaceError is the robotNotReady outcome of a Secret in a namespace
// the controller is not allowed to use, because --secret-namespaces does not
// list it. It reuses the not-granted reason: the Secret cannot be written until
// access to its namespace is granted, here by the operator of the controller.
func secretNamespaceError(ref quayv1alpha1.RobotSecretReference, err error) *robotNotReady {
	return &robotNotReady{
		reason:     quayv1alpha1.ReasonRobotSecretNotGranted,
		dependency: true,
		message:    fmt.Sprintf("writing robot Secret %s/%s is not allowed: %v", ref.Namespace, ref.Name, err),
	}
}

// robotSecretGranted reports whether a ReferenceGrant in the Secret's
// namespace lets this Organization write the Secret. The grant's to entry must
// name the Secret: an entry without a name would authorize every Secret in the
// namespace, and does not count for a credential write.
func (r *OrganizationReconciler) robotSecretGranted(ctx context.Context, org *quayv1alpha1.Organization, ref quayv1alpha1.RobotSecretReference) (bool, error) {
	allowed, err := referencegrant.Allowed(ctx, r.Client,
		referencegrant.FromRef{
			Group:     quayv1alpha1.GroupVersion.Group,
			Kind:      "Organization",
			Namespace: org.Namespace,
		},
		referencegrant.ToRef{
			Group:       corev1.GroupName,
			Kind:        "Secret",
			Namespace:   ref.Namespace,
			Name:        ref.Name,
			RequireName: true,
		},
	)
	if err != nil {
		return false, fmt.Errorf("checking ReferenceGrant for robot Secret %s/%s: %w", ref.Namespace, ref.Name, err)
	}
	return allowed, nil
}

// getRobotSecret reads the target Secret through the non-caching reader, so
// the controller keeps no cache of Secret data. It returns nil when absent.
func (r *OrganizationReconciler) getRobotSecret(ctx context.Context, ref quayv1alpha1.RobotSecretReference) (*corev1.Secret, error) {
	secret := &corev1.Secret{}
	err := r.APIReader.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, secret)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading robot Secret %s/%s: %w", ref.Namespace, ref.Name, err)
	}
	return secret, nil
}

func robotSecretOwned(secret *corev1.Secret, org *quayv1alpha1.Organization) bool {
	return secret.Annotations[robotOwnerAnnotation] == robotOwnerValue(org)
}

// deleteRobotSecret deletes the Secret at ref when, and only when, it carries
// this Organization's ownership annotation. The delete is conditioned on the
// UID and resourceVersion read, so a Secret replaced in between is left
// alone. It reports whether it deleted a Secret.
func (r *OrganizationReconciler) deleteRobotSecret(ctx context.Context, org *quayv1alpha1.Organization, ref quayv1alpha1.RobotSecretReference) (bool, error) {
	secret, err := r.getRobotSecret(ctx, ref)
	if ctrlshared.IsSecretNamespaceError(err) {
		// The controller may not use Secrets in this namespace, so it cannot
		// delete one there.
		return false, nil
	}
	if err != nil || secret == nil {
		return false, err
	}
	if !robotSecretOwned(secret, org) {
		return false, nil
	}
	uid, rv := secret.UID, secret.ResourceVersion
	err = r.Delete(ctx, secret, client.Preconditions{UID: &uid, ResourceVersion: &rv})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("deleting robot Secret %s/%s: %w", ref.Namespace, ref.Name, err)
	}
	log.FromContext(ctx).Info("deleted robot Secret", "secret", ref.Namespace+"/"+ref.Name)
	return true, nil
}

// ensureRobot returns the robot with its token, creating it with this
// Organization's marker when absent. A robot of that name without the marker
// is a conflict.
func (r *OrganizationReconciler) ensureRobot(ctx context.Context, qc OrgClient, org *quayv1alpha1.Organization, shortname string) (*quay.OrganizationRobot, quayMutation, error) {
	mutation := quayMutation{}
	robot, err := qc.GetOrganizationRobot(ctx, org.Spec.Name, shortname)
	recordQuayAPI(opGetOrganizationRobot, ignoreNotFound(err))
	switch {
	case quay.IsNotFound(err):
		createErr := qc.CreateOrganizationRobot(ctx, org.Spec.Name, shortname, robotMarker(org))
		recordQuayAPI(opCreateOrganizationRobot, ignoreConflict(createErr))
		if createErr != nil && !quay.IsConflict(createErr) {
			return nil, mutation, robotErrorf("creating Quay robot %q: %w", robotUsername(org.Spec.Name, shortname), createErr)
		}
		if createErr == nil {
			mutation = quayMutation{Mutated: true, HealedDrift: organizationReady(org)}
		}
		robot, err = qc.GetOrganizationRobot(ctx, org.Spec.Name, shortname)
		recordQuayAPI(opGetOrganizationRobot, err)
		if err != nil {
			return nil, mutation, robotErrorf("reading Quay robot %q: %w", robotUsername(org.Spec.Name, shortname), err)
		}
	case err != nil:
		return nil, mutation, robotErrorf("reading Quay robot %q: %w", robotUsername(org.Spec.Name, shortname), err)
	}
	if robot.Description != robotMarker(org) {
		return nil, mutation, &robotNotReady{
			reason:  quayv1alpha1.ReasonRobotConflict,
			message: fmt.Sprintf("Quay robot %q exists and was not created for this Organization; refusing to claim it", robotUsername(org.Spec.Name, shortname)),
		}
	}
	if robot.Token == "" {
		return nil, mutation, robotErrorf("Quay returned no token for robot %q", robotUsername(org.Spec.Name, shortname))
	}
	return robot, mutation, nil
}

// ensureRobotRepositoryGrants grants role to the robot on every repository in
// the organization, setting it only where the robot's current role differs.
func (r *OrganizationReconciler) ensureRobotRepositoryGrants(ctx context.Context, qc OrgClient, org *quayv1alpha1.Organization, username, role string) (quayMutation, error) {
	mutation := quayMutation{}
	canMarkDrift := organizationReady(org)
	repos, err := qc.ListRepositories(ctx, org.Spec.Name)
	recordQuayAPI(opListRepositories, err)
	if err != nil {
		return mutation, fmt.Errorf("listing repositories in Quay organization %q: %w", org.Spec.Name, err)
	}
	for _, repo := range repos {
		perms, err := qc.ListRepositoryUserPermissions(ctx, org.Spec.Name, repo.Name)
		recordQuayAPI(opListRepositoryPermissions, ignoreNotFound(err))
		if quay.IsNotFound(err) {
			// Deleted since the list; nothing to grant.
			continue
		}
		if err != nil {
			return mutation, fmt.Errorf("reading permissions on Quay repository %s/%s: %w", org.Spec.Name, repo.Name, err)
		}
		if p, ok := perms[username]; ok && p.Role == role {
			continue
		}
		err = qc.SetRepositoryUserPermission(ctx, org.Spec.Name, repo.Name, username, role)
		recordQuayAPI(opSetRepositoryPermission, err)
		if err != nil {
			return mutation, fmt.Errorf("granting %s on Quay repository %s/%s to robot %q: %w", role, org.Spec.Name, repo.Name, username, err)
		}
		mutation = mutation.or(quayMutation{Mutated: true, HealedDrift: canMarkDrift})
	}
	return mutation, nil
}

// robotPrototypes returns the organization prototypes delegating to the robot
// for every new repository (no activating user).
func robotPrototypes(protos []quay.Prototype, username string) []quay.Prototype {
	var out []quay.Prototype
	for _, p := range protos {
		if p.Delegate.Kind == quay.PrototypeDelegateUser && p.Delegate.Name == username && p.ActivatingUser == nil {
			out = append(out, p)
		}
	}
	return out
}

// ensureRobotPrototype keeps exactly one default permission delegating role
// to the robot, so repositories created later carry the grant too.
func (r *OrganizationReconciler) ensureRobotPrototype(ctx context.Context, qc OrgClient, org *quayv1alpha1.Organization, username, role string) (quayMutation, error) {
	mutation := quayMutation{}
	canMarkDrift := organizationReady(org)
	protos, err := qc.ListPrototypes(ctx, org.Spec.Name)
	recordQuayAPI(opListPrototypes, err)
	if err != nil {
		return mutation, fmt.Errorf("listing default permissions in Quay organization %q: %w", org.Spec.Name, err)
	}
	mine := robotPrototypes(protos, username)
	if len(mine) == 0 {
		_, err := qc.CreateUserPrototype(ctx, org.Spec.Name, role, username)
		recordQuayAPI(opCreatePrototype, err)
		if err != nil {
			return mutation, fmt.Errorf("creating default permission for robot %q in Quay organization %q: %w", username, org.Spec.Name, err)
		}
		return quayMutation{Mutated: true, HealedDrift: canMarkDrift}, nil
	}
	if mine[0].Role != role {
		err := qc.UpdatePrototype(ctx, org.Spec.Name, mine[0].ID, role)
		recordQuayAPI(opUpdatePrototype, err)
		if err != nil {
			return mutation, fmt.Errorf("updating default permission for robot %q in Quay organization %q: %w", username, org.Spec.Name, err)
		}
		mutation = quayMutation{Mutated: true, HealedDrift: canMarkDrift}
	}
	for _, extra := range mine[1:] {
		err := qc.DeletePrototypeIfExists(ctx, org.Spec.Name, extra.ID)
		recordQuayAPI(opDeletePrototype, err)
		if err != nil {
			return mutation, fmt.Errorf("deleting duplicate default permission for robot %q in Quay organization %q: %w", username, org.Spec.Name, err)
		}
		mutation = mutation.or(quayMutation{Mutated: true, HealedDrift: canMarkDrift})
	}
	return mutation, nil
}

// deleteRobot deletes the robot username, and its default permissions, when
// it carries this Organization's marker. An absent robot or organization is
// success, including Quay 3.17's 400 "Organization does not exist" for a robot
// under a missing organization; a robot without the marker is left alone.
func (r *OrganizationReconciler) deleteRobot(ctx context.Context, qc OrgClient, org *quayv1alpha1.Organization, username string) (quayMutation, error) {
	shortname := robotShortname(username)
	robot, err := qc.GetOrganizationRobot(ctx, org.Spec.Name, shortname)
	recordQuayAPI(opGetOrganizationRobot, ignoreGoneOnDelete(err))
	if goneOnDelete(err) {
		return quayMutation{}, nil
	}
	if err != nil {
		return quayMutation{}, fmt.Errorf("reading Quay robot %q: %w", username, err)
	}
	if robot.Description != robotMarker(org) {
		return quayMutation{}, nil
	}
	mutation := quayMutation{}
	protos, err := qc.ListPrototypes(ctx, org.Spec.Name)
	recordQuayAPI(opListPrototypes, ignoreGoneOnDelete(err))
	if err != nil && !goneOnDelete(err) {
		return mutation, fmt.Errorf("listing default permissions in Quay organization %q: %w", org.Spec.Name, err)
	}
	for _, p := range robotPrototypes(protos, username) {
		delErr := qc.DeletePrototypeIfExists(ctx, org.Spec.Name, p.ID)
		recordQuayAPI(opDeletePrototype, delErr)
		if delErr != nil {
			return mutation, fmt.Errorf("deleting default permission for robot %q: %w", username, delErr)
		}
		mutation.Mutated = true
	}
	delErr := qc.DeleteOrganizationRobotIfExists(ctx, org.Spec.Name, shortname)
	recordQuayAPI(opDeleteOrganizationRobot, delErr)
	if delErr != nil {
		return mutation, fmt.Errorf("deleting Quay robot %q: %w", username, delErr)
	}
	mutation.Mutated = true
	return mutation, nil
}

// dockerConfigJSON is the kubernetes.io/dockerconfigjson payload.
type dockerConfigJSON struct {
	Auths map[string]dockerConfigEntry `json:"auths"`
}

type dockerConfigEntry struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Auth     string `json:"auth"`
}

// robotSecretData builds the robot Secret's data for registry, username and
// token.
func robotSecretData(registry, username, token string) (map[string][]byte, error) {
	cfg := dockerConfigJSON{Auths: map[string]dockerConfigEntry{
		registry: {
			Username: username,
			Password: token,
			Auth:     base64.StdEncoding.EncodeToString([]byte(username + ":" + token)),
		},
	}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("encoding Docker config: %w", err)
	}
	return map[string][]byte{
		corev1.DockerConfigJsonKey: raw,
		robotSecretKeyRegistry:     []byte(registry),
		robotSecretKeyUsername:     []byte(username),
		robotSecretKeyToken:        []byte(token),
	}, nil
}

func secretDataEqual(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || !bytes.Equal(v, w) {
			return false
		}
	}
	return true
}

// writeRobotSecret creates the spec.robot Secret, or updates the one this
// Organization owns when its content differs: a robot created again, or a
// regenerated token, rewrites it. existing is the Secret as read before the
// Quay work.
func (r *OrganizationReconciler) writeRobotSecret(ctx context.Context, org *quayv1alpha1.Organization, ref quayv1alpha1.RobotSecretReference, existing *corev1.Secret, username, token string) error {
	registry := registryHostFrom(ctx)
	if registry == "" {
		return fmt.Errorf("no registry host for robot Secret %s/%s", ref.Namespace, ref.Name)
	}
	data, err := robotSecretData(registry, username, token)
	if err != nil {
		return err
	}
	return r.writeOwnedSecret(ctx, org, ref, existing, ownedSecret{
		Type:        corev1.SecretTypeDockerConfigJson,
		Labels:      map[string]string{robotSecretLabel: "true"},
		Annotations: map[string]string{robotOwnerAnnotation: robotOwnerValue(org)},
		Data:        data,
	}, username)
}

// ownedSecret is the content the controller writes to a robot Secret.
type ownedSecret struct {
	Type        corev1.SecretType
	Labels      map[string]string
	Annotations map[string]string
	Data        map[string][]byte
	// OwnedLabels are labels the controller manages on the Secret: one that
	// is not in Labels is removed, so a Secret whose form changed does not
	// keep the label its old reader selects it by.
	OwnedLabels []string
}

// staleLabels reports whether labels hold an owned label desired lacks.
func (d ownedSecret) staleLabels(labels map[string]string) bool {
	for _, k := range d.OwnedLabels {
		if _, want := d.Labels[k]; !want {
			if _, ok := labels[k]; ok {
				return true
			}
		}
	}
	return false
}

// writeOwnedSecret creates the Secret at ref with the desired content, or
// updates the one this Organization owns when its data, labels or annotations
// differ. An update is conditioned on existing's resourceVersion, so a Secret
// changed in between fails the write and the next reconcile re-checks
// ownership. A Secret of another type is deleted, since a Secret's type is
// immutable, and created afresh on the next reconcile.
func (r *OrganizationReconciler) writeOwnedSecret(ctx context.Context, org *quayv1alpha1.Organization, ref quayv1alpha1.RobotSecretReference, existing *corev1.Secret, desired ownedSecret, username string) error {
	if existing == nil {
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   ref.Namespace,
				Name:        ref.Name,
				Labels:      desired.Labels,
				Annotations: desired.Annotations,
			},
			Type: desired.Type,
			Data: desired.Data,
		}
		if err := r.Create(ctx, secret); err != nil {
			if apierrors.IsAlreadyExists(err) {
				return fmt.Errorf("robot Secret %s/%s appeared while it was being created; retrying", ref.Namespace, ref.Name)
			}
			return fmt.Errorf("creating robot Secret %s/%s: %w", ref.Namespace, ref.Name, err)
		}
		log.FromContext(ctx).Info("created robot Secret", "secret", ref.Namespace+"/"+ref.Name, "robot", username)
		return nil
	}
	if !robotSecretOwned(existing, org) {
		return &robotNotReady{
			reason:  quayv1alpha1.ReasonRobotSecretConflict,
			message: fmt.Sprintf("Secret %s/%s exists and was not written for this Organization; refusing to overwrite it", ref.Namespace, ref.Name),
		}
	}
	if existing.Type != desired.Type {
		// A Secret's type is immutable: replace it, conditioned on the object
		// read, then let the next reconcile create it afresh.
		uid, rv := existing.UID, existing.ResourceVersion
		if err := r.Delete(ctx, existing, client.Preconditions{UID: &uid, ResourceVersion: &rv}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("replacing robot Secret %s/%s of type %s: %w", ref.Namespace, ref.Name, existing.Type, err)
		}
		return fmt.Errorf("robot Secret %s/%s had type %s; deleted it to recreate it as %s", ref.Namespace, ref.Name, existing.Type, desired.Type)
	}
	if secretDataEqual(existing.Data, desired.Data) && mapHas(existing.Labels, desired.Labels) && !desired.staleLabels(existing.Labels) && mapHas(existing.Annotations, desired.Annotations) {
		return nil
	}
	updated := existing.DeepCopy()
	updated.Data = desired.Data
	updated.StringData = nil
	if updated.Labels == nil {
		updated.Labels = map[string]string{}
	}
	for _, k := range desired.OwnedLabels {
		delete(updated.Labels, k)
	}
	for k, v := range desired.Labels {
		updated.Labels[k] = v
	}
	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	for k, v := range desired.Annotations {
		updated.Annotations[k] = v
	}
	if err := r.Update(ctx, updated); err != nil {
		return fmt.Errorf("updating robot Secret %s/%s: %w", ref.Namespace, ref.Name, err)
	}
	log.FromContext(ctx).Info("updated robot Secret", "secret", ref.Namespace+"/"+ref.Name, "robot", username)
	return nil
}

// mapHas reports whether every key of want is in have with the same value.
func mapHas(have, want map[string]string) bool {
	for k, v := range want {
		if w, ok := have[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// cleanupRobotSecretsOnDelete runs first in the finalizer, before any Quay
// call: it deletes the robot Secrets this Organization owns, recorded in status
// and named in spec, so a credential never outlives its Organization even while
// Quay is unreachable.
func (r *OrganizationReconciler) cleanupRobotSecretsOnDelete(ctx context.Context, org *quayv1alpha1.Organization) error {
	for _, ref := range robotSecretRefs(org) {
		if _, err := r.deleteRobotSecret(ctx, org, ref); err != nil {
			return err
		}
	}
	return nil
}

// cleanupRobotsOnDelete runs in the finalizer once the Quay client is built:
// it deletes the robots, and their default permissions, that carry this
// Organization's marker, whatever the deletion policy, since a push credential
// must not outlive the resource that declared it.
func (r *OrganizationReconciler) cleanupRobotsOnDelete(ctx context.Context, qc OrgClient, org *quayv1alpha1.Organization) error {
	for _, username := range robotUsernames(org) {
		if _, err := r.deleteRobot(ctx, qc, org, username); err != nil {
			return err
		}
	}
	return nil
}

func robotSecretRefs(org *quayv1alpha1.Organization) []quayv1alpha1.RobotSecretReference {
	var refs []quayv1alpha1.RobotSecretReference
	if org.Status.Robot != nil {
		refs = append(refs, org.Status.Robot.SecretRef)
	}
	if org.Spec.Robot != nil && (len(refs) == 0 || refs[0] != org.Spec.Robot.SecretRef) {
		refs = append(refs, org.Spec.Robot.SecretRef)
	}
	return append(refs, robotsSecretRefs(org)...)
}

func robotUsernames(org *quayv1alpha1.Organization) []string {
	var names []string
	if org.Status.Robot != nil {
		names = append(names, org.Status.Robot.Name)
	}
	if org.Spec.Robot != nil {
		name := robotUsername(org.Spec.Name, org.Spec.Robot.Name)
		if len(names) == 0 || names[0] != name {
			names = append(names, name)
		}
	}
	return append(names, robotsUsernames(org)...)
}

// organizationsForRobotSecret maps a Secret event to the Organizations whose
// spec.robot or status.robot names that Secret, and to the Organization its
// ownership annotation names, so a deleted or changed robot Secret is
// re-checked promptly.
func (r *OrganizationReconciler) organizationsForRobotSecret(ctx context.Context, obj client.Object) []ctrlreconcile.Request {
	return r.organizationsForRobotTarget(ctx, obj.GetNamespace(), obj.GetName(), obj.GetAnnotations()[robotOwnerAnnotation])
}

// organizationsForReferenceGrant maps a ReferenceGrant event to the
// Organizations whose robot Secret lives in the grant's namespace, so a grant
// added or withdrawn takes effect promptly.
func (r *OrganizationReconciler) organizationsForReferenceGrant(ctx context.Context, obj client.Object) []ctrlreconcile.Request {
	if _, ok := obj.(*securityv1alpha1.ReferenceGrant); !ok {
		return nil
	}
	return r.organizationsForRobotTarget(ctx, obj.GetNamespace(), "", "")
}

// organizationsForRobotTarget lists the Organizations whose robot Secret is in
// namespace (and, when name is set, has that name), plus the Organization
// named by an ownership annotation value.
func (r *OrganizationReconciler) organizationsForRobotTarget(ctx context.Context, namespace, name, owner string) []ctrlreconcile.Request {
	seen := map[types.NamespacedName]bool{}
	var requests []ctrlreconcile.Request
	add := func(key types.NamespacedName) {
		if !seen[key] {
			seen[key] = true
			requests = append(requests, ctrlreconcile.Request{NamespacedName: key})
		}
	}
	// An ownership annotation counts only when its UID is the named
	// Organization's: anyone who can write a Secret can write the annotation,
	// and must not be able to drive reconciles of an Organization that did not
	// write that Secret.
	if parts := strings.Split(owner, "/"); len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != "" {
		key := types.NamespacedName{Namespace: parts[0], Name: parts[1]}
		named := &quayv1alpha1.Organization{}
		if err := r.Get(ctx, key, named); err == nil && string(named.UID) == parts[2] {
			add(key)
		}
	}
	var orgs quayv1alpha1.OrganizationList
	if err := r.List(ctx, &orgs); err != nil {
		log.FromContext(ctx).Error(err, "listing Organizations to map a robot Secret or ReferenceGrant change")
		return requests
	}
	for i := range orgs.Items {
		org := &orgs.Items[i]
		for _, ref := range robotSecretRefs(org) {
			if ref.Namespace == namespace && (name == "" || ref.Name == name) {
				add(client.ObjectKeyFromObject(org))
			}
		}
	}
	return requests
}
