package keycloak

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	ctrlreconcile "sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	keycloakv1alpha1 "go.holos.run/controller/api/keycloak/v1alpha1"
	ctrlshared "go.holos.run/controller/internal/controller/shared"
	"go.holos.run/controller/internal/keycloak"
	"go.holos.run/controller/internal/referencegrant"
)

// userFinalizer guards Keycloak-side cleanup of a User: while present,
// deleting the CR runs the finalizer (which deletes the Keycloak user only when
// this CR created it, or releases an adopted user) before the CR is removed from
// the API server. Its value is the resource's qualified name.
const userFinalizer = "user.keycloak.holos.run/finalizer"

// UserClient is the seam the User reconciler drives Keycloak through. It
// is the subset of internal/keycloak.Client's user and federated-identity
// operations the reconciler needs, named as an interface so tests inject a fake
// without HTTP. The concrete *keycloak.Client satisfies it.
type UserClient interface {
	// FindUserByEmail returns the user whose email exactly matches, or nil when
	// none exists (an absent user is not an error — the reconciler pre-creates on
	// nil).
	FindUserByEmail(ctx context.Context, email string) (*keycloak.User, error)
	// CreateUser creates the user and returns its UUID. An already-existing user
	// is surfaced as an error for which keycloak.IsConflict reports true.
	CreateUser(ctx context.Context, user keycloak.User) (string, error)
	// DeleteUserIfExists deletes the user by UUID, treating an already-absent user
	// as success (the finalizer's idempotent cleanup).
	DeleteUserIfExists(ctx context.Context, userID string) error

	// CreateFederatedIdentityIfNotExists links the user to an upstream IdP account
	// so first federated login auto-links this pre-created record. A matching
	// existing link is treated as success; a link to a different upstream account
	// is surfaced as an error.
	CreateFederatedIdentityIfNotExists(ctx context.Context, userID, provider string, link keycloak.FederatedIdentity) error
	// DeleteFederatedIdentityIfExists removes the user's link to an IdP, treating
	// an already-absent link as success — the release path's cleanup of a link this
	// CR added to an adopted user.
	DeleteFederatedIdentityIfExists(ctx context.Context, userID, provider string) error
	// ListFederatedIdentities returns the user's existing federated-identity links,
	// so a prune can verify the current link's upstream subject matches the one this
	// CR created before deleting it (never deleting a link recreated out of band to a
	// different subject).
	ListFederatedIdentities(ctx context.Context, userID string) ([]keycloak.FederatedIdentity, error)

	// SetUserPassword sets the user's password, marked temporary when the user
	// must choose a new one at the next login.
	SetUserPassword(ctx context.Context, userID, password string, temporary bool) error

	// SetUserNames sets the non-empty first and last name on the user, leaving
	// every other field of the Keycloak user as it is.
	SetUserNames(ctx context.Context, userID string, names keycloak.UserNames) error

	// SetUserAttribute sets one attribute of the user, keeping its others, and
	// reports whether Keycloak stored it: a realm whose user profile neither
	// declares the attribute nor enables unmanaged attributes drops it.
	SetUserAttribute(ctx context.Context, userID, key, value string) (bool, error)
}

// UserClientFactory builds a UserClient from a resolved Keycloak credential, the
// instance URL/realm, and the CA bundle the instance spec carries. The default
// factory returns a real *keycloak.Client; tests substitute a fake.
type UserClientFactory func(cred *keycloakCredential, url, realm string, caBundle []byte) UserClient

// NewUserClient is the production UserClientFactory.
func NewUserClient(cred *keycloakCredential, url, realm string, caBundle []byte) UserClient {
	return newClient(cred, url, realm, caBundle)
}

// Compile-time assertion that the real Keycloak client satisfies the seam.
var _ UserClient = (*keycloak.Client)(nil)

// UserReconciler reconciles a keycloak.holos.run User against the realm
// of its referenced Instance: it pre-provisions the user by email (only
// when absent), configures the IdP federated-identity link, and on delete runs a
// finalizer that deletes only a user it created (releasing an adopted one).
// Status follows the Gateway-API convention and meaningful transitions emit
// Events.
type UserReconciler struct {
	// Client is the manager's cached client for the User CR and status,
	// and for resolving the referenced Instance.
	client.Client
	// APIReader is the manager's non-caching reader, used to Get the credential
	// Secret without a cluster-wide Secret cache.
	APIReader client.Reader
	// Recorder emits Kubernetes Events for created/adopted/failed/deleted
	// transitions.
	Recorder record.EventRecorder
	// Namespace is the controller's own namespace, where credential Secrets are
	// resolved. Defaults to DefaultControllerNamespace via controllerNamespace().
	Namespace string
	// SecretScope limits the password-Secret watch to the namespaces the
	// controller may use Secrets in. Nil watches every namespace.
	SecretScope *ctrlshared.SecretScope
	// NewClient builds the Keycloak client from a resolved credential. Defaults to
	// NewUserClient; tests override it with a fake factory.
	NewClient UserClientFactory

	// markerDropped holds each realm (realmKey) seen to drop the OwnerUIDAttr
	// marker the reconciler wrote on a user, so no user of that realm gets the
	// marker's read-modify-write again while this process runs.
	markerDropped sync.Map
}

// Reconcile drives a User toward its desired state: fetch CR → ensure
// finalizer → on delete run Keycloak cleanup then remove finalizer → else
// resolve instance (+ReferenceGrant) → resolve the password Secret
// (+ReferenceGrant) → resolve credential → find/create the user (claim model) →
// ensure the IdP link → set the password when its Secret changed → mark Ready.
func (r *UserReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, retErr error) {
	logger := log.FromContext(ctx)
	defer func() { recordReconcile(kindUser, retErr) }()

	// Read the resource from the API server, not the cache: a cached copy can
	// lag the status the previous reconcile wrote, and a status computed from it
	// would overwrite that write, losing status.created.
	user := &keycloakv1alpha1.User{}
	if err := r.APIReader.Get(ctx, req.NamespacedName, user); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !user.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, logger, user)
	}

	if controllerutil.AddFinalizer(user, userFinalizer) {
		if err := r.Update(ctx, user); err != nil {
			return ctrl.Result{}, fmt.Errorf("adding finalizer: %w", err)
		}
		return ctrl.Result{RequeueAfter: requeueImmediately}, nil
	}

	return r.reconcileNormal(ctx, logger, user)
}

// reconcileNormal resolves the instance and credential, then finds-or-creates
// the Keycloak user (claim model) and reconciles its IdP link.
func (r *UserReconciler) reconcileNormal(ctx context.Context, logger logr.Logger, user *keycloakv1alpha1.User) (ctrl.Result, error) {
	instance, result, err := r.resolveInstance(ctx, user)
	if instance == nil || err != nil {
		return result, err
	}

	// Resolve the password Secret before touching Keycloak, so a missing grant,
	// Secret or key leaves the user unprovisioned rather than created without
	// the password it declares.
	pw, result, err := r.resolvePassword(ctx, user)
	if err != nil || (pw == nil && user.Spec.PasswordSecretRef != nil) {
		return result, err
	}

	cred, err := resolveCredential(ctx, r.APIReader, r.Namespace, instance.Spec.CredentialsSecretRef)
	if err != nil {
		return r.handleCredentialError(ctx, user, err)
	}
	if err := keycloak.ValidateCABundle(instance.Spec.CABundle); err != nil {
		return r.fail(ctx, user, err)
	}

	kc := r.NewClient(cred, instance.Spec.URL, instance.Spec.Realm, instance.Spec.CABundle)

	// Claim model: a user this CR did not create and
	// does not already own is a Conflict unless spec.adopt opts in. The user is
	// keyed by its immutable email. FindUserByEmail returns nil when absent.
	existing, findErr := kc.FindUserByEmail(ctx, user.Spec.Email)
	recordKeycloakAPI(opFindUserByEmail, findErr)
	if findErr != nil {
		return r.fail(ctx, user, fmt.Errorf("looking up Keycloak user by email %q: %w", user.Spec.Email, findErr))
	}
	if existing == nil {
		return r.reconcileCreate(ctx, logger, kc, realmKey(instance), user, pw)
	}
	return r.reconcileExisting(ctx, logger, kc, realmKey(instance), user, existing, pw)
}

// reconcileCreate provisions the user when the email lookup reported it absent.
// CreateUser tolerates a 409 (a concurrent actor created the same email in the
// race window after the lookup): on that conflict the user is re-resolved and
// re-evaluated against the claim model rather than silently seized.
//
// A 400 to a create that carries a first or last name may be Keycloak refusing
// a name. The create is then tried once more without the names: when that
// succeeds the names were the cause, the user exists and can sign in, and the
// names step reports NamesRejected for it, as it does for an existing user.
// When the second create fails too, other than by a 409, the cause is not the
// names, and the first create's error is reported for backoff.
func (r *UserReconciler) reconcileCreate(ctx context.Context, logger logr.Logger, kc UserClient, realm string, user *keycloakv1alpha1.User, pw *desiredPassword) (ctrl.Result, error) {
	desired := r.desiredUser(user)
	userID, err := kc.CreateUser(ctx, desired)
	recordKeycloakAPI(opCreateUser, ignoreConflict(err))
	var namesDropped bool
	if keycloak.IsBadRequest(err) && (desired.FirstName != "" || desired.LastName != "") {
		var apiErr *keycloak.APIError
		if errors.As(err, &apiErr) {
			logger.V(1).Info("Keycloak refused to create the user with its first and last name; creating it without them", "email", user.Spec.Email, "response", apiErr.Message)
		}
		desired.FirstName, desired.LastName = "", ""
		retryID, retryErr := kc.CreateUser(ctx, desired)
		recordKeycloakAPI(opCreateUser, ignoreConflict(retryErr))
		if retryErr == nil || keycloak.IsConflict(retryErr) {
			userID, err = retryID, retryErr
			namesDropped = retryErr == nil
		}
	}
	if keycloak.IsConflict(err) {
		// Lost the create race: the user now exists but this CR did not create it.
		// Re-resolve and re-evaluate against the claim model.
		existing, findErr := kc.FindUserByEmail(ctx, user.Spec.Email)
		recordKeycloakAPI(opFindUserByEmail, findErr)
		if findErr != nil {
			return r.fail(ctx, user, fmt.Errorf("re-resolving Keycloak user after create conflict for %q: %w", user.Spec.Email, findErr))
		}
		if existing == nil {
			return r.fail(ctx, user, fmt.Errorf("conflict creating Keycloak user %q but no such user is present", user.Spec.Email))
		}
		return r.reconcileExisting(ctx, logger, kc, realm, user, existing, pw)
	}
	if err != nil {
		return r.fail(ctx, user, fmt.Errorf("creating Keycloak user %q: %w", user.Spec.Email, err))
	}
	user.Status.Created = true
	user.Status.Adopted = false
	user.Status.UserID = userID
	// A new Keycloak user has no password yet, whatever an earlier user of this
	// email had, so the password is set again.
	user.Status.AppliedPasswordHash = ""
	// The names went in the create, unless Keycloak refused them there: then the
	// user as created has none, and the names step sets them or reports them
	// rejected.
	var created *keycloak.User
	if namesDropped {
		created = &keycloak.User{ID: userID}
	}
	return r.reconcileSideEffectsThenSucceed(ctx, logger, kc, user, userID, true, created, pw, ReasonCreated,
		fmt.Sprintf("created Keycloak user %q", user.Spec.Email))
}

// reconcileExisting handles a Keycloak user that already exists. When this CR
// already owns it (status.Created/Adopted) it verifies the user's immutable UUID
// still matches status.UserID — a mismatch means the original was deleted and a
// foreign user recreated for the same email, a Conflict rather than a silent
// seizure. Otherwise it adopts (spec.adopt) or records a terminal Conflict.
func (r *UserReconciler) reconcileExisting(ctx context.Context, logger logr.Logger, kc UserClient, realm string, user *keycloakv1alpha1.User, existing *keycloak.User, pw *desiredPassword) (ctrl.Result, error) {
	marked := keycloak.AttributeValue(existing.Attributes, keycloak.OwnerUIDAttr) == string(user.UID)
	if !user.Status.Created && !user.Status.Adopted && marked {
		// The user carries this resource's UID: this resource created it, and
		// the status write that recorded the create was lost. Claim it as
		// created.
		user.Status.Created = true
		user.Status.UserID = existing.ID
		return r.reconcileSideEffectsThenSucceed(ctx, logger, kc, user, existing.ID, false, existing, pw, ReasonCreated,
			fmt.Sprintf("reconciled Keycloak user %q, which carries this resource's %s attribute", user.Spec.Email, keycloak.OwnerUIDAttr))
	}
	if user.Status.Created || user.Status.Adopted {
		if user.Status.UserID != "" && user.Status.UserID != existing.ID {
			return r.userReplaced(ctx, logger, user, existing.ID)
		}
		if user.Status.Created && !marked {
			r.ensureOwnerMarker(ctx, kc, realm, user, existing.ID)
		}
		user.Status.UserID = existing.ID
		reason := ReasonCreated
		if user.Status.Adopted {
			reason = ReasonAdopted
		}
		return r.reconcileSideEffectsThenSucceed(ctx, logger, kc, user, existing.ID, false, existing, pw, reason,
			fmt.Sprintf("reconciled Keycloak user %q", user.Spec.Email))
	}

	if user.Spec.Adopt {
		user.Status.Created = false
		user.Status.Adopted = true
		user.Status.UserID = existing.ID
		user.Status.AppliedPasswordHash = ""
		return r.reconcileSideEffectsThenSucceed(ctx, logger, kc, user, existing.ID, false, existing, pw, ReasonAdopted,
			fmt.Sprintf("adopted existing Keycloak user %q", user.Spec.Email))
	}

	message := fmt.Sprintf("Keycloak user %q already exists and was not created by this resource; set spec.adopt to claim it", user.Spec.Email)
	return r.recordConflict(ctx, logger, user, message)
}

// ensureOwnerMarker writes the OwnerUIDAttr marker on a user this resource
// created that lacks it: a user created before the marker existed, one whose
// marker was removed out of band, or one in a realm that drops it. When
// Keycloak does not keep the marker, the realm's user profile drops unmanaged
// attributes; the reconciler then stops writing it for every user of that
// realm until the process restarts, and the record of the create rests on
// status alone. The marker records ownership, not declared state, so writing
// it is not stamped as a mutation, and a failure to write it is logged and
// counted but does not make the resource unready.
func (r *UserReconciler) ensureOwnerMarker(ctx context.Context, kc UserClient, realm string, user *keycloakv1alpha1.User, userID string) {
	if _, dropped := r.markerDropped.Load(realm); dropped {
		return
	}
	logger := log.FromContext(ctx)
	stored, err := kc.SetUserAttribute(ctx, userID, keycloak.OwnerUIDAttr, string(user.UID))
	recordKeycloakAPI(opSetUserAttribute, err)
	if err != nil {
		logger.Error(err, "marking Keycloak user as created by this resource",
			"email", user.Spec.Email, "attribute", keycloak.OwnerUIDAttr)
		return
	}
	if !stored {
		r.markerDropped.Store(realm, struct{}{})
		logger.Info("Keycloak did not keep the owner marker on the user; the realm's user profile drops unmanaged attributes, so users of this realm are not marked",
			"email", user.Spec.Email, "realm", realm, "attribute", keycloak.OwnerUIDAttr)
	}
}

// desiredUser builds the Keycloak user representation to create. The username
// defaults to the email when spec.username is empty. The first and last name
// are sent only when set in spec. EmailVerified is set true so
// the realm's first-broker-login Trust Email flow can auto-link without a
// verification step; the realm/IdP half of that flow is owned by the
// platform realm config, not this CR.
func (r *UserReconciler) desiredUser(user *keycloakv1alpha1.User) keycloak.User {
	username := user.Spec.Username
	if username == "" {
		username = user.Spec.Email
	}
	return keycloak.User{
		Username:      username,
		Email:         user.Spec.Email,
		FirstName:     user.Spec.FirstName,
		LastName:      user.Spec.LastName,
		Enabled:       true,
		EmailVerified: true,
		// The owner marker goes in the create itself, so the user never exists
		// without the record that this resource created it, where the realm
		// keeps it.
		Attributes: map[string][]string{keycloak.OwnerUIDAttr: {string(user.UID)}},
	}
}

// userReplaced records a Conflict when the user for the spec email no longer
// carries the UUID this CR created (status.UserID) — the original was deleted and
// a foreign one recreated for the same email. The replacement is never
// reconciled into or deleted; an operator must resolve the collision.
func (r *UserReconciler) userReplaced(ctx context.Context, logger logr.Logger, user *keycloakv1alpha1.User, actualID string) (ctrl.Result, error) {
	message := fmt.Sprintf("Keycloak user %q now has UUID %q but this resource created UUID %q; the user was replaced out of band and is not reconciled or deleted", user.Spec.Email, actualID, user.Status.UserID)
	return r.recordConflict(ctx, logger, user, message)
}

// reconcileSideEffectsThenSucceed ensures the IdP federated-identity link, the
// password from passwordSecretRef and the first and last name, then marks the
// resource Ready. It is the single funnel every success path runs so side
// effects are applied only after the user itself exists. created is set when
// this reconcile created the user. existing is the Keycloak user as read, or
// nil when the names are already in the user as created; the names step
// compares spec against it. The names step runs last, so a name Keycloak
// refuses never holds back the link or the password. extraChanged is set when
// an ownership/managed-set status field changed so a steady-state reconcile
// still persists it, and a failure after a mutation persists its stamp.
func (r *UserReconciler) reconcileSideEffectsThenSucceed(ctx context.Context, logger logr.Logger, kc UserClient, user *keycloakv1alpha1.User, userID string, created bool, existing *keycloak.User, pw *desiredPassword, reason, message string) (ctrl.Result, error) {
	beforeUserID := user.Status.UserID
	beforeIDP := user.Status.ManagedIdentityProvider
	beforePassword := user.Status.AppliedPasswordHash
	changedSince := func() bool {
		return beforeUserID != user.Status.UserID ||
			beforeIDP != user.Status.ManagedIdentityProvider ||
			beforePassword != user.Status.AppliedPasswordHash
	}

	idpMutated, err := r.reconcileIdentityProviderLink(ctx, kc, user, userID)
	if err != nil {
		stamped := r.stampSideEffects(user, created || idpMutated, false)
		return r.failAfterMutation(ctx, user, err, stamped || changedSince())
	}

	passwordMutated, err := r.reconcilePassword(ctx, kc, user, userID, pw)
	if err != nil {
		stamped := r.stampSideEffects(user, created || idpMutated, false)
		var rejected *errPasswordRejected
		if errors.As(err, &rejected) {
			return r.passwordRejected(ctx, user, rejected)
		}
		return r.failAfterMutation(ctx, user, err, stamped || changedSince())
	}

	namesMutated, err := r.reconcileNames(ctx, kc, user, existing)
	if err != nil {
		stamped := r.stampSideEffects(user, created || idpMutated, passwordMutated)
		if errors.Is(err, errNamesRejected) {
			return r.namesRejected(ctx, user)
		}
		return r.failAfterMutation(ctx, user, err, stamped || changedSince())
	}

	extraChanged := changedSince()
	r.stampSideEffects(user, created || idpMutated || namesMutated, passwordMutated)
	now := metav1.Now()
	user.Status.LastValidatedTime = &now
	return r.succeed(ctx, logger, user, reason, message, extraChanged)
}

// stampSideEffects stamps the mutations a reconcile completed. mutated covers
// a create, an IdP link change or a names change, stamped by stampMutation
// (SpecChange or DriftRemediation). A password set from its Secret follows
// declared state, even when the Secret changed without a new User generation,
// so on its own it is a SpecChange and not drift. It reports whether it
// stamped anything.
func (r *UserReconciler) stampSideEffects(user *keycloakv1alpha1.User, mutated, passwordMutated bool) bool {
	switch {
	case mutated:
		r.stampMutation(user)
	case passwordMutated:
		now := metav1.Now()
		user.Status.LastMutatedTime = &now
		user.Status.LastMutationReason = keycloakv1alpha1.MutationReasonSpecChange
	default:
		return false
	}
	return true
}

// errNamesRejected reports that Keycloak refused the first or last name with a
// 400, typically because the realm's user profile does not allow it. It
// carries no Keycloak response.
var errNamesRejected = errors.New("first or last name rejected by Keycloak")

// namesRejected records that Keycloak refused spec.firstName or spec.lastName
// (reason NamesRejected). Retrying with backoff cannot help until the User
// changes, so it does not return an error: it tries again at the steady-state
// resync. It writes status, so mutations stamped before the rejection are
// kept, and emits a Warning only on a condition change.
func (r *UserReconciler) namesRejected(ctx context.Context, user *keycloakv1alpha1.User) (ctrl.Result, error) {
	message := fmt.Sprintf("Keycloak rejected the first or last name of user %q; set names the realm's user profile accepts", user.Spec.Email)
	if markNotReady(&user.Status.Conditions, ReasonNamesRejected, message, user.Generation) {
		r.Recorder.Event(user, corev1.EventTypeWarning, ReasonNamesRejected, message)
	}
	if err := r.updateStatus(ctx, user); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: keycloakExternalResourceResync}, nil
}

// reconcileNames sets spec.firstName and spec.lastName on an existing Keycloak
// user whose values differ, reporting whether it changed Keycloak. A 400 from
// Keycloak is returned as errNamesRejected, with Keycloak's response logged at
// debug level only; any other failure is returned as is, for backoff. A name
// omitted from spec is left as it is in Keycloak, never cleared, so a name the
// user entered on Keycloak's profile form survives. A user this reconcile just
// created with its names (existing nil) needs no update.
// Whether the change follows a spec edit or heals drift made in Keycloak is
// decided by the caller's mutation stamp.
func (r *UserReconciler) reconcileNames(ctx context.Context, kc UserClient, user *keycloakv1alpha1.User, existing *keycloak.User) (bool, error) {
	if existing == nil {
		return false, nil
	}
	var names keycloak.UserNames
	if user.Spec.FirstName != "" && user.Spec.FirstName != existing.FirstName {
		names.FirstName = user.Spec.FirstName
	}
	if user.Spec.LastName != "" && user.Spec.LastName != existing.LastName {
		names.LastName = user.Spec.LastName
	}
	if names == (keycloak.UserNames{}) {
		return false, nil
	}
	err := kc.SetUserNames(ctx, existing.ID, names)
	recordKeycloakAPI(opSetUserNames, err)
	if err != nil {
		var apiErr *keycloak.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest {
			log.FromContext(ctx).V(1).Info("Keycloak rejected a first or last name", "email", user.Spec.Email, "response", apiErr.Message)
			return false, errNamesRejected
		}
		return false, fmt.Errorf("setting first and last name on Keycloak user %q: %w", user.Spec.Email, err)
	}
	return true, nil
}

// reconcileIdentityProviderLink ensures the federated-identity link declared in
// spec.identityProviderLink exists on the user, so a first federated login
// auto-links this pre-created record instead of creating a duplicate.
//
// Two link modes:
//   - Subject-keyed link (identityProviderLink.userId set): the Keycloak
//     federated-identity record requires the upstream subject ({userId}) as its
//     key, so this CR creates the Admin-API link explicitly and records the
//     provider in status.ManagedIdentityProvider so its release can prune it.
//   - Email-only auto-link (userId omitted): there is no upstream subject to key a
//     federated-identity record on yet — the link is established by the realm's
//     first-broker-login flow (Detect Existing Broker User + Trust Email) on the
//     user's first login, matched by the verified email. This reconciler does NOT
//     pre-create an Admin-API link in that mode (it would require a subject and
//     produce a broken/unusable link); it leaves the link to the realm flow and
//     records no managed provider.
//
// Split of responsibility: even in the subject-keyed mode this reconciler
// ensures only the per-user federated-identity record. The first-broker-login flow
// that makes the auto-link actually happen on login is realm configuration owned by
// the platform realm config (keycloak-config-cli), NOT this CR.
func (r *UserReconciler) reconcileIdentityProviderLink(ctx context.Context, kc UserClient, user *keycloakv1alpha1.User, userID string) (bool, error) {
	mutated := false
	link := user.Spec.IdentityProviderLink

	// Determine the provider+subject this CR should now manage an Admin-API link
	// for: only a subject-keyed link (userId set) is managed; a removed link or an
	// email-only auto-link (userId omitted, realm-flow-driven) manages none.
	desiredAlias, desiredSubject := "", ""
	if link != nil && link.UserID != "" {
		desiredAlias, desiredSubject = link.Alias, link.UserID
	}

	// Reconcile-to-desired-set: if this CR previously managed a link to a different
	// provider/subject (or to none now), delete that stale link before recording the
	// new state — otherwise removing/switching identityProviderLink would leave a
	// stale federated identity that still grants IdP login and that finalization no
	// longer knows to prune. The delete is subject-verified so a link recreated out
	// of band to a different upstream subject is never deleted.
	prevAlias, prevSubject := parseManagedIdentityProvider(user.Status.ManagedIdentityProvider)
	if prevAlias != "" && (prevAlias != desiredAlias || prevSubject != desiredSubject) {
		if err := r.deleteFederatedIfSubjectMatches(ctx, kc, user, userID, prevAlias, prevSubject); err != nil {
			return mutated, err
		}
		mutated = true
		user.Status.ManagedIdentityProvider = ""
	}

	if desiredAlias == "" {
		return mutated, nil
	}

	fi := keycloak.FederatedIdentity{
		IdentityProvider: link.Alias,
		UserID:           link.UserID,
		UserName:         link.UserName,
	}
	err := kc.CreateFederatedIdentityIfNotExists(ctx, userID, link.Alias, fi)
	recordKeycloakAPI(opCreateFederatedID, err)
	if err != nil {
		return mutated, fmt.Errorf("creating federated-identity link to %q for Keycloak user %q: %w", link.Alias, user.Spec.Email, err)
	}
	if user.Status.ManagedIdentityProvider != serializeManagedIdentityProvider(desiredAlias, desiredSubject) {
		mutated = true
	}
	user.Status.ManagedIdentityProvider = serializeManagedIdentityProvider(desiredAlias, desiredSubject)
	return mutated, nil
}

// managedIDPSep separates the alias and the upstream subject (userId) in the
// status.managedIdentityProvider entry ("<alias>|<userId>"), so a prune can verify
// the current link's subject matches the one this CR created before deleting it.
const managedIDPSep = "|"

// parseManagedIdentityProvider decodes status.managedIdentityProvider into its
// alias and managed upstream subject. A legacy bare-alias entry (no separator,
// written before subject-pinning landed) decodes with an empty subject, which the
// prune treats as "delete the current link for the alias" (the prior behavior).
func parseManagedIdentityProvider(entry string) (alias, subject string) {
	if entry == "" {
		return "", ""
	}
	alias, subject, _ = strings.Cut(entry, managedIDPSep)
	return alias, subject
}

// serializeManagedIdentityProvider encodes the managed alias+subject for status.
func serializeManagedIdentityProvider(alias, subject string) string {
	return alias + managedIDPSep + subject
}

// deleteFederatedIfSubjectMatches deletes the user's federated-identity link for
// alias only when the link currently present points at the recorded upstream
// subject — so a link recreated out of band to a different subject (another
// actor's federation) is never deleted. When the recorded subject is empty (a
// legacy entry) it falls back to the unconditional delete the prior behavior used.
// An already-absent link is success.
func (r *UserReconciler) deleteFederatedIfSubjectMatches(ctx context.Context, kc UserClient, user *keycloakv1alpha1.User, userID, alias, subject string) error {
	if subject != "" {
		links, err := kc.ListFederatedIdentities(ctx, userID)
		recordKeycloakAPI(opListFederatedIDs, err)
		if err != nil {
			return fmt.Errorf("listing federated-identity links to verify %q for Keycloak user %q: %w", alias, user.Spec.Email, err)
		}
		found := false
		for _, l := range links {
			if l.IdentityProvider != alias {
				continue
			}
			found = true
			if l.UserID != subject {
				// The link was recreated to a different upstream subject out of band;
				// it is not the one this CR created. Do not delete another actor's link.
				return nil
			}
		}
		if !found {
			// No link for this alias remains; nothing to delete.
			return nil
		}
	}
	rmErr := kc.DeleteFederatedIdentityIfExists(ctx, userID, alias)
	recordKeycloakAPI(opDeleteFederatedID, rmErr)
	if rmErr != nil {
		return fmt.Errorf("removing federated-identity link %q for Keycloak user %q: %w", alias, user.Spec.Email, rmErr)
	}
	return nil
}

// recordConflict sets a terminal Conflict condition and emits a Warning, writing
// status only on a change so an already-recorded conflict does not spin a loop.
func (r *UserReconciler) recordConflict(ctx context.Context, logger logr.Logger, user *keycloakv1alpha1.User, message string) (ctrl.Result, error) {
	changed := setConflict(&user.Status.Conditions, message, user.Generation)
	changed = changed || user.Status.ObservedGeneration != user.Generation
	if !changed {
		return ctrl.Result{}, nil
	}
	r.Recorder.Event(user, corev1.EventTypeWarning, ReasonConflict, message)
	logger.Info("User conflict", "email", user.Spec.Email)
	if err := r.updateStatus(ctx, user); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// reconcileDelete runs the finalizer. Per the claim model the Keycloak user is
// deleted only when this CR created it (status.Created); an adopted user is
// released (the finalizer drops without deleting), so removing a CR that merely
// claimed a pre-existing user never destroys it. A Keycloak error during cleanup
// fails the reconcile and requeues, so the finalizer is not removed until cleanup
// succeeds.
func (r *UserReconciler) reconcileDelete(ctx context.Context, logger logr.Logger, user *keycloakv1alpha1.User) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(user, userFinalizer) {
		return ctrl.Result{}, nil
	}
	if user.Spec.DeletionPolicy == keycloakv1alpha1.DeletionPolicyOrphan {
		r.Recorder.Event(user, corev1.EventTypeNormal, ReasonReleased,
			fmt.Sprintf("orphaned Keycloak user %q (deletionPolicy Orphan; nothing removed from Keycloak)", user.Spec.Email))
		return r.removeFinalizer(ctx, user)
	}

	// Nothing needs Keycloak-side cleanup when the CR never created a user
	// (rejected, blocked on a missing/not-ready instance, a denied ReferenceGrant,
	// a missing credential, or an unresolved Conflict) AND it added no side effects
	// to an adopted user — currently only a managed IdP link.
	// A User with no record of a create or adoption first consults the owner
	// marker, in case the status write that recorded its create was lost
	// (deleteIfMarked); it never waits on an instance that does not resolve.
	// Drop the finalizer immediately rather than resolving a Ready instance +
	// credential that may never resolve. A created user always needs its delete, so
	// it is never short-circuited here.
	deleteAdopted := user.Spec.DeletionPolicy == keycloakv1alpha1.DeletionPolicyDelete && user.Status.Adopted
	if !user.Status.Created && !deleteAdopted && user.Status.ManagedIdentityProvider == "" {
		if !user.Status.Adopted {
			return r.deleteIfMarked(ctx, user)
		}
		return r.removeFinalizer(ctx, user)
	}

	instance, result, err := r.resolveInstance(ctx, user)
	if instance == nil {
		return result, err
	}

	cred, err := resolveCredential(ctx, r.APIReader, r.Namespace, instance.Spec.CredentialsSecretRef)
	if err != nil {
		return r.handleCredentialError(ctx, user, err)
	}
	if err := keycloak.ValidateCABundle(instance.Spec.CABundle); err != nil {
		r.Recorder.Event(user, corev1.EventTypeWarning, ReasonKeycloakError, err.Error())
		return ctrl.Result{}, err
	}

	kc := r.NewClient(cred, instance.Spec.URL, instance.Spec.Realm, instance.Spec.CABundle)

	if deleteAdopted {
		if user.Status.UserID == "" {
			return r.removeFinalizer(ctx, user)
		}
		current, err := kc.FindUserByEmail(ctx, user.Spec.Email)
		recordKeycloakAPI(opFindUserByEmail, err)
		if err != nil {
			r.Recorder.Event(user, corev1.EventTypeWarning, ReasonKeycloakError,
				fmt.Sprintf("verifying Keycloak user %q before cleanup: %v", user.Spec.Email, err))
			return ctrl.Result{}, fmt.Errorf("verifying Keycloak user %q before cleanup: %w", user.Spec.Email, err)
		}
		if current == nil {
			return r.removeFinalizer(ctx, user)
		}
		if current.ID != user.Status.UserID {
			r.Recorder.Event(user, corev1.EventTypeNormal, ReasonReleased,
				fmt.Sprintf("released Keycloak user %q without changes (UUID %q no longer matches the claimed UUID %q; replaced by another actor)", user.Spec.Email, current.ID, user.Status.UserID))
			return r.removeFinalizer(ctx, user)
		}
		delErr := kc.DeleteUserIfExists(ctx, user.Status.UserID)
		recordKeycloakAPI(opDeleteUser, delErr)
		if delErr != nil {
			r.Recorder.Event(user, corev1.EventTypeWarning, ReasonKeycloakError,
				fmt.Sprintf("deleting Keycloak user %q: %v", user.Spec.Email, delErr))
			return ctrl.Result{}, fmt.Errorf("deleting Keycloak user %q: %w", user.Spec.Email, delErr)
		}
		r.Recorder.Event(user, corev1.EventTypeNormal, "Deleted",
			fmt.Sprintf("deleted Keycloak user %q", user.Spec.Email))
		return r.removeFinalizer(ctx, user)
	}

	// Created user → delete it; the delete cascades its IdP link. This preserves
	// the existing created-resource behavior for omitted deletionPolicy.
	if user.Status.Created {
		if user.Status.UserID != "" {
			delErr := kc.DeleteUserIfExists(ctx, user.Status.UserID)
			recordKeycloakAPI(opDeleteUser, delErr)
			if delErr != nil {
				r.Recorder.Event(user, corev1.EventTypeWarning, ReasonKeycloakError,
					fmt.Sprintf("deleting Keycloak user %q: %v", user.Spec.Email, delErr))
				return ctrl.Result{}, fmt.Errorf("deleting Keycloak user %q: %w", user.Spec.Email, delErr)
			}
		}
		r.Recorder.Event(user, corev1.EventTypeNormal, "Deleted",
			fmt.Sprintf("deleted Keycloak user %q", user.Spec.Email))
		return r.removeFinalizer(ctx, user)
	}

	// Adopted user → release: prune only the side effects this CR added (the
	// federated-identity link), never deleting the surviving user the platform did
	// not create.
	if err := r.pruneManagedIdentityProvider(ctx, kc, user); err != nil {
		r.Recorder.Event(user, corev1.EventTypeWarning, ReasonKeycloakError, err.Error())
		return ctrl.Result{}, err
	}
	r.Recorder.Event(user, corev1.EventTypeNormal, ReasonReleased,
		fmt.Sprintf("released adopted Keycloak user %q (pruned controller-added IdP link, user not deleted)", user.Spec.Email))
	return r.removeFinalizer(ctx, user)
}

// deleteIfMarked runs the finalizer of a User whose status records neither a
// create nor an adoption and no managed IdP link: never provisioned, in
// Conflict, or a create whose status write was lost. When the Keycloak user
// with the email carries this resource's UID in OwnerUIDAttr, this resource
// created it, and it is deleted as a created user. Any other user is left
// alone, and so is every user of a realm that drops the marker. When the
// Instance or credential does not resolve, the marker cannot be read and the
// finalizer is dropped without touching Keycloak, as before the marker existed.
func (r *UserReconciler) deleteIfMarked(ctx context.Context, user *keycloakv1alpha1.User) (ctrl.Result, error) {
	cleanup, err := resolveMarkerCleanup(ctx, r.Client, r.APIReader, r.Namespace, "User", user, user.Spec.InstanceRef)
	if err != nil {
		return ctrl.Result{}, err
	}
	if cleanup == nil {
		return r.removeFinalizer(ctx, user)
	}
	kc := r.NewClient(cleanup.cred, cleanup.instance.Spec.URL, cleanup.instance.Spec.Realm, cleanup.instance.Spec.CABundle)
	current, err := kc.FindUserByEmail(ctx, user.Spec.Email)
	recordKeycloakAPI(opFindUserByEmail, err)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("reading Keycloak user %q before cleanup: %w", user.Spec.Email, err)
	}
	if current == nil || keycloak.AttributeValue(current.Attributes, keycloak.OwnerUIDAttr) != string(user.UID) {
		return r.removeFinalizer(ctx, user)
	}
	delErr := kc.DeleteUserIfExists(ctx, current.ID)
	recordKeycloakAPI(opDeleteUser, delErr)
	if delErr != nil {
		r.Recorder.Event(user, corev1.EventTypeWarning, ReasonKeycloakError,
			fmt.Sprintf("deleting Keycloak user %q: %v", user.Spec.Email, delErr))
		return ctrl.Result{}, fmt.Errorf("deleting Keycloak user %q: %w", user.Spec.Email, delErr)
	}
	r.Recorder.Event(user, corev1.EventTypeNormal, "Deleted",
		fmt.Sprintf("deleted Keycloak user %q, which carries this resource's %s attribute", user.Spec.Email, keycloak.OwnerUIDAttr))
	return r.removeFinalizer(ctx, user)
}

// pruneManagedIdentityProvider removes the federated-identity link this CR added
// to an adopted user (status.managedIdentityProvider), then clears the managed
// status. It is used on adopted release, where the surviving user is not deleted
// so the link this CR created must be removed explicitly. The delete is
// subject-verified: a link recreated out of band to a different upstream subject
// is left intact. An already-absent link is treated as success.
func (r *UserReconciler) pruneManagedIdentityProvider(ctx context.Context, kc UserClient, user *keycloakv1alpha1.User) error {
	alias, subject := parseManagedIdentityProvider(user.Status.ManagedIdentityProvider)
	if alias == "" || user.Status.UserID == "" {
		user.Status.ManagedIdentityProvider = ""
		return nil
	}
	if err := r.deleteFederatedIfSubjectMatches(ctx, kc, user, user.Status.UserID, alias, subject); err != nil {
		return err
	}
	user.Status.ManagedIdentityProvider = ""
	return nil
}

// resolveInstance resolves the Instance referenced by the user's
// instanceRef, enforcing a security.holos.run ReferenceGrant when the reference
// crosses a namespace boundary. A denied reference sets Ready=False (reason
// ReferenceNotGranted) and requeues; a missing or not-yet-Ready instance sets
// Ready=False (reason InstanceNotReady) and requeues. On success it returns the
// resolved instance and a zero result; on any non-success path it returns a nil
// instance plus the result/error the caller should return verbatim.
func (r *UserReconciler) resolveInstance(ctx context.Context, user *keycloakv1alpha1.User) (*keycloakv1alpha1.Instance, ctrl.Result, error) {
	ref := user.Spec.InstanceRef
	instanceNamespace := ref.Namespace
	if instanceNamespace == "" {
		instanceNamespace = user.Namespace
	}

	if instanceNamespace != user.Namespace {
		allowed, err := referencegrant.Allowed(ctx, r.Client,
			referencegrant.FromRef{
				Group:     keycloakv1alpha1.GroupVersion.Group,
				Kind:      "User",
				Namespace: user.Namespace,
			},
			referencegrant.ToRef{
				Group:     keycloakv1alpha1.GroupVersion.Group,
				Kind:      "Instance",
				Namespace: instanceNamespace,
				Name:      ref.Name,
			},
		)
		if err != nil {
			return nil, ctrl.Result{}, fmt.Errorf("checking ReferenceGrant for Instance %s/%s: %w", instanceNamespace, ref.Name, err)
		}
		if !allowed {
			message := fmt.Sprintf("cross-namespace reference to Instance %s/%s is not authorized by a security.holos.run ReferenceGrant", instanceNamespace, ref.Name)
			result, rerr := r.notReady(ctx, user, ReasonReferenceNotGranted, message)
			return nil, result, rerr
		}
	}

	instance := &keycloakv1alpha1.Instance{}
	key := types.NamespacedName{Namespace: instanceNamespace, Name: ref.Name}
	if err := r.Get(ctx, key, instance); err != nil {
		if apierrors.IsNotFound(err) {
			message := fmt.Sprintf("referenced Instance %s/%s does not exist", instanceNamespace, ref.Name)
			result, rerr := r.notReady(ctx, user, ReasonInstanceNotReady, message)
			return nil, result, rerr
		}
		return nil, ctrl.Result{}, fmt.Errorf("resolving Instance %s/%s: %w", instanceNamespace, ref.Name, err)
	}
	if !instanceReady(instance) {
		message := fmt.Sprintf("referenced Instance %s/%s is not Ready", instanceNamespace, ref.Name)
		result, rerr := r.notReady(ctx, user, ReasonInstanceNotReady, message)
		return nil, result, rerr
	}
	return instance, ctrl.Result{}, nil
}

// succeed stamps Ready/Programmed/Accepted true, emits a Normal event, and writes
// status only when something changed — a condition flipped, observedGeneration
// advanced, or extraChanged is set (load-bearing for the ownership/managed-set
// status fields so a backfill or prune on an already-current object persists).
func (r *UserReconciler) succeed(ctx context.Context, logger logr.Logger, user *keycloakv1alpha1.User, reason, message string, extraChanged bool) (ctrl.Result, error) {
	validationChanged := true
	changed := markReady(&user.Status.Conditions, reason, message, user.Generation)
	changed = changed || extraChanged || validationChanged || user.Status.ObservedGeneration != user.Generation
	if !changed {
		return ctrl.Result{RequeueAfter: keycloakExternalResourceResync}, nil
	}
	r.Recorder.Event(user, corev1.EventTypeNormal, reason, message)
	logger.Info("reconciled User", "email", user.Spec.Email, "reason", reason)
	if err := r.updateStatus(ctx, user); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: keycloakExternalResourceResync}, nil
}

func (r *UserReconciler) stampMutation(user *keycloakv1alpha1.User) {
	now, reason, drift := ctrlshared.MutationStamp(user.Status.ObservedGeneration, user.Generation, userReady(user), false)
	user.Status.LastMutatedTime = &now
	user.Status.LastMutationReason = keycloakv1alpha1.MutationReason(reason)
	if drift {
		user.Status.LastDriftTime = &now
	}
}

func userReady(user *keycloakv1alpha1.User) bool {
	return ctrlshared.GenerationReady(user.Status.Conditions, ConditionReady, user.Generation)
}

// notReady records a recoverable not-ready condition for an unsatisfied
// declarative dependency and requeues on the requeueDependency backoff, writing
// status + emitting a Warning only on a change.
func (r *UserReconciler) notReady(ctx context.Context, user *keycloakv1alpha1.User, reason, message string) (ctrl.Result, error) {
	if changed := markNotReady(&user.Status.Conditions, reason, message, user.Generation); changed {
		r.Recorder.Event(user, corev1.EventTypeWarning, reason, message)
		if err := r.updateStatus(ctx, user); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{RequeueAfter: requeueDependency}, nil
}

// handleCredentialError maps a credential-resolution error to a reconcile result:
// a missing Secret/key sets CredentialsNotFound and requeues; a transient API
// error requeues with backoff.
func (r *UserReconciler) handleCredentialError(ctx context.Context, user *keycloakv1alpha1.User, err error) (ctrl.Result, error) {
	if !isMissingCredential(err) {
		return ctrl.Result{}, err
	}
	if changed := markNotReady(&user.Status.Conditions, ReasonCredentialsNotFound, err.Error(), user.Generation); changed {
		r.Recorder.Event(user, corev1.EventTypeWarning, ReasonCredentialsNotFound, err.Error())
		if statusErr := r.updateStatus(ctx, user); statusErr != nil {
			return ctrl.Result{}, statusErr
		}
	}
	return ctrl.Result{}, err
}

// fail records a Keycloak error as a False condition + Warning event and returns
// the error so the request requeues with backoff, writing status only on a
// change.
func (r *UserReconciler) fail(ctx context.Context, user *keycloakv1alpha1.User, err error) (ctrl.Result, error) {
	return r.failAfterMutation(ctx, user, err, false)
}

// failAfterMutation is fail for a step that follows a completed Keycloak
// mutation. statusChanged is set when this reconcile stamped a mutation or
// changed another status field, and then status is written even when the
// condition already carries the same KeycloakError: a repeat of the previous
// failure must not lose the stamp of a mutation that completed before it. The
// Warning event is still emitted only on a condition change.
func (r *UserReconciler) failAfterMutation(ctx context.Context, user *keycloakv1alpha1.User, err error, statusChanged bool) (ctrl.Result, error) {
	changed := markNotReady(&user.Status.Conditions, ReasonKeycloakError, err.Error(), user.Generation)
	if changed {
		r.Recorder.Event(user, corev1.EventTypeWarning, ReasonKeycloakError, err.Error())
	}
	if changed || statusChanged {
		if statusErr := r.updateStatus(ctx, user); statusErr != nil {
			log.FromContext(ctx).Error(statusErr, "updating status after Keycloak error")
		}
	}
	return ctrl.Result{}, err
}

// passwordRejected records that Keycloak refused the password from the Secret
// (reason PasswordRejected). Retrying with backoff cannot help until the Secret
// or the User changes, so it does not return an error: it re-checks at the
// steady-state resync, when a changed Secret is picked up. It writes status, so
// a completed create or link stamped before the rejection is kept, and emits a
// Warning only on a condition change. The message names the Secret, never
// Keycloak's response.
func (r *UserReconciler) passwordRejected(ctx context.Context, user *keycloakv1alpha1.User, rejected *errPasswordRejected) (ctrl.Result, error) {
	message := rejected.Error() + "; set a password the realm's password policy accepts"
	if markNotReady(&user.Status.Conditions, ReasonPasswordRejected, message, user.Generation) {
		r.Recorder.Event(user, corev1.EventTypeWarning, ReasonPasswordRejected, message)
	}
	if err := r.updateStatus(ctx, user); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: keycloakExternalResourceResync}, nil
}

// removeFinalizer drops the user finalizer and persists the change so the API
// server can delete the CR.
func (r *UserReconciler) removeFinalizer(ctx context.Context, user *keycloakv1alpha1.User) (ctrl.Result, error) {
	controllerutil.RemoveFinalizer(user, userFinalizer)
	if err := r.Update(ctx, user); err != nil {
		return ctrl.Result{}, fmt.Errorf("removing finalizer: %w", err)
	}
	return ctrl.Result{}, nil
}

// updateStatus stamps observedGeneration and patches the status subresource from
// a live merge base.
func (r *UserReconciler) updateStatus(ctx context.Context, user *keycloakv1alpha1.User) error {
	base := user.DeepCopy()
	user.Status.ObservedGeneration = user.Generation
	return ctrlshared.PatchStatusFrom(ctx, r.APIReader, r.Client, base, user, "User")
}

// +kubebuilder:rbac:groups="",resources=secrets,verbs=list;watch

// SetupWithManager wires the reconciler into the manager.
func (r *UserReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.APIReader == nil {
		r.APIReader = mgr.GetAPIReader()
	}
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorderFor("user-controller")
	}
	if r.Namespace == "" {
		r.Namespace = controllerNamespace()
	}
	if r.NewClient == nil {
		r.NewClient = NewUserClient
	}
	if err := checkNoLegacyUserManagedGroups(context.Background(), r.APIReader); err != nil {
		return err
	}
	// A rotated password Secret enqueues the Users that reference it. The watch
	// runs on a cache of its own that holds only Secrets labeled
	// keycloak.holos.run/user-password=true, as metadata: the manager cache's
	// Secret selector is the Organization controller's robot label, and a
	// selector cannot cover two label keys. A data change still bumps the
	// resourceVersion, so it reaches the map function; the reconcile then reads
	// the Secret through APIReader.
	secrets, err := ctrlshared.NewSecretMetadataCache(mgr, r.SecretScope, keycloakv1alpha1.UserPasswordSecretLabel)
	if err != nil {
		return err
	}
	secretSource := source.Kind(secrets, client.Object(&metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}}),
		handler.EnqueueRequestsFromMapFunc(r.usersForPasswordSecret),
		// Every event passes except an Update that changes nothing, such as a
		// periodic resync; a data change updates the resourceVersion.
		predicate.ResourceVersionChangedPredicate{})
	return ctrl.NewControllerManagedBy(mgr).
		For(&keycloakv1alpha1.User{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		WatchesRawSource(secretSource).
		// Re-enqueue dependent users when their referenced Instance changes
		// (e.g. it transitions to Ready), so a user blocked on InstanceNotReady
		// recovers promptly rather than only on the requeueDependency backoff.
		Watches(
			&keycloakv1alpha1.Instance{},
			handler.EnqueueRequestsFromMapFunc(r.usersForInstance),
		).
		Complete(r)
}

// checkNoLegacyUserManagedGroups hard-blocks rollout when old User
// objects still carry the removed status.managedGroups field. This controller
// deliberately removes the user-side membership prune path, so clusters must
// first apply the GroupMembership migration under the previous
// controller until this legacy managed set is empty.
func checkNoLegacyUserManagedGroups(ctx context.Context, reader client.Reader) error {
	users := &unstructured.UnstructuredList{}
	users.SetGroupVersionKind(keycloakv1alpha1.GroupVersion.WithKind("UserList"))
	if err := reader.List(ctx, users); err != nil {
		return fmt.Errorf("checking legacy User managed groups before starting controller: %w", err)
	}

	var offenders []string
	for i := range users.Items {
		user := &users.Items[i]
		managed, found, err := unstructured.NestedStringSlice(user.Object, "status", "managedGroups")
		if err != nil {
			return fmt.Errorf("checking legacy User managed groups on %s: %w", client.ObjectKeyFromObject(user), err)
		}
		if found && len(managed) > 0 {
			offenders = append(offenders, client.ObjectKeyFromObject(user).String())
		}
	}
	if len(offenders) == 0 {
		return nil
	}
	sort.Strings(offenders)
	return fmt.Errorf("refusing to start User controller: legacy status.managedGroups entries remain on %s; apply the GroupMembership migration with the previous controller until the field is empty", strings.Join(offenders, ", "))
}

// usersForPasswordSecret maps a changed password Secret to the Users whose
// passwordSecretRef names it: a User in the Secret's namespace that omits
// passwordSecretRef.namespace, or a User anywhere that names the Secret's
// namespace. A Secret without the keycloak.holos.run/user-password=true label
// maps to nothing. A cross-namespace User is enqueued without a ReferenceGrant
// check: the reconcile applies the grant before it reads the Secret.
func (r *UserReconciler) usersForPasswordSecret(ctx context.Context, obj client.Object) []ctrlreconcile.Request {
	if obj.GetLabels()[keycloakv1alpha1.UserPasswordSecretLabel] != "true" {
		return nil
	}
	var users keycloakv1alpha1.UserList
	if err := r.List(ctx, &users); err != nil {
		log.FromContext(ctx).Error(err, "listing Users to map a password Secret change")
		return nil
	}
	var requests []ctrlreconcile.Request
	for i := range users.Items {
		u := &users.Items[i]
		ref := u.Spec.PasswordSecretRef
		if ref == nil || ref.Name != obj.GetName() {
			continue
		}
		namespace := ref.Namespace
		if namespace == "" {
			namespace = u.Namespace
		}
		if namespace == obj.GetNamespace() {
			requests = append(requests, ctrlreconcile.Request{NamespacedName: types.NamespacedName{Namespace: u.Namespace, Name: u.Name}})
		}
	}
	return requests
}

// usersForInstance maps a changed Instance to reconcile requests for
// every User that references it (in its own namespace or cross-namespace).
func (r *UserReconciler) usersForInstance(ctx context.Context, obj client.Object) []ctrlreconcile.Request {
	instance, ok := obj.(*keycloakv1alpha1.Instance)
	if !ok {
		return nil
	}
	var users keycloakv1alpha1.UserList
	if err := r.List(ctx, &users); err != nil {
		log.FromContext(ctx).Error(err, "listing Users to map an Instance change")
		return nil
	}
	var requests []ctrlreconcile.Request
	for i := range users.Items {
		u := &users.Items[i]
		refNamespace := u.Spec.InstanceRef.Namespace
		if refNamespace == "" {
			refNamespace = u.Namespace
		}
		if u.Spec.InstanceRef.Name == instance.Name && refNamespace == instance.Namespace {
			requests = append(requests, ctrlreconcile.Request{NamespacedName: types.NamespacedName{Namespace: u.Namespace, Name: u.Name}})
		}
	}
	return requests
}
