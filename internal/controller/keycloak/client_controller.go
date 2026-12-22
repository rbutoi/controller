package keycloak

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

	keycloakv1alpha1 "go.holos.run/controller/api/keycloak/v1alpha1"
	ctrlshared "go.holos.run/controller/internal/controller/shared"
	"go.holos.run/controller/internal/keycloak"
	"go.holos.run/controller/internal/referencegrant"
)

// clientFinalizer guards Keycloak-side cleanup of a Client: while
// present, deleting the CR runs the finalizer (which deletes the Keycloak client
// only when this CR created it) before the CR is removed. Its value is the
// resource's qualified name.
const clientFinalizer = "client.keycloak.holos.run/finalizer"

// clientRoleMapperName is the name of the oidc-usermodel-client-role-mapper this
// reconciler ensures on each project client — the per-client analog of the
// platform's quay-client-roles mapper, retargeted to the project client so its
// own client-role names land in the shared groups claim.
const clientRoleMapperName = "client-roles"

// groupsClaimName is the shared OIDC claim the role mapper emits client-role
// names into — the same "groups" claim the platform realm config keys RBAC on
// (GROUPS_CLAIM in holos/components/keycloak/realm-config/buildplan.cue), so a
// project client's owner/editor/viewer role names surface as
// my-project-{owner,editor,viewer} in the groups claim on login.
const groupsClaimName = "groups"

// audienceMapperName is the name of the oidc-audience-mapper this reconciler
// ensures on a client with spec.ownAudience, and deletes from one without.
const audienceMapperName = "own-audience"

// Name prefixes of the protocol mappers the reconciler owns for
// spec.audiences and spec.userAttributeClaims. A mapper whose name carries one
// of them is the reconciler's: it is created, corrected and deleted to match
// the spec. A mapper of any other name is never touched.
const (
	ownedAudienceMapperPrefix = "holos:audience:"
	ownedClaimMapperPrefix    = "holos:claim:"
)

// Name prefixes of the protocol mappers the reconciler owns for a saml
// client's spec.saml.attributes and spec.saml.groupsAttribute, under the same
// rule as the prefixes above.
const (
	ownedSAMLAttributeMapperPrefix = "holos:attribute:"
	ownedSAMLGroupsMapperPrefix    = "holos:groups:"
)

// ClientClient is the seam the Client reconciler drives Keycloak through.
// It is the subset of internal/keycloak.Client's client, client-role,
// protocol-mapper, and client-secret operations the reconciler needs, named as an
// interface so tests inject a fake without HTTP. The concrete *keycloak.Client
// satisfies it.
type ClientClient interface {
	// FindClientByClientID returns the OIDC client whose clientId matches, or nil
	// when none exists (an absent client is not an error — the reconciler creates).
	FindClientByClientID(ctx context.Context, clientID string) (*keycloak.OIDCClient, error)
	// CreateClient creates the OIDC client and returns its UUID. An already-existing
	// client is surfaced as an error for which keycloak.IsConflict reports true.
	CreateClient(ctx context.Context, client keycloak.OIDCClient) (string, error)
	// UpdateClientFields applies only the set (non-nil) managed fields to the
	// client losslessly (fetch-merge-PUT), never clobbering unmanaged keys.
	UpdateClientFields(ctx context.Context, clientUUID string, fields keycloak.ClientFields) error
	// DeleteClient deletes the client by its immutable UUID. The finalizer deletes
	// by the verified UUID (not by clientId) so a foreign client recreated at the
	// same clientId between verification and deletion is never deleted.
	DeleteClient(ctx context.Context, clientUUID string) error

	// EnsureClientRole returns the client role, creating it first when it is
	// missing (idempotent).
	EnsureClientRole(ctx context.Context, clientUUID string, role keycloak.ClientRole) (*keycloak.ClientRole, error)
	// EnsureClientRoleMapper idempotently ensures the oidc-usermodel-client-role-mapper
	// named name emits clientID's client roles into the claimName claim, correcting
	// a drifted same-named mapper.
	EnsureClientRoleMapper(ctx context.Context, clientUUID, name, clientID, claimName string) error
	// EnsureProtocolMapper idempotently ensures the named protocol mapper has
	// the desired type and config, reporting whether it changed Keycloak.
	EnsureProtocolMapper(ctx context.Context, clientUUID string, desired keycloak.ProtocolMapper) (bool, error)
	// DeleteProtocolMapperByName deletes the named protocol mapper when one is
	// present, reporting whether it deleted one.
	DeleteProtocolMapperByName(ctx context.Context, clientUUID, name string) (bool, error)
	// ListProtocolMappers returns the client's protocol mappers.
	ListProtocolMappers(ctx context.Context, clientUUID string) ([]keycloak.ProtocolMapper, error)
	// DeleteProtocolMapper deletes the protocol mapper by its ID; one already
	// gone is not an error.
	DeleteProtocolMapper(ctx context.Context, clientUUID, id string) error

	// GetClientSecret returns the confidential client's generated secret value, for
	// delivery to the consumer's Secret.
	GetClientSecret(ctx context.Context, clientUUID string) (*keycloak.ClientSecret, error)
}

// ClientClientFactory builds a ClientClient from a resolved Keycloak credential,
// the instance URL/realm, and the CA bundle the instance spec carries. The
// default factory returns a real *keycloak.Client; tests substitute a fake.
type ClientClientFactory func(cred *keycloakCredential, url, realm string, caBundle []byte) ClientClient

// NewClientClient is the production ClientClientFactory.
func NewClientClient(cred *keycloakCredential, url, realm string, caBundle []byte) ClientClient {
	return newClient(cred, url, realm, caBundle)
}

// Compile-time assertion that the real Keycloak client satisfies the seam.
var _ ClientClient = (*keycloak.Client)(nil)

// ClientReconciler reconciles a keycloak.holos.run Client against the
// realm of its referenced Instance: it ensures the URL-named OIDC client
// exists with the declared redirect URIs/web origins/type, ensures the declared
// client roles exist, ensures the client-role→groups-claim mapper exists, and —
// for a confidential client — delivers the generated secret to the declared
// secretRef (generate-once). On delete it runs a finalizer that deletes only a
// client it created. Status follows the Gateway-API convention.
type ClientReconciler struct {
	// Client is the manager's cached client for the Client CR and status,
	// for resolving the referenced Instance, and for delivering the
	// confidential client secret into a Secret in the resource's namespace.
	client.Client
	// APIReader is the manager's non-caching reader, used to Get the credential
	// Secret and the (existing) delivered client-secret Secret without a
	// cluster-wide Secret cache.
	APIReader client.Reader
	// Recorder emits Kubernetes Events for created/updated/failed/deleted
	// transitions.
	Recorder record.EventRecorder
	// Namespace is the controller's own namespace, where credential Secrets are
	// resolved. Defaults to DefaultControllerNamespace via controllerNamespace().
	Namespace string
	// NewClient builds the Keycloak client from a resolved credential. Defaults to
	// NewClientClient; tests override it with a fake factory.
	NewClient ClientClientFactory
}

// Reconcile drives a Client toward its desired state: fetch CR → ensure
// finalizer → on delete run Keycloak cleanup then remove finalizer → resolve
// instance (+ReferenceGrant) → resolve credential → ensure/update the client →
// ensure client roles + mapper → deliver the confidential secret → mark Ready.
// The reconciler is transparent: it manages exactly the clientId declared in the
// spec, reserving and refusing no client IDs on org-policy grounds.
func (r *ClientReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, retErr error) {
	logger := log.FromContext(ctx)
	defer func() { recordReconcile(kindClient, retErr) }()

	// Read the resource from the API server, not the cache: a cached copy can
	// lag the status the previous reconcile wrote, and a status computed from it
	// would overwrite that write, losing status.created.
	kclient := &keycloakv1alpha1.Client{}
	if err := r.APIReader.Get(ctx, req.NamespacedName, kclient); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !kclient.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, logger, kclient)
	}

	if controllerutil.AddFinalizer(kclient, clientFinalizer) {
		if err := r.Update(ctx, kclient); err != nil {
			return ctrl.Result{}, fmt.Errorf("adding finalizer: %w", err)
		}
		return ctrl.Result{RequeueAfter: requeueImmediately}, nil
	}

	return r.reconcileNormal(ctx, logger, kclient)
}

// reconcileNormal resolves the instance and credential, then applies the claim
// model (create / adopt / conflict) before converging the client's roles, mapper,
// and confidential secret delivery. It reconciles exactly the declared clientId,
// reserving and refusing no client IDs.
func (r *ClientReconciler) reconcileNormal(ctx context.Context, logger logr.Logger, kclient *keycloakv1alpha1.Client) (ctrl.Result, error) {
	instance, result, err := r.resolveInstance(ctx, kclient)
	if instance == nil || err != nil {
		return result, err
	}

	cred, err := resolveCredential(ctx, r.APIReader, r.Namespace, instance.Spec.CredentialsSecretRef)
	if err != nil {
		return r.handleCredentialError(ctx, kclient, err)
	}
	if err := keycloak.ValidateCABundle(instance.Spec.CABundle); err != nil {
		return r.fail(ctx, kclient, err)
	}

	kc := r.NewClient(cred, instance.Spec.URL, instance.Spec.Realm, instance.Spec.CABundle)

	// Claim model: because a Keycloak client lives in
	// the realm's single global client namespace while this CR is namespaced, a
	// client this CR did not create and does not already own must NOT be silently
	// converged (which would seize and reconfigure another app's OIDC client).
	// GET by clientId and branch on the ownership status + spec.adopt.
	existing, findErr := kc.FindClientByClientID(ctx, kclient.Spec.ClientID)
	recordKeycloakAPI(opFindClientByClientID, findErr)
	if findErr != nil {
		return r.fail(ctx, kclient, fmt.Errorf("finding Keycloak client %q: %w", kclient.Spec.ClientID, findErr))
	}
	if existing == nil {
		return r.reconcileCreate(ctx, logger, kc, kclient)
	}
	return r.reconcileExisting(ctx, logger, kc, kclient, existing)
}

// reconcileCreate provisions the client when the clientId lookup reported it
// absent. CreateClient tolerates a 409 (a concurrent actor created the same
// clientId in the race window after the lookup): on that conflict the client is
// re-resolved and re-evaluated against the claim model rather than seized.
func (r *ClientReconciler) reconcileCreate(ctx context.Context, logger logr.Logger, kc ClientClient, kclient *keycloakv1alpha1.Client) (ctrl.Result, error) {
	uuid, err := kc.CreateClient(ctx, r.desiredClient(kclient))
	recordKeycloakAPI(opCreateClient, ignoreConflict(err))
	if keycloak.IsConflict(err) {
		existing, findErr := kc.FindClientByClientID(ctx, kclient.Spec.ClientID)
		recordKeycloakAPI(opFindClientByClientID, findErr)
		if findErr != nil {
			return r.fail(ctx, kclient, fmt.Errorf("re-resolving Keycloak client after create conflict for %q: %w", kclient.Spec.ClientID, findErr))
		}
		if existing == nil {
			return r.fail(ctx, kclient, fmt.Errorf("conflict creating Keycloak client %q but no such client is present", kclient.Spec.ClientID))
		}
		return r.reconcileExisting(ctx, logger, kc, kclient, existing)
	}
	if err != nil {
		return r.fail(ctx, kclient, fmt.Errorf("creating Keycloak client %q: %w", kclient.Spec.ClientID, err))
	}
	kclient.Status.Created = true
	kclient.Status.Adopted = false
	kclient.Status.ClientUUID = uuid
	return r.convergeThenSucceed(ctx, logger, kc, kclient, uuid, nil, true, ReasonCreated,
		fmt.Sprintf("created Keycloak client %q", kclient.Spec.ClientID))
}

// reconcileExisting handles a clientId that already exists in the realm. When
// this CR already owns it (status.Created/Adopted) it verifies the immutable UUID
// still matches status.ClientUUID — a mismatch means the original was deleted and
// a foreign client recreated at the same clientId, a Conflict rather than a silent
// seizure. Otherwise it adopts (spec.adopt) and converges, or records a terminal
// Conflict without touching the foreign client.
func (r *ClientReconciler) reconcileExisting(ctx context.Context, logger logr.Logger, kc ClientClient, kclient *keycloakv1alpha1.Client, existing *keycloak.OIDCClient) (ctrl.Result, error) {
	if got, want := keycloak.ClientProtocol(existing), clientProtocol(kclient); got != want {
		// Keycloak does not change a client's protocol, so converging it would
		// program the wrong settings and mappers onto the client.
		message := fmt.Sprintf("Keycloak client %q has protocol %s, but spec.type %s needs protocol %s; the client is not reconciled", kclient.Spec.ClientID, got, kclient.Spec.Type, want)
		return r.recordConflict(ctx, logger, kclient, message)
	}
	if !kclient.Status.Created && !kclient.Status.Adopted && existing.Attributes[keycloak.OwnerUIDAttr] == string(kclient.UID) {
		// The client carries this resource's UID: this resource created it, and
		// the status write that recorded the create was lost. Claim it as created.
		kclient.Status.Created = true
		kclient.Status.ClientUUID = existing.ID
		return r.convergeThenSucceed(ctx, logger, kc, kclient, existing.ID, existing, false, ReasonCreated,
			fmt.Sprintf("reconciled Keycloak client %q, which carries this resource's %s attribute", kclient.Spec.ClientID, keycloak.OwnerUIDAttr))
	}
	if kclient.Status.Created || kclient.Status.Adopted {
		if kclient.Status.ClientUUID != "" && kclient.Status.ClientUUID != existing.ID {
			message := fmt.Sprintf("Keycloak client %q now has UUID %q but this resource provisioned UUID %q; the client was replaced out of band and is not reconciled or deleted", kclient.Spec.ClientID, existing.ID, kclient.Status.ClientUUID)
			return r.recordConflict(ctx, logger, kclient, message)
		}
		kclient.Status.ClientUUID = existing.ID
		reason := ReasonCreated
		if kclient.Status.Adopted {
			reason = ReasonAdopted
		}
		return r.convergeThenSucceed(ctx, logger, kc, kclient, existing.ID, existing, false, reason,
			fmt.Sprintf("reconciled Keycloak client %q", kclient.Spec.ClientID))
	}

	if kclient.Spec.Adopt {
		kclient.Status.Created = false
		kclient.Status.Adopted = true
		kclient.Status.ClientUUID = existing.ID
		return r.convergeThenSucceed(ctx, logger, kc, kclient, existing.ID, existing, false, ReasonAdopted,
			fmt.Sprintf("adopted existing Keycloak client %q", kclient.Spec.ClientID))
	}

	message := fmt.Sprintf("Keycloak client %q already exists and was not created by this resource; set spec.adopt to claim it", kclient.Spec.ClientID)
	return r.recordConflict(ctx, logger, kclient, message)
}

// convergeThenSucceed converges the managed client fields, roles, mapper, and
// confidential secret delivery (in that order), then marks Ready. It is the
// single funnel every claim-model success path runs.
func (r *ClientReconciler) convergeThenSucceed(ctx context.Context, logger logr.Logger, kc ClientClient, kclient *keycloakv1alpha1.Client, clientUUID string, existing *keycloak.OIDCClient, created bool, reason, message string) (ctrl.Result, error) {
	beforeUUID := kclient.Status.ClientUUID

	updated, err := r.updateClient(ctx, kc, kclient, clientUUID, existing)
	if err != nil {
		return r.fail(ctx, kclient, err)
	}
	if err := r.ensureClientRoles(ctx, kc, kclient, clientUUID); err != nil {
		return r.fail(ctx, kclient, err)
	}
	if err := r.ensureRoleMapper(ctx, kc, kclient, clientUUID); err != nil {
		return r.fail(ctx, kclient, err)
	}
	audienceChanged, err := r.ensureAudienceMapper(ctx, kc, kclient, clientUUID)
	if audienceChanged {
		// Stamp the completed mutation before a later failure is returned.
		updated = true
	}
	if err != nil {
		if updated || created {
			r.stampMutation(kclient)
		}
		return r.fail(ctx, kclient, err)
	}
	ownedChanged, err := r.ensureOwnedMappers(ctx, kc, kclient, clientUUID)
	if ownedChanged {
		updated = true
	}
	if err != nil {
		if updated || created {
			r.stampMutation(kclient)
		}
		return r.fail(ctx, kclient, err)
	}
	if err := r.deliverClientSecret(ctx, kc, kclient, clientUUID); err != nil {
		return r.fail(ctx, kclient, err)
	}
	r.ensureOwnerMarker(ctx, kc, kclient, clientUUID, existing)
	if created || updated {
		r.stampMutation(kclient)
	}
	now := metav1.Now()
	kclient.Status.LastValidatedTime = &now
	extraChanged := beforeUUID != kclient.Status.ClientUUID
	return r.succeed(ctx, logger, kclient, reason, message, extraChanged)
}

// recordConflict sets a terminal Conflict condition and emits a Warning, writing
// status only on a change so an already-recorded conflict does not spin a loop.
func (r *ClientReconciler) recordConflict(ctx context.Context, logger logr.Logger, kclient *keycloakv1alpha1.Client, message string) (ctrl.Result, error) {
	changed := setConflict(&kclient.Status.Conditions, message, kclient.Generation)
	changed = changed || kclient.Status.ObservedGeneration != kclient.Generation
	if !changed {
		return ctrl.Result{}, nil
	}
	r.Recorder.Event(kclient, corev1.EventTypeWarning, ReasonConflict, message)
	logger.Info("Client conflict", "clientId", kclient.Spec.ClientID)
	if err := r.updateStatus(ctx, kclient); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// desiredClient builds the client representation to create from the spec. A
// public client is created with the PKCE S256 attribute so its authorization-code
// flow requires PKCE by default (the platform public-client guardrail,
// keycloak-clients.md); a confidential client carries no PKCE attribute. A saml
// client is created with protocol saml and its SAML settings, and none of the
// OIDC fields.
func (r *ClientReconciler) desiredClient(kclient *keycloakv1alpha1.Client) keycloak.OIDCClient {
	f := clientFields(kclient)
	c := keycloak.OIDCClient{
		ClientID:               kclient.Spec.ClientID,
		Name:                   kclient.Name,
		Enabled:                *f.Enabled,
		RedirectURIs:           *f.RedirectURIs,
		Description:            *f.Description,
		StandardFlowEnabled:    f.StandardFlowEnabled,
		FullScopeAllowed:       f.FullScopeAllowed,
		ServiceAccountsEnabled: f.ServiceAccountsEnabled,
		Attributes:             f.Attributes,
	}
	if isSAML(kclient) {
		c.Protocol = keycloak.ProtocolSAML
	}
	if f.PublicClient != nil {
		c.PublicClient = *f.PublicClient
	}
	if f.WebOrigins != nil {
		c.WebOrigins = *f.WebOrigins
	}
	// The owner marker goes in the create itself, so the client never exists
	// without the record that this resource created it.
	c.Attributes[keycloak.OwnerUIDAttr] = string(kclient.UID)
	return c
}

// ensureOwnerMarker writes the OwnerUIDAttr attribute on a client this resource
// created when the client lacks it: a client created before the marker
// existed, or one whose attribute was removed out of band. An adopted client is
// never marked. existing is the client as read, or nil when this reconcile just
// created it with the marker. The marker records ownership, not declared state,
// so writing it is not stamped as a mutation, and a failure to write it is
// logged and counted but does not make the resource unready: status still
// records the create, and the next reconcile tries again.
func (r *ClientReconciler) ensureOwnerMarker(ctx context.Context, kc ClientClient, kclient *keycloakv1alpha1.Client, clientUUID string, existing *keycloak.OIDCClient) {
	if !kclient.Status.Created || existing == nil || existing.Attributes[keycloak.OwnerUIDAttr] == string(kclient.UID) {
		return
	}
	err := kc.UpdateClientFields(ctx, clientUUID, keycloak.ClientFields{
		Attributes: map[string]string{keycloak.OwnerUIDAttr: string(kclient.UID)},
	})
	recordKeycloakAPI(opSetClientOwnerMarker, err)
	if err != nil {
		log.FromContext(ctx).Error(err, "marking Keycloak client as created by this resource",
			"clientId", kclient.Spec.ClientID, "attribute", keycloak.OwnerUIDAttr)
	}
}

// standardFlow is spec.standardFlow, on when omitted.
func standardFlow(kclient *keycloakv1alpha1.Client) bool {
	return kclient.Spec.StandardFlow == nil || *kclient.Spec.StandardFlow
}

// fullScopeAllowed is spec.fullScopeAllowed, on when omitted.
func fullScopeAllowed(kclient *keycloakv1alpha1.Client) bool {
	return kclient.Spec.FullScopeAllowed == nil || *kclient.Spec.FullScopeAllowed
}

// isSAML reports whether the client is of type saml.
func isSAML(kclient *keycloakv1alpha1.Client) bool {
	return kclient.Spec.Type == keycloakv1alpha1.ClientTypeSAML
}

// clientProtocol is the Keycloak protocol spec.type needs.
func clientProtocol(kclient *keycloakv1alpha1.Client) string {
	if isSAML(kclient) {
		return keycloak.ProtocolSAML
	}
	return keycloak.ProtocolOpenIDConnect
}

// clientAttributes returns the managed client attributes to set and to
// remove: a saml client's SAML settings, or an OIDC client's token attributes.
func clientAttributes(kclient *keycloakv1alpha1.Client) (set map[string]string, remove []string) {
	if isSAML(kclient) {
		return samlAttributes(kclient), nil
	}
	return tokenAttributes(kclient)
}

// samlAttributes returns the client attributes of a saml client's
// spec.saml, each setting at its documented default when omitted.
func samlAttributes(kclient *keycloakv1alpha1.Client) map[string]string {
	s := kclient.Spec.SAML
	if s == nil {
		s = &keycloakv1alpha1.SAMLSettings{}
	}
	on := func(b *bool) bool { return b == nil || *b }
	nameID := string(s.NameIDFormat)
	if nameID == "" {
		nameID = "username"
	}
	return map[string]string{
		keycloak.SAMLClientSignatureAttr:    strconv.FormatBool(on(s.ClientSignatureRequired)),
		keycloak.SAMLServerSignatureAttr:    strconv.FormatBool(on(s.SignDocuments)),
		keycloak.SAMLAssertionSignatureAttr: strconv.FormatBool(s.SignAssertions),
		keycloak.SAMLForcePostBindingAttr:   strconv.FormatBool(on(s.ForcePostBinding)),
		keycloak.SAMLNameIDFormatAttr:       nameID,
	}
}

// tokenAttributes returns the managed client attributes to set and to remove:
// the PKCE code-challenge method, S256 on a public client and removed from a
// confidential one; the device grant, "true" when spec.deviceAuthorizationGrant
// and removed otherwise; and the access token lifespan in whole seconds when
// spec.accessTokenLifespan is set, removed otherwise.
func tokenAttributes(kclient *keycloakv1alpha1.Client) (set map[string]string, remove []string) {
	set = map[string]string{}
	if kclient.Spec.Type == keycloakv1alpha1.ClientTypePublic {
		set[keycloak.PKCECodeChallengeMethodAttr] = keycloak.PKCEMethodS256
	} else {
		remove = append(remove, keycloak.PKCECodeChallengeMethodAttr)
	}
	if kclient.Spec.DeviceAuthorizationGrant {
		set[keycloak.DeviceAuthorizationGrantAttr] = "true"
	} else {
		remove = append(remove, keycloak.DeviceAuthorizationGrantAttr)
	}
	if d := kclient.Spec.AccessTokenLifespan; d != nil {
		set[keycloak.AccessTokenLifespanAttr] = strconv.FormatInt(int64(d.Duration/time.Second), 10)
	} else {
		remove = append(remove, keycloak.AccessTokenLifespanAttr)
	}
	return set, remove
}

// updateClient converges the managed fields (type, redirect URIs, web origins,
// enabled, and the PKCE code-challenge attribute) of an existing client losslessly
// via UpdateClientFields, which preserves every unmanaged ClientRepresentation key
// (protocol, service-account flags, default scopes, and any non-PKCE attributes).
// A public client gets the S256 PKCE attribute MERGED in; a confidential client
// gets that attribute actively REMOVED so an adopted/pre-existing confidential
// client carrying a stale S256 converges to no-PKCE (rather than keeping a stale
// PKCE requirement the merge-only path would never clear).
//
// A saml client converges enabled, redirect URIs, description, full scope and
// its SAML settings. The OIDC fields, publicClient and webOrigins among them,
// are left as they are: Keycloak does not use them for a SAML client.
func (r *ClientReconciler) updateClient(ctx context.Context, kc ClientClient, kclient *keycloakv1alpha1.Client, clientUUID string, existing *keycloak.OIDCClient) (bool, error) {
	if existing != nil && clientMatchesDesired(existing, kclient) {
		return false, nil
	}
	err := kc.UpdateClientFields(ctx, clientUUID, clientFields(kclient))
	recordKeycloakAPI(opUpdateClient, err)
	if err != nil {
		return false, fmt.Errorf("updating Keycloak client %q: %w", kclient.Spec.ClientID, err)
	}
	return true, nil
}

// clientFields returns the managed fields of the client: the fields
// desiredClient creates it with and updateClient converges. A field left nil
// is not managed for this client.
func clientFields(kclient *keycloakv1alpha1.Client) keycloak.ClientFields {
	enabled := true
	redirects := append([]string(nil), kclient.Spec.RedirectURIs...)
	desc := kclient.Spec.Description
	fullScope := fullScopeAllowed(kclient)
	fields := keycloak.ClientFields{
		Enabled:          &enabled,
		RedirectURIs:     &redirects,
		Description:      &desc, // always send: corrects drift, clears when empty
		FullScopeAllowed: &fullScope,
	}
	// A confidential client gets any stale PKCE code-challenge attribute
	// actively cleared, so an adopted client that previously required PKCE
	// converges to no-PKCE; the device grant and the token lifespan are cleared
	// the same way when the spec leaves them out.
	fields.Attributes, fields.RemoveAttributes = clientAttributes(kclient)
	if isSAML(kclient) {
		return fields
	}
	public := kclient.Spec.Type == keycloakv1alpha1.ClientTypePublic
	origins := append([]string(nil), kclient.Spec.WebOrigins...)
	standard := standardFlow(kclient)
	fields.PublicClient = &public
	fields.WebOrigins = &origins
	fields.StandardFlowEnabled = &standard
	// An omitted serviceAccounts leaves Keycloak's flag alone: turning it off
	// deletes the service account user and its grants.
	if sa := kclient.Spec.ServiceAccounts; sa != nil {
		v := *sa
		fields.ServiceAccountsEnabled = &v
	}
	return fields
}

// clientMatchesDesired reports whether existing already has every managed
// field of clientFields. A flag Keycloak did not report is read as its
// default: on for full scope and the standard flow, off for service accounts.
func clientMatchesDesired(existing *keycloak.OIDCClient, kclient *keycloakv1alpha1.Client) bool {
	f := clientFields(kclient)
	if existing.Enabled != *f.Enabled || existing.Description != *f.Description || !sameStringSet(existing.RedirectURIs, *f.RedirectURIs) {
		return false
	}
	if (existing.FullScopeAllowed == nil || *existing.FullScopeAllowed) != *f.FullScopeAllowed {
		return false
	}
	if f.StandardFlowEnabled != nil && (existing.StandardFlowEnabled == nil || *existing.StandardFlowEnabled) != *f.StandardFlowEnabled {
		return false
	}
	if f.ServiceAccountsEnabled != nil && (existing.ServiceAccountsEnabled != nil && *existing.ServiceAccountsEnabled) != *f.ServiceAccountsEnabled {
		return false
	}
	if f.PublicClient != nil && existing.PublicClient != *f.PublicClient {
		return false
	}
	if f.WebOrigins != nil && !sameStringSet(existing.WebOrigins, *f.WebOrigins) {
		return false
	}
	for k, v := range f.Attributes {
		if existing.Attributes[k] != v {
			return false
		}
	}
	for _, k := range f.RemoveAttributes {
		if existing.Attributes[k] != "" {
			return false
		}
	}
	return true
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]int, len(a))
	for _, v := range a {
		seen[v]++
	}
	for _, v := range b {
		if seen[v] == 0 {
			return false
		}
		seen[v]--
	}
	return true
}

// ensureClientRoles ensures every client role declared in spec.clientRoles exists
// on the client (idempotent create-if-absent). The role name IS the groups-claim
// value the role mapper emits, so the role set is the claim vocabulary
// the project client exposes.
func (r *ClientReconciler) ensureClientRoles(ctx context.Context, kc ClientClient, kclient *keycloakv1alpha1.Client, clientUUID string) error {
	for _, ref := range kclient.Spec.ClientRoles {
		_, err := kc.EnsureClientRole(ctx, clientUUID, keycloak.ClientRole{Name: ref.Role})
		recordKeycloakAPI(opCreateClientRole, err)
		if err != nil {
			return fmt.Errorf("ensuring client role %q on Keycloak client %q: %w", ref.Role, kclient.Spec.ClientID, err)
		}
	}
	return nil
}

// ensureRoleMapper ensures the oidc-usermodel-client-role-mapper exists on the
// client, configured to emit this client's own client-role names into the shared
// groups claim — the mechanism that surfaces a role group's conferred client role
// (the my-project-{owner,editor,viewer} claim value) on login. It is the
// per-client analog of the platform's quay-client-roles mapper. A saml client
// has no token claims, so it is skipped.
func (r *ClientReconciler) ensureRoleMapper(ctx context.Context, kc ClientClient, kclient *keycloakv1alpha1.Client, clientUUID string) error {
	if isSAML(kclient) {
		return nil
	}
	err := kc.EnsureClientRoleMapper(ctx, clientUUID, clientRoleMapperName, kclient.Spec.ClientID, groupsClaimName)
	recordKeycloakAPI(opEnsureClientRoleMapper, err)
	if err != nil {
		return fmt.Errorf("ensuring client-role mapper on Keycloak client %q: %w", kclient.Spec.ClientID, err)
	}
	return nil
}

// ensureAudienceMapper ensures the own-audience oidc-audience-mapper, which
// puts this client's clientId in the access token's aud, when spec.ownAudience
// is set, and deletes a mapper of that name when it is not. It reports whether
// it changed Keycloak. A saml client has no access token, so it is skipped.
func (r *ClientReconciler) ensureAudienceMapper(ctx context.Context, kc ClientClient, kclient *keycloakv1alpha1.Client, clientUUID string) (bool, error) {
	if isSAML(kclient) {
		return false, nil
	}
	if !kclient.Spec.OwnAudience {
		deleted, err := kc.DeleteProtocolMapperByName(ctx, clientUUID, audienceMapperName)
		recordKeycloakAPI(opDeleteAudienceMapper, err)
		if err != nil {
			return false, fmt.Errorf("deleting audience mapper on Keycloak client %q: %w", kclient.Spec.ClientID, err)
		}
		return deleted, nil
	}
	changed, err := kc.EnsureProtocolMapper(ctx, clientUUID, keycloak.ProtocolMapper{
		Name:           audienceMapperName,
		Protocol:       keycloak.ProtocolOpenIDConnect,
		ProtocolMapper: keycloak.ProtocolMapperAudience,
		Config:         keycloak.AudienceMapperConfig(kclient.Spec.ClientID),
	})
	recordKeycloakAPI(opEnsureAudienceMapper, err)
	if err != nil {
		return changed, fmt.Errorf("ensuring audience mapper on Keycloak client %q: %w", kclient.Spec.ClientID, err)
	}
	return changed, nil
}

// desiredOwnedMappers returns the protocol mappers spec.audiences,
// spec.userAttributeClaims and spec.saml ask for, keyed by name.
func desiredOwnedMappers(kclient *keycloakv1alpha1.Client) map[string]keycloak.ProtocolMapper {
	desired := map[string]keycloak.ProtocolMapper{}
	for _, aud := range kclient.Spec.Audiences {
		name := ownedAudienceMapperPrefix + aud
		desired[name] = keycloak.ProtocolMapper{
			Name:           name,
			Protocol:       keycloak.ProtocolOpenIDConnect,
			ProtocolMapper: keycloak.ProtocolMapperAudience,
			Config:         keycloak.CustomAudienceMapperConfig(aud),
		}
	}
	for _, c := range kclient.Spec.UserAttributeClaims {
		name := ownedClaimMapperPrefix + c.Claim
		desired[name] = keycloak.ProtocolMapper{
			Name:           name,
			Protocol:       keycloak.ProtocolOpenIDConnect,
			ProtocolMapper: keycloak.ProtocolMapperUserAttribute,
			Config:         keycloak.UserAttributeMapperConfig(c.Attribute, c.Claim, c.Aggregate, c.Multivalued),
		}
	}
	if s := kclient.Spec.SAML; s != nil {
		for _, a := range s.Attributes {
			name := ownedSAMLAttributeMapperPrefix + a.AttributeName
			format := string(a.NameFormat)
			if format == "" {
				format = keycloak.SAMLNameFormatBasic
			}
			desired[name] = keycloak.ProtocolMapper{
				Name:           name,
				Protocol:       keycloak.ProtocolSAML,
				ProtocolMapper: keycloak.ProtocolMapperSAMLUserProperty,
				Config:         keycloak.SAMLUserPropertyMapperConfig(a.UserProperty, a.AttributeName, a.FriendlyName, format),
			}
		}
		if g := s.GroupsAttribute; g != "" {
			name := ownedSAMLGroupsMapperPrefix + g
			desired[name] = keycloak.ProtocolMapper{
				Name:           name,
				Protocol:       keycloak.ProtocolSAML,
				ProtocolMapper: keycloak.ProtocolMapperSAMLGroupMembership,
				Config:         keycloak.SAMLGroupMembershipMapperConfig(g),
			}
		}
	}
	return desired
}

// ownedMapperName reports whether a protocol mapper of this name is one the
// reconciler owns for spec.audiences, spec.userAttributeClaims or spec.saml.
func ownedMapperName(name string) bool {
	for _, prefix := range []string{ownedAudienceMapperPrefix, ownedClaimMapperPrefix, ownedSAMLAttributeMapperPrefix, ownedSAMLGroupsMapperPrefix} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// ensureOwnedMappers converges the protocol mappers the reconciler owns for
// spec.audiences, spec.userAttributeClaims and spec.saml: it creates a missing one,
// corrects a drifted one, and deletes an owned one the spec no longer lists.
// A mapper whose name lacks an owned prefix is never touched. It reports
// whether it changed Keycloak.
func (r *ClientReconciler) ensureOwnedMappers(ctx context.Context, kc ClientClient, kclient *keycloakv1alpha1.Client, clientUUID string) (bool, error) {
	desired := desiredOwnedMappers(kclient)
	names := make([]string, 0, len(desired))
	for name := range desired {
		names = append(names, name)
	}
	sort.Strings(names)
	changed := false
	for _, name := range names {
		c, err := kc.EnsureProtocolMapper(ctx, clientUUID, desired[name])
		recordKeycloakAPI(opEnsureOwnedMapper, err)
		changed = changed || c
		if err != nil {
			return changed, fmt.Errorf("ensuring protocol mapper %q on Keycloak client %q: %w", name, kclient.Spec.ClientID, err)
		}
	}
	mappers, err := kc.ListProtocolMappers(ctx, clientUUID)
	recordKeycloakAPI(opListProtocolMappers, err)
	if err != nil {
		return changed, fmt.Errorf("listing protocol mappers on Keycloak client %q: %w", kclient.Spec.ClientID, err)
	}
	for _, m := range mappers {
		if !ownedMapperName(m.Name) {
			continue
		}
		if _, ok := desired[m.Name]; ok {
			continue
		}
		err := kc.DeleteProtocolMapper(ctx, clientUUID, m.ID)
		recordKeycloakAPI(opDeleteOwnedMapper, err)
		if err != nil {
			return changed, fmt.Errorf("deleting protocol mapper %q on Keycloak client %q: %w", m.Name, kclient.Spec.ClientID, err)
		}
		changed = true
	}
	return changed, nil
}

// deliverClientSecret delivers a confidential client's generated secret to the
// Secret named by spec.secretRef in the resource's own namespace, generate-once:
// it creates the Secret only when absent and never overwrites an existing one, so
// the value stays stable across reconciles (the Runtime Secret Handling
// guardrail, mirroring the quay-oidc bootstrap). A public client carries no
// secret, so this is a no-op for it.
func (r *ClientReconciler) deliverClientSecret(ctx context.Context, kc ClientClient, kclient *keycloakv1alpha1.Client, clientUUID string) error {
	if kclient.Spec.Type != keycloakv1alpha1.ClientTypeConfidential {
		return nil
	}
	ref := kclient.Spec.SecretRef
	if ref == nil {
		// The spec CEL validation requires secretRef for a confidential client; this
		// guard is defense-in-depth so a missing ref fails the reconcile rather than
		// panicking.
		return fmt.Errorf("confidential Keycloak client %q has no spec.secretRef to deliver its secret into", kclient.Spec.ClientID)
	}

	// Generate-once: if the delivered Secret already carries a non-empty value at
	// the requested key, leave it untouched (the value must stay stable across
	// reconciles per the Runtime Secret Handling guardrail). But a Secret that
	// already exists WITHOUT the requested key is NOT delivered: creating it again
	// returns AlreadyExists, which must not be mistaken for success — that would
	// mark the client Ready while the consumer never received its secret. Surface
	// that as an error so an operator resolves the collision (a foreign Secret
	// occupying the name) rather than silently reporting a non-delivery as done.
	key := types.NamespacedName{Namespace: kclient.Namespace, Name: ref.Name}
	existing := &corev1.Secret{}
	getErr := r.APIReader.Get(ctx, key, existing)
	switch {
	case getErr == nil:
		// The Secret must be one THIS Client owns (controller owner-reference
		// by UID) before it is accepted as delivered — otherwise a name/key collision
		// with a foreign Secret that happens to carry the same key would make the
		// resource report Ready while consumers receive the wrong secret. A foreign
		// Secret (no matching owner reference) is a collision the operator must
		// resolve, whether or not it carries the key.
		if !ownedBy(existing, kclient) {
			return fmt.Errorf("client-secret Secret %s/%s exists but is not owned by this Client; refusing to treat a foreign Secret as the delivered client secret", key.Namespace, key.Name)
		}
		if v, ok := existing.Data[ref.Key]; ok && len(v) > 0 {
			return nil
		}
		return fmt.Errorf("client-secret Secret %s/%s is owned by this Client but is missing a non-empty %q key", key.Namespace, key.Name, ref.Key)
	case !apierrors.IsNotFound(getErr):
		return fmt.Errorf("checking delivered client-secret Secret %s/%s: %w", key.Namespace, key.Name, getErr)
	}

	secret, err := kc.GetClientSecret(ctx, clientUUID)
	recordKeycloakAPI(opGetClientSecret, err)
	if err != nil {
		return fmt.Errorf("reading generated secret for Keycloak client %q: %w", kclient.Spec.ClientID, err)
	}
	if secret.Value == "" {
		return fmt.Errorf("empty client secret returned by Keycloak for client %q", kclient.Spec.ClientID)
	}

	delivered := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: kclient.Namespace, Name: ref.Name},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{ref.Key: []byte(secret.Value)},
	}
	if err := controllerutil.SetControllerReference(kclient, delivered, r.Scheme()); err != nil {
		return fmt.Errorf("setting owner reference on delivered client-secret Secret: %w", err)
	}
	if err := r.Create(ctx, delivered); err != nil {
		// AlreadyExists here means a Secret of that name appeared between the get
		// above and this create. Since the get found no usable key, this Secret is
		// not one this reconciler delivered — surface the collision rather than
		// reporting a non-delivery as success.
		return fmt.Errorf("delivering client secret to Secret %s/%s: %w", key.Namespace, key.Name, err)
	}
	return nil
}

// ownedBy reports whether secret carries a controller owner reference pointing at
// this Client (matched by UID), i.e. it is a Secret this CR delivered
// rather than a foreign Secret that merely shares the name.
func ownedBy(secret *corev1.Secret, kclient *keycloakv1alpha1.Client) bool {
	for _, ref := range secret.OwnerReferences {
		if ref.UID == kclient.UID && ref.Kind == "Client" {
			return true
		}
	}
	return false
}

// reconcileDelete runs the finalizer. Per the claim model the Keycloak client is
// deleted only when this CR CREATED it (status.Created); an adopted client is
// released (the finalizer drops without deleting), so removing a CR that merely
// claimed a pre-existing client never destroys it. A never-provisioned CR
// (rejected, blocked, missing credential, or an unresolved Conflict) drops the
// finalizer with no Keycloak cleanup. Before deleting, the client's current UUID
// is verified against status.ClientUUID so a foreign client recreated at the same
// clientId out of band is released, not deleted. The delivered client-secret
// Secret is garbage-collected by its owner reference, so it needs no explicit
// cleanup here.
func (r *ClientReconciler) reconcileDelete(ctx context.Context, logger logr.Logger, kclient *keycloakv1alpha1.Client) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(kclient, clientFinalizer) {
		return ctrl.Result{}, nil
	}
	if kclient.Spec.DeletionPolicy == keycloakv1alpha1.DeletionPolicyOrphan {
		r.Recorder.Event(kclient, corev1.EventTypeNormal, ReasonReleased,
			fmt.Sprintf("orphaned Keycloak client %q (deletionPolicy Orphan; nothing removed from Keycloak)", kclient.Spec.ClientID))
		return r.removeFinalizer(ctx, kclient)
	}

	// Only a client this CR created, or an adopted client explicitly set to
	// deletionPolicy Delete, needs a Keycloak-side delete. Other adopted or
	// never-created clients (rejected, blocked, conflict, or merely claimed) have
	// no client this CR owns to delete — drop the finalizer immediately rather than
	// resolving an instance + credential that may never resolve. A Client with
	// no record of a create or adoption first consults the owner marker, in case
	// the status write that recorded its create was lost (deleteIfMarked).
	deleteAdopted := kclient.Spec.DeletionPolicy == keycloakv1alpha1.DeletionPolicyDelete && kclient.Status.Adopted
	if !kclient.Status.Created && !deleteAdopted {
		if !kclient.Status.Adopted {
			return r.deleteIfMarked(ctx, kclient)
		}
		return r.removeFinalizer(ctx, kclient)
	}

	instance, result, err := r.resolveInstance(ctx, kclient)
	if instance == nil {
		return result, err
	}

	cred, err := resolveCredential(ctx, r.APIReader, r.Namespace, instance.Spec.CredentialsSecretRef)
	if err != nil {
		return r.handleCredentialError(ctx, kclient, err)
	}
	if err := keycloak.ValidateCABundle(instance.Spec.CABundle); err != nil {
		r.Recorder.Event(kclient, corev1.EventTypeWarning, ReasonKeycloakError, err.Error())
		return ctrl.Result{}, err
	}

	kc := r.NewClient(cred, instance.Spec.URL, instance.Spec.Realm, instance.Spec.CABundle)

	// Verify the client currently at the clientId is still the one this CR created
	// (UUID match) before deleting. If it is gone there is nothing to do; if its
	// UUID no longer matches, a foreign client was recreated at the same clientId —
	// release it without deletion rather than destroying another actor's client.
	current, getErr := kc.FindClientByClientID(ctx, kclient.Spec.ClientID)
	recordKeycloakAPI(opFindClientByClientID, getErr)
	if getErr != nil {
		r.Recorder.Event(kclient, corev1.EventTypeWarning, ReasonKeycloakError,
			fmt.Sprintf("verifying Keycloak client %q before cleanup: %v", kclient.Spec.ClientID, getErr))
		return ctrl.Result{}, fmt.Errorf("verifying Keycloak client %q before cleanup: %w", kclient.Spec.ClientID, getErr)
	}
	if current == nil {
		return r.removeFinalizer(ctx, kclient)
	}
	if kclient.Status.ClientUUID != "" && current.ID != kclient.Status.ClientUUID {
		r.Recorder.Event(kclient, corev1.EventTypeNormal, ReasonReleased,
			fmt.Sprintf("released Keycloak client %q without changes (UUID %q no longer matches the provisioned UUID %q; replaced out of band)", kclient.Spec.ClientID, current.ID, kclient.Status.ClientUUID))
		return r.removeFinalizer(ctx, kclient)
	}

	// Delete by the verified UUID, not the clientId: a fresh by-clientId lookup
	// here would reopen the TOCTOU window where a foreign client recreated at the
	// same clientId between the verification above and the delete could be deleted.
	// An already-absent UUID (a concurrent delete won) is treated as success.
	delErr := kc.DeleteClient(ctx, current.ID)
	recordKeycloakAPI(opDeleteClient, ignoreNotFound(delErr))
	if delErr != nil && !keycloak.IsNotFound(delErr) {
		r.Recorder.Event(kclient, corev1.EventTypeWarning, ReasonKeycloakError,
			fmt.Sprintf("deleting Keycloak client %q: %v", kclient.Spec.ClientID, delErr))
		return ctrl.Result{}, fmt.Errorf("deleting Keycloak client %q: %w", kclient.Spec.ClientID, delErr)
	}

	r.Recorder.Event(kclient, corev1.EventTypeNormal, "Deleted",
		fmt.Sprintf("deleted Keycloak client %q", kclient.Spec.ClientID))
	return r.removeFinalizer(ctx, kclient)
}

// deleteIfMarked runs the finalizer of a Client whose status records neither a
// create nor an adoption: never provisioned, in Conflict, or a create whose
// status write was lost. When the Keycloak client at the clientId carries this
// resource's UID in OwnerUIDAttr, this resource created it, and it is deleted
// as a created client. Any other client is left alone. When the Instance or
// credential does not resolve, the marker cannot be read and the finalizer is
// dropped without touching Keycloak, as before the marker existed.
func (r *ClientReconciler) deleteIfMarked(ctx context.Context, kclient *keycloakv1alpha1.Client) (ctrl.Result, error) {
	cleanup, err := resolveMarkerCleanup(ctx, r.Client, r.APIReader, r.Namespace, "Client", kclient, kclient.Spec.InstanceRef)
	if err != nil {
		return ctrl.Result{}, err
	}
	if cleanup == nil {
		return r.removeFinalizer(ctx, kclient)
	}
	kc := r.NewClient(cleanup.cred, cleanup.instance.Spec.URL, cleanup.instance.Spec.Realm, cleanup.instance.Spec.CABundle)
	current, err := kc.FindClientByClientID(ctx, kclient.Spec.ClientID)
	recordKeycloakAPI(opFindClientByClientID, err)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("reading Keycloak client %q before cleanup: %w", kclient.Spec.ClientID, err)
	}
	if current == nil || current.Attributes[keycloak.OwnerUIDAttr] != string(kclient.UID) {
		return r.removeFinalizer(ctx, kclient)
	}
	delErr := kc.DeleteClient(ctx, current.ID)
	recordKeycloakAPI(opDeleteClient, ignoreNotFound(delErr))
	if delErr != nil && !keycloak.IsNotFound(delErr) {
		r.Recorder.Event(kclient, corev1.EventTypeWarning, ReasonKeycloakError,
			fmt.Sprintf("deleting Keycloak client %q: %v", kclient.Spec.ClientID, delErr))
		return ctrl.Result{}, fmt.Errorf("deleting Keycloak client %q: %w", kclient.Spec.ClientID, delErr)
	}
	r.Recorder.Event(kclient, corev1.EventTypeNormal, "Deleted",
		fmt.Sprintf("deleted Keycloak client %q, which carries this resource's %s attribute", kclient.Spec.ClientID, keycloak.OwnerUIDAttr))
	return r.removeFinalizer(ctx, kclient)
}

// resolveInstance resolves the Instance referenced by the client's
// instanceRef, enforcing a security.holos.run ReferenceGrant when the reference
// crosses a namespace boundary. Denied/missing/not-ready paths set Ready=False
// and requeue; on success it returns the resolved instance and a zero result.
func (r *ClientReconciler) resolveInstance(ctx context.Context, kclient *keycloakv1alpha1.Client) (*keycloakv1alpha1.Instance, ctrl.Result, error) {
	ref := kclient.Spec.InstanceRef
	instanceNamespace := ref.Namespace
	if instanceNamespace == "" {
		instanceNamespace = kclient.Namespace
	}

	if instanceNamespace != kclient.Namespace {
		allowed, err := referencegrant.Allowed(ctx, r.Client,
			referencegrant.FromRef{
				Group:     keycloakv1alpha1.GroupVersion.Group,
				Kind:      "Client",
				Namespace: kclient.Namespace,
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
			result, rerr := r.notReady(ctx, kclient, ReasonReferenceNotGranted, message)
			return nil, result, rerr
		}
	}

	instance := &keycloakv1alpha1.Instance{}
	key := types.NamespacedName{Namespace: instanceNamespace, Name: ref.Name}
	if err := r.Get(ctx, key, instance); err != nil {
		if apierrors.IsNotFound(err) {
			message := fmt.Sprintf("referenced Instance %s/%s does not exist", instanceNamespace, ref.Name)
			result, rerr := r.notReady(ctx, kclient, ReasonInstanceNotReady, message)
			return nil, result, rerr
		}
		return nil, ctrl.Result{}, fmt.Errorf("resolving Instance %s/%s: %w", instanceNamespace, ref.Name, err)
	}
	if !instanceReady(instance) {
		message := fmt.Sprintf("referenced Instance %s/%s is not Ready", instanceNamespace, ref.Name)
		result, rerr := r.notReady(ctx, kclient, ReasonInstanceNotReady, message)
		return nil, result, rerr
	}
	return instance, ctrl.Result{}, nil
}

// succeed stamps Ready/Programmed/Accepted true, emits a Normal event, and writes
// status only when a condition flipped or observedGeneration advanced.
func (r *ClientReconciler) succeed(ctx context.Context, logger logr.Logger, kclient *keycloakv1alpha1.Client, reason, message string, extraChanged bool) (ctrl.Result, error) {
	validationChanged := true
	changed := markReady(&kclient.Status.Conditions, reason, message, kclient.Generation)
	changed = changed || extraChanged || validationChanged || kclient.Status.ObservedGeneration != kclient.Generation
	if !changed {
		return ctrl.Result{RequeueAfter: keycloakExternalResourceResync}, nil
	}
	r.Recorder.Event(kclient, corev1.EventTypeNormal, reason, message)
	logger.Info("reconciled Client", "clientId", kclient.Spec.ClientID, "reason", reason)
	if err := r.updateStatus(ctx, kclient); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: keycloakExternalResourceResync}, nil
}

func (r *ClientReconciler) stampMutation(kclient *keycloakv1alpha1.Client) {
	now, reason, drift := ctrlshared.MutationStamp(kclient.Status.ObservedGeneration, kclient.Generation, clientReady(kclient), false)
	kclient.Status.LastMutatedTime = &now
	kclient.Status.LastMutationReason = keycloakv1alpha1.MutationReason(reason)
	if drift {
		kclient.Status.LastDriftTime = &now
	}
}

func clientReady(kclient *keycloakv1alpha1.Client) bool {
	return ctrlshared.GenerationReady(kclient.Status.Conditions, ConditionReady, kclient.Generation)
}

// notReady records a recoverable not-ready condition for an unsatisfied
// declarative dependency and requeues on the requeueDependency backoff, writing
// status + emitting a Warning only on a change.
func (r *ClientReconciler) notReady(ctx context.Context, kclient *keycloakv1alpha1.Client, reason, message string) (ctrl.Result, error) {
	if changed := markNotReady(&kclient.Status.Conditions, reason, message, kclient.Generation); changed {
		r.Recorder.Event(kclient, corev1.EventTypeWarning, reason, message)
		if err := r.updateStatus(ctx, kclient); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{RequeueAfter: requeueDependency}, nil
}

// handleCredentialError maps a credential-resolution error to a reconcile result.
func (r *ClientReconciler) handleCredentialError(ctx context.Context, kclient *keycloakv1alpha1.Client, err error) (ctrl.Result, error) {
	if !isMissingCredential(err) {
		return ctrl.Result{}, err
	}
	if changed := markNotReady(&kclient.Status.Conditions, ReasonCredentialsNotFound, err.Error(), kclient.Generation); changed {
		r.Recorder.Event(kclient, corev1.EventTypeWarning, ReasonCredentialsNotFound, err.Error())
		if statusErr := r.updateStatus(ctx, kclient); statusErr != nil {
			return ctrl.Result{}, statusErr
		}
	}
	return ctrl.Result{}, err
}

// fail records a Keycloak error as a False condition + Warning event and returns
// the error so the request requeues with backoff, writing status only on a
// change.
func (r *ClientReconciler) fail(ctx context.Context, kclient *keycloakv1alpha1.Client, err error) (ctrl.Result, error) {
	if changed := markNotReady(&kclient.Status.Conditions, ReasonKeycloakError, err.Error(), kclient.Generation); changed {
		r.Recorder.Event(kclient, corev1.EventTypeWarning, ReasonKeycloakError, err.Error())
		if statusErr := r.updateStatus(ctx, kclient); statusErr != nil {
			log.FromContext(ctx).Error(statusErr, "updating status after Keycloak error")
		}
	}
	return ctrl.Result{}, err
}

// removeFinalizer drops the client finalizer and persists the change.
func (r *ClientReconciler) removeFinalizer(ctx context.Context, kclient *keycloakv1alpha1.Client) (ctrl.Result, error) {
	controllerutil.RemoveFinalizer(kclient, clientFinalizer)
	if err := r.Update(ctx, kclient); err != nil {
		return ctrl.Result{}, fmt.Errorf("removing finalizer: %w", err)
	}
	return ctrl.Result{}, nil
}

// updateStatus stamps observedGeneration and patches the status subresource from
// a live merge base.
func (r *ClientReconciler) updateStatus(ctx context.Context, kclient *keycloakv1alpha1.Client) error {
	base := kclient.DeepCopy()
	kclient.Status.ObservedGeneration = kclient.Generation
	return ctrlshared.PatchStatusFrom(ctx, r.APIReader, r.Client, base, kclient, "Client")
}

// SetupWithManager wires the reconciler into the manager.
func (r *ClientReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.APIReader == nil {
		r.APIReader = mgr.GetAPIReader()
	}
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorderFor("client-controller")
	}
	if r.Namespace == "" {
		r.Namespace = controllerNamespace()
	}
	if r.NewClient == nil {
		r.NewClient = NewClientClient
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&keycloakv1alpha1.Client{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// The delivered confidential-client Secret is NOT Owns-watched: the
		// controller holds only secrets get;create (never list/watch), so it must not
		// establish a cluster-wide Secret informer. The Secret is generate-once and
		// reaped by its owner reference on CR deletion, so no Secret watch is needed.
		// Re-enqueue dependent clients when their referenced Instance changes.
		Watches(
			&keycloakv1alpha1.Instance{},
			handler.EnqueueRequestsFromMapFunc(r.clientsForInstance),
		).
		Complete(r)
}

// clientsForInstance maps a changed Instance to reconcile requests for
// every Client that references it (in its own namespace or cross-namespace).
func (r *ClientReconciler) clientsForInstance(ctx context.Context, obj client.Object) []ctrlreconcile.Request {
	instance, ok := obj.(*keycloakv1alpha1.Instance)
	if !ok {
		return nil
	}
	var clients keycloakv1alpha1.ClientList
	if err := r.List(ctx, &clients); err != nil {
		log.FromContext(ctx).Error(err, "listing Clients to map an Instance change")
		return nil
	}
	var requests []ctrlreconcile.Request
	for i := range clients.Items {
		c := &clients.Items[i]
		refNamespace := c.Spec.InstanceRef.Namespace
		if refNamespace == "" {
			refNamespace = c.Namespace
		}
		if c.Spec.InstanceRef.Name == instance.Name && refNamespace == instance.Namespace {
			requests = append(requests, ctrlreconcile.Request{NamespacedName: types.NamespacedName{Namespace: c.Namespace, Name: c.Name}})
		}
	}
	return requests
}
