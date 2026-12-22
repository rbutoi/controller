package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ClientType is the client type: a public OIDC client (SPA/CLI, no
// secret, PKCE), a confidential OIDC client (authenticated by a delivered
// secret), or a SAML client. It mirrors the public (argocd/kargo) vs
// confidential (quay) distinction in the platform realm (keycloak-clients.md).
//
// +kubebuilder:validation:Enum=public;confidential;saml
type ClientType string

const (
	// ClientTypePublic is a public OIDC client (no client secret, PKCE).
	ClientTypePublic ClientType = "public"
	// ClientTypeConfidential is a confidential OIDC client authenticated
	// by a delivered client secret.
	ClientTypeConfidential ClientType = "confidential"
	// ClientTypeSAML is a SAML 2.0 client, Keycloak protocol saml.
	ClientTypeSAML ClientType = "saml"
)

// SAMLNameIDFormat is the format of the NameID in the subject of a SAML
// assertion, the Keycloak client attribute saml_name_id_format.
//
// +kubebuilder:validation:Enum=username;email;transient;persistent
type SAMLNameIDFormat string

// SAMLAttributeNameFormat is the NameFormat of an attribute in a SAML
// assertion.
//
// +kubebuilder:validation:Enum=Basic;URI Reference;Unspecified
type SAMLAttributeNameFormat string

// SAMLAttribute writes one property of the user into an attribute of the SAML
// assertion through a saml-user-property-mapper.
type SAMLAttribute struct {
	// AttributeName is the Name of the attribute in the assertion, such as
	// http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress. It is
	// the key of the list: one mapper per attribute name.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=200
	AttributeName string `json:"attributeName"`

	// UserProperty is the property of the user the value is read from, such as
	// email, firstName, lastName or username.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	UserProperty string `json:"userProperty"`

	// FriendlyName is the attribute's FriendlyName in the assertion. When
	// omitted the attribute has none.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=255
	FriendlyName string `json:"friendlyName,omitempty"`

	// NameFormat is the attribute's NameFormat: Basic, URI Reference or
	// Unspecified. When omitted it is Basic.
	//
	// +optional
	NameFormat SAMLAttributeNameFormat `json:"nameFormat,omitempty"`
}

// SAMLSettings is the SAML configuration of a client of type saml. Each
// setting is a Keycloak client attribute. When a setting is omitted the
// reconciler converges the attribute to the default this type documents,
// which is Keycloak's default for a new SAML client.
type SAMLSettings struct {
	// ClientSignatureRequired is whether Keycloak requires the service
	// provider to sign its SAML requests, the client attribute
	// saml.client.signature. When omitted it is true. Set it to false for a
	// service provider that sends unsigned AuthnRequests.
	//
	// +optional
	ClientSignatureRequired *bool `json:"clientSignatureRequired,omitempty"`

	// SignDocuments is whether Keycloak signs the whole SAML response, the
	// client attribute saml.server.signature. When omitted it is true.
	//
	// +optional
	SignDocuments *bool `json:"signDocuments,omitempty"`

	// SignAssertions is whether Keycloak signs the assertion inside the SAML
	// response, the client attribute saml.assertion.signature. Default false.
	//
	// +optional
	SignAssertions bool `json:"signAssertions,omitempty"`

	// ForcePostBinding is whether Keycloak always answers with the HTTP-POST
	// binding, the client attribute saml.force.post.binding. When omitted it
	// is true.
	//
	// +optional
	ForcePostBinding *bool `json:"forcePostBinding,omitempty"`

	// NameIDFormat is the format of the subject's NameID, the client attribute
	// saml_name_id_format: username, email, transient or persistent. When
	// omitted it is username.
	//
	// +optional
	NameIDFormat SAMLNameIDFormat `json:"nameIdFormat,omitempty"`

	// Attributes lists properties of the user the reconciler writes into
	// attributes of the assertion, each through a saml-user-property-mapper
	// named holos:attribute:<attributeName>. The reconciler deletes a
	// holos:attribute: mapper whose attribute name is not listed and leaves
	// every other mapper alone. Default empty.
	//
	// +optional
	// +listType=map
	// +listMapKey=attributeName
	// +kubebuilder:validation:MaxItems=32
	Attributes []SAMLAttribute `json:"attributes,omitempty"`

	// GroupsAttribute is the Name of an assertion attribute that lists the
	// user's groups, such as member_of. The reconciler ensures a
	// saml-group-membership-mapper named holos:groups:<groupsAttribute>: one
	// attribute with a value for each group, named by the group's name and
	// not its full path, with NameFormat Basic. It deletes a holos:groups:
	// mapper of any other name. When omitted the assertion lists no groups.
	//
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=200
	GroupsAttribute string `json:"groupsAttribute,omitempty"`
}

// ClientSecretReference names where a confidential client's generated client
// secret is delivered. The reconciler writes a generate-once, create-if-absent
// Secret in the resource's own namespace per the secret-handling guardrail — it
// is never committed, mirroring the platform's quay-oidc bootstrap. It is
// distinct from the spec-level credentialsSecretRef (the admin credential): this
// points at the per-client delivered secret.
type ClientSecretReference struct {
	// Name of the Secret in the resource's namespace to deliver the client secret
	// into.
	//
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Key within the Secret to write the client secret under.
	//
	// +kubebuilder:validation:MinLength=1
	Key string `json:"key"`
}

// UserAttributeClaim maps a Keycloak user attribute into a claim of the
// client's access token through an oidc-usermodel-attribute-mapper.
type UserAttributeClaim struct {
	// Attribute is the user attribute key to read, such as
	// temporal-permissions. Keycloak reads the user's own attribute and, when
	// aggregate is set or the user has none, the attribute of the user's groups
	// and their parent groups, so a group attribute set by a GroupAttribute
	// reaches the token of every member of the group.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	Attribute string `json:"attribute"`

	// Claim is the name of the access token claim the values are written to,
	// such as permissions. It is the key of the list: one mapper per claim.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=200
	Claim string `json:"claim"`

	// Aggregate, when true, joins the values of the attribute from the user and
	// from every group the user is a member of, Keycloak's aggregate.attrs.
	// Default false: the user's own values are used, or else those of the first
	// group that has the attribute.
	//
	// +optional
	Aggregate bool `json:"aggregate,omitempty"`

	// Multivalued, when true, writes the claim as a JSON array of strings even
	// when there is one value. Default false: one value is written as a string.
	//
	// +optional
	Multivalued bool `json:"multivalued,omitempty"`
}

// ClientSpec defines the desired state of a Client: one project
// OIDC client named by its URL, its redirect/web-origin configuration, the
// client roles it defines, the group→groups-claim mapping (via client roles),
// and — for a confidential client — where to deliver the generated secret. A
// client of type saml is a SAML client instead: spec.saml holds its SAML
// settings and attributes, and the OIDC-only fields are refused.
//
// The group→groups-claim mechanism: because Keycloak's Group
// Membership mapper cannot synthesize an arbitrary claim value from a path, a
// role group carries a client-role assignment (see ClientRoles) and the existing
// oidc-usermodel-client-role-mapper emits the role name into the shared groups
// claim (repo precedent in holos/components/keycloak/realm-config/buildplan.cue).
//
// +kubebuilder:validation:XValidation:rule="self.type == 'confidential' ? has(self.secretRef) : !has(self.secretRef)",message="secretRef is required for a confidential client and forbidden for a public or saml client"
// +kubebuilder:validation:XValidation:rule="self.type == 'confidential' || !has(self.serviceAccounts) || !self.serviceAccounts",message="serviceAccounts requires a confidential client"
// +kubebuilder:validation:XValidation:rule="self.type == 'saml' || !has(self.saml)",message="saml requires type saml"
// +kubebuilder:validation:XValidation:rule="self.type != 'saml' || (!has(self.standardFlow) && !has(self.accessTokenLifespan) && !has(self.serviceAccounts) && (!has(self.deviceAuthorizationGrant) || !self.deviceAuthorizationGrant) && (!has(self.ownAudience) || !self.ownAudience))",message="a saml client may not set standardFlow, deviceAuthorizationGrant, accessTokenLifespan, ownAudience or serviceAccounts"
// +kubebuilder:validation:XValidation:rule="self.type != 'saml' || ((!has(self.webOrigins) || size(self.webOrigins) == 0) && (!has(self.clientRoles) || size(self.clientRoles) == 0) && (!has(self.audiences) || size(self.audiences) == 0) && (!has(self.userAttributeClaims) || size(self.userAttributeClaims) == 0))",message="a saml client may not set webOrigins, clientRoles, audiences or userAttributeClaims"
type ClientSpec struct {
	// ClientID is the Keycloak client ID, named by its URL (e.g.
	// https://quay.example.com). It is immutable: it is the client's durable
	// identity in the realm's global client namespace, so the ownership claim and
	// the finalizer always target exactly the client this CR provisioned.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="clientId is immutable"
	ClientID string `json:"clientId"`

	// Type is the client type: public or confidential for an OIDC client, or
	// saml for a SAML client. It is immutable: a public<->confidential
	// transition would strand the per-client artifacts keyed to the prior type
	// (a confidential->public edit would orphan the delivered client-secret
	// Secret; a public->confidential edit would need a freshly generated secret
	// and a redirect/PKCE re-evaluation), and Keycloak does not change a
	// client's protocol, so the type is fixed for the client's life — recreate
	// the resource to change it.
	//
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="type is immutable"
	Type ClientType `json:"type"`

	// InstanceRef references the Instance this client is provisioned in. A
	// cross-namespace reference (Namespace set to a different namespace) is gated
	// by a security.holos.run ReferenceGrant in the instance's namespace. It is
	// immutable: retargeting a provisioned client to another instance would create
	// a second OIDC client in the new realm and orphan the original (the finalizer
	// can no longer reach it), so the target realm is fixed for the client's life.
	//
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="instanceRef is immutable"
	InstanceRef InstanceReference `json:"instanceRef"`

	// RedirectURIs are the allowed OAuth2 redirect URIs for the client.
	//
	// +optional
	// +listType=set
	RedirectURIs []string `json:"redirectUris,omitempty"`

	// WebOrigins are the allowed CORS web origins for the client.
	//
	// +optional
	// +listType=set
	WebOrigins []string `json:"webOrigins,omitempty"`

	// Description is free text propagated to the Keycloak client's native
	// Description attribute. When omitted the client's description converges to
	// empty (the reconciler sends the spec value unconditionally on update, so a
	// console-set description is corrected back to the spec on every reconcile).
	//
	// +optional
	Description string `json:"description,omitempty"`

	// ClientRoles optionally lists the client roles defined on this client — the
	// primitive owner/editor/viewer triad scoped to this one client. A role group
	// (Group) assigns one of these, and the per-client
	// oidc-usermodel-client-role-mapper emits the role name into the shared groups
	// claim (the group→claim mechanism). Each entry's ClientRef is this
	// Client's own metadata.name (the object name, not the URL-shaped
	// clientId — see ClientRoleReference). The role is always defined on THIS
	// client, so an entry's clientId — meaningful only for Group, where it
	// names a foreign target client — is forbidden here: the CEL rule rejects it so
	// an accepted spec never carries a silently-ignored target field.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:XValidation:rule="self.all(r, !has(r.clientId))",message="clientRoles on a Client may not set clientId; a client defines roles on itself (use clientRef naming this client)"
	ClientRoles []ClientRoleReference `json:"clientRoles,omitempty"`

	// StandardFlow is whether the client may use the OAuth 2.0 authorization
	// code flow, Keycloak's "standard flow". When omitted it is on, Keycloak's
	// default for a new client, and the reconciler converges the client to on.
	// Set it to false for a client that signs people in by the device grant
	// alone (deviceAuthorizationGrant), so the client has no redirect at all.
	//
	// +optional
	StandardFlow *bool `json:"standardFlow,omitempty"`

	// DeviceAuthorizationGrant turns on the OAuth 2.0 Device Authorization
	// Grant (RFC 8628) for the client, the Keycloak client attribute
	// oauth2.device.authorization.grant.enabled: a command-line tool shows the
	// person a URL and a code, and the person approves the sign-in in a
	// browser. Default false: the reconciler removes the attribute, so the
	// grant follows Keycloak's default of off. A public client also requires
	// PKCE (S256), and Keycloak applies that to the device grant too, so the
	// client's device authorization request must send a code_challenge.
	//
	// +optional
	DeviceAuthorizationGrant bool `json:"deviceAuthorizationGrant,omitempty"`

	// AccessTokenLifespan is how long an access token issued to this client
	// lives, the Keycloak client attribute access.token.lifespan, in whole
	// seconds, such as 1h. When omitted the attribute is removed and the
	// realm's access token lifespan applies. It must be whole seconds, written
	// in hours, minutes and seconds alone (1h, 90m, 3600s, 1h30m0s), between
	// one minute and one day.
	//
	// +optional
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1m') && duration(self) <= duration('24h')",message="accessTokenLifespan must be between 1m and 24h"
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^([0-9]+[hms])+$`
	// +kubebuilder:validation:MaxLength=32
	AccessTokenLifespan *metav1.Duration `json:"accessTokenLifespan,omitempty"`

	// FullScopeAllowed is Keycloak's "full scope allowed" for the client:
	// whether every role a user holds is in the client's tokens. When omitted
	// it is on, Keycloak's default, and the reconciler converges the client to
	// on. With it off no role of another client is in the scope, so the realm's
	// roles client scope adds no other client, such as account, to the access
	// token's aud: set it to false, with ownAudience, for a client whose access
	// token must name this client alone in aud.
	//
	// +optional
	FullScopeAllowed *bool `json:"fullScopeAllowed,omitempty"`

	// OwnAudience, when true, makes the access token's aud name this client:
	// the reconciler ensures an oidc-audience-mapper named own-audience on the
	// client, with included.client.audience set to clientId, in the access
	// token and token introspection and not in the ID token. A service that
	// accepts this client's access tokens checks aud against clientId. When
	// false the reconciler deletes a mapper of that name, if one is present.
	// Keycloak serializes a single audience as a string.
	//
	// +optional
	OwnAudience bool `json:"ownAudience,omitempty"`

	// ServiceAccounts sets the client's service account, Keycloak's
	// serviceAccountsEnabled. True turns it on, so the client can get an access
	// token for itself with the OAuth 2.0 client credentials grant; Keycloak
	// gives the client a service account user, which a GroupMembership can add
	// to a group through serviceAccountMembers. False turns it off, and Keycloak
	// then deletes the service account user with its roles, group memberships
	// and UUID; turning it on again makes a new user, so the grants do not come
	// back. When omitted the reconciler leaves Keycloak's flag as it is. Only a
	// confidential client may set it to true.
	//
	// +optional
	ServiceAccounts *bool `json:"serviceAccounts,omitempty"`

	// Audiences lists strings the reconciler adds to the access token's aud,
	// such as temporal, each through an oidc-audience-mapper named
	// holos:audience:<value> with included.custom.audience set to the value, in
	// the access token and token introspection and not in the ID token. A
	// value is added as written, whether or not a client of that clientId
	// exists. The reconciler deletes a holos:audience: mapper whose value is not
	// listed and leaves every other mapper alone. Default empty.
	//
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=200
	Audiences []string `json:"audiences,omitempty"`

	// UserAttributeClaims lists user attributes the reconciler writes into
	// claims of the access token, each through an
	// oidc-usermodel-attribute-mapper named holos:claim:<claim>, in the access
	// token and token introspection and not in the ID token or userinfo, with
	// String values. The reconciler deletes a holos:claim: mapper whose claim is
	// not listed and leaves every other mapper alone. Default empty.
	//
	// +optional
	// +listType=map
	// +listMapKey=claim
	// +kubebuilder:validation:MaxItems=16
	UserAttributeClaims []UserAttributeClaim `json:"userAttributeClaims,omitempty"`

	// SAML holds the settings of a client of type saml, and is forbidden for
	// any other type. When omitted on a saml client every setting takes its
	// default.
	//
	// +optional
	SAML *SAMLSettings `json:"saml,omitempty"`

	// SecretRef names where a confidential client's generated secret is delivered
	// (a generate-once Secret in this resource's namespace). It is required for a
	// confidential client and forbidden for a public or saml client (neither
	// carries a secret) — enforced by a CEL validation on this spec, so the
	// type/secretRef pair is always consistent at admission.
	//
	// +optional
	SecretRef *ClientSecretReference `json:"secretRef,omitempty"`

	// CABundle carries PEM-encoded x509 CA certificates the controller trusts in
	// addition to its system store when reaching the Keycloak admin API for this
	// client. Its semantics and serialization are the shared "CABundle convention"
	// documented once in common_types.go: an empty value uses the controller pod's
	// system trust store unchanged. It is the trust anchor for an in-cluster
	// Keycloak signed by the platform's local CA.
	//
	// +optional
	CABundle []byte `json:"caBundle,omitempty"`

	// Adopt opts in to taking ownership of a pre-existing Keycloak client of the
	// same clientId (the claim model, as quay.holos.run's Organization uses it). Default
	// false: because a Keycloak client lives in the realm's single global client
	// namespace while this CR is Kubernetes-namespaced, a client this CR did not
	// create and does not already own is a Conflict (Ready=False, reason Conflict)
	// and is never silently seized or reconfigured. Set adopt: true to deliberately
	// claim and converge such a client. When this resource is deleted, an adopted
	// client is released unless deletionPolicy is Delete.
	//
	// +optional
	Adopt bool `json:"adopt,omitempty"`

	// DeletionPolicy controls how the controller handles the Keycloak client when
	// this resource is deleted. Delete removes the client after verifying the live
	// client still has the UUID recorded in status. Orphan leaves the client
	// untouched. When omitted, a client this resource created is deleted, while an
	// adopted client is released without deleting it.
	//
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// ClientStatus defines the observed state of a Client, following
// the Gateway-API status convention.
type ClientStatus struct {
	// Conditions represent the latest available observations of the client's
	// state.
	//
	// +optional
	// +listType=map
	// +listMapKey=type
	// +patchStrategy=merge
	// +patchMergeKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty" patchStrategy:"merge" patchMergeKey:"type"`

	// ObservedGeneration is the most recent generation observed for this
	// Client by the controller.
	//
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Created records whether this CR created the Keycloak client (true) versus
	// adopted a pre-existing client of the same clientId (false). The finalizer
	// deletes the Keycloak client only when Created is true; an adopted client is
	// released, never deleted. A client this resource creates also carries the
	// attribute holos.run/owner-uid set to this resource's UID, so the record of
	// the create survives a lost status write: a client with that attribute is
	// treated as created by this resource, including by the finalizer, and one
	// carrying another UID is not.
	//
	// +optional
	Created bool `json:"created,omitempty"`

	// Adopted records whether this CR adopted a pre-existing Keycloak client of
	// the same clientId rather than creating it. An adopted client is released,
	// never deleted, on CR removal.
	//
	// +optional
	Adopted bool `json:"adopted,omitempty"`

	// ClientUUID is the Keycloak UUID of the client this CR owns or adopted. It is
	// the immutable handle the reconciler converges roles/mapper/secret against and
	// the finalizer verifies before deleting — recorded so a re-run targets exactly
	// the client this CR provisioned, and a UUID mismatch (the client was replaced
	// out of band at the same clientId) is a Conflict rather than a silent seizure.
	//
	// +optional
	ClientUUID string `json:"clientUUID,omitempty"`

	// LastValidatedTime is the last time the controller successfully read
	// Keycloak and confirmed or restored the declared client state. It is not
	// advanced on failed remote reads or failed verification, so stale values
	// remain visible.
	//
	// +optional
	LastValidatedTime *metav1.Time `json:"lastValidatedTime,omitempty"`

	// LastMutatedTime is the last time the controller actually changed Keycloak
	// for this client, such as creating/updating the client or programming its
	// roles and mapper.
	//
	// +optional
	LastMutatedTime *metav1.Time `json:"lastMutatedTime,omitempty"`

	// LastMutationReason classifies the cause of the last remote mutation. It is
	// written together with lastMutatedTime.
	//
	// +optional
	// +kubebuilder:validation:Enum=SpecChange;DriftRemediation
	LastMutationReason MutationReason `json:"lastMutationReason,omitempty"`

	// LastDriftTime is the last time the controller remediated out-of-band drift.
	// It is set with LastMutationReason=DriftRemediation and preserved across
	// later spec-driven mutations.
	//
	// +optional
	LastDriftTime *metav1.Time `json:"lastDriftTime,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={holos,keycloak}
// +kubebuilder:printcolumn:name="ClientID",type=string,JSONPath=`.spec.clientId`
// +kubebuilder:printcolumn:name="Type",type=string,JSONPath=`.spec.type`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:printcolumn:name="Validated",type=date,priority=1,JSONPath=`.status.lastValidatedTime`

// Client is the Schema for the clients API. It manages one
// project OIDC or SAML client named by its URL and, for an OIDC client, the
// group→groups-claim mapping via client roles.
type Client struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ClientSpec   `json:"spec,omitempty"`
	Status ClientStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ClientList contains a list of Client.
type ClientList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Client `json:"items"`
}

func init() {
	SchemeBuilder.Register(&Client{}, &ClientList{})
}
