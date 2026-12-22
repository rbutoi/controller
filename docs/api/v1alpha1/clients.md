---
description: Client is the Schema for the clients API.
docsite: true
title: Client
---

Client is the Schema for the clients API. It manages one
project OIDC or SAML client named by its URL and, for an OIDC client, the
group→groups-claim mapping via client roles.

| | |
| --- | --- |
| API version | `keycloak.holos.run/v1alpha1` |
| Kind | `Client` |
| List kind | `ClientList` |
| Plural | `clients` |
| Singular | `client` |
| Categories | `holos`, `keycloak` |
| Scope | Namespaced |
| Versions | `v1alpha1` (served, storage) |

## `spec`

**Type:** `object`\
**Required:** no\
**Description:** ClientSpec defines the desired state of a Client: one project OIDC client named by its URL, its redirect/web-origin configuration, the client roles it defines, the group→groups-claim mapping (via client roles), and — for a confidential client — where to deliver the generated secret. A client of type saml is a SAML client instead: spec.saml holds its SAML settings and attributes, and the OIDC-only fields are refused. The group→groups-claim mechanism: because Keycloak's Group Membership mapper cannot synthesize an arbitrary claim value from a path, a role group carries a client-role assignment (see ClientRoles) and the existing oidc-usermodel-client-role-mapper emits the role name into the shared groups claim (repo precedent in holos/components/keycloak/realm-config/buildplan.cue).

## `spec.accessTokenLifespan`

**Type:** `string`\
**Required:** no\
**Description:** AccessTokenLifespan is how long an access token issued to this client lives, the Keycloak client attribute access.token.lifespan, in whole seconds, such as 1h. When omitted the attribute is removed and the realm's access token lifespan applies. It must be whole seconds, written in hours, minutes and seconds alone (1h, 90m, 3600s, 1h30m0s), between one minute and one day.

## `spec.adopt`

**Type:** `boolean`\
**Required:** no\
**Description:** Adopt opts in to taking ownership of a pre-existing Keycloak client of the same clientId (the claim model, as quay.holos.run's Organization uses it). Default false: because a Keycloak client lives in the realm's single global client namespace while this CR is Kubernetes-namespaced, a client this CR did not create and does not already own is a Conflict (Ready=False, reason Conflict) and is never silently seized or reconfigured. Set adopt: true to deliberately claim and converge such a client. When this resource is deleted, an adopted client is released unless deletionPolicy is Delete.

## `spec.audiences`

**Type:** `[]string`\
**Required:** no\
**Description:** Audiences lists strings the reconciler adds to the access token's aud, such as temporal, each through an oidc-audience-mapper named holos:audience:&lt;value&gt; with included.custom.audience set to the value, in the access token and token introspection and not in the ID token. A value is added as written, whether or not a client of that clientId exists. The reconciler deletes a holos:audience: mapper whose value is not listed and leaves every other mapper alone. Default empty.

## `spec.caBundle`

**Type:** `string (byte)`\
**Required:** no\
**Description:** CABundle carries PEM-encoded x509 CA certificates the controller trusts in addition to its system store when reaching the Keycloak admin API for this client. Its semantics and serialization are the shared "CABundle convention" documented once in common_types.go: an empty value uses the controller pod's system trust store unchanged. It is the trust anchor for an in-cluster Keycloak signed by the platform's local CA.

## `spec.clientId`

**Type:** `string`\
**Required:** yes\
**Description:** ClientID is the Keycloak client ID, named by its URL (e.g. https://quay.example.com). It is immutable: it is the client's durable identity in the realm's global client namespace, so the ownership claim and the finalizer always target exactly the client this CR provisioned.

## `spec.clientRoles`

**Type:** `[]object`\
**Required:** no\
**Description:** ClientRoles optionally lists the client roles defined on this client — the primitive owner/editor/viewer triad scoped to this one client. A role group (Group) assigns one of these, and the per-client oidc-usermodel-client-role-mapper emits the role name into the shared groups claim (the group→claim mechanism). Each entry's ClientRef is this Client's own metadata.name (the object name, not the URL-shaped clientId — see ClientRoleReference). The role is always defined on THIS client, so an entry's clientId — meaningful only for Group, where it names a foreign target client — is forbidden here: the CEL rule rejects it so an accepted spec never carries a silently-ignored target field.

## `spec.clientRoles[].clientId`

**Type:** `string`\
**Required:** no\
**Description:** ClientID names the target Keycloak clientId directly (e.g. https://quay.example.com), bypassing same-namespace Client CR resolution. It is the mechanism for conferring a role on a client that has no same-namespace Client CR (such as a platform client). It may name any client and confer any role name — the controller reserves nothing. Mutually exclusive with ClientRef.

## `spec.clientRoles[].clientRef`

**Type:** `string`\
**Required:** no\
**Description:** ClientRef is the metadata.name of the Client resource the role is scoped to — a Kubernetes object name, not the client's URL-shaped clientId. The reconciler resolves the named Client CR in the referring resource's namespace and derives the Keycloak clientId from its spec.clientId, mirroring how a Repository resolves its OrganizationRef to an Organization's spec.name (api/quay/v1alpha1). This keeps the reference a valid object name even though the underlying Keycloak clientId is a URL. Mutually exclusive with ClientID.

## `spec.clientRoles[].role`

**Type:** `string`\
**Required:** yes\
**Description:** Role is the client role name (e.g. owner, editor, viewer — the primitive triad).

## `spec.deletionPolicy`

**Type:** `string`\
**Required:** no\
**Description:** DeletionPolicy controls how the controller handles the Keycloak client when this resource is deleted. Delete removes the client after verifying the live client still has the UUID recorded in status. Orphan leaves the client untouched. When omitted, a client this resource created is deleted, while an adopted client is released without deleting it. One of: `Delete`, `Orphan`.

## `spec.description`

**Type:** `string`\
**Required:** no\
**Description:** Description is free text propagated to the Keycloak client's native Description attribute. When omitted the client's description converges to empty (the reconciler sends the spec value unconditionally on update, so a console-set description is corrected back to the spec on every reconcile).

## `spec.deviceAuthorizationGrant`

**Type:** `boolean`\
**Required:** no\
**Description:** DeviceAuthorizationGrant turns on the OAuth 2.0 Device Authorization Grant (RFC 8628) for the client, the Keycloak client attribute oauth2.device.authorization.grant.enabled: a command-line tool shows the person a URL and a code, and the person approves the sign-in in a browser. Default false: the reconciler removes the attribute, so the grant follows Keycloak's default of off. A public client also requires PKCE (S256), and Keycloak applies that to the device grant too, so the client's device authorization request must send a code_challenge.

## `spec.fullScopeAllowed`

**Type:** `boolean`\
**Required:** no\
**Description:** FullScopeAllowed is Keycloak's "full scope allowed" for the client: whether every role a user holds is in the client's tokens. When omitted it is on, Keycloak's default, and the reconciler converges the client to on. With it off no role of another client is in the scope, so the realm's roles client scope adds no other client, such as account, to the access token's aud: set it to false, with ownAudience, for a client whose access token must name this client alone in aud.

## `spec.instanceRef`

**Type:** `object`\
**Required:** yes\
**Description:** InstanceRef references the Instance this client is provisioned in. A cross-namespace reference (Namespace set to a different namespace) is gated by a security.holos.run ReferenceGrant in the instance's namespace. It is immutable: retargeting a provisioned client to another instance would create a second OIDC client in the new realm and orphan the original (the finalizer can no longer reach it), so the target realm is fixed for the client's life.

## `spec.instanceRef.name`

**Type:** `string`\
**Required:** yes\
**Description:** Name of the Instance resource to target.

## `spec.instanceRef.namespace`

**Type:** `string`\
**Required:** no\
**Description:** Namespace of the Instance. When omitted the instance is resolved in the referring resource's own namespace. When set to a different namespace, the cross-namespace reference must be authorized by a security.holos.run ReferenceGrant in the target namespace.

## `spec.ownAudience`

**Type:** `boolean`\
**Required:** no\
**Description:** OwnAudience, when true, makes the access token's aud name this client: the reconciler ensures an oidc-audience-mapper named own-audience on the client, with included.client.audience set to clientId, in the access token and token introspection and not in the ID token. A service that accepts this client's access tokens checks aud against clientId. When false the reconciler deletes a mapper of that name, if one is present. Keycloak serializes a single audience as a string.

## `spec.redirectUris`

**Type:** `[]string`\
**Required:** no\
**Description:** RedirectURIs are the allowed OAuth2 redirect URIs for the client.

## `spec.saml`

**Type:** `object`\
**Required:** no\
**Description:** SAML holds the settings of a client of type saml, and is forbidden for any other type. When omitted on a saml client every setting takes its default.

## `spec.saml.attributes`

**Type:** `[]object`\
**Required:** no\
**Description:** Attributes lists properties of the user the reconciler writes into attributes of the assertion, each through a saml-user-property-mapper named holos:attribute:&lt;attributeName&gt;. The reconciler deletes a holos:attribute: mapper whose attribute name is not listed and leaves every other mapper alone. Default empty.

## `spec.saml.attributes[].attributeName`

**Type:** `string`\
**Required:** yes\
**Description:** AttributeName is the Name of the attribute in the assertion, such as http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress. It is the key of the list: one mapper per attribute name.

## `spec.saml.attributes[].friendlyName`

**Type:** `string`\
**Required:** no\
**Description:** FriendlyName is the attribute's FriendlyName in the assertion. When omitted the attribute has none.

## `spec.saml.attributes[].nameFormat`

**Type:** `string`\
**Required:** no\
**Description:** NameFormat is the attribute's NameFormat: Basic, URI Reference or Unspecified. When omitted it is Basic. One of: `Basic`, `URI Reference`, `Unspecified`.

## `spec.saml.attributes[].userProperty`

**Type:** `string`\
**Required:** yes\
**Description:** UserProperty is the property of the user the value is read from, such as email, firstName, lastName or username.

## `spec.saml.clientSignatureRequired`

**Type:** `boolean`\
**Required:** no\
**Description:** ClientSignatureRequired is whether Keycloak requires the service provider to sign its SAML requests, the client attribute saml.client.signature. When omitted it is true. Set it to false for a service provider that sends unsigned AuthnRequests.

## `spec.saml.forcePostBinding`

**Type:** `boolean`\
**Required:** no\
**Description:** ForcePostBinding is whether Keycloak always answers with the HTTP-POST binding, the client attribute saml.force.post.binding. When omitted it is true.

## `spec.saml.groupsAttribute`

**Type:** `string`\
**Required:** no\
**Description:** GroupsAttribute is the Name of an assertion attribute that lists the user's groups, such as member_of. The reconciler ensures a saml-group-membership-mapper named holos:groups:&lt;groupsAttribute&gt;: one attribute with a value for each group, named by the group's name and not its full path, with NameFormat Basic. It deletes a holos:groups: mapper of any other name. When omitted the assertion lists no groups.

## `spec.saml.nameIdFormat`

**Type:** `string`\
**Required:** no\
**Description:** NameIDFormat is the format of the subject's NameID, the client attribute saml_name_id_format: username, email, transient or persistent. When omitted it is username. One of: `username`, `email`, `transient`, `persistent`.

## `spec.saml.signAssertions`

**Type:** `boolean`\
**Required:** no\
**Description:** SignAssertions is whether Keycloak signs the assertion inside the SAML response, the client attribute saml.assertion.signature. Default false.

## `spec.saml.signDocuments`

**Type:** `boolean`\
**Required:** no\
**Description:** SignDocuments is whether Keycloak signs the whole SAML response, the client attribute saml.server.signature. When omitted it is true.

## `spec.secretRef`

**Type:** `object`\
**Required:** no\
**Description:** SecretRef names where a confidential client's generated secret is delivered (a generate-once Secret in this resource's namespace). It is required for a confidential client and forbidden for a public or saml client (neither carries a secret) — enforced by a CEL validation on this spec, so the type/secretRef pair is always consistent at admission.

## `spec.secretRef.key`

**Type:** `string`\
**Required:** yes\
**Description:** Key within the Secret to write the client secret under.

## `spec.secretRef.name`

**Type:** `string`\
**Required:** yes\
**Description:** Name of the Secret in the resource's namespace to deliver the client secret into.

## `spec.serviceAccounts`

**Type:** `boolean`\
**Required:** no\
**Description:** ServiceAccounts sets the client's service account, Keycloak's serviceAccountsEnabled. True turns it on, so the client can get an access token for itself with the OAuth 2.0 client credentials grant; Keycloak gives the client a service account user, which a GroupMembership can add to a group through serviceAccountMembers. False turns it off, and Keycloak then deletes the service account user with its roles, group memberships and UUID; turning it on again makes a new user, so the grants do not come back. When omitted the reconciler leaves Keycloak's flag as it is. Only a confidential client may set it to true.

## `spec.standardFlow`

**Type:** `boolean`\
**Required:** no\
**Description:** StandardFlow is whether the client may use the OAuth 2.0 authorization code flow, Keycloak's "standard flow". When omitted it is on, Keycloak's default for a new client, and the reconciler converges the client to on. Set it to false for a client that signs people in by the device grant alone (deviceAuthorizationGrant), so the client has no redirect at all.

## `spec.type`

**Type:** `string`\
**Required:** yes\
**Description:** Type is the client type: public or confidential for an OIDC client, or saml for a SAML client. It is immutable: a public&lt;-&gt;confidential transition would strand the per-client artifacts keyed to the prior type (a confidential-&gt;public edit would orphan the delivered client-secret Secret; a public-&gt;confidential edit would need a freshly generated secret and a redirect/PKCE re-evaluation), and Keycloak does not change a client's protocol, so the type is fixed for the client's life — recreate the resource to change it. One of: `public`, `confidential`, `saml`.

## `spec.userAttributeClaims`

**Type:** `[]object`\
**Required:** no\
**Description:** UserAttributeClaims lists user attributes the reconciler writes into claims of the access token, each through an oidc-usermodel-attribute-mapper named holos:claim:&lt;claim&gt;, in the access token and token introspection and not in the ID token or userinfo, with String values. The reconciler deletes a holos:claim: mapper whose claim is not listed and leaves every other mapper alone. Default empty.

## `spec.userAttributeClaims[].aggregate`

**Type:** `boolean`\
**Required:** no\
**Description:** Aggregate, when true, joins the values of the attribute from the user and from every group the user is a member of, Keycloak's aggregate.attrs. Default false: the user's own values are used, or else those of the first group that has the attribute.

## `spec.userAttributeClaims[].attribute`

**Type:** `string`\
**Required:** yes\
**Description:** Attribute is the user attribute key to read, such as temporal-permissions. Keycloak reads the user's own attribute and, when aggregate is set or the user has none, the attribute of the user's groups and their parent groups, so a group attribute set by a GroupAttribute reaches the token of every member of the group.

## `spec.userAttributeClaims[].claim`

**Type:** `string`\
**Required:** yes\
**Description:** Claim is the name of the access token claim the values are written to, such as permissions. It is the key of the list: one mapper per claim.

## `spec.userAttributeClaims[].multivalued`

**Type:** `boolean`\
**Required:** no\
**Description:** Multivalued, when true, writes the claim as a JSON array of strings even when there is one value. Default false: one value is written as a string.

## `spec.webOrigins`

**Type:** `[]string`\
**Required:** no\
**Description:** WebOrigins are the allowed CORS web origins for the client.

## `status`

**Type:** `object`\
**Required:** no\
**Description:** ClientStatus defines the observed state of a Client, following the Gateway-API status convention.

## `status.adopted`

**Type:** `boolean`\
**Required:** no\
**Description:** Adopted records whether this CR adopted a pre-existing Keycloak client of the same clientId rather than creating it. An adopted client is released, never deleted, on CR removal.

## `status.clientUUID`

**Type:** `string`\
**Required:** no\
**Description:** ClientUUID is the Keycloak UUID of the client this CR owns or adopted. It is the immutable handle the reconciler converges roles/mapper/secret against and the finalizer verifies before deleting — recorded so a re-run targets exactly the client this CR provisioned, and a UUID mismatch (the client was replaced out of band at the same clientId) is a Conflict rather than a silent seizure.

## `status.conditions`

**Type:** `[]object`\
**Required:** no\
**Description:** Conditions represent the latest available observations of the client's state.

## `status.conditions[].lastTransitionTime`

**Type:** `string (date-time)`\
**Required:** yes\
**Description:** lastTransitionTime is the last time the condition transitioned from one status to another. This should be when the underlying condition changed. If that is not known, then using the time when the API field changed is acceptable.

## `status.conditions[].message`

**Type:** `string`\
**Required:** yes\
**Description:** message is a human readable message indicating details about the transition. This may be an empty string.

## `status.conditions[].observedGeneration`

**Type:** `integer (int64)`\
**Required:** no\
**Description:** observedGeneration represents the .metadata.generation that the condition was set based upon. For instance, if .metadata.generation is currently 12, but the .status.conditions[x].observedGeneration is 9, the condition is out of date with respect to the current state of the instance.

## `status.conditions[].reason`

**Type:** `string`\
**Required:** yes\
**Description:** reason contains a programmatic identifier indicating the reason for the condition's last transition. Producers of specific condition types may define expected values and meanings for this field, and whether the values are considered a guaranteed API. The value should be a CamelCase string. This field may not be empty.

## `status.conditions[].status`

**Type:** `string`\
**Required:** yes\
**Description:** status of the condition, one of True, False, Unknown. One of: `True`, `False`, `Unknown`.

## `status.conditions[].type`

**Type:** `string`\
**Required:** yes\
**Description:** type of condition in CamelCase or in foo.example.com/CamelCase.

## `status.created`

**Type:** `boolean`\
**Required:** no\
**Description:** Created records whether this CR created the Keycloak client (true) versus adopted a pre-existing client of the same clientId (false). The finalizer deletes the Keycloak client only when Created is true; an adopted client is released, never deleted. A client this resource creates also carries the attribute holos.run/owner-uid set to this resource's UID, so the record of the create survives a lost status write: a client with that attribute is treated as created by this resource, including by the finalizer, and one carrying another UID is not.

## `status.lastDriftTime`

**Type:** `string (date-time)`\
**Required:** no\
**Description:** LastDriftTime is the last time the controller remediated out-of-band drift. It is set with LastMutationReason=DriftRemediation and preserved across later spec-driven mutations.

## `status.lastMutatedTime`

**Type:** `string (date-time)`\
**Required:** no\
**Description:** LastMutatedTime is the last time the controller actually changed Keycloak for this client, such as creating/updating the client or programming its roles and mapper.

## `status.lastMutationReason`

**Type:** `string`\
**Required:** no\
**Description:** LastMutationReason classifies the cause of the last remote mutation. It is written together with lastMutatedTime. One of: `SpecChange`, `DriftRemediation`.

## `status.lastValidatedTime`

**Type:** `string (date-time)`\
**Required:** no\
**Description:** LastValidatedTime is the last time the controller successfully read Keycloak and confirmed or restored the declared client state. It is not advanced on failed remote reads or failed verification, so stale values remain visible.

## `status.observedGeneration`

**Type:** `integer (int64)`\
**Required:** no\
**Description:** ObservedGeneration is the most recent generation observed for this Client by the controller.
