package keycloak

import (
	"context"
	"maps"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	keycloakv1alpha1 "go.holos.run/controller/api/keycloak/v1alpha1"
	"go.holos.run/controller/internal/keycloak"
)

const (
	samlEmailAttribute = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
	samlGivenAttribute = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"
)

// samlSettings is the spec.saml of a service provider that sends unsigned
// AuthnRequests and reads the user's email and given name.
func samlSettings() *keycloakv1alpha1.SAMLSettings {
	return &keycloakv1alpha1.SAMLSettings{
		ClientSignatureRequired: ptrTo(false),
		NameIDFormat:            "username",
		Attributes: []keycloakv1alpha1.SAMLAttribute{
			{AttributeName: samlEmailAttribute, UserProperty: "email"},
			{AttributeName: samlGivenAttribute, UserProperty: "firstName", FriendlyName: "givenName"},
		},
		GroupsAttribute: "member_of",
	}
}

// wantSAMLAttributes is the client attributes samlSettings asks for.
var wantSAMLAttributes = map[string]string{
	keycloak.SAMLClientSignatureAttr:    "false",
	keycloak.SAMLServerSignatureAttr:    "true",
	keycloak.SAMLAssertionSignatureAttr: "false",
	keycloak.SAMLForcePostBindingAttr:   "true",
	keycloak.SAMLNameIDFormatAttr:       "username",
}

// TestClientSAMLCreate creates a saml client with its SAML settings and
// mappers and no OIDC settings or mappers, leaves it alone once converged,
// and deletes an owned mapper the spec drops while leaving a foreign one.
func TestClientSAMLCreate(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-client-saml"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	kclient := &keycloakv1alpha1.Client{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "app"},
		Spec: keycloakv1alpha1.ClientSpec{
			ClientID:     "https://app.example.com",
			Type:         keycloakv1alpha1.ClientTypeSAML,
			InstanceRef:  keycloakv1alpha1.InstanceReference{Name: "kc"},
			RedirectURIs: []string{"https://app.example.com/*"},
			SAML:         samlSettings(),
		},
	}
	if err := shared.k8sClient.Create(ctx, kclient); err != nil {
		t.Fatalf("create client: %v", err)
	}
	fake := newFakeClient()
	r, _ := newClientReconciler(fake, ns)
	key := client.ObjectKeyFromObject(kclient)
	reconcileClientToSteady(t, ctx, r, key)

	got := getKClient(t, ctx, key)
	if status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady); status != metav1.ConditionTrue || reason != ReasonCreated {
		t.Fatalf("Ready = (%v, %v), want (True, %s)", status, reason, ReasonCreated)
	}
	c := fake.clientObject("https://app.example.com")
	if c.Protocol != keycloak.ProtocolSAML {
		t.Errorf("protocol = %q, want %q", c.Protocol, keycloak.ProtocolSAML)
	}
	if c.StandardFlowEnabled != nil || c.ServiceAccountsEnabled != nil || len(c.WebOrigins) != 0 {
		t.Errorf("created saml client carries OIDC fields: %+v", c)
	}
	wantCreate := maps.Clone(wantSAMLAttributes)
	wantCreate[keycloak.OwnerUIDAttr] = string(got.UID)
	if attrs := fake.createdClientAttrs["https://app.example.com"]; !maps.Equal(attrs, wantCreate) {
		t.Errorf("create attributes = %v, want %v", attrs, wantCreate)
	}

	uuid := fake.clients["https://app.example.com"]
	email, ok := fake.protocolMapper(uuid, ownedSAMLAttributeMapperPrefix+samlEmailAttribute)
	wantEmail := map[string]string{"user.attribute": "email", "attribute.name": samlEmailAttribute, "attribute.nameformat": "Basic"}
	if !ok || email.Protocol != keycloak.ProtocolSAML || email.ProtocolMapper != keycloak.ProtocolMapperSAMLUserProperty || !maps.Equal(email.Config, wantEmail) {
		t.Errorf("email mapper = %+v (present %v), want a saml-user-property-mapper with %v", email, ok, wantEmail)
	}
	given, ok := fake.protocolMapper(uuid, ownedSAMLAttributeMapperPrefix+samlGivenAttribute)
	if !ok || given.Config["friendly.name"] != "givenName" || given.Config["user.attribute"] != "firstName" {
		t.Errorf("given name mapper = %+v (present %v), want firstName with friendly name givenName", given, ok)
	}
	groups, ok := fake.protocolMapper(uuid, ownedSAMLGroupsMapperPrefix+"member_of")
	wantGroups := map[string]string{"attribute.name": "member_of", "attribute.nameformat": "Basic", "full.path": "false", "single": "true"}
	if !ok || groups.Protocol != keycloak.ProtocolSAML || groups.ProtocolMapper != keycloak.ProtocolMapperSAMLGroupMembership || !maps.Equal(groups.Config, wantGroups) {
		t.Errorf("groups mapper = %+v (present %v), want a saml-group-membership-mapper with %v", groups, ok, wantGroups)
	}
	if fake.roleMappers[uuid] {
		t.Errorf("a saml client got the OIDC client-roles mapper")
	}

	// Converged: a reconcile changes nothing.
	fake.resetCalls()
	if _, err := reconcileClient(ctx, r, key); err != nil {
		t.Fatalf("steady reconcile: %v", err)
	}
	if fake.callsContain("UpdateClient:" + uuid) {
		t.Errorf("steady reconcile updated the client; calls = %v", fake.calls)
	}

	// A mapper made by hand is left alone; an owned one the spec drops is
	// deleted.
	foreign := keycloak.ProtocolMapper{
		Name: "role list", Protocol: keycloak.ProtocolSAML, ProtocolMapper: "saml-role-list-mapper",
		Config: map[string]string{"attribute.name": "Role", "single": "false"},
	}
	fake.setProtocolMapperDirect(uuid, foreign)
	got = getKClient(t, ctx, key)
	got.Spec.SAML.Attributes = got.Spec.SAML.Attributes[:1]
	got.Spec.SAML.GroupsAttribute = ""
	if err := shared.k8sClient.Update(ctx, got); err != nil {
		t.Fatalf("update client: %v", err)
	}
	if _, err := reconcileClient(ctx, r, key); err != nil {
		t.Fatalf("reconcile after edit: %v", err)
	}
	if _, ok := fake.protocolMapper(uuid, ownedSAMLAttributeMapperPrefix+samlGivenAttribute); ok {
		t.Errorf("dropped attribute mapper still present")
	}
	if _, ok := fake.protocolMapper(uuid, ownedSAMLGroupsMapperPrefix+"member_of"); ok {
		t.Errorf("dropped groups mapper still present")
	}
	if _, ok := fake.protocolMapper(uuid, ownedSAMLAttributeMapperPrefix+samlEmailAttribute); !ok {
		t.Errorf("listed attribute mapper deleted")
	}
	if m, ok := fake.protocolMapper(uuid, "role list"); !ok || !maps.Equal(m.Config, foreign.Config) {
		t.Errorf("foreign mapper = %+v (present %v), want untouched", m, ok)
	}
}

// TestClientSAMLDefaults converges a saml client without spec.saml to the
// documented defaults, and corrects a setting changed by hand.
func TestClientSAMLDefaults(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-client-saml-defaults"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	kclient := &keycloakv1alpha1.Client{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "app"},
		Spec: keycloakv1alpha1.ClientSpec{
			ClientID:    "https://defaults.example.com",
			Type:        keycloakv1alpha1.ClientTypeSAML,
			InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
		},
	}
	if err := shared.k8sClient.Create(ctx, kclient); err != nil {
		t.Fatalf("create client: %v", err)
	}
	fake := newFakeClient()
	r, _ := newClientReconciler(fake, ns)
	key := client.ObjectKeyFromObject(kclient)
	reconcileClientToSteady(t, ctx, r, key)

	want := maps.Clone(wantSAMLAttributes)
	want[keycloak.SAMLClientSignatureAttr] = "true"
	c := fake.clientObject("https://defaults.example.com")
	for k, v := range want {
		if c.Attributes[k] != v {
			t.Errorf("attribute %s = %q, want %q", k, c.Attributes[k], v)
		}
	}

	fake.setClientAttributeDirect("https://defaults.example.com", keycloak.SAMLClientSignatureAttr, "false")
	if _, err := reconcileClient(ctx, r, key); err != nil {
		t.Fatalf("reconcile after drift: %v", err)
	}
	if got := fake.clientObject("https://defaults.example.com").Attributes[keycloak.SAMLClientSignatureAttr]; got != "true" {
		t.Errorf("%s = %q after drift, want corrected to true", keycloak.SAMLClientSignatureAttr, got)
	}
}

// TestClientSAMLAdoptConverged adopts a hand-made SAML client whose settings
// already match the spec. The reconcile writes nothing: the fields Keycloak
// does not use for SAML, and the mappers made by hand, stay as they are, and
// an adopted client is never marked.
func TestClientSAMLAdoptConverged(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-client-saml-adopt"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	const clientID = "https://adopted.example.com"
	settings := samlSettings()
	settings.Attributes = nil
	settings.GroupsAttribute = ""
	kclient := &keycloakv1alpha1.Client{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "app"},
		Spec: keycloakv1alpha1.ClientSpec{
			ClientID:     clientID,
			Type:         keycloakv1alpha1.ClientTypeSAML,
			InstanceRef:  keycloakv1alpha1.InstanceReference{Name: "kc"},
			RedirectURIs: []string{clientID + "/*"},
			Description:  "An application",
			SAML:         settings,
			Adopt:        true,
		},
	}
	if err := shared.k8sClient.Create(ctx, kclient); err != nil {
		t.Fatalf("create client: %v", err)
	}
	fake := newFakeClient()
	attrs := maps.Clone(wantSAMLAttributes)
	attrs["saml.signature.algorithm"] = "RSA_SHA256"
	attrs["post.logout.redirect.uris"] = clientID + "/*"
	fake.seedClientObject(keycloak.OIDCClient{
		ID:                  "adopted-uuid",
		ClientID:            clientID,
		Name:                "An application",
		Protocol:            keycloak.ProtocolSAML,
		Description:         "An application",
		Enabled:             true,
		PublicClient:        true,
		RedirectURIs:        []string{clientID + "/*"},
		WebOrigins:          []string{clientID},
		StandardFlowEnabled: ptrTo(true),
		FullScopeAllowed:    ptrTo(true),
		Attributes:          attrs,
	})
	hand := keycloak.ProtocolMapper{
		Name: "X500 email", Protocol: keycloak.ProtocolSAML, ProtocolMapper: keycloak.ProtocolMapperSAMLUserProperty,
		Config: keycloak.SAMLUserPropertyMapperConfig("email", samlEmailAttribute, "email", "Basic"),
	}
	fake.setProtocolMapperDirect("adopted-uuid", hand)
	before := fake.clientObject(clientID)

	r, _ := newClientReconciler(fake, ns)
	key := client.ObjectKeyFromObject(kclient)
	reconcileClientToSteady(t, ctx, r, key)

	got := getKClient(t, ctx, key)
	if status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady); status != metav1.ConditionTrue || reason != ReasonAdopted {
		t.Fatalf("Ready = (%v, %v), want (True, %s)", status, reason, ReasonAdopted)
	}
	for _, call := range fake.calls {
		for _, write := range []string{"UpdateClient:", "CreateClient:", "EnsureMapper:", "EnsureProtocolMapper:", "DeleteProtocolMapper:", "EnsureClientRole:"} {
			if strings.HasPrefix(call, write) {
				t.Errorf("adopting a converged saml client wrote to Keycloak: %s", call)
			}
		}
	}
	after := fake.clientObject(clientID)
	if !after.PublicClient || len(after.WebOrigins) != 1 || !maps.Equal(after.Attributes, before.Attributes) {
		t.Errorf("client changed: before %+v, after %+v", before, after)
	}
	if m, ok := fake.protocolMapper("adopted-uuid", "X500 email"); !ok || !maps.Equal(m.Config, hand.Config) {
		t.Errorf("hand-made mapper = %+v (present %v), want untouched", m, ok)
	}
}

// TestClientProtocolMismatchConflict refuses to adopt a client of the other
// protocol: Keycloak does not change a client's protocol.
func TestClientProtocolMismatchConflict(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-client-saml-mismatch"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	cases := []struct {
		name     string
		typ      keycloakv1alpha1.ClientType
		protocol string
	}{
		{"saml-over-oidc", keycloakv1alpha1.ClientTypeSAML, keycloak.ProtocolOpenIDConnect},
		{"public-over-saml", keycloakv1alpha1.ClientTypePublic, keycloak.ProtocolSAML},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientID := "https://" + tc.name + ".example.com"
			uuid := tc.name + "-uuid"
			kclient := &keycloakv1alpha1.Client{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: tc.name},
				Spec: keycloakv1alpha1.ClientSpec{
					ClientID:    clientID,
					Type:        tc.typ,
					InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
					Adopt:       true,
				},
			}
			if err := shared.k8sClient.Create(ctx, kclient); err != nil {
				t.Fatalf("create client: %v", err)
			}
			fake := newFakeClient()
			fake.seedClientObject(keycloak.OIDCClient{ID: uuid, ClientID: clientID, Protocol: tc.protocol, Enabled: true})
			r, _ := newClientReconciler(fake, ns)
			key := client.ObjectKeyFromObject(kclient)
			reconcileClientToSteady(t, ctx, r, key)

			got := getKClient(t, ctx, key)
			if status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady); status != metav1.ConditionFalse || reason != ReasonConflict {
				t.Errorf("Ready = (%v, %v), want (False, %s)", status, reason, ReasonConflict)
			}
			if got.Status.Adopted || got.Status.Created {
				t.Errorf("a client of the other protocol was claimed: %+v", got.Status)
			}
			if fake.callsContain("UpdateClient:" + uuid) {
				t.Errorf("a client of the other protocol was updated")
			}
		})
	}
}

// TestClientSAMLValidation checks the CEL rules that keep spec.saml on saml
// clients and the OIDC-only fields off them.
func TestClientSAMLValidation(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-client-saml-cel"
	makeNamespace(t, ctx, ns)

	cases := []struct {
		name  string
		edit  func(*keycloakv1alpha1.ClientSpec)
		admit bool
	}{
		{"saml", func(s *keycloakv1alpha1.ClientSpec) {}, true},
		{"saml-settings", func(s *keycloakv1alpha1.ClientSpec) { s.SAML = samlSettings() }, true},
		{"saml-on-public", func(s *keycloakv1alpha1.ClientSpec) {
			s.Type = keycloakv1alpha1.ClientTypePublic
			s.SAML = samlSettings()
		}, false},
		{"secret-ref", func(s *keycloakv1alpha1.ClientSpec) {
			s.SecretRef = &keycloakv1alpha1.ClientSecretReference{Name: "s", Key: "k"}
		}, false},
		{"standard-flow", func(s *keycloakv1alpha1.ClientSpec) { s.StandardFlow = ptrTo(true) }, false},
		{"device-grant", func(s *keycloakv1alpha1.ClientSpec) { s.DeviceAuthorizationGrant = true }, false},
		{"own-audience", func(s *keycloakv1alpha1.ClientSpec) { s.OwnAudience = true }, false},
		{"service-accounts", func(s *keycloakv1alpha1.ClientSpec) { s.ServiceAccounts = ptrTo(false) }, false},
		{"access-token-lifespan", func(s *keycloakv1alpha1.ClientSpec) {
			s.AccessTokenLifespan = &metav1.Duration{Duration: 3600e9}
		}, false},
		{"web-origins", func(s *keycloakv1alpha1.ClientSpec) { s.WebOrigins = []string{"https://app.example.com"} }, false},
		{"audiences", func(s *keycloakv1alpha1.ClientSpec) { s.Audiences = []string{"api"} }, false},
		{"claims", func(s *keycloakv1alpha1.ClientSpec) {
			s.UserAttributeClaims = []keycloakv1alpha1.UserAttributeClaim{{Attribute: "a", Claim: "c"}}
		}, false},
		{"client-roles", func(s *keycloakv1alpha1.ClientSpec) {
			s.ClientRoles = []keycloakv1alpha1.ClientRoleReference{{ClientRef: "app", Role: "viewer"}}
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &keycloakv1alpha1.Client{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: tc.name},
				Spec: keycloakv1alpha1.ClientSpec{
					ClientID:    "https://" + tc.name + ".example.com",
					Type:        keycloakv1alpha1.ClientTypeSAML,
					InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
				},
			}
			tc.edit(&c.Spec)
			err := shared.k8sClient.Create(ctx, c)
			if tc.admit && err != nil {
				t.Errorf("refused: %v", err)
			}
			if !tc.admit && err == nil {
				t.Errorf("admitted, want refused")
			}
		})
	}
}
