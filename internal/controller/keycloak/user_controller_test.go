package keycloak

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	keycloakv1alpha1 "go.holos.run/controller/api/keycloak/v1alpha1"
	securityv1alpha1 "go.holos.run/controller/api/security/v1alpha1"
	ctrlshared "go.holos.run/controller/internal/controller/shared"
	"go.holos.run/controller/internal/keycloak"
)

type legacyManagedGroupsReader struct {
	users []unstructured.Unstructured
	err   error
}

func (r legacyManagedGroupsReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return errors.New("unexpected Get")
}

func (r legacyManagedGroupsReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if r.err != nil {
		return r.err
	}
	users, ok := list.(*unstructured.UnstructuredList)
	if !ok {
		return errors.New("unexpected list type")
	}
	users.Items = append(users.Items, r.users...)
	return nil
}

func getUser(t *testing.T, ctx context.Context, key client.ObjectKey) *keycloakv1alpha1.User {
	t.Helper()
	got := &keycloakv1alpha1.User{}
	if err := shared.k8sClient.Get(ctx, key, got); err != nil {
		t.Fatalf("get user: %v", err)
	}
	return got
}

// reconcileUserToSteady runs the finalizer pass then the provision pass.
func reconcileUserToSteady(t *testing.T, ctx context.Context, r *UserReconciler, key client.ObjectKey) {
	t.Helper()
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile (finalizer): %v", err)
	}
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile (provision): %v", err)
	}
}

func TestCheckNoLegacyUserManagedGroups(t *testing.T) {
	ctx := context.Background()
	newRawUser := func(namespace, name string, managedGroups any) unstructured.Unstructured {
		u := unstructured.Unstructured{Object: map[string]any{
			"apiVersion": keycloakv1alpha1.GroupVersion.String(),
			"kind":       "User",
			"metadata": map[string]any{
				"namespace": namespace,
				"name":      name,
			},
			"status": map[string]any{},
		}}
		if managedGroups != nil {
			u.Object["status"].(map[string]any)["managedGroups"] = managedGroups
		}
		return u
	}

	if err := checkNoLegacyUserManagedGroups(ctx, legacyManagedGroupsReader{users: []unstructured.Unstructured{
		newRawUser("project-a", "alice", nil),
		newRawUser("project-a", "bob", []any{}),
	}}); err != nil {
		t.Fatalf("clean legacy status rejected: %v", err)
	}

	err := checkNoLegacyUserManagedGroups(ctx, legacyManagedGroupsReader{users: []unstructured.Unstructured{
		newRawUser("project-a", "alice", []any{"projects/p/roles/owner|grp-1"}),
		newRawUser("project-b", "bob", []any{"projects/q/roles/owner|grp-2"}),
	}})
	if err == nil {
		t.Fatalf("legacy managed groups accepted, want startup block")
	}
	for _, want := range []string{"project-a/alice", "project-b/bob", "legacy status.managedGroups"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err, want)
		}
	}

	err = checkNoLegacyUserManagedGroups(ctx, legacyManagedGroupsReader{users: []unstructured.Unstructured{
		newRawUser("project-a", "bad", []any{7}),
	}})
	if err == nil || !strings.Contains(err.Error(), "project-a/bad") {
		t.Fatalf("malformed legacy status error = %v, want object-specific error", err)
	}
}

func TestUserReconcileCreateAndLink(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned (KUBEBUILDER_ASSETS unset); run via make test")
	}
	ctx := context.Background()
	const ns = "kc-user-create"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	user := &keycloakv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "bob"},
		Spec: keycloakv1alpha1.UserSpec{
			Email:       "bob@example.com",
			InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
			IdentityProviderLink: &keycloakv1alpha1.IdentityProviderLink{
				Alias:  "corp-oidc",
				UserID: "upstream-sub-123",
			},
		},
	}
	if err := shared.k8sClient.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	fake := newFakeClient()
	r, recorder := newUserReconciler(fake, ns)
	key := client.ObjectKeyFromObject(user)
	reconcileUserToSteady(t, ctx, r, key)

	got := getUser(t, ctx, key)
	status, reason, ok := conditionStatus(got.Status.Conditions, ConditionReady)
	if !ok || status != metav1.ConditionTrue || reason != ReasonCreated {
		t.Errorf("Ready = (%v, %v, %v), want (True, %s)", status, reason, ok, ReasonCreated)
	}
	if !got.Status.Created {
		t.Errorf("status.Created = false, want true")
	}
	if got.Status.UserID == "" {
		t.Errorf("status.UserID not recorded")
	}
	if !fake.userExists("bob@example.com") {
		t.Errorf("user was not created in Keycloak")
	}
	if !fake.federated(got.Status.UserID, "corp-oidc") {
		t.Errorf("IdP federated-identity link was not created; calls = %v", fake.calls)
	}
	if got.Status.LastValidatedTime == nil {
		t.Errorf("lastValidatedTime not set on successful reconcile")
	}
	if got.Status.LastMutatedTime == nil || got.Status.LastMutationReason != keycloakv1alpha1.MutationReasonSpecChange {
		t.Errorf("mutation status = (%v, %q), want time with %q", got.Status.LastMutatedTime, got.Status.LastMutationReason, keycloakv1alpha1.MutationReasonSpecChange)
	}
	firstValidated := got.Status.LastValidatedTime.DeepCopy()
	firstMutated := got.Status.LastMutatedTime.DeepCopy()

	time.Sleep(time.Second + 100*time.Millisecond)
	result, err := reconcileUser(ctx, r, key)
	if err != nil {
		t.Fatalf("steady reconcile: %v", err)
	}
	if result.RequeueAfter != keycloakExternalResourceResync {
		t.Errorf("RequeueAfter = %v, want %v", result.RequeueAfter, keycloakExternalResourceResync)
	}
	got = getUser(t, ctx, key)
	if !got.Status.LastValidatedTime.After(firstValidated.Time) {
		t.Errorf("lastValidatedTime did not advance: first=%v second=%v", firstValidated, got.Status.LastValidatedTime)
	}
	if !got.Status.LastMutatedTime.Equal(firstMutated) {
		t.Errorf("lastMutatedTime changed on steady validation: first=%v second=%v", firstMutated, got.Status.LastMutatedTime)
	}
	assertEvent(t, recorder, ReasonCreated)
}

func TestUserReconcileEmailOnlyLinkSkipsAdminAPI(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-emaillink"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	user := &keycloakv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "emaillink"},
		Spec: keycloakv1alpha1.UserSpec{
			Email:       "emaillink@example.com",
			InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
			// userId omitted: email-only auto-link, left to the realm flow.
			IdentityProviderLink: &keycloakv1alpha1.IdentityProviderLink{Alias: "corp-oidc"},
		},
	}
	if err := shared.k8sClient.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	key := client.ObjectKeyFromObject(user)
	reconcileUserToSteady(t, ctx, r, key)

	got := getUser(t, ctx, key)
	if fake.federated(got.Status.UserID, "corp-oidc") {
		t.Errorf("email-only link must not pre-create an Admin-API federated identity; calls = %v", fake.calls)
	}
	if got.Status.ManagedIdentityProvider != "" {
		t.Errorf("email-only link must not record a managed IdP provider, got %q", got.Status.ManagedIdentityProvider)
	}
	status, _, _ := conditionStatus(got.Status.Conditions, ConditionReady)
	if status != metav1.ConditionTrue {
		t.Errorf("Ready = %v, want True", status)
	}
}

func TestUserReconcileReusePresentNoDuplicate(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-reuse"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	user := &keycloakv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "alice"},
		Spec: keycloakv1alpha1.UserSpec{
			Email:       "alice@example.com",
			InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
			Adopt:       true,
		},
	}
	if err := shared.k8sClient.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	fake := newFakeClient()
	fake.seedUser("alice@example.com") // pre-existing user
	r, _ := newUserReconciler(fake, ns)
	key := client.ObjectKeyFromObject(user)
	reconcileUserToSteady(t, ctx, r, key)

	got := getUser(t, ctx, key)
	status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
	if status != metav1.ConditionTrue || reason != ReasonAdopted {
		t.Errorf("Ready = (%v, %v), want (True, %s)", status, reason, ReasonAdopted)
	}
	if got.Status.Created {
		t.Errorf("status.Created = true, want false (adopted, not created)")
	}
	if !got.Status.Adopted {
		t.Errorf("status.Adopted = false, want true")
	}
	if fake.createUserCount != 0 {
		t.Errorf("CreateUser called %d times for a present user; want 0 (no duplicate)", fake.createUserCount)
	}
}

func TestUserReconcileConflictWithoutAdopt(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-conflict"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	user := &keycloakv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "carol"},
		Spec: keycloakv1alpha1.UserSpec{
			Email:       "carol@example.com",
			InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
			// Adopt defaults false.
		},
	}
	if err := shared.k8sClient.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	fake := newFakeClient()
	fake.seedUser("carol@example.com") // pre-existing, foreign user
	r, _ := newUserReconciler(fake, ns)
	key := client.ObjectKeyFromObject(user)
	reconcileUserToSteady(t, ctx, r, key)

	got := getUser(t, ctx, key)
	status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
	if status != metav1.ConditionFalse || reason != ReasonConflict {
		t.Errorf("Ready = (%v, %v), want (False, %s)", status, reason, ReasonConflict)
	}
	if got.Status.Created || got.Status.Adopted {
		t.Errorf("conflict must not claim the user: Created=%v Adopted=%v", got.Status.Created, got.Status.Adopted)
	}
	if fake.createUserCount != 0 {
		t.Errorf("CreateUser called for an unadopted conflicting user; want 0")
	}
}

func TestUserReconcileIdentityProviderLinkRemovalPrunes(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-idp-prune"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	user := &keycloakv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "eve"},
		Spec: keycloakv1alpha1.UserSpec{
			Email:                "eve@example.com",
			InstanceRef:          keycloakv1alpha1.InstanceReference{Name: "kc"},
			IdentityProviderLink: &keycloakv1alpha1.IdentityProviderLink{Alias: "corp-oidc", UserID: "sub-eve"},
		},
	}
	if err := shared.k8sClient.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	key := client.ObjectKeyFromObject(user)
	reconcileUserToSteady(t, ctx, r, key)

	got := getUser(t, ctx, key)
	if !fake.federated(got.Status.UserID, "corp-oidc") {
		t.Fatalf("IdP link not created initially")
	}
	if got.Status.ManagedIdentityProvider == "" {
		t.Fatalf("managed IdP provider not recorded, got %q", got.Status.ManagedIdentityProvider)
	}

	// Remove the IdP link from the spec; the next reconcile must delete the stale
	// federated identity and clear the managed status.
	got.Spec.IdentityProviderLink = nil
	if err := shared.k8sClient.Update(ctx, got); err != nil {
		t.Fatalf("update user spec: %v", err)
	}
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile (prune link): %v", err)
	}
	if fake.federated(got.Status.UserID, "corp-oidc") {
		t.Errorf("stale IdP link was not pruned after removal from spec")
	}
	after := getUser(t, ctx, key)
	if after.Status.ManagedIdentityProvider != "" {
		t.Errorf("managed IdP provider not cleared, got %q", after.Status.ManagedIdentityProvider)
	}
}

func TestUserReconcileIdentityProviderLinkSubjectVerifiedPrune(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-idp-subject"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	user := &keycloakv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "grace"},
		Spec: keycloakv1alpha1.UserSpec{
			Email:                "grace@example.com",
			InstanceRef:          keycloakv1alpha1.InstanceReference{Name: "kc"},
			IdentityProviderLink: &keycloakv1alpha1.IdentityProviderLink{Alias: "corp-oidc", UserID: "sub-grace"},
		},
	}
	if err := shared.k8sClient.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	key := client.ObjectKeyFromObject(user)
	reconcileUserToSteady(t, ctx, r, key)
	got := getUser(t, ctx, key)
	userID := got.Status.UserID
	if !fake.federated(userID, "corp-oidc") {
		t.Fatalf("IdP link not created")
	}

	// Simulate the link being recreated out of band to a DIFFERENT upstream subject.
	fake.setFederatedSubject(userID, "corp-oidc", "sub-someone-else")

	// Remove the link from spec; the prune must NOT delete the foreign link because
	// its subject no longer matches the one this CR created.
	got.Spec.IdentityProviderLink = nil
	if err := shared.k8sClient.Update(ctx, got); err != nil {
		t.Fatalf("update user spec: %v", err)
	}
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile (prune link): %v", err)
	}
	if !fake.federated(userID, "corp-oidc") {
		t.Errorf("subject-verified prune deleted a link recreated out of band to a different subject")
	}
	after := getUser(t, ctx, key)
	if after.Status.ManagedIdentityProvider != "" {
		t.Errorf("managed IdP provider not cleared after switch, got %q", after.Status.ManagedIdentityProvider)
	}
}

func TestUserReconcileReferenceGrant(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const userNS = "kc-user-xns-from"
	const instNS = "kc-user-xns-to"
	makeNamespace(t, ctx, userNS)
	makeNamespace(t, ctx, instNS)
	createIgnoreExists(t, ctx, newCredentialSecret(userNS, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, instNS, "kc")

	newUser := func(name string) *keycloakv1alpha1.User {
		u := &keycloakv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Namespace: userNS, Name: name},
			Spec: keycloakv1alpha1.UserSpec{
				Email:       name + "@example.com",
				InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc", Namespace: instNS},
			},
		}
		if err := shared.k8sClient.Create(ctx, u); err != nil {
			t.Fatalf("create user: %v", err)
		}
		return u
	}

	t.Run("denied without a grant", func(t *testing.T) {
		user := newUser("denied")
		fake := newFakeClient()
		r, _ := newUserReconciler(fake, userNS)
		key := client.ObjectKeyFromObject(user)
		_, _ = reconcileUser(ctx, r, key) // finalizer
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		got := getUser(t, ctx, key)
		status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
		if status != metav1.ConditionFalse || reason != ReasonReferenceNotGranted {
			t.Errorf("Ready = (%v, %v), want (False, %s)", status, reason, ReasonReferenceNotGranted)
		}
		if fake.createUserCount != 0 {
			t.Errorf("denied reference must not reach Keycloak")
		}
	})

	t.Run("allowed with a grant", func(t *testing.T) {
		grant := &securityv1alpha1.ReferenceGrant{
			ObjectMeta: metav1.ObjectMeta{Namespace: instNS, Name: "allow-user"},
			Spec: securityv1alpha1.ReferenceGrantSpec{
				From: []securityv1alpha1.ReferenceGrantFrom{{
					Group:     keycloakv1alpha1.GroupVersion.Group,
					Kind:      "User",
					Namespace: userNS,
				}},
				To: []securityv1alpha1.ReferenceGrantTo{{
					Group: keycloakv1alpha1.GroupVersion.Group,
					Kind:  "Instance",
				}},
			},
		}
		createIgnoreExists(t, ctx, grant)

		user := newUser("allowed")
		fake := newFakeClient()
		r, _ := newUserReconciler(fake, userNS)
		key := client.ObjectKeyFromObject(user)
		reconcileUserToSteady(t, ctx, r, key)
		got := getUser(t, ctx, key)
		status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
		if status != metav1.ConditionTrue || reason != ReasonCreated {
			t.Errorf("Ready = (%v, %v), want (True, %s)", status, reason, ReasonCreated)
		}
		if !fake.userExists("allowed@example.com") {
			t.Errorf("granted reference should have provisioned the user")
		}
	})
}

func TestUserRenameTransferFlow(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-transfer"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	old := &keycloakv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "old-user"},
		Spec: keycloakv1alpha1.UserSpec{
			Email:       "transfer@example.com",
			Username:    "transfer",
			InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
			IdentityProviderLink: &keycloakv1alpha1.IdentityProviderLink{
				Alias:  "corp-oidc",
				UserID: "sub-transfer",
			},
		},
	}
	if err := shared.k8sClient.Create(ctx, old); err != nil {
		t.Fatalf("create old user: %v", err)
	}
	oldKey := client.ObjectKeyFromObject(old)

	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	reconcileUserToSteady(t, ctx, r, oldKey)
	old = getUser(t, ctx, oldKey)
	if !old.Status.Created || old.Status.UserID == "" {
		t.Fatalf("old status = %+v, want created with UserID", old.Status)
	}
	oldID := old.Status.UserID
	if !fake.federated(oldID, "corp-oidc") {
		t.Fatalf("old user should have the declared IdP link before transfer")
	}

	old.Spec.DeletionPolicy = keycloakv1alpha1.DeletionPolicyOrphan
	if err := shared.k8sClient.Update(ctx, old); err != nil {
		t.Fatalf("setting old deletionPolicy: %v", err)
	}
	fake.resetCalls()
	if err := shared.k8sClient.Delete(ctx, old); err != nil {
		t.Fatalf("delete old user: %v", err)
	}
	if _, err := reconcileUser(ctx, r, oldKey); err != nil {
		t.Fatalf("reconcile old orphan: %v", err)
	}
	if gotCalls := fake.callCount(); gotCalls != 0 {
		t.Fatalf("orphan transfer should not call Keycloak; calls were %v", fake.calls)
	}
	if !fake.userExists("transfer@example.com") {
		t.Fatal("orphaned user should remain in Keycloak")
	}
	if !fake.federated(oldID, "corp-oidc") {
		t.Fatal("orphaned user should keep its existing IdP link")
	}

	replacement := &keycloakv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "new-user"},
		Spec: keycloakv1alpha1.UserSpec{
			Email:       "transfer@example.com",
			Username:    "transfer",
			InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
			Adopt:       true,
			IdentityProviderLink: &keycloakv1alpha1.IdentityProviderLink{
				Alias:  "corp-oidc",
				UserID: "sub-transfer",
			},
		},
	}
	if err := shared.k8sClient.Create(ctx, replacement); err != nil {
		t.Fatalf("create replacement user: %v", err)
	}
	newKey := client.ObjectKeyFromObject(replacement)
	reconcileUserToSteady(t, ctx, r, newKey)
	replacement = getUser(t, ctx, newKey)
	status, reason, _ := conditionStatus(replacement.Status.Conditions, ConditionReady)
	if status != metav1.ConditionTrue || reason != ReasonAdopted {
		t.Fatalf("replacement Ready = (%v, %v), want (True, %s)", status, reason, ReasonAdopted)
	}
	if replacement.Status.Created || !replacement.Status.Adopted {
		t.Fatalf("replacement Created=%v Adopted=%v, want adopted provenance", replacement.Status.Created, replacement.Status.Adopted)
	}
	if replacement.Status.UserID != oldID {
		t.Fatalf("replacement UserID = %q, want transferred ID %q", replacement.Status.UserID, oldID)
	}
	if !fake.federated(oldID, "corp-oidc") {
		t.Fatal("replacement should preserve the declared IdP link")
	}

	replacement.Spec.DeletionPolicy = keycloakv1alpha1.DeletionPolicyDelete
	if err := shared.k8sClient.Update(ctx, replacement); err != nil {
		t.Fatalf("setting replacement deletionPolicy: %v", err)
	}
	fake.resetCalls()
	if err := shared.k8sClient.Delete(ctx, replacement); err != nil {
		t.Fatalf("delete replacement user: %v", err)
	}
	if _, err := reconcileUser(ctx, r, newKey); err != nil {
		t.Fatalf("reconcile replacement delete: %v", err)
	}
	if fake.userExists("transfer@example.com") {
		t.Fatal("transferred user should be deleted after explicit Delete")
	}
	if !fake.callsContain("DeleteUser:" + oldID) {
		t.Fatalf("explicit Delete should delete transferred user by pinned UUID; calls were %v", fake.calls)
	}
}

func TestUserDelete(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-delete"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	t.Run("created user is deleted in Keycloak", func(t *testing.T) {
		user := &keycloakv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "del-created"},
			Spec: keycloakv1alpha1.UserSpec{
				Email:       "del-created@example.com",
				InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
			},
		}
		if err := shared.k8sClient.Create(ctx, user); err != nil {
			t.Fatalf("create: %v", err)
		}
		fake := newFakeClient()
		r, _ := newUserReconciler(fake, ns)
		key := client.ObjectKeyFromObject(user)
		reconcileUserToSteady(t, ctx, r, key)
		if !fake.userExists("del-created@example.com") {
			t.Fatalf("user not provisioned before delete")
		}

		if err := shared.k8sClient.Delete(ctx, getUser(t, ctx, key)); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("reconcile (delete): %v", err)
		}
		if fake.userExists("del-created@example.com") {
			t.Errorf("created user was not deleted in Keycloak on finalize")
		}
	})

	t.Run("adopted user is released not deleted", func(t *testing.T) {
		user := &keycloakv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "del-adopted"},
			Spec: keycloakv1alpha1.UserSpec{
				Email:                "del-adopted@example.com",
				InstanceRef:          keycloakv1alpha1.InstanceReference{Name: "kc"},
				Adopt:                true,
				IdentityProviderLink: &keycloakv1alpha1.IdentityProviderLink{Alias: "corp-oidc", UserID: "sub-abc"},
			},
		}
		if err := shared.k8sClient.Create(ctx, user); err != nil {
			t.Fatalf("create: %v", err)
		}
		fake := newFakeClient()
		userID := fake.seedUser("del-adopted@example.com")
		r, _ := newUserReconciler(fake, ns)
		key := client.ObjectKeyFromObject(user)
		reconcileUserToSteady(t, ctx, r, key)
		if !fake.federated(userID, "corp-oidc") {
			t.Fatalf("adopted user not linked to the declared IdP")
		}

		if err := shared.k8sClient.Delete(ctx, getUser(t, ctx, key)); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("reconcile (delete): %v", err)
		}
		if !fake.userExists("del-adopted@example.com") {
			t.Errorf("adopted user must not be deleted on release")
		}
		if fake.federated(userID, "corp-oidc") {
			t.Errorf("controller-added IdP link was not pruned on release")
		}
	})

	t.Run("orphan leaves created user untouched without Keycloak calls", func(t *testing.T) {
		user := &keycloakv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "del-orphan"},
			Spec: keycloakv1alpha1.UserSpec{
				Email:          "del-orphan@example.com",
				InstanceRef:    keycloakv1alpha1.InstanceReference{Name: "kc"},
				DeletionPolicy: keycloakv1alpha1.DeletionPolicyOrphan,
			},
		}
		if err := shared.k8sClient.Create(ctx, user); err != nil {
			t.Fatalf("create: %v", err)
		}
		fake := newFakeClient()
		r, _ := newUserReconciler(fake, ns)
		key := client.ObjectKeyFromObject(user)
		reconcileUserToSteady(t, ctx, r, key)
		if !fake.userExists("del-orphan@example.com") {
			t.Fatalf("precondition: user should exist")
		}
		fake.resetCalls()

		if err := shared.k8sClient.Delete(ctx, getUser(t, ctx, key)); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("reconcile (delete): %v", err)
		}
		if gotCalls := fake.callCount(); gotCalls != 0 {
			t.Errorf("deletionPolicy Orphan made Keycloak calls: %v", fake.calls)
		}
		if !fake.userExists("del-orphan@example.com") {
			t.Errorf("orphaned user should remain in Keycloak")
		}
	})

	t.Run("adopted user with explicit delete is deleted by pinned UUID", func(t *testing.T) {
		user := &keycloakv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "del-adopted-explicit"},
			Spec: keycloakv1alpha1.UserSpec{
				Email:                "del-adopted-explicit@example.com",
				InstanceRef:          keycloakv1alpha1.InstanceReference{Name: "kc"},
				Adopt:                true,
				IdentityProviderLink: &keycloakv1alpha1.IdentityProviderLink{Alias: "corp-oidc", UserID: "sub-explicit"},
				DeletionPolicy:       keycloakv1alpha1.DeletionPolicyDelete,
			},
		}
		if err := shared.k8sClient.Create(ctx, user); err != nil {
			t.Fatalf("create: %v", err)
		}
		fake := newFakeClient()
		userID := fake.seedUser("del-adopted-explicit@example.com")
		r, _ := newUserReconciler(fake, ns)
		key := client.ObjectKeyFromObject(user)
		reconcileUserToSteady(t, ctx, r, key)
		if !getUser(t, ctx, key).Status.Adopted {
			t.Fatalf("expected adopted user")
		}
		fake.resetCalls()

		if err := shared.k8sClient.Delete(ctx, getUser(t, ctx, key)); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("reconcile (delete): %v", err)
		}
		if fake.userExists("del-adopted-explicit@example.com") {
			t.Errorf("adopted user with deletionPolicy Delete should be deleted")
		}
		if !fake.callsContain("DeleteUser:" + userID) {
			t.Errorf("expected delete by pinned user UUID %q; calls = %v", userID, fake.calls)
		}
		if fake.callsContain("FederatedUnlink:" + userID + "/corp-oidc") {
			t.Errorf("explicit user delete should not separately prune the IdP link; calls = %v", fake.calls)
		}
	})

	t.Run("adopted user explicit delete releases out-of-band replacement", func(t *testing.T) {
		const email = "del-adopted-replaced@example.com"
		user := &keycloakv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "del-adopted-replaced"},
			Spec: keycloakv1alpha1.UserSpec{
				Email:          email,
				InstanceRef:    keycloakv1alpha1.InstanceReference{Name: "kc"},
				Adopt:          true,
				DeletionPolicy: keycloakv1alpha1.DeletionPolicyDelete,
			},
		}
		if err := shared.k8sClient.Create(ctx, user); err != nil {
			t.Fatalf("create: %v", err)
		}
		fake := newFakeClient()
		claimedID := fake.seedUser(email)
		r, _ := newUserReconciler(fake, ns)
		key := client.ObjectKeyFromObject(user)
		reconcileUserToSteady(t, ctx, r, key)
		if gotID := getUser(t, ctx, key).Status.UserID; gotID != claimedID {
			t.Fatalf("status.userID = %q, want claimed %q", gotID, claimedID)
		}

		renamed := fake.users[email]
		delete(fake.users, email)
		renamed.Email = "renamed-" + email
		fake.users[renamed.Email] = renamed
		replacementID := fake.seedUser(email)
		fake.resetCalls()

		if err := shared.k8sClient.Delete(ctx, getUser(t, ctx, key)); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("reconcile (delete): %v", err)
		}
		if !fake.userExists(renamed.Email) {
			t.Errorf("renamed originally-adopted user must not be deleted")
		}
		if !fake.userExists(email) {
			t.Errorf("foreign replacement user must not be deleted")
		}
		if fake.callsContain("DeleteUser:"+claimedID) || fake.callsContain("DeleteUser:"+replacementID) {
			t.Errorf("explicit delete must release on UUID mismatch, not delete either user; calls = %v", fake.calls)
		}
	})
}

// --- passwordSecretRef ---

// placeholderPassword values are obvious test placeholders, never real secrets.
const (
	placeholderPassword        = "placeholder-password-1"
	placeholderPasswordRotated = "placeholder-password-2"
)

// newPasswordSecret returns a kubernetes.io/basic-auth Secret carrying the
// password under the given key (the basic-auth "password" key when key is
// empty).
func newPasswordSecret(namespace, name, key, password string) *corev1.Secret {
	if key == "" {
		key = corev1.BasicAuthPasswordKey
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Type:       corev1.SecretTypeBasicAuth,
		Data: map[string][]byte{
			corev1.BasicAuthUsernameKey: []byte("placeholder-user"),
			key:                         []byte(password),
		},
	}
}

// createPasswordUser creates a User referencing the password Secret ref.
func createPasswordUser(t *testing.T, ctx context.Context, ns, name string, ref *keycloakv1alpha1.PasswordSecretReference, temporary bool) client.ObjectKey {
	t.Helper()
	user := &keycloakv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: keycloakv1alpha1.UserSpec{
			Email:             name + "@example.com",
			InstanceRef:       keycloakv1alpha1.InstanceReference{Name: "kc"},
			PasswordSecretRef: ref,
			PasswordTemporary: temporary,
		},
	}
	if err := shared.k8sClient.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	return client.ObjectKeyFromObject(user)
}

// assertNoPasswordInStatus fails when any condition message or the applied
// digest carries a password value.
func assertNoPasswordInStatus(t *testing.T, user *keycloakv1alpha1.User, passwords ...string) {
	t.Helper()
	for _, pw := range passwords {
		if strings.Contains(user.Status.AppliedPasswordHash, pw) {
			t.Errorf("status.appliedPasswordHash carries the password")
		}
		for _, c := range user.Status.Conditions {
			if strings.Contains(c.Message, pw) {
				t.Errorf("condition %s message carries the password: %q", c.Type, c.Message)
			}
		}
	}
}

// assertNoPasswordInEvents drains the recorder and fails when an event carries
// a password value.
func assertNoPasswordInEvents(t *testing.T, recorder interface{ drain() []string }, passwords ...string) {
	t.Helper()
	for _, e := range recorder.drain() {
		for _, pw := range passwords {
			if strings.Contains(e, pw) {
				t.Errorf("event carries the password: %q", e)
			}
		}
	}
}

func TestUserPasswordFromSameNamespaceSecret(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-pw-same"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")
	createIgnoreExists(t, ctx, newPasswordSecret(ns, "alice-password", "", placeholderPassword))

	key := createPasswordUser(t, ctx, ns, "alice", &keycloakv1alpha1.PasswordSecretReference{Name: "alice-password"}, false)
	if got := getUser(t, ctx, key); got.Spec.PasswordSecretRef.Key != keycloakv1alpha1.DefaultPasswordSecretKey {
		t.Errorf("passwordSecretRef.key defaulted to %q, want %q", got.Spec.PasswordSecretRef.Key, keycloakv1alpha1.DefaultPasswordSecretKey)
	}

	fake := newFakeClient()
	r, recorder := newUserReconciler(fake, ns)
	reconcileUserToSteady(t, ctx, r, key)

	got := getUser(t, ctx, key)
	status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
	if status != metav1.ConditionTrue || reason != ReasonCreated {
		t.Fatalf("Ready = (%v, %v), want (True, %s)", status, reason, ReasonCreated)
	}
	pw, ok := fake.password(got.Status.UserID)
	if !ok || pw.value != placeholderPassword || pw.temporary {
		t.Errorf("password = (%+v, %v), want the Secret value, not temporary", pw, ok)
	}
	if !strings.HasPrefix(got.Status.AppliedPasswordHash, "argon2id:v2:") {
		t.Errorf("appliedPasswordHash = %q, want an argon2id:v2 digest", got.Status.AppliedPasswordHash)
	}
	assertNoPasswordInStatus(t, got, placeholderPassword)
	firstHash := got.Status.AppliedPasswordHash

	t.Run("unchanged Secret is not applied again", func(t *testing.T) {
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("steady reconcile: %v", err)
		}
		if n := fake.setPasswordCalls(); n != 1 {
			t.Errorf("SetUserPassword calls = %d, want 1", n)
		}
	})

	t.Run("password changed in Keycloak is left alone", func(t *testing.T) {
		if err := fake.SetUserPassword(ctx, got.Status.UserID, "user-chosen-placeholder", false); err != nil {
			t.Fatal(err)
		}
		before := fake.setPasswordCalls()
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if n := fake.setPasswordCalls(); n != before {
			t.Errorf("SetUserPassword calls = %d, want %d: a user-chosen password must survive while the Secret is unchanged", n, before)
		}
		if pw, _ := fake.password(got.Status.UserID); pw.value != "user-chosen-placeholder" {
			t.Errorf("password = %q, want the user-chosen one kept", pw.value)
		}
	})

	t.Run("Secret change re-applies the password", func(t *testing.T) {
		secret := &corev1.Secret{}
		if err := shared.k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "alice-password"}, secret); err != nil {
			t.Fatal(err)
		}
		secret.Data[corev1.BasicAuthPasswordKey] = []byte(placeholderPasswordRotated)
		if err := shared.k8sClient.Update(ctx, secret); err != nil {
			t.Fatal(err)
		}
		before := fake.setPasswordCalls()
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if n := fake.setPasswordCalls(); n != before+1 {
			t.Errorf("SetUserPassword calls = %d, want %d", n, before+1)
		}
		if pw, _ := fake.password(got.Status.UserID); pw.value != placeholderPasswordRotated {
			t.Errorf("password = %q, want the rotated Secret value", pw.value)
		}
		after := getUser(t, ctx, key)
		if after.Status.AppliedPasswordHash == firstHash || after.Status.AppliedPasswordHash == "" {
			t.Errorf("appliedPasswordHash = %q, want a new digest", after.Status.AppliedPasswordHash)
		}
		if after.Status.LastMutationReason != keycloakv1alpha1.MutationReasonSpecChange || after.Status.LastDriftTime != nil {
			t.Errorf("mutation = (%q, drift %v), want SpecChange without drift", after.Status.LastMutationReason, after.Status.LastDriftTime)
		}
		assertNoPasswordInStatus(t, after, placeholderPassword, placeholderPasswordRotated)
	})

	t.Run("removing passwordSecretRef clears the digest and leaves Keycloak alone", func(t *testing.T) {
		u := getUser(t, ctx, key)
		u.Spec.PasswordSecretRef = nil
		if err := shared.k8sClient.Update(ctx, u); err != nil {
			t.Fatal(err)
		}
		before := fake.setPasswordCalls()
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if n := fake.setPasswordCalls(); n != before {
			t.Errorf("SetUserPassword calls = %d, want %d", n, before)
		}
		if after := getUser(t, ctx, key); after.Status.AppliedPasswordHash != "" {
			t.Errorf("appliedPasswordHash = %q, want cleared", after.Status.AppliedPasswordHash)
		}
	})

	assertNoPasswordInEvents(t, fakeRecorderDrainer{recorder}, placeholderPassword, placeholderPasswordRotated)
}

func TestUserPasswordTemporaryAndCustomKey(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-pw-temp"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")
	createIgnoreExists(t, ctx, newPasswordSecret(ns, "temp-password", "initial", placeholderPassword))

	key := createPasswordUser(t, ctx, ns, "temp", &keycloakv1alpha1.PasswordSecretReference{Name: "temp-password", Key: "initial"}, true)
	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	reconcileUserToSteady(t, ctx, r, key)

	got := getUser(t, ctx, key)
	pw, ok := fake.password(got.Status.UserID)
	if !ok || pw.value != placeholderPassword || !pw.temporary {
		t.Errorf("password = (%+v, %v), want the Secret value marked temporary", pw, ok)
	}

	// Flipping the temporary flag alone sets the password again.
	got.Spec.PasswordTemporary = false
	if err := shared.k8sClient.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := fake.setPasswordCalls(); n != 2 {
		t.Errorf("SetUserPassword calls = %d, want 2 after the temporary flag changed", n)
	}
	if pw, _ := fake.password(got.Status.UserID); pw.temporary {
		t.Errorf("password still temporary after passwordTemporary was set false")
	}
}

func TestUserPasswordCrossNamespaceReferenceGrant(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const userNS = "kc-user-pw-claim"
	const secretNS = "kc-user-pw-keycloak"
	makeNamespace(t, ctx, userNS)
	makeNamespace(t, ctx, secretNS)
	createIgnoreExists(t, ctx, newCredentialSecret(userNS, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, userNS, "kc")
	createIgnoreExists(t, ctx, newPasswordSecret(secretNS, "bob-password", "", placeholderPassword))

	key := createPasswordUser(t, ctx, userNS, "bob", &keycloakv1alpha1.PasswordSecretReference{Name: "bob-password", Namespace: secretNS}, false)
	fake := newFakeClient()
	r, recorder := newUserReconciler(fake, userNS)

	grant := func(name, secretName string) *securityv1alpha1.ReferenceGrant {
		return &securityv1alpha1.ReferenceGrant{
			ObjectMeta: metav1.ObjectMeta{Namespace: secretNS, Name: name},
			Spec: securityv1alpha1.ReferenceGrantSpec{
				From: []securityv1alpha1.ReferenceGrantFrom{{
					Group:     keycloakv1alpha1.GroupVersion.Group,
					Kind:      "User",
					Namespace: userNS,
				}},
				To: []securityv1alpha1.ReferenceGrantTo{{
					Group: "",
					Kind:  "Secret",
					Name:  &secretName,
				}},
			},
		}
	}

	assertDenied := func(t *testing.T) {
		t.Helper()
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		got := getUser(t, ctx, key)
		cond := meta.FindStatusCondition(got.Status.Conditions, ConditionReady)
		if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != ReasonPasswordSecretNotGranted {
			t.Fatalf("Ready = %+v, want False/%s", cond, ReasonPasswordSecretNotGranted)
		}
		for _, want := range []string{"security.holos.run ReferenceGrant", "namespace " + secretNS, "kind: Secret", "name: bob-password", "kind: User", "namespace: " + userNS} {
			if !strings.Contains(cond.Message, want) {
				t.Errorf("message %q does not name %q", cond.Message, want)
			}
		}
		if fake.createUserCount != 0 || fake.setPasswordCalls() != 0 {
			t.Errorf("a denied passwordSecretRef must not reach Keycloak; calls = %v", fake.calls)
		}
	}

	t.Run("denied without a grant", func(t *testing.T) {
		_, _ = reconcileUser(ctx, r, key) // finalizer
		assertDenied(t)
		assertEvent(t, recorder, ReasonPasswordSecretNotGranted)
	})

	t.Run("denied by a grant that names no Secret", func(t *testing.T) {
		unnamed := grant("allow-every-secret", "")
		unnamed.Spec.To[0].Name = nil
		createIgnoreExists(t, ctx, unnamed)
		assertDenied(t)
	})

	t.Run("denied by a grant naming another Secret", func(t *testing.T) {
		createIgnoreExists(t, ctx, grant("allow-other", "other-password"))
		assertDenied(t)
	})

	t.Run("allowed by a grant naming the Secret", func(t *testing.T) {
		createIgnoreExists(t, ctx, grant("allow-bob-password", "bob-password"))
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		got := getUser(t, ctx, key)
		status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
		if status != metav1.ConditionTrue || reason != ReasonCreated {
			t.Fatalf("Ready = (%v, %v), want (True, %s)", status, reason, ReasonCreated)
		}
		if pw, ok := fake.password(got.Status.UserID); !ok || pw.value != placeholderPassword {
			t.Errorf("password = (%+v, %v), want the cross-namespace Secret value", pw, ok)
		}
	})
}

func TestUserPasswordMissingSecretAndKey(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-pw-missing"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")

	key := createPasswordUser(t, ctx, ns, "carol", &keycloakv1alpha1.PasswordSecretReference{Name: "carol-password"}, false)
	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)

	expectNotReady := func(t *testing.T, wantReason string) {
		t.Helper()
		result, err := reconcileUser(ctx, r, key)
		if err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if result.RequeueAfter != requeueDependency {
			t.Errorf("RequeueAfter = %v, want %v", result.RequeueAfter, requeueDependency)
		}
		got := getUser(t, ctx, key)
		status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
		if status != metav1.ConditionFalse || reason != wantReason {
			t.Errorf("Ready = (%v, %v), want (False, %s)", status, reason, wantReason)
		}
		if fake.createUserCount != 0 {
			t.Errorf("an unresolved password must not create the Keycloak user")
		}
	}

	t.Run("missing Secret", func(t *testing.T) {
		_, _ = reconcileUser(ctx, r, key) // finalizer
		expectNotReady(t, ReasonPasswordSecretNotFound)
	})

	t.Run("missing key", func(t *testing.T) {
		createIgnoreExists(t, ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "carol-password"},
			Data:       map[string][]byte{"other": []byte("placeholder")},
		})
		expectNotReady(t, ReasonPasswordSecretKeyNotFound)
	})

	t.Run("key added", func(t *testing.T) {
		secret := &corev1.Secret{}
		if err := shared.k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "carol-password"}, secret); err != nil {
			t.Fatal(err)
		}
		secret.Data[keycloakv1alpha1.DefaultPasswordSecretKey] = []byte(placeholderPassword)
		if err := shared.k8sClient.Update(ctx, secret); err != nil {
			t.Fatal(err)
		}
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		got := getUser(t, ctx, key)
		status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
		if status != metav1.ConditionTrue || reason != ReasonCreated {
			t.Errorf("Ready = (%v, %v), want (True, %s)", status, reason, ReasonCreated)
		}
		if pw, ok := fake.password(got.Status.UserID); !ok || pw.value != placeholderPassword {
			t.Errorf("password = (%+v, %v), want the Secret value", pw, ok)
		}
	})
}

func TestUserPasswordSetFailureRetries(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-pw-fail"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")
	createIgnoreExists(t, ctx, newPasswordSecret(ns, "dave-password", "", placeholderPassword))

	key := createPasswordUser(t, ctx, ns, "dave", &keycloakv1alpha1.PasswordSecretReference{Name: "dave-password"}, false)
	fake := newFakeClient()
	fake.setPasswordErr = &keycloak.APIError{StatusCode: http.StatusServiceUnavailable, Method: http.MethodPut, Path: "/users/x/reset-password", Message: "unavailable"}
	r, _ := newUserReconciler(fake, ns)

	_, _ = reconcileUser(ctx, r, key) // finalizer
	if _, err := reconcileUser(ctx, r, key); err == nil {
		t.Fatalf("reconcile: want the SetUserPassword error")
	}
	got := getUser(t, ctx, key)
	status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
	if status != metav1.ConditionFalse || reason != ReasonKeycloakError {
		t.Errorf("Ready = (%v, %v), want (False, %s)", status, reason, ReasonKeycloakError)
	}
	if got.Status.AppliedPasswordHash != "" {
		t.Errorf("appliedPasswordHash = %q, want empty after a failed set", got.Status.AppliedPasswordHash)
	}
	if !got.Status.Created || got.Status.LastMutatedTime == nil {
		t.Errorf("the completed create must be recorded before the failure: created=%v lastMutatedTime=%v", got.Status.Created, got.Status.LastMutatedTime)
	}
	assertNoPasswordInStatus(t, got, placeholderPassword)

	fake.setPasswordErr = nil
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile after recovery: %v", err)
	}
	got = getUser(t, ctx, key)
	if got.Status.AppliedPasswordHash == "" {
		t.Errorf("appliedPasswordHash not recorded after the retry succeeded")
	}
	if pw, ok := fake.password(got.Status.UserID); !ok || pw.value != placeholderPassword {
		t.Errorf("password = (%+v, %v), want the Secret value after retry", pw, ok)
	}
}

// fakeRecorderDrainer drains a record.FakeRecorder's buffered events.
type fakeRecorderDrainer struct{ r *record.FakeRecorder }

func (d fakeRecorderDrainer) drain() []string {
	var out []string
	for {
		select {
		case e := <-d.r.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

func TestPasswordDigest(t *testing.T) {
	pw := &desiredPassword{value: placeholderPassword}
	d1, err := newPasswordDigest(pw)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := newPasswordDigest(pw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(d1, "argon2id:v2:m=19456,t=2,p=1:") {
		t.Errorf("digest = %q, want the argon2id:v2 encoding with OWASP parameters", d1)
	}
	if d1 == d2 {
		t.Errorf("two digests of one password are equal; want a fresh salt each time")
	}
	if strings.Contains(d1, placeholderPassword) {
		t.Errorf("digest carries the password")
	}
	if !passwordDigestMatches(d1, pw) || !passwordDigestMatches(d2, pw) {
		t.Errorf("digest does not match the password it was made from")
	}
	if passwordDigestMatches(d1, &desiredPassword{value: placeholderPasswordRotated}) {
		t.Errorf("digest matches a different password")
	}
	if passwordDigestMatches(d1, &desiredPassword{value: placeholderPassword, temporary: true}) {
		t.Errorf("digest matches a different temporary flag")
	}
	parts := strings.Split(d1, ":")
	for name, stored := range map[string]string{
		"empty":           "",
		"v1 hmac":         "hmac-sha256:v1:0123456789abcdef",
		"garbage":         "argon2id:v2:nonsense",
		"huge memory":     strings.Join([]string{parts[0], parts[1], "m=4194304,t=2,p=1", parts[3], parts[4]}, ":"),
		"zero passes":     strings.Join([]string{parts[0], parts[1], "m=19456,t=0,p=1", parts[3], parts[4]}, ":"),
		"unknown param":   strings.Join([]string{parts[0], parts[1], "m=19456,t=2,x=1", parts[3], parts[4]}, ":"),
		"short salt":      strings.Join([]string{parts[0], parts[1], parts[2], "AAAA", parts[4]}, ":"),
		"other version":   strings.Join([]string{parts[0], "v3", parts[2], parts[3], parts[4]}, ":"),
		"truncated parts": strings.Join(parts[:4], ":"),
	} {
		if passwordDigestMatches(stored, pw) {
			t.Errorf("%s stored value matched; want it to count as differing", name)
		}
	}
}

func TestUserPasswordSurvivesCredentialRotation(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-pw-rotate-cred"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")
	createIgnoreExists(t, ctx, newPasswordSecret(ns, "erin-password", "", placeholderPassword))

	key := createPasswordUser(t, ctx, ns, "erin", &keycloakv1alpha1.PasswordSecretReference{Name: "erin-password"}, false)
	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	reconcileUserToSteady(t, ctx, r, key)
	if n := fake.setPasswordCalls(); n != 1 {
		t.Fatalf("SetUserPassword calls = %d, want 1", n)
	}

	cred := &corev1.Secret{}
	if err := shared.k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: keycloakv1alpha1.DefaultCredentialsSecretName}, cred); err != nil {
		t.Fatal(err)
	}
	cred.Data[credentialKeyClientSecret] = []byte("rotated-placeholder")
	if err := shared.k8sClient.Update(ctx, cred); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile after credential rotation: %v", err)
	}
	if n := fake.setPasswordCalls(); n != 1 {
		t.Errorf("SetUserPassword calls = %d after rotating the admin credential, want 1: a user-chosen password must survive", n)
	}
}

func TestUserPasswordDistinctDigests(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-pw-distinct"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")
	createIgnoreExists(t, ctx, newPasswordSecret(ns, "shared-password", "", placeholderPassword))

	ref := &keycloakv1alpha1.PasswordSecretReference{Name: "shared-password"}
	keyA := createPasswordUser(t, ctx, ns, "frank", ref.DeepCopy(), false)
	keyB := createPasswordUser(t, ctx, ns, "grace", ref.DeepCopy(), false)
	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	reconcileUserToSteady(t, ctx, r, keyA)
	reconcileUserToSteady(t, ctx, r, keyB)

	a, b := getUser(t, ctx, keyA), getUser(t, ctx, keyB)
	if a.Status.AppliedPasswordHash == "" || b.Status.AppliedPasswordHash == "" {
		t.Fatalf("digests not recorded: %q, %q", a.Status.AppliedPasswordHash, b.Status.AppliedPasswordHash)
	}
	if a.Status.AppliedPasswordHash == b.Status.AppliedPasswordHash {
		t.Errorf("two Users with the same password show the same digest")
	}
}

func TestUserPasswordRejected(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-pw-rejected"
	const policyHint = "invalidPasswordMinLengthMessage-hint"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")
	createIgnoreExists(t, ctx, newPasswordSecret(ns, "heidi-password", "", placeholderPassword))

	key := createPasswordUser(t, ctx, ns, "heidi", &keycloakv1alpha1.PasswordSecretReference{Name: "heidi-password"}, false)
	fake := newFakeClient()
	fake.setPasswordErr = &keycloak.APIError{StatusCode: http.StatusBadRequest, Method: http.MethodPut, Path: "/users/x/reset-password", Message: policyHint}
	r, recorder := newUserReconciler(fake, ns)

	_, _ = reconcileUser(ctx, r, key) // finalizer
	result, err := reconcileUser(ctx, r, key)
	if err != nil {
		t.Fatalf("reconcile returned %v; a rejected password must not back off", err)
	}
	if result.RequeueAfter != keycloakExternalResourceResync {
		t.Errorf("RequeueAfter = %v, want the resync %v", result.RequeueAfter, keycloakExternalResourceResync)
	}
	got := getUser(t, ctx, key)
	cond := meta.FindStatusCondition(got.Status.Conditions, ConditionReady)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != ReasonPasswordRejected {
		t.Fatalf("Ready = %+v, want False/%s", cond, ReasonPasswordRejected)
	}
	if !strings.Contains(cond.Message, ns+"/heidi-password") {
		t.Errorf("message %q does not name the Secret", cond.Message)
	}
	if strings.Contains(cond.Message, policyHint) {
		t.Errorf("message %q echoes Keycloak's policy response", cond.Message)
	}
	if !got.Status.Created || got.Status.LastMutatedTime == nil {
		t.Errorf("the completed create must be recorded: created=%v lastMutatedTime=%v", got.Status.Created, got.Status.LastMutatedTime)
	}
	if got.Status.AppliedPasswordHash != "" {
		t.Errorf("appliedPasswordHash = %q, want empty after a rejection", got.Status.AppliedPasswordHash)
	}
	assertNoPasswordInStatus(t, got, placeholderPassword)
	for _, e := range (fakeRecorderDrainer{recorder}).drain() {
		if strings.Contains(e, policyHint) || strings.Contains(e, placeholderPassword) {
			t.Errorf("event %q leaks the policy response or password", e)
		}
	}

	// A Secret with an acceptable password is set at the next resync.
	fake.setPasswordErr = nil
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile after fixing the password: %v", err)
	}
	got = getUser(t, ctx, key)
	if status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady); status != metav1.ConditionTrue {
		t.Errorf("Ready = (%v, %v), want True once Keycloak accepts the password", status, reason)
	}
}

func TestUserPasswordInvalidUTF8(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-pw-utf8"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")
	createIgnoreExists(t, ctx, newPasswordSecret(ns, "ivan-password", "", "\xff\xfe"))

	key := createPasswordUser(t, ctx, ns, "ivan", &keycloakv1alpha1.PasswordSecretReference{Name: "ivan-password"}, false)
	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	_, _ = reconcileUser(ctx, r, key) // finalizer
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got := getUser(t, ctx, key)
	if status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady); status != metav1.ConditionFalse || reason != ReasonPasswordSecretInvalid {
		t.Errorf("Ready = (%v, %v), want (False, %s)", status, reason, ReasonPasswordSecretInvalid)
	}
	if fake.createUserCount != 0 || fake.setPasswordCalls() != 0 {
		t.Errorf("an invalid password must not reach Keycloak; calls = %v", fake.calls)
	}
}

func TestUserPasswordAdoptSetsPassword(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-pw-adopt"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")
	createIgnoreExists(t, ctx, newPasswordSecret(ns, "judy-password", "", placeholderPassword))

	fake := newFakeClient()
	existingID := fake.seedUser("judy@example.com")
	user := &keycloakv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "judy"},
		Spec: keycloakv1alpha1.UserSpec{
			Email:             "judy@example.com",
			InstanceRef:       keycloakv1alpha1.InstanceReference{Name: "kc"},
			Adopt:             true,
			PasswordSecretRef: &keycloakv1alpha1.PasswordSecretReference{Name: "judy-password"},
		},
	}
	if err := shared.k8sClient.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	r, _ := newUserReconciler(fake, ns)
	key := client.ObjectKeyFromObject(user)
	reconcileUserToSteady(t, ctx, r, key)

	got := getUser(t, ctx, key)
	if status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady); status != metav1.ConditionTrue || reason != ReasonAdopted {
		t.Fatalf("Ready = (%v, %v), want (True, %s)", status, reason, ReasonAdopted)
	}
	if pw, ok := fake.password(existingID); !ok || pw.value != placeholderPassword {
		t.Errorf("adopted user's password = (%+v, %v), want the Secret value", pw, ok)
	}
	if fake.createUserCount != 0 {
		t.Errorf("adoption created a user")
	}
}

func TestUserPasswordRecreatedUserGetsPassword(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-pw-recreate"
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")
	createIgnoreExists(t, ctx, newPasswordSecret(ns, "mallory-password", "", placeholderPassword))

	key := createPasswordUser(t, ctx, ns, "mallory", &keycloakv1alpha1.PasswordSecretReference{Name: "mallory-password"}, false)
	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	reconcileUserToSteady(t, ctx, r, key)
	first := getUser(t, ctx, key)

	// Delete the Keycloak user out of band.
	if err := fake.DeleteUserIfExists(ctx, first.Status.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile after out-of-band delete: %v", err)
	}
	got := getUser(t, ctx, key)
	if got.Status.UserID == "" || got.Status.UserID == first.Status.UserID {
		t.Fatalf("status.UserID = %q, want a new Keycloak user (was %q)", got.Status.UserID, first.Status.UserID)
	}
	if pw, ok := fake.password(got.Status.UserID); !ok || pw.value != placeholderPassword {
		t.Errorf("re-created user's password = (%+v, %v), want the Secret value", pw, ok)
	}
	if n := fake.setPasswordCalls(); n != 2 {
		t.Errorf("SetUserPassword calls = %d, want 2", n)
	}
}

// createNamedUser creates a User in ns with the given names.
func createNamedUser(t *testing.T, ctx context.Context, ns, name, firstName, lastName string, adopt bool) client.ObjectKey {
	t.Helper()
	user := &keycloakv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: keycloakv1alpha1.UserSpec{
			Email:       name + "@example.com",
			InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
			FirstName:   firstName,
			LastName:    lastName,
			Adopt:       adopt,
		},
	}
	if err := shared.k8sClient.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	return client.ObjectKeyFromObject(user)
}

// namesNamespace prepares a namespace with a credential and a Ready Instance.
func namesNamespace(t *testing.T, ctx context.Context, ns string) {
	t.Helper()
	makeNamespace(t, ctx, ns)
	createIgnoreExists(t, ctx, newCredentialSecret(ns, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, ns, "kc")
}

func assertUserNames(t *testing.T, fake *fakeClient, email, wantFirst, wantLast string) {
	t.Helper()
	if first, last := fake.userNames(email); first != wantFirst || last != wantLast {
		t.Errorf("Keycloak names of %s = (%q, %q), want (%q, %q)", email, first, last, wantFirst, wantLast)
	}
}

func TestUserNamesSetAtCreate(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-names-create"
	namesNamespace(t, ctx, ns)

	key := createNamedUser(t, ctx, ns, "nina", "Nina", "Example", false)
	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	reconcileUserToSteady(t, ctx, r, key)

	got := getUser(t, ctx, key)
	if status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady); status != metav1.ConditionTrue || reason != ReasonCreated {
		t.Fatalf("Ready = (%v, %v), want (True, %s)", status, reason, ReasonCreated)
	}
	assertUserNames(t, fake, "nina@example.com", "Nina", "Example")
	if n := fake.setUserNamesCalls(); n != 0 {
		t.Errorf("SetUserNames calls = %d, want 0: the names go in the create", n)
	}

	// A steady reconcile leaves names already in place alone.
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("steady reconcile: %v", err)
	}
	if n := fake.setUserNamesCalls(); n != 0 {
		t.Errorf("SetUserNames calls after steady reconcile = %d, want 0", n)
	}
}

func TestUserNamesSpecChangeUpdatesKeycloak(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-names-change"
	namesNamespace(t, ctx, ns)

	key := createNamedUser(t, ctx, ns, "oscar", "Oscar", "Example", false)
	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	reconcileUserToSteady(t, ctx, r, key)
	first := getUser(t, ctx, key)
	firstMutated := first.Status.LastMutatedTime.DeepCopy()

	time.Sleep(time.Second + 100*time.Millisecond)
	first.Spec.FirstName = "Oskar"
	if err := shared.k8sClient.Update(ctx, first); err != nil {
		t.Fatalf("update user spec: %v", err)
	}
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile (names change): %v", err)
	}
	assertUserNames(t, fake, "oscar@example.com", "Oskar", "Example")
	if n := fake.setUserNamesCalls(); n != 1 {
		t.Errorf("SetUserNames calls = %d, want 1", n)
	}
	got := getUser(t, ctx, key)
	if got.Status.LastMutatedTime == nil || !got.Status.LastMutatedTime.After(firstMutated.Time) {
		t.Errorf("lastMutatedTime = %v, want after %v", got.Status.LastMutatedTime, firstMutated)
	}
	if got.Status.LastMutationReason != keycloakv1alpha1.MutationReasonSpecChange {
		t.Errorf("lastMutationReason = %q, want %q", got.Status.LastMutationReason, keycloakv1alpha1.MutationReasonSpecChange)
	}
	if got.Status.LastDriftTime != nil {
		t.Errorf("lastDriftTime = %v, want nil for a spec change", got.Status.LastDriftTime)
	}
}

func TestUserNamesDriftCorrected(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-names-drift"
	namesNamespace(t, ctx, ns)

	key := createNamedUser(t, ctx, ns, "pia", "Pia", "Example", false)
	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	reconcileUserToSteady(t, ctx, r, key)

	// Someone changes both names in Keycloak.
	fake.setUserNamesDirect("pia@example.com", "Changed", "Elsewhere")
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile (drift): %v", err)
	}
	assertUserNames(t, fake, "pia@example.com", "Pia", "Example")
	got := getUser(t, ctx, key)
	if got.Status.LastMutationReason != keycloakv1alpha1.MutationReasonDriftRemediation {
		t.Errorf("lastMutationReason = %q, want %q", got.Status.LastMutationReason, keycloakv1alpha1.MutationReasonDriftRemediation)
	}
	if got.Status.LastDriftTime == nil || !got.Status.LastDriftTime.Equal(got.Status.LastMutatedTime) {
		t.Errorf("lastDriftTime = %v, lastMutatedTime = %v; want the same instant", got.Status.LastDriftTime, got.Status.LastMutatedTime)
	}
}

func TestUserNamesRemovedLeavesKeycloak(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-names-removed"
	namesNamespace(t, ctx, ns)

	key := createNamedUser(t, ctx, ns, "quinn", "Quinn", "Example", false)
	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	reconcileUserToSteady(t, ctx, r, key)

	got := getUser(t, ctx, key)
	got.Spec.FirstName = ""
	got.Spec.LastName = ""
	if err := shared.k8sClient.Update(ctx, got); err != nil {
		t.Fatalf("update user spec: %v", err)
	}
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile (names removed): %v", err)
	}
	assertUserNames(t, fake, "quinn@example.com", "Quinn", "Example")

	// A name entered later in Keycloak, on the profile form, is kept too.
	fake.setUserNamesDirect("quinn@example.com", "Q", "Typed")
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile (after profile edit): %v", err)
	}
	assertUserNames(t, fake, "quinn@example.com", "Q", "Typed")
	if n := fake.setUserNamesCalls(); n != 0 {
		t.Errorf("SetUserNames calls = %d, want 0 once names are removed from spec", n)
	}
	if status, _, _ := conditionStatus(getUser(t, ctx, key).Status.Conditions, ConditionReady); status != metav1.ConditionTrue {
		t.Errorf("Ready = %v, want True", status)
	}
}

func TestUserWithoutNamesUnchanged(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-names-none"
	namesNamespace(t, ctx, ns)

	key := createNamedUser(t, ctx, ns, "ruth", "", "", false)
	fake := newFakeClient()
	r, _ := newUserReconciler(fake, ns)
	reconcileUserToSteady(t, ctx, r, key)
	assertUserNames(t, fake, "ruth@example.com", "", "")

	// The user fills in Keycloak's profile form at first sign-in.
	fake.setUserNamesDirect("ruth@example.com", "Ruth", "Typed")
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	assertUserNames(t, fake, "ruth@example.com", "Ruth", "Typed")
	if n := fake.setUserNamesCalls(); n != 0 {
		t.Errorf("SetUserNames calls = %d, want 0 for a User without names", n)
	}
	got := getUser(t, ctx, key)
	if got.Status.LastDriftTime != nil {
		t.Errorf("lastDriftTime = %v, want nil: unmanaged names are not drift", got.Status.LastDriftTime)
	}
}

func TestUserNamesAdoptSetsNames(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-names-adopt"
	namesNamespace(t, ctx, ns)

	fake := newFakeClient()
	existingID := fake.seedUser("sam@example.com")
	// The existing user already has the desired last name but no first name.
	fake.setUserNamesDirect("sam@example.com", "", "Example")
	key := createNamedUser(t, ctx, ns, "sam", "Sam", "Example", true)
	r, _ := newUserReconciler(fake, ns)
	reconcileUserToSteady(t, ctx, r, key)

	got := getUser(t, ctx, key)
	if status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady); status != metav1.ConditionTrue || reason != ReasonAdopted {
		t.Fatalf("Ready = (%v, %v), want (True, %s)", status, reason, ReasonAdopted)
	}
	if got.Status.UserID != existingID {
		t.Fatalf("status.UserID = %q, want adopted %q", got.Status.UserID, existingID)
	}
	assertUserNames(t, fake, "sam@example.com", "Sam", "Example")
	if n := fake.setUserNamesCalls(); n != 1 {
		t.Errorf("SetUserNames calls = %d, want 1", n)
	}
	if fake.createUserCount != 0 {
		t.Errorf("adoption created a user")
	}
	if got.Status.LastMutatedTime == nil || got.Status.LastMutationReason != keycloakv1alpha1.MutationReasonSpecChange {
		t.Errorf("mutation status = (%v, %q), want a time with %q", got.Status.LastMutatedTime, got.Status.LastMutationReason, keycloakv1alpha1.MutationReasonSpecChange)
	}
}

func TestUserNamesMaxLength(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-names-maxlen"
	namesNamespace(t, ctx, ns)

	for _, tc := range []struct {
		name        string
		first, last string
		wantErr     bool
	}{
		{name: "max-ok", first: strings.Repeat("a", 255), last: strings.Repeat("b", 255)},
		{name: "first-too-long", first: strings.Repeat("a", 256), wantErr: true},
		{name: "last-too-long", last: strings.Repeat("b", 256), wantErr: true},
		{name: "inner-space-ok", first: "Mary Ann", last: "van Example"},
		{name: "first-leading-space", first: " Ann", wantErr: true},
		{name: "first-trailing-space", first: "Ann ", wantErr: true},
		{name: "last-trailing-newline", last: "Example\n", wantErr: true},
		{name: "last-leading-tab", last: "\tExample", wantErr: true},
	} {
		user := &keycloakv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: tc.name},
			Spec: keycloakv1alpha1.UserSpec{
				Email:       tc.name + "@example.com",
				InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
				FirstName:   tc.first,
				LastName:    tc.last,
			},
		}
		err := shared.k8sClient.Create(ctx, user)
		if tc.wantErr && err == nil {
			t.Errorf("%s: create accepted, want a validation error", tc.name)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s: create rejected: %v", tc.name, err)
		}
	}
}

// seedNamesDriftedUser adopts an existing Keycloak user whose names differ
// from the User's, with an IdP link and a password, so the first reconcile has
// every side effect to apply.
func seedNamesDriftedUser(t *testing.T, ctx context.Context, ns, name string, fake *fakeClient) client.ObjectKey {
	t.Helper()
	createIgnoreExists(t, ctx, newPasswordSecret(ns, name+"-password", "", placeholderPassword))
	fake.seedUser(name + "@example.com")
	user := &keycloakv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: keycloakv1alpha1.UserSpec{
			Email:       name + "@example.com",
			InstanceRef: keycloakv1alpha1.InstanceReference{Name: "kc"},
			FirstName:   "Wanted",
			LastName:    "Example",
			Adopt:       true,
			IdentityProviderLink: &keycloakv1alpha1.IdentityProviderLink{
				Alias:  "corp-oidc",
				UserID: "upstream-" + name,
			},
			PasswordSecretRef: &keycloakv1alpha1.PasswordSecretReference{Name: name + "-password"},
		},
	}
	if err := shared.k8sClient.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	return client.ObjectKeyFromObject(user)
}

func TestUserNamesRejected(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-names-rejected"
	namesNamespace(t, ctx, ns)

	fake := newFakeClient()
	const keycloakHint = "error-person-name-invalid-character"
	fake.setUserNamesErr = &keycloak.APIError{StatusCode: http.StatusBadRequest, Method: http.MethodPut, Path: "/users/x", Message: keycloakHint}
	key := seedNamesDriftedUser(t, ctx, ns, "tess", fake)
	r, recorder := newUserReconciler(fake, ns)
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile (finalizer): %v", err)
	}
	result, err := reconcileUser(ctx, r, key)
	if err != nil {
		t.Fatalf("a rejected name must not return an error for backoff, got %v", err)
	}
	if result.RequeueAfter != keycloakExternalResourceResync {
		t.Errorf("RequeueAfter = %v, want the resync %v", result.RequeueAfter, keycloakExternalResourceResync)
	}

	got := getUser(t, ctx, key)
	status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
	if status != metav1.ConditionFalse || reason != ReasonNamesRejected {
		t.Errorf("Ready = (%v, %v), want (False, %s)", status, reason, ReasonNamesRejected)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, ConditionReady)
	if cond != nil && strings.Contains(cond.Message, keycloakHint) {
		t.Errorf("condition message carries Keycloak's response: %q", cond.Message)
	}
	// The link and the password still applied, and their stamp persisted.
	if !fake.federated(got.Status.UserID, "corp-oidc") {
		t.Errorf("IdP link not created when the names were rejected")
	}
	if pw, ok := fake.password(got.Status.UserID); !ok || pw.value != placeholderPassword {
		t.Errorf("password not set when the names were rejected: (%+v, %v)", pw, ok)
	}
	if got.Status.AppliedPasswordHash == "" {
		t.Errorf("appliedPasswordHash not persisted")
	}
	if got.Status.LastMutatedTime == nil || got.Status.LastMutationReason != keycloakv1alpha1.MutationReasonSpecChange {
		t.Errorf("mutation stamp = (%v, %q), want a SpecChange time", got.Status.LastMutatedTime, got.Status.LastMutationReason)
	}
	assertEvent(t, recorder, ReasonNamesRejected)
}

func TestUserNamesKeycloakErrorBacksOff(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-names-error"
	namesNamespace(t, ctx, ns)

	fake := newFakeClient()
	fake.setUserNamesErr = &keycloak.APIError{StatusCode: http.StatusInternalServerError, Method: http.MethodPut, Path: "/users/x", Message: "boom"}
	key := seedNamesDriftedUser(t, ctx, ns, "uma", fake)
	r, _ := newUserReconciler(fake, ns)
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile (finalizer): %v", err)
	}
	if _, err := reconcileUser(ctx, r, key); err == nil {
		t.Fatalf("a non-400 names failure must return an error for backoff")
	}

	got := getUser(t, ctx, key)
	status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
	if status != metav1.ConditionFalse || reason != ReasonKeycloakError {
		t.Errorf("Ready = (%v, %v), want (False, %s)", status, reason, ReasonKeycloakError)
	}
	// Partial failure: the IdP link created before the names step is stamped
	// and persisted with the failure.
	if !fake.federated(got.Status.UserID, "corp-oidc") {
		t.Errorf("IdP link not created before the names step")
	}
	if got.Status.LastMutatedTime == nil || got.Status.LastMutationReason != keycloakv1alpha1.MutationReasonSpecChange {
		t.Errorf("mutation stamp = (%v, %q), want the earlier mutations stamped SpecChange", got.Status.LastMutatedTime, got.Status.LastMutationReason)
	}
}

// TestUserRepeatedKeycloakErrorKeepsMutationStamp starts from a User that
// already shows a KeycloakError, then has a reconcile complete a mutation (a
// password set from a changed Secret) before failing again with the same
// error. The condition does not change, but the mutation's stamp and the
// applied password digest must still be written.
func TestUserRepeatedKeycloakErrorKeepsMutationStamp(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-repeat-error"
	namesNamespace(t, ctx, ns)

	fake := newFakeClient()
	fake.setUserNamesErr = &keycloak.APIError{StatusCode: http.StatusInternalServerError, Method: http.MethodPut, Path: "/users/x", Message: "boom"}
	key := seedNamesDriftedUser(t, ctx, ns, "vera", fake)
	r, _ := newUserReconciler(fake, ns)
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile (finalizer): %v", err)
	}
	if _, err := reconcileUser(ctx, r, key); err == nil {
		t.Fatalf("first reconcile: want the names error")
	}
	first := getUser(t, ctx, key)
	firstCond := meta.FindStatusCondition(first.Status.Conditions, ConditionReady)
	if firstCond == nil || firstCond.Reason != ReasonKeycloakError {
		t.Fatalf("Ready = %+v, want reason %s", firstCond, ReasonKeycloakError)
	}
	if first.Status.LastMutatedTime == nil || first.Status.AppliedPasswordHash == "" {
		t.Fatalf("first reconcile did not persist its mutations: lastMutatedTime=%v appliedPasswordHash=%q", first.Status.LastMutatedTime, first.Status.AppliedPasswordHash)
	}

	// Change the password, so the next reconcile sets it in Keycloak before the
	// names step fails again in the same way.
	secret := &corev1.Secret{}
	if err := shared.k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "vera-password"}, secret); err != nil {
		t.Fatalf("get password secret: %v", err)
	}
	const changedPassword = "placeholder-changed-password"
	secret.Data[corev1.BasicAuthPasswordKey] = []byte(changedPassword)
	if err := shared.k8sClient.Update(ctx, secret); err != nil {
		t.Fatalf("update password secret: %v", err)
	}
	time.Sleep(time.Second + 100*time.Millisecond)
	if _, err := reconcileUser(ctx, r, key); err == nil {
		t.Fatalf("second reconcile: want the names error again")
	}
	if pw, ok := fake.password(first.Status.UserID); !ok || pw.value != changedPassword {
		t.Fatalf("password = (%+v, %v), want the changed Secret value set", pw, ok)
	}

	got := getUser(t, ctx, key)
	cond := meta.FindStatusCondition(got.Status.Conditions, ConditionReady)
	if cond == nil || cond.Reason != ReasonKeycloakError || cond.Message != firstCond.Message {
		t.Fatalf("Ready = %+v, want the same KeycloakError as before (%q)", cond, firstCond.Message)
	}
	if got.Status.AppliedPasswordHash == first.Status.AppliedPasswordHash {
		t.Errorf("appliedPasswordHash not updated after the password was set")
	}
	if got.Status.LastMutatedTime == nil || !got.Status.LastMutatedTime.After(first.Status.LastMutatedTime.Time) {
		t.Errorf("lastMutatedTime = %v, want after %v: the password set must be stamped", got.Status.LastMutatedTime, first.Status.LastMutatedTime)
	}
	if got.Status.LastMutationReason != keycloakv1alpha1.MutationReasonSpecChange {
		t.Errorf("lastMutationReason = %q, want %q", got.Status.LastMutationReason, keycloakv1alpha1.MutationReasonSpecChange)
	}
}

// TestUserNamesRejectedAtCreate covers a realm that refuses the names in the
// create: the user is created without them, so it exists and can sign in, and
// the names step reports NamesRejected without a backoff error.
func TestUserNamesRejectedAtCreate(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-names-rejected-create"
	namesNamespace(t, ctx, ns)

	fake := newFakeClient()
	fake.rejectCreateNames = true
	// The realm refuses the names on update for the same reason.
	fake.setUserNamesErr = &keycloak.APIError{StatusCode: http.StatusBadRequest, Method: http.MethodPut, Path: "/users/x", Message: "error-person-name-invalid-character"}
	key := createNamedUser(t, ctx, ns, "wren", "Wren", "Example", false)
	r, recorder := newUserReconciler(fake, ns)
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile (finalizer): %v", err)
	}
	result, err := reconcileUser(ctx, r, key)
	if err != nil {
		t.Fatalf("a name refused at create must not return an error for backoff, got %v", err)
	}
	if result.RequeueAfter != keycloakExternalResourceResync {
		t.Errorf("RequeueAfter = %v, want the resync %v", result.RequeueAfter, keycloakExternalResourceResync)
	}
	if fake.createUserCount != 2 {
		t.Errorf("CreateUser calls = %d, want 2: with the names, then without", fake.createUserCount)
	}
	if !fake.userExists("wren@example.com") {
		t.Fatalf("user not created without its names")
	}
	assertUserNames(t, fake, "wren@example.com", "", "")
	if n := fake.setUserNamesCalls(); n != 1 {
		t.Errorf("SetUserNames calls = %d, want 1 from the names step", n)
	}

	got := getUser(t, ctx, key)
	if status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady); status != metav1.ConditionFalse || reason != ReasonNamesRejected {
		t.Errorf("Ready = (%v, %v), want (False, %s)", status, reason, ReasonNamesRejected)
	}
	if !got.Status.Created || got.Status.UserID == "" {
		t.Errorf("create not recorded: created=%v userID=%q", got.Status.Created, got.Status.UserID)
	}
	if got.Status.LastMutatedTime == nil || got.Status.LastMutationReason != keycloakv1alpha1.MutationReasonSpecChange {
		t.Errorf("mutation stamp = (%v, %q), want the create stamped SpecChange", got.Status.LastMutatedTime, got.Status.LastMutationReason)
	}
	assertEvent(t, recorder, ReasonNamesRejected)

	// The next reconcile finds the user and does not create it again.
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("steady reconcile: %v", err)
	}
	if fake.createUserCount != 2 {
		t.Errorf("CreateUser calls after a steady reconcile = %d, want 2", fake.createUserCount)
	}
	if status, reason, _ := conditionStatus(getUser(t, ctx, key).Status.Conditions, ConditionReady); status != metav1.ConditionFalse || reason != ReasonNamesRejected {
		t.Errorf("Ready after a steady reconcile = (%v, %v), want (False, %s)", status, reason, ReasonNamesRejected)
	}
}

// TestUserCreateBadRequestNotNames covers a create Keycloak refuses for a
// reason other than the names: the create without names is refused too, so
// the User reports a KeycloakError for backoff, and each reconcile tries the
// create at most twice. A User without names is not created a second time.
func TestUserCreateBadRequestNotNames(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const ns = "kc-user-create-bad-request"
	namesNamespace(t, ctx, ns)

	for _, tc := range []struct {
		name        string
		first, last string
		wantCreates int
	}{
		{name: "xena", first: "Xena", last: "Example", wantCreates: 2},
		{name: "yuri", wantCreates: 1},
	} {
		fake := newFakeClient()
		const keycloakHint = "error-invalid-username"
		fake.createUserErr = &keycloak.APIError{StatusCode: http.StatusBadRequest, Method: http.MethodPost, Path: "/users", Message: keycloakHint}
		key := createNamedUser(t, ctx, ns, tc.name, tc.first, tc.last, false)
		r, _ := newUserReconciler(fake, ns)
		if _, err := reconcileUser(ctx, r, key); err != nil {
			t.Fatalf("%s: reconcile (finalizer): %v", tc.name, err)
		}
		_, err := reconcileUser(ctx, r, key)
		if err == nil || !keycloak.IsBadRequest(err) {
			t.Fatalf("%s: reconcile error = %v, want the create's 400 for backoff", tc.name, err)
		}
		if fake.createUserCount != tc.wantCreates {
			t.Errorf("%s: CreateUser calls = %d, want %d", tc.name, fake.createUserCount, tc.wantCreates)
		}
		got := getUser(t, ctx, key)
		status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
		if status != metav1.ConditionFalse || reason != ReasonKeycloakError {
			t.Errorf("%s: Ready = (%v, %v), want (False, %s)", tc.name, status, reason, ReasonKeycloakError)
		}
		if got.Status.Created || got.Status.LastMutatedTime != nil {
			t.Errorf("%s: a refused create recorded as a mutation: created=%v lastMutatedTime=%v", tc.name, got.Status.Created, got.Status.LastMutatedTime)
		}
		if fake.setUserNamesCalls() != 0 {
			t.Errorf("%s: SetUserNames called without a user", tc.name)
		}
	}
}

func TestUserPasswordSecretOutsideSecretNamespaces(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := context.Background()
	const userNS = "kc-user-pw-scope-claim"
	const secretNS = "kc-user-pw-scope-secrets"
	makeNamespace(t, ctx, userNS)
	makeNamespace(t, ctx, secretNS)
	createIgnoreExists(t, ctx, newCredentialSecret(userNS, keycloakv1alpha1.DefaultCredentialsSecretName))
	readyInstance(t, ctx, userNS, "kc")
	createIgnoreExists(t, ctx, newPasswordSecret(secretNS, "dave-password", "", placeholderPassword))
	secretName := "dave-password"
	createIgnoreExists(t, ctx, &securityv1alpha1.ReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Namespace: secretNS, Name: "allow-dave-password"},
		Spec: securityv1alpha1.ReferenceGrantSpec{
			From: []securityv1alpha1.ReferenceGrantFrom{{Group: keycloakv1alpha1.GroupVersion.Group, Kind: "User", Namespace: userNS}},
			To:   []securityv1alpha1.ReferenceGrantTo{{Group: "", Kind: "Secret", Name: &secretName}},
		},
	})

	key := createPasswordUser(t, ctx, userNS, "dave", &keycloakv1alpha1.PasswordSecretReference{Name: secretName, Namespace: secretNS}, false)
	fake := newFakeClient()
	r, recorder := newUserReconciler(fake, userNS)

	// The ReferenceGrant allows the read, but the controller may not use
	// Secrets in secretNS.
	scope, err := ctrlshared.ParseSecretNamespaces(userNS, userNS)
	if err != nil {
		t.Fatalf("parsing secret namespaces: %v", err)
	}
	r.Client = ctrlshared.NewSecretScopedClient(shared.k8sClient, scope)
	r.APIReader = ctrlshared.NewSecretScopedReader(shared.k8sClient, scope)

	_, _ = reconcileUser(ctx, r, key) // finalizer
	result, err := reconcileUser(ctx, r, key)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if result.RequeueAfter != requeueDependency {
		t.Errorf("RequeueAfter = %v, want %v", result.RequeueAfter, requeueDependency)
	}
	got := getUser(t, ctx, key)
	cond := meta.FindStatusCondition(got.Status.Conditions, ConditionReady)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != ReasonPasswordSecretNotGranted {
		t.Fatalf("Ready = %+v, want False/%s", cond, ReasonPasswordSecretNotGranted)
	}
	for _, want := range []string{"--secret-namespaces", `"` + secretNS + `"`, secretNS + "/dave-password"} {
		if !strings.Contains(cond.Message, want) {
			t.Errorf("message %q does not name %q", cond.Message, want)
		}
	}
	if fake.createUserCount != 0 || fake.setPasswordCalls() != 0 {
		t.Errorf("a Secret outside --secret-namespaces must not reach Keycloak; calls = %v", fake.calls)
	}
	assertEvent(t, recorder, ReasonPasswordSecretNotGranted)

	// Listing the namespace turns the same User Ready.
	scope, err = ctrlshared.ParseSecretNamespaces(userNS+","+secretNS, userNS)
	if err != nil {
		t.Fatalf("parsing secret namespaces: %v", err)
	}
	r.Client = ctrlshared.NewSecretScopedClient(shared.k8sClient, scope)
	r.APIReader = ctrlshared.NewSecretScopedReader(shared.k8sClient, scope)
	if _, err := reconcileUser(ctx, r, key); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got = getUser(t, ctx, key)
	status, reason, _ := conditionStatus(got.Status.Conditions, ConditionReady)
	if status != metav1.ConditionTrue || reason != ReasonCreated {
		t.Fatalf("Ready = (%v, %v), want (True, %s)", status, reason, ReasonCreated)
	}
	if pw, ok := fake.password(got.Status.UserID); !ok || pw.value != placeholderPassword {
		t.Errorf("password = (%+v, %v), want the Secret value", pw, ok)
	}
}
