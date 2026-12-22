package keycloak

import (
	"context"
	"maps"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"

	"go.holos.run/controller/internal/keycloak"
)

// fakeClient is a recording, in-memory stand-in for the Keycloak Admin
// API the reconcilers drive. It satisfies both InstanceClient and GroupClient so a
// test injects it via the reconciler's client factory, exercising the full
// reconcile loop without HTTP or a live Keycloak. It records every call so tests
// can assert create-vs-adopt behavior, role conferral, custodian wiring, and
// idempotent delete.
type fakeClient struct {
	mu sync.Mutex

	// realmReachable controls GetRealm: when false it returns a 404 *APIError so a
	// reconciler's reachability probe fails as it would against an unreachable realm.
	realmReachable bool
	// realmErr, when non-nil, is returned by GetRealm regardless of reachability —
	// used to simulate an auth/transport failure (a non-404 error).
	realmErr error

	// groups is the set of group paths that already exist in the fake. A path is
	// stored normalized (leading slash, no trailing slash). The mapped value is the
	// group's synthetic UUID.
	groups map[string]string
	// nextGroupID is the monotonically-increasing source of synthetic group UUIDs.
	nextGroupID int
	// groupAttrs holds, per group UUID, the group's attributes: set by a create
	// that carries them and by SetGroupAttribute, read back by GetGroup.
	groupAttrs map[string]map[string][]string

	// clients maps a clientId to its synthetic UUID, modeling FindClientByClientID.
	clients map[string]string
	// clientObjects stores the current managed fields for each clientId so
	// FindClientByClientID reads back creates and updates.
	clientObjects map[string]keycloak.OIDCClient
	// clientRoles records, per "<clientUUID>/<role>", a synthetic role UUID,
	// modeling GetClientRole.
	clientRoles map[string]string
	// roleAssignments records each "<groupID>/<clientUUID>/<role>" the reconciler
	// assigned, so a test asserts conferral happened.
	roleAssignments map[string]bool

	// fgapPolicies/fgapPermissions record the two custodian-delegation objects
	// created on the admin-permissions client, so a test asserts the FGAP v2 wiring
	// ran. There is deliberately no resource recorder: the per-group authorization
	// resource is Keycloak's to create, and the real admin-permissions client
	// rejects a resource POST outright, so CreateScopePermission below models that
	// contract instead of a third create.
	fgapPolicies    []string
	fgapPermissions []string
	// fgapPermissionTargets records, per permission name, the group UUIDs the
	// permission was scoped to, so a test asserts it named the role group itself.
	fgapPermissionTargets  map[string][]string
	fgapDeletes            []string
	fgapPolicyObjects      map[string]keycloak.GroupPolicy
	fgapPermissionObjects  map[string]keycloak.ScopePermission
	fgapPermissionErrorFor string
	fgapDeleteErrorFor     string

	// groupGetNotFoundOnce, when an entry is true for a normalized path, makes the
	// next GetGroupByPath for that path report NotFound exactly once (then the entry
	// is cleared). It simulates the create-race window: the reconciler's initial GET
	// 404s, but EnsureGroupByPathCreated then finds the group already present
	// (created=false) because a concurrent actor created it.
	groupGetNotFoundOnce map[string]bool

	// assignRoleErrFor, when an entry "<clientUUID>/<role>" is true, makes
	// AssignClientRoleToGroup return an error for that role — used to simulate a
	// partial failure where an earlier role assigns but a later one fails.
	assignRoleErrFor map[string]bool

	// ensureErr, when non-nil, is returned by EnsureGroupByPathCreated to simulate a
	// create failure.
	ensureErr error
	// deleteErr, when non-nil, is returned by DeleteGroupByPathIfExists.
	deleteErr error

	// Recorded calls, in order, e.g. "Ensure:/projects/p/roles/owner".
	calls []string

	// gotCABundle records the caBundle the reconciler's factory was last invoked
	// with, so a test asserts the instance's CABundle is threaded through.
	gotCABundle []byte

	// users maps an email to the synthetic user, modeling FindUserByEmail/CreateUser.
	users map[string]*keycloak.User
	// nextUserID is the monotonically-increasing source of synthetic user UUIDs.
	nextUserID int
	// dropUserAttributes models a realm whose user profile drops unmanaged
	// attributes: a create keeps none, and SetUserAttribute stores nothing.
	dropUserAttributes bool
	// setUserAttributeCount counts SetUserAttribute calls.
	setUserAttributeCount int
	// setUserAttributeErr / setGroupAttributeErr, when non-nil, are returned
	// by SetUserAttribute / SetGroupAttribute.
	setUserAttributeErr  error
	setGroupAttributeErr error
	// addGroupAttributeValueErr, when non-nil, is returned by
	// AddGroupAttributeValue to simulate a Keycloak failure.
	addGroupAttributeValueErr error
	// hideOwnerMarker leaves OwnerUIDAttr out of every client, group and user
	// the fake returns, so a test exercises the reconcilers without the owner
	// marker: only their reads of the resource can keep the record of a create.
	hideOwnerMarker bool
	// createUserCount counts CreateUser calls, so a test asserts a present user is
	// reused rather than duplicated (no second create).
	createUserCount int
	// rejectCreateNames makes CreateUser answer 400 to a user with a first or
	// last name, as a realm whose user profile refuses the names does.
	rejectCreateNames bool
	// createUserErr, when non-nil, is returned by every CreateUser call.
	createUserErr error
	// groupMembers records each "<userID>/<groupID>" the reconciler joined, so a
	// test asserts membership assignment and pruning.
	groupMembers map[string]bool
	// listUserGroupsErr, when non-nil, is returned by ListUserGroups to simulate
	// a remote read failure after status already has a validation timestamp.
	listUserGroupsErr error
	// listUserGroupsErrFor returns an error for one user ID while allowing earlier
	// users to converge, so tests can exercise partial mutation failures.
	listUserGroupsErrFor map[string]error
	// federatedLinks records, per "<userID>/<provider>", the upstream subject
	// (userId) of the link created, so a test asserts the link was made and that the
	// subject-verified prune respects an out-of-band recreated link.
	federatedLinks map[string]string
	// passwords records, per userID, the most recent password SetUserPassword
	// set and whether it was temporary; setPasswordCount counts the calls, so a
	// test asserts an unchanged Secret is not applied again.
	passwords        map[string]fakePassword
	setPasswordCount int
	// setPasswordErr, when non-nil, is returned by SetUserPassword.
	setPasswordErr error
	// setUserNamesCount counts SetUserNames calls, so a test asserts names
	// already in place are not written again.
	setUserNamesCount int
	// setUserNamesErr, when non-nil, is returned by SetUserNames.
	setUserNamesErr error
	// lastUpdateFields records, per clientUUID, the most recent ClientFields passed
	// to UpdateClientFields, so a test asserts PKCE set/removal on update.
	lastUpdateFields map[string]keycloak.ClientFields

	// clientRolesByClient records, per "<clientUUID>", the set of role names
	// created on that client, so a test asserts client-role convergence.
	createdClientRoles map[string]map[string]bool
	// forbidRoleCreate marks client UUIDs on which a role create is refused with
	// 403, modeling an internal client such as realm-management, where Keycloak
	// forbids the create for every admin role.
	forbidRoleCreate map[string]bool
	// roleMappers records each clientUUID the client-role mapper was ensured on.
	roleMappers map[string]bool
	// protocolMappers records, per "<clientUUID>/<name>", the protocol mapper
	// EnsureProtocolMapper ensured and DeleteProtocolMapperByName removes.
	protocolMappers map[string]keycloak.ProtocolMapper
	// clientSecrets maps a clientUUID to the generated confidential secret value
	// GetClientSecret returns.
	clientSecrets map[string]string
	// deletedClients records each clientId DeleteClientByClientIDIfExists removed.
	deletedClients []string
	// createdClientAttrs records, per clientId, the attributes map passed to
	// CreateClient, so a test asserts the PKCE attribute was programmed on create.
	createdClientAttrs map[string]map[string]string
	// clientDescriptions records, per clientUUID, the client's current description:
	// CreateClient seeds it from the create representation and UpdateClientFields
	// overwrites it whenever a non-nil Description is sent, so a test asserts both
	// the create value and drift correction on update.
	clientDescriptions map[string]string
	// serviceAccountUsers maps a clientUUID to the user ID of its service
	// account user, which GetServiceAccountUser returns; a client without one
	// is refused with 400, as Keycloak refuses a client without a service
	// account.
	serviceAccountUsers map[string]string

	// createClientErr / updateClientErr, when non-nil, are returned by
	// CreateClient / UpdateClientFields to simulate a Keycloak failure.
	createClientErr error
	updateClientErr error
}

// newFakeClient returns a reachable fake with the given pre-existing group
// paths (each normalized and assigned a synthetic UUID).
func newFakeClient(existingGroups ...string) *fakeClient {
	f := &fakeClient{
		realmReachable:       true,
		groups:               map[string]string{},
		groupAttrs:           map[string]map[string][]string{},
		clients:              map[string]string{},
		clientObjects:        map[string]keycloak.OIDCClient{},
		clientRoles:          map[string]string{},
		roleAssignments:      map[string]bool{},
		users:                map[string]*keycloak.User{},
		groupMembers:         map[string]bool{},
		listUserGroupsErrFor: map[string]error{},
		federatedLinks:       map[string]string{},
		passwords:            map[string]fakePassword{},
		createdClientRoles:   map[string]map[string]bool{},
		forbidRoleCreate:     map[string]bool{},
		roleMappers:          map[string]bool{},
		protocolMappers:      map[string]keycloak.ProtocolMapper{},
		clientSecrets:        map[string]string{},
		createdClientAttrs:   map[string]map[string]string{},
		lastUpdateFields:     map[string]keycloak.ClientFields{},
		clientDescriptions:   map[string]string{},
		serviceAccountUsers:  map[string]string{},

		fgapPermissionTargets: map[string][]string{},
		fgapPolicyObjects:     map[string]keycloak.GroupPolicy{},
		fgapPermissionObjects: map[string]keycloak.ScopePermission{},
	}
	for _, p := range existingGroups {
		f.addGroup(p)
	}
	return f
}

func (f *fakeClient) record(call string) { f.calls = append(f.calls, call) }

// normPath normalizes a path the way internal/keycloak does, so fake keys match
// the reconciler's paths regardless of leading/trailing slashes.
func normPath(path string) string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return ""
	}
	return "/" + trimmed
}

// addGroup seeds a group at path with a fresh synthetic UUID and returns the id.
func (f *fakeClient) addGroup(path string) string {
	f.nextGroupID++
	id := "grp-" + strconv.Itoa(f.nextGroupID)
	f.groups[normPath(path)] = id
	return id
}

// notFoundErr builds an *APIError that keycloak.IsNotFound recognizes.
func notFoundErr(path string) error {
	return &keycloak.APIError{StatusCode: http.StatusNotFound, Method: http.MethodGet, Path: path, Message: "not found"}
}

func (f *fakeClient) GetRealm(ctx context.Context) (*keycloak.Realm, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("GetRealm")
	if f.realmErr != nil {
		return nil, f.realmErr
	}
	if !f.realmReachable {
		return nil, notFoundErr("/admin/realms/holos")
	}
	return &keycloak.Realm{Realm: "holos", Enabled: true}, nil
}

func (f *fakeClient) GetGroupByPath(ctx context.Context, path string) (*keycloak.Group, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("Get:" + normPath(path))
	if f.groupGetNotFoundOnce[normPath(path)] {
		delete(f.groupGetNotFoundOnce, normPath(path))
		return nil, notFoundErr(path)
	}
	id, ok := f.groups[normPath(path)]
	if !ok {
		return nil, notFoundErr(path)
	}
	return &keycloak.Group{ID: id, Path: normPath(path)}, nil
}

func (f *fakeClient) EnsureGroupByPathCreatedWithAttributes(ctx context.Context, path string, leafAttributes map[string][]string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("Ensure:" + normPath(path))
	if f.ensureErr != nil {
		return "", false, f.ensureErr
	}
	if id, ok := f.groups[normPath(path)]; ok {
		// Already present: not created by this call (the race / pre-exists case).
		return id, false, nil
	}
	id := f.addGroup(path)
	if len(leafAttributes) > 0 {
		f.groupAttrs[id] = maps.Clone(leafAttributes)
	}
	return id, true, nil
}

func (f *fakeClient) GetGroup(ctx context.Context, id string) (*keycloak.Group, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("GetGroup:" + id)
	for path, groupID := range f.groups {
		if groupID == id {
			attrs := maps.Clone(f.groupAttrs[id])
			if f.hideOwnerMarker {
				delete(attrs, keycloak.OwnerUIDAttr)
			}
			return &keycloak.Group{ID: id, Path: path, Attributes: attrs}, nil
		}
	}
	return nil, notFoundErr("/groups/" + id)
}

// SetGroupAttribute models Keycloak's group update with the fetched
// representation: the key is merged into the attributes and the others kept.
func (f *fakeClient) SetGroupAttribute(ctx context.Context, groupID, key, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("SetGroupAttribute:" + groupID + "/" + key)
	if f.setGroupAttributeErr != nil {
		return f.setGroupAttributeErr
	}
	if !f.groupIDExists(groupID) {
		return notFoundErr("/groups/" + groupID)
	}
	attrs := maps.Clone(f.groupAttrs[groupID])
	if attrs == nil {
		attrs = map[string][]string{}
	}
	attrs[key] = []string{value}
	f.groupAttrs[groupID] = attrs
	return nil
}

// AddGroupAttributeValue models the lossless read-modify-write of one value
// into the key's list: the other keys and values are kept.
func (f *fakeClient) AddGroupAttributeValue(ctx context.Context, groupID, key, value string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("AddGroupAttributeValue:" + groupID + "/" + key + "=" + value)
	if f.addGroupAttributeValueErr != nil {
		return false, f.addGroupAttributeValueErr
	}
	if !f.groupIDExists(groupID) {
		return false, notFoundErr("/groups/" + groupID)
	}
	attrs := maps.Clone(f.groupAttrs[groupID])
	if attrs == nil {
		attrs = map[string][]string{}
	}
	next, added := keycloak.AddAttributeValue(attrs[key], value)
	if !added {
		return false, nil
	}
	attrs[key] = next
	f.groupAttrs[groupID] = attrs
	return true, nil
}

// RemoveGroupAttributeValue models the lossless removal of one value from
// the key's list, removing the key when its list becomes empty.
func (f *fakeClient) RemoveGroupAttributeValue(ctx context.Context, groupID, key, value string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("RemoveGroupAttributeValue:" + groupID + "/" + key + "=" + value)
	if !f.groupIDExists(groupID) {
		return false, notFoundErr("/groups/" + groupID)
	}
	attrs := maps.Clone(f.groupAttrs[groupID])
	next, removed := keycloak.RemoveAttributeValue(attrs[key], value)
	if !removed {
		return false, nil
	}
	if len(next) == 0 {
		delete(attrs, key)
	} else {
		attrs[key] = next
	}
	f.groupAttrs[groupID] = attrs
	return true, nil
}

// groupAttributeValues returns a copy of the group's list for key, and
// whether the key is present.
func (f *fakeClient) groupAttributeValues(groupID, key string) ([]string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.groupAttrs[groupID][key]
	return append([]string(nil), v...), ok
}

// setGroupAttributeValuesDirect replaces the group's list for key, modeling
// another writer; an empty list removes the key.
func (f *fakeClient) setGroupAttributeValuesDirect(groupID, key string, values []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	attrs := maps.Clone(f.groupAttrs[groupID])
	if attrs == nil {
		attrs = map[string][]string{}
	}
	if len(values) == 0 {
		delete(attrs, key)
	} else {
		attrs[key] = append([]string(nil), values...)
	}
	f.groupAttrs[groupID] = attrs
}

// groupAttribute returns the first value of the group's attribute key.
func (f *fakeClient) groupAttribute(groupID, key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return keycloak.AttributeValue(f.groupAttrs[groupID], key)
}

// setGroupAttributeDirect sets or, with an empty value, removes one attribute
// of the group, modeling an out-of-band change or a group created before the
// marker existed.
func (f *fakeClient) setGroupAttributeDirect(groupID, key, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	attrs := maps.Clone(f.groupAttrs[groupID])
	if attrs == nil {
		attrs = map[string][]string{}
	}
	if value == "" {
		delete(attrs, key)
	} else {
		attrs[key] = []string{value}
	}
	f.groupAttrs[groupID] = attrs
}

func (f *fakeClient) DeleteGroupByPathIfExists(ctx context.Context, path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("Delete:" + normPath(path))
	if f.deleteErr != nil {
		return f.deleteErr
	}
	delete(f.groups, normPath(path))
	return nil
}

func (f *fakeClient) DeleteGroup(ctx context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("DeleteGroup:" + id)
	if f.deleteErr != nil {
		return f.deleteErr
	}
	for path, groupID := range f.groups {
		if groupID == id {
			delete(f.groups, path)
			return nil
		}
	}
	return notFoundErr("/groups/" + id)
}

func (f *fakeClient) FindClientByClientID(ctx context.Context, clientID string) (*keycloak.OIDCClient, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("FindClient:" + clientID)
	id, ok := f.clients[clientID]
	if !ok {
		return nil, nil
	}
	if existing, ok := f.clientObjects[clientID]; ok {
		cp := existing
		cp.ID = id
		cp.ClientID = clientID
		if f.hideOwnerMarker && cp.Attributes != nil {
			cp.Attributes = maps.Clone(cp.Attributes)
			delete(cp.Attributes, keycloak.OwnerUIDAttr)
		}
		return &cp, nil
	}
	return &keycloak.OIDCClient{ID: id, ClientID: clientID}, nil
}

func (f *fakeClient) GetClientRole(ctx context.Context, clientUUID, roleName string) (*keycloak.ClientRole, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("GetRole:" + clientUUID + "/" + roleName)
	id, ok := f.clientRoles[clientUUID+"/"+roleName]
	if !ok {
		return nil, notFoundErr("/roles/" + roleName)
	}
	return &keycloak.ClientRole{ID: id, Name: roleName, ContainerID: clientUUID}, nil
}

func (f *fakeClient) AssignClientRoleToGroup(ctx context.Context, groupID, clientUUID string, role keycloak.ClientRole) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("AssignRole:" + groupID + "/" + clientUUID + "/" + role.Name)
	if f.assignRoleErrFor[clientUUID+"/"+role.Name] {
		return &keycloak.APIError{StatusCode: http.StatusInternalServerError, Method: http.MethodPost, Path: "role-mappings", Message: "simulated assign failure"}
	}
	f.roleAssignments[groupID+"/"+clientUUID+"/"+role.Name] = true
	return nil
}

func (f *fakeClient) ListGroupClientRoles(ctx context.Context, groupID, clientUUID string) ([]keycloak.ClientRole, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("ListGroupRoles:" + groupID + "/" + clientUUID)
	var out []keycloak.ClientRole
	prefix := groupID + "/" + clientUUID + "/"
	for k, ok := range f.roleAssignments {
		if ok && strings.HasPrefix(k, prefix) {
			out = append(out, keycloak.ClientRole{Name: k[len(prefix):]})
		}
	}
	return out, nil
}

func (f *fakeClient) RemoveClientRoleFromGroup(ctx context.Context, groupID, clientUUID string, role keycloak.ClientRole) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("RemoveRole:" + groupID + "/" + clientUUID + "/" + role.Name)
	delete(f.roleAssignments, groupID+"/"+clientUUID+"/"+role.Name)
	return nil
}

func (f *fakeClient) CreateGroupPolicy(ctx context.Context, permClientUUID string, policy keycloak.GroupPolicy) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("FGAPPolicy:" + policy.Name)
	f.fgapPolicies = append(f.fgapPolicies, policy.Name)
	return "pol-" + policy.Name, nil
}

// CreateScopePermission models the FGAP v2 contract the live admin-permissions
// client enforces: the permission must declare resourceType Groups and name its
// target groups by their own Keycloak UUIDs, because Keycloak creates the backing
// authorization resource and refuses a resource POST from this client. A
// permission of any other shape is rejected the way Keycloak rejects it, so the
// pre-FGAP-v2 shape cannot come back unnoticed.
func (f *fakeClient) CreateScopePermission(ctx context.Context, permClientUUID string, permission keycloak.ScopePermission) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("FGAPPermission:" + permission.Name)
	if permission.ResourceType != "Groups" && permission.ResourceType != "Users" {
		return "", &keycloak.APIError{
			StatusCode: http.StatusBadRequest, Method: http.MethodPost, Path: "permission/scope",
			Message: "resourceType must be Groups, got " + strconv.Quote(permission.ResourceType),
		}
	}
	for _, resource := range permission.Resources {
		if !f.groupIDExists(resource) {
			return "", &keycloak.APIError{
				StatusCode: http.StatusBadRequest, Method: http.MethodPost, Path: "permission/scope",
				Message: "resource " + strconv.Quote(resource) + " is not a known group UUID",
			}
		}
	}
	f.fgapPermissions = append(f.fgapPermissions, permission.Name)
	f.fgapPermissionTargets[permission.Name] = append([]string(nil), permission.Resources...)
	return "perm-" + permission.Name, nil
}

// groupIDExists reports whether id is a synthetic UUID of a group the fake holds.
// Callers hold f.mu.
func (f *fakeClient) groupIDExists(id string) bool {
	for _, got := range f.groups {
		if got == id {
			return true
		}
	}
	return false
}

func (f *fakeClient) FindPolicyByName(ctx context.Context, permClientUUID, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("FindPolicy:" + name)
	for _, p := range f.fgapPolicies {
		if p == name {
			return "pol-" + name, nil
		}
	}
	return "", nil
}

func (f *fakeClient) FindPermissionByName(ctx context.Context, permClientUUID, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("FindPermission:" + name)
	for _, p := range f.fgapPermissions {
		if p == name {
			return "perm-" + name, nil
		}
	}
	return "", nil
}

func (f *fakeClient) DeleteScopePermissionIfExists(ctx context.Context, permClientUUID, permissionID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("FGAPDelete:" + permissionID)
	if permissionID == f.fgapDeleteErrorFor {
		return &keycloak.APIError{StatusCode: 500}
	}
	f.fgapDeletes = append(f.fgapDeletes, permissionID)
	delete(f.fgapPolicyObjects, strings.TrimPrefix(permissionID, "pol-"))
	delete(f.fgapPermissionObjects, strings.TrimPrefix(permissionID, "perm-"))
	f.fgapPolicies = slicesDelete(f.fgapPolicies, strings.TrimPrefix(permissionID, "pol-"))
	f.fgapPermissions = slicesDelete(f.fgapPermissions, strings.TrimPrefix(permissionID, "perm-"))
	return nil
}

// seedClient registers an OIDC client (clientId → UUID) so FindClientByClientID
// resolves it.
func (f *fakeClient) seedClient(clientID, uuid string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clients[clientID] = uuid
	f.clientObjects[clientID] = keycloak.OIDCClient{ID: uuid, ClientID: clientID}
}

// seedClientObject registers a client with every field of c, modeling one
// made by hand before a resource adopts it.
func (f *fakeClient) seedClientObject(c keycloak.OIDCClient) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clients[c.ClientID] = c.ID
	f.clientObjects[c.ClientID] = c
	f.clientDescriptions[c.ID] = c.Description
}

// setClientAttributeDirect sets or, with an empty value, removes one attribute
// of the client, modeling an out-of-band change, a client created before the
// owner marker existed, or one another resource created.
func (f *fakeClient) setClientAttributeDirect(clientID, key, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.clientObjects[clientID]
	attrs := maps.Clone(c.Attributes)
	if attrs == nil {
		attrs = map[string]string{}
	}
	if value == "" {
		delete(attrs, key)
	} else {
		attrs[key] = value
	}
	c.Attributes = attrs
	f.clientObjects[clientID] = c
}

// seedClientDescription sets a client's current description by UUID, modeling a
// console-set (drifted) description on a pre-existing client.
func (f *fakeClient) seedClientDescription(clientUUID, description string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clientDescriptions[clientUUID] = description
	for clientID, id := range f.clients {
		if id != clientUUID {
			continue
		}
		current := f.clientObjects[clientID]
		current.ID = clientUUID
		current.ClientID = clientID
		current.Description = description
		f.clientObjects[clientID] = current
		break
	}
}

// seedClientRole registers a client role (clientUUID/role → UUID) so GetClientRole
// resolves it.
func (f *fakeClient) seedClientRole(clientUUID, role, uuid string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clientRoles[clientUUID+"/"+role] = uuid
}

// callsContain reports whether the recorded calls include the given call string.
func (f *fakeClient) callsContain(call string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == call {
			return true
		}
	}
	return false
}

func (f *fakeClient) resetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

func (f *fakeClient) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// groupExists reports whether the named (normalized) group path currently exists.
func (f *fakeClient) groupExists(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.groups[normPath(path)]
	return ok
}

// roleAssigned reports whether the role was assigned to groupID on clientUUID.
func (f *fakeClient) roleAssigned(groupID, clientUUID, role string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.roleAssignments[groupID+"/"+clientUUID+"/"+role]
}

// --- User reconciler seam ---

func (f *fakeClient) FindUserByEmail(ctx context.Context, email string) (*keycloak.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("FindUser:" + email)
	u, ok := f.users[email]
	if !ok {
		return nil, nil
	}
	cp := *u
	cp.Attributes = maps.Clone(u.Attributes)
	if f.hideOwnerMarker {
		delete(cp.Attributes, keycloak.OwnerUIDAttr)
	}
	return &cp, nil
}

func (f *fakeClient) CreateUser(ctx context.Context, user keycloak.User) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("CreateUser:" + user.Email)
	f.createUserCount++
	if f.createUserErr != nil {
		return "", f.createUserErr
	}
	if f.rejectCreateNames && (user.FirstName != "" || user.LastName != "") {
		return "", &keycloak.APIError{StatusCode: http.StatusBadRequest, Method: http.MethodPost, Path: "/users", Message: "error-person-name-invalid-character"}
	}
	if _, ok := f.users[user.Email]; ok {
		return "", &keycloak.APIError{StatusCode: http.StatusConflict, Method: http.MethodPost, Path: "/users", Message: "user exists"}
	}
	f.nextUserID++
	id := "usr-" + strconv.Itoa(f.nextUserID)
	stored := user
	stored.ID = id
	stored.Attributes = maps.Clone(user.Attributes)
	if f.dropUserAttributes {
		stored.Attributes = nil
	}
	f.users[user.Email] = &stored
	return id, nil
}

func (f *fakeClient) DeleteUserIfExists(ctx context.Context, userID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("DeleteUser:" + userID)
	for email, u := range f.users {
		if u.ID == userID {
			delete(f.users, email)
			break
		}
	}
	return nil
}

func (f *fakeClient) AddUserToGroup(ctx context.Context, userID, groupID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("AddMember:" + userID + "/" + groupID)
	f.groupMembers[userID+"/"+groupID] = true
	return nil
}

func (f *fakeClient) ListUserGroups(ctx context.Context, userID string) ([]keycloak.Group, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("ListUserGroups:" + userID)
	if f.listUserGroupsErr != nil {
		return nil, f.listUserGroupsErr
	}
	if err := f.listUserGroupsErrFor[userID]; err != nil {
		return nil, err
	}
	var out []keycloak.Group
	prefix := userID + "/"
	for k, member := range f.groupMembers {
		if member && strings.HasPrefix(k, prefix) {
			out = append(out, keycloak.Group{ID: k[len(prefix):]})
		}
	}
	return out, nil
}

func (f *fakeClient) RemoveUserFromGroupIfMember(ctx context.Context, userID, groupID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("RemoveMember:" + userID + "/" + groupID)
	delete(f.groupMembers, userID+"/"+groupID)
	return nil
}

func (f *fakeClient) CreateFederatedIdentityIfNotExists(ctx context.Context, userID, provider string, link keycloak.FederatedIdentity) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("FederatedLink:" + userID + "/" + provider)
	f.federatedLinks[userID+"/"+provider] = link.UserID
	return nil
}

func (f *fakeClient) DeleteFederatedIdentityIfExists(ctx context.Context, userID, provider string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("FederatedUnlink:" + userID + "/" + provider)
	delete(f.federatedLinks, userID+"/"+provider)
	return nil
}

func (f *fakeClient) ListFederatedIdentities(ctx context.Context, userID string) ([]keycloak.FederatedIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("ListFederated:" + userID)
	var out []keycloak.FederatedIdentity
	prefix := userID + "/"
	for k, subject := range f.federatedLinks {
		if strings.HasPrefix(k, prefix) {
			out = append(out, keycloak.FederatedIdentity{IdentityProvider: k[len(prefix):], UserID: subject})
		}
	}
	return out, nil
}

// fakePassword is a password the fake recorded for a user.
type fakePassword struct {
	value     string
	temporary bool
}

func (f *fakeClient) SetUserPassword(ctx context.Context, userID, password string, temporary bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("SetPassword:" + userID)
	f.setPasswordCount++
	if f.setPasswordErr != nil {
		return f.setPasswordErr
	}
	f.passwords[userID] = fakePassword{value: password, temporary: temporary}
	return nil
}

func (f *fakeClient) SetUserNames(ctx context.Context, userID string, names keycloak.UserNames) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("SetUserNames:" + userID)
	f.setUserNamesCount++
	if f.setUserNamesErr != nil {
		return f.setUserNamesErr
	}
	for _, u := range f.users {
		if u.ID != userID {
			continue
		}
		// Like the real client, an empty field is left as it is.
		if names.FirstName != "" {
			u.FirstName = names.FirstName
		}
		if names.LastName != "" {
			u.LastName = names.LastName
		}
		return nil
	}
	return &keycloak.APIError{StatusCode: http.StatusNotFound, Method: http.MethodPut, Path: "/users/" + userID, Message: "user not found"}
}

// userNames returns the first and last name the user with email has in the
// fake Keycloak.
func (f *fakeClient) userNames(email string) (first, last string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, ok := f.users[email]; ok {
		return u.FirstName, u.LastName
	}
	return "", ""
}

// setUserNamesDirect overwrites the user's names without a SetUserNames call,
// simulating an edit made in Keycloak (by an admin or the profile form).
func (f *fakeClient) setUserNamesDirect(email, first, last string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, ok := f.users[email]; ok {
		u.FirstName, u.LastName = first, last
	}
}

// setUserNamesCalls returns how many times SetUserNames was called.
func (f *fakeClient) setUserNamesCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.setUserNamesCount
}

// password returns the password last set for userID and whether one was set.
func (f *fakeClient) password(userID string) (fakePassword, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.passwords[userID]
	return p, ok
}

// setPasswordCalls returns how many times SetUserPassword was called.
func (f *fakeClient) setPasswordCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.setPasswordCount
}

// setFederatedSubject seeds/overrides the upstream subject of a link, simulating
// an out-of-band recreation to a different subject.
func (f *fakeClient) setFederatedSubject(userID, provider, subject string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.federatedLinks[userID+"/"+provider] = subject
}

func (f *fakeClient) SetUserAttribute(ctx context.Context, userID, key, value string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("SetUserAttribute:" + userID + "/" + key)
	f.setUserAttributeCount++
	if f.setUserAttributeErr != nil {
		return false, f.setUserAttributeErr
	}
	for _, u := range f.users {
		if u.ID != userID {
			continue
		}
		if f.dropUserAttributes {
			return false, nil
		}
		attrs := maps.Clone(u.Attributes)
		if attrs == nil {
			attrs = map[string][]string{}
		}
		attrs[key] = []string{value}
		u.Attributes = attrs
		return true, nil
	}
	return false, notFoundErr("/users/" + userID)
}

// userAttribute returns the first value of the attribute key on the user with
// the email.
func (f *fakeClient) userAttribute(email, key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[email]
	if !ok {
		return ""
	}
	return keycloak.AttributeValue(u.Attributes, key)
}

// setUserAttributeDirect sets or, with an empty value, removes one attribute
// of the user, modeling an out-of-band change.
func (f *fakeClient) setUserAttributeDirect(email, key, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := f.users[email]
	attrs := maps.Clone(u.Attributes)
	if attrs == nil {
		attrs = map[string][]string{}
	}
	if value == "" {
		delete(attrs, key)
	} else {
		attrs[key] = []string{value}
	}
	u.Attributes = attrs
}

// --- Client reconciler seam ---

func (f *fakeClient) CreateClient(ctx context.Context, client keycloak.OIDCClient) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("CreateClient:" + client.ClientID)
	if f.createClientErr != nil {
		return "", f.createClientErr
	}
	if _, ok := f.clients[client.ClientID]; ok {
		return "", &keycloak.APIError{StatusCode: http.StatusConflict, Method: http.MethodPost, Path: "/clients", Message: "client exists"}
	}
	f.nextGroupID++
	id := "cli-" + strconv.Itoa(f.nextGroupID)
	f.clients[client.ClientID] = id
	stored := client
	stored.ID = id
	f.clientObjects[client.ClientID] = stored
	f.clientDescriptions[id] = client.Description
	if client.Attributes != nil {
		attrs := map[string]string{}
		for k, v := range client.Attributes {
			attrs[k] = v
		}
		f.createdClientAttrs[client.ClientID] = attrs
	}
	return id, nil
}

func (f *fakeClient) UpdateClientFields(ctx context.Context, clientUUID string, fields keycloak.ClientFields) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("UpdateClient:" + clientUUID)
	f.lastUpdateFields[clientUUID] = fields
	for clientID, id := range f.clients {
		if id != clientUUID {
			continue
		}
		current := f.clientObjects[clientID]
		current.ID = clientUUID
		current.ClientID = clientID
		if fields.Name != nil {
			current.Name = *fields.Name
		}
		if fields.Description != nil {
			current.Description = *fields.Description
		}
		if fields.Enabled != nil {
			current.Enabled = *fields.Enabled
		}
		if fields.PublicClient != nil {
			current.PublicClient = *fields.PublicClient
		}
		if fields.RedirectURIs != nil {
			current.RedirectURIs = append([]string(nil), (*fields.RedirectURIs)...)
		}
		if fields.WebOrigins != nil {
			current.WebOrigins = append([]string(nil), (*fields.WebOrigins)...)
		}
		if fields.StandardFlowEnabled != nil {
			v := *fields.StandardFlowEnabled
			current.StandardFlowEnabled = &v
		}
		if fields.FullScopeAllowed != nil {
			v := *fields.FullScopeAllowed
			current.FullScopeAllowed = &v
		}
		if fields.ServiceAccountsEnabled != nil {
			v := *fields.ServiceAccountsEnabled
			current.ServiceAccountsEnabled = &v
		}
		// Model the real update: the fields are applied to the fetched
		// representation (ClientFields.Apply), and Keycloak then sets each
		// attribute the PUT carries, removes one sent empty, and keeps every
		// stored attribute the PUT leaves out.
		sent := map[string]any{}
		for k, v := range current.Attributes {
			sent[k] = v
		}
		raw := keycloak.RawClient{"attributes": sent}
		fields.Apply(raw)
		stored := map[string]string{}
		for k, v := range current.Attributes {
			stored[k] = v
		}
		if attrs, ok := raw["attributes"].(map[string]any); ok {
			for k, v := range attrs {
				if str, _ := v.(string); str == "" {
					delete(stored, k)
				} else {
					stored[k] = str
				}
			}
		}
		current.Attributes = stored
		f.clientObjects[clientID] = current
		break
	}
	if fields.Description != nil {
		f.clientDescriptions[clientUUID] = *fields.Description
	}
	return f.updateClientErr
}

func (f *fakeClient) DeleteClient(ctx context.Context, clientUUID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("DeleteClient:" + clientUUID)
	for clientID, id := range f.clients {
		if id == clientUUID {
			delete(f.clients, clientID)
			f.deletedClients = append(f.deletedClients, clientID)
			return nil
		}
	}
	return notFoundErr("/clients/" + clientUUID)
}

func (f *fakeClient) EnsureClientRole(ctx context.Context, clientUUID string, role keycloak.ClientRole) (*keycloak.ClientRole, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("EnsureClientRole:" + clientUUID + "/" + role.Name)
	// Model the read-first ensure: an existing role is returned without a create,
	// and a missing one is created (recorded as CreateClientRole) and registered
	// under a synthetic UUID, so a test that does NOT pre-seed the role still
	// exercises the create path.
	key := clientUUID + "/" + role.Name
	id, ok := f.clientRoles[key]
	if !ok {
		f.record("CreateClientRole:" + key)
		if f.forbidRoleCreate[clientUUID] {
			return nil, &keycloak.APIError{StatusCode: http.StatusForbidden, Method: http.MethodPost, Path: "/clients/" + clientUUID + "/roles", Message: "HTTP 403 Forbidden"}
		}
		if f.createdClientRoles[clientUUID] == nil {
			f.createdClientRoles[clientUUID] = map[string]bool{}
		}
		f.createdClientRoles[clientUUID][role.Name] = true
		f.nextGroupID++
		id = "role-" + strconv.Itoa(f.nextGroupID)
		f.clientRoles[key] = id
	}
	return &keycloak.ClientRole{ID: id, Name: role.Name, ContainerID: clientUUID}, nil
}

func (f *fakeClient) EnsureClientRoleMapper(ctx context.Context, clientUUID, name, clientID, claimName string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("EnsureMapper:" + clientUUID + "/" + name + "/" + clientID + "/" + claimName)
	f.roleMappers[clientUUID] = true
	return nil
}

func (f *fakeClient) EnsureProtocolMapper(ctx context.Context, clientUUID string, desired keycloak.ProtocolMapper) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("EnsureProtocolMapper:" + clientUUID + "/" + desired.Name)
	key := clientUUID + "/" + desired.Name
	if desired.Protocol == "" {
		desired.Protocol = keycloak.ProtocolOpenIDConnect
	}
	// Model Keycloak: an empty config value is not stored, so the desired
	// config compares, and is stored, without its empty values, and any other
	// stored key is drift.
	want := storedMapperConfig(desired.Config)
	if cur, ok := f.protocolMappers[key]; ok && cur.Protocol == desired.Protocol && cur.ProtocolMapper == desired.ProtocolMapper && maps.Equal(storedMapperConfig(cur.Config), want) {
		return false, nil
	}
	desired.ID = desired.Name
	desired.Config = want
	f.protocolMappers[key] = desired
	return true, nil
}

// storedMapperConfig is config as Keycloak stores it: without empty values.
func storedMapperConfig(config map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range config {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

func (f *fakeClient) ListProtocolMappers(ctx context.Context, clientUUID string) ([]keycloak.ProtocolMapper, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("ListProtocolMappers:" + clientUUID)
	var out []keycloak.ProtocolMapper
	for key, m := range f.protocolMappers {
		if !strings.HasPrefix(key, clientUUID+"/") {
			continue
		}
		cp := m
		if cp.ID == "" {
			cp.ID = cp.Name
		}
		cp.Config = maps.Clone(m.Config)
		out = append(out, cp)
	}
	return out, nil
}

func (f *fakeClient) DeleteProtocolMapper(ctx context.Context, clientUUID, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("DeleteProtocolMapper:" + clientUUID + "/" + id)
	for key, m := range f.protocolMappers {
		if strings.HasPrefix(key, clientUUID+"/") && (m.ID == id || (m.ID == "" && m.Name == id)) {
			delete(f.protocolMappers, key)
			return nil
		}
	}
	return nil
}

// setProtocolMapperDirect stores a protocol mapper on clientUUID as is,
// modeling a mapper added or edited out of band.
func (f *fakeClient) setProtocolMapperDirect(clientUUID string, m keycloak.ProtocolMapper) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if m.ID == "" {
		m.ID = m.Name
	}
	f.protocolMappers[clientUUID+"/"+m.Name] = m
}

func (f *fakeClient) GetServiceAccountUser(ctx context.Context, clientUUID string) (*keycloak.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("GetServiceAccountUser:" + clientUUID)
	id, ok := f.serviceAccountUsers[clientUUID]
	if !ok {
		return nil, &keycloak.APIError{StatusCode: http.StatusBadRequest, Method: http.MethodGet, Path: "/clients/" + clientUUID + "/service-account-user", Message: "Service account not enabled for the client"}
	}
	return &keycloak.User{ID: id, Username: "service-account-" + clientUUID, Enabled: true}, nil
}

// seedServiceAccountUser gives clientUUID a service account user and returns
// its ID.
func (f *fakeClient) seedServiceAccountUser(clientUUID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := "sa-" + clientUUID
	f.serviceAccountUsers[clientUUID] = id
	return id
}

func (f *fakeClient) DeleteProtocolMapperByName(ctx context.Context, clientUUID, name string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := clientUUID + "/" + name
	if _, ok := f.protocolMappers[key]; !ok {
		return false, nil
	}
	f.record("DeleteProtocolMapper:" + key)
	delete(f.protocolMappers, key)
	return true, nil
}

// protocolMapper returns the protocol mapper named name on clientUUID, if any.
func (f *fakeClient) protocolMapper(clientUUID, name string) (keycloak.ProtocolMapper, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.protocolMappers[clientUUID+"/"+name]
	return m, ok
}

// clientObject returns the client's current managed fields by clientId.
func (f *fakeClient) clientObject(clientID string) keycloak.OIDCClient {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clientObjects[clientID]
}

func (f *fakeClient) GetClientSecret(ctx context.Context, clientUUID string) (*keycloak.ClientSecret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("GetClientSecret:" + clientUUID)
	value := f.clientSecrets[clientUUID]
	if value == "" {
		value = "generated-secret-" + clientUUID
	}
	return &keycloak.ClientSecret{Type: "secret", Value: value}, nil
}

// --- user/client test inspection helpers ---

// seedUser registers a user by email with a synthetic UUID so FindUserByEmail
// resolves it, modeling a pre-existing Keycloak user.
func (f *fakeClient) seedUser(email string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextUserID++
	id := "usr-" + strconv.Itoa(f.nextUserID)
	f.users[email] = &keycloak.User{ID: id, Email: email, Username: email, Enabled: true}
	return id
}

// userExists reports whether a user with the email currently exists.
func (f *fakeClient) userExists(email string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.users[email]
	return ok
}

// memberOf reports whether userID is a member of groupID.
func (f *fakeClient) memberOf(userID, groupID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.groupMembers[userID+"/"+groupID]
}

// federated reports whether a federated-identity link exists for userID/provider.
func (f *fakeClient) federated(userID, provider string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.federatedLinks[userID+"/"+provider]
	return ok
}

// updatePKCECleared reports whether the last UpdateClientFields for clientUUID
// requested removal of the PKCE code-challenge attribute.
func (f *fakeClient) updatePKCECleared(clientUUID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, k := range f.lastUpdateFields[clientUUID].RemoveAttributes {
		if k == keycloak.PKCECodeChallengeMethodAttr {
			return true
		}
	}
	return false
}

// updatePKCESet reports the PKCE attribute value the last UpdateClientFields for
// clientUUID set, or "" when none.
func (f *fakeClient) updatePKCESet(clientUUID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastUpdateFields[clientUUID].Attributes[keycloak.PKCECodeChallengeMethodAttr]
}

// clientExists reports whether an OIDC client with the clientId currently exists.
func (f *fakeClient) clientExists(clientID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.clients[clientID]
	return ok
}

// clientRoleCreated reports whether role was created on the client UUID.
func (f *fakeClient) clientRoleCreated(clientUUID, role string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.createdClientRoles[clientUUID][role]
}

// mapperEnsured reports whether the client-role mapper was ensured on clientUUID.
func (f *fakeClient) mapperEnsured(clientUUID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.roleMappers[clientUUID]
}

// clientDescription returns the current description recorded for the client UUID.
func (f *fakeClient) clientDescription(clientUUID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clientDescriptions[clientUUID]
}

// createdClientPKCE returns the PKCE code-challenge attribute the client was
// created with, or "" when none was set.
func (f *fakeClient) createdClientPKCE(clientID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.createdClientAttrs[clientID][keycloak.PKCECodeChallengeMethodAttr]
}

// compile-time assertions that the fake satisfies all four reconciler seams.
var (
	_ InstanceClient   = (*fakeClient)(nil)
	_ GroupClient      = (*fakeClient)(nil)
	_ UserClient       = (*fakeClient)(nil)
	_ ClientClient     = (*fakeClient)(nil)
	_ MembershipClient = (*fakeClient)(nil)
)

func slicesDelete(values []string, value string) []string {
	out := values[:0]
	for _, v := range values {
		if v != value {
			out = append(out, v)
		}
	}
	return out
}

func (f *fakeClient) EnsureGroupPolicy(ctx context.Context, clientID string, desired keycloak.GroupPolicy) (string, bool, error) {
	f.mu.Lock()
	current, exists := f.fgapPolicyObjects[desired.Name]
	f.mu.Unlock()
	if exists && reflect.DeepEqual(current, desired) {
		return "pol-" + desired.Name, false, nil
	}
	if !exists {
		if _, err := f.CreateGroupPolicy(ctx, clientID, desired); err != nil {
			return "", false, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fgapPolicyObjects[desired.Name] = desired
	return "pol-" + desired.Name, true, nil
}

func (f *fakeClient) EnsureScopePermission(ctx context.Context, clientID string, desired keycloak.ScopePermission) (string, bool, error) {
	f.mu.Lock()
	current, exists := f.fgapPermissionObjects[desired.Name]
	failure := f.fgapPermissionErrorFor == desired.Name
	f.mu.Unlock()
	if failure {
		return "", false, &keycloak.APIError{StatusCode: 500}
	}
	if exists && reflect.DeepEqual(current, desired) {
		return "perm-" + desired.Name, false, nil
	}
	if !exists {
		if _, err := f.CreateScopePermission(ctx, clientID, desired); err != nil {
			return "", false, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fgapPermissionObjects[desired.Name] = desired
	f.fgapPermissionTargets[desired.Name] = append([]string(nil), desired.Resources...)
	return "perm-" + desired.Name, true, nil
}

func (f *fakeClient) GetGroupPolicy(ctx context.Context, clientID, id string) (*keycloak.GroupPolicy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	policy, ok := f.fgapPolicyObjects[strings.TrimPrefix(id, "pol-")]
	if !ok {
		return nil, notFoundErr("policy/" + id)
	}
	return &policy, nil
}
func (f *fakeClient) ListScopePermissions(ctx context.Context, clientID, prefix string) ([]keycloak.ScopePermission, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []keycloak.ScopePermission
	for name, permission := range f.fgapPermissionObjects {
		if strings.HasPrefix(name, prefix) {
			out = append(out, permission)
		}
	}
	return out, nil
}
