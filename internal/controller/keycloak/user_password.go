package keycloak

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log"

	keycloakv1alpha1 "go.holos.run/controller/api/keycloak/v1alpha1"
	ctrlshared "go.holos.run/controller/internal/controller/shared"
	"go.holos.run/controller/internal/keycloak"
	"go.holos.run/controller/internal/referencegrant"
)

// Parameters of the argon2id digest recorded in status.appliedPasswordHash.
// They are the OWASP minimum for argon2id: 19 MiB of memory, two passes, one
// lane, a 32-byte key and a random 16-byte salt per digest.
const (
	passwordHashScheme  = "argon2id"
	passwordHashVersion = "v2"
	passwordHashMemory  = 19456 // KiB
	passwordHashTime    = 2
	passwordHashThreads = 1
	passwordHashKeyLen  = 32
	passwordHashSaltLen = 16
)

// Bounds on the parameters a stored digest may carry. A digest outside them
// (a hand-edited status, say) counts as differing, so the controller never
// spends unbounded memory or time verifying one.
const (
	passwordHashMaxMemory  = 64 * 1024 // KiB
	passwordHashMaxTime    = 4
	passwordHashMaxThreads = 4
)

// desiredPassword is the password a User's passwordSecretRef resolved to, plus
// where it came from. value is the secret material: it is sent to Keycloak and
// fed to the digest, and never written to status, events, logs or condition
// messages.
type desiredPassword struct {
	namespace string
	name      string
	value     string
	temporary bool
}

// source names the Secret the password came from, for messages.
func (p *desiredPassword) source() string {
	return p.namespace + "/" + p.name
}

// digestInput is what the digest covers: the temporary flag and the password,
// so a change to either sets the password again.
func (p *desiredPassword) digestInput() []byte {
	return []byte(strconv.FormatBool(p.temporary) + "\x00" + p.value)
}

// newPasswordDigest returns a salted argon2id digest of the password and the
// temporary flag, encoded as
// argon2id:v2:m=<KiB>,t=<passes>,p=<lanes>:<base64 salt>:<base64 key>. A fresh
// random salt per digest means equal passwords on two Users, or on one User
// over time, never show equal digests.
func newPasswordDigest(p *desiredPassword) (string, error) {
	salt := make([]byte, passwordHashSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generating password digest salt: %w", err)
	}
	key := argon2.IDKey(p.digestInput(), salt, passwordHashTime, passwordHashMemory, passwordHashThreads, passwordHashKeyLen)
	return fmt.Sprintf("%s:%s:m=%d,t=%d,p=%d:%s:%s",
		passwordHashScheme, passwordHashVersion,
		passwordHashMemory, passwordHashTime, passwordHashThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// passwordDigestMatches reports whether stored is a digest of the password and
// temporary flag, recomputing it with the stored salt and parameters and
// comparing in constant time. A stored value it cannot parse, including an
// empty one or an earlier encoding, does not match.
func passwordDigestMatches(stored string, p *desiredPassword) bool {
	parts := strings.Split(stored, ":")
	if len(parts) != 5 || parts[0] != passwordHashScheme || parts[1] != passwordHashVersion {
		return false
	}
	var memory, passes, lanes uint64
	for _, kv := range strings.Split(parts[2], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return false
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return false
		}
		switch k {
		case "m":
			memory = n
		case "t":
			passes = n
		case "p":
			lanes = n
		default:
			return false
		}
	}
	if passes < 1 || passes > passwordHashMaxTime ||
		lanes < 1 || lanes > passwordHashMaxThreads ||
		memory < 8*lanes || memory > passwordHashMaxMemory {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) != passwordHashSaltLen {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(want) != passwordHashKeyLen {
		return false
	}
	got := argon2.IDKey(p.digestInput(), salt, uint32(passes), uint32(memory), uint8(lanes), passwordHashKeyLen)
	return subtle.ConstantTimeCompare(got, want) == 1
}

// resolvePassword reads the password the User's passwordSecretRef names. It
// returns nil, a zero result and nil error when the User manages no password.
// A cross-namespace Secret is read only when a security.holos.run
// ReferenceGrant in its namespace allows this User's namespace to reach that
// Secret by name: a grant whose to entry names no Secret does not count. A
// missing grant, Secret or key, or a value that is not UTF-8, sets Ready=False
// with a reason of its own and requeues on the dependency backoff; on those
// paths the returned password is nil and the caller returns the result and
// error verbatim.
func (r *UserReconciler) resolvePassword(ctx context.Context, user *keycloakv1alpha1.User) (*desiredPassword, ctrl.Result, error) {
	ref := user.Spec.PasswordSecretRef
	if ref == nil {
		return nil, ctrl.Result{}, nil
	}
	namespace := ref.Namespace
	if namespace == "" {
		namespace = user.Namespace
	}
	key := ref.Key
	if key == "" {
		key = keycloakv1alpha1.DefaultPasswordSecretKey
	}

	if namespace != user.Namespace {
		allowed, err := referencegrant.Allowed(ctx, r.Client,
			referencegrant.FromRef{
				Group:     keycloakv1alpha1.GroupVersion.Group,
				Kind:      "User",
				Namespace: user.Namespace,
			},
			referencegrant.ToRef{
				Group:       corev1.GroupName,
				Kind:        "Secret",
				Namespace:   namespace,
				Name:        ref.Name,
				RequireName: true,
			},
		)
		if err != nil {
			return nil, ctrl.Result{}, fmt.Errorf("checking ReferenceGrant for Secret %s/%s: %w", namespace, ref.Name, err)
		}
		if !allowed {
			message := fmt.Sprintf("passwordSecretRef to Secret %s/%s is not authorized: it needs a security.holos.run ReferenceGrant in namespace %s with from {group: %s, kind: User, namespace: %s} and to {group: \"\", kind: Secret, name: %s}",
				namespace, ref.Name, namespace, keycloakv1alpha1.GroupVersion.Group, user.Namespace, ref.Name)
			result, rerr := r.notReady(ctx, user, ReasonPasswordSecretNotGranted, message)
			return nil, result, rerr
		}
	}

	secret := &corev1.Secret{}
	if err := r.APIReader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: ref.Name}, secret); err != nil {
		if apierrors.IsNotFound(err) {
			message := fmt.Sprintf("password Secret %s/%s does not exist", namespace, ref.Name)
			result, rerr := r.notReady(ctx, user, ReasonPasswordSecretNotFound, message)
			return nil, result, rerr
		}
		if ctrlshared.IsSecretNamespaceError(err) {
			message := fmt.Sprintf("password Secret %s/%s cannot be read: %v", namespace, ref.Name, err)
			result, rerr := r.notReady(ctx, user, ReasonPasswordSecretNotGranted, message)
			return nil, result, rerr
		}
		return nil, ctrl.Result{}, fmt.Errorf("reading password Secret %s/%s: %w", namespace, ref.Name, err)
	}
	value := secret.Data[key]
	if len(value) == 0 {
		message := fmt.Sprintf("password Secret %s/%s has no value under key %q", namespace, ref.Name, key)
		result, rerr := r.notReady(ctx, user, ReasonPasswordSecretKeyNotFound, message)
		return nil, result, rerr
	}
	if !utf8.Valid(value) {
		message := fmt.Sprintf("password Secret %s/%s has a value under key %q that is not valid UTF-8", namespace, ref.Name, key)
		result, rerr := r.notReady(ctx, user, ReasonPasswordSecretInvalid, message)
		return nil, result, rerr
	}
	return &desiredPassword{
		namespace: namespace,
		name:      ref.Name,
		value:     string(value),
		temporary: user.Spec.PasswordTemporary,
	}, ctrl.Result{}, nil
}

// errPasswordRejected reports that Keycloak refused the password from the
// Secret, for example under the realm's password policy. Retrying cannot help
// until the Secret or the User changes, so the reconciler stops backing off.
type errPasswordRejected struct {
	source string
}

func (e *errPasswordRejected) Error() string {
	return fmt.Sprintf("Keycloak rejected the password from Secret %s", e.source)
}

// reconcilePassword sets the user's Keycloak password from the resolved Secret
// unless status.appliedPasswordHash is already a digest of it: so the password
// is set the first time, after the Secret value or the temporary flag
// changed, or after the Keycloak user was created anew (which clears the
// recorded digest). A password changed in Keycloak is left alone while the
// Secret is unchanged. With no passwordSecretRef it clears the recorded digest
// and leaves Keycloak as it is. It reports whether it changed Keycloak.
//
// A 400 from Keycloak means the password itself was refused (the realm's
// password policy): it is returned as *errPasswordRejected without Keycloak's
// response, which can hint at the value; the response is logged at debug
// level only. Any other failure is returned as is, for backoff.
func (r *UserReconciler) reconcilePassword(ctx context.Context, kc UserClient, user *keycloakv1alpha1.User, userID string, pw *desiredPassword) (bool, error) {
	if pw == nil {
		user.Status.AppliedPasswordHash = ""
		return false, nil
	}
	if passwordDigestMatches(user.Status.AppliedPasswordHash, pw) {
		return false, nil
	}
	digest, err := newPasswordDigest(pw)
	if err != nil {
		return false, err
	}
	err = kc.SetUserPassword(ctx, userID, pw.value, pw.temporary)
	recordKeycloakAPI(opSetUserPassword, err)
	if err != nil {
		var apiErr *keycloak.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest {
			log.FromContext(ctx).V(1).Info("Keycloak rejected a password", "email", user.Spec.Email, "secret", pw.source(), "response", apiErr.Message)
			return false, &errPasswordRejected{source: pw.source()}
		}
		return false, fmt.Errorf("setting the password of Keycloak user %q from Secret %s: %w", user.Spec.Email, pw.source(), err)
	}
	user.Status.AppliedPasswordHash = digest
	return true, nil
}
