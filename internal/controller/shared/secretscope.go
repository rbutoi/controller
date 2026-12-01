package shared

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// SecretScope is the set of namespaces in which the controller reads and
// writes Secrets. A nil *SecretScope allows every namespace, which is the
// default; an operator narrows it with --secret-namespaces so the Secret
// access the controller needs can be granted with a Role in each namespace
// instead of a ClusterRole rule.
type SecretScope struct {
	// namespaces is sorted and has no duplicates.
	namespaces []string
}

// ParseSecretNamespaces parses the value of --secret-namespaces, a
// comma-separated list of namespace names. An empty value returns a nil scope,
// which allows every namespace. Each name must be a valid namespace name.
// controllerNamespace is always in the scope when the value is not empty,
// because the controller reads its credential Secrets from there.
func ParseSecretNamespaces(value, controllerNamespace string) (*SecretScope, error) {
	var names []string
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if errs := validation.IsDNS1123Label(name); len(errs) > 0 {
			return nil, fmt.Errorf("invalid namespace %q: %s", name, strings.Join(errs, "; "))
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil, nil
	}
	names = append(names, controllerNamespace)
	slices.Sort(names)
	return &SecretScope{namespaces: slices.Compact(names)}, nil
}

// Allows reports whether the controller may use Secrets in namespace. A nil
// scope allows every namespace.
func (s *SecretScope) Allows(namespace string) bool {
	if s == nil {
		return true
	}
	_, found := slices.BinarySearch(s.namespaces, namespace)
	return found
}

// Namespaces returns the sorted namespaces in the scope. It is nil for a nil
// scope.
func (s *SecretScope) Namespaces() []string {
	if s == nil {
		return nil
	}
	return slices.Clone(s.namespaces)
}

// CacheNamespaces returns the cache.ByObject.Namespaces value that limits an
// informer to the scope's namespaces. Each entry is an empty cache.Config, so
// the informer keeps the label selector and transform of its ByObject. It is
// nil for a nil scope, which leaves the informer cluster-wide.
func (s *SecretScope) CacheNamespaces() map[string]cache.Config {
	if s == nil {
		return nil
	}
	namespaces := make(map[string]cache.Config, len(s.namespaces))
	for _, namespace := range s.namespaces {
		namespaces[namespace] = cache.Config{}
	}
	return namespaces
}

// check returns a *SecretNamespaceError when namespace is outside the scope.
// An empty namespace means all namespaces, which a non-nil scope never allows.
func (s *SecretScope) check(namespace string) error {
	if namespace != "" && s.Allows(namespace) {
		return nil
	}
	return &SecretNamespaceError{Namespace: namespace, Allowed: s.namespaces}
}

// SecretNamespaceError reports a Secret operation in a namespace outside the
// SecretScope. The operation is refused before any API call, whatever RBAC
// would have said.
type SecretNamespaceError struct {
	// Namespace is the namespace of the refused operation. It is empty for an
	// operation across all namespaces.
	Namespace string
	// Allowed is the namespaces the scope permits.
	Allowed []string
}

func (e *SecretNamespaceError) Error() string {
	where := "Secrets in all namespaces"
	if e.Namespace != "" {
		where = fmt.Sprintf("Secrets in namespace %q", e.Namespace)
	}
	return fmt.Sprintf("%s are outside --secret-namespaces (allowed: %s)", where, strings.Join(e.Allowed, ", "))
}

// IsSecretNamespaceError reports whether err is, or wraps, a
// *SecretNamespaceError.
func IsSecretNamespaceError(err error) bool {
	var scoped *SecretNamespaceError
	return errors.As(err, &scoped)
}

// NewSecretScopedClient returns c with every Secret operation outside scope
// refused with a *SecretNamespaceError. Operations on other kinds pass
// through. A nil scope returns c itself.
func NewSecretScopedClient(c client.Client, scope *SecretScope) client.Client {
	if scope == nil {
		return c
	}
	return &scopedClient{Client: c, scope: scope}
}

// NewSecretScopedReader is NewSecretScopedClient for a client.Reader such as
// the manager's APIReader.
func NewSecretScopedReader(r client.Reader, scope *SecretScope) client.Reader {
	if scope == nil {
		return r
	}
	return &scopedReader{Reader: r, scope: scope}
}

type scopedReader struct {
	client.Reader
	scope *SecretScope
}

func (r *scopedReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if isSecret(obj) {
		if err := r.scope.check(key.Namespace); err != nil {
			return err
		}
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

func (r *scopedReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if isSecretList(list) {
		listOpts := &client.ListOptions{}
		listOpts.ApplyOptions(opts)
		if err := r.scope.check(listOpts.Namespace); err != nil {
			return err
		}
	}
	return r.Reader.List(ctx, list, opts...)
}

type scopedClient struct {
	client.Client
	scope *SecretScope
}

func (c *scopedClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return (&scopedReader{Reader: c.Client, scope: c.scope}).Get(ctx, key, obj, opts...)
}

func (c *scopedClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return (&scopedReader{Reader: c.Client, scope: c.scope}).List(ctx, list, opts...)
}

func (c *scopedClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if isSecret(obj) {
		if err := c.scope.check(obj.GetNamespace()); err != nil {
			return err
		}
	}
	return c.Client.Create(ctx, obj, opts...)
}

func (c *scopedClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if isSecret(obj) {
		if err := c.scope.check(obj.GetNamespace()); err != nil {
			return err
		}
	}
	return c.Client.Update(ctx, obj, opts...)
}

func (c *scopedClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	if isSecret(obj) {
		if err := c.scope.check(obj.GetNamespace()); err != nil {
			return err
		}
	}
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func (c *scopedClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if isSecret(obj) {
		if err := c.scope.check(obj.GetNamespace()); err != nil {
			return err
		}
	}
	return c.Client.Delete(ctx, obj, opts...)
}

func (c *scopedClient) DeleteAllOf(ctx context.Context, obj client.Object, opts ...client.DeleteAllOfOption) error {
	if isSecret(obj) {
		deleteOpts := &client.DeleteAllOfOptions{}
		deleteOpts.ApplyOptions(opts)
		if err := c.scope.check(deleteOpts.Namespace); err != nil {
			return err
		}
	}
	return c.Client.DeleteAllOf(ctx, obj, opts...)
}

// isSecret reports whether obj is a Secret, or the metadata of one.
func isSecret(obj client.Object) bool {
	switch o := obj.(type) {
	case *corev1.Secret:
		return true
	case *metav1.PartialObjectMetadata:
		return o.APIVersion == "v1" && o.Kind == "Secret"
	}
	return false
}

// isSecretList reports whether list is a list of Secrets, or of their
// metadata.
func isSecretList(list client.ObjectList) bool {
	switch l := list.(type) {
	case *corev1.SecretList:
		return true
	case *metav1.PartialObjectMetadataList:
		return l.APIVersion == "v1" && (l.Kind == "Secret" || l.Kind == "SecretList")
	}
	return false
}
