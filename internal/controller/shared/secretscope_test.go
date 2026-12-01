package shared

import (
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestParseSecretNamespaces(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    []string // nil means the scope is nil: every namespace
		wantErr string
	}{
		{name: "empty value is every namespace", value: ""},
		{name: "blank entries are every namespace", value: " , ,"},
		{name: "one namespace adds the controller namespace", value: "team-a", want: []string{"holos-controller", "team-a"}},
		{name: "list is trimmed, sorted and deduplicated", value: "team-b, team-a,team-b,holos-controller", want: []string{"holos-controller", "team-a", "team-b"}},
		{name: "upper case is not a namespace", value: "Team-A", wantErr: `invalid namespace "Team-A"`},
		{name: "a slash is not a namespace", value: "team-a/x", wantErr: `invalid namespace "team-a/x"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scope, err := ParseSecretNamespaces(tt.value, "holos-controller")
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.want == nil {
				if scope != nil {
					t.Fatalf("scope = %v, want nil", scope.Namespaces())
				}
				return
			}
			if got := scope.Namespaces(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("namespaces = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSecretScopeAllows(t *testing.T) {
	var all *SecretScope
	if !all.Allows("anything") {
		t.Error("a nil scope must allow every namespace")
	}
	scope, err := ParseSecretNamespaces("team-a", "holos-controller")
	if err != nil {
		t.Fatal(err)
	}
	for ns, want := range map[string]bool{"team-a": true, "holos-controller": true, "team-b": false, "": false} {
		if got := scope.Allows(ns); got != want {
			t.Errorf("Allows(%q) = %v, want %v", ns, got, want)
		}
	}
}

func TestSecretScopeCacheNamespaces(t *testing.T) {
	var all *SecretScope
	if got := all.CacheNamespaces(); got != nil {
		t.Errorf("a nil scope must leave the cache cluster-wide, got %v", got)
	}
	scope, err := ParseSecretNamespaces("team-a,team-b", "holos-controller")
	if err != nil {
		t.Fatal(err)
	}
	got := scope.CacheNamespaces()
	if len(got) != 3 {
		t.Fatalf("cache namespaces = %v, want team-a, team-b and holos-controller", got)
	}
	for _, ns := range []string{"team-a", "team-b", "holos-controller"} {
		cfg, ok := got[ns]
		if !ok {
			t.Errorf("namespace %q missing", ns)
		}
		if cfg.LabelSelector != nil || cfg.Transform != nil {
			t.Errorf("namespace %q overrides the selector or transform; it must inherit them from ByObject", ns)
		}
	}
}

func secretIn(namespace, name string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
}

func configMapIn(namespace, name string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
}

func assertRefused(t *testing.T, err error, namespace string) {
	t.Helper()
	if !IsSecretNamespaceError(err) {
		t.Fatalf("error = %v, want a *SecretNamespaceError", err)
	}
	if apierrors.IsForbidden(err) {
		t.Errorf("a refused operation must not look like an API server denial: %v", err)
	}
	if !strings.Contains(err.Error(), "--secret-namespaces") {
		t.Errorf("error %q does not name the flag", err)
	}
	if namespace != "" && !strings.Contains(err.Error(), `"`+namespace+`"`) {
		t.Errorf("error %q does not name namespace %q", err, namespace)
	}
}

func TestNewSecretScopedClient(t *testing.T) {
	ctx := t.Context()
	scope, err := ParseSecretNamespaces("team-a", "holos-controller")
	if err != nil {
		t.Fatal(err)
	}
	backing := fake.NewClientBuilder().WithScheme(clientgoscheme.Scheme).WithObjects(
		secretIn("team-a", "in"), secretIn("team-b", "out"), configMapIn("team-b", "cm"),
	).Build()
	c := NewSecretScopedClient(backing, scope)

	t.Run("a nil scope returns the client unchanged", func(t *testing.T) {
		if got := NewSecretScopedClient(backing, nil); got != backing {
			t.Error("a nil scope must return the same client")
		}
		if got := NewSecretScopedReader(backing, nil); got != client.Reader(backing) {
			t.Error("a nil scope must return the same reader")
		}
	})

	t.Run("get", func(t *testing.T) {
		if err := c.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: "in"}, &corev1.Secret{}); err != nil {
			t.Errorf("Secret in an allowed namespace: %v", err)
		}
		assertRefused(t, c.Get(ctx, client.ObjectKey{Namespace: "team-b", Name: "out"}, &corev1.Secret{}), "team-b")
		// A refused Get is not a NotFound, so a caller does not treat the
		// Secret as absent.
		if apierrors.IsNotFound(c.Get(ctx, client.ObjectKey{Namespace: "team-b", Name: "out"}, &corev1.Secret{})) {
			t.Error("a refused Get must not be a NotFound")
		}
	})

	t.Run("get of metadata", func(t *testing.T) {
		meta := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}}
		assertRefused(t, c.Get(ctx, client.ObjectKey{Namespace: "team-b", Name: "out"}, meta), "team-b")
	})

	t.Run("list", func(t *testing.T) {
		if err := c.List(ctx, &corev1.SecretList{}, client.InNamespace("team-a")); err != nil {
			t.Errorf("list in an allowed namespace: %v", err)
		}
		assertRefused(t, c.List(ctx, &corev1.SecretList{}, client.InNamespace("team-b")), "team-b")
		assertRefused(t, c.List(ctx, &corev1.SecretList{}), "")
		meta := &metav1.PartialObjectMetadataList{}
		meta.SetGroupVersionKind(schema.GroupVersionKind{Version: "v1", Kind: "SecretList"})
		assertRefused(t, c.List(ctx, meta), "")
	})

	t.Run("writes", func(t *testing.T) {
		assertRefused(t, c.Create(ctx, secretIn("team-b", "new")), "team-b")
		assertRefused(t, c.Update(ctx, secretIn("team-b", "out")), "team-b")
		assertRefused(t, c.Patch(ctx, secretIn("team-b", "out"), client.MergeFrom(secretIn("team-b", "out"))), "team-b")
		assertRefused(t, c.Delete(ctx, secretIn("team-b", "out")), "team-b")
		assertRefused(t, c.DeleteAllOf(ctx, &corev1.Secret{}, client.InNamespace("team-b")), "team-b")
		assertRefused(t, c.DeleteAllOf(ctx, &corev1.Secret{}), "")

		if err := c.Create(ctx, secretIn("team-a", "new")); err != nil {
			t.Errorf("create in an allowed namespace: %v", err)
		}
		if err := c.Create(ctx, secretIn("holos-controller", "new")); err != nil {
			t.Errorf("create in the controller namespace: %v", err)
		}
		if err := c.Delete(ctx, secretIn("team-a", "new")); err != nil {
			t.Errorf("delete in an allowed namespace: %v", err)
		}
		// The refused writes left the Secret in place.
		if err := backing.Get(ctx, client.ObjectKey{Namespace: "team-b", Name: "out"}, &corev1.Secret{}); err != nil {
			t.Errorf("a refused write reached the API: %v", err)
		}
	})

	t.Run("other kinds are not limited", func(t *testing.T) {
		if err := c.Get(ctx, client.ObjectKey{Namespace: "team-b", Name: "cm"}, &corev1.ConfigMap{}); err != nil {
			t.Errorf("ConfigMap in another namespace: %v", err)
		}
		if err := c.List(ctx, &corev1.ConfigMapList{}); err != nil {
			t.Errorf("cluster-wide ConfigMap list: %v", err)
		}
		if err := c.Create(ctx, configMapIn("team-b", "new")); err != nil {
			t.Errorf("ConfigMap create in another namespace: %v", err)
		}
	})
}

func TestNewSecretScopedReader(t *testing.T) {
	ctx := t.Context()
	scope, err := ParseSecretNamespaces("team-a", "holos-controller")
	if err != nil {
		t.Fatal(err)
	}
	backing := fake.NewClientBuilder().WithScheme(clientgoscheme.Scheme).WithObjects(
		secretIn("team-a", "in"), secretIn("team-b", "out"),
	).Build()
	r := NewSecretScopedReader(backing, scope)

	if err := r.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: "in"}, &corev1.Secret{}); err != nil {
		t.Errorf("Secret in an allowed namespace: %v", err)
	}
	assertRefused(t, r.Get(ctx, client.ObjectKey{Namespace: "team-b", Name: "out"}, &corev1.Secret{}), "team-b")
	assertRefused(t, r.List(ctx, &corev1.SecretList{}), "")
}
