package quay

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	ctrlshared "go.holos.run/controller/internal/controller/shared"
)

func TestRobotSecretCacheSelectsOnlyRobotSecrets(t *testing.T) {
	sel := RobotSecretCacheByObject().Label
	if !sel.Matches(labels.Set{robotSecretLabel: "true"}) {
		t.Error("selector does not match a robot Secret")
	}
	if sel.Matches(labels.Set{}) || sel.Matches(labels.Set{robotSecretLabel: "false"}) {
		t.Error("selector matches a Secret that is not a robot Secret")
	}
}

func TestStripRobotSecretMetadata(t *testing.T) {
	meta := metav1.ObjectMeta{
		Namespace: "ns", Name: "s", UID: "u", ResourceVersion: "7",
		Labels: map[string]string{robotSecretLabel: "true"},
		Annotations: map[string]string{
			robotOwnerAnnotation: "a/b/c",
			"kubectl.kubernetes.io/last-applied-configuration": `{"data":{"token":"placeholder"}}`,
		},
		ManagedFields:   []metav1.ManagedFieldsEntry{{Manager: "kubectl"}},
		OwnerReferences: []metav1.OwnerReference{{Name: "x"}},
		Finalizers:      []string{"f"},
	}
	check := func(t *testing.T, m metav1.Object) {
		t.Helper()
		if a := m.GetAnnotations(); len(a) != 1 || a[robotOwnerAnnotation] != "a/b/c" {
			t.Errorf("annotations = %v, want only the owner annotation", a)
		}
		if len(m.GetManagedFields()) != 0 || len(m.GetOwnerReferences()) != 0 || len(m.GetFinalizers()) != 0 {
			t.Error("managed fields, owner references or finalizers kept")
		}
		if m.GetName() != "s" || m.GetNamespace() != "ns" || m.GetUID() != "u" || m.GetResourceVersion() != "7" || m.GetLabels()[robotSecretLabel] != "true" {
			t.Errorf("identity not kept: %+v", m)
		}
	}

	t.Run("metadata", func(t *testing.T) {
		in := &metav1.PartialObjectMetadata{ObjectMeta: *meta.DeepCopy()}
		out, err := stripRobotSecretMetadata(in)
		if err != nil {
			t.Fatal(err)
		}
		check(t, out.(*metav1.PartialObjectMetadata))
	})
	t.Run("secret", func(t *testing.T) {
		in := &corev1.Secret{ObjectMeta: *meta.DeepCopy(), Data: map[string][]byte{"token": []byte("placeholder")}, StringData: map[string]string{"k": "v"}}
		out, err := stripRobotSecretMetadata(in)
		if err != nil {
			t.Fatal(err)
		}
		s := out.(*corev1.Secret)
		check(t, s)
		if s.Data != nil || s.StringData != nil {
			t.Error("Secret data kept in the cache")
		}
	})
	t.Run("tombstone", func(t *testing.T) {
		if out, err := stripRobotSecretMetadata("not an object"); err != nil || out != "not an object" {
			t.Errorf("non-object = %v, %v", out, err)
		}
	})
}

// TestRobotSecretCacheScopedToNamespaces runs the Secret informer the manager
// builds, with and without --secret-namespaces, against the envtest API
// server. Scoped, it lists only the labeled Secrets of the listed namespaces.
func TestRobotSecretCacheScopedToNamespaces(t *testing.T) {
	if shared == nil {
		t.Skip("envtest not provisioned")
	}
	ctx := t.Context()
	scoped, other := makeNamespace(ctx, t), makeNamespace(ctx, t)
	for _, s := range []*corev1.Secret{
		{ObjectMeta: metav1.ObjectMeta{Namespace: scoped, Name: "robot", Labels: map[string]string{robotSecretLabel: "true"}}},
		{ObjectMeta: metav1.ObjectMeta{Namespace: scoped, Name: "plain"}},
		{ObjectMeta: metav1.ObjectMeta{Namespace: other, Name: "robot", Labels: map[string]string{robotSecretLabel: "true"}}},
	} {
		if err := shared.k8sClient.Create(ctx, s); err != nil {
			t.Fatalf("creating Secret: %v", err)
		}
	}

	// listed returns the namespace/name of each test Secret the cache lists.
	listed := func(t *testing.T, namespaces map[string]cache.Config) []string {
		t.Helper()
		byObject := RobotSecretCacheByObject()
		byObject.Namespaces = namespaces
		c, err := cache.New(shared.cfg, cache.Options{
			Scheme:   scheme.Scheme,
			ByObject: map[client.Object]cache.ByObject{&corev1.Secret{}: byObject},
		})
		if err != nil {
			t.Fatalf("building cache: %v", err)
		}
		cacheCtx, cancel := context.WithCancel(ctx)
		t.Cleanup(cancel)
		go func() { _ = c.Start(cacheCtx) }()
		if !c.WaitForCacheSync(cacheCtx) {
			t.Fatal("cache did not sync")
		}
		list := &metav1.PartialObjectMetadataList{}
		list.SetGroupVersionKind(schema.GroupVersionKind{Version: "v1", Kind: "SecretList"})
		if err := c.List(cacheCtx, list); err != nil {
			t.Fatalf("listing Secrets from the cache: %v", err)
		}
		var got []string
		for _, item := range list.Items {
			if item.Namespace == scoped || item.Namespace == other {
				got = append(got, item.Namespace+"/"+item.Name)
			}
		}
		return got
	}

	t.Run("unscoped lists the labeled Secrets of every namespace", func(t *testing.T) {
		if got := listed(t, nil); len(got) != 2 {
			t.Errorf("listed %v, want the labeled Secret of both namespaces", got)
		}
	})

	t.Run("scoped lists only the labeled Secrets of its namespaces", func(t *testing.T) {
		scope, err := ctrlshared.ParseSecretNamespaces(scoped, scoped)
		if err != nil {
			t.Fatal(err)
		}
		got := listed(t, scope.CacheNamespaces())
		if len(got) != 1 || got[0] != scoped+"/robot" {
			t.Errorf("listed %v, want only %s/robot", got, scoped)
		}
	})
}
