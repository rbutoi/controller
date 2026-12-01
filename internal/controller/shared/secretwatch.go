package shared

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/labels"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// StripSecretMetadata returns a cache transform that trims a cached Secret, or
// its metadata, to what a watch's map function reads: name, namespace, UID,
// resourceVersion, labels and the annotations named in keepAnnotations. It
// drops managed fields, every other annotation (the
// kubectl.kubernetes.io/last-applied-configuration annotation can hold the
// Secret's data), owner references, finalizers and, on a full Secret, the data.
func StripSecretMetadata(keepAnnotations ...string) toolscache.TransformFunc {
	return func(in any) (any, error) {
		if s, ok := in.(*corev1.Secret); ok {
			s.Data = nil
			s.StringData = nil
		}
		obj, err := meta.Accessor(in)
		if err != nil {
			// A tombstone or another non-object passes through unchanged.
			return in, nil
		}
		obj.SetManagedFields(nil)
		obj.SetOwnerReferences(nil)
		obj.SetFinalizers(nil)
		var kept map[string]string
		for _, k := range keepAnnotations {
			if v, ok := obj.GetAnnotations()[k]; ok {
				if kept == nil {
					kept = map[string]string{}
				}
				kept[k] = v
			}
		}
		obj.SetAnnotations(kept)
		return in, nil
	}
}

// SecretByObject is the cache.ByObject that restricts a Secret informer to
// Secrets labeled label=true and strips what it keeps with
// StripSecretMetadata(keepAnnotations...).
func SecretByObject(label string, keepAnnotations ...string) cache.ByObject {
	return cache.ByObject{
		Label:     labels.SelectorFromSet(labels.Set{label: "true"}),
		Transform: StripSecretMetadata(keepAnnotations...),
	}
}

// scopedSecretByObject is SecretByObject limited to the namespaces of scope. A
// nil scope leaves the informer cluster-wide.
func scopedSecretByObject(scope *SecretScope, label string, keepAnnotations ...string) cache.ByObject {
	byObject := SecretByObject(label, keepAnnotations...)
	byObject.Namespaces = scope.CacheNamespaces()
	return byObject
}

// NewSecretMetadataCache builds a cache of its own for Secrets labeled
// label=true, stripped to metadata, and adds it to the manager so it starts
// and stops with it. A source.Kind built on it feeds a controller's watch.
// The manager cache's ByObject takes one label selector per type, and a label
// selector cannot OR two keys, so a second watched label needs a cache of its
// own; neither cache then sees the other's Secrets. A non-nil scope limits the
// cache to the scope's namespaces, so namespaced Roles are enough RBAC for it.
func NewSecretMetadataCache(mgr ctrl.Manager, scope *SecretScope, label string, keepAnnotations ...string) (cache.Cache, error) {
	byObject := scopedSecretByObject(scope, label, keepAnnotations...)
	c, err := cache.New(mgr.GetConfig(), cache.Options{
		Scheme:     mgr.GetScheme(),
		Mapper:     mgr.GetRESTMapper(),
		HTTPClient: mgr.GetHTTPClient(),
		ByObject: map[client.Object]cache.ByObject{
			&corev1.Secret{}: byObject,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("building the cache of Secrets labeled %s: %w", label, err)
	}
	if err := mgr.Add(c); err != nil {
		return nil, fmt.Errorf("adding the cache of Secrets labeled %s: %w", label, err)
	}
	return c, nil
}
