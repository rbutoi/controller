package shared

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

const (
	testRobotLabel    = "quay.holos.run/robot-secret"
	testPasswordLabel = "keycloak.holos.run/user-password"
	testOwnerAnnot    = "quay.holos.run/robot-owner"
)

// Each watch's selector matches its own label set to "true" and nothing else,
// so neither watch sees the other's Secrets nor an unlabeled one.
func TestSecretByObjectSelectsOnlyItsLabel(t *testing.T) {
	robot := SecretByObject(testRobotLabel, testOwnerAnnot).Label
	password := SecretByObject(testPasswordLabel).Label

	cases := []struct {
		name         string
		set          labels.Set
		wantRobot    bool
		wantPassword bool
	}{
		{"robot secret", labels.Set{testRobotLabel: "true"}, true, false},
		{"password secret", labels.Set{testPasswordLabel: "true"}, false, true},
		{"both labels", labels.Set{testRobotLabel: "true", testPasswordLabel: "true"}, true, true},
		{"unlabeled", labels.Set{}, false, false},
		{"unrelated label", labels.Set{"app": "x"}, false, false},
		{"robot label false", labels.Set{testRobotLabel: "false"}, false, false},
		{"password label false", labels.Set{testPasswordLabel: "false"}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := robot.Matches(tc.set); got != tc.wantRobot {
				t.Errorf("robot selector matches = %v, want %v", got, tc.wantRobot)
			}
			if got := password.Matches(tc.set); got != tc.wantPassword {
				t.Errorf("password selector matches = %v, want %v", got, tc.wantPassword)
			}
		})
	}
}

func TestStripSecretMetadata(t *testing.T) {
	meta := metav1.ObjectMeta{
		Namespace: "ns", Name: "s", UID: "u", ResourceVersion: "7",
		Labels: map[string]string{testPasswordLabel: "true"},
		Annotations: map[string]string{
			testOwnerAnnot: "a/b/c",
			"kubectl.kubernetes.io/last-applied-configuration": `{"data":{"password":"placeholder"}}`,
		},
		ManagedFields:   []metav1.ManagedFieldsEntry{{Manager: "kubectl"}},
		OwnerReferences: []metav1.OwnerReference{{Name: "x"}},
		Finalizers:      []string{"f"},
	}
	t.Run("keeps the named annotations", func(t *testing.T) {
		out, err := StripSecretMetadata(testOwnerAnnot)(&metav1.PartialObjectMetadata{ObjectMeta: *meta.DeepCopy()})
		if err != nil {
			t.Fatal(err)
		}
		m := out.(*metav1.PartialObjectMetadata)
		if a := m.Annotations; len(a) != 1 || a[testOwnerAnnot] != "a/b/c" {
			t.Errorf("annotations = %v, want only the kept one", a)
		}
		if len(m.ManagedFields) != 0 || len(m.OwnerReferences) != 0 || len(m.Finalizers) != 0 {
			t.Error("managed fields, owner references or finalizers kept")
		}
		if m.Name != "s" || m.Namespace != "ns" || m.UID != "u" || m.ResourceVersion != "7" || m.Labels[testPasswordLabel] != "true" {
			t.Errorf("identity not kept: %+v", m.ObjectMeta)
		}
	})
	t.Run("keeps no annotation by default and drops Secret data", func(t *testing.T) {
		in := &corev1.Secret{ObjectMeta: *meta.DeepCopy(), Data: map[string][]byte{"password": []byte("placeholder")}, StringData: map[string]string{"k": "v"}}
		out, err := StripSecretMetadata()(in)
		if err != nil {
			t.Fatal(err)
		}
		s := out.(*corev1.Secret)
		if s.Annotations != nil || s.Data != nil || s.StringData != nil {
			t.Errorf("kept annotations %v or data", s.Annotations)
		}
		if s.ResourceVersion != "7" {
			t.Error("resourceVersion dropped; a data change would not reach the watch")
		}
	})
	t.Run("tombstone", func(t *testing.T) {
		if out, err := StripSecretMetadata()("not an object"); err != nil || out != "not an object" {
			t.Errorf("non-object = %v, %v", out, err)
		}
	})
}

// A scope limits a Secret informer to its namespaces and keeps the informer's
// label selector. A nil scope leaves it cluster-wide.
func TestScopedSecretByObjectLimitsNamespaces(t *testing.T) {
	scope, err := ParseSecretNamespaces("a,b", "ctrl")
	if err != nil {
		t.Fatal(err)
	}
	scoped := scopedSecretByObject(scope, testPasswordLabel)
	for _, ns := range []string{"a", "b", "ctrl"} {
		if _, ok := scoped.Namespaces[ns]; !ok {
			t.Errorf("namespace %q is not in the informer's namespaces", ns)
		}
	}
	if len(scoped.Namespaces) != 3 {
		t.Errorf("informer namespaces = %d, want 3", len(scoped.Namespaces))
	}
	if !scoped.Label.Matches(labels.Set{testPasswordLabel: "true"}) || scoped.Label.Matches(labels.Set{}) {
		t.Error("the scoped informer lost its label selector")
	}
	if got := scopedSecretByObject(nil, testPasswordLabel).Namespaces; got != nil {
		t.Errorf("a nil scope limited the informer to %v", got)
	}
}
