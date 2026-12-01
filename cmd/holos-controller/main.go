// Command holos-controller is the Holos Controller: the in-cluster
// controller-runtime manager that reconciles the quay.holos.run API group's
// Organization and Repository custom resources against the in-cluster
// Quay registry, filling the data-plane gaps the upstream Quay operator leaves
// open.
//
// This binary uses the conventional kubebuilder wiring — the standard library
// flag package plus controller-runtime's zap log flags — because that is the
// idiom every controller-runtime manager, RBAC scaffold, and operator tutorial
// assumes, and it keeps the manager legible to the kubebuilder toolchain.
//
// The manager starts, serves health and Prometheus metrics endpoints, registers
// the scheme, and runs the Organization and Repository
// reconcilers.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"os"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	keycloakv1alpha1 "go.holos.run/controller/api/keycloak/v1alpha1"
	quayv1alpha1 "go.holos.run/controller/api/quay/v1alpha1"
	securityv1alpha1 "go.holos.run/controller/api/security/v1alpha1"
	substratev1alpha1 "go.holos.run/controller/api/substrate/v1alpha1"
	keycloakcontroller "go.holos.run/controller/internal/controller/keycloak"
	quaycontroller "go.holos.run/controller/internal/controller/quay"
	ctrlshared "go.holos.run/controller/internal/controller/shared"
	substratecontroller "go.holos.run/controller/internal/controller/substrate"
	"go.holos.run/controller/internal/substrate"
)

// RBAC the manager needs once the reconcilers land: full
// control over the quay.holos.run resources and their status, read-only access
// to security.holos.run ReferenceGrants (declarative cross-namespace policy the
// authorization helper lists — no reconciler, so get;list;watch only), read
// access to the credential and webhook-URL Secrets the specs reference, and
// leader-election + event-recording permissions. The markers live here so
// controller-gen emits config/deploy/holos-controller/rbac/role.yaml; the
// reconcilers added in later phases use exactly these verbs.
//
// Secrets: the reconcilers read only the specific credential, webhook-URL and
// password Secrets a CR names, via the manager's non-caching APIReader, so no
// Secret data is ever cached. The create verb is for the Client reconciler's
// generate-once delivery of a confidential client's secret into the Secret named
// by its spec.secretRef (create-if-absent only, owner-referenced for GC).
//
// The Organization reconciler adds update, delete, list and watch (its RBAC
// markers live in internal/controller/quay/organization_controller.go) for the
// spec.robot push credential, which it writes into a Secret in another
// namespace:
//
//   - update rewrites that Secret when the robot is made again or its token is
//     regenerated in Quay;
//   - delete removes it when the ReferenceGrant is withdrawn, spec.robot or its
//     secretRef changes, or the Organization is deleted (owner references
//     cannot cross namespaces, so garbage collection cannot do it);
//   - list and watch back a metadata-only Secret watch, so a deleted or edited
//     robot Secret is re-checked promptly. The manager's cache restricts that
//     informer to Secrets labeled quay.holos.run/robot-secret=true (the
//     selector is sent to the API server, so other Secrets are not listed or
//     watched by the cache) and strips each cached object to its identity,
//     labels and the robot-owner annotation, dropping managedFields and
//     last-applied-configuration (which can carry Secret data). The RBAC
//     verbs themselves cannot carry a label selector, so the role would allow
//     an unrestricted list; the controller does not make one.
//
// The User reconciler relies on the same list and watch verbs for a second
// metadata-only Secret watch, on its own cache, restricted to Secrets labeled
// keycloak.holos.run/user-password=true and stripped the same way, so a rotated
// password Secret is applied promptly. Its marker is in
// internal/controller/keycloak/user_controller.go.
//
// These verbs are cluster-wide because the target namespace is whatever a
// ReferenceGrant allows; RBAC cannot narrow them to the Secrets the controller
// wrote. The real gates are in the reconciler: a write needs a
// security.holos.run ReferenceGrant in the target namespace whose to entry
// names that Secret, and an update or delete needs the Secret's
// quay.holos.run/robot-owner annotation to name the Organization by
// namespace, name and UID. The controller already held cluster-wide get on
// Secrets, so list adds enumeration, not access to data it could not read.
//
// By default these Secret verbs are cluster-wide. --secret-namespaces limits the
// controller to Secrets in the namespaces it names, and an operator then
// replaces the generated cluster-wide Secret rule with a Role in each of them.
//
// +kubebuilder:rbac:groups=quay.holos.run,resources=organizations;repositories,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=quay.holos.run,resources=organizations/status;repositories/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=quay.holos.run,resources=organizations/finalizers;repositories/finalizers,verbs=update
// +kubebuilder:rbac:groups=keycloak.holos.run,resources=instances;groups;groupmemberships;groupattributes;users;clients,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=keycloak.holos.run,resources=instances/status;groups/status;groupmemberships/status;groupattributes/status;users/status;clients/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=keycloak.holos.run,resources=instances/finalizers;groups/finalizers;groupmemberships/finalizers;groupattributes/finalizers;users/finalizers;clients/finalizers,verbs=update
// +kubebuilder:rbac:groups=security.holos.run,resources=referencegrants,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;create
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=authentication.k8s.io,resources=tokenreviews,verbs=create
// +kubebuilder:rbac:groups=authorization.k8s.io,resources=subjectaccessreviews,verbs=create

// version is the build version stamped into the binary at link time with
// -ldflags "-X main.version=<v>". The Makefile sets it from `git describe`,
// following the leading-v vMAJOR.MINOR.PATCH tag convention (e.g. v0.2.0); it
// defaults to "dev" for an un-stamped `go build`. It is logged once at manager
// startup so an operator can correlate a running controller with the source
// revision it was built from.
var version = "dev"

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	// Register the Kubernetes core types and the quay.holos.run,
	// keycloak.holos.run, and security.holos.run API groups so the manager's
	// client and cache can serve all of them. The keycloak.holos.run group is
	// registered-but-unreconciled in this phase — its reconcilers land
	// in later phases — so the CRDs install and the binary
	// compiles with the group in the scheme. The security group's ReferenceGrant
	// has no reconciler — it is declarative policy the authorization helper reads —
	// but it must be in the scheme for the client to list it.
	utilruntimeMust(clientgoscheme.AddToScheme(scheme))
	utilruntimeMust(quayv1alpha1.AddToScheme(scheme))
	utilruntimeMust(keycloakv1alpha1.AddToScheme(scheme))
	utilruntimeMust(securityv1alpha1.AddToScheme(scheme))
	utilruntimeMust(substratev1alpha1.AddToScheme(scheme))
}

func main() {
	var metricsAddr string
	var probeAddr string
	var enableLeaderElection bool
	var secureMetrics bool

	// Conventional kubebuilder flags. The metrics endpoint defaults to :8080
	// (Prometheus scrape) and the health/readiness probe endpoint to :8081.
	flag.StringVar(&metricsAddr, "metrics-bind-address", ":8080",
		"The address the Prometheus metrics endpoint binds to. Set to 0 to disable.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081",
		"The address the health and readiness probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. Ensures only one active manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", false,
		"If set, serve the metrics endpoint over HTTPS with authn/authz.")

	// The substrate.holos.run Atespace reconciler is off unless
	// --atespace-namespace names the one namespace it serves, which is also
	// where the ServiceAccount whose tokens it calls Substrate's API with
	// lives. Off, the manager neither watches the kind nor needs its CRD.
	var atespaceNamespace, substrateAddress, substrateAudience, substrateCAFile, substrateServiceAccount string
	flag.StringVar(&atespaceNamespace, "atespace-namespace", "",
		"The one namespace whose substrate.holos.run Atespaces are reconciled. Empty turns the Atespace reconciler off.")
	flag.StringVar(&substrateAddress, "substrate-api-address", "api.ate-system.svc:443",
		"The host:port of Agent Substrate's API.")
	flag.StringVar(&substrateAudience, "substrate-api-audience", "api.ate-system.svc",
		"The audience of the ServiceAccount tokens Substrate's API accepts.")
	flag.StringVar(&substrateCAFile, "substrate-ca-file", "/var/run/ate/api/ca.pem",
		"A PEM bundle of the CAs that sign the certificate of Substrate's API. Read on every connection.")
	flag.StringVar(&substrateServiceAccount, "substrate-service-account", "ate-client",
		"The ServiceAccount in --atespace-namespace whose tokens, by TokenRequest, the controller calls Substrate's API with.")

	// --secret-namespaces limits the namespaces in which the controller reads
	// and writes Secrets. Unset, it uses Secrets in every namespace.
	var secretNamespaces string
	flag.StringVar(&secretNamespaces, "secret-namespaces", "",
		"A comma-separated list of the namespaces in which the controller reads and writes Secrets, "+
			"and in which its Secret watch runs. The controller's own namespace is always included. "+
			"Empty uses Secrets in every namespace. Grant the Secret access with a Role in each namespace.")

	// zap.Options{Development: false} selects the production encoder, which is
	// JSON. Binding the options to the flag set makes JSON the default
	// encoding while still allowing operators to override via --zap-* flags;
	// the JSON output is suitable for Datadog/LGTM ingestion (AC #5).
	opts := zap.Options{
		Development: false,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	secretScope, err := ctrlshared.ParseSecretNamespaces(secretNamespaces, ctrlshared.ControllerNamespace())
	if err != nil {
		setupLog.Error(err, "invalid --secret-namespaces")
		os.Exit(1)
	}

	metricsOptions := metricsserver.Options{
		BindAddress: metricsAddr,
	}
	if secureMetrics {
		// Serve metrics over HTTPS and gate scrapes behind Kubernetes
		// authentication and authorization (TokenReview + SubjectAccessReview),
		// so the documented "authn/authz" actually holds. This requires the
		// metrics-reader RBAC granted in config/deploy/holos-controller/rbac.
		metricsOptions.SecureServing = true
		metricsOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
		metricsOptions.TLSOpts = []func(*tls.Config){}
	}

	// Secrets are never read from the cache (reconcilers read them through
	// the APIReader); the only Secret informer in this cache is the
	// Organization controller's robot-Secret watch, restricted and stripped
	// here. The User controller's password-Secret watch has a cache of its
	// own, because one cache takes one label selector per type. The
	// Atespace informer, when the reconciler is on, holds the served
	// namespace's alone, so an Atespace anywhere else is never reconciled.
	// With --secret-namespaces both Secret informers, this one and the User
	// controller's, list and watch only those namespaces, so namespaced Roles
	// are enough RBAC for them.
	secretCache := quaycontroller.RobotSecretCacheByObject()
	secretCache.Namespaces = secretScope.CacheNamespaces()
	byObject := map[client.Object]cache.ByObject{
		&corev1.Secret{}: secretCache,
	}
	if atespaceNamespace != "" {
		byObject[&substratev1alpha1.Atespace{}] = substratecontroller.CacheByObject(atespaceNamespace)
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Cache:                  cache.Options{ByObject: byObject},
		Metrics:                metricsOptions,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "holos-controller.holos.run",
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	// With --secret-namespaces, the reconcilers get a client and reader that
	// refuse Secret operations outside those namespaces before any API call,
	// so a reference to another namespace reports an error that names the flag
	// rather than an RBAC denial. Unset, they are the manager's own.
	k8sClient := ctrlshared.NewSecretScopedClient(mgr.GetClient(), secretScope)
	apiReader := ctrlshared.NewSecretScopedReader(mgr.GetAPIReader(), secretScope)
	if secretScope != nil {
		setupLog.Info("limiting Secret access to namespaces", "namespaces", secretScope.Namespaces())
	}

	// Register the Organization reconciler. It resolves the Quay
	// superuser credential from the controller's own namespace — read from
	// POD_NAMESPACE (the downward API, set by the deployment) and
	// otherwise defaulting to holos-controller — so leaving Namespace empty lets
	// SetupWithManager pick the env up. The Repository reconciler is wired
	// below.
	if err := (&quaycontroller.OrganizationReconciler{
		Client:    k8sClient,
		APIReader: apiReader,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Organization")
		os.Exit(1)
	}

	// Register the Repository reconciler. Like the Organization
	// reconciler it resolves the Quay credential from the controller's own
	// namespace (POD_NAMESPACE / holos-controller default), so leaving Namespace
	// empty lets SetupWithManager pick the env up. It additionally resolves the
	// repo_push webhook URL from a Secret in each Repository's own namespace.
	if err := (&quaycontroller.RepositoryReconciler{
		Client:    k8sClient,
		APIReader: apiReader,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Repository")
		os.Exit(1)
	}

	// Register the keycloak.holos.run Instance and Group
	// reconcilers. Like the quay reconcilers they resolve the Keycloak
	// admin credential from the controller's own namespace (POD_NAMESPACE /
	// holos-controller default), so leaving Namespace empty lets SetupWithManager
	// pick the env up. The User and Client reconcilers are wired
	// below.
	if err := (&keycloakcontroller.InstanceReconciler{
		Client:    k8sClient,
		APIReader: apiReader,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Instance")
		os.Exit(1)
	}

	if err := (&keycloakcontroller.GroupReconciler{
		Client:    k8sClient,
		APIReader: apiReader,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Group")
		os.Exit(1)
	}

	if err := (&keycloakcontroller.MembershipReconciler{
		Client:    k8sClient,
		APIReader: apiReader,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "GroupMembership")
		os.Exit(1)
	}

	// Register the GroupAttribute reconciler. It adds one value to one
	// attribute key of a Group's Keycloak group, and runs one worker so two
	// GroupAttributes on the same group never drop each other's value.
	if err := (&keycloakcontroller.GroupAttributeReconciler{
		Client: mgr.GetClient(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "GroupAttribute")
		os.Exit(1)
	}

	// Register the User reconciler. It pre-provisions a user by
	// email and configures the IdP federated-identity link for first-login
	// auto-link, resolving the Keycloak admin credential from the controller's own
	// namespace like the reconcilers above.
	if err := (&keycloakcontroller.UserReconciler{
		Client:      k8sClient,
		APIReader:   apiReader,
		SecretScope: secretScope,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "User")
		os.Exit(1)
	}

	// Register the Client reconciler. It manages the URL-named
	// OIDC client, its client roles, and the client-role→groups-claim mapper, and
	// for a confidential client delivers the generated secret (generate-once) to a
	// Secret in the resource's namespace — the controller's first Secret-creating
	// reconciler, hence the additional secrets create RBAC verb above.
	if err := (&keycloakcontroller.ClientReconciler{
		Client:    k8sClient,
		APIReader: apiReader,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Client")
		os.Exit(1)
	}

	// Register the Atespace reconciler where it is turned on. It calls
	// Substrate's API as the ServiceAccount named by
	// --substrate-service-account, a bootstrap global owner of Substrate, with
	// a short-lived token from the TokenRequest API. The manager's own
	// ServiceAccount needs create on serviceaccounts/token for that one
	// ServiceAccount, which the deployment grants with a Role in the served
	// namespace; no generated RBAC grants it.
	if atespaceNamespace != "" {
		tokens := &substratecontroller.ServiceAccountTokenSource{
			Client:    mgr.GetClient(),
			Namespace: atespaceNamespace,
			Name:      substrateServiceAccount,
			Audience:  substrateAudience,
		}
		cfg := substrate.Config{Address: substrateAddress, CAFile: substrateCAFile}
		if err := (&substratecontroller.AtespaceReconciler{
			Client:    mgr.GetClient(),
			APIReader: mgr.GetAPIReader(),
			Namespace: atespaceNamespace,
			Tokens:    tokens,
			Connect: func(context.Context) (substratecontroller.Control, error) {
				return substrate.Dial(cfg, tokens)
			},
		}).SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create controller", "controller", "Atespace")
			os.Exit(1)
		}
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting manager", "version", version)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}

// utilruntimeMust panics if err is non-nil. It mirrors
// k8s.io/apimachinery/pkg/util/runtime.Must for the small set of scheme
// registrations in init, keeping the import surface of this package minimal.
func utilruntimeMust(err error) {
	if err != nil {
		panic(err)
	}
}
