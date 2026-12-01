# holos-controller

A Kubernetes controller that manages Quay organizations and repositories and
Keycloak instances, groups, memberships, users and clients from custom
resources, with cross-namespace references authorized by ReferenceGrants.

| What | Name |
| --- | --- |
| Repository | [`holos-run/controller`](https://github.com/holos-run/controller) |
| Go module | `go.holos.run/controller` |
| Image | `ghcr.io/holos-run/holos-controller` |
| Binary | `holos-controller` (from `cmd/holos-controller`) |
| Releases | tags `vX.Y.Z`, images `ghcr.io/holos-run/holos-controller:vX.Y.Z` |

Releases up to v0.22.0 were tagged `holos-controller-vX.Y.Z`. From v0.23.0
the tag is plain `vX.Y.Z`; the image keeps its name. Every release image is
multi-arch (linux/amd64, linux/arm64) and carries a build-provenance
attestation, which you can check with:

```sh
gh attestation verify oci://ghcr.io/holos-run/holos-controller:vX.Y.Z --repo holos-run/controller
```

## API groups

| Group | Kinds |
| --- | --- |
| `quay.holos.run/v1alpha1` | `Organization`, `Repository` |
| `keycloak.holos.run/v1alpha1` | `Instance`, `Group`, `GroupMembership`, `User`, `Client` |
| `security.holos.run/v1alpha1` | `ReferenceGrant` |

`kubectl explain` describes every field; the API types are under `api/`. A
reference from a custom resource to one in another namespace is honored only
when a `ReferenceGrant` in the referent namespace allows it; without one the
referrer reports `Ready=False`.

The controller reads its Quay and Keycloak admin credentials from Secrets in
its own namespace, `holos-controller-quay-creds` and
`holos-controller-keycloak-creds` by default, which a resource may override with
`credentialsSecretRef`. It never creates them: whatever installs the controller
provides them.

## Keycloak realm requirements

A `Group` with `custodians` requires Keycloak fine-grained admin permissions
v2 (FGAP v2) on its realm. Groups without custodians need none of this.

**Why.** FGAP v2 is Keycloak's only way to grant scoped admin rights over
specific groups and users without giving a realm-wide admin role; the legacy
v1 fine-grained permissions are a different model the controller does not use.
The controller writes custodian delegation as Authorization Services policies
and permissions on the realm's `admin-permissions` client, which Keycloak
creates only when the realm has `adminPermissionsEnabled: true` (server feature
`ADMIN_FINE_GRAINED_AUTHZ_V2`, on by default in Keycloak 26). Without that
client the `Group` reports `Ready=False` with `the "admin-permissions" client
is not present; FGAP v2 must be enabled to configure custodians`, and nothing
is granted.

**What a custodian gets.** For each delegated group, the policy
`holos:custodians:<path>` and the permission `holos:membership:<path>`
(`manage-membership` on that group). Across all delegated groups, the policy
`holos:custodian-directory` and the permissions `holos:custodian-groups`
(`view` on every delegated group) and `holos:custodian-users` (`view` and
`manage-group-membership` on all users of the realm). `view` on users lets a
custodian read every user's full record. Custodians are never granted
`view-members` or `manage-members`, and a legacy `manage-members` grant is
removed.

**Enabling it** on an existing realm creates the `admin-permissions` client:

```sh
curl -X PUT "$KEYCLOAK/admin/realms/<realm>" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"adminPermissionsEnabled": true}'
```

**The controller's credential** needs the `realm-management` client role
`manage-realm` to write the `admin-permissions` client's policies and
permissions; Keycloak special-cases that client, so `manage-authorization`
is refused with 403. `manage-realm` amounts to realm admin of that realm (for
example, partial import checks only `manage-realm` and can import a user who
holds `realm-admin`), so treat the controller's credential as a realm
administrator of every realm where it manages custodians.

## Install

The CRDs and the manager are kustomize bases:

- `config/crd` holds the CRDs, generated from the Go types.
- `config/deploy` holds the manager Deployment, its ServiceAccount and RBAC,
  and the metrics Service, in the `holos-controller` namespace, which must
  exist first.

Pin the image by digest. With a cluster in your current context:

```sh
make install
make deploy IMG=ghcr.io/holos-run/holos-controller:vX.Y.Z@sha256:<digest>
```

`make deploy-manifests IMG=...` prints what `make deploy` applies.

### Limit Secret access to some namespaces

By default the generated ClusterRole lets the controller read and write
Secrets in every namespace. To limit that, start the manager with
`--secret-namespaces=<namespace>,<namespace>`. The controller's own namespace is
always included. The flag does three things:

- The Secret informer lists and watches only those namespaces.
- The controller refuses any other Secret operation before it calls the API
  server. A resource that points at a Secret in another namespace reports
  `Ready=False` (an `Organization` robot as `RobotReady=False`, a `User`
  password as `Ready=False`) with a message that names the flag.
- Nothing in the generated RBAC changes. You replace the cluster-wide Secret
  rule with a Role and RoleBinding in each listed namespace.

Remove the `secrets` rule from `holos-controller-manager-role`, for example with
a kustomize patch, and bind a Role like this one in each listed namespace:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: holos-controller-secrets
  namespace: <namespace>
rules:
  - apiGroups: [""]
    resources: [secrets]
    verbs: [get, list, watch, create, update, delete]
```

`list` and `watch` are needed in every listed namespace, because the Secret
informer starts with the manager. `get` alone is enough in a namespace that
holds only Secrets the controller reads, such as a `Repository` webhook URL.
`create` is needed where a `Client` delivers its secret, and `update` and
`delete` where an `Organization` robot is written. A `Secret` the controller
wrote in a namespace that you later remove from the list stays there.

## Develop

Go, docker with buildx, and make. `make help` lists the targets.

```sh
make build            # bin/holos-controller
make test             # every test, with kube-apiserver and etcd from setup-envtest
make generate manifests   # after changing an API type, a doc comment or a marker
make docker-build     # the image for this machine's platform, loaded locally
```

`go test ./...` without `make` runs everything except the envtest reconciler
tests, which skip when `KUBEBUILDER_ASSETS` is unset. CI runs them, and fails
when the generated CRDs or RBAC are not current.

## Release

A maintainer tags the release, then the dispatch-only **Release** workflow
publishes it. The tag goes on a commit you have reviewed, which must be the
head of `main` when the workflow is dispatched:

```sh
git fetch origin && git log -1 origin/main
git tag -s vX.Y.Z -m vX.Y.Z <sha>
git push origin vX.Y.Z
gh workflow run release.yaml --repo holos-run/controller --ref main -f version=vX.Y.Z
```

The workflow's logic is `cmd/release`. It refuses a version that is not
`vX.Y.Z`, a run from any ref but `main`, and a working tree with uncommitted or
untracked files. It fetches the tag and refuses it unless it is an annotated
tag named `vX.Y.Z` pointing at the dispatched commit, whose only signature
block is an OpenPGP signature, which `git verify-tag` checks against a
temporary keyring holding only the keys in `.github/release-signers`; the good
signature's primary-key fingerprint must be one of them. A bad signature, or
one by an expired or revoked key, is refused. It refuses a version whose image
is already published, builds and pushes the multi-arch image, and the workflow
then attests the image's digest. The workflow reads the repository and never
writes to it. See `.github/workflows/release.yaml`.

If `main` moved after you tagged, the dispatched commit is not the tagged one
and the release is refused; since a release tag cannot be moved, release the
next version on the new head instead.

### Release signers

To add a release signer, open a pull request adding the public key, exported
with `gpg --armor --export <fingerprint>`, as
`.github/release-signers/<long key ID>.asc`; the file holds one primary key
and is named for its last 16 hex digits. Only v4 keys, with 40-hex
fingerprints, are accepted.

A signer's key is exactly what its file in the tree says: the workflow fetches
no keys and consults no keyserver, so a revocation published elsewhere is not
seen. To retire a signer, delete its file in a pull request; to revoke a key,
replace its file with the export that carries the revocation.

### Repository protection

The allow-list, `cmd/release` and the workflow all come from the dispatched
commit on `main`, so protection of `main` is the real trust root: whoever can
change `main` can change who may sign a release.

The repository carries these rulesets, applied right after the change that
introduced signed tags merged:

- `main` takes changes only through pull requests, with the CI workflow's `Go`
  check passing; admins may bypass it only when merging a pull request,
  never by a direct push. No approving review is required: the
  repository has a single maintainer, who cannot approve their own pull
  request.
- Tags `v*` can be created only by maintainers (repository admins, by
  bypass). A second ruleset restricts updates and deletions of `v*` tags with
  no bypass for anyone, so a released version always names the commit it was
  built from.

Before a second person gets write access, `main` must also require an
approving review, with a `CODEOWNERS` file naming the maintainers for
`.github/release-signers/`, `.github/workflows/` and `cmd/release/` and code
owner review required.

Releases up to v0.23.1 had lightweight, unsigned tags pushed by the workflow;
from the next release every tag is signed.

## Contributing

Pull requests are welcome. Every commit must carry a Developer Certificate of
Origin sign-off, which `git commit -s` adds:

```
Signed-off-by: Your Name <you@example.com>
```

By signing off you certify the [DCO](https://developercertificate.org/) for
that commit. Run `make test` and `make check-generated` before opening a pull
request.

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
