---
title: holos-controller
linkTitle: Controller
description: A Kubernetes controller that manages Keycloak, Quay and Agent Substrate from custom resources.
docsite: true
---

holos-controller is a Kubernetes controller. It manages the groups, users and
clients of a Keycloak realm, Quay organizations and repositories, and Agent
Substrate atespaces, from custom resources.

A reference from a resource to one in another namespace needs a
`ReferenceGrant` in the referent namespace. Without one the resource reports
`Ready=False`.

These pages are the docs of its latest release. The source is
[holos-run/controller](https://github.com/holos-run/controller) on GitHub.

| What | Name |
| --- | --- |
| Image | `ghcr.io/holos-run/holos-controller` |
| Releases | tags `vX.Y.Z`, images `ghcr.io/holos-run/holos-controller:vX.Y.Z` |
| Manifests | [`config/crd`](../config/crd) and [`config/deploy`](../config/deploy), kustomize bases |

Every release image is multi-arch, for linux/amd64 and linux/arm64, and
carries a build provenance attestation. Check it with:

```sh
gh attestation verify oci://ghcr.io/holos-run/holos-controller:vX.Y.Z --repo holos-run/controller
```

## Custom resources

The [reference](api/_index.md) lists every field of each kind.
`kubectl explain` prints the same text.

| Kind | Group | What it manages |
| --- | --- | --- |
| [Instance](api/v1alpha1/instances.md) | `keycloak.holos.run` | How to reach one Keycloak server and realm. The other `keycloak.holos.run` kinds refer to it. |
| [Group](api/v1alpha1/groups.md) | `keycloak.holos.run` | A Keycloak group, its client roles and its custodians. |
| [GroupMembership](api/v1alpha1/groupmemberships.md) | `keycloak.holos.run` | The users and service accounts in one group. |
| [GroupAttribute](api/v1alpha1/groupattributes.md) | `keycloak.holos.run` | One value in one attribute of a group, shared with other resources. |
| [User](api/v1alpha1/users.md) | `keycloak.holos.run` | A Keycloak user. |
| [Client](api/v1alpha1/clients.md) | `keycloak.holos.run` | A Keycloak OIDC or SAML client, its roles, mappers and secret. |
| [Organization](api/v1alpha1/organizations.md) | `quay.holos.run` | A Quay organization and its robot accounts. |
| [Repository](api/v1alpha1/repositories.md) | `quay.holos.run` | A Quay repository. |
| [ReferenceGrant](api/v1alpha1/referencegrants.md) | `security.holos.run` | Which namespaces may refer to resources in this one. |
| [Atespace](api/v1alpha1/atespaces.md) | `substrate.holos.run` | An atespace in Agent Substrate and its access policy. |

## Credentials

The controller reads its Quay and Keycloak admin credentials from Secrets in
its own namespace. The defaults are `holos-controller-quay-creds` and
`holos-controller-keycloak-creds`. A resource can name another Secret with
`credentialsSecretRef`. The controller never creates these Secrets. Whatever
installs the controller provides them.

A `Group` with `custodians` needs Keycloak fine-grained admin permissions v2
on its realm, and the controller's credential needs the `realm-management`
role `manage-realm`. The [README](https://github.com/holos-run/controller#keycloak-realm-requirements)
says why, and how to turn it on.

## Install

The CRDs and the manager are kustomize bases. `config/crd` holds the CRDs.
`config/deploy` holds the manager Deployment, its ServiceAccount and RBAC,
and the metrics Service, in the `holos-controller` namespace. Create the
namespace first.

Pin the image by digest. With a cluster in your current context, from a
checkout of the release tag:

```sh
make install
make deploy IMG=ghcr.io/holos-run/holos-controller:vX.Y.Z@sha256:<digest>
```

`make deploy-manifests IMG=...` prints what `make deploy` applies.

## How the Holos distro installs it

The Holos distro runs holos-controller as its
[platform controller](https://holos.run/docs/distro/glossary/). The
[`holos-controller` component](https://github.com/holos-run/distro/tree/main/holos/components/holos-controller)
vendors the CRDs and the deploy base of each release it pins, unmodified,
and sets the image by digest. Kustomize patches in the component rename the
namespace and the objects to the distro's brand. Argo CD syncs the result
and never prunes the CRDs, since deleting a CRD deletes every resource of
its kind.

In the distro, the keycloak-realm component writes the Keycloak credential
and the quay component writes the Quay credential. Their Secrets have names of
their own, so the distro's resources name them with `credentialsSecretRef`. The
[distro README](https://github.com/holos-run/distro/blob/main/holos/README.md#the-realm)
says more.
