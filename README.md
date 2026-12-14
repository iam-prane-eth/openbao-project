# Openbao Project

Openbao-project is an automation service built on top of Metacontroller + Knative Service, designed to automatically provision:

- OpenBao namespaces
- Per-user KV secret engines and mount paths
- Per-user transit encryption keys
- Policies granting access to KV paths and/or transit operations
- OIDC mount and OIDC role per membership
- Per-namespace Grafana dashboards for kv and transit
- Folder roles and membership rolebindings in `TCLGrafanaRBAC`
- Consolidated Prometheus recording rules per namespace (`vaultx-{ns}`) for KV billing metrics
- Status reporting back to the Custom Resource

# Prerequisites

- Metacontroller installed in your cluster.
- A running Openbao instance accessible from your Kubernetes cluster.
- The [openbaonamespace](./manifests/crds/v1alpha1.yaml) Custom Resource Definition (CRD) installed (this is typically provided by a separate CRD manifest, not included in install.yaml).
- [tclgrafana-dashboard](https://gitlab.vks-gitlab-puneinit.example.com/ipc3/utility-functions/-/tree/master/grafana-dashboard?ref_type=heads#installation) framework running(where openbao server is running)
- [grafanarbac](https://gitlab.vks-gitlab-puneinit.example.com/ipc3/utility-functions/-/tree/master/grafanarbac?ref_type=heads#installation) framework-running(where openbao server is running)

## Installation

The [install.yaml](./manifests/install.yaml) file deploys the openbao-project controller as a Knative Service, a Metacontroller DecoratorController for OpenBaoNamespace resources, and a PingSource that bulk-rotates catalyst/TCX tokens every 7 days.

Verify Metacontroller is installed and the OpenBaoNamespace CRD is available in your cluster.

```bash
kubectl apply -f manifests/crds/v1alpha1.yaml
```

To deploy openbao-project,  apply the `install.yaml` manifest to your Kubernetes cluster:

```bash
kubectl apply -f manifests/install.yaml
```

## Configuration

All settings live in a single Secret `openbao-project-secret`, volume-mounted at `/var/run/secrets/openbao`. Nothing is injected via `secretKeyRef` / `envFrom.secretRef`, which avoids the “secrets in environment variables” finding. 

Secret keys (must match your cluster Secret — camelCase):

- `openbaoURL`: ingress of openbao url in https(http will fail the request)
- `logLevel`: loglevel (info,debug)
- `token`: root token of openbao server
- `ingressVIP`: ingress vip of cluster when openbao instance is deployed in order to access UI 
- `openbaoService`: OpenBao Service name (Grafana dashboards + VirtualService route destination)
- `openbaoServiceNamespace`: namespace of that Service in the destination cluster (required)
- `istioVersion`: Istio version for `IstioPaaS.spec.istioVersion` (required for per-tenant Istio routing)
- `destClusterName`: destination cluster name (used in VirtualService naming and kubeconfig secret)
- `destClusterNamespace`: namespace where destination kubeconfig secret lives

The Knative Service also requires `OTEL_COLLECTOR_ENDPOINT` (OTLP/gRPC host:port, no scheme) for automation error metrics — see [Reconciliation metrics](#reconciliation-metrics-otel).

## Usage

To manage a Openbao project, you create a OpenBaoNamespace Custom Resource in your Kubernetes cluster. The controller will then reconcile this resource.

Below is an example OpenBaoNamespace CR.

```yaml
apiVersion: paas.example.com/v1alpha1
kind: OpenBaoNamespace
metadata:
  name: shashank
  namespace: default
spec:
  externalIP: 10.10.10.10
  publicIP: 49.49.49.49
  memberships:
  - name: praneeth.pottimuthi@example.com
    type: user
    engines:
    - type: kv
      paths:
      - name: praneeth_user
        verbs:
        - READ
        - LIST
        - UPDATE
        - DELETE
        - CREATE
    - type: transit
      keys:
      - name: my-key
        keyConfig:
          keyType: aes256-gcm96
          derived: false
          convergentEncryption: false
          exportable: false
          deletionAllowed: true
          autoRotationPeriod: "24h"
          minEncryptionVersion: 0
          minDecryptionVersion: 1
```

Each membership may declare one or more engines:

- `kv` — use `paths` for secret mount paths; `verbs` control the generated policy (defaults to full CRUD+list when omitted). The CR is the source of truth for KV mounts. Do not use `keys` on a kv engine.
- `transit` — optional for mount enablement (transit is always mounted by default). Use `keys` only when you want CR-managed key onboarding; otherwise create keys via catalyst/API. Do not use `paths` on a transit engine. `keyConfig` fields:
  - At creation only (immutable): `keyType`, `derived`, `convergentEncryption`
  - Reconciled on existing keys (portal/CR): `exportable`, `deletionAllowed` (default false; Catalyst sends `true` when delete is intended), `autoRotationPeriod`, `minEncryptionVersion`, `minDecryptionVersion`

  Membership and `catalyst-policy` share the same transit ACL (`generateDefaultTransitPolicy`): hard-delete on `transit/keys/*`, update on `transit/keys/+/config`, crypto ops, and global export (`transit/export/+/*`, `transit/export/+/*/*`). Prefer managing keys via OpenBao APIs (not CR onboarding) so reconcile does not recreate keys that were deleted/updated outside the CR. Mid-path key ops use `+` (single segment); `*` is only valid as the last character of a policy path.

  Transit keys still listed in the CR are tracked in `transit-metadata` / `tcx-provisioned` (`<keyName>CreatedTime`). On each reconcile the controller creates missing keys, backfills ledger entries, and applies tunable `keyConfig`. After memberships reconcile, ledger keys removed from the CR are deleted only if OpenBao `deletion_allowed` is true; otherwise the controller logs an error and skips (no Failed status). API-created keys never listed in the CR are left untouched by CR cleanup.

  **Transit `keyConfig` notes**

  - Changing immutable `keyConfig` fields (`keyType`, `derived`, `convergentEncryption`) on an existing key is blocked by Gatekeeper on CR UPDATE.
  - Tunable `keyConfig` changes (`exportable`, `deletionAllowed`, `autoRotationPeriod`, min versions) are applied by the controller on every reconcile for keys still listed in the CR.
  - `exportable` on a CR key is one-way (Gatekeeper); policy export is global for all membership/catalyst tokens regardless of per-key `exportable`.

### Catalyst token

For the Catalyst portal (Vaultx backend) to manage a tenant namespace — separate from end-user OIDC memberships. On every successful onboard reconcile the controller ensures:

1. OpenBao policy `catalyst-policy` in the tenant namespace — full KV CRUD+list on all CR KV mounts (not `transit-metadata`), the same transit ACL as memberships (hard-delete, key config, global export), plus token-management paths for VaultX provisioning (`auth/token/create(-orphan)` with sudo, accessor lookup/renew/revoke, list accessors with sudo, `sys/policies/acl` list). Customer memberships do not get token-management paths.
2. Orphan token created via vaultx-api (`POST /vaultx/{opns}/tokens` with root Bearer, policy `catalyst-policy`, expiry `720h`, display name `catalyst-policy-<opns>`). Token create is skipped when the source Secret already holds a token (no rotate-every-reconcile). If create returns 409 (token still live in OpenBao/CM but source Secret data is missing/empty), the controller logs that case and rotates the name to refill source+dest Secrets (CM healed by vaultx-api). 
3. Dual-write of the catalyst token Secret (interim so existing source/minit catalyst keeps working while vaultx-api uses destination):
   - data key: `token-<opns>` → token value
   - Source (minit): `tcx-vaultx-catalyst-token-<opns>` in the OpenBaoNamespace CR namespace; `ownerReferences` → the CR (GC on delete). Legacy name kept for current catalyst.
   - Destination: `vaultx-tcx-token-<opns>` in `vaultx-<opns>` (IstioPaaS / vaultx-api); no ownerRef; namespace ensured if missing; mirrored from source when dest is missing or the token differs. Deleted explicitly on finalize (no OpenBao revoke). Later catalyst will switch to this dest Secret from CRD status.
4. Status fields: `customAPIsURL`, `tenantNamespace` (`vaultx-<opns>`), `catalystTokenSecretName` (`vaultx-tcx-token-<opns>` on dest), `tokenMetadataConfigMapName` (`vaultx-<opns>-tokens`).
5. Transit + `transit-metadata` are enabled by default on every OPNS (even with no `type: transit` in the CR) so catalyst/VaultX can create keys via API. Declaring `type: transit` remains optional for membership transit ACL / CR-managed keys.

On CR finalize the controller deletes the destination Secret only and leaves the source Secret for Kubernetes GC via ownerReference (no token revoke).

**Periodic bulk rotate (PingSource)**

`install.yaml` includes PingSource `openbao-project-tcx-rotate` in `serverless`:

| Field | Value |
|-------|--------|
| Schedule | `0 0 * * 0` (every 7 days, Sunday 00:00 UTC) |
| Sink | `POST http://openbao-project.serverless.svc.cluster.local/sync?rotate-tcx-token=true` |

The controller lists all `OpenBaoNamespace` CRs, and for each calls vaultx-api rotate on `catalyst-policy-<opns>` then upserts source + dest Secrets. Per-OPNS failures are retried up to 3 times with exponential backoff, then logged; other OPNS continue. Response is always HTTP 200 with `{rotated, failed, errors}` so PingSource does not retry the whole list. Cadence is every 7 days (token period is `720h` / 30 days).

**Secret / token heal behavior**

- Source Secret `token-<opns>` is trusted as-is. Reconcile does not call OpenBao/vaultx-api lookup to verify that value is still live or correct. A wrong, stale, or manually edited non-empty value is mirrored to destination and create/rotate is skipped.
- Empty / missing source data (or deleted source Secret) → create via vaultx-api; on 409 (name still live) → rotate and refill both Secrets (CM updated by vaultx-api).
- Wrong non-empty source data is not auto-healed. Ops must either:
  1. Clear/delete the source `token-<opns>` value (or the Secret), then re-reconcile the OPNS so create→409→rotate refills source+dest; or
  2. Manually `POST /vaultx/{opns}/tokens/catalyst-policy-<opns>/rotate` (root Bearer), then patch both source and dest Secrets with the returned `token` (reconcile alone will not pick up a rotate done outside the controller while source still has a non-empty wrong value).

### VaultX preset policies (token bind targets)

On every successful onboard reconcile the controller upserts(PutPolicy) four fixed policy names in the tenant OpenBao namespace. These are not OIDC membership policies: they are not deleted by the per-reconcile `*-policy` cleanup. Deleting them every reconcile would break tokens already bound via VaultX; PutPolicy alone refreshes the HCL when CR KV mounts change.

| Policy | Purpose |
|--------|---------|
| `vaultx-secrets-read` | List + read on every CR KV mount (today typically one Catalyst path) |
| `vaultx-secrets-admin` | Full KV CRUDL on those mounts, including soft-delete / undelete / destroy |
| `vaultx-keys-read` | Use existing transit keys (encrypt/decrypt/sign/…) + read/list key metadata; no create/rotate/config/export/hard-delete |
| `vaultx-keys-admin` | Full transit key ops on the default `transit/` engine (create/read/update/delete/list, config, soft-delete, rotate/trim, encrypt/decrypt/…, export) |

KV presets use the same mount set as catalyst-policy (`desiredKVEngines`, excluding `transit-metadata`). If no KV mounts are in the CR yet, the secrets policies are comment-only (implicit deny) until a path is added.

Example with a single KV mount `prod` (HCL shape; capabilities match `generatePolicyRule`):

**`vaultx-secrets-read`**

```hcl
path "prod/metadata" {
  capabilities = ["list"]
}
path "prod/data/*" {
  capabilities = ["read"]
}
path "prod/metadata/*" {
  capabilities = ["list","read"]
}
```

**`vaultx-secrets-admin`**

```hcl
path "prod/metadata" {
  capabilities = ["list"]
}
path "prod/data/*" {
  capabilities = ["create","read","update","delete"]
}
path "prod/metadata/*" {
  capabilities = ["list","read","delete"]
}
path "prod/delete/*" {
  capabilities = ["update"]
}
path "prod/undelete/*" {
  capabilities = ["update"]
}
path "prod/destroy/*" {
  capabilities = ["update"]
}
```

**`vaultx-keys-read`** (use existing keys only)

```hcl
path "transit/keys/*" {
  capabilities = ["read", "list"]
}
path "transit/encrypt/*" {
  capabilities = ["update"]
}
path "transit/decrypt/*" {
  capabilities = ["update"]
}
path "transit/rewrap/*" {
  capabilities = ["update"]
}
path "transit/sign/*" {
  capabilities = ["update"]
}
path "transit/hmac/*" {
  capabilities = ["update"]
}
path "transit/verify/*" {
  capabilities = ["update"]
}
path "transit/datakey/wrapped/*" {
  capabilities = ["update"]
}
```

**`vaultx-keys-admin`** (same shared transit ACL as memberships / catalyst; no per-key path in the CR)

```hcl
path "transit/keys/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "transit/keys/+/config" {
  capabilities = ["update"]
}
path "transit/keys/+/soft-delete" {
  capabilities = ["delete"]
}
path "transit/keys/+/soft-delete-restore" {
  capabilities = ["update"]
}
path "transit/keys/+/rotate" {
  capabilities = ["update"]
}
path "transit/keys/+/trim" {
  capabilities = ["update"]
}
path "transit/encrypt/*" {
  capabilities = ["update"]
}
path "transit/decrypt/*" {
  capabilities = ["update"]
}
path "transit/rewrap/*" {
  capabilities = ["update"]
}
path "transit/datakey/plaintext/*" {
  capabilities = ["update"]
}
path "transit/datakey/wrapped/*" {
  capabilities = ["update"]
}
path "transit/sign/*" {
  capabilities = ["update"]
}
path "transit/hmac/*" {
  capabilities = ["update"]
}
path "transit/verify/*" {
  capabilities = ["update"]
}
path "transit/export/+/*" {
  capabilities = ["read"]
}
path "transit/export/+/*/*" {
  capabilities = ["read"]
}
```

### Transit key types and categories

Each transit key has a `type` in OpenBao (for example `aes256-gcm96`, `rsa-2048`, `ed25519`). The audit receiver and dashboards use a `key_type` category derived from that type:

| OpenBao key `type`                                                                          | Category     |
| ------------------------------------------------------------------------------------------- | ------------ |
| `aes256-gcm96`, `aes128-gcm96`, `chacha20-poly1305`                                         | `symmetric`  |
| `rsa-2048`, `rsa-3072`, `rsa-4096`, `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `ed25519` | `asymmetric` |

### Grafana Dashboards

The controller always creates both per-namespace Grafana dashboards (KV Secret Manager + KMS) for every onboarded OpenBaoNamespace — including when `memberships` is empty (dashboards exist with empty/zero panels until engines are added). Dashboards are created in the source cluster (where the OpenBao server runs) as ConfigMaps in the `tcl-monitoring` namespace, picked up automatically by the `tclgrafana-dashboard` framework.

Both dashboards land in the same Grafana folder (`Vaultx-<name>`) and are covered by the same folder-level RBAC role (`vaultx-<name>-role`) — no additional access configuration is needed when a second engine type is added to an existing namespace.

| Dashboard     | Grafana title                    | Grafana folder  | ConfigMap name                           |
| ------------- | -------------------------------- | --------------- | ---------------------------------------- |
| KV            | `Vaultx Secret Manager - <name>` | `Vaultx-<name>` | `vaultx-<name>-secret-manager-dashboard` |
| Transit (KMS) | `Vaultx KMS - <name>`            | `Vaultx-<name>` | `vaultx-<name>-kms-dashboard`            |

### Prometheus rules

One `PrometheusRule` CR per OpenBao namespace (`vaultx-<ns>`), four rule groups:

- `vaultx.billing.apihits.{ns}.snapshot` (10s) — `vaultx:billing_apihits:{ns}_{path}:current` from native `vault_route_*` counters
- `vaultx.billing.apihits.{ns}.delta` (10s) — `vaultx:billing_apihits:{ns}_{path}:delta10s` (10s deltas from `:current`)
- `vaultx.billing.activesecrets.{ns}` (5m) — `vaultx:secretmanager_active_secrets:{ns}:sum1h`
- `vaultx.billing.apihits.{ns}` (5m) — `vaultx:secretmanager_api_hits:{ns}_{path}:delta1h` (`sum_over_time` of `:delta10s`) and `vaultx:kms_api_hits:{ns}:delta1h` (hourly delta from `openbao_transit_responses_total`, aggregated by `operation`, `key`, `key_type`)

Sample Prometheusrule CR (abbreviated):

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: vaultx-aistudiodev
  namespace: tcl-monitoring
spec:
  groups:
  - name: vaultx.billing.apihits.aistudiodev.snapshot
    interval: 10s
    rules:
    - record: vaultx:billing_apihits:aistudiodev_path1:current
      expr: |
        sum({__name__=~"vault_route_(read|create|update|delete)_aistudiodev_path1__count"})
  - name: vaultx.billing.apihits.aistudiodev.delta
    interval: 10s
    rules:
    - record: vaultx:billing_apihits:aistudiodev_path1:delta10s
      expr: |
        sum(
          ((vaultx:billing_apihits:aistudiodev_path1:current - vaultx:billing_apihits:aistudiodev_path1:current offset 10s) > 0)
          or (vaultx:billing_apihits:aistudiodev_path1:current < vaultx:billing_apihits:aistudiodev_path1:current offset 10s)
          or (vaultx:billing_apihits:aistudiodev_path1:current unless vaultx:billing_apihits:aistudiodev_path1:current offset 10s)
        )
  - name: vaultx.billing.activesecrets.aistudiodev
    interval: 5m
    rules:
    - record: vaultx:secretmanager_active_secrets:aistudiodev:sum1h
      expr: |
        sum by (exported_namespace) (
          max by (exported_namespace, mount_point) (
            max_over_time(vault_secret_kv_count{exported_namespace="aistudiodev"}[1h])
          )
        )
  - name: vaultx.billing.apihits.aistudiodev
    interval: 5m
    rules:
    - record: vaultx:secretmanager_api_hits:aistudiodev_path1:delta1h
      expr: |
        sum_over_time(vaultx:billing_apihits:aistudiodev_path1:delta10s[1h])
    - record: vaultx:kms_api_hits:aistudiodev:delta1h
      expr: |
        sum(
          (
            (
              max_over_time(
                openbao_transit_responses_total{exported_namespace="aistudiodev",operation!~"keys|rotate"}[1h]
              )
              -
              min_over_time(
                openbao_transit_responses_total{exported_namespace="aistudiodev",operation!~"keys|rotate"}[1h]
              )
            )
            +
            (
              min_over_time(
                openbao_transit_responses_total{exported_namespace="aistudiodev",operation!~"keys|rotate"}[1h]
              )
              unless on (exported_namespace, operation, key, key_type, instance, pod)
              min_over_time(
                openbao_transit_responses_total{exported_namespace="aistudiodev",operation!~"keys|rotate"}[1h] offset 1h
              )
            )
          )
          or
          (
            max_over_time(
              openbao_transit_responses_total{exported_namespace="aistudiodev",operation!~"keys|rotate"}[1h]
            )
            -
            min_over_time(
              openbao_transit_responses_total{exported_namespace="aistudiodev",operation!~"keys|rotate"}[1h]
            )
          )
        )
```

The active-secrets group is always present. KV hourly records (`:delta1h`) are added or removed per mounted path. The KMS record (`vaultx:kms_api_hits:{ns}:delta1h`) is always present and sums hourly deltas by `operation`, `key`, and `key_type` (versioned series from rotates are collapsed in the source aggregation). For `latest_version`, query `openbao_transit_responses_total` directly.

### CASE 1 — Central ingress (`status.url` from secret `openbaoURL`)

Applies when `spec.externalIP` is empty (`publicIP` alone is ignored):

```yaml
status:
  ingressVIP: 100.107.12.150
  lastApplyTime: "2025-12-05T10:40:14Z"
  memberships:
  - name: praneeth.pottimuthi@example.com
    oidcRoleName: praneeth-pottimuthi
    status: Success
  observedGeneration: 10
  status: Success
  url: https://vaultx-punesp1.cloudservices.example.com/ui/vault/auth?namespace=shashank&with=oidc
```

The controller does not create or update IstioPaaS, Gateway, VirtualService, or IPAddressPool in this case. It cleans up any per-tenant resources left from a previous reconcile when `externalIP` is cleared from the CR.

### CASE 2 — Per-tenant ingress, fully successful (`status: Success`, tenant `url`, no `ingressVIP`)

When `spec.externalIP` is set, the controller always runs the per-tenant Istio path (IPAddressPool → IstioPaaS → Gateway → VirtualService). It does not fall back to central ingress on failure.

- **externalIP only** — IstioPaaS gets `hostName` without `publicIP`, so cpanel-zone-automation creates a **private-zone** DNS record pointing at `externalIP`. Users reach the tenant URL via that private IP (no `/etc/hosts` entry needed on the private network).
- **externalIP + publicIP** — IstioPaaS also gets `publicIP`, so a **public-zone** DNS record is created. Users can reach the same tenant hostname from the public internet without a host entry.

CASE 2 is the happy path: all four components reconcile and overall status is `Success`:

```yaml
status:
  lastApplyTime: "2025-12-05T10:40:14Z"
  memberships:
  - name: praneeth.pottimuthi@example.com
    oidcRoleName: praneeth-pottimuthi
    status: Success
  observedGeneration: 10
  status: Success
  url: https://vaultx-shashank-2ebd4-punesp1.cloudservices.example.com/ui/vault/auth?namespace=shashank&with=oidc
```

`status.ingressVIP` is not set. OIDC redirect URLs use the per-tenant host when `externalIP` is set (even if Istio later fails — see partial failure below).

### Istio partial failure (`externalIP` set, `status: Failed`, no central fallback)

| Failed component                         | Gateway + VirtualService OK?  | `status.url`                                                      |
| ---------------------------------------- | ----------------------------- | ----------------------------------------------------------------- |
| Gateway or VirtualService                | No (routing layer not OK)     | empty (omitted) — tenant host is not shown                    |
| IPAddressPool or IstioPaaS               | Yes (Gateway + VS reconciled) | per-tenant host (`vaultx-<cr>-<uid5>-<cluster>.cloudservices...`) |
| Multiple failures (routing layer not OK) | No                            | empty                                                             |

Reconcile is `Failed`, but the controller still does not switch to central `openbaoURL` when `externalIP` is set. Partial success may still publish the tenant URL (pool/IstioPaaS broken but Gateway + VS up); routing-layer failure leaves `url` empty.

flow--> tenant namespace (`vaultx-<opns-name>`) → MetalLB IPAddressPool → IstioPaaS → Gateway → VirtualService.

Ingress hostname segments: `<uid5>` = first 5 hex chars of `metadata.uid` (dashes stripped); `<destClusterName>` = `DESTINATION_CLUSTER_NAME` (e.g. `punesp1`). Example: `vaultx-shashank-2ebd4-punesp1.cloudservices.example.com`.

## Fields Description

| Field                                        | Type   | Description & Defaults                                                                                                                                                                                                                                       |
| -------------------------------------------- | ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `metadata.name`                              | string | OpenBao namespace name. Lowercase alphanumeric only (`a-z`, `0-9`); no uppercase, `_`, or `-`. Must also satisfy Kubernetes RFC 1123 DNS subdomain rules.                                                                                                    |
| `spec.memberships`                           | array  | A list of user memberships to configure inside the OpenBao namespace (required)                                                                                                                                                                              |
| `spec.externalIP`                            | string | Private/external IP for per-tenant ingress. When set, creates IstioPaaS + private tenant URL (optional; empty → central ingress).                                                                                                                           |
| `spec.publicIP`                              | string | Public NAT IP for public-zone DNS on the tenant hostname. Only used when `externalIP` is also set (optional).                                                                                                                                                |
| `spec.memberships[].name`                    | string | Email ID of the user (any domain). Used for OIDC `bound_claims.email` and for deriving `oidcRoleName` / policy name (required). Lowercase is recommended; the controller normalizes internally. See [OIDC role name collisions](#oidc-role-name-collisions). |
| `spec.memberships[].type`                    | string | Currently supports only `user` (defaults to `user`)                                                                                                                                                                                                          |
| `spec.memberships[].engines[].type`          | string | Secret engine type: `kv` or `transit`                                                                                                                                                                                                                        |
| `spec.memberships[].engines[].paths`         | array  | One or more paths (mount points) under which KV engines will be created (required)                                                                                                                                                                           |
| `spec.memberships[].engines[].paths[].name`  | string | KV mount path name. Alphanumeric and `_` only; cannot equal `metadata.name`. (required)                                                                                                                                                                       |
| `spec.memberships[].engines[].paths[].verbs` | array  | permissions granted to the user for this KV engine , controller always applies full permissions (READ, LIST, CREATE, UPDATE, DELETE) for every KV path. Partial verb sets are not supported at this time (required)                                          |
| `spec.memberships[].engines[].keys[].name`   | string | Transit key name to provision. Letters, numbers, `_`, and `-` (e.g. `my-key`). No spaces, slashes, or other special characters. (required)                                                                                               |

### OIDC role name collisions

`status.memberships[].oidcRoleName`, the OpenBao OIDC role path (`auth/oidc/role/<name>`), and the policy name (`<name>-policy`) are all derived from the email local part only (text before `@`):

1. Take the part before `@`
2. Replace `.` with `-`
3. Lowercase

The email domain is ignored for naming. Two different membership emails that normalize to the same value collide — they share one OIDC role and one policy. On reconcile, the last membership in the list wins (role `bound_claims.email` and policy content are overwritten).

| Membership email                             | `oidcRoleName`                                     |
| -------------------------------------------- | -------------------------------------------------- |
| `praneeth.pottimuthi@example.com` | `praneeth-pottimuthi`                              |
| `praneeth.pottimuthi@gmail.com`              | `praneeth-pottimuthi` (collision)                  |
| `praneethpottimuthi@gmail.com`               | `praneethpottimuthi` (no collision with row above) |
| `alice.smith@company-a.com`                  | `alice-smith`                                      |
| `alice.smith@company-b.com`                  | `alice-smith` (collision)                          |
| `alice@company-a.com`                        | `alice`                                            |
| `alice@company-b.com`                        | `alice` (collision)                                |

### Status Fields

| Field                         | Type   | Description                                                                                                                                                                   |
| ----------------------------- | ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `status.status`               | string | Overall status: Success,Failed                                                                                                                                                |
| `status.memberships[].reason` | string | Detailed error (if any) related to KV mount, OIDC config, or policy creation etc for that membership                                                                          |
| `status.memberships[].status` | string | Success or Failed for that specific membership.                                                                                                                               |
| `status.url`                  | string | See CASE 1–2 above: central `openbaoURL` when `externalIP` is empty; per-tenant host when `externalIP` is set and Istio succeeds; empty on GW/VS failure; tenant host on partial pool/IstioPaaS failure. |
| `status.ingressVIP`           | string | Secret `ingressVIP` for CASE 1 only; omitted for CASE 2/3.                                                                                                                    |
| `status.oidcRoleName`         | string | The name of the OIDC role created for the membership, which users must use to access the OpenBao UI.                                                                          |

### Reconciliation metrics (OTEL)

The controller exports **error-only** automation metrics via OTLP/gRPC (`OTEL_COLLECTOR_ENDPOINT`, same pattern as other platform automations). Recorded only on failure — no success counters.

| Metric | Labels | When incremented |
|--------|--------|------------------|
| `openbao_project_reconcile_errors_total` | `openbao_namespace` | Namespace reconcile ends `Failed` |
| `openbao_project_membership_reconcile_errors_total` | `openbao_namespace`, `membership` | Membership reconcile ends `Failed` |


## Uninstall

Execute the following commands to uninstall setup. 

```bash
kubectl delete -f manifests/install.yaml -f manifests/crds/v1alpha1.yaml
```

## ReleaseNotes

**03_11_2026**: registry.internal.example.com/iks/openbao-project:v0.6
- Membership and catalyst transit ACL includes hard-delete and key config update and global export 
- catalyst policy will have access to vaultx token apis 
- tcx token Secret dual-written: source `tcx-vaultx-catalyst-token-<opns>` (minit) + `vaultx-tcx-token-<opns>` in `vaultx-<opns>` (shared paas)
- Transit + `transit-metadata` enabled by default on every OPNS (no CR `type: transit` required for API key management)
- new policy `vaultx-keys-read` added
- policy `vaultx-crypto-admin` renamed to `vaultx-keys-admin`
- tcx token create via vaultx-api (root Bearer + `catalyst-policy`); config `vaultxApiURL` → `status.customAPIsURL`
- Create 409 auto-heal: rotate tcx token when source Secret token is missing but token is still live in openbao
- Bulk TCX rotate: `POST /sync?rotate-tcx-token=true` lists all OPNS, rotates each via vaultx-api (3× backoff then continue), updates source+dest Secrets
- added new status fields
- OPNS finalize: delete destination Secret only (no OpenBao revoke / no vaultx-api delete)
- Transit ACL mid-path globs fixed: `transit/keys/*/…` → `transit/keys/+/…` for config, soft-delete, soft-delete-restore, rotate, trim (`*` is only valid as the last character of a policy path). Soft-delete was broken (needs `delete`; parent `transit/keys/*` lacked it). Rotate / trim / soft-delete-restore still worked via parent `update`capability , however since tcx policy now has hard delete access delete capability was added in parent api path 

**08_10_2026**: registry.internal.example.com/iks/openbao-project:v0.5
- Per-tenant ingress (private tenant URL) when `spec.externalIP` alone is set; `publicIP` for public-zone DNS
- Catalyst token Secret created in the OpenBaoNamespace CR namespace with ownerReference (no longer in `serverless`)

**29_09_2026**: registry.internal.example.com/iks/openbao-project:v0.4
- handled vulnerabilities

**27_08_2026**: registry.internal.example.com/iks/openbao-project:v0.3 
- Removed `uniqueIngress` — per-tenant Istio routing is driven only by the CR: both `spec.externalIP` and `spec.publicIP` must be set; otherwise central `openbaoURL` + cleanup of per-tenant Istio resources
- Billing Prometheus recording rules redesigned — four groups per namespace (`snapshot` / `delta` at 10s, `activesecrets` / `apihits` at 5m); hourly records use `:delta1h` (not `:increase1h`); intermediate `vaultx:billing_apihits:{ns}_{path}:current` and `:delta10s`; KMS record `vaultx:kms_api_hits:{ns}:delta1h` uses hourly delta from `openbao_transit_responses_total` aggregated by `operation`, `key`, `key_type`
- added Prometheus alerts 
- Reconciliation OTEL metrics : `openbao_project_reconcile_errors_total`, `openbao_project_membership_reconcile_errors_total`

**12_08_2026**: registry.internal.example.com/iks/openbao-project:v0.2
- Per-tenant Catalyst access: `catalyst-policy` + orphan periodic token (`720h` / 30 days) + Secret `tcx-vaultx-catalyst-token-<opns>` in `serverless` (`token-<opns>`); revoked/deleted on finalize
- KMS dashboard Grafana title: `Vaultx KMS - <name>`
- KMS billing recording rule `vaultx:kms_api_hits_by_key_{ns}:increase1h` aggregates by `key`, `key_type` only (not `latest_version`)
- KV + KMS Grafana dashboards are always created for every onboarded OpenBaoNamespace (including empty memberships)

**30_07_2026**: registry.internal.example.com/iks/openbao-project:v0.1

- handled vunlerability
- Billing Prometheus recording rules (colon convention), still one `PrometheusRule` CR per namespace (`vaultx-{ns}`): `vaultx:secretmanager_active_secrets_{ns}:sum1h` (one per namespace), `vaultx:secretmanager_api_hits_{ns}_{path}:increase1h`, and `vaultx:kms_api_hits_by_key_{ns}:increase1h` (KMS/transit hits by `key`, `key_type`, `latest_version`)
- Customer transit policy: restored `update` on `transit/keys/*` (OpenBao key creation needs create+update)
- added new test cases
- deletion_allowed by default is false; Catalyst/portal sends true when hard-delete is intended
- Customer transit policy: no hard `delete` on `transit/keys/*` (soft-delete/rotate remain); controller deletes orphans only when OpenBao `deletion_allowed` is true
- Destination-cluster Kubernetes namespace is `vaultx-<opns-name>` (OpenBao logical namespace stays the CR name)
- Extended `keyConfig` with `exportable`, `autoRotationPeriod`, `minEncryptionVersion`, `minDecryptionVersion`,`deletion_allowed`; controller reconciles tunable fields on existing keys
- Customer transit policy: dropped `transit/keys/*/config` 
- Added `transit/sign/*` to default transit membership policy (Sign API for asymmetric keys)
- Renamed Grafana dashboard folder from `Openbao-<name>-ns-metrics` to `Vaultx-<name>`
- Renamed Grafana RBAC folder permission target to `Vaultx-<name>` and role to `vaultx-<name>-role`
- Renamed KV Grafana dashboard title from `Openbao <name> Namespace Metrics` to `Vaultx Secret Manager - <name>`
- Renamed KMS Grafana dashboard title from `OpenBao kms <name> Namespace Metrics` to `Vaultx kms - <name>`
- Renamed KV dashboard ConfigMap name from `openbao-<name>-dashboard` to `vaultx-<name>-secret-manager-dashboard`
- Renamed KMS dashboard ConfigMap name from `openbao-<name>-kms-dashboard` to `vaultx-<name>-kms-dashboard`
- Write comment-only deny policy when `engines: []` or `type: kv` with `paths: []` i.e user can still login to openbao , but cannot view anything
- When `keyConfig.exportable: true`, membership policy grants per-key export only (`transit/export/+/<key>` and `…/<key>/*`); not global `transit/export/*`

**25_06_2026**: docker.io/iampraneeth/openbao-project:v5@sha256:34d9e68c4a0b2a6cb29ee08063d1958ddada9f3d55126effe3950023aafa7775
- Added Code for Trasnit secret engine and its unit tests
- changed cr fields when we do kubectl get opns 
- handle 404 for deletenamespace and its test cases

**11_05_2026**: docker.io/iampraneeth/openbao-project:v3@sha256:da10322354c13744dd45e1ab0b18826336264ebd28705d926e00e47652f06f5b

- handled code for IstioPaas CR, IPAddressPool CR, VirtualService and Gateway for each openbao namespace
- added its unit tests
- CRD now accepts publicIP and externalIP
- handled grafanarbac code to search for duplicates across cluster 
- gateway includes httpredirect

**07_04_2026**: docker.io/shashankft/openbao-project:v1

- impoved logs if unable to read secret of destination cluster
- added code to handle partial verbs and its unit tests
- added code to handle panic error if reconciler is empty

**27_03_2026**: docker.io/nainaswaroop/openbao:latest@sha256:93c51a8ae48a706b3339c308032ba1a61e672f4e03917066bb1e420e684c4f28

- added unit-tests

**15_03_2026**: docker.io/imapraneeth/
openbao-project:v36@sha256:35288ac8f75db9c0483d53434a0ebb633905c04979036fd41f349a2ca00ea37b

- handles billing as well

**15_01_2026**: docker.io/iampraneeth/openbao-project:v33@sha256:b5ff24ec8f1544febf63353d906c725b06a63eb75a9ebb73fa077717d881be09

- doesnt handle creation and deletion of prometheus rules for `openbao-billing`
