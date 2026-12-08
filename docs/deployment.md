# Deploy Vaultsmith

Vaultsmith is an HTTP service for Ansible Vault values. Use `auth.mode: native` for an exposed deployment. `auth.mode: "off"` disables authentication and CSRF protection and is for private local development only.

This guide covers the application, Helm chart, and required edge boundary. It does not provide a portable Gateway API manifest: authentication, TLS, rate limits, header policy, and source restrictions depend on the selected edge implementation.

## Before you deploy

Prepare these resources outside the chart:

- An OIDC client with exactly one redirect URI: `OIDC_REDIRECT_URL`.
- Secrets containing the CSRF secret, OIDC client secret, Redis password when used, profile passwords, and (when proofs are enabled) the versioned attestation keyring under the fixed `keyring.json` key.
- Redis for login transactions, sessions, refresh state, and refresh locks.
- A Casbin policy, supplied inline or through an external ConfigMap.
- An edge gateway or reverse proxy that terminates TLS and applies the deployment's access policy.

Do not put passwords, tokens, private keys, CSRF values, or credential-bearing connection strings in Git. Use synthetic values in examples and untracked deployment files.

## Native authentication

Native mode requires:

- `AUTH_MODE=native`.
- `CSRF_SECRET` with at least 32 bytes.
- `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_REDIRECT_URL`, and `PUBLIC_BASE_URL`.
- `REDIS_ADDR` as a credential-free TCP `host:port`, and a non-empty `REDIS_KEY_PREFIX` that ends with `:`.
- `AUTHZ_POLICY_FILE` pointing to a valid Casbin CSV policy.
- `COOKIE_SECURE=true` and `COOKIE_SAME_SITE=lax` or `none`.

`REDIS_ADDR` requires a numeric port from 1 through 65535; bracket IPv6 literals. URI syntax and embedded credentials are rejected. `OIDC_REDIRECT_URL` must use the `PUBLIC_BASE_URL` origin. The issuer URL and redirect URL must be HTTPS and must not contain a query or fragment. Native mode does not fall back to unauthenticated operation when OIDC, Redis, or policy loading fails.

Vaultsmith uses the verified OIDC `(iss, sub)` pair as identity. The default groups claim is `groups`; set `OIDC_GROUPS_CLAIM` only when the provider uses another valid claim path. Sessions are opaque and stored in Redis. Mutating requests use the CSRF token returned by `GET /api/v1/session`.

If the issuer uses a private CA, mount a PEM bundle and set `OIDC_CA_FILE`. Do not disable TLS verification.

Machine clients use RFC 9068 JWT Bearer access tokens issued by the same configured issuer. The required audience is the `PUBLIC_BASE_URL` HTTPS origin, not the browser client ID. Bearer requests do not load or write Redis sessions, do not receive CSRF cookies, and require exact operation scopes: `vaultsmith.profile.read`, `vaultsmith.encrypt`, `vaultsmith.decrypt`, `vaultsmith.rotate`, and (for standalone verification) `vaultsmith.attestation.verify`.

Review the issuer's JWKS cache headers before rollout. Short freshness is no
longer extended, and expired Bearer signing-key trust fails closed during an
issuer outage unless explicit permitted `stale-if-error` provides bounded grace.
Machine REST and enabled MCP clients can therefore receive `503` earlier than
with the previous implicit grace. Monitor issuer reachability and plan retries;
do not switch to authentication-off mode as an outage workaround. During a key
revocation incident, do not assume removing a key immediately invalidates every
process's fresh cache. See [Bearer signing-key trust expiry](authentication.md#bearer-signing-key-trust-expiry)
for freshness, grace, restrictive directives, and successful-removal behavior.
This process-local cache change needs no persisted-session migration.

## Helm chart

The chart creates `ClusterIP` Services for Vaultsmith and the bundled official Valkey chart. Valkey is enabled by default, uses a generated password Secret, and does not require a separately provisioned Redis service. The bundled chart requests a 1 GiB PVC by default; set `valkey.dataStorage.className` for a specific storage class or disable it for ephemeral test deployments. The bundled standalone Valkey uses a `Recreate` rollout to avoid concurrent pods sharing a `ReadWriteOnce` claim; the strategy remains fixed for every standalone backing mode. The chart does not create the OIDC, CSRF, or profile-password Secrets. Ingress and NetworkPolicy are disabled by default.

With bundled Valkey enabled, Vaultsmith and Valkey must resolve to different
fullnames. Release names such as `vaultsmith-valkey`, custom overrides, or
truncation can make them equal; rendering then fails with an instruction to set
a distinct parent `fullnameOverride`, such as `vaultsmith-app`. The chart does
not automatically rename resources. Keep existing resource names stable on upgrades.

The only MCP chart value is `mcp.enabled`, which defaults to `false` and maps to `MCP_ENABLED`. Proofs expose only `proofs.enabled` and `proofs.existingSecret`; both default to disabled/empty. When enabled, the chart requires a Secret containing the fixed `keyring.json` key and mounts it read-only at `/etc/vaultsmith/attestation/keyring.json`. The chart does not parse keyring internals or expose signing, issuer, reload, KMS, policy, or verification values. `MCPGODEBUG` must be unset or empty; any non-empty value fails startup.

### Helm connection test

The Vaultsmith `helm test` connection check is enabled by default. Set
`tests.enabled: false` to omit its Pod. `tests.image.repository`,
`tests.image.tag`, and `tests.image.digest` select the probe image; the default
is BusyBox pinned to its multi-architecture digest. If you override the image,
set a matching tag and digest and use an image that provides `wget`.

### Published chart

The public OCI chart command below uses the release-managed chart version:

```sh
VAULTSMITH_CHART_VERSION=1.0.2 # x-release-please-version
helm upgrade --install vaultsmith \
  oci://ghcr.io/forgeplane-io/charts/vaultsmith \
  --version "$VAULTSMITH_CHART_VERSION" \
  --namespace vaultsmith \
  --create-namespace \
  -f /path/to/vaultsmith-values.yaml
```

For a source checkout, use `deploy/helm/vaultsmith` instead of the OCI reference and omit `--version`; the source chart version is maintained separately.

### Release chart identity

The release workflow records the immutable chart reference
`oci://ghcr.io/forgeplane-io/charts/vaultsmith@sha256:<chart-manifest-digest>` in
its summary. It retains the producing push's manifest digest, pulls that exact
digest, and compares the archive with the local release package before Cosign
signs the digest reference. A version-tag replacement cannot select different
chart content for signing. Use the retained digest, not a newly resolved version
tag, when verifying chart identity.

This applies to normal releases and historical-source draft recovery. The chart
manifest digest is separate from the image digest below; chart-manifest binding
does not change older helpers' image-default limitations.

Only draft releases that run GoReleaser currently support publication or recovery.
Non-draft recovery and republishing abort before publication because independently
trusted original checksum evidence is unavailable. Do not mark a published release
as a draft to force a rebuild. See [release source integrity](../CONTRIBUTING.md#release-source-integrity)
for checksum producer binding and the recovery trust contract.

### Release image binding and overrides

For release sources with the tag-preserving image helper, charts packaged by
the release workflow select
`ghcr.io/forgeplane-io/vaultsmith:<appVersion>@sha256:<producing-image-digest>` by
default. The digest comes from the `vaultsmith.io/image-digest` annotation;
inspect it with `helm show chart` and compare it with the release workflow's
image-digest summary. The registry release tag is `v<release-version>`, while the
OCI chart version and `appVersion` have no `v` prefix. Kubernetes uses the digest
for pulls when both a tag and digest are present.

Setting both `image.tag` and `image.digest` renders `repository:tag@digest`.
A digest alone still renders `repository@digest`; a tag alone renders
`repository:tag` and takes precedence over the release annotation. Setting only
`image.repository` retains the release binding, so a mirror must contain that
exact digest. A source chart without the release annotation falls back to
`appVersion` as its tag when both values are empty.

When upgrading to a chart with the updated helper, omit image overrides to select
the new release's image. A values file or `--reuse-values` that retains a
non-empty tag/digest still selects that override; remove it deliberately to
follow the release. Standalone tag and digest overrides do not require migration.

Draft recovery preserves the validated tagged chart source. If that source
predates the updated image helper, the added annotation is not consumed and the
default remains the historical tag fallback. These recoveries are outside the
producing-digest guarantee, even when the annotation is present. Verify the
rendered Vaultsmith container image for the exact package and set an explicit
verified `image.digest` for those sources. Do not move or edit immutable release
tags to obtain the newer helper.

### Minimal native values

Use an untracked file. The Secret names and addresses below are examples.

```yaml
auth:
  mode: native
  csrf:
    existingSecret: vaultsmith-auth
    key: csrf-secret
  oidc:
    issuerURL: https://id.example.test/realms/vaultsmith
    clientIDSecret:
      existingSecret: vaultsmith-auth
      key: oidc-client-id
    clientSecret:
      existingSecret: vaultsmith-auth
      key: oidc-client-secret
    redirectURL: https://vault.example.test/auth/callback
    publicBaseURL: https://vault.example.test
  redis:
    keyPrefix: "vaultsmith:"
  policy:
    existingConfigMap: vaultsmith-policy
    key: policy.csv

profiles:
  - id: dev
    label: Development
    passwordEnv: VAULT_PASSWORD_DEV
    passwordSecretKey: dev

secret:
  existingSecret: vaultsmith-passwords
```

Create the referenced application Secret and policy ConfigMap before installing. Each `passwordSecretKey` must exist in `secret.existingSecret`. The bundled Valkey service and, by default, its password Secret are created by the chart. Set `valkey.enabled: false` and configure `auth.redis.address` and its credentials when using an external Redis-compatible service.

Use a distinct `auth.redis.keyPrefix` (`REDIS_KEY_PREFIX`) for each deployment
sharing an external Redis database, including separate environments. The chart's
external-Redis default remains `vaultsmith:`; it is not a unique deployment
namespace. Release-local bundled Valkey reduces namespace collisions. Namespace
isolation is defense in depth, not a substitute for the browser-session
issuer/client/resource binding. Do not share a namespace between relying parties.

### Bundled Valkey password

The default generated Secret uses Helm `lookup` to reuse its password during a
server-connected upgrade. Client-side rendering, including GitOps rendering that
cannot look up the live Secret, generates a new password on each render. For that
workflow, create a separately managed Secret in the release namespace with the
password under the `default` key, then set its literal name. Use a
cryptographically random, nonempty alphanumeric password with no trailing
newline: the bundled Valkey init script transforms some other byte sequences.
Choose a Secret name that is not interpreted as a non-string YAML scalar.

```yaml
valkey:
  auth:
    usersExistingSecret: vaultsmith-valkey-stable
```

The chart then references that Secret from Vaultsmith and Valkey without
creating it. Ensure the Secret and key are ready before deploying. When migrating
from a chart-generated Secret, use a separately named Secret and plan its
ownership and rollback: Helm or a GitOps controller may remove the old generated
Secret once it is no longer rendered. Its value must match the running Valkey
credential unless a coordinated credential rotation is planned.

Updating the Secret does not automatically rotate the running credentials:
Vaultsmith reads its password from an environment variable and Valkey builds its
ACL at pod initialization. Plan a coordinated restart and a recovery path; a
mismatch can make Vaultsmith unavailable and may interrupt active sessions.

### Proof values and keyring Secret

Proofs remain disabled unless explicitly enabled:

```yaml
proofs:
  enabled: false
  existingSecret: ""
```

For an enabled deployment, create the Secret outside Helm with the application-owned versioned keyring under the fixed `keyring.json` data key, then add only:

```yaml
proofs:
  enabled: true
  existingSecret: vaultsmith-attestation
```

The keyring is mounted read-only at `/etc/vaultsmith/attestation/keyring.json`. `PUBLIC_BASE_URL` remains the issuer source. Do not put private key material in Helm values, environment variables, a ConfigMap, a container argument, or Git. See [`attestations.md`](attestations.md) for the keyring schema, active-to-retired rotation, revocation, backup, reload, and rollback procedure.

When proofs are disabled, the Secret is not required, no signing-key startup dependency is added, and normal encrypt, decrypt, and rotate behavior remains available. Attestation-specific routes retain their stable feature-unavailable behavior.

### Casbin policy

Provide exactly one policy source: `auth.policy.data` or `auth.policy.existingConfigMap`. Helm rejects both together. The policy file must map the verified OIDC groups claim to roles and grant the operations needed for the configured profile IDs.

Minimal policy:

```csv
g, group:vaultsmith-operators, role:operator
p, role:operator, profiles, profiles:list, allow
p, role:operator, profile:dev, encrypt, allow
p, role:operator, profile:dev, decrypt, allow
```

This policy grants direct Encrypt, Decrypt, and Generate, but no re-key operation. Add reviewed exact `rotation:<source>:<destination>, rotate` rows for the intended configured pairs; do not derive them mechanically from direct rights. See [delegated re-key policy](authentication.md#delegated-re-key-policy) for a lane-only example and deny semantics.

Use an external ConfigMap when policy changes should be managed separately from Helm. Keep credentials in Secrets, not in the policy ConfigMap.

### NetworkPolicy

NetworkPolicy is opt-in. It controls pod reachability; it does not authenticate HTTP callers or remove headers.

For native mode, if `networkPolicy.enabled` is true, provide `networkPolicy.allowedEgress` rules for:

- Cluster DNS over UDP and TCP port 53.
- The OIDC issuer over TCP port 443.
- Redis on its configured port, commonly TCP 6379. The bundled Valkey egress rule is added automatically; provide this rule when `valkey.enabled: false`.

Proofs add no egress, Kubernetes API access, or self-JWKS request. Verification uses the local loaded keyring.

The chart rejects native mode with an enabled NetworkPolicy and an empty egress list. Disabling NetworkPolicy is explicit unrestricted egress; otherwise use destination selectors or narrow CIDRs for the actual OIDC and Redis endpoints. Do not copy a broad placeholder CIDR into production.

Use `allowedIngress` to admit only the intended edge or probe workload. Use `denyAllIngress: true` with an empty `allowedIngress` list for explicit deny-all ingress.

## Edge boundary

Put a maintained private edge or reverse proxy in front of the Service. At minimum it must:

- Terminate TLS and enforce the deployment's authentication and access policy.
- Preserve Vaultsmith's session and CSRF cookies in native mode.
- Preserve `Authorization` unchanged for canonical `/api/v1` Bearer routes and enabled `/mcp`; Vaultsmith must validate the original token. Strip client-supplied identity headers such as `X-Auth-Request-*`, `X-Forwarded-User`, `X-Forwarded-Email`, `X-Remote-User`, and `X-Groups`. Do not synthesize `Authorization` from a browser session or gateway identity.
- Generate trusted forwarding headers instead of passing through a client-supplied forwarding chain.
- Disable request and response body logging, trace payload capture, and compression for secret-bearing operation, session, and MCP responses.
- Keep `/healthz`, `/readyz`, and `/metrics` on internal probe paths, or otherwise prevent them from being public.

Keep the authorization server and access-token flow aligned with [OAuth 2.0 Security Best Current Practice (RFC 9700)](https://www.rfc-editor.org/rfc/rfc9700). Do not use implicit grants, password grants, bearer tokens in URLs, or wildcard redirect URIs.

Use this reference boundary:

```text
client
  | HTTPS
  v
maintained edge
  - TLS and host validation
  - explicit Origin/CORS policy
  - Authorization forwarded unchanged
  - request and response body logging disabled
  - secret response compression disabled
  - 8 MiB body limit and measured rate limit
  |
  | authenticated and encrypted backend hop
  v
private ClusterIP / firewall allow-list
  |
  v
Vaultsmith :8080
  - native OIDC/session and Bearer validation
  - Casbin policy
  - private health, readiness, and metrics probes
```

The protocol boundary is the client-visible HTTPS origin in `PUBLIC_BASE_URL`. The backend hop is an operator boundary. Authenticate and encrypt it when the edge and Vaultsmith do not share one trusted host or pod network. Allow the edge and private probes only.

The application limits encrypt plaintext to 1 MiB, Vault text for decrypt/re-key to 5 MiB, and JSON request bodies to 8 MiB. Configure the edge to enforce a deliberate request limit no higher than the application limit and return an explicit `413` when exceeded. Rate limits must preserve measured normal automation bursts and identify the configured rate in operator logs or alerts; do not add a silent arbitrary cap.

Every canonical REST, legacy operation endpoint, and enabled MCP request has a server-owned 30-second application deadline after route/method/no-body header validation. The server timeouts are 5 seconds for headers, 40 seconds for reads, and 45 seconds for writes; configure edge timeouts to at least 50 seconds.

Operation admission is non-blocking after authentication and before body decoding. Saturation returns `503 temporarily_unavailable` with `Retry-After: 1`. The compiled cap is selected from [`docs/benchmarks/admission-linux-amd64-2026-08-12.md`](benchmarks/admission-linux-amd64-2026-08-12.md); Helm does not configure it.

A Gateway, HTTPRoute, Ingress annotation, or NetworkPolicy object is not proof that authentication is active. Test the selected edge implementation with unauthenticated, authenticated, denied, spoofed-header, oversized-body, and public-health-path requests.

## Deploy and verify

1. Create the namespace, application Secrets, OIDC client, and policy source. The chart creates Valkey unless `valkey.enabled` is false.
2. Render and lint the exact values file:

   ```sh
   helm lint deploy/helm/vaultsmith -f /path/to/vaultsmith-values.yaml
   helm template vaultsmith deploy/helm/vaultsmith \
     -f /path/to/vaultsmith-values.yaml >/tmp/vaultsmith-rendered.yaml
   ```

3. Install or upgrade the release:

   ```sh
   VAULTSMITH_CHART_VERSION=1.0.2 # x-release-please-version
   helm upgrade --install vaultsmith \
     oci://ghcr.io/forgeplane-io/charts/vaultsmith \
     --version "$VAULTSMITH_CHART_VERSION" \
     --namespace vaultsmith \
     --create-namespace \
     -f /path/to/vaultsmith-values.yaml \
     --wait
   kubectl rollout status deployment/vaultsmith \
     --namespace vaultsmith
   ```

4. Verify `healthz` and `readyz` from the intended internal probe path. Readiness must not be treated as proof that the public edge is authenticated.
5. Run a live request matrix at the edge:
   - no authentication: rejected;
   - valid authentication: UI and permitted API operations succeed;
   - valid Bearer token: permitted canonical REST operation succeeds without session or CSRF cookies;
   - authenticated but unauthorized group: login succeeds, profile access is empty, protected operations return `403`;
   - MCP disabled: every `/mcp` method returns `404`; when enabled, valid preflight returns `204` and non-POST application methods return `405`;
   - spoofed identity and forwarding headers: ignored;
   - public `/healthz` and `/readyz`: unavailable or `404`;
   - request bodies: absent from logs.

For a disposable native OIDC, Redis, and TLS environment, run [`scripts/integration-native.sh`](../scripts/integration-native.sh). See [`integration/README.md`](../integration/README.md).

## Upgrade and rollback

Keep the previous image digest and values file available. Upgrade with the same native dependencies and verify readiness and the request matrix after the rollout. Do not roll back an exposed deployment by setting `auth.mode: "off"`; that removes authentication. If sessions must be invalidated, use an approved Redis key-prefix or session-namespace procedure.

### Delegated re-key cutover

Explicit-only re-key authorization is a breaking policy migration. Inventory intended directed pairs, effective direct rights, inherited groups, and destination-password custody. Review each explicit rotation row; do not migrate the cross-product of old decrypt and encrypt grants.

Stage binaries and policy using approved traffic-isolation and drain procedures, not a mixed-version zero-downtime rollout:

1. Isolate affected traffic and drain existing work before the authorization cutover.
2. Replace every serving binary before exposing the new policy semantics. A new binary with a valid old policy preserves direct rights but denies re-keying until reviewed explicit rows are installed. New rotation rows are invalid to old binaries.
3. Atomically replace the policy with a stable file whose observed modification time or size changes. Inline Helm policy affects the deployment checksum; external ConfigMap projection is asynchronous. `auth.policy.existingConfigMap` can reference a separately staged policy.
4. Probe every serving replica with synthetic allowed pairs and denied no-lane, reverse, and crossed pairs before resuming traffic. Readiness alone proves neither the loaded policy nor drained work. Ensure the new bundled client cannot reach an old server; it requires exact-pair discovery.

Policy reload checks file modification time and size. A detected missing or invalid replacement fails closed without a last-good fallback. A replacement with equal metadata can go undetected. Keep the intended replacement stable during probes.

A successful deny probe does not drain older authorization acquisitions. An acquisition overlapping replacement can finish preparation and execution using its old snapshot even after removal is observed by another request. Do not promise immediate revocation, globally monotonic reload publication, or simultaneous cross-replica removal; use traffic isolation and draining when that boundary is required.

Rollback is another security migration. An old binary with old direct rights can restore prohibited implicit rotation. Prepare a reviewed old-format policy and isolate affected identities or traffic before downgrade. If preserving direct rights would reopen prohibited rotation, keep that traffic disabled or do not downgrade. Merely dropping rotation rows and restarting old code is not a safe rollback. Do not expand lane grants into direct rights or use authentication-off mode to recover availability.

### Browser session cutover

Browser sessions from versions without a relying-party binding, or with the
earlier version 1 binding, are invalidated on their next authenticated request
after upgrade. Version 2 preserves the verified identity/group claim deadline
independently of OAuth token expiry. Earlier sessions may already contain an
expiry extended by OAuth-only refresh, so that deadline cannot be migrated as
fresh claim evidence. Missing, malformed,
unsupported-version, or mismatched bindings require a new verified login;
Vaultsmith does not migrate stored identities or groups. Changes to
`OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, or the canonical `PUBLIC_BASE_URL` origin
invalidate sessions in the same way. Redis or invalidation failures fail closed
with temporary unavailability, not authenticated access.

Plan for users to sign in again, and verify the provider requirements in
[Browser claim freshness](authentication.md#browser-claim-freshness-and-provider-requirements).
Providers without refreshed ID tokens now require login at the original claim
deadline rather than retaining cached groups for the full session lifetime.
Avoid serving old and new binaries in the same session namespace during rollout:
old binaries can renew cached group authority without fresh claims and create
sessions that new binaries reject. Use a
coordinated cutover or isolated new session namespace with traffic routed only
to the upgraded instances. Verify rejection of old sessions and successful
reauthentication. Rolling back to a binary without version 2 claim-freshness
checks restores the old OAuth-only authorization-renewal behavior, even if it
checks the version 1 relying-party binding. Namespace invalidation alone does
not restore claim-freshness enforcement. Assess that security regression before
rollback and keep relying parties isolated.
