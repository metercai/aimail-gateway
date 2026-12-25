# Gateway Host Authority

Status: the Gateway process Host main/home, Address-authority metadata, Address
PrincipalHostBinding offer/issue/status endpoints and authority-side HostBinding
storage/revocation are implemented. Manual platform-admin GatewayService HostBinding/
HostIdentityAnchor enrollment is implemented. The production enrollment target H (manual plus
local persistence and optional startup reconcile) is not implemented. See
[Host production targets and configuration](../../plans/2026-12-23-host-production-targets-and-configuration.md).

## Process Host identity

The Gateway loads its own did-sdk Host main before opening the database when `[host].enabled =
true`:

```toml
[host]
enabled = true
home = "/var/lib/aimail-gateway/host"
mode = "open"        # or "initialize" for the explicit first boot
trust_roots_file = "/etc/aimail-gateway/host-trust-roots.json"
```

- `home` is an explicit existing directory. It is never inferred or auto-created.
- `mode = "initialize"` creates a new Host only when the Host home has no state/seed. It fails if
  state or a seed already exists. After a successful first boot, switch the configured mode to
  `"open"`.
- First initialization also writes the signed Host `host-trust-roots` document into the Host
  store. `trust_roots_file` is a JSON array of chain-owner AnchorProof signer `did:key`s used only
  for that first write: an explicit file is used exclusively, and any read/parse/validation/empty/
  write failure fails init without falling back to did-sdk's compiled bundle. `mode = "open"` reads
  only the store document. Omitting the file uses the compiled bundle, which is empty in
  production builds and fails closed.
- `mode = "open"` opens the existing Host state. Missing or corrupt state fails closed and never
  silently re-keys or creates a replacement Host.
- The runtime uses did-sdk's production provider chain. Raw hardware UUIDs/serials are never
  returned by the API or logged. The process logs only hashed HostID, generation and authority
  availability.
- The Gateway Host context is distinct from the HostIdentityAnchor proxy's client Host. The proxy
  still forwards the client Host's signed Anchor body; the Gateway never signs the client Host's
  Anchor/currentness evidence.

`[host]` is independent of `[chain_anchor]`. The Address authority additionally requires a
Service `issuer-did/` Ed25519 key whose DID is a `did:key`.

For tests only, the Gateway Cargo feature `test-host-provider` forwards
`chain-sdk/test-host-provider` to did-sdk so a test HostRuntime can use injected fingerprint
providers/seed storage. Production builds must not enable it.

## Address-authority metadata

`GET /api/v1/address-authority` is public and returns:

```json
{
  "issuer": "did:key:...",
  "issuer_host": {
    "host_id": "host_...",
    "host_did": "did:key:...",
    "host_key_binding_hash": "blake2b:...",
    "generation": 1
  }
}
```

`issuer` is the Gateway Service `issuer-did/` key. `issuer_host` is the Gateway Host's current
HostKeyBinding reference used by the `issuer_host_proof`. Unavailable cases return
`503 address_authority_unavailable`.

## Address HostBinding issuance

The normal management API-key / DID-agent authentication and an active AddressWorkspaceBinding
for the authenticated address are required.

### Offer

`POST /api/v1/address-host-bindings/offer`

```json
{
  "host_id": "host_...",
  "initial_host_key_binding_hash": "blake2b:...",
  "initial_hkb_generation": 1
}
```

The Gateway checks that the active AddressWorkspaceBinding belongs to `host_id`, then returns
authority-constructed claims:

```json
{ "claims": { "...": "HostBindingClaims" } }
```

Policy fields are derived, not client-selected:

- `issuer` = current Gateway Service `issuer-did/` key;
- `subject_kind = "address"`, `subject_id` = authenticated normalized address;
- `host_id` = the active AddressWorkspaceBinding holder;
- `role`, `scope`, `workspace` are `null` for this authority version;
- `binding_state = "active"`;
- `issuer_host` = current Gateway HostRef;
- `valid_from` = offer time (Unix seconds);
- `valid_until` = the active AddressWorkspaceBinding's expiry (Unix seconds), or `null` when the
  address binding has no expiry.

The offer is not a signed assertion. The bound Host must verify it and sign the canonical claims
input with its current HostKeyBinding (the Host acceptance proof).

### Issue

`POST /api/v1/address-host-bindings`

```json
{
  "claims": { "...": "HostBindingClaims" },
  "host_acceptance": { "...": "HostExecutionProof" }
}
```

The Gateway requires the claims to match current authority state exactly (issuer, subject,
bound host, no role/scope/workspace constraints, active state, issuerHost, current validity and
`valid_from <= now`, not older than the 600-second offer window). It verifies the Host acceptance
proof and signs:

- `issuer_host_proof` from the Gateway HostContext;
- `authority_proof` with the `issuer-did/` key under `did:key-ed25519-v1`;

using the same canonical claims bytes. The response is the authority-signed
`PrincipalHostBinding`. Its immutable claims hash is available as `binding_hash`.

Errors include:

- `403 address_host_binding_not_authorized` — no active address binding or bound to another Host;
- `409 address_host_binding_stale` — address binding validity changed; request a new offer;
- `409 address_host_binding_revoked` — the same claims hash was already revoked; request a new
  offer/hash;
- `422 invalid_address_host_binding` — malformed claims or invalid Host acceptance proof;
- `503 address_authority_unavailable` / `503 address_authority_signing_failed` — Host, issuer or
  authority signing unavailable.

### Status

`GET /api/v1/address-host-bindings/:binding_hash/status` is public and returns:

```json
{
  "binding_hash": "blake2b:...",
  "state": "active",
  "valid_until": null,
  "revoked_at": null
}
```

`state` is authoritative `active`, `revoked` or `expired`. The endpoint does not disclose the
email address. An unknown well-formed hash returns `404 address_host_binding_not_found`; a
malformed hash returns `400 invalid_binding_hash`.

The signed `PrincipalHostBinding` still contains `binding_state: "active"` after authority
revocation. Verifiers must check this authority status (or the authority's currentness state) in
addition to verifying the signed claims and proofs.

### Admin revoke

`POST /api/v1/admin/address-host-bindings/:binding_hash/revoke` requires a **platform-admin**
API key credential and returns the same status body as `GET .../status`. It is idempotent:
revoking an already-revoked record returns its existing status and `revoked_at`.

- Only the exact claims hash is revoked. The AddressWorkspaceBinding is not released, and a new
  HostBinding can still be issued for the same address after a fresh offer (a new claims hash).
- Unknown hashes return `404 address_host_binding_not_found`; malformed hashes return
  `400 invalid_binding_hash`.
- System-admin keys do not satisfy this route's platform-scope check.

## GatewayService HostBinding enrollment

`POST /api/v1/admin/host-identity/anchor` (platform-admin API key) enrolls the Gateway's own
Host as its Gateway Service:

1. Requires `[host]` loaded, `[chain_anchor].enabled` with a canonical bare `did:web`
   `service_id`, and `[chain_anchor].attestation_trust_root` pinned to the chain-owner Service
   HostBinding authority issuer. In the current build that issuer is chain-owner's G8
   attestation signer key.
2. chain-sdk requests a Service HostBinding offer for the Gateway ServiceID and the current
   HostKeyBinding pin.
3. The Gateway validates the proposed claims (issuer, subject service/service_id, target HostID,
   initial HKB pin, no role/scope/workspace, no expiry, offer window) before signing
   `host_acceptance` with its HostContext.
4. chain-sdk submits the Host-accepted claims. The Gateway verifies that the returned
   `PrincipalHostBinding` matches the accepted claims and acceptance proof, verifies the issuer
   Host proof and did:key authority signature against the pinned chain-owner authority, and
   checks the fixed initial HKB pin.
5. The Gateway signs the initial `HostIdentityAnchor` and submits it through
   `ChainSdk::register_host_identity_anchor`.

Success returns `201` with the signed `host_binding`, `host_identity_anchor` and the chain-owner
`registration`. The Gateway's chain-owner participant must be root or an approved platform
authority for the service, and the `HostIdentityAnchor` anchor type must be registered. If a
HostIdentityAnchor already exists, registration fails; the Service HostBinding may already have
been issued by that point. The issued binding is not stored locally by the Gateway; it is held in
the chain-owner authority record and embedded in the HostIdentityAnchor.

## Authority storage and lifecycle

The `address_host_bindings` table tracks each immutable claims hash. The signed binding remains
with the Host.

- Issuing a new active HostBinding for an address revokes the previous active HostBinding(s) for
  that address; a partial unique index enforces at most one active Address HostBinding row per
  address.
- An AddressWorkspaceBinding release, remap, restoration or re-creation revokes active
  Address HostBindings for that address.
- A change to the AddressWorkspaceBinding validity window revokes active HostBindings; the Host
  must get a fresh binding.
- A revoked claims hash is never reactivated. A later HostBinding must have a different claims
  hash (for example a new `valid_from` from a new offer).
- HostBindings expire when their `valid_until` passes. An AddressWorkspaceBinding with no expiry
  yields no HostBinding expiry; revocation remains through the address lifecycle.

The issue transaction re-checks the active AddressWorkspaceBinding and writes the authority record
atomically, so an address release/remap racing with issuance fails closed. The Gateway ServiceID must have an active issuer role binding (its `#issuer-mail`
verification method) in chain-owner for HostIdentityAnchor initial-authority validation.

## Trust boundary

- The Gateway Address authority signs Address HostBindings; the client Host still verifies the
  issuer/issuerHost relationship and signs the Host acceptance proof itself. The Gateway never
  obtains the client Host's HostSeed or HostDID key.
- The HostIdentityAnchor proxy rejects initial anchors that include a known revoked or expired
  Address HostBinding from this Gateway's authority store. This check is local to that proxy;
  chain-owner does not query the status store, and direct submissions outside the proxy still
  require the verifier to check authority currentness.
- The HostBinding status response is unsigned authority data. It must be fetched over a trusted
  channel (and a future signed status mechanism can replace polling). It is not a substitute for
  the signed PrincipalHostBinding proofs.
- The Gateway Host identity is for the Gateway's own role as an authority; it is not a substitute
  for the client Host's HostIdentityAnchor or its AddressWorkspaceBinding.
- Currentness of the Gateway Host still follows the same HostIdentityAnchor/currentness model; no
  special exemption is created by running an authority endpoint.
- GatewayService enrollment verifies the chain-owner Service HostBinding authority proof with
  the optional `attestation_trust_root` (a non-anchor authority path); it does not independently
  check chain-owner Host currentness beyond the proof envelopes. AnchorProof verification and
  Host currentness use the signed Host trust-roots document, not this config value.

## Current limits

- The Gateway does not issue non-Address HostBindings itself; Service and Participant
  HostBindings come from chain-owner's authority surface (Participant issuance/revocation is
  root-only).
- GatewayService enrollment is platform-admin triggered, not automatic on startup, and the issued
  Service HostBinding is not persisted locally by the Gateway.
- The Gateway Address authority issuance still does not require or present a GatewayService
  HostBinding/ActorContext; other Gateway actions are not yet gated on the enrolled binding.
- The HostBinding status response is not signed.
- Advanced has migrated to did-sdk Host main/home; AIMail still needs its own Host main/home
  migration. chain-owner loads its own Host main/home and issues Service and Participant
  HostBindings.
- chain-owner initial-authority verification and direct chain-owner submissions do not query the
  Gateway HostBinding status; only the Gateway's initial-anchor proxy path enforces the known
  Address HostBinding state.

## Tests

- The feature-gated flow test obtains an offer, signs Host acceptance with a test HostContext,
  issues a PrincipalHostBinding, verifies the authority/Host proofs, checks active status, releases
  the AddressWorkspaceBinding, sees revoked status, verifies a revoked claims hash cannot be
  reissued, and checks that a validity change makes old claims stale.
- Storage tests cover HostBinding supersession, workspace release/validity-change revocation and
  non-revival of revoked hashes, plus idempotent platform-admin revocation.
- API tests cover the admin revoke path's platform-scope requirement, idempotent status response
  and preservation of the active AddressWorkspaceBinding.
- GatewayService enrollment is tested with a test HostContext and a chain-source fake that issues
  a signed Service HostBinding; the test verifies Host acceptance, issuer/authority proof checks,
  initial HostIdentityAnchor signing, the platform-scope gate and the response. chain-sdk's new
  offer/issue transport methods have separate signed-request wiremock tests.
- The HostIdentityAnchor proxy test accepts an active initial Address HostBinding, then rejects
  the same anchor after the binding is revoked before it reaches chain-sdk.
- Address-authority metadata/signing tests cover the Gateway issuer `did:key` and unavailable
  cases.
- Config tests cover `[host]` parsing, explicit-home validation and the `open`/`initialize` modes.
