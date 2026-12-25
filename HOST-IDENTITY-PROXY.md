# Host Identity Proxy

The gateway exposes two thin Host-identity proxy routes over chain-sdk. On these client-Host proxy
paths it is not the client Host's authority and does not hold the client Host's HostDID, HostSeed
or Host keys. The Gateway's own Host identity and Address-authority issuance are separate; see
`HOST-AUTHORITY.md`.

## Routes

### `POST /api/v1/host-identity-anchors`

Authenticated by the normal management API-key / DID-agent request authentication.

The route requires an active `AddressWorkspaceBinding` for the authenticated principal's
`email_address` whose `holder_host_id` equals `anchor.claim.host_key_binding.host_id`. The body is
the exact Host-signed `HostIdentityAnchor` JSON; the gateway does not validate Host proofs,
authority proof signatures or generation continuity. It forwards the body through chain-sdk's
`register_host_identity_anchor`, which posts to chain-owner's dedicated
`/host-identity-anchors` endpoint with the gateway's Issuer participant credentials.

For an initial anchor, any `initial_authority_host_bindings` entry whose `subject_kind` is
`address` and whose claims hash is known to this gateway's Address-authority store must be
currently active and unexpired. A known revoked/expired Address HostBinding is rejected before
forwarding (`address_host_binding_not_active`). Bindings from other authorities or unknown to this
gateway are not checked here; chain-owner and the authority-specific verifier remain responsible.

Response: `200 {"anchor_id": "...", "attested_anchor": {...}}` where `attested_anchor` is the
chain-owner proof over the stored HostIdentityAnchor record. chain-owner stores that record with
the top-level `profile: host.identity-anchor/v1` required by did-sdk's default AnchorVerifier claim
registry. The proof nonce is the authenticated chain-sdk write request nonce; callers should treat
it as acceptance evidence, and still fetch fresh currentness for a current Host key decision.

Relevant failures:

- `400 invalid_host_id` — HostID shape invalid.
- `403 host_identity_not_authorized` — no active address binding for this HostID, or the binding
  belongs to another Host.
- `403 address_host_binding_not_active` — an initial authority Address HostBinding known to this
  gateway is revoked or expired.
- `403/409/422` — mapped chain-owner failures (authority rejection, current-pointer conflict,
  invalid HostIdentityAnchor).
- `503 chain_unavailable` / `503 host_identity_proxy_unavailable` — chain or configured anchor
  source unavailable.

### `GET /api/v1/hosts/:host_id/identity-status?nonce=...`

Public pass-through. `nonce` is required. The gateway calls chain-sdk's
`get_host_identity_status`; the returned `AttestedHostIdentityStatus` is chain-owner's raw G8
currentness evidence and is returned unchanged.

The gateway does not verify or replace the proof. Clients must verify the proof locally with
did-sdk's preloaded chain-owner root set and persist the per-HostID generation pin. A proxy can
delay or omit evidence, but cannot forge it.

## Trust boundary

- Address authentication proves the calling principal is currently authorized for an address on
  the HostID; it is not the client Host's identity authority.
- chain-owner validates the Host proof, initial authority HostBindings, current pointer and Host
  key continuity.
- The HostIdentityAnchor request is never signed by the gateway. HostDID authority remains with
  the Host.
- The gateway's initial-anchor HostBinding status check is a local Address-authority check, not a
  verification of the Host proof or of authority HostBindings issued by other authorities.
- The currentness read is unauthenticated but untrusted; it is safe to relay because the signature
  and trust-root check happen at the client.

## Chain-sdk contract used

- `ChainSdk::register_host_identity_anchor(&HostIdentityAnchor)`
- `ChainSdk::get_host_identity_status(host_id, nonce)`
- Error mapping preserves `HostIdentityNotFound`, `HostIdentityInvalid`,
  `HostIdentityConflict`, `HostIdentityAuthorityRejected`, and existing chain/network errors.

## Current limits

- Gateway-authenticated proxy writes require an active address binding. Hosts without an address
  binding (for example a Service/Participant Host) need a different upstream proxy or direct
  chain-owner access.
- This proxy does not mint HostBindings. The GatewayService HostBinding is obtained by the separate
  platform-admin enrollment endpoint (`POST /api/v1/admin/host-identity/anchor`), which validates
  authority/Host proofs and registers the Gateway Host's initial HostIdentityAnchor; the client
  proxy path does not perform that validation. Participant HostBindings are issued by
  chain-owner root governance, not by this Gateway proxy.
  See [HOST-AUTHORITY.md](./HOST-AUTHORITY.md).
- chain-owner does not query the Gateway Address HostBinding status store. A direct
  chain-owner submission (outside this proxy) or a HostBinding from another authority requires
  the caller/verifier to check that authority's currentness separately.
