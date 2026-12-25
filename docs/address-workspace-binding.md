# AddressWorkspaceBinding, activation v2, owner release and manager transfer

This document describes the Gateway-side protocol implemented by the host
identity / address binding change. The Gateway is the single authority for
address activation and for the `address_workspace_binding` mapping; it never
receives the raw workspace path.

## 1. Data model

`address_workspace_binding` replaces the old `address_anchor` table (dropped on
open; there is no compatibility read path):

```sql
email_address PRIMARY KEY
system_id, holder_host_id, workspace_binding (64 lowercase hex)
mapping_version >= 1
state: active | unbound
valid_until
welcome_state: none | pending | sending | sent | cancelled
welcome_at                      -- fixed at first claim (deterministic retries)
welcome_ready                   -- 0 until the first claim-bearing pull/stream/ack
welcome_lease_until             -- lease for a claimed `sending` row (crash reclaim)
created_at, updated_at, unbound_at
```

`aimail_client_addresses` gained the stable `host_id`. `HostDID` remains the
self-certifying client key (`aimail_client_id`); `HostID` is only the stable
holder attribute and a digest input. The old `address_anchor` cache was replaced
by a per-AimailClientId workspace-binding witness cache that every writer
invalidates. Invalidation bumps a global generation; a cache miss that started
before the invalidation refuses to store its (possibly stale) result.

`workspace_binding = H("AddressWorkspaceBinding-v1", lower(email), HostID,
canonical_workspace_path)` is computed by the client. Old
`sha256(email + NUL + workspace)` digest values are not accepted.

## 2. Address activation v2

Only `POST /api/v1/activate-address-code` exists; the old
`/api/v1/activate-address` route and `AIMail-ClientJoin-v1` are gone.

Request fields:

```json
{
  "code": "<one-time activation code>",
  "email_address": "alice@example.com",
  "did": "did:key:<address Ed25519 DID>",
  "proof_ts": 1790000000,
  "proof_signature": "<base64url>",
  "key_agreement_public_key": "<base64url X25519 child public key>",
  "host_id": "host_<64 lowercase hex>",
  "workspace_binding": "<64 lowercase hex>",
  "client_proof_nonce": "...",
  "client_proof_ts": 1790000000,
  "client_proof_signature": "<base64url>"
}
```

`did` is the single address DID for mail signing and HTTP API auth; the
separate HTTP-auth DID and its binding purpose are gone. `key_agreement_public_key` is the X25519
child public key derived by the did-sdk KeyVault from that address key and is
published in the EmailBinding anchor v2 `public_payload`.

Header: `X-Aimail-Client-Id: <HostDID did:key>`.

Client proof (`AIMail-ClientJoin-v2`, signed by the HostDID):

```text
AIMail-ClientJoin-v2
<system_id>
<bare HostDID>
<host_id>
<lower(email)>
<normalized address DID>
<sha256(code)>
<workspace_binding>
<nonce>
<timestamp>
```

Mapping state machine (checked in the precheck before the code is consumed and
again atomically at commit time):

| current row | request | result |
|---|---|---|
| none | any valid new mapping | create `active`, `mapping_version=1`; welcome `pending` only when manager exists and persona/signature are not both complete, else `none` |
| active | same holder + same digest | renewal/rotation; `mapping_version` and welcome unchanged |
| active | different holder or digest | `409 workspace_binding_conflict`; code is not consumed by the precheck |
| unbound | same holder + same digest | restore `active`; `mapping_version` unchanged; welcome unchanged |
| unbound | different holder/digest | remap `active`; `mapping_version+1`; welcome unchanged |

The final commit is atomic: it writes the `address_workspace_binding` transition
and the membership row (`host_id` + current HostDID) in one transaction, after
the EmailBinding anchor/VC work has succeeded. A lost race at commit fails
without leaving an active binding. The response includes `host_id`,
`workspace_binding`, `mapping_version`, `binding_state` and `kind`
(`new | renewal | restored | remapped`) plus the existing fields.

Activation creates (or reuses) the EmailBinding anchor v2 for `(did, email)` with
`public_payload = {"did": "...", "keyAgreementPublicKey": "<base64url>"}` and
returns `did_anchor_id`; the issued `EmailBindingVC`'s
`credentialStatus.anchorId` equals that id. Binding enrollment
(`POST /api/v1/did/bindings`) and renewal also require
`key_agreement_public_key`, and only `purpose: "mail-signing"` is accepted.

Recipient lookup is `GET /api/v1/did/anchor/email/{email}?nonce=...`: it returns
the newest active EmailBinding anchor for the normalized email as a chain-owner
`AttestedAnchor` (requiring a non-empty nonce). Callers verify the AnchorProof,
lifecycle and v2 claim locally before using the published key agreement key.
The former `GET /api/v1/did/keys/:address` discovery route is gone.

## 3. Pull, send and host delivery gates

- Pull (SSE connect, pending poll, ack) is authorized **per active address**.
  Each membership row with an active/unexpired binding whose
  `holder_host_id == membership.host_id` must carry a matching
  `X-Aimail-Anchor: <email>;<workspace_binding digest>` claim. Unbound/expired
  or host-mismatched membership rows are excluded from this pull's active group
  (they remain as history, e.g. owner release keeps membership) and do not lock
  the Host's other active addresses. Pending rows for excluded addresses are
  filtered out by the pull query. Refusals for active addresses are 403
  `workspace_binding_required` (no claims) or `workspace_binding_mismatch`.
- `POST /api/v1/send` requires an active/unexpired binding **and** a current
  Host membership row matching the binding holder (`403
  workspace_binding_inactive` / `403 host_membership_inactive`). Send is
  authenticated by the address key, not a HostDID, so this gate can prove that
  a current membership exists and matches the binding holder, not which
  HostDID process called.
- Inbound host delivery (pull queue insertion and push webhook dispatch) skips
  an address with no active/unexpired binding or no current membership matching
  the binding holder. `/leave` or admin member removal therefore stops push
  delivery even while the binding row stays active.
- Long-lived SSE streams retain the authorizing claim snapshot and re-check it
  before emitting a frame. A membership change (for example a newly activated
  address) or a binding change closes the stream, so the client must reconnect
  with the new claim. This guarantees a first-activation welcome cannot be
  consumed before the client has saved its local binding.

## 4. Owner release

`POST /api/v1/address/workspace-binding/release` (public, HostDID-signed; no
address API key). Header `X-Aimail-Client-Id: <HostDID>`. Body:

```json
{
  "email_address": "...",
  "host_id": "host_...",
  "workspace_binding": "<64 hex>",
  "client_release_nonce": "...",
  "client_release_ts": 1790000000,
  "client_release_signature": "<base64url>"
}
```

Proof (`AIMail-AddressRelease-v1`):

```text
AIMail-AddressRelease-v1
<system_id>
<bare HostDID>
<host_id>
<lower(email)>
<workspace_binding>
<nonce>
<timestamp>
```

The handler verifies the signature/time window/nonce, the membership
`(address, HostDID, system_id, host_id)`, and then the binding holder + digest.
A matching active row becomes `unbound` (with `unbound_at`); a `pending` or
`sending` welcome becomes `cancelled` and its lease is cleared. Already-unbound
or missing rows return `200 already_unbound`. EmailBinding/EmailBindingVC and address keys are never
deleted. Response: `status`, `binding_state`, `mapping_version`,
`welcome_state`.

## 5. Client Rebind v2

`POST /api/v1/aimail-client/rebind` (and the platform recovery variant) now
requires `host_id`; every membership row must carry that same stable HostID.
The old proof line is replaced by `AIMail-ClientRebind-v2`:

```text
AIMail-ClientRebind-v2
<sorted system_ids, comma separated>
<membership_hash>
<host_id>
<bare old HostDID>
<bare new HostDID>
<nonce>
<timestamp_ms>
```

The HostID is retained by the membership after the HostDID moves; the
AddressWorkspaceBinding holder/digest is not changed by a normal HostDID
rotation.

## 6. Manager two-phase change

- Pending transfers live in `manager_transfers` (token SHA-256 only, 24 h TTL,
  one pending per address).
- `[CMD] change manager` (To=new manager, Cc=managed address) checks the current
  manager, creates a pending transfer, acks the old manager and sends the new
  manager a confirmation mail with the one-time token (`mgr-<64 hex>`).
- `[CMD] confirm manager` from the new manager to the managed address with the
  token atomically updates `domain_addr_meta.manager_address`, removes the old
  manager whitelist entry and adds the new one. It does not require the sender
  to be the current manager.
- `[CMD] cancel manager` from the current (old) manager cancels the pending
  transfer. The one-time token is optional here: the authenticated current
  manager may cancel without it; if a token is present it must match. Confirm
  still requires sender == pending new manager and the token.
- Invalid/unauthorized confirm/cancel commands addressed to a registered
  address are consumed and answered with a failed ack; they are never delivered
  to the agent as ordinary mail.
- The daily `PUT /api/v1/admin/agent-meta/:email` no longer changes
  `manager_address`; echoing the current value is allowed and changing it returns
  `400 manager_address_not_writable`.
- Address registration (`POST /api/v1/admin/systems/:sid/addresses`) writes a
  manager (and its whitelist entry) only when provisioning a NEW address, with
  the existing precedence explicit > system default > config default. For an
  existing same-system address an explicit non-empty manager that differs from
  the current one (including an empty current manager) is rejected with `400
  manager_address_not_writable`; omitted/blank values ignore defaults and
  preserve the current manager, signature/persona and whitelist. A cross-system
  collision returns `409 already_exists` without mutating manager/meta/whitelist.
  The existing-address check also treats a surviving `address_workspace_binding`,
  Host membership, or `domain_addr_meta` row as existing evidence: deleting
  `system_domains` (and metadata) and re-registering cannot assign or replace a
  manager through this endpoint (explicit manager -> 400; omitted -> managerless;
  cross-system surviving binding/membership -> 409).
- Profile writes are manager-free: `PUT /api/v1/admin/agent-meta/:email` and
  persona/signature approval update only signature/persona (+updated_at) and
  never write the manager column, so a stale read snapshot cannot roll back a
  concurrent two-phase manager transfer. The PUT response reads the current row
  after the update.
- Platform recovery: `POST /api/v1/platform/agent-meta/:email/manager-recover`
  with `{"manager_address": "...", "reason": "..."}`, platform scope required.
  It updates manager + whitelist transactionally, cancels a stale pending
  transfer, writes a `manager_recoveries` audit row and logs the actor/reason.

## 7. First-activation welcome worker

A pending welcome is set only when the `address_workspace_binding` row is
created for the first time, the address has a manager, and persona/signature
are not both complete. Renewal, restore and remap never change the existing
welcome state; owner release cancels a pending welcome.

Automatic welcome uses the approved first-pull fallback: `welcome_ready` starts
at 0, and only a successful pull/stream/ack whose claims cover the active
address sets it to 1 (the enforcement gate marks it and wakes the worker). The
worker ignores pending welcomes that are not ready, so a welcome cannot be
delivered before the client has successfully presented the new workspace-binding
claim. The manual `/api/v1/system/welcome` resend path is not gated by
`welcome_ready` (it remains an explicit operator action).

The activation handler wakes the background welcome worker after the binding
commit (non-blocking); the worker also scans periodically. Claim is an atomic
`pending -> sending` update with `welcome_at` fixed once and a `sending` lease
(`welcome_lease_until`). A stale lease is reclaimed to `pending` without
changing `welcome_at`, so a crash/restart cannot strand the row; release also
cancels `sending` and the worker re-checks the row immediately before delivery. The worker uses the
internal `deliver_welcome_internal` helper (no HTTP Principal), creates
address-derived deterministic email IDs and Message-ID, and reuses records that
already exist so a retry only fills missing records. Success marks `sent`;
failure returns the row to `pending` for the periodic retry. The worker
re-checks manager/persona eligibility and only works on `state='active'` rows.
`POST /api/v1/system/welcome` remains as an operational
system/platform/agent_admin resend path; the agent-scope branch is removed.
