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
welcome_at
created_at, updated_at, unbound_at
```

`aimail_client_addresses` gained the stable `host_id`. `HostDID` remains the
self-certifying client key (`aimail_client_id`); `HostID` is only the stable
holder attribute and a digest input. The old `address_anchor` cache was replaced
by a per-AimailClientId workspace-binding witness cache that every writer
invalidates.

`workspace_binding = H("AddressWorkspaceBinding-v1", lower(email), HostID,
canonical_workspace_path)` is computed by the client. Old
`sha256(email + NUL + workspace)` digest values are not accepted.

## 2. Address activation v2

Only `POST /api/v1/activate-address-code` exists; the old
`/api/v1/activate-address` route and `AIMail-ClientJoin-v1` are gone.

Request: existing code/email/DID/key-encryption fields plus:

```json
{
  "host_id": "host_<64 lowercase hex>",
  "workspace_binding": "<64 lowercase hex>",
  "client_proof_nonce": "...",
  "client_proof_ts": 1790000000,
  "client_proof_signature": "<base64url>"
}
```

Header: `X-Aimail-Client-Id: <HostDID did:key>`.

Client proof (`AIMail-ClientJoin-v2`, signed by the HostDID):

```text
AIMail-ClientJoin-v2
<system_id>
<bare HostDID>
<host_id>
<lower(email)>
<did_api>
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

## 3. Pull, send and host delivery gates

- Pull (SSE connect, pending poll, ack) requires `X-Aimail-Anchor:
  <email>;<workspace_binding digest>` for every address of the pull group, an
  active/unexpired binding whose `holder_host_id == membership.host_id`, and a
  matching digest. Refusals are 403: `workspace_binding_required`,
  `workspace_binding_inactive`, `workspace_binding_mismatch`.
- `POST /api/v1/send` requires an active/unexpired binding for the authenticated
  sender address (`403 workspace_binding_inactive` otherwise).
- Inbound host delivery (pull queue insertion and push webhook dispatch) skips
  an exact registered address that has no active/unexpired binding.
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
A matching active row becomes `unbound` (with `unbound_at`) and a `pending`
welcome becomes `cancelled`. Already-unbound or missing rows return
`200 already_unbound`. EmailBinding/EmailBindingVC and address keys are never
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
- `[CMD] cancel manager` from the current (old) manager with the token cancels
  the pending transfer.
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
- Platform recovery: `POST /api/v1/platform/agent-meta/:email/manager-recover`
  with `{"manager_address": "...", "reason": "..."}`, platform scope required.
  It updates manager + whitelist transactionally, cancels a stale pending
  transfer, writes a `manager_recoveries` audit row and logs the actor/reason.

## 7. First-activation welcome worker

A pending welcome is set only when the `address_workspace_binding` row is
created for the first time, the address has a manager, and persona/signature
are not both complete. Renewal, restore and remap never change the existing
welcome state; owner release cancels a pending welcome.

The activation handler wakes the background welcome worker after the binding
commit (non-blocking); the worker also scans periodically. Claim is an atomic
`pending -> sending` update with `welcome_at` fixed once. The worker uses the
internal `deliver_welcome_internal` helper (no HTTP Principal), creates
address-derived deterministic email IDs and Message-ID, and reuses records that
already exist so a retry only fills missing records. Success marks `sent`;
failure returns the row to `pending` for the periodic retry. The worker
re-checks manager/persona eligibility and only works on `state='active'` rows.
`POST /api/v1/system/welcome` remains as an operational
system/platform/agent_admin resend path; the agent-scope branch is removed.
