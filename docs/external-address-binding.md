# Phase 1 external-address binding

This document freezes the Gateway-side HTTP/JSON protocol for public external-address
binding (trust-system upgrade §6). It is independent of the Gateway-internal
`AddressWorkspaceBinding` flow: it creates **no** AIMail workspace, **no** internal
activation code and **no** client-rebind relationship. It does not use an App Link.

The Gateway Address authority issues the final `AddressHostBinding` and the
`EmailBinding` v2 anchor + `EmailBindingVC`. External address bindings are
**Host/address-scoped**: the binding belongs to the App Host, and App-level
Host↔Person trust decides who the App Host represents. The Gateway has no
Person-facing production API and does not verify Person credentials, Person
host-bindings, Person control state or a Person Provider registry.

## Configuration

```toml
[chain_anchor]
enabled = true
# ... chain-owner ServiceID/controller/operator/KeyVault settings ...
[host]
enabled = true
# ... explicit Gateway Host home/mode ...
[external_bindings]
enabled = true
```

- `enabled` defaults to `false`.
- The flow requires `chain_anchor` + `host` so the Gateway can verify the external
  Host's chain-owner `HostIdentityStatus`/HIA currentness against the Gateway's
  pinned trust roots. Missing chain-owner, trust roots or a current Host status
  fails closed.
- `accepted_provider_ids` and `minimum_assurance` were removed with the Gateway
  Person layer. Provider trust is not a Gateway decision.
- Unknown stale keys in an existing TOML file are ignored by the current
  deserializer; remove them from configuration and config templates.

## Public email verification ticket

The existing public verification family is reused:

1. `POST /api/v1/public/email-verify/send` with `{name,email}` sends the 6-digit code.
2. `POST /api/v1/public/email-verify/check` with `{name,email,code}` verifies the triple
   and returns `{ok:true, email_verify_ticket:"<one-time>", ticket_expires_in:600}`.

The ticket is bound to the normalized email and exact name, expires after 10 minutes and
is consumed on the first application-creation attempt (success or mismatch). The raw
verification code is never accepted by the external-binding endpoints.

## Endpoints and JSON

All five routes are public (no API key), under the frozen family
`/api/v1/public/external-bindings`.

### 1. Create application

`POST /api/v1/public/external-bindings/applications`

```json
{
  "email": "alice@external.example",
  "name": "Alice External",
  "operation": "bind",
  "email_verify_ticket": "<ticket from email-verify/check>"
}
```

- `operation` is `bind` or `renew`.
- The address must not be hosted by this Gateway (hosted addresses use the internal
  activation flow).
- `bind` requires no active external binding and no active `AddressHostBinding` for the
  address. `renew` requires an active external binding, the same historical `name`, and
  the current active AddressHostBinding hash.
- The response is `201` with `application_id`, `email`, `name`, `operation`,
  `state:"pending_host_confirmation"`, `expires_at`, `challenge` and `qr`. It does not
  include a Provider policy, Person ID, Person authority or Provider ID.

QR value:

```json
{
  "profile": "aimail.external-binding-qr/v1",
  "service_id": "did:web:gateway.example.com",
  "application_id": "extapp_...",
  "challenge": "...",
  "scope": "host",
  "email": "alice@external.example",
  "name": "Alice External",
  "operation": "bind"
}
```

The QR contains no HostID, Address, HostKeyBinding, HostExecutionProof or secret. The App
verifies the `service_id` and displays the email/name/operation before the Host-scope
confirmation. The application/session TTL is exactly **10 minutes** (600 s).

### 2. Public application status / QR

`GET /api/v1/public/external-bindings/applications/{application_id}`

Returns the public application fields: `application_id`, `email`, `name`, `operation`,
effective `state` and `application_expires_at`; while pending it also returns
`challenge`, `expires_at` and `qr`. After App confirmation it exposes the
AddressHostBinding claims offer and `header_secret_expires_at`; after completion it adds
the current `host_id`, `address_host_binding_hash` and `valid_until`. It never returns the
header secret or its hash. Effective states are `pending_host_confirmation`, `mail_sent`,
`completed`, `failed` or `expired`.

Reads are database reads and do not require chain-owner currentness.

### 3. App Host-scope confirmation

`POST /api/v1/public/external-bindings/applications/{application_id}/confirm`

```json
{
  "challenge": "<from QR>",
  "host_key_binding": { "... HostKeyBinding v2 ..." },
  "host_execution_proof": { "... HostExecutionProof v2 ..." }
}
```

The request struct uses `deny_unknown_fields`; legacy Person fields and old
active-client fields are rejected. `host_key_binding` and `host_execution_proof` are both
required. **HostRef is the HostExecutionProof's HostRef**; the self-signed HostKeyBinding
must name that same HostID/HostKeyBinding hash.

The `HostExecutionProof` purpose is
`aimail.external-binding.application-confirm/v1`. Its signed payload is exactly:

```text
AimailExternalBindingApplication-v1
<application_id>
<challenge>
<lower(email)>
<name>
<operation>
<host_id>
<host_key_binding_hash>
```

The Gateway verifies (fail closed): pending/unexpired application and one-time challenge →
HostKeyBinding self-signature, validity window and exact HostRef match → Host proof
purpose/freshness/signature over the exact host-only payload → fresh chain-owner-attested
`HostIdentityStatus`/HIA currentness for the external Host, using a fresh nonce and the
Gateway's pinned trust roots, requiring Active status and exact `host_id`/HostKeyBinding
hash → active-address/renew checks. No Person credential, PersonHostBinding,
PersonControlState or Provider policy is accepted or consulted.

Only after this succeeds does the Gateway:

- transition the application to `awaiting_mail`, consume the challenge, and store only
  the confirmed HostID/HostKeyBinding pin (and Host confirmation timestamp);
- create the AddressHostBinding **claims offer** (`HostBindingClaims` with
  `subject_kind:"address"`, the Gateway address issuer, the Host pin, no
  role/scope/workspace, `valid_from` now and `valid_until = valid_from + 365 days`);
- generate a random 32-byte one-time secret, store only its SHA-256 hash, and queue the
  binding/renewal mail to the verified email. The response returns `state:"mail_sent"`,
  `host_id`, `header_secret_expires_at` and `address_host_binding_claims` (the offer the
  Host must accept), but never the secret.

The mail's **only** secret carrier is the header `X-AIMail-External-Binding-Secret`
(one-time, **30 minutes**). The body contains identification/entry text only, never a
secret fallback. The secret is not returned by any HTTP response. If the header is
missing/filtered/wrong-account/expired the App must fail closed; the Gateway has no
body-secret field or automatic resend. Mail queue failure marks the application
`failed`; a new application is required.

The claims offer is frozen per application. The Host must sign its standard
`HostBindingClaims::signing_input()` with purpose `host.principal-binding.accept` and
return that proof as `host_acceptance` at final confirmation (the existing
`accept_principal_host_binding` helper produces it). This second Host proof is required
because the standard `PrincipalHostBinding` contains a Host-signed acceptance proof that
the Gateway cannot forge.

### 4. Final one-round confirmation

`POST /api/v1/public/external-bindings/confirm`

```json
{
  "application_id": "extapp_...",
  "secret": "<X-AIMail-External-Binding-Secret header value>",
  "host_ref": {"host_id":"did:key:...", "host_key_binding_hash":"blake2b:..."},
  "host_key_binding": { "... HostKeyBinding v2 ..." },
  "host_execution_proof": { "... HostExecutionProof v2 ..." },
  "host_acceptance": { "... HostExecutionProof v2, purpose host.principal-binding.accept ..." },
  "mail_signing_did": "did:key:<address Ed25519 DID>",
  "key_agreement_public_key": "<unpadded base64url of 32 X25519 bytes>",
  "key_agreement_proof": "<unpadded base64url Ed25519 signature>"
}
```

`host_execution_proof` purpose
`aimail.external-binding.finalize/v1`, signed payload exactly:

```text
AimailExternalBindingFinalize-v1
<application_id>
<secret>
<lower(email)>
<host_id>
<host_key_binding_hash>
<mail_signing_did>
<key_agreement_public_key>
<AddressHostBinding claims binding_hash>
```

`host_acceptance` is verified against the exact stored claims offer's
`HostBindingClaims::signing_input()` (purpose `host.principal-binding.accept`) and the
HostKeyBinding pin.

`key_agreement_proof` is the Ed25519 signature made by `mail_signing_did` over:

```text
AimailExternalBindingKeyAgreement-v1
<application_id>
<lower(email)>
<host_id>
<host_key_binding_hash>
<mail_signing_did>
<key_agreement_public_key>
```

The signature is unpadded base64url. `mail_signing_did` must decode as an Ed25519
`did:key`; `key_agreement_public_key` must decode as the did-sdk canonical 32-byte
non-zero X25519 key.

Validation order: application is `mail_sent` and not completed → 30-minute secret window →
constant-shape secret hash equality → HostRef matches the QR-confirmed Host pin →
HostKeyBinding self-proof and validity → stored Host/address claims offer matches →
HostExecutionProof freshness/signature over the host-only finalize payload → Host
acceptance of the stored claims → key-agreement possession proof → fresh chain-owner
HostIdentityStatus/HIA currentness for the request Host and exact HostKeyBinding →
atomically consume the secret and commit.

The Gateway then issues in one round:

- `AddressHostBinding` (`PrincipalHostBinding`, `subject_kind:"address"`, the Gateway
  address issuer, `valid_from..valid_until` exactly 365 days, Host acceptance proof and
  authority proof);
- an `EmailBinding` v2 anchor for `(mail_signing_did, email)` with
  `public_payload = {"did":mail_signing_did,"keyAgreementPublicKey":...}` and
  `subject_host` = the bound Host;
- the `EmailBindingVC` whose `credentialStatus.anchorId` equals that new anchor id.

Response: `status:"bound"|"renewed"`, `binding_kind:"external"`, `application_id`,
`email`, `name`, `host_id`, `host_key_binding_hash`, `address_host_binding`,
`address_host_binding_hash`, `email_binding` (`anchor_id`, `anchor_type`,
`mail_signing_did`, `key_agreement_public_key`, `valid_until`), `email_binding_vc`,
`valid_from`, `valid_until`. Responses contain no `person_id`, `person_authority`,
`provider_id` or other Person/Provider fields.

The request is single-use. A completed application returns
`409 external_binding_already_completed`; wrong secret → `403
external_binding_secret_invalid`; expired secret → `410
external_binding_header_secret_expired`.

`renew` requires the active binding's exact Host, mail-signing DID and key agreement
public key; it does not move the Address to another Host. The new AddressHostBinding
claims use a fresh validity and hash, the previous AddressHostBinding record is revoked,
and the previous EmailBinding anchor is revoked after the new commit (a chain-side revoke
failure is logged; the old anchor is never made primary again).

Uniqueness is address-scoped: one active `AddressHostBinding` per address (the existing
address authority invariant) and one external binding row per address. A Host may bind
multiple external addresses. Conflicts (`address_already_bound`,
`address_has_active_host_binding`, `renew_requires_active_binding`,
`renew_binding_mismatch`, `renew_binding_stale`) create no anchor or binding.
`AddressHostBinding` claims hashes are immutable; repeated bind/renew within the same
second selects the newest unused `valid_from` second so a new hash is issued, never
revived.

### 5. User-initiated unbind

`POST /api/v1/public/external-bindings/unbind`

```json
{
  "email": "alice@external.example",
  "name": "Alice External",
  "binding_hash": "blake2b:<current AddressHostBinding claims hash>",
  "host_ref": {"host_id":"did:key:...", "host_key_binding_hash":"blake2b:..."},
  "host_key_binding": { "... HostKeyBinding v2 ..." },
  "host_execution_proof": { "... HostExecutionProof v2 ..." },
  "confirmed": true
}
```

Unbind is user-initiated only (never background, mail or timer). `confirmed:true` is the
explicit second user confirmation; the historical `name` and exact current Host and
binding hash must match. Required Host proof purpose is `aimail.external-binding.unbind/v1`
over:

```text
AimailExternalBindingUnbind-v1
<lower(email)>
<name>
<binding_hash>
<host_id>
<host_key_binding_hash>
```

On success the Gateway revokes the current AddressHostBinding record and marks the
external binding `unbound`; it also revokes the current EmailBinding anchor and the
`did_bindings` mail-signing row. Old anchors remain readable history but can no longer
authorize. Wrong/missing confirmation, historical name mismatch, stale binding hash or a
different Host fail closed. Unbind requires HostKeyBinding self-signature/validity, the
HostExecutionProof and fresh chain-owner HostIdentityStatus/HIA currentness for the bound
Host and exact HostKeyBinding. It does not use Person PCS, PersonHostBinding or a
`HostCurrentCredential`.

## TTL and invariant summary

| Fact | TTL / rule |
|---|---|
| Public email-verification ticket | 10 minutes, one-time, name+email bound |
| External-binding application/session and QR challenge | 10 minutes (600 s), one-time |
| Binding-mail header secret | 30 minutes (1800 s), one-time, header only |
| AddressHostBinding / EmailBinding validity | 365 days from claims/anchor issuance |
| HostExecutionProof freshness | issued_at within 300 s (60 s future skew) |
| One active AddressHostBinding per address | enforced in DB transaction |
| External binding scope | Host/address; one row per address, no Host↔Person ownership constraint |
| Host currentness | chain-owner HostIdentityStatus Active with exact HostID/HKB; fresh nonce; pinned trust roots |
| HostDID / client proof / client-rebind / internal activation code | rejected or absent from these request types |
| Header secret fallback | none: no body secret, no automatic resend |

## Negative and failure behavior

- Unknown request fields are rejected (`deny_unknown_fields`), including legacy
  `host_did`, `client_proof`, `active_client_id`, `activation_code`,
  `person_host_binding` and `person_identity_credential`.
- Missing `host_key_binding` or a missing HostExecutionProof/host acceptance proof is
  rejected before the handler runs.
- Wrong/expired/replayed ticket → `403 email_verification_ticket_invalid`.
- Wrong challenge → `403 external_binding_challenge_invalid`; expired application →
  `410 external_binding_application_expired`; non-pending application → `409
  external_binding_application_not_pending`.
- Wrong proof purpose/signature/freshness → `403 host_execution_proof_*`.
- Invalid/expired HostKeyBinding → `403 host_key_binding_invalid` /
  `host_key_binding_expired`; HostRef/HostKeyBinding mismatch → `403 host_ref_mismatch`.
- Retired, inactive, untrusted or HKB-mismatched Host currentness → `403
  host_identity_not_current`. Missing chain-owner/trust roots → `503
  host_identity_currentness_unavailable` or `503 chain_owner_trust_roots_unavailable`.
  These checks occur before any state transition, mail, anchor or binding.
- Missing/incorrect header secret, body-only secret fallback (`secret` still is the JSON
  field carrying the header-read value) or expired secret → 403/410 and no artifact.
- Missing header on the App side must fail closed; the Gateway never emits a body secret.
- Unbind with missing `confirmed`, wrong name, wrong Host proof or stale hash fails closed.

## Deliberate limitations (Phase 1)

- This Gateway implements the HTTP protocol, not the App scanner/mail UI. It does not
  provide an App Link/deep link or any same-device fallback.
- The external flow is not available for addresses hosted by this Gateway; those continue
  to use the internal activation/workspace flow.
- Production requires an active chain-owner `HostIdentityStatus`/HIA for the external
  Host. A Host with no current registered status is rejected rather than silently trusted.
- Person is an App/App-trust concept only. The Gateway has no Person PCS, Person
  credential, PersonHostBinding, PersonProviderPolicy, PersonProvider registry,
  HostCurrentCredential ordinary verifier or Person-facing production API. A
  `HostCurrentCredential` is never accepted as a bearer token.
- The legacy grant-based `POST /api/v1/public/external-bindings/address-migration-reissue` route
  is not mounted (404), and its grant-based EmailBindingVC reissue helpers and migration ledger
  were removed.
- This is Phase 1 (“phase1-simple” acceptance) identity; it is not statutory real-name
  verification and introduces no Person registry or relationship anchor type.

## Issuance v2 adoption (EmailBindingVC)

The Gateway installs an issuer-local, versioned policy for
`credential.email-binding-vc/v1` and routes fresh EmailBindingVC issuance
through did-sdk's unified issuance-v2 policy context:

- policy id: `aimail.gateway.email-binding-issuance-policy`
- policy version: `1`
- covered reason: `Fresh` only. `Renewal`, legacy `Ordinary`, wrong issuer / issuer Host, wrong
  profile/type, non-future or missing expiry are denied. Removed legacy issuance reasons are not
  part of the current did-sdk reason enum.
- allowed validity is capped at now + 365 days.
- the registry is issuer-process-local; v2 issuance fails closed without an
  active policy for the exact EmailBindingVC profile.

Fresh issuance (`issue_email_binding_vc`) uses did-sdk's
`DidSdk::issue_fresh_service_vc_v2_profile` with
`IssuanceAnchorMode::PreservedExisting`, `anchor = None`, and a finalize hook.
The hook attaches and verifies the EmailBinding Host proof after issuer signing
but before did-sdk builds the receipt. It creates no top-level IssuedVc anchor;
the credential points at the preserved EmailBinding anchor through
`credentialStatus.anchorId`, which did-sdk requires for the allowlisted
EmailBindingVC preserved-anchor mode. The Host proof is attached before the
receipt hash is built; the Gateway does not rebuild the receipt.
