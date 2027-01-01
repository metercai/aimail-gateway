# Phase 1 external-address binding

This document freezes the Gateway-side HTTP/JSON protocol for public external-address
binding (trust-system upgrade §6). It is independent of the Gateway-internal
`AddressWorkspaceBinding` flow: it creates **no** AIMail workspace, **no** internal
activation code and **no** client-rebind relationship. It does not use an App Link.

The Gateway Address authority issues the final `AddressHostBinding` and the
`EmailBinding` v2 anchor + `EmailBindingVC`. Person credential, PersonHostBinding and
Provider-policy checks use the typed `did-sdk` Person API pinned in `Cargo.toml`
(`did-sdk` `aimail-phase1`), and the chain-owner Person Provider Registry read provided by
chain-sdk. The high-risk confirm/final/unbind entries additionally require a fresh
chain-owner-attested `PersonControlState` for the Person/active Host as described below.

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
accepted_provider_ids = ["did:web:provider.example.com"] # Service trust policy
minimum_assurance = "phase1-simple"
```

- `enabled` defaults to `false`.
- `accepted_provider_ids` is the Service's own Provider trust policy. An empty list
  accepts no Provider (fail closed); availability/default flags in the chain-owner
  registry are discovery only and never grant trust.
- The Provider Registry is read with a fresh nonce and trust-root-verified attestation
  through chain-sdk. A credential is accepted only if the active registered Provider's
  issuer DID (the DID part of `verification_method`) and assurance match the credential
  and the Service policy. Missing/ambiguous Providers fail closed.
- `minimum_assurance` is validated by did-sdk's `PersonProviderPolicy`; unknown labels
  fail closed.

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
  `state:"pending_person_confirmation"`, `expires_at`, `challenge`, `qr` and
  `person_provider_policy` (`accepted_provider_ids`, `minimum_assurance`).

QR value:

```json
{
  "profile": "aimail.external-binding-qr/v1",
  "service_id": "did:web:gateway.example.com",
  "application_id": "extapp_...",
  "challenge": "...",
  "scope": "person",
  "email": "alice@external.example",
  "name": "Alice External",
  "operation": "bind"
}
```

The QR contains no HostID, PersonID, Address, HostKeyBinding, HostExecutionProof or
secret. The App verifies the `service_id` and displays the email/name/operation before the
Person-scope confirmation. The application/session TTL is exactly **10 minutes** (600 s).

### 2. Public application status / QR

`GET /api/v1/public/external-bindings/applications/{application_id}`

Returns the public application fields: `application_id`, `email`, `name`, `operation`,
effective `state`, `application_expires_at`, `person_provider_policy`; while pending it
also returns `challenge`, `expires_at` and `qr`. After App confirmation it exposes the
AddressHostBinding claims offer and `header_secret_expires_at`; after completion it adds
the current `person_id`, `host_id`, `address_host_binding_hash` and `valid_until`. It never
returns the header secret or its hash. Effective states are `pending_person_confirmation`,
`mail_sent`, `completed`, `failed` or `expired`.

### 3. App Person-scope confirmation

`POST /api/v1/public/external-bindings/applications/{application_id}/confirm`

```json
{
  "challenge": "<from QR>",
  "host_execution_proof": { "... HostExecutionProof v2 ..." },
  "person_host_binding": { "... PrincipalHostBinding, subject_kind=person ..." },
  "person_identity_credential": { "... credential.person-identity/v1 VC ..." }
}
```

The request struct uses `deny_unknown_fields`; `host_did`, client proofs and old
active-client fields are rejected. The App must have a valid PersonHostBinding already.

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
<person_id>
<person_authority>
```

The Gateway verifies (fail closed): pending/unexpired application and one-time challenge →
Host proof purpose/freshness/signature and HostRef == PersonHostBinding Host →
typed `PersonHostBinding::verify_claims` / `verify_active` → PersonIdentityCredential VC
proof/date → its top-level `IssuedVc` anchor proof, lifecycle and VC binding → Provider
Registry issuer/assurance equality and Service policy → same `person_id`,
`person_authority` and `host_id` in certificate and binding → unique Host/Person/address
constraints → fresh chain-owner-attested PCS currentness for the verified Person/active Host/A0.
`expected_host` also requires the binding's `issuer_host` to be the exact
HostRef/HostKeyBinding pin from the proof.

Only after this succeeds does the Gateway:

- transition the application to `awaiting_mail`, consume the challenge, and store the
  confirmed Host/Person/credential/provider facts;
- create the AddressHostBinding **claims offer** (`HostBindingClaims` with
  `subject_kind:"address"`, the Gateway address issuer, the Host pin, no
  role/scope/workspace, `valid_from` now and `valid_until = valid_from + 365 days`);
- generate a random 32-byte one-time secret, store only its SHA-256 hash, and queue the
  binding/renewal mail to the verified email. The response returns `state:"mail_sent"`,
  `header_secret_expires_at` and `address_host_binding_claims` (the offer the Host must
  accept), but never the secret.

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
  "person_host_binding": { "... same binding confirmed in the QR step ..." },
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
<person_id>
<person_authority>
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
<person_id>
<person_authority>
<mail_signing_did>
<key_agreement_public_key>
```

The signature is unpadded base64url. `mail_signing_did` must decode as an Ed25519
`did:key`; `key_agreement_public_key` must decode as the did-sdk canonical 32-byte
non-zero X25519 key.

Validation order: application is `mail_sent` and not completed → 30-minute secret window →
constant-shape secret hash equality → HostRef/HostKeyBinding self-proof and validity →
stored Host/Person binding matches the QR-confirmed facts → exact PersonHostBinding
(unchanged) → full typed Person chain re-verification with the Gateway Provider policy →
HostExecutionProof freshness/signature over the finalize payload → Host acceptance of the
stored claims → key-agreement possession proof → optional chain-owner HostIdentityStatus
currentness when the anchor source supports it → fresh chain-owner-attested PCS currentness for
the stored Person/active Host → atomically consume the secret and commit.

The Gateway then issues in one round:

- `AddressHostBinding` (`PrincipalHostBinding`, `subject_kind:"address"`, the Gateway
  address issuer, `valid_from..valid_until` exactly 365 days, Host acceptance proof and
  authority proof);
- an `EmailBinding` v2 anchor for `(mail_signing_did, email)` with
  `public_payload = {"did":mail_signing_did,"keyAgreementPublicKey":...}` and
  `subject_host` = the bound Host;
- the `EmailBindingVC` whose `credentialStatus.anchorId` equals that new anchor id.

Response: `status:"bound"|"renewed"`, `binding_kind:"external"`, `application_id`,
`email`, `name`, `host_id`, `host_key_binding_hash`, `person_id`, `person_authority`,
`provider_id`, `address_host_binding`, `address_host_binding_hash`, `email_binding`
(`anchor_id`, `anchor_type`, `mail_signing_did`, `key_agreement_public_key`,
`valid_until`), `email_binding_vc`, `valid_from`, `valid_until`.

The request is single-use. A completed application returns
`409 external_binding_already_completed`; wrong secret → `403
external_binding_secret_invalid`; expired secret → `410
external_binding_header_secret_expired`.

`renew` requires the active binding's exact Host, Person, mail-signing DID and key
agreement public key; it does not move the Address to another Host/Person. The new
AddressHostBinding claims use a fresh validity and hash, the previous AddressHostBinding
record is revoked, and the previous EmailBinding anchor is revoked after the new commit
(a chain-side revoke failure is logged; the old anchor is never made primary again).

Uniqueness is enforced atomically over currently valid external bindings: one active
`AddressHostBinding` per address, one active Host per Person, one active Person per Host.
A Person may have multiple addresses only on the same Host. Violations return conflicts
(`address_already_bound`, `address_has_active_host_binding`,
`host_already_has_active_person`, `person_already_has_active_host`) and create no anchor
or binding. `AddressHostBinding` claims hashes are immutable; repeated bind/renew within
the same second selects the newest unused `valid_from` second so a new hash is issued,
never revived.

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
different Host fail closed. Unbind also requires fresh chain-owner-attested PCS currentness for
the bound `person_id`/`person_authority` and the request HostKey proof; an HIA-only check is not
used.

## TTL and invariant summary

| Fact | TTL / rule |
|---|---|
| Public email-verification ticket | 10 minutes, one-time, name+email bound |
| External-binding application/session and QR challenge | 10 minutes (600 s), one-time |
| Binding-mail header secret | 30 minutes (1800 s), one-time, header only |
| AddressHostBinding / EmailBinding validity | 365 days from claims/anchor issuance |
| HostExecutionProof freshness | issued_at within 300 s (60 s future skew) |
| One active AddressHostBinding per address | enforced in DB transaction |
| One active Host per Person / one active Person per Host | enforced across active external bindings; same Person may hold multiple addresses on that Host |
| HostDID / client proof / client-rebind / internal activation code | rejected or absent from these request types |
| Header secret fallback | none: no body secret, no automatic resend |

## Negative and failure behavior

- Unknown request fields are rejected (`deny_unknown_fields`), including legacy
  `host_did`, `client_proof`, `active_client_id` and `activation_code`.
- Wrong/expired/replayed ticket → `403 email_verification_ticket_invalid`.
- Wrong challenge → `403 external_binding_challenge_invalid`; expired application →
  `410 external_binding_application_expired`; non-pending application → `409
  external_binding_application_not_pending`.
- Wrong proof purpose/signature/freshness → `403 host_execution_proof_*`.
- Person credential/anchor/Provider policy failure → `403 person_identity_rejected`;
  unavailable chain-owner/Registry/trust roots → `503`/`502` and no mail is sent.
- Missing/incorrect header secret, body-only secret fallback (`secret` still is the JSON
  field carrying the header-read value) or expired secret → 403/410 and no artifact.
- Missing header on the App side must fail closed; the Gateway never emits a body secret.
- Unbind with missing `confirmed`, wrong name, wrong Host proof or stale hash fails closed.

## Deliberate limitations (Phase 1)

- This Gateway implements the HTTP protocol, not the App scanner/mail UI. It does not
  provide an App Link/deep link or any same-device fallback.
- The external flow is not available for addresses hosted by this Gateway; those continue
  to use the internal activation/workspace flow.
- The anchor source must support the configured chain-owner Person Provider Registry and
  EmailBindingVC issuance. The lightweight test/embedded anchor source can skip host
  currentness; production requires `chain_anchor` + `host` with a configured Provider
  policy.
- HostIdentityStatus currentness is checked when the anchor source implements it; a Host
  with no registered HostIdentityAnchor is rejected with
  `host_identity_not_registered` rather than silently trusted.
- The legacy grant-based `POST /api/v1/public/external-bindings/address-migration-reissue` route
  is not mounted (404), and its grant-based EmailBindingVC reissue helpers and migration ledger
  were removed. There is no grant-based Person/Host migration path.
- The high-risk external-binding confirm/final/unbind entries require fresh PCS currentness.
  Application status reads and ordinary mail send are not Person-authenticated; the shared
  ordinary Person verifier exists but no Gateway endpoint calls it yet. A `HostCurrentCredential`
  is never accepted as a bearer token.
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
