# Phase 1 external-address binding

This document freezes the Gateway-side HTTP/JSON protocol for public external-address
binding (trust-system upgrade §6). It is independent of the Gateway-internal
`AddressWorkspaceBinding` flow: it creates **no** AIMail workspace, **no** internal
activation code and **no** client-rebind relationship. It does not use an App Link.

The Gateway Address authority issues the final `AddressHostBinding` and the
`EmailBinding` v2 anchor + `EmailBindingVC`. Person credential, PersonHostBinding and
Provider-policy checks use the typed `did-sdk` Person API pinned in `Cargo.toml`
(`did-sdk` branch `aimail-phase1`, commit `adbdda03`), and the chain-owner Person
Provider Registry read provided by chain-sdk (`chain-sdk` branch `aimail-phase1`).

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
constraints. `expected_host` also requires the binding's `issuer_host` to be the exact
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
currentness (required when the anchor source supports it) → atomically consume the secret
and commit.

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
different Host fail closed.

## Host migration: address reissue (`address-migration-policy@v1`)

The Gateway implements the address-authority part of
`docs/DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md` §§7-10 and §9.3. It is an
issuer-side policy; did-sdk only defines the signed grant, and the Gateway remains the
only signer of AddressHostBinding and EmailBindingVC.

`POST /api/v1/public/external-bindings/address-migration-reissue` (public family,
same enable flag as the other external-binding endpoints):

```json
{
  "grant": { "... did-ddk.person-host-migration-grant/v1 ...": "..." },
  "old_address_refs": {
    "email": "alice@external.example",
    "address_host_binding_hash": "blake2b:<old AddressHostBinding hash>",
    "email_binding_anchor_id": "0x<old EmailBinding anchor id>"
  },
  "old_person_identity_credential": { "... only when recovery_authority is the signer ...": "..." },
  "new_host_acceptance": { "... HostExecutionProof ...": "..." }
}
```

### Versioned policy

`address-migration-policy@v1` (`policy_id = address-migration-policy`,
`policy_version = 1`) evaluates only after the cryptographic checks:

- **auto** when the old external binding row is active/unexpired, its
  AddressHostBinding is active and claims-consistent, the EmailBinding anchor is
  current and consistent with the record, the stored EmailBindingVC still names the
  old Host and matches that anchor, and positive validity remains;
- **needs_user** otherwise (`status: "needs_user"`, `fallback: "external_binding"`,
  stable `reason`, `policy_id`, `policy_version`). No row or anchor is changed. The
  App must run the regular external-binding flow (new email challenge + binding-mail
  header secret) instead. The policy version is also recorded in the migration
  ledger and returned on success.

### Authorization and evidence checks

- The grant structure, scope (`address_reissue`), time window and signatures are
  verified by did-sdk's `PersonHostMigrationGrant::verify_active`.
- The old Person-authority signature is verified against
  `grant.old_host.person_authority`; the new Host key signature is mandatory.
- If a `recovery_authority` signature is present, the request must include the old
  Provider-issued `PersonIdentityCredential`. Its still-active IssuedVc anchor, VC
  proof, Provider policy and `person_id` / `person_authority` / `host_id` are checked,
  and the Provider-attested `credentialSubject.recovery_authority` is the did:key used
  to verify the grant signature. A missing claim or credential fails closed.
- The old record must match the signed old Host, old HostKeyBinding hash and old
  Person authority. The old AddressHostBinding claims are parsed and checked against
  the record, its issuer, HostRef, validity and subject address.
- The old EmailBinding anchor is fetched by a fresh nonce, verified with the did-sdk
  `AnchorVerifier` (proof + lifecycle + `EmailBindingClaimVerifier`) against the
  Gateway Host trust roots, and required to belong to this Gateway participant, its
  service id and its issuer Host. The stored EmailBindingVC is decoded and checked for
  type/profile, issuer, holder DID, email, `credentialStatus.anchorId`,
  `subject_host = old_host_id`, and (when present) the Gateway issuer HostRef.
- The new Host must have current HostIdentityStatus from the same chain-owner source
  as final confirmation, with `host_key_binding_hash` in
  `grant.new_host.host_key_binding_hash` and `current_anchor_id =`
  `grant.new_host.host_identity_anchor_id`. A Host with no HIA is rejected; there is
  no self-signed shortcut.
- The old Host is not required to be online; its authority or the recovery_authority
  claim authorizes the move.

### Two-phase new-Host acceptance

The new Host must accept the exact AddressHostBinding claims. The same endpoint is
called twice:

1. Without `new_host_acceptance`: after all checks above return
   `status: "pending_new_host_acceptance"` and
   `address_host_binding_claims` (plus its hash). No state is changed. The claims use
   `subject_kind = "address"`, `subject_id = email`, `host_id = new_host_id`,
   `initial_host_key_binding_hash = new_host HostKeyBinding hash`,
   `issuer_host = Gateway HostRef`, `valid_from <= now`, and `valid_until` equal to
   the **minimum** of the old external row, old AddressHostBinding and EmailBinding
   anchor validity (never extended).
2. The App signs `HostBindingClaims::signing_input()` with the new Host context
   (`host.principal-binding.accept`) and retries with `new_host_acceptance`. The
   Gateway verifies the HostExecutionProof freshness/purpose/payload, then signs the
   new AddressHostBinding with the Gateway Address issuer (did:key authority), never
   with a Host or App key.
3. The new EmailBindingVC is issued for the same preserved anchor with
   `credentialSubject.subject_host = new_host_id` and the same holder DID, email,
   mail-signing DID and key-agreement public key. Policy v1 reuses those address-key
   facts; a future versioned policy may require re-challenge instead.
4. One SQLite transaction revokes the old AddressHostBinding, inserts the new one,
   updates the external address row (new Host/HostKeyBinding/authority/VC, same
   anchor, validity not extended), and writes the replay record. Old
   AddressHostBinding rows stay as history. The host-independent EmailBinding anchor
   is not revoked or recreated. There can be only one active AddressHostBinding per
   address (existing partial unique index) and the transaction rejects any other
   active address on the new Host or any other active address of the same Person.

Success response (`status: "reissued"`) includes:
`policy_id`, `policy_version`, `migration_id`, `email`, `person_id`, `old_host_id`,
`new_host_id`, `new_person_authority`, `old_address_host_binding_hash`,
`old_address_host_binding_revoked: true`, `address_host_binding` (signed PrincipalHostBinding),
`address_host_binding_hash`, `email_binding_anchor_preserved: true`,
`email_binding_anchor_id`, `email_binding_vc`, `valid_from`, `valid_until`.

### Replay, collisions and failure behavior

- `address_migration_records` is keyed by `(migration_id, email_address)`. A retry
  with the same grant/new-Host tuple returns the stored success response idempotently
  without another binding. The same `migration_id` with a different new-Host tuple
  (or a different old Host) → `409 address_migration_replay_conflict`. One grant may
  migrate multiple addresses of the same old Host by calling this endpoint per
  address.
- Invalid/expired/not-yet-valid grants → 403/410 (`migration_grant_invalid`,
  `migration_grant_expired`, `migration_grant_not_yet_valid`); missing
  `address_reissue` scope → 422. Recovery credential failures fail closed.
- Old refs/hash/anchor mismatch while the binding is still active → 409
  (`address_migration_old_address_refs_stale`); an inactive/expired old binding or
  anchor becomes the `needs_user` fallback above.
- Owner collisions → `409 person_already_has_active_address` or
  `409 new_host_already_has_active_address`; the transaction rolls back and the old
  binding remains active.
- Chain/registry unavailability is 503 and never silently degrades to auto.

Limits of this first slice: one old address per request (App loops the same grant
for multiple addresses), no Provider issuance, and no App orchestration. The Gateway
does **not** own PersonIdentityCredential issuance: its production code only verifies
Provider-issued credentials through `person_trust.rs`; `issue_person_identity_credential`
appears only in tests. Provider host-migration reissue remains a Provider responsibility.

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
- This is Phase 1 (“phase1-simple” acceptance) identity; it is not statutory real-name
  verification and introduces no Person registry or relationship anchor type.

## Issuance v2 adoption (EmailBindingVC)

The Gateway now installs an issuer-local, versioned policy for
`credential.email-binding-vc/v1` and routes EmailBindingVC issuance through
did-sdk's unified issuance-v2 policy context:

- policy id: `aimail.gateway.email-binding-issuance-policy`
- policy version: `1`
- covered reasons: `Fresh` and `HostMigrationReissue`
- `ClaimUpgrade`, `Renewal`, legacy `Ordinary`, wrong issuer / issuer Host,
  wrong profile/type, missing predecessor/migration/digest/new-Host metadata,
  non-future or missing expiry, and wrong new-Host binding are denied.
- allowed validity is capped at now + 365 days (fresh anchor validity is not
  extended; migration requests already carry the old remaining validity).
- the registry is issuer-process-local; v2 issuance fails closed without an
  active policy for the exact EmailBindingVC profile.

Fresh issuance (`issue_email_binding_vc`) now builds an `IssuanceRequest` with
`IssuanceOrigin::Fresh`, obtains `AuthorizedIssuance` through
`ProfileReissueDispatcher::authorize_fresh`, and signs via
`DidSdk::issue_fresh_service_vc_v2`. It still creates no top-level IssuedVc
anchor (the credential points at the EmailBinding anchor via
`credentialStatus.anchorId`).

Address-migration reissue now builds the shared `ReissueAuthorization` from the
complete signed grant (`from_host_migration_grant`), a profile-specific
`EmailBindingReissueValidator` checked by
`ProfileReissueDispatcher::authorize_reissue`, and an `IssuanceRequest` with
`IssuanceReason::HostMigrationReissue`. The policy context carries predecessor
`vc_hash`/anchor/issuer, `migration_id`, complete grant digest and
`expected_new_host`. Existing two-phase acceptance, old AddressHostBinding
revocation, preserved EmailBinding anchor and no-double-active-address behavior
are unchanged.

### Receipt finalization and response

Did-sdk's generic v2 receipt is built immediately after issuer signing, before
the EmailBinding-specific Host proof is attached. The Gateway therefore
finalizes the shared `IssuanceReceipt` only after `host_proof` is attached and
after verifying the Host evidence, using `did_sdk::vc_hash(final_vc)`. It does
not emit a pre-proof hash. The response now contains an `issuance_v2` object
when the production chain-sdk source issues the VC:

```json
{
  "issuance_v2": {
    "policy_id": "aimail.gateway.email-binding-issuance-policy",
    "policy_version": 1,
    "issuance_reason": "host_migration_reissue",
    "predecessor": {"vc_hash": "<old EmailBindingVC full hash>", "anchor_id": "0x...", "issuer": "did:web:..."},
    "migration_id": "...",
    "authorization_digest": "blake2b:...",
    "expected_new_host": {"host_id": "...", "host_key_binding_hash": "..."},
    "new_credential": {"vc_hash": "<final post-host-proof vc_hash>", "issuer": "...", "credential_type": "EmailBindingVC"},
    "new_anchor": null,
    "effective_valid_until": 1234567890,
    "receipt": {"... full IssuanceReceipt ...": "..."}
  }
}
```

`new_anchor` is null because EmailBinding reissue keeps the existing
host-independent EmailBinding anchor and creates no new top-level credential
anchor. `new_credential.vc_hash` is the final VC hash after the separate Host
proof is present. The receipt also remains inside the stored migration
`result_json`, so an idempotent retry returns the same receipt. Lightweight test
sources that do not implement v2 issuance return `issuance_v2: null`.

### did-sdk API gap (not edited here)

Gateway adoption cannot use `DidSdk::issue_authorized_v2` directly today for
EmailBinding, for two independent reasons:

1. The generic v2 signer builds/finalizes its receipt from the
   issuer-signed VC and has no profile post-sign hook, so attaching
   `credential.email-binding-vc/v1`'s `host_proof` afterwards invalidates
   `receipt.new_credential.vc_hash`.
2. `issue_authorized_v2` rejects every Reissue when `anchor` is `None` ("reissue
   requires a new credential anchor provider"). EmailBinding reissue preserves
   its EmailBinding anchor referenced through `credentialStatus` and has no new
   IssuedVc anchor to provide.

The Gateway currently uses the shared v2 request, authorization, dispatcher,
validator, policy context and receipt types, signs the exact policy-authorized
request through did-sdk's common issuance body, then attaches Host proof and
finalizes the receipt. Needed did-sdk profile hook (one possible shape):

- `DidSdk::issue_authorized_v2_profile(issuer, authorized, anchor: Option<_>,
  finalize: impl FnOnce(&mut VerifiableCredential) -> Result<(), DidSdkError>) -> Result<IssuanceResult, DidSdkError>`
  where the finalize callback runs after issuer proof but before the receipt is
  built (and anchor may stay `None` for a preserved-anchor profile); or
- make `AuthorizedIssuance::build_receipt` / a `build_receipt_after` finalizer
  public and allow `issue_authorized_v2` to take a profile-specific anchor
  option so the final post-proof `vc_hash` is used.

Until such an API exists, the gateway-side finalized receipt is documented and
must never be replaced by the generic pre-host-proof receipt hash.
