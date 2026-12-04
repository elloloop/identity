# Threat model: non-human identities

This is the threat model for non-human identities as
[ADR-0025](../adr/0025-non-human-identities.md) defines them: accounts that
are not a human's, that hold their own keys and sign in by themselves. It
lists what is worth protecting, who attacks it and how they get in. The
attack matrix then maps every attack to the tests that prove it fails. A
test named here is the regression guard for its row: when a row's defence
changes, its tests change with it in the same commit.

The matrix names guardrails G1 to G13 and decisions as the ADR numbers
them (§1 to §13), and store readings R1 to R14 as the store contract in
`internal/service/non_human_identity_store.go` states them.

## Scope

In scope:

- enrollment of a key;
- the assertion an identity signs, its verification, and its replay store;
- sign-in, renewal and self-rotation;
- the session and access token a sign-in yields;
- the controls over an identity: roles, networks, kill switches, transfer and
  tenant membership;
- the sweeps (dormancy, orphans, expired keys and sessions);
- every human sign-in path, which must keep refusing a non-human identity.

Out of scope:

- the delegated path, where an identity acts for a human with that human's
  consent (ADR-0016). It keeps its own model and tests.
- An identity's runtime and how it guards its private key: identity never
  holds that key.

## Assets

| Asset | Why it matters |
|---|---|
| An identity's enrolled public keys | They alone decide who signs in as the identity. A wrong key is a backdoor. |
| The one-time ids (jti) of accepted assertions | They are what makes an assertion single-use. |
| Sessions and access tokens of an identity | They are bearer authority within the project. |
| An identity's role, tenant roles and memberships | They are what the identity may do once signed in. |
| An identity's status, owner and state (networks, unowned-since, last activity, last rotation) | They decide whether it may sign in at all. |
| The project boundary | No identity, key, session or state crosses it. |
| Audit records | They must show every refusal and success, and hold no secret material. |

## Actors

| Actor | Holds | Wants |
|---|---|---|
| Outsider | Nothing but the network. May know identity ids and key ids, which are not secret. | To sign in as an identity, to deny it service, or to learn which ids exist. |
| Compromised identity key | One private key of one identity. | Persistence beyond the key's revocation, more keys, a wider role, or another identity. |
| Malicious owner | A human session with authority over the identity they own. | Roles above their own, a key nobody controls, or control of identities they do not own. |
| Malicious tenant admin | Owner or admin of one tenant. | Control of identities outside the tenant, or project-level controls. |
| Other project | Full control of another project on the same deployment. | To read or act on this project's identities. |
| Replayer | A copy of an assertion or token seen in transit or in a log. | To use it again, or a variant of it. |
| Network attacker | A position between the identity and identity, or a forged client address. | To get round `allowed_networks` or the rate limits. |

## Entry points

| Entry point | Authentication | Notes |
|---|---|---|
| `SignInNonHumanIdentity` | The assertion alone (no Bearer token) | Unauthenticated by design. Rate-limited per identity and per address. |
| `RenewNonHumanIdentitySession` | The assertion alone, naming `sid` | As for sign-in. |
| `RotateNonHumanIdentityKey` | A rotation assertion alone | As for sign-in. |
| `AddNonHumanIdentityKey` | Bearer: owner, project admin; or operator | The one human approval (§4). |
| Key, session, role, network, suspend and tenant RPCs | Bearer | Through one authorization chokepoint (§8). |
| Operator `Admin*NonHumanIdentity*` RPCs | The admin secret, or a platform admin's token, checked in the handler | Exempt from the Bearer check; each names its project. |
| Human sign-in paths | Varied | Each must refuse a non-human identity. |
| The sweeper | None (internal) | Suspends dormant and orphaned identities, and deletes expired rows. |

## Attack matrix

Status: **holds** means the tests pass today. **finding** means a test
failed and the defect was reported; the row holds once that test passes.
**Fixed upstream** means the fix has landed but the suite that proves it
has not run yet. **Was a finding** means the fix has landed and its tests
pass.
**awaiting** means the tests are written and wait for their run on the
combined branch (the slow suites run once there), or for a surface still
being built, which their skip or failure names.

The tests live in these files:

- `pkg/jwt/non_human_identity_assertion_security_test.go`;
- `pkg/jwt/non_human_identity_key_security_test.go`;
- `internal/repo/conformance/non_human_identity_security.go`: store cases,
  named `NonHumanIdentitySecurity_*` under `TestConformance/<driver>/`;
- `internal/service/non_human_identity_human_paths_security_test.go`;
- `internal/middleware/non_human_identity_auth_security_test.go`;
- `tests/integration/non_human_identity_security_test.go`;
- `tests/integration/non_human_identity_*_realpostgres_test.go`: the whole
  server over the wire (self-service, controls, operator, abuse);
- `internal/service/non_human_identity_*security_test.go` and
  `internal/service/non_human_identity_assertion_calls_fuzz_test.go`;
- `pkg/jwt/non_human_identity_token_confusion_security_test.go` and
  `pkg/jwt/non_human_identity_assertion_fuzz_test.go`;
- `internal/repo/postgres/non_human_identity_delegated_revocation_test.go`.

### A. Forging an assertion (outsider, compromised key)

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| A1 | Random or another key's signature | Signature by the enrolled key only | `TestNonHumanIdentityAssertion_ForgedSignaturesAreRefused` | holds |
| A2 | `alg: none` in any case, signed or not | Only ES256 and EdDSA | `TestNonHumanIdentityAssertion_OnlyTheKeysAlgorithmIsAccepted/*alg_none*` | holds |
| A3 | HS256/384/512 keyed with the public key (DER, PEM, raw point) | No HMAC algorithm exists in the verifier | `…OnlyTheKeysAlgorithmIsAccepted/*HS*_keyed_with_the_public_key_*` | holds |
| A4 | RS256, PS256, ES384, ES512, ES256K, Ed25519, Ed448, case or padding variants | Exact algorithm names | `…OnlyTheKeysAlgorithmIsAccepted/alg_*` | holds |
| A5 | `alg` names the other algorithm than the enrolled key's | The algorithm comes from the stored key, never the header | `…OnlyTheKeysAlgorithmIsAccepted/alg_names_the_other_algorithm_*`, `TestNonHumanIdentitySignIn_AlgorithmComesFromTheStoredKey` | holds (pkg/jwt); awaiting (service) |
| A6 | Key injection through `jwk`, `jku`, `x5u`, `x5c`, `x5t#S256` | Only `alg`, `kid` and `typ` are read; any other header is refused | `TestNonHumanIdentityAssertion_KeyComesOnlyFromEnrollment` | holds |
| A7 | `crit`, `b64: false`, `zip`, `cty` | Refused | `TestNonHumanIdentityAssertion_CriticalExtensionsAreRefused`, `…TypeIsExplicitAndExact/nested_jwt_content_type` | holds |
| A8 | ES256 signature in DER, wrong length, r = s = 0, r = n, s + n | Raw 64-byte R‖S in range | `…ForgedSignaturesAreRefused/der_encoded_signature`, `/zero_r_and_s`, `/r_equal_to_the_order`, `/s_plus_order_overflowing_32_bytes`, `/signature_*_by_one_byte` | holds |
| A9 | High-S ECDSA twin of a used assertion | Accepted as the same signature; the jti makes it a replay | `TestNonHumanIdentityAssertion_HighSTwinIsTheSameAssertion`, `TestNonHumanIdentitySignIn_MalleatedSignatureIsAReplay` | holds (pkg/jwt); awaiting (service) |
| A10 | Non-canonical Ed25519 signature (S + L, flipped R) | Canonical S and R only | `…ForgedSignaturesAreRefused/non_canonical_*` | holds |
| A11 | Claims or header swapped after signing | The signature covers both segments | `…ForgedSignaturesAreRefused/claims_swapped_after_signing`, `/header_swapped_after_signing` | holds |
| A12 | The kid of identity B's key in an assertion whose `sub` is A, signed by B | The key must belong to `sub` | `NonHumanIdentitySecurity_KeySignsOnlyForItsIdentity`, `TestNonHumanIdentitySignIn_KeyOfAnotherIdentityIsRefused` | awaiting (store run, service) |
| A13 | Unverified fields (from reading the assertion before verifying it) trusted beyond choosing the key | Nothing but `sub` and `kid` is read before verification. A forged assertion spends no jti and touches no state. | `TestNonHumanIdentitySignIn_ForgeryChangesNothing` | awaiting |

### B. Token confusion and typing

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| B1 | A rotation assertion used to sign in, or the reverse | Each `typ` verifies only as itself | `…TypeIsExplicitAndExact/rotation_used_to_sign_in`, `/sign_in_used_to_rotate` | holds |
| B2 | `typ` missing, `JWT`, `at+jwt`, abbreviated, or not a string | Exact `typ` | `TestNonHumanIdentityAssertion_TypeIsExplicitAndExact` | holds |
| B3 | A human access token presented as an assertion | RS256, server key, wrong type | `TestNonHumanIdentityAssertion_HumanAccessTokenIsNotAnAssertion`, `TestNonHumanIdentitySignIn_HumanAccessTokenIsNotAnAssertion` | holds; awaiting (service) |
| B4 | An identity-signed token presented as an access token, naming the server's kid | The access verifier uses only server keys | `TestAccessTokenVerifier_RefusesWhatAnIdentityKeySigns` | holds |
| B5 | A sign-in assertion carrying `sid` or `new_key`; a renewal naming a tenant; a rotation without `new_key` | Shape by kind | `TestNonHumanIdentitySignIn_AssertionShapeMatchesTheCall` | awaiting |

### C. Claims, audience and time

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| C1 | `iss` ≠ `sub`, either missing, empty, not a string, or differing in case | `iss` = `sub`, both strings | `TestNonHumanIdentityAssertion_IssuerAndSubjectAreTheKeysIdentity` | holds |
| C2 | `aud` of another project or issuer, the issuer alone, a prefix, a trailing slash, case, empty, null, a number, absent | One exact audience | `TestNonHumanIdentityAssertion_AudienceIsExactlyThisProject` | holds |
| C3 | `aud` array holding the right value plus others, or twice | An array of exactly one | `…AudienceIsExactlyThisProject/array_*` | holds |
| C4 | `exp` more than 60 s after `iat`, `exp` ≤ `iat`, missing, fractional, a string, an exponent, beyond int64, zero or negative | 0 < exp − iat ≤ 60, whole seconds | `TestNonHumanIdentityAssertion_LifetimeIsAtMostAMinuteInWholeSeconds` | holds |
| C5 | `nbf` at or after `exp`, zero, or a string | `nbf` before `exp`, whole seconds | `…LifetimeIsAtMostAMinuteInWholeSeconds/nbf_*` | holds |
| C6 | `iat` an hour ahead, past the 10 s lead, or expired (seconds or a day ago) | The window is judged on the store's clock | `NonHumanIdentitySecurity_WindowIsJudgedOnTheStoreClock`, `TestNonHumanIdentitySignIn_WindowIsTheServersClock` | awaiting |
| C7 | A use refused for its window spends its jti | A refused use records nothing | `NonHumanIdentitySecurity_WindowIsJudgedOnTheStoreClock`, `NonHumanIdentitySecurity_OnlyAnActiveNonHumanIdentitySigns` | awaiting |
| C8 | A jti missing, empty, shorter than 22 or longer than 128 characters, outside the alphabet, or not a string | `^[A-Za-z0-9_-]{22,128}$` | `TestNonHumanIdentityAssertion_JTIHoldsEnoughEntropy` | holds |

### D. Replay (replayer)

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| D1 | The same assertion twice | The jti is single-use per identity, on the store | `NonHumanIdentitySecurity_JTIIsSpentOncePerIdentity`, `TestNonHumanIdentitySignIn_ReplayIsRefused` | awaiting |
| D2 | The same jti signed by the identity's other key | Keyed per identity, not per key | `NonHumanIdentitySecurity_JTIIsSpentOncePerIdentity` | awaiting |
| D3 | One identity spends another identity's jti | A use is per identity | `NonHumanIdentitySecurity_JTIIsSpentOncePerIdentity` | awaiting |
| D4 | Concurrent uses of one jti | Exactly one winner | `NonHumanIdentitySecurity_ConcurrentReplaysHaveOneWinner`, `TestNonHumanIdentitySignIn_OneAssertionHasOneWinner` | awaiting |
| D5 | A rotation refused by its limits, then its jti reused | A refused rotation records nothing | `NonHumanIdentitySecurity_RefusedRotationLeavesItsJTIUnused` | awaiting |

### E. Parsing and encoding

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| E1 | Oversize assertion; deeply nested JSON | 8 KiB limit before parsing | `…OnlyStrictCompactSerializationParses/oversize_claims`, `/deeply_nested_claim` | holds |
| E2 | Duplicate JSON names (`alg`, `typ`, `sub`, `aud`) | Duplicates refused | `…OnlyStrictCompactSerializationParses/duplicate_*` | holds (was a finding) |
| E3 | Names in another case (`Sub`, `TYP`, `ALG` beside `alg`) | Exact-case names | `…/claim_name_in_other_case_*`, `/header_name_in_other_case_typ`, `/duplicate_alg_header_other_case` | holds (was a finding) |
| E4 | CR or LF inside a segment; a trailing newline | Only the base64url alphabet and dots | `…/newline_inside_the_signature`, `/carriage_return_inside_the_signature`, `/trailing_newline` | holds (was a finding) |
| E5 | Trailing data, a second object, a BOM, not JSON, an array, a string, null, a huge number, invalid UTF-8 | One JSON object per segment | `…OnlyStrictCompactSerializationParses/*` | holds |
| E6 | Padding, the standard alphabet, malformed base64, an impossible length | Strict unpadded base64url | `…/padded_base64`, `/standard_base64_alphabet`, `/malformed_base64_in_claims`, `/impossible_base64_length` | holds |
| E7 | JSON serialization, four or five segments, a trailing dot, whitespace, a `Bearer` prefix | Compact serialization, exactly three segments | `…OnlyStrictCompactSerializationParses/*` | holds |

### F. Enrolled keys (malicious owner, compromised key rotating)

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| F1 | An Ed25519 key of small order, which admits forged signatures under RFC 8032's cofactorless check | Small-order points refused at enrollment, at rotation and at verification | `TestEnrolledPublicKey_SmallOrderEd25519KeysAreRefused`, `TestNonHumanIdentityAssertion_SmallOrderKeyAdmitsNoForgery`, `TestEd25519_IdentityKeyAcceptsAForgeryForAnyMessage`, `TestNonHumanIdentityEnrollment_RefusesBadKeysAndAThirdKey/small_order_ed25519`, `TestNonHumanIdentityOperator_HappyPathsAndARevokedGrant`, `TestNonHumanIdentityRotation_LimitsAndReplay` | holds (was a finding); awaiting (service) |
| F2 | Ed25519 with a non-canonical y, or the identity with its sign bit set | Canonical point encoding | `TestEnrolledPublicKey_InvalidEd25519KeysAreRefused/non_canonical_*`, `/identity_with_the_sign_bit_set` | holds (was a finding) |
| F3 | P-256 point off the curve, at infinity, all zero, coordinate = p, compressed, hybrid | A valid uncompressed point | `TestEnrolledPublicKey_InvalidP256KeysAreRefused` | holds |
| F4 | Another curve (secp256k1, P-384, P-521), an RSA key, a key of the other algorithm, curve parameters missing | The key's algorithm exactly | `TestEnrolledPublicKey_InvalidP256KeysAreRefused`, `TestEnrolledPublicKey_InvalidEd25519KeysAreRefused` | holds |
| F5 | Ed25519 of 31 or 33 bytes, empty, with parameters, X25519 | RFC 8410 exactly | `TestEnrolledPublicKey_InvalidEd25519KeysAreRefused` | holds |
| F6 | Non-canonical DER (long-form or indefinite length, a trailing byte), PEM, JWK, garbage | One canonical DER encoding, so uniqueness holds | `TestEnrolledPublicKey_NonCanonicalEncodingsAreRefused` | holds |
| F7 | A private key pasted as the public key | Refused; never stored (G1) | `TestEnrolledPublicKey_NonCanonicalEncodingsAreRefused/pkcs8_private_key` | holds |
| F8 | The same public key enrolled for a second identity, or again after it was revoked | A public key is unique in the project for good | `NonHumanIdentitySecurity_PublicKeyIsEnrolledOnceForGood` | awaiting |
| F9 | A third key, by sequential or concurrent adds | Two keys at most, counted in one step with the insert | `NonHumanIdentitySecurity_ConcurrentAddsCannotPassTheKeyLimit`, `…PublicKeyIsEnrolledOnceForGood`, `TestNonHumanIdentityEnrollment_RefusesBadKeysAndAThirdKey`, `TestNonHumanIdentityEnrollment_ConcurrentAddsStayWithinTwoKeys` | awaiting |
| F10 | Empty ids or a non-positive lifetime | `ErrInvalidArgument` | `NonHumanIdentitySecurity_AddRefusesWhatIsNotAKey` | awaiting |

### G. Rotation (compromised key)

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| G1 | A rotation that adds a key to another identity | Next.IdentityID = Next.CreatedBy = the signer | `NonHumanIdentitySecurity_RotationAddsAKeyOnlyToTheSigner` | awaiting |
| G2 | Repeated rotation to multiply keys | Once in 24 h; never past two keys | `NonHumanIdentitySecurity_RotationIsRateLimited`, `…ConcurrentRotationsHaveOneWinner`, `TestNonHumanIdentityRotation_LimitsAndReplay`, `TestNonHumanIdentityRotation_ConcurrentRotationsHaveOneWinner` | awaiting |
| G3 | Rotation signed with a revoked or expired key, or while `self_rotation` is off | The signing key must work; the setting is checked | `TestNonHumanIdentityRotation_StoppedKeyOrSettingOffIsRefused`, `TestNonHumanIdentityRotation_LimitsAndReplay` | awaiting |

### H. Sessions and renewal

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| H1 | Renewing through a human refresh token | No refresh token; the human refresh path refuses a non-human identity | `TestNonHumanIdentity_HumanRefreshTokenDoesNotRenew`, `TestNonHumanIdentitySignIn_IssuesNoRefreshToken` | finding (fixed upstream); awaiting |
| H2 | Renewing another identity's sid | A session belongs to its identity | `NonHumanIdentitySecurity_SessionBelongsToItsIdentityAndItsLimits` | awaiting |
| H3 | Renewing past the idle or absolute limit; a renewal moving the absolute deadline | Limits stored at creation; renewal never moves `ExpiresAtMs` | `NonHumanIdentitySecurity_SessionBelongsToItsIdentityAndItsLimits` | awaiting |
| H4 | Renewing after the session was revoked as a human's is | Revoked `SessionRecord` ends it | `NonHumanIdentitySecurity_SessionBelongsToItsIdentityAndItsLimits` | awaiting |
| H6 | Renewing after the key was revoked or the identity was killed; another identity's sid; an access token longer than the project allows | Renewal is checked as a sign-in is; `access_token_seconds` | `TestNonHumanIdentitySessions_RenewalEndsWithItsAuthority` | awaiting |
| H7 | A revoked session served from the session cache until its entry expires | The revocation invalidates the cache | `TestNonHumanIdentitySessions_RevocationReachesACachingReplica` | finding (fixed upstream) |
| H5 | Sessions outliving their key: the key revoked, expired, or revoked twice | Revoking a key ends its sessions whether or not it had stopped (R2) | `NonHumanIdentitySecurity_RevokingAStoppedKeyStillEndsItsSessions` | finding (fixed upstream) |

### I. Controls and escalation (malicious owner, tenant admin, other project)

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| I1 | Any method given an identity, key or sid of another project | ErrNotFound; nothing in the other project moves (R14) | `NonHumanIdentitySecurity_ForeignProjectIdentityIsNotFoundAnywhere` | finding (fixed upstream) |
| I2 | A kill switch reaching identities outside its scope, or the owner | Scoped by owner; the owner is untouched | `NonHumanIdentitySecurity_SuspensionEndsSessionsAndUseByOwner` | awaiting |
| I3 | A suspended or inactive identity signing in or renewing | Only an active non-human identity signs | `NonHumanIdentitySecurity_OnlyAnActiveNonHumanIdentitySigns`, `…SuspensionEndsSessionsAndUseByOwner` | awaiting |
| I4 | A key on a human's account | Signs nothing | `NonHumanIdentitySecurity_OnlyAnActiveNonHumanIdentitySigns` | awaiting |
| I5 | An owner raising an identity's role above their own; admin while `allow_admin_roles` is off | Nobody gives a role above their own (G6) | `TestNonHumanIdentityControls_NobodyGivesARoleAboveTheirOwn` | awaiting |
| I6 | An admin-role identity keeping admin power after `allow_admin_roles` is turned off | The setting is enforced at use: authorization and the token's role | `TestNonHumanIdentityControls_AllowAdminRolesIsEnforcedAtUse` | finding |
| I7 | A caller below an identity's role extending its reach: a key, a transfer or its acceptance, a reactivation, wider networks | A lower role may only reduce its power | `TestNonHumanIdentityControls_LowerRoleCannotExtendReach` | finding |
| I8 | A non-human identity acting on another: creating, keys, sessions, role, kill switch, deletion; a non-human tenant admin acting on identities or transferring the tenant | It has authority over no other (§8) | `TestNonHumanIdentityControls_NoAuthorityOverOtherIdentities`, `TestNonHumanIdentityTenantAdmin_HasNoAuthorityOverOtherIdentities` | finding |
| I9 | Ids of another project on any call; the operator acting outside the project it names | Every id is checked against the project (R14) | `TestNonHumanIdentityOperator_StaysInTheProjectItNames`, `NonHumanIdentitySecurity_ForeignProjectIdentityIsNotFoundAnywhere` | awaiting |
| I10 | A session opened by a recovery email changing a control | Recovery holds refuse every state change; reads stay | `TestNonHumanIdentityControls_RecoveryHoldRefusesStateChanges` | finding |
| I11 | Enrolling without authority, without a second factor, from an ended or stale session; the owner not told | The one approval (§4, G2) | `TestNonHumanIdentityEnrollment_RequiresAuthorityAndAFreshSecondFactorSession`, `…_StaleSignInIsRefused`, `…_OwnerIsToldWhenSomeoneElseAddsAKey` | awaiting |
| I12 | Kill switches reaching outside their scope; a run leaving no record of who ran it | Scope by project, owner or tenant; one record per run | `TestNonHumanIdentityControls_KillSwitchScopes` | finding (records) |
| I13 | A tenant session outliving the membership or the tenant, by renewing or by racing the suspension | The membership ending ends the tenant's sessions in the same step; renewal re-checks | `TestNonHumanIdentityTenantSessions_EndWithTheMembership`, `TestNonHumanIdentityTenantSessions_SignInRacingASuspensionLeavesNoSession` | finding |

### J. Lifecycle sweeps

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| J1 | Keeping a dormant identity alive by writing to its account (a rename) | Dormancy counts activity only (R9) | `NonHumanIdentitySecurity_DormancyCountsActivityNotWrites` | finding (fixed upstream) |
| J2 | Reactivating an orphan to escape suspension | The orphan rule applies again; reactivation restarts dormancy only (R9) | `NonHumanIdentitySecurity_ReactivationRestartsDormancyNotOrphanhood` | awaiting |
| J3 | A transfer leaving the orphan mark behind | A change of owner clears it (R8) | `NonHumanIdentitySecurity_TransferEndsOrphanhood` | awaiting |
| J4 | One sweep suspending more than its limit | One limit across orphans and dormancy (R5) | `NonHumanIdentitySecurity_OneLimitBoundsASweep` | finding (fixed upstream) |
| J5 | Results in an order a caller cannot rely on | Ids and sids ascending (R6, R7) | `NonHumanIdentitySecurity_IdsAndSidsComeBackAscending` | finding (fixed upstream) |

### K. Human sign-in paths

Every human path refuses an account of kind `non_human`, even a corrupt row
that holds a human credential.

| # | Path | Tests | Status |
|---|---|---|---|
| K1 | Password, username and password | `TestNonHumanIdentitySignIn_Password`, `TestNonHumanIdentitySignIn_UsernamePassword` | holds |
| K2 | Social: OAuth, native OAuth, hosted OAuth | `TestNonHumanIdentitySignIn_OAuth`, `TestNonHumanIdentitySignIn_NativeOAuth`, `TestNonHumanIdentitySignIn_HostedOAuth` | holds |
| K3 | Email code, magic link | `TestNonHumanIdentitySignIn_EmailCode`, `TestNonHumanIdentitySignIn_MagicLink` | holds |
| K4 | Passkey, TOTP, QR, invitation | `TestNonHumanIdentitySignIn_Passkey`, `TestNonHumanIdentitySignIn_Totp`, `TestNonHumanIdentitySignIn_QR`, `TestNonHumanIdentitySignIn_Invitation` | holds |
| K5 | Recovery email | `TestNonHumanIdentity_RecoveryEmailDoesNotSignIn` | holds |
| K6 | A human refresh token | `TestNonHumanIdentity_HumanRefreshTokenDoesNotRenew` | finding (fixed upstream) |
| K7 | A password reset that would set a password | `TestNonHumanIdentity_PasswordResetSetsNoPassword` | finding (fixed upstream) |
| K8 | Attaching a passkey, social link, phone, TOTP or identity verification | `TestNonHumanIdentityCredentialAttach_Refused` | holds |
| K9 | SCIM: addressing or deprovisioning by id; the directory lookup | `TestRepoSCIMStore_NonHumanIdentitiesHiddenAndCutOff`, `TestDirectory_NeverReturnsNonHumanIdentities` | holds |
| K10 | SAML | Identity serves SAML IdP metadata only and has no SAML sign-in, so nothing can sign in this way. | n/a |

### L. Abuse, network and disclosure

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| L1 | Calling a control RPC with no Bearer token | Only `SignInNonHumanIdentity`, `RenewNonHumanIdentitySession` and `RotateNonHumanIdentityKey` are exempt | `TestNonHumanIdentityRPCs_OnlyAssertionAndOperatorCallsSkipTheBearer`, `TestNonHumanIdentityRPCs_RefuseAMissingBearerBeforeTheHandler`, `TestNonHumanIdentityOperator_RefusesEveryoneButTheOperator` | holds (middleware); awaiting (operator) |
| L2 | Telling an unknown identity from a bad signature, revoked key, suspended identity, replay or wrong audience by the response | One code and one message for every refusal | `TestNonHumanIdentitySignIn_RefusalsAreUniform` | awaiting |
| L3 | Brute force or flooding per identity and per address | Rate limits (G3, G13); a forgery spends nothing of the identity's budget | `TestNonHumanIdentitySignIn_RateLimitedPerIdentity`, `TestNonHumanIdentitySignIn_RateLimitedPerAddress` | awaiting |
| L4 | Signing in from outside `allowed_networks`, or spoofing `X-Forwarded-For` through an untrusted proxy | Trusted client-IP resolution (G12) | `TestNonHumanIdentitySignIn_AllowedNetworksAndAnUntrustedProxy`, `TestNonHumanIdentitySignIn_AllowedNetworksThroughATrustedProxy` | awaiting |
| L5 | Assertions, signatures or key material in audit records or logs | Only reasons and ids are recorded (G11) | `TestNonHumanIdentityAudit_RefusalsHaveReasonsAndNoSecrets` | awaiting |
| L6 | Inputs nobody thought of, in the assertion, the key or the member names | Fuzzing against a strict reference | `FuzzVerifyNonHumanIdentityAssertion`, `FuzzParseNonHumanIdentityPublicKey`, `FuzzNonHumanIdentityAssertionMembers`, `FuzzNonHumanIdentityAssertionCalls` | holds (pkg/jwt); awaiting (service) |

### M. The identity's own token

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| M1 | A non-human identity's access token on a human's own calls (password, email, phone, passkeys, TOTP, recovery email, linked identities, merge, deletion, tenants, projects…) | One default-deny refusal with an allowlist, before the request is read; walked from the descriptor | `TestNonHumanIdentityToken_RefusedOnHumanSelfService`, `TestNonHumanIdentityToken_RoleGatedListIsCurrent` | finding |
| M2 | Its own session calls reaching another account's sessions | They serve its own sessions only | `TestNonHumanIdentitySessions_OwnSessionRPCsTouchOnlyItsOwn` | finding (NOT_FOUND code) |
| M3 | A token without `kind` or `project`, or with them altered | Every token carries both, under the signature | `TestAccessTokens_CarryTheirKind`, `TestAccessToken_KindIsCoveredByTheSignature` | holds (pkg/jwt); awaiting |
| M4 | A delegated token as a session token or the reverse; an identity's session standing as the delegating human; a delegated grant outliving its human's authority | Separate profiles; the human's own live, recent session; triggers on users | `TestDelegatedToken_IsNotASessionToken`, `TestNonHumanSessionToken_IsNotADelegatedToken`, `TestNonHumanIdentitySession_CannotActAsTheDelegatingHuman`, `TestDelegatingHuman_NeedsTheirOwnLiveRecentSession`, `TestDelegatedGrantsEndWithTheirHumansAuthority` | holds; awaiting (Postgres) |
| M5 | An identity's token or assertion used in another project | The project guard and the audience | `TestNonHumanIdentityOperator_StaysInTheProjectItNames` | awaiting |
| M6 | Client headers or gRPC metadata naming a kind or a role (`X-Authenticated-Kind`, `X-Authenticated-Role`), with an identity's token, a human's or none | A caller's kind and role come only from the verified token (or, on the gRPC bridge, the account) | `TestNonHumanIdentityGate_IgnoresIdentityHeaders`, `TestSpoofedIdentityHeaders_ChangeNothingForANonHumanIdentity`, `…_ChangeNothingWithoutAToken`, `…_DoNotRaiseAHumansRole`, `TestSpoofedIdentityMetadata_ChangeNothingOnTheBridge` | finding (gate reads headers) |
| M7 | A validly signed token of a kind the server does not know | The gate decides by kind, default-deny | `TestTokenOfAnUnknownKind_IsRefused` | finding |
| M8 | An admin-role identity reaching another identity through the generic user-admin calls (reactivating one the kill switch suspended, deactivating or deleting one) | No non-human caller acts on a non-human target through any call | `TestNonHumanIdentityAdmin_GenericUserAdminCannotReachOtherIdentities` | finding |
| M9 | An invitation granting owner, or a role above its inviter's; an identity inviting above member | Invitations never grant owner; at most the inviter's effective role; an identity invites as member | `TestInvitations_GrantNoRoleAboveTheInviters` | finding |
| M10 | A machine issuing a credential for a human: a reset token, a temporary password, a setup link | Off the identity's allowlist and refused in the service | `TestNonHumanIdentityAdmin_IssuesNoCredentialForAHuman` | finding |

### N. What v6.0.0 removed

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| N1 | Calling a machine-registration RPC or the v5 key service | They are gone (404) | `TestRemovedSurfaces_AreGone` | awaiting |
| N2 | Booting with a removed variable and running without the setting it named | Boot refuses, naming the replacement | `TestRemovedEnvironmentVariables_RefuseBoot` | awaiting |
| N3 | A relabel of `users.kind` revoking every delegated grant, or dropping the triggers that revoke them | The relabel leaves the triggers firing and the grants live | `TestDelegatedGrantsEndWithTheirHumansAuthority` | awaiting (step D) |

### O. Per-project policy: cooldowns, guess budgets and trackers

Projects share nothing, so the policy a project sets, and the counts that
enforce it, belong to that project: whoever can make one project send to an
address or take a guess at one of its codes must not be able to hold back,
or use up the budget of, another project's. These rows cover the humans' paths
the policy governs.

| # | Attack | Defence | Tests | Status |
|---|---|---|---|---|
| O1 | Using one project to keep another project's mail from an address (a send to the address every few seconds, the shortest wait a project may choose, so that a shared per-address wait never opens) | There is no shared wait: each cooldown is keyed by project, so a project's sends hold back that project's own and nobody else's | `TestPolicy_OneProjectsSendsNeverHoldBackAnothers`, `TestPolicy_EmailCooldownIsEachProjectsOwnAndKeyedByProject` | holds |
| O2 | Guessing at emailed and texted codes without end, by asking for a new code each time (the per-code cap resets with each code) | A budget of wrong guesses per address per hour in the project, across every code sent to the address there (`lifetimes.code_guess_budget`, default 20, held to the operator's bounds). The first wrong guess opens a fixed window; once spent, further verification for that address in that project is refused until the window ends, even the right code, and the first refusal of a window is audited. The count is keyed by project, because codes are: guesses in one project spend none of another's | `TestCodeGuessBudget_ResendingAnEmailedCodeDoesNotResetIt`, `TestCodeGuessBudget_ResendingAPhoneCodeDoesNotResetIt`, `TestCodeGuessBudget_ResendingARecoveryEmailCodeDoesNotResetIt`, `TestCodeGuessBudget_IsEachProjectsOwn`, `TestCodeGuessBudget_IsHeldToTheOperatorsBounds` | holds |
| O3 | Filling a cooldown or budget tracker with throwaway keys so a live entry is forgotten and its limit lifts | Each project has a store of its own, so a project filling its store forgets only its own keys; the number of projects held is bounded and the least recently active project's store makes room. Within a store, entries past their own window go first and then the least recently used, in O(log n) with no scan under the lock. A guess handed back (a right guess, or one with no code pending) that empties an address's count deletes the entry, so probing addresses holds no slot | `TestKeyCooldown_OneProjectFillingItsStoreLeavesAnothersKeysInPlace`, `TestGuessBudget_OneProjectFillingItsStoreLeavesAnothersSpentBudgetInPlace`, `TestGuessBudget_TheLeastActiveProjectsStoreMakesRoom`, `TestKeyCooldown_AFullTrackerKeepsItsLiveKeys`, `TestKeyCooldown_AFullTrackerOfLiveKeysDropsTheLeastRecentlyUsed`, `TestBoundedStore_ExpiredGoBeforeLive`, `TestGuessBudget_ARefundThatEmptiesTheCountForgetsTheAddress` | holds inside a project; partial across them (see the residual risk) |

## Residual risks

- **A stolen key can rotate once.** Its holder can add one key before the
  owner acts. The owner is emailed, the overlap window bounds the old key,
  and revoking either key ends the sessions that key opened. This is
  accepted in ADR-0025 §5.
- **Identity ids and key ids are not secrets.** Sign-in refusals are
  uniform (L2), so knowing an id gives an attacker nothing to probe with.
- **A high-S twin of an assertion verifies.** It cannot be used, because
  the jti is spent (A9).
- **Sessions survive a change of the session policy.** They keep the limits
  they opened under (ADR-0025 §7). The kill switch ends them when that
  matters.
- **No shared floor on the mail to one address.** Each project's cooldown is
  its own, so the mail one address receives is the sum of what every project
  sends it, at up to one message per project per cooldown (5 seconds at the
  least). A shared per-address floor would cap that sum, but any shared wait
  can be kept closed by a caller who has one project send to the address every
  few seconds, which silently stops every other project's password resets and
  verifications to it. That is worse than the flood it prevents, so there is
  none. The amount of mail is bounded by the number of projects (an operator
  creates them, or lets owners with `console.self_service_projects`), the
  request rate limits per client, and each project's own cooldown.
- **The guess budget can be spent by someone else, in one project.** The budget
  is per address in a project, so a caller who guesses wrong at an address's
  codes there ends that address's code sign-in in that project for the rest of
  the hour. It reaches no other project. This is the same trade the per-code
  cap makes (a wrong guess can burn a code) at a wider scale, and it is
  accepted because the alternative is unbounded guessing. Password and passkey
  sign-in are not affected.
- **Tracker capacity is bounded per project, and in projects.** Each project's
  cooldown and guess keys live in a store of 10,000 keys, and the server holds
  at most 200 projects' stores. A project that makes the server track more live
  keys than its share within their windows frees its own oldest keys early, and
  no one else's. Someone who owns, or can make active, more than 200 projects
  can push out the store of the least recently active project and with it that
  project's spent budgets; that needs the projects, and activity in each, and
  is the limit of what a fixed amount of memory can promise. Probing an address
  that has no pending code takes a slot only for the moment of the probe.
- **The trackers are per replica.** The cooldowns and the guess budget live in
  memory in each replica, so N replicas allow up to N times a limit. A shared
  store is the way past that; it is not built.
