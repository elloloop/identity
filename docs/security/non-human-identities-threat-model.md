# Threat model: non-human identities

This is the threat model for non-human identities as
[ADR-0025](../adr/0025-non-human-identities.md) defines them: accounts that
are not a human's, that hold their own keys and sign in by themselves. It
lists what is worth protecting, who attacks it and how they get in. The
attack matrix then maps every attack to the tests that prove it fails. A
test named here is the regression guard for its row: when a row's defence
changes, its tests change with it in the same commit.

The matrix names guardrails G1 to G13 and decisions as the ADR numbers
them (§1 to §13). What a tenant may ask of non-human identities, and what
becomes of one that is a tenant's own, is decided in
[ADR-0028](../adr/0028-one-account-many-ways-in.md).

## Scope

In scope:

- enrollment of a key;
- the assertion an identity signs, its verification, and its replay store;
- sign-in, renewal and self-rotation;
- the session and access token a sign-in yields;
- the controls over an identity: roles, networks, kill switches, transfer and
  tenant membership;
- a tenant's rule over the non-human identities that work in it, and the
  identities that are a tenant's own;
- the sweeps (dormancy, orphans, expired keys and sessions);
- every human sign-in path, which must keep refusing a non-human identity.

Out of scope:

- programs that act for somebody, also as a non-human identity, after a human
  said yes. They have their own grants, tokens and tests, in `internal/grant`
  and `tests/ways`. Row M4 holds them apart from what is here.
- An identity's runtime and how it guards its private key: identity never
  holds that key.

## Assets

| Asset | Why it matters |
|---|---|
| An identity's enrolled public keys | They alone decide who signs in as the identity. A wrong key is a backdoor. |
| The one-time ids (jti) of accepted assertions | They are what makes an assertion single-use. |
| Who added a key, and the day of the first key it came from | A tenant's own identity stands with whoever added its key, and a tenant's rule judges the key by its age. |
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
| An admin who left | A copy of a key they added to a tenant's own identity. | To go on working in the tenant after they are out. |
| Other project | Full control of another project on the same deployment. | To read or act on this project's identities. |
| Replayer | A copy of an assertion or token seen in transit or in a log. | To use it again, or a variant of it. |
| Network attacker | A position between the identity and identity, or a forged client address. | To get round `allowed_networks` or the rate limits. |

## Entry points

| Entry point | Authentication | Notes |
|---|---|---|
| `SignInNonHumanIdentity` | The assertion alone (no Bearer token) | Unauthenticated by design. Rate-limited per identity and per address. |
| `RenewNonHumanIdentitySession` | The assertion alone, naming `sid` | As for sign-in. |
| `RotateNonHumanIdentityKey` | A rotation assertion alone | As for sign-in. |
| `AddNonHumanIdentityKey` | Bearer: the owner; for a tenant's own identity an admin of the tenant with the duty `non_human` | The one human approval (§4). It takes a recent proof with two steps. |
| Key, session, role, network, suspend and tenant RPCs | Bearer | The table every call goes through says who may call it, before any handler (§8). |
| `*Project*NonHumanIdentity*` RPCs | Bearer: an admin of the project | A change takes a recent proof. |
| `Admin*NonHumanIdentity*` RPCs | A platform admin's token | Each names its project, and a change takes a recent proof. The server's admin secret opens none of them. |
| `SetTenantRule` | Bearer: an owner or admin of the tenant with the duty `security` | Sets what the tenant asks of non-human identities. |
| Human sign-in paths | Varied | Each must refuse a non-human identity. |
| The sweeper | None (internal) | Suspends dormant identities and those nobody answers for, and deletes expired rows. |

## Attack matrix

A row holds while the tests it names pass. They run with every change.

The tests live in these places:

- `pkg/jwt/non_human_identity_*_test.go`: the assertion, the enrolled key and
  the token, with their fuzz tests;
- `internal/nonhuman/`: sign-in, renewal, rotation, keys, controls and sweeps,
  against a real database;
- `internal/store/`: each statement alone, two at once where it matters;
- `internal/gate/`: who may call what;
- `internal/service/non_human_identity_*_test.go`: the human paths and the
  policies of a project;
- `internal/middleware/` and `identityserver/`: tokens and headers at the
  edge;
- `tests/ways/`: the journeys, among them the attacks, against a running
  server.

### A. Forging an assertion (outsider, compromised key)

| # | Attack | Defence | Tests |
|---|---|---|---|
| A1 | Random or another key's signature | Signature by the enrolled key only | `TestNonHumanIdentityAssertion_ForgedSignaturesAreRefused` |
| A2 | `alg: none` in any case, signed or not | Only ES256 and EdDSA | `TestNonHumanIdentityAssertion_OnlyTheKeysAlgorithmIsAccepted/*alg_none*` |
| A3 | HS256/384/512 keyed with the public key (DER, PEM, raw point) | No HMAC algorithm exists in the verifier | `…OnlyTheKeysAlgorithmIsAccepted/*HS*_keyed_with_the_public_key_*` |
| A4 | RS256, PS256, ES384, ES512, ES256K, Ed25519, Ed448, case or padding variants | Exact algorithm names | `…OnlyTheKeysAlgorithmIsAccepted/alg_*` |
| A5 | `alg` names the other algorithm than the enrolled key's | The algorithm comes from the stored key, never the header | `…OnlyTheKeysAlgorithmIsAccepted/alg_names_the_other_algorithm_*`, `TestVerified` |
| A6 | Key injection through `jwk`, `jku`, `x5u`, `x5c`, `x5t#S256` | Only `alg`, `kid` and `typ` are read; any other header is refused | `TestNonHumanIdentityAssertion_KeyComesOnlyFromEnrollment` |
| A7 | `crit`, `b64: false`, `zip`, `cty` | Refused | `TestNonHumanIdentityAssertion_CriticalExtensionsAreRefused`, `…TypeIsExplicitAndExact/nested_jwt_content_type` |
| A8 | ES256 signature in DER, wrong length, r = s = 0, r = n, s + n | Raw 64-byte R‖S in range | `…ForgedSignaturesAreRefused/der_encoded_signature`, `/zero_r_and_s`, `/r_equal_to_the_order`, `/s_plus_order_overflowing_32_bytes`, `/signature_*_by_one_byte` |
| A9 | High-S ECDSA twin of a used assertion | Accepted as the same signature; the jti makes it a replay | `TestNonHumanIdentityAssertion_HighSTwinIsTheSameAssertion`, `TestAnAssertionOpensOnce` |
| A10 | Non-canonical Ed25519 signature (S + L, flipped R) | Canonical S and R only | `…ForgedSignaturesAreRefused/non_canonical_*` |
| A11 | Claims or header swapped after signing | The signature covers both segments | `…ForgedSignaturesAreRefused/claims_swapped_after_signing`, `/header_swapped_after_signing` |
| A12 | The kid of identity B's key in an assertion whose `sub` is A, signed by B | The key must belong to `sub` | `TestVerified` |
| A13 | Unverified fields (from reading the assertion before verifying it) trusted beyond choosing the key | Nothing but `sub` and `kid` is read before verification. A forged assertion spends no jti and touches no state. | `TestSigned` |

### B. Token confusion and typing

| # | Attack | Defence | Tests |
|---|---|---|---|
| B1 | A rotation assertion used to sign in, or the reverse | Each `typ` verifies only as itself | `…TypeIsExplicitAndExact/rotation_used_to_sign_in`, `/sign_in_used_to_rotate` |
| B2 | `typ` missing, `JWT`, `at+jwt`, abbreviated, or not a string | Exact `typ` | `TestNonHumanIdentityAssertion_TypeIsExplicitAndExact` |
| B3 | A human access token presented as an assertion | RS256, server key, wrong type | `TestNonHumanIdentityAssertion_HumanAccessTokenIsNotAnAssertion` |
| B4 | An identity-signed token presented as an access token, naming the server's kid | The access verifier uses only server keys | `TestAccessTokenVerifier_RefusesWhatAnIdentityKeySigns` |
| B5 | A sign-in assertion carrying `sid` or `new_key`; a renewal naming a tenant; a rotation without `new_key` | Shape by kind | `TestVerified`, `TestSignInIsRefused`, `TestRenew` |

### C. Claims, audience and time

| # | Attack | Defence | Tests |
|---|---|---|---|
| C1 | `iss` ≠ `sub`, either missing, empty, not a string, or differing in case | `iss` = `sub`, both strings | `TestNonHumanIdentityAssertion_IssuerAndSubjectAreTheKeysIdentity` |
| C2 | `aud` of another project or issuer, the issuer alone, a prefix, a trailing slash, case, empty, null, a number, absent | One exact audience | `TestNonHumanIdentityAssertion_AudienceIsExactlyThisProject` |
| C3 | `aud` array holding the right value plus others, or twice | An array of exactly one | `…AudienceIsExactlyThisProject/array_*` |
| C4 | `exp` more than 60 s after `iat`, `exp` ≤ `iat`, missing, fractional, a string, an exponent, beyond int64, zero or negative | 0 < exp − iat ≤ 60, whole seconds | `TestNonHumanIdentityAssertion_LifetimeIsAtMostAMinuteInWholeSeconds` |
| C5 | `nbf` at or after `exp`, zero, or a string | `nbf` before `exp`, whole seconds | `…LifetimeIsAtMostAMinuteInWholeSeconds/nbf_*` |
| C6 | `iat` an hour ahead, past the 10 s lead, or expired (seconds or a day ago) | The window is judged on the server's clock, again as the assertion is used | `TestStillHolds` |
| C7 | A use refused for its window, its key or its identity spends its jti | Only an assertion that holds is used; a refusal before that records nothing | `TestVerified`, `TestSigned`, `TestNonHumanAssertionsUse` |
| C8 | A jti missing, empty, shorter than 22 or longer than 128 characters, outside the alphabet, or not a string | `^[A-Za-z0-9_-]{22,128}$` | `TestNonHumanIdentityAssertion_JTIHoldsEnoughEntropy` |

### D. Replay (replayer)

| # | Attack | Defence | Tests |
|---|---|---|---|
| D1 | The same assertion twice | The jti is single-use per identity, in the database | `TestAnAssertionOpensOnce`, `TestNonHumanAssertionsUse`, `TestANonHumanIsRefused` |
| D2 | The same jti signed by the identity's other key | Kept per identity, not per key | `TestNonHumanAssertionsUse` |
| D3 | One identity spends another identity's jti | A use is per identity and project | `TestNonHumanAssertionsUse` |
| D4 | Concurrent uses of one jti | Exactly one winner | `TestNonHumanAssertionsUse`, `TestAnAssertionOpensOnce`, `TestSigned` |
| D5 | A rotation refused by its limits, then its assertion sent again | It makes no key then either: the limits are asked again, and a used assertion is refused | `TestRotateIsRefused` |

### E. Parsing and encoding

| # | Attack | Defence | Tests |
|---|---|---|---|
| E1 | Oversize assertion; deeply nested JSON | 8 KiB limit before parsing | `…OnlyStrictCompactSerializationParses/oversize_claims`, `/deeply_nested_claim` |
| E2 | Duplicate JSON names (`alg`, `typ`, `sub`, `aud`) | Duplicates refused | `…OnlyStrictCompactSerializationParses/duplicate_*` |
| E3 | Names in another case (`Sub`, `TYP`, `ALG` beside `alg`) | Exact-case names | `…/claim_name_in_other_case_*`, `/header_name_in_other_case_typ`, `/duplicate_alg_header_other_case` |
| E4 | CR or LF inside a segment; a trailing newline | Only the base64url alphabet and dots | `…/newline_inside_the_signature`, `/carriage_return_inside_the_signature`, `/trailing_newline` |
| E5 | Trailing data, a second object, a BOM, not JSON, an array, a string, null, a huge number, invalid UTF-8 | One JSON object per segment | `…OnlyStrictCompactSerializationParses/*` |
| E6 | Padding, the standard alphabet, malformed base64, an impossible length | Strict unpadded base64url | `…/padded_base64`, `/standard_base64_alphabet`, `/malformed_base64_in_claims`, `/impossible_base64_length` |
| E7 | JSON serialization, four or five segments, a trailing dot, whitespace, a `Bearer` prefix | Compact serialization, exactly three segments | `…OnlyStrictCompactSerializationParses/*` |

### F. Enrolled keys (malicious owner, compromised key rotating)

| # | Attack | Defence | Tests |
|---|---|---|---|
| F1 | An Ed25519 key of small order, which admits forged signatures under RFC 8032's cofactorless check | Small-order points refused at enrollment, at rotation and at verification | `TestEnrolledPublicKey_SmallOrderEd25519KeysAreRefused`, `TestNonHumanIdentityAssertion_SmallOrderKeyAdmitsNoForgery`, `TestEd25519_IdentityKeyAcceptsAForgeryForAnyMessage`, `TestReadKey`, `TestRotateIsRefused` |
| F2 | Ed25519 with a non-canonical y, or the identity with its sign bit set | Canonical point encoding | `TestEnrolledPublicKey_InvalidEd25519KeysAreRefused/non_canonical_*`, `/identity_with_the_sign_bit_set` |
| F3 | P-256 point off the curve, at infinity, all zero, coordinate = p, compressed, hybrid | A valid uncompressed point | `TestEnrolledPublicKey_InvalidP256KeysAreRefused` |
| F4 | Another curve (secp256k1, P-384, P-521), an RSA key, a key of the other algorithm, curve parameters missing | The key's algorithm exactly | `TestEnrolledPublicKey_InvalidP256KeysAreRefused`, `TestEnrolledPublicKey_InvalidEd25519KeysAreRefused` |
| F5 | Ed25519 of 31 or 33 bytes, empty, with parameters, X25519 | RFC 8410 exactly | `TestEnrolledPublicKey_InvalidEd25519KeysAreRefused` |
| F6 | Non-canonical DER (long-form or indefinite length, a trailing byte), PEM, JWK, garbage | One canonical DER encoding, so uniqueness holds | `TestEnrolledPublicKey_NonCanonicalEncodingsAreRefused` |
| F7 | A private key pasted as the public key | Refused; never stored (G1) | `TestEnrolledPublicKey_NonCanonicalEncodingsAreRefused/pkcs8_private_key` |
| F8 | The same public key enrolled for a second identity, or again after it was revoked | A public key is unique in the project for good | `TestPlace`, `TestAddKey`, `TestNonHumanKeysByPublicKey` |
| F9 | A third key, by sequential or concurrent adds | Two keys at most, counted under the lock of the identity | `TestPlace`, `TestAddKey`, `TestAddingAKeyWhileItsHumanLeaves/two_keys_for_the_last_free_place` |
| F10 | An empty key, one of an unknown algorithm, or a lifetime past the longest allowed | Refused with INVALID_ARGUMENT | `TestReadKey`, `TestLongestKey`, `TestAddKeyEnds` |

### G. Rotation (compromised key)

| # | Attack | Defence | Tests |
|---|---|---|---|
| G1 | A rotation that adds a key to another identity | The next key belongs to the identity that signed | `TestRotate`, `TestRotateIsRefused` |
| G2 | Repeated rotation to multiply keys | Once in 24 h; never past two keys | `TestMayRotate`, `TestRotate/two_at_once_are_one_after_the_other`, `TestRotateIsRefused` |
| G3 | Rotation signed with a revoked or expired key, or while `self_rotation` is off | The signing key must work; the setting is checked | `TestRotateIsRefused`, `TestSigned` |

### H. Sessions and renewal

| # | Attack | Defence | Tests |
|---|---|---|---|
| H1 | Renewing through a human refresh token | A non-human identity's session has no refresh token to give | `TestAnIdentityHasASessionLikeAnyOther` |
| H2 | Renewing another identity's sid | A session belongs to its identity | `TestStillOpen`, `TestNonHumanSessionsLock` |
| H3 | Renewing past the idle or absolute limit; a renewal moving the absolute deadline | Limits kept with the session as it opened; a renewal never moves its last day | `TestRenew`, `TestStillOpen`, `TestNonHumanSessionsRenewed` |
| H4 | Renewing after the session was revoked as a human's is | A session that ended is not renewed | `TestStillOpen`, `TestNonHumanSessionsLive` |
| H5 | Sessions outliving their key: the key revoked, expired, or revoked twice | Revoking a key ends its sessions whether or not it had stopped | `TestRevokeKey`, `TestAKeyThroughItsLife` |
| H6 | Renewing after the key was revoked or the identity was killed; another identity's sid; an access token longer than the project allows | Renewal is checked as a sign-in is; `access_token_seconds` | `TestRenew`, `TestSigned`, `TestToken`, `TestNoSessionOutlivesItsKey` |
| H7 | A revoked session served from the session cache until its entry expires | The revocation invalidates the cache | `TestANonHumanSessionThatEndedIsRefusedByAServerThatRememberedIt` |

### I. Controls and escalation (malicious owner, tenant admin, other project)

| # | Attack | Defence | Tests |
|---|---|---|---|
| I1 | Any method given an identity, key or sid of another project | It is not there; nothing in the other project moves | `TestNonHumanAccountsGet`, `TestNonHumanDoorsAt`, `TestRowsAreHeldToTheirProject` |
| I2 | A kill switch reaching identities outside its scope, or the owner | Scoped by project, owner or tenant; the owner is untouched | `TestSuspend`, `TestSuspendingManyAtOnce`, `TestNonHumanAccountsSuspend` |
| I3 | A suspended or inactive identity signing in or renewing | Only an active non-human identity signs | `TestSigned`, `TestVerified`, `TestWhoSuspendsAndWhoBringsBack` |
| I4 | A key on a human's account | Signs nothing | `TestVerified` |
| I5 | An owner raising an identity's role above their own; admin while `allow_admin_roles` is off | Nobody gives a role above their own (G6) | `TestMayGive`, `TestWhoeverGivesARoleIsAsked`, `TestSetRole` |
| I6 | An admin-role identity keeping admin power after `allow_admin_roles` is turned off | The setting is enforced at use: authorization and the token's role | `TestEffectiveRole`, `TestSetRole` |
| I7 | A caller below an identity's role extending its reach: a key, a transfer or its acceptance, a reactivation, wider networks | A lower role may only reduce its power | `TestMayReach`, `TestAnIdentityIsNoWayUpwards`, `TestSomebodyWidensANonHuman` |
| I8 | A non-human identity acting on another: creating, keys, sessions, role, kill switch, deletion; a non-human tenant admin acting on identities or transferring the tenant | It has authority over no other (§8) | `TestNoNonHumanIdentityManagesAnother`, `TestWhatANonHumanIdentityMayCall` |
| I9 | Ids of another project on any call; an operator acting outside the project they name | Every id is looked for in the project of the call | `TestStaffCallsNameTheirProject`, `TestNonHumanAccountsGet` |
| I10 | A session opened by a recovery email changing a control | Recovery holds refuse every state change; reads stay | `TestCallerMayAsk` |
| I11 | Enrolling without authority, without a second factor, from an ended or stale session; the owner not told | The one approval (§4, G2) | `TestMayEnrol`, `TestAddKey`, `TestTold` |
| I12 | Kill switches reaching outside their scope; a run leaving no record of who ran it | Scope by project, owner or tenant; one record per run | `TestSuspend` |
| I13 | A tenant session outliving the membership or the tenant, by renewing or by racing the suspension | The membership ending ends the tenant's sessions in the same step; renewal re-checks | `TestLeft`, `TestTenantSuspended`, `TestSignInIsRefused` |

### J. Lifecycle sweeps

| # | Attack | Defence | Tests |
|---|---|---|---|
| J1 | Keeping a dormant identity alive by writing to its account (a rename) | Dormancy counts activity only | `TestSweepIdle`, `TestNonHumanAccountsActive` |
| J2 | Reactivating an identity nobody answers for, to escape suspension | The sweep finds it again; waking one restarts the time of dormancy only | `TestReactivate`, `TestSweepIdle` |
| J3 | A transfer leaving the mark that nobody answers for it, or the keys of the owner before | A change of owner clears the mark and stops the keys and sessions | `TestAccept`, `TestHandOver`, `TestAnIdentityChangesHands` |
| J4 | One sweep suspending more than its limit | It works in batches of one size, each its own transaction | `TestSweepIdle`, `TestNonHumanAccountsSuspendIdle` |
| J5 | Two sweeps at once suspending one identity twice | Exactly one winner, and one record | `TestSweepIdle`, `TestTheSweeps` |

### K. Human sign-in paths

Every human path refuses an account of kind `non_human`, even a corrupt row
that holds a human credential.

| # | Path | Tests |
|---|---|---|
| K1 | Password, username and password | `TestUsable`, `TestMaySignIn`, `TestOpenRefuses` |
| K2 | Social: OAuth, native OAuth, hosted OAuth | `TestMaySignIn`, `TestOpenRefuses` |
| K3 | Email code, magic link | `TestSilent`, `TestMaySignIn` |
| K4 | Passkey, TOTP, QR, invitation | `TestMaySignIn`, `TestOpenRefuses`, `TestMayPasskey`, `TestBeginAuthenticatorIsForPeople` |
| K5 | An address that only gets an account back | `TestSilent`, `TestMaySignIn` |
| K6 | A human refresh token | `TestAnIdentityHasASessionLikeAnyOther` |
| K7 | A password reset that would set a password | `TestMayReset` |
| K8 | Attaching a passkey, social link, phone, TOTP or identity verification | `TestMayPasskey`, `TestBeginAuthenticatorIsForPeople`, `TestWhatANonHumanIdentityMayCall` |
| K9 | SCIM, which reaches only the people its directory made; the directory lookup | `TestTheProjectsDirectoryReachesOnlyItsOwn`, `TestDirectoryPeopleByID`, `TestLookupUsers` |
| K10 | A proof of any way, a tenant's own connection among them, that ends at such an account or that such an account starts | `TestMayStart`, `TestSilent`, `TestOpenRefuses` |

### L. Abuse, network and disclosure

| # | Attack | Defence | Tests |
|---|---|---|---|
| L1 | Calling a control RPC with no Bearer token | Only `SignInNonHumanIdentity`, `RenewNonHumanIdentitySession` and `RotateNonHumanIdentityKey` ask for none | `TestTheTableDecidesAsWritten`, `TestServiceAdmitNobody` |
| L2 | Telling an unknown identity from a bad signature, revoked key, suspended identity, replay or wrong audience by the response | One code and one message for every one of these; the reason is in the log and the audit list only. Only a program whose signature held hears more: that it asks too often, or why its next key was not taken | `TestAnswer` |
| L3 | Brute force or flooding per identity and per address | Rate limits (G3, G13); a forgery spends nothing of the identity's budget | `TestSigned`, `TestBuildRateLimits_NonHumanIdentityCallsAreLimitedPerAddress` |
| L4 | Signing in from outside `allowed_networks`, or spoofing `X-Forwarded-For` through an untrusted proxy | Trusted client-IP resolution (G12) | `TestStillHolds`, `TestANonHumanIsRefused`, `TestClientIP_TrustedPeer_HonorsXFF`, `TestClientIP_UntrustedPeer_IgnoresXFF` |
| L5 | Assertions, signatures or key material in audit records or logs | Only reasons and ids are recorded (G11) | `TestSigned` |
| L6 | Inputs nobody thought of, in the assertion, the key or the member names | Fuzzing against a strict reference | `FuzzVerifyNonHumanIdentityAssertion`, `FuzzParseNonHumanIdentityPublicKey`, `FuzzNonHumanIdentityAssertionMembers` |

### M. The identity's own token

| # | Attack | Defence | Tests |
|---|---|---|---|
| M1 | A non-human identity's access token on a human's own calls (password, email, phone, passkeys, TOTP, recovery email, linked identities, merge, deletion, tenants, projects…) | One default-deny refusal with an allowlist, before the request is read; walked from the descriptor | `TestCallerMayAsk`, `TestWhatANonHumanIdentityMayCall`, `TestTheTableDecidesAsWritten` |
| M2 | Its own session calls reaching another account's sessions | They serve its own sessions only | `TestBlackbox_SessionsStayTheirIdentitys` |
| M3 | A token without `kind` or `project`, or with them altered | Every token carries both, under the signature | `TestClaimsAt`, `TestToken`, `TestAccessToken_KindIsCoveredByTheSignature`, `TestTokensVerifyRefusesOneThatNamesNoProject`, `TestTokenOfAnUnknownKind_IsRefused` |
| M4 | A program's token as a session token or the reverse; a non-human identity saying yes as a human would; a yes outliving what its human may do | Separate profiles; only a human says yes; every use is judged again, and every ending reaches the grants | `TestAProgramsTokenIsNoOtherToken`, `TestVerifyProgramToken`, `TestMay`, `TestAYesAgainstEverythingThatEndsOne`, `TestEveryEndingReachesPrograms` |
| M5 | An identity's token or assertion used in another project | The project guard and the audience | `TestVerified`, `TestTokensVerify` |
| M6 | Client headers or gRPC metadata naming a kind or a role (`X-Authenticated-Kind`, `X-Authenticated-Role`), with an identity's token, a human's or none | A caller's kind and role come only from the verified token (or, on the gRPC bridge, the account) | `TestSpoofedIdentityHeaders_ChangeNothingForANonHumanIdentity`, `…_ChangeNothingWithoutAToken`, `…_DoNotRaiseAHumansRole`, `TestSpoofedIdentityMetadata_ChangeNothingOnTheBridge` |
| M7 | A validly signed token of a kind the server does not know | The gate decides by kind, default-deny | `TestTokenOfAnUnknownKind_IsRefused` |
| M8 | An admin-role identity reaching another identity through the generic user-admin calls (reactivating one the kill switch suspended, deactivating or deleting one) | No non-human caller acts on a non-human target through any call | `TestNoNonHumanIdentityManagesAnother` |
| M9 | An invitation granting owner, or a role above its inviter's; an identity inviting above member | Invitations never grant owner; at most the inviter's effective role; an identity invites as member | `TestMayGive`, `TestWhoeverGivesARoleIsAsked`, `TestWhatAnInviterMayOffer` |
| M10 | A machine issuing a sign-in for a human: a reset token, a temporary password, a set-up link, an invitation above a member's | Off the identity's allowlist and refused, whatever its role | `TestCallerMayAsk`, `TestANonHumanMakesASignInForSomebody` |

### N. What v6.0.0 removed

| # | Attack | Defence | Tests |
|---|---|---|---|
| N1 | Calling a machine-registration RPC or the v5 key service | They are gone (404) | `TestMount`, `TestRetiredNonHumanVocabularyStaysRetired` |
| N2 | Booting with a removed variable and running without the setting it named | Boot refuses, naming the replacement | `TestAVariableThatWentStopsTheStart`, `TestRemovedMachineRegistrationSettingsFailBoot`, `TestRenamedV5VariablesFailBootNamingTheirReplacement` |

### O. Per-project policy: waits, wrong answers and trackers

Projects share nothing, so the policy a project sets, and the counts that
enforce it, belong to that project: whoever can make one project send to an
address or take a guess at one of its codes must not be able to hold back,
or use up the budget of, another project's. These rows cover the humans' paths
the policy governs.

| # | Attack | Defence | Tests |
|---|---|---|---|
| O1 | Using one project to keep another project's mail from an address (a send to the address every few seconds, the shortest wait a project may choose, so that a shared per-address wait never opens) | There is no shared wait: each cooldown is keyed by project, so a project's sends hold back that project's own and nobody else's | `TestHoldNameMakesTheSecondWait`, `TestProofAttemptsRecent` |
| O2 | Guessing at mailed and texted codes without end, by asking for a new code each time (the count of one proof starts again with each) | Every wrong answer is counted in the database, for the name and the way it was given to, over all its proofs and all servers. A project sets how many an address or a number takes in an hour (`lifetimes.code_guess_budget`, 20 unless it is set). Past that a right answer is refused as well, in the same sentence, and each wrong answer is on the audit list with its reason. The count is the project's own: wrong answers in one spend none of another's | `TestWrongCountsEverywhere`, `TestMayAnswer`, `TestWrongAnswersAtOnceAreAllCounted`, `TestRefusedSaysOneSentence`, `TestCodesAreGuessed` |
| O3 | Asking for codes to an address without end, from several servers at once, or for names nobody holds | A proof waits as long as the project says between two codes to one name, counted in the database, and a name nobody holds is answered the same | `TestMayAsk`, `TestCodesAreGuessed` |
| O4 | Filling a tracker in memory with throwaway keys so a live entry is forgotten and its wait lifts | The waits that are still kept in memory have a store for each project, so a project filling its store forgets only its own keys; the number of projects held is bounded and the least recently active one makes room. Within a store, entries past their own window go first and then the least recently used | `TestKeyCooldown_OneProjectFillingItsStoreLeavesAnothersKeysInPlace`, `TestKeyCooldown_AFullTrackerKeepsItsLiveKeys`, `TestKeyCooldown_AFullTrackerOfLiveKeysDropsTheLeastRecentlyUsed`, `TestBoundedStore_ExpiredGoBeforeLive` |

### P. A tenant's rule, and identities that are a tenant's own

A tenant sets what it asks of every non-human identity that works in it with
`SetTenantRule`, whoever owns the identity. An identity that is a tenant's own
belongs to the tenant and to nobody in it; it stands with whoever added its
key.

| # | Attack | Defence | Tests |
|---|---|---|---|
| P1 | A member bringing in an identity where the tenant lets only its owners and admins, or nobody | `non_human.may_add` is read as the identity is added, and once more under the lock of the rule | `TestMayAdd`, `TestBringingOneIn`, `TestAddToTenantUnderRule` |
| P2 | Signing in to a tenant from a network it does not take | `non_human.networks` is asked at sign-in and at each renewal, beside the identity's own networks | `TestMayEnter`, `TestWhatACompanysDoorAsks` |
| P3 | Keeping an old key working in a tenant by rotating it | A rotated key is as old as the first key it came from; `non_human.max_key_age_seconds` counts from there | `TestTooOld`, `TestRotatingKeepsTheFirstNameAndDay`, `TestANonHumanMeetsTheCompanysRule` |
| P4 | An identity that works on in a tenant whose member who owns it has not been seen for long | `non_human.owner_within_seconds`, where the tenant sets it | `TestMayEnter`, `TestWhatACompanysDoorAsks` |
| P5 | Learning a tenant's rule from its refusals | The program is told the one sentence every refusal has; the reason is in the tenant's audit list alone | `TestWhatACompanysDoorAsks`, `TestSignInIsRefused` |
| P6 | An owner's identities working on in a tenant the owner left, or brought back while they are out | They are suspended there in the step that takes the owner out | `TestLeft`, `TestTheNonHumansOfALeaverStop` |
| P7 | An admin who left, was switched off or lost the duty signing in with a key they added to the tenant's own identity | The key works only while whoever added it is an admin there with the duty `non_human`. When they leave it is revoked for good | `TestMayEnterByAdder`, `TestStandsForKeys`, `TestStoppedKeys`, `TestALeaverKeepsAKey` |
| P8 | The same admin rotating the key before they go, or having a colleague's program rotate it | A rotated key keeps the name of whoever added the first one | `TestRotatingKeepsTheFirstNameAndDay`, `TestRotate`, `TestALeaverKeepsAKey` |
| P9 | A key added at the moment its adder is taken out | One waits for the other: the key is refused, or it is there and is revoked with the rest | `TestAddKeyWhileLeaving` |
| P10 | A member without the duty, or an admin of another tenant, reaching a tenant's own identity | It is not there for them | `TestWhoMayAddAKey`, `TestAuthority`, `TestAddKeyOfSomebodyWhoDoesNotStandForIt` |
| P11 | Taking a tenant's own identity out of it by a transfer, or into a second tenant | It is a member of its own tenant and of no other, and is handed to nobody | `TestTransfer`, `TestAddToTenant`, `TestACompanysOwnNonHumanOutlivesItsMaker` |
| P12 | Getting more than one's own rights through an identity somebody above raised | Whoever stands below it adds no key, wakes it not, and widens nothing | `TestMayReach`, `TestOutranks`, `TestSomebodyWidensANonHuman` |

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
- **Somebody else can use up an address's wrong answers, in one project.** The
  count is for an address in a project, so a caller who answers wrong at an
  address's codes there ends sign-in by code for it in that project for the
  rest of the hour. It reaches no other project, and it is accepted because
  the alternative is guessing without end. The count is of one way, so
  whoever has a passkey or another way signs in by that meanwhile.
- **What is kept in memory is bounded, and is each replica's own.** The rate
  limits of requests without a shared store, and the waits that are not
  counted in the database, live in memory: a store of 10,000 keys for each
  project and at most 200 projects' stores in each replica, so several
  replicas allow several times such a wait. Someone who can make more than 200
  projects active can push out the store of the least recently active one. The
  count of wrong answers, the time between two codes to one name and the
  one-time ids of assertions are in the database, where all replicas read the
  same.
- **A tenant's rule is asked at the door, not of a token that was given.** A
  rule made stricter stops an identity at its next sign-in or renewal. The
  token it holds works until it ends; the kill switch ends the session at
  once for whoever asks identity.
