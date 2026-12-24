# ADR-0025 — Non-human identities are first-class identities

## Status

Accepted (2026-11-30), for v6.0.0.

It supersedes:

- [ADR-0014](./0014-non-human-identities.md) where that says an account that is
  not a human's has no sign-in method and takes its standing from its owner.
  The account, its owner and the transfer of ownership stand.
- [ADR-0017](./0017-durable-agent-machine-access.md), whole. Agent machines
  are removed.
- [ADR-0024](./0024-non-human-identity-keys.md), whole. Keys registered by a
  provisioning service are removed.

It renames what [ADR-0016](./0016-delegated-non-human-identity-oauth.md) describes and
leaves it standing: a non-human identity acting *for* a human, with that
human's consent, under that human's session.

## Context

Until v6.0.0 an account that was not a human's could not sign in. It got a
token in one of three ways, and each derived the token from a human:

- a delegated OAuth grant (ADR-0016), bound to the human's session;
- an agent machine its owner registered (ADR-0017);
- a key a provisioning service registered with a human's approval
  (ADR-0024).

In all three the token was the owner's authority lent out. Every token asked
again whether the owner was signed in, verified, admitted by the project's
access mode and in standing, and an owner who changed a password or lost a
mailbox stopped everything that ran in their name. Three stores, three
protocols and three sets of revocation rules did nearly the same job, and
none of them let a project treat a service account as an account: give it a
role, put it in a tenant or a group, see its sessions, suspend it.

The owner of the repository decided that a non-human identity holds its own
credentials and signs in by itself; that a human approves once, when the
credential is added; and that from then on it is an identity like any other,
under the same controls as a human, with guardrails of its own.

## Decision

### 1. Kinds

An account is `human` or `non_human` (`users.kind`; `USER_KIND_HUMAN = 1`,
`USER_KIND_NON_HUMAN = 2`, the numbers the two kinds always had). Every
access token carries `kind`, so an application can refuse non-human
identities. A non-human identity's own tokens are of the same profile as a
human's and pass the same verifier; nothing about them says who owns it.

### 2. The record

A non-human identity is a user row with an owner (a human of the same
project), a display name, an avatar, a status, a project role (member by
default) and tenant and group memberships. It has no email, phone, password,
passkey, social or SAML link, second factor or username, and every sign-in
method a human has keeps refusing it.

### 3. Its only credentials are keys

- ES256 (ECDSA P-256) and EdDSA (Ed25519). Identity stores the public key, as
  its DER SubjectPublicKeyInfo, in the one canonical encoding. The private
  key never leaves the identity's runtime. There is no password and no shared
  secret, so nothing identity stores can sign in.
- A key has an id, a name a human chose, an algorithm, a SHA-256 fingerprint,
  who added it, when, when it expires, when it was last used, and when and
  why it was revoked.
- An identity has at most two keys that work: the one in use and, while it is
  being replaced, the next. A public key is unique in its project, whether it
  still works or not, so a key that was revoked cannot be enrolled again.
  That holds for good: revoking a key, for any reason, including the end of
  its owner's ownership, records its public key itself in the same step, in a
  table that references only the project, so the refusal outlives the key's
  own record (which goes with its identity and which the sweep deletes a year
  after the key stopped). Every revoked key is recorded, not only those revoked
  as compromised, since the promise is that a withdrawn key does not come
  back. A key that merely expired is not: its record is its only memory, so it
  can be enrolled again once the sweep or the deletion of its identity has
  removed it, and so can a key whose identity was deleted while it worked.
- Every key expires. The longest life is a project setting.
- Keys belong to the owner who enrolled them. When ownership changes, by an
  accepted transfer, a reassigned orphan or a merge of two owners, every key
  of the identity that still works is revoked, with the reason
  `owner_changed`, in the same store step that changes the owner, and the
  sessions the identity holds end with it. The new owner enrolls its own keys
  (section 4). An offer that is declined, cancelled or not yet accepted
  changes no owner and ends nothing.

### 4. Enrollment is the one approval

`AddNonHumanIdentityKey` is the only way a first key comes to exist. Its
caller is the identity's owner, a project admin, or the operator. A human
caller needs a sign-in within the project's `enrollment_reauth_max_age_seconds`,
a session the store still holds, a second factor proved on that session, and
no recovery hold. The call is audited and the owner is emailed when someone
else made it. No unauthenticated call can add a first key.

Enrollment is judged against the owner the caller was admitted under, and
the judgment is repeated in the transaction that stores the key. The store
locks the identity's account row, compares its owner with the one the caller
was admitted under, and refuses the insert if they differ, so an enrollment
that was authorized before a transfer landed stores nothing under the owner
that left. The refusal is the same permission-denied answer any call without
authority gets, and is audited as an owner change. The lock order is the
project's identity lock, the account row, the key rows, then the sessions, in
every path that changes an owner, adds a key or rotates one.

A member of the project's console is a fourth caller. It holds no account in
the project, so the console service, which admitted it as a member, reads the
console session in the developer project's store and hands the chokepoint the
evidence: a session the store still holds and has not outlived a refresh
token's life, a second factor proved on it, and a sign-in within the stricter
of the project's window and the console's own. The console's
`owner_non_human_identity_actions` also names `add_key`. A session record
carries no expiry, so every enrollment, a human's or a console member's, holds
the session to the life a session's grants are held to.

### 5. Rotation

`RotateNonHumanIdentityKey` adds the next key on the word of the current one:
an assertion, signed by a key that works, that carries the new public key. It
is allowed while the project's `self_rotation` is on, once in 24 hours, and
never past two keys that work. The signing key's expiry comes forward to the
project's `rotation_overlap_hours` from now. It is audited and the owner is
emailed. A stolen key can therefore add one key, once, and the owner hears of
it; it cannot multiply.

### 6. Sign-in

`SignInNonHumanIdentity` takes one assertion, a JWT in compact form signed by
one of the identity's keys.

- Header: `alg` (`ES256` or `EdDSA`), `kid` (the key id) and `typ`
  (`non-human-identity-assertion+jwt`). The type is the assertion's own
  (RFC 8725 §3.11): nothing else the key signs can be replayed as one, and a
  rotation is a second type, `non-human-identity-rotation+jwt`.
- Claims: `iss` and `sub` are the identity's id. `aud` is one value, defined
  once: the issuer of identity's tokens, then `/projects/`, then the project
  id. `iat` and `exp` are whole seconds, `exp` at most 60 seconds after
  `iat`. `jti` is 22 to 128 characters of the URL-safe alphabet, which holds
  at least 128 bits. `tenant` optionally names a tenant to sign in to.
- The server holds no challenge. An unauthenticated caller can therefore use
  up nothing the identity needs.
- The store judges the assertion, in one step and on its own clock: the key
  is the identity's and works, the account is an active non-human identity,
  now is within the window (from 10 seconds before `iat` until `exp`), and
  the identity has not used the `jti` before.
- The service also checks the feature switch, the identity's allowed
  networks, the tenant membership asked for, and rate limits per identity and
  per address.
- It then opens a session and issues an access token that lasts the
  project's `access_token_seconds`. **There is no refresh token.**
- A failure is audited with its reason. The caller is told only that it was
  refused.

### 7. Sessions

A human's session is its refresh token. A non-human identity has none, so its
session is a record of its own, keyed by the `sid` its access tokens carry,
beside the session record that access tokens are already checked against in
`GATEWAY_REVOCATION_MODE=session`. The feature requires that mode, as
enrollment already does: only there is a human's session, and its second
factor, read from the store.

- The session lives under the session policy in force when it opens: it
  ends an idle timeout after its last renewal and an absolute timeout after
  it began. The policy is the login policy of the tenant it signs in to, if
  that sets timeouts. Where nothing sets an idle timeout, the refresh-token
  lifetime stands in for it, since that is what bounds a human's idle
  session. The session stores both limits when it opens, so a renewal, a
  listing and the sweep judge it without reading the policy again, and a
  later change to the policy does not reach a session already open.
- `RenewNonHumanIdentitySession` takes a new assertion that names the session
  in `sid`, is checked as a sign-in is, and returns a new access token.
- A session in a tenant ends with the identity's membership of it: whatever
  suspends or removes the member, or suspends or deletes the tenant, ends it
  in the same transaction (triggers on the memberships and tenants), and a
  renewal checks the membership again. A session in a tenant opens only
  while, in the transaction that stores it, the tenant may act and the
  membership is active, both read with a share lock, the tenant first, as a
  tenant's deletion takes them: a change that committed first is seen, and
  one that comes later waits and then ends the new session. A sign-in that
  meets a concurrent change Postgres had to break is refused like any other.
- **The gate is default-deny.** An identity's access token reaches only a
  short list of calls: its own (its sessions, sign-out, its tenants, the
  assertion calls), a tenant admin's calls on members and invitations (which
  the membership service judges again), and, while its role is admin, a
  project admin's user and group calls that hand it no credential for
  another account. Every other call, and any call added later, refuses it
  before its handler runs, with `PERMISSION_DENIED` and a
  `non_human_identity_call_refused` record naming the identity and the call
  and nothing of the request. The gate reads the caller's kind and role only
  from what the auth middleware verified, in the request's context, never
  from a header; over native gRPC, from the account. It decides by kind: a
  human's, or none (a human's token from before tokens carried one), passes;
  a non-human identity's is held to the list; any other kind is refused. The
  service refuses the human-only calls to an identity as well, should one
  ever be reached. Its owner, a project admin or the operator change it
  through the calls below.
- Signing out and revoking sessions work as they do for a human: `Logout`,
  `RevokeSession`, `RevokeAllSessions` and `ListMySessions` serve the
  identity itself, and `ListNonHumanIdentitySessions` and
  `RevokeNonHumanIdentitySessions` serve those with authority over it.
  Revoking a key ends the sessions it opened.

### 8. Controls, through one authorization chokepoint

One function decides who has authority over a non-human identity X, and every
call that acts on one goes through it.

- X's owner, a project admin and the operator may do to X everything a
  project admin can do to a human: get, list, update, deactivate, reactivate,
  delete, set its role, list and revoke its sessions, list, add and revoke
  its keys, confine it to networks, and transfer it.
- An owner or admin of a tenant X belongs to has over X the tenant-level
  controls they have over a human member: suspend, restore, remove, set its
  tenant role. They add X to the tenant by its id; there is no invitation,
  since X has no mailbox.
- Groups take X by id. The admin user listing filters by kind (humans, the
  default; non-human identities; or every kind). The directory lookup and
  SCIM still leave them out: they have no email.
- Every change to X goes through the chokepoint, whichever call names it. A
  project admin's generic user calls (deactivate, reactivate, delete, update,
  quota) on X answer `FAILED_PRECONDITION` and point to X's own controls,
  so the reach rule, X's audit events and its owner's notice always apply.
- Responses that return X carry `effective_role`, the role it acts with
  (below); a human's is always its role.

**Nobody gives a role above their own.** The plan this ADR records let an
owner set X's role as a project admin can. An owner who is an ordinary member
could then make an admin of an identity they control. So `admin`, for the
project or a tenant, needs a caller who holds that role there (or the
operator), and is refused for everyone unless the project's
`allow_admin_roles` is on.

A non-human identity has authority over no other. It creates none, owns none,
accepts no transfer, adds and revokes no key but by rotating its own, and is
never a platform admin. No call, generic or not, lets a non-human caller act
on a non-human target. As a tenant's owner or admin it acts on human members
as a human admin does, except that it never gives a role above member and
never issues a credential; it acts on no non-human identity, and it never
moves the tenant's ownership. It gives no role above member by any call, in
the project or a tenant: an invitation, a managed account's set-up, a role
change, an account it creates. It issues no credential, link or token for
another account by any call, and has none redirected: it invites nobody to
the project, sets no temporary password, resets no password, and creates,
sends again or resets no managed account's set-up link. Whoever runs it
would otherwise hold a human's sign-in, outside every rule that holds a
non-human identity. Its tenant invitations, which go only to the invitee's
mailbox, grant member alone.

**No invitation grants ownership, or more than its inviter holds.** Ownership
moves only by transfer, and a tenant nobody governs gets its first owner from
the operator, who is never a non-human identity
([ADR-0018](0018-self-service-tenants-and-tenant-selection.md), "Setting a
tenant up"). An invitation's role is at most the inviter's own,
in the tenant and in the project alike.

**An admin role holds only while it is allowed.** While the project's
`allow_admin_roles` is off, an identity acts as a member everywhere, in every
check and in its tokens' role claim, whatever role is stored, with one
exception: the reach rule below, which compares against the roles that are
stored. The stored role is kept, and comes back when the setting does;
nothing is written when it changes.

**Nobody widens the reach of an identity above them.** Adding a key,
transferring it or accepting it in a transfer, reactivating it, widening its
networks, adding it to a tenant and raising its role take a caller whose own
role is at least the identity's, in the project and in every tenant where it
holds a role above member, or the operator. A caller below it may still
narrow it: revoke a key, end a session, suspend it. The rule has three edges
that a role the identity does not use now would otherwise slip through.

- *It reads the roles that are stored, never the ones the identity acts
  with.* `allow_admin_roles` governs what an identity can do, never who may
  extend its reach: a key added while the setting is off would otherwise
  outlive it, and sign in as an admin when it is turned on. The tenant roles
  are read whether or not the setting is on, for a console member too.
- *It reads every tenant role whatever its status.* A role held by a
  suspended or pending membership, or in a suspended or latent tenant, comes
  back with the restore, the verification or the tenant's return, so it
  counts. The caller's own side still needs an active role at least as high.
  The tenant kill switch is its tenant's: only the tenant's owner or admin
  and the operator run it, not a project admin who is no member of it, who
  could otherwise suspend a membership to put its role out of the rule's
  sight.
- *A tenant admin does not take an identity out of its owner's reach.*
  Adding an identity to a tenant, or raising its role there above member,
  takes both the authority over the identity that the other controls of this
  section ask for (its owner or a project admin) and an active owner or
  admin of that tenant; only the operator is exempt, and a console member,
  who holds no account and no tenant, can do neither. A caller with no authority over the id is refused
  the same way whether it names an identity, a human or nothing, and the
  refusal is audited. As a defence in depth, every tenant membership records
  who granted its role (the granting account's id, `operator` for the
  operator, and nothing for a membership that existed before this was
  recorded), and a tenant role holds a caller back only when the operator,
  the owner or an account that is a project admin or owner now granted it,
  each of whom has authority over the identity: one a stranger gave, or one
  nobody is recorded as giving, puts the identity beyond nobody, so whoever
  placed it cannot lock out the identity's owner or the project's admins.

**Nobody lifts a suspension stronger than their own authority.** The store
records, in the statement that suspends X, the authority that did: the
operator, a project admin (or a console member, who ranks as one), an owner
or admin of the tenant that manages X's owner (the owner-scoped kill switch),
X's owner, or the dormancy sweep. In that order, highest first, the order is
the rule: reactivating X takes at least the authority that suspended it. The
owner may therefore undo only their own suspension, not a project admin's or
the operator's, and the sweep's suspension, the lowest, is lifted by anyone
who may reactivate X. A higher authority suspending an identity that is
already suspended raises the record (X stays suspended, its sessions are
revoked again), so a stronger suspension cannot be hidden under a weaker one,
and any write that makes X active again clears it. A tenant's governor ranks
below a project admin: the tenant manages the owner's account, not the
project, and the project's staff must be able to keep suspended what a tenant
suspended, not the reverse. A governor may suspend with the owner-scoped kill
switch but holds no control over X to lift it, so what they suspended is
lifted by the owner or the project's staff. A reactivation refused for this
reason answers `PERMISSION_DENIED` and is audited with the authority that
suspended X. The write is conditional on the status and the recorded
authority, so two reactivations, or a reactivation racing a stronger
suspension, never undo it.

**A change needs a session no recovery hold binds**, as every change that
outlasts a session does; reading does not.

**A console member is the project's staff, not a member of it.** A project's
console members (owner or admin of the project in the developer project's
control plane) reach every control of this section through the console's
`ListProjectNonHumanIdentities` family, which runs the same methods through
the same chokepoint as a caller of its own kind. They hold no account in the
project, so they rank in it as their membership does (an owner of the project
as an owner, an admin as an admin) and are a member of none of its tenants.
The reach rule of the chokepoint therefore stops them at an identity whose
role is above their membership's, and at one that holds an admin or owner
role in any tenant: they may not add a key to it, hand it on, reactivate it
or raise its role, as a project admin who is no member of that tenant may
not, though they may still narrow it (revoke a key, end its sessions,
suspend it). Only the operator is exempt. The project's
`console.owner_non_human_identity_actions` is what narrows them further
(create, update, deactivate, reactivate, delete, transfer, add and revoke a
key, revoke sessions, set the role and networks,
suspend all). They are held to the owner's recent sign-in and the recovery
hold the console service reads, and are recorded by their console account id
as actor. A creation's receipt is keyed by the console account
(`console:<account id>`; the operator's by `operator:<actor>`), the
membership is read again inside the write, and the end of a membership ends
the receipts its account holds.

Two windows are accepted. The membership is read again from the control-plane
store, which is not the store the write runs in, so a member removed during a
creation can still create one identity, with no keys, owned by a named human,
and the creation is audited; nothing it could then do needs the removed
member. And `add_key` from the console is checked at admission only, not
inside the write, which is the window a human admin demoted during the same
call has.

**The operator's calls are its own.** Every call that acts on an identity
needs a verified token, except sign-in, renewal and rotation, which an
assertion alone authenticates. The operator, who presents the admin secret or
a platform admin's token, reaches the same controls through `Admin*` calls
that name the project, run the same method through the same chokepoint, and
are recorded with the platform admin, or "operator", as actor.

### 9. Owner and standing

The owner is who answers for X, not what X runs on. The owner's sign-in
state, email verification, identity verification and admission by the access
mode do not affect X's sessions. The checks that derive standing from the
owner stay on the delegated path alone (ADR-0016), where X borrows a human's
authority and the human must still have it.

- When the owner's account is deleted, X becomes unowned. It keeps working
  for the project's `orphan_grace_days`, then is suspended unless someone has
  taken it over. A project admin's transfer of an unowned identity takes
  effect at once; any other transfer still needs the recipient's consent.
  Whichever way an owner changes, the sessions and keys of the previous owner
  end with it (section 3); an orphan's reassignment is no exception.
- Suspending the owner does not suspend X, nor does a tenant's suspension,
  removal or reset of an owner it manages. The kill switch does, when asked:
  an owner or admin of the tenant that manages the owner may run the
  owner-scoped kill switch for the identities that owner owns, recorded as
  the other kill switches are.

### 10. Settings

A project's `non_human_identities` section, each setting validated fail
closed and described by the settings catalog:

| Setting | Default | Range |
|---|---|---|
| `who_may_create` | `members` | `members`, `admins` |
| `max_per_owner` | 25 | 1–500 |
| `key_max_lifetime_days` | 90 | 1–365 |
| `self_rotation` | true | |
| `rotation_overlap_hours` | 24 | 1–168 |
| `enrollment_reauth_max_age_seconds` | 300 | 60–900 |
| `delegation_reauth_max_age_seconds` | 300 | 60–900 |
| `access_token_seconds` | 300 | 60–900 |
| `dormant_suspend_days` | 90 | 0 (off), or 7–365 |
| `orphan_grace_days` | 7 | 0–90 |
| `allow_admin_roles` | false | |

`enrollment_reauth_max_age_seconds` bounds how recently a human signed in to
add a key; `delegation_reauth_max_age_seconds` bounds it for approving
delegated access (ADR-0016), whose fixed five minutes it replaces. The two
govern different acts and change for different reasons, so they are two
settings.

Per identity, `allowed_networks`: up to 32 CIDRs, none meaning any, matched
against the client address the server already resolves through its trusted
proxies.

One server switch covers the accounts and their sign-in.

### 11. Guardrails

Each has a test.

1. Keys only, ES256 and EdDSA; only public keys stored.
2. Enrollment needs a human with authority, a recent sign-in, a second factor
   and a live session, or the operator; audited; the owner emailed.
3. Sign-in is a single-use signed assertion: 60 seconds, bound to its
   audience, explicitly typed, replay-checked on the database clock,
   rate-limited, failures audited.
4. No bearer refresh token; short access tokens; renewal needs a new
   signature and the session policy applies.
5. A cap on a key's life, two keys at most, rotation signed by the current
   key and rate-limited, an overlap window, the owner emailed.
6. No escalation (decision 8).
7. An unowned identity is suspended after the grace.
8. A dormant identity is suspended after `dormant_suspend_days`.
9. Kill switches: every non-human identity of the project, of one owner, or
   in one tenant.
10. Tokens carry `kind`.
11. Everything is audited with the identity as actor.
12. `allowed_networks` per identity.
13. A cap on identities per owner, and a rate limit per address on every new
    call.

### 12. The store

`service.NonHumanIdentityRepository` is the contract: keys and their limit,
the one-time ids of assertions, sessions, per-identity state, the kill switch
and the sweeps. Time is the store's own in every method, so replicas whose
clocks differ agree. Postgres, SQLite and memory implement it alike and the
conformance suite holds them to it. The sweeps skip a row another transaction
holds, or take rows in one order, and so cannot deadlock.

### 13. What is removed

v6.0.0 is a breaking release and keeps no second way.

- Agent machines: the calls, the engine and non-human identity keys, their delegations,
  introspection, tables, settings and documentation.
- Keys registered by a provisioning service: approvals, the provisioner
  credential kind, labels and external ids, challenges, revoked external ids
  and the token profile.

A migration revokes what these held and drops it. The accounts survive,
without keys, and enroll one after the upgrade.

### 14. Names

v6.0.0 also renames what v5 called a person and an agent: the kinds are
`human` and `non_human`, an account of the second kind is a non-human
identity, and the delegated access of ADR-0016 is non-human identity
delegation. The rename covers the wire (messages, fields, calls), the
configuration, the audit events, the tokens and events, and the stored data,
in one release with no alias for an old name; the numbers of the enum are
unchanged. The stored kind is replaced, not updated, and the triggers that
revoke a delegated grant stop watching it, because the owner column the kind
is checked against already carries every change of authority: a relabel
revokes nothing. Audit rows keep the names they were written with. The
upgrade is not rolling, and a token issued with `kind: agent` is refused.
`docs/UPGRADE.md` has the mapping.

## Consequences

- A service that signed in through an agent machine or a provisioned key
  must enroll a key and sign in with an assertion. Nothing carries over.
- An application that authorizes by token must look at `kind` if it means to
  treat humans and non-human identities differently: a non-human identity's
  token is otherwise an ordinary access token, with a role.
- A human who has no second factor cannot enroll a key. That is intended.
- An identity's sessions no longer end when its owner signs out, changes a
  password or is suspended. An operator who relied on that uses the kill
  switch for the owner.
- A deployment in `ttl` revocation mode cannot turn the feature on.

## Alternatives considered

- **Keep deriving standing from the owner.** Rejected: it is what made a
  service account stop when a human changed a password, and it cannot express
  an identity that outlives its creator's employment.
- **A client secret, as OAuth client credentials have.** Rejected: a stored
  secret can be stolen from the server and replayed from anywhere. A key
  cannot.
- **A refresh token.** Rejected: it is a bearer credential that lives as long
  as the session. A renewal signed by the key costs the identity one
  signature and leaves nothing to steal.
- **A server challenge before each sign-in.** Rejected: anyone who knows an
  identity's id could hold its pending challenges. A signed assertion with a
  one-time id needs no state until it is accepted.
- **Keep agent machines for machines that act as many identities.** Rejected:
  each identity now signs in by itself, and a second protocol is a second set
  of rules to keep right.
