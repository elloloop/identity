# ADR-0024 — Non-human identity keys

## Status

Accepted (2026-11-30), for v5.0.0. The names, the schema and the guard that
keeps the old names out (decisions 1 to 6) are built. The protocol changes
(decision 7) and the second and third store drivers (decision 8) are decided
here and land in the same release, each as its own change; each section says
what the code does until then.

This is the feature's first ADR. It was built without one, under other
names, and this document records its design as well as the rename.

## Context

An agent is an account that is not a person and that a person owns
([ADR-0014](./0014-agent-accounts.md)). An agent gets a token in three ways
that need no person present: a delegated OAuth grant
([ADR-0016](./0016-delegated-agent-oauth.md)), an agent machine its owner
registered ([ADR-0017](./0017-durable-agent-machine-access.md)), and the
feature this ADR is about.

Here a third party takes part. A service that enrolls devices, and that the
agent's owner does not run, puts an agent on a device: it has the device make
a key pair, registers the public half with identity, and takes the key away
again when the work is done. The device then asks identity for short access
tokens for the agent, proving each time that it holds the private half. A
person must have allowed it, and the token names that person.

The feature first took its words from one way of using it, staffing: terms
for the agent, for the person's permission, for the registering credential
and for the identifiers the registrar passes in. That had three costs.

- **The names said who the feature was for.** This repository builds general
  capabilities (AGENTS.md §13). Nothing in the feature depends on what the
  enrolling service does for a living, and a reader could not tell that from
  its API.
- **The names promised things identity cannot know.** Two of the identifiers
  were named as if identity understood them. Identity stores them and copies
  them into tokens. It cannot check either.
- **The word for the account was wrong.** The account is an agent everywhere
  else in the service. A second word for it suggested a second kind of
  account.

The owner of the repository decided the words must go entirely, and chose
the name.

## Decision

### 1. The name: non-human identity keys

A non-human identity is an identity that is not a person. **In this service
a non-human identity is an agent account, and a non-human identity key is a
key one of the agent's devices holds.** The name is the industry's term for
such identities, so the feature is found under the words people look for.

- The feature is named in full wherever it is named: `NonHumanIdentityKey`
  in the API and in Go, `non_human_identity_key` in the schema, the audit
  log and the configuration. No abbreviation is used in an identifier: it
  reads badly in PascalCase and tells a newcomer nothing.
- Only the feature takes the name. The account stays an agent
  (`agent_user_id`), and agent accounts, agent machines and delegated agent
  OAuth keep theirs.

### 2. The parties and their words

| Word | Meaning |
| --- | --- |
| agent | The account the key is for (`agent_user_id`). The token's `sub`. |
| owner | The person who owns the agent (ADR-0014). |
| approval | A person's single-use permission to register one key for an agent. Its person is the token's `act.sub`. |
| registrar | The service that enrolls devices. It holds a `non_human_identity_key_registrar` project credential, registers keys and revokes them. |
| enrollment | One placing of an agent on a device (`enrollment_id`). One enrollment has one key, for life. |
| device | Where the key lives (`device_id`). |
| reference | The registrar's label for what an enrollment is for (`reference`). |

`enrollment_id`, `device_id` and `reference` are the registrar's values.
Identity bounds their length and characters, stores them and repeats them in
the key's tokens. It verifies none of them, and its names for them claim
nothing about what they mean. One `reference` replaces two earlier values
that were named for that one use: a registrar that needs more than one puts
them into the one string.

### 3. How a key lives

1. **Approval.** The agent's owner or a project admin, signed in within the
   last five minutes from a session the store still holds, approves a key for
   the agent under a reference (`CreateNonHumanIdentityKeyApproval`). The
   approval is single use and lasts 24 hours unused. It records who owns the
   agent.
2. **Registration.** The registrar presents its credential and the approval
   and registers the public half of an ECDSA P-256 key the device made
   (`RegisterNonHumanIdentityKey`). The enrollment is the idempotency key. A
   registrar's credential alone registers nothing: without an approval there
   is no key.
3. **Exchange.** The device proves it holds the private half and receives an
   access token for the agent, 300 seconds long at most.
4. **Every exchange asks again who stands behind the token.** The agent must
   still have the owner the approval was given under. That owner, and the
   approver when it is someone else, must be admitted to the project by the
   one rule every agent token is issued under (`admitAgentOwner`). The
   registering credential must be active.
5. **Ending.** The registrar revokes an enrollment's key, at once or at a
   deadline up to an hour ahead (`RevokeNonHumanIdentityKey`). The owner or a
   project admin lists an agent's keys and stops one
   (`ListNonHumanIdentityKeys`, `StopNonHumanIdentityKey`). Revoking the
   registrar's credential stops every key it registered. A revoked key is
   kept for a year, then swept.

The rules it shares with the other agent tokens live in `AuthService` and
are called, never copied: who may act on an agent, who may hand out
authority that outlasts a session, and whether a person is admitted to stand
behind an agent's token.

A revocation carries a reason, which identity stores and shows and does not
act on: `UNENROLLED`, `DEVICE_RETIRED`, `KEY_COMPROMISED`, `REMOVED`, and
`STOPPED` for a person's stop. Decision 7 adds `OWNER_CHANGED` and
`EXPIRED`.

### 4. One service, separate from agent machines

`NonHumanIdentityKeyService` carries all five calls: the approval, which a
separate service used to carry, joins the two calls a person already made
there. Authentication is per method (the two registrar calls take the
credential, the other three a person's token), and so are the rate-limit
budgets, so nothing depended on the split.

The feature is not folded into agent machines, although both exchange a
signature for an agent's token. A machine is registered by its owner, in the
owner's session, and its owner selects the agents it may act as. A
non-human identity key is registered by a third party under a project
credential, with a person's approval for one agent, and that third party
ends it. The trust runs differently, so the two keep separate services and
stores. Until decision 7 they still share the challenge and exchange calls.

### 5. A breaking release, with no second set of names

v5.0.0 removes the old names. It does not keep them as deprecated aliases
beside the new ones.

- An alias for every method, message, credential kind, header, setting and
  audit event is a compatibility layer, which AGENTS.md §1 forbids, and it
  would double the surface that authentication, rate limits and audit have
  to cover.
- The feature is off by default, so the break reaches only a deployment that
  turned it on.
- The words were to go, not to be hidden.

What keeps the break from surprising anyone:

- **The removed setting refuses boot.** A server that finds the old
  variable set exits and names its replacement, so an upgrade cannot switch
  the feature off unnoticed.
- **`docs/UPGRADE.md` lists every old name beside its replacement.** It is
  the one place the old names remain outside history.
- **`buf breaking` is waived narrowly and for a time.** Deleting a service,
  a message or an enum has no reserved-aware rule, so `buf.yaml` ignores the
  five rules the rename trips, for `identity.proto` only, until v5.0.0 is
  tagged. Every other rule still applies.
- **A test keeps the names out** (`tests/arch`): the retired words fail the
  build anywhere but the migrations that used them, the tests of those
  migrations, the upgrade guide's v5.0.0 entry and the entries before it,
  and the one removed setting where the server must name it.

### 6. The schema is renamed in place

Migration 0078 renames the four tables, their columns, constraints, indexes
and row-level security policies, and keeps every row. Row-level security
stays enabled and forced. It rewrites the stored credential kind and the
stored revocation reasons that changed name.

- A key's reference is the value its tokens already carried.
- An approval that was not yet used was made for two values, which one
  reference cannot say. It is left to expire and registers nothing; the
  person approves again. Losing a day's unused approvals is the cost of not
  guessing what they meant.
- Audit events already recorded are not rewritten. The log says what
  happened under the names of the day.
- Earlier migrations are not edited. They are history, and a database that
  upgrades through them reaches the same schema.

### 7. The protocol (decided; lands next in v5.0.0)

These close the weaknesses the feature still has. Until they land the code
behaves as decision 3 describes, and the paragraph on each says what that
leaves open.

- **a. An approval binds everything the token will carry.** Today it binds
  the agent, the reference and the agent's owner, so a registrar that sees
  an approval can register a key of its own with it. It will also bind the
  `device_id`, the `enrollment_id` and the device's public key, by the
  SHA-256 of its DER SubjectPublicKeyInfo. Registration refuses any
  mismatch, and admits the approver and the agent's owner again at that
  moment.
- **b. The exchange gets its own call and needs no server challenge.**
  Today the device asks for a challenge through the agent-machine calls, and
  anyone who knows a key id can hold all of that key's pending challenges.
  `ExchangeNonHumanIdentityKey` will take one assertion the device signs
  itself, in the manner of RFC 7523: the key id, an audience of the issuer
  and the project, an issue time, an expiry at most 60 seconds ahead and a
  one-time id. The registered key verifies it, and each id is accepted once
  within its window, from a store that is swept. The key id field leaves the
  two agent-machine messages, its number and name reserved.
- **c. The token says what it is.** Today it is an `at+jwt` told from a
  delegated token by which claims are present. It will carry a type of its
  own (RFC 8725 §3.11) and keep the registrar's values under one claim named
  for the feature. The delegated and agent-machine verifiers refuse it, and
  its own verifier requires it.
- **d. Every key expires.** Today a key lasts until something revokes it.
  The longest life will be a project setting, 90 days by default, described
  by the settings catalogue like any other; an approval may ask for less. An
  expired key exchanges nothing and is listed as `EXPIRED`.
- **e. A change of owner revokes the agent's keys.** Today each exchange
  checks the owner and nothing is written, so a key works again if the agent
  returns to the owner it was approved under. The transfer will revoke the
  keys in its own transaction (`OWNER_CHANGED`), and the check on each
  exchange stays. Deactivating or deleting the agent, and the revocations
  that already end agent machines, will end its keys in the same way.
- **f. The database's clock decides.** Revocation and expiry will be judged
  by the store's clock, not the application server's, so replicas whose
  clocks differ agree.
- **g. Refusals are audited.** A registration that is refused or conflicts
  will leave an audit event as well as a count.

### 8. Every store driver (decided; lands after decision 7)

Today only the PostgreSQL driver stores keys, the feature refuses to start
on another, and the service's rules are tested against a double kept in the
test package. The memory and SQLite drivers will store keys too, and the
repository conformance suite will hold all three to the same semantics
(AGENTS.md §4, §7). Their sweeps will take locks in one order, or skip rows
another transaction holds, so that a sweep cannot deadlock with a
revocation.

## Consequences

- A deployment with the feature on must change its setting, its registrar,
  the application people approve in, its devices and the resources that
  read the tokens together with the server. `docs/UPGRADE.md` gives the
  order.
- A replica of the previous release fails the feature's calls once the
  migration has run. Nothing else it serves is affected.
- A query over the audit log that spans the upgrade names both sets of
  event types.
- A key revoked before the upgrade is shown with the reason its old one
  became.
- `buf.yaml` carries a waiver that must be deleted after the release is
  tagged. While it stands, a deleted message or a renamed field elsewhere in
  the API would not be reported.
- The name is long. It was chosen to be found and understood, and written
  out so that it is.

## Alternatives considered

- **Keep the old names as deprecated aliases.** Rejected in decision 5.
- **Name the feature for the device or for the agent alone.** A name built
  from "agent" and "device" described where the key lives. The owner chose
  the term the industry uses for whoever holds it.
- **Rename agents to non-human identities throughout.** Rejected: agent
  accounts, agent machines and agent OAuth are established names with their
  own ADRs, and they are not what was wrong.
- **Make the feature an extension of agent machines.** Rejected in decision
  4: a third party registers these keys, and an owner registers a machine.
- **Keep the two registrar identifiers under neutral names.** Rejected:
  identity can tell them apart no better than it can verify them, so one
  opaque reference says all it knows.
- **Rewrite the audit log's old event types.** Rejected: an audit log is a
  record, and the upgrade guide maps the names.
