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

Here a third party takes part. A service that the agent's owner does not run
sets an agent up to work somewhere: it registers the public half of a key
pair with identity, and takes the key away again when the work is done.
Whoever holds the private half then asks identity for short access tokens
for the agent, proving each time that it holds it. A person must have
allowed it, and the token names that person.

The feature first took its words from one way of using it, staffing: terms
for the agent, for the person's permission, for the registering credential
and for the identifiers the registering service passes in. That had three
costs.

- **The names said who the feature was for.** This repository builds general
  capabilities (AGENTS.md §13). Nothing in the feature depends on what the
  registering service does for a living, and a reader could not tell that
  from its API.
- **The names promised things identity cannot know.** Three request fields
  were named for what they meant to that one use, as if identity understood
  them. Identity stores them and copies them into tokens. It can check none
  of them, not even that a key is where its name said it was.
- **The word for the account was wrong.** The account is an agent everywhere
  else in the service. A second word for it suggested a second kind of
  account.

The owner of the repository decided the words must go entirely, and chose
the name.

## Decision

### 1. The name: non-human identity keys

A non-human identity is an identity that is not a person. **In this service
a non-human identity is an agent account, and a non-human identity key is a
key registered for one, which its holder exchanges for the agent's tokens.**
The name is the industry's term for such identities, so the feature is found
under the words people look for.

- The feature is named in full wherever it is named: `NonHumanIdentityKey`
  in the API and in Go, `non_human_identity_key` in the schema, the audit
  log and the configuration. No abbreviation is used in an identifier: it
  reads badly in PascalCase and tells a newcomer nothing.
- Only the feature takes the name. The account stays an agent
  (`agent_user_id`), and agent accounts, agent machines and delegated agent
  OAuth keep theirs. Whether the account kind should take the name too is a
  separate question, left open here; nothing in this design depends on the
  answer.

### 2. The parties and their words

The words are the ones identity management already uses.

| Word | Meaning |
| --- | --- |
| agent | The account the key is for (`agent_user_id`). The token's `sub`. |
| owner | The person who owns the agent (ADR-0014). |
| approval | A person's single-use permission to register one key for an agent. Its person is the token's `act.sub`. |
| provisioning service | The service that registers keys and revokes them. It holds a `non_human_identity_key_provisioner` project credential. "Provisioning" is the standard word for creating credentials for an identity. |
| external id | The provisioning service's own identifier for one registration (`external_id`): the idempotency key, and the handle it revokes by. One external id has one key, for life. The name is SCIM's for the same thing. |
| labels | Whatever else the provisioning service says about a key (`labels`), as names and values of its own choosing. |

`external_id` and `labels` are the provisioning service's values. Identity
bounds them, stores them and repeats them in the key's tokens. It verifies
none of them, and its names for them claim nothing about what they mean.

Labels replace three fields that were named for the first use. Identity
cannot verify that a key is on a device, nor what any other of those values
stood for, so it names none of them: each is a label the provisioning
service chooses. A key or an approval carries at most 8 labels; a name is 1
to 32 characters of lower-case letters, digits and `_`, starting with a
letter, and a value is 1 to 128 characters of letters, digits, `-` and `_`.
The limits keep what every token carries small (under 2 kB at the most),
make a name read the same as a JSON member wherever a token is parsed, and
give a value the characters an id already has.

### 3. How a key lives

1. **Approval.** The agent's owner or a project admin, signed in within the
   last five minutes from a session the store still holds, approves a key for
   the agent under a set of labels (`CreateNonHumanIdentityKeyApproval`). The
   approval is single use and lasts 24 hours unused. It records who owns the
   agent.
2. **Registration.** The provisioning service presents its credential and
   the approval and registers the public half of an ECDSA P-256 key pair
   (`RegisterNonHumanIdentityKey`), under an external id and with the key's
   labels. The labels must include every label of the approval; the
   provisioning service may add others. The credential alone registers
   nothing: without an approval there is no key.
3. **Exchange.** The key's holder proves it holds the private half and
   receives an access token for the agent, 300 seconds long at most.
4. **Every exchange asks again who stands behind the token.** The agent must
   still have the owner the approval was given under. That owner, and the
   approver when it is someone else, must be admitted to the project by the
   one rule every agent token is issued under (`admitAgentOwner`). The
   registering credential must be active.
5. **Ending.** The provisioning service revokes the key by its external id,
   at once or at a deadline up to an hour ahead
   (`RevokeNonHumanIdentityKey`). The owner or a project admin lists an
   agent's keys and stops one (`ListNonHumanIdentityKeys`,
   `StopNonHumanIdentityKey`). Revoking the provisioning service's credential
   stops every key it registered. A revoked key is kept for a year, then
   swept.

The rules it shares with the other agent tokens live in `AuthService` and
are called, never copied: who may act on an agent, who may hand out
authority that outlasts a session, and whether a person is admitted to stand
behind an agent's token.

A revocation carries a reason, which identity stores and shows and does not
act on: `UNENROLLED`, `RETIRED`, `KEY_COMPROMISED`, `REMOVED`, and `STOPPED`
for a person's stop. Decision 7 adds `OWNER_CHANGED` and `EXPIRED`.

### 4. One service, separate from agent machines

`NonHumanIdentityKeyService` carries all five calls: the approval, which a
separate service used to carry, joins the two calls a person already made
there. Authentication is per method (the two calls of a provisioning service
take its credential, the other three a person's token), and so are the
rate-limit budgets, so nothing depended on the split.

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

- The three named columns become labels under their old names. Those names
  are now data that belongs to whoever sent it, not vocabulary of this
  service: a key's tokens carry the values they carried, and an approval made
  before the migration still asks a registration for what it was made for. A
  provisioning service keeps working by sending the same names, and renames
  its labels when it chooses.
- Audit events already recorded are not rewritten. The log says what
  happened under the names of the day.
- Earlier migrations are not edited. They are history, and a database that
  upgrades through them reaches the same schema.

### 7. The protocol (decided; lands next in v5.0.0)

These close the weaknesses the feature still has. Until they land the code
behaves as decision 3 describes, and the paragraph on each says what that
leaves open.

- **a. An approval binds everything the token will carry.** Today it binds
  the agent, the agent's owner and the labels the person approved. The
  provisioning service chooses the external id and the key, and may add
  labels, so one that sees an approval can register a key of its own with
  it. The approval will bind the `external_id`, every label, and the public
  key, by the SHA-256 of its DER SubjectPublicKeyInfo. Registration refuses
  any mismatch, and admits the approver and the agent's owner again at that
  moment.
- **b. The exchange gets its own call and needs no server challenge.**
  Today the key's holder asks for a challenge through the agent-machine
  calls, and anyone who knows a key id can hold all of that key's pending
  challenges. `ExchangeNonHumanIdentityKey` will take one assertion the
  holder signs itself, in the manner of RFC 7523: the key id, an audience of
  the issuer and the project, an issue time, an expiry at most 60 seconds
  ahead and a one-time id. The registered key verifies it, and each id is
  accepted once within its window, from a store that is swept. The key id
  field leaves the two agent-machine messages, its number and name reserved.
- **c. The token says what it is.** Today it is an `at+jwt` told from a
  delegated token by which claims are present. It will carry a type of its
  own (RFC 8725 §3.11) and keep the provisioning service's values under one
  claim named for the feature. The delegated and agent-machine verifiers
  refuse it, and its own verifier requires it.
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

- A deployment with the feature on must change its setting, its provisioning
  service, the application people approve in, whatever holds its keys and
  the resources that read the tokens together with the server.
  `docs/UPGRADE.md` gives the order.
- A replica of the previous release fails the feature's calls once the
  migration has run. Nothing else it serves is affected.
- A query over the audit log that spans the upgrade names both sets of
  event types.
- A key revoked before the upgrade is shown with the reason its old one
  became.
- Rows that existed before the upgrade carry labels under the old field
  names, until their provisioning service stops sending them and those rows
  age out.
- `buf.yaml` carries a waiver that must be deleted after the release is
  tagged. While it stands, a deleted message or a renamed field elsewhere in
  the API would not be reported.
- The name is long. It was chosen to be found and understood, and written
  out so that it is.

## Alternatives considered

- **Keep the old names as deprecated aliases.** Rejected in decision 5.
- **Name the feature for where a key lives.** A name built on "device" was
  drafted first. Identity cannot verify that a key is on a device, and the
  industry's term says whose key it is, which identity does know.
- **Rename agents to non-human identities throughout.** Not decided here:
  agent accounts, agent machines and agent OAuth are established names with
  their own ADRs, and renaming them is a change of its own.
- **Make the feature an extension of agent machines.** Rejected in decision
  4: a third party registers these keys, and an owner registers a machine.
- **Keep the provisioning service's values as named fields, under neutral
  names.** Drafted first as an enrollment, a device and a reference.
  Rejected: each name still claimed to know what the value was. An external
  id says only that it is the caller's own, and a label says nothing at all.
- **Rewrite the audit log's old event types.** Rejected: an audit log is a
  record, and the upgrade guide maps the names.
