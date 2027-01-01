# Identity: what it is, and what it is not

This page is the charter of the service: what it is for, the ideas it is built on,
how the parts fit, and what it leaves to others. Read it before you decide
something that changes any of these. How to use the service is on
[the site](https://elloloop.github.io/identity), and each section here links to its
page. How to write code here is in [AGENTS.md](../AGENTS.md).

## In one line

Identity is a service for accounts, sign-in and tenants that a product runs beside
its own code: one container and one Postgres, the same code for a product with
millions of consumers and for one that is sold to companies.

It is for:

- making accounts, and letting people back into them
- proving who somebody is, by whichever of their ways in the product takes
- sessions and the tokens that apps check
- tenants, their members, their rules, their own sign-in and their directory
- the apps that sign people in with it
- the record of everything that changed, and who changed it

It is not for:

- **what somebody may do in your product.** Identity says who they are, which tenant
  they are in and what their role there is. Which document they may open is yours to
  decide ([ADR-0001](./adr/0001-two-service-split-identity-vs-workspace.md)).
- **a profile or preferences.** It keeps a name, a picture and what it needs to let
  somebody in. The rest is your product's.
- **workspaces, teams and channels** inside a tenant. A tenant has groups, to say who
  opens which app and what a directory sends. They give no rights in a product.

## Projects

A **project** is one product's own pool of accounts, with its own settings, keys and
secrets. Nothing is shared between two projects of a server: the same address may
have an account in each, and neither knows of the other
([ADR-0002](./adr/0002-project-is-the-isolation-shard.md)). Rows are kept apart twice,
by the project in every statement and by
[row security](./postgres-rls.md) in the database.

Every request belongs to one project, found in this order:

1. The `X-Project-Key` header, which carries the public part of one of the project's
   keys. A key that is not known is refused. It never falls through to the next step.
2. The `Host` the request came to, where a project has it among its own hosts.
3. The default project, `GATEWAY_DEFAULT_PROJECT_ID`.

What a key or a host leads to is kept in memory for
`GATEWAY_PROJECT_RESOLUTION_CACHE_TTL_SECONDS` (30), at most
`GATEWAY_PROJECT_RESOLUTION_CACHE_MAX_ENTRIES` (10000) of them. A key nobody has is kept
too, so that a flood of made-up keys does not reach the database. A failed read is
not. A suspended project or a revoked key therefore stops within that time on every
server. A change of a project's settings counts at once on the server that made it, and
within that time on the others.

Two shapes of product use the same code:

- **For consumers.** One project, and accounts that belong to the people who made
  them. Nobody needs a tenant.
- **For companies.** One project with many tenants in it. Somebody has one account
  and may be in several.

A server may have two projects of its own beside its products: one for
[its staff](https://elloloop.github.io/identity/docs/operations/platform-admins), and
one for the people who
[set up projects in the console](https://elloloop.github.io/identity/docs/operations/project-console).
No product's account is ever an account there
([ADR-0023](./adr/0023-staff-and-developer-projects.md)).

### Reading all configuration through the API

What the server needs as a whole is a `GATEWAY_*` variable. What may differ from
product to product is a setting of its project, and the server describes every one of
them: its name, its type, what it may be, its default, and who may change it. A screen
that shows them needs no list of its own. No secret ever comes back out.

[Configuration API](https://elloloop.github.io/identity/docs/operations/configuration-api)

## Accounts and names

An **account** is one human in one project. It has **names**: addresses, phone
numbers, a username, accounts at a provider, a sign-in of a tenant. Beside them stand
its passkeys, its password, its authenticator and its recovery codes. The rules:

- A name belongs to one account at a time, and only once it was proved to be theirs.
  An address somebody merely typed opens nothing.
- Any of the names opens the same account. None of them is the account: the id is, and
  it never changes. Store that, not an address.
- Somebody adds and removes names by themselves, after a recent proof, and always
  keeps one way in.
- A name that a tenant gave, because the domain is the tenant's, is under the tenant's
  control. It never opens what is the person's own.
- Two accounts of one human can be made one, where the project allows it, by proving
  both.

[Ways in](https://elloloop.github.io/identity/docs/users/ways-in),
[addresses and names](https://elloloop.github.io/identity/docs/users/account-addresses),
[merging](https://elloloop.github.io/identity/docs/users/merging-accounts),
[ADR-0028](./adr/0028-one-account-many-ways-in.md)

A project's `access.mode` says who may have an account: `open`, `allowlist`, `invite`
or `closed`. One that says nothing lets nobody in. On top of that it may turn away some
whom the mode lets in: `access.block_public_email_domains` for a product that takes work
addresses alone, `access.blocked_domains` for some, and `access.exempt_emails` for the
few who are let through. These only take away. They are asked at sign-up, at every
sign-in and when a name is added, so a rule that becomes stricter reaches the accounts
there are already. Under `invite`, a project may let its tenants bring people:
`access.admit_tenant_invitations` and `access.admit_domain_join`, each off until it is
turned on. Neither holds for a tenant that somebody made for themselves: anybody can make
one, and would so let in whom the project keeps out. `access.admit_managed_accounts` lets
tenants make accounts under any mode, and `access.admit_managed_accounts_self_service`
those too that somebody made for themselves. Under `invite` a tenant's directory makes
accounts only where the tenant may make them by hand, and invites people elsewhere.

## Signing in

Every way in goes through the same calls, whether it is a mailed code, a passkey or a
company's own sign-in:

- `FindWays` says which ways a project, a tenant or an address takes.
- `StartProof` begins one of them.
- `FinishProof` takes what the person gives, and answers with a session, with the next
  step, or with a refusal that says what would help.

So an app written once goes on working when a way is added. A second step, a second
person's consent, a new address and a stricter tenant are all the same two calls again.
What an answer says never tells a stranger whether an address has an account.

[Signing in](https://elloloop.github.io/identity/docs/auth/signing-in),
[one page for each way](https://elloloop.github.io/identity/docs/auth/signing-in#the-ways)

## Sessions

A session is one sign-in on one device. It keeps the proofs it was opened with and
those added since, each with its time, so that a rule or a sensitive change can ask how
old they are.

An app holds an **access token**, which it sends with each call and which any service
can check with the server's public keys, and a **refresh token**, which `RefreshToken`
exchanges for the next pair. A refresh token works once. An app whose answer was lost
sends the same one again and gets a new answer, as long as nothing of the lost one was
ever used. After the replay time that holds for ten lost answers to one token. Else the
token may be a copy, and the session ends.

`GATEWAY_REVOCATION_MODE` says what happens to the access tokens of a session that
ended:

- `ttl`, the default: they work until they run out, which may be no more than 15 minutes
  after they were made. Checking one reads nothing.
- `session`: each names its session, and the server asks whether that still stands,
  from memory for at most `GATEWAY_SESSION_CACHE_TTL_SECONDS` (60). The project of the
  staff and the accounts a tenant manages need this mode.

[Sessions](https://elloloop.github.io/identity/docs/concepts/sessions),
[tokens](https://elloloop.github.io/identity/docs/concepts/auth-model)

## Tenants

A **tenant** is a company, a school or a team inside a project. Somebody has a **place**
in it, with a role, and may have a place in several.

- A place hangs on one of the person's addresses. That is the one the tenant sees and
  the one in the token for it, whichever way they came in.
- A tenant sets its **rule**: which ways in it takes, how many steps, how old they may
  be, from which networks. The rule is asked when somebody enters the tenant, not when
  they sign in, so it never shuts them out of what is their own or of another tenant.
- It shows that a domain is its own by a record in DNS, and then decides what happens
  with addresses there.
- It may bring its own sign-in and its own directory. A directory switches off the place
  of somebody who left, and never their account.
- Owners and admins manage it by themselves. Whoever runs the server can help when
  nobody is left who could, and each time says why.

A token is for one tenant or for the person's own space, never for both. The status of
the tenant in a token is read again from memory for at most
`GATEWAY_TENANT_STATUS_CACHE_TTL_SECONDS` (30, and never more than 300), so a suspended
tenant stops within that time. The histogram
`identity_token_tenant_lookup_duration_seconds` shows what that costs.

[Tenants](https://elloloop.github.io/identity/docs/concepts/multi-tenancy),
[a tenant's rule](https://elloloop.github.io/identity/docs/tenants/rule),
[its own sign-in](https://elloloop.github.io/identity/docs/tenants/sign-in-connections),
[members](https://elloloop.github.io/identity/docs/tenants/members),
[directories](https://elloloop.github.io/identity/docs/operations/scim)

## Apps

Another app can sign people in with this server by OpenID Connect. It is registered in a
project or in a tenant, somebody says who may open it, and it is told when a session ends
or somebody leaves. A mail program that knows only a name and a password gets a password
of its own, which opens nothing else. A tool with no sign-in at all is put behind the
gate.

[Single sign-on](https://elloloop.github.io/identity/docs/auth/single-sign-on),
[app passwords](https://elloloop.github.io/identity/docs/auth/app-passwords),
[a gate for tools](https://elloloop.github.io/identity/docs/deployment/gate),
[ADR-0026](./adr/0026-openid-connect-provider.md)

## Non-human identities

A program that acts by itself gets an identity of its own, with keys, a role, and a human
or a tenant that answers for it. It signs in with a signed statement and never holds
somebody's password or session. It stops when the one who answers for it is gone.

Making one can be repeated safely: with a `client_request_id`, a second
`CreateNonHumanIdentity` whose answer got lost gives the same identity and not another.
The id is remembered per project and caller, together with what was asked for: the same
id with a different request is refused. It gives no right. Once the identity was
revoked, given to somebody else or deleted, the id no longer finds it, and it makes no
new one either.

[Non-human identities](https://elloloop.github.io/identity/docs/auth/non-human-identities),
[threat model](./security/non-human-identities-threat-model.md),
[ADR-0025](./adr/0025-non-human-identities.md)

## Children and ages

A date of birth gives an account an **age band**: child, teen or adult. Where the lines
are is a matter of law and differs by country, so a project may set them per market under
`jurisdictions`. For an account, the lines of its own market hold, then those of
`jurisdictions.default`, then the strictest the project has, and then those of the server.
The market is what the account says it is. It is never guessed from a network address.

- **A product's own limit.** One account serves every product of a project, so a limit of
  age belongs to the product: `products.<name>.minimum_age_band`. An app says which
  product it is with the `X-Product` header, and one that does not is
  `GATEWAY_DEFAULT_PRODUCT`. Somebody too young is refused with `PERMISSION_DENIED` and
  a message that begins with `product_age_restricted`, after they proved who they are
  and never before, at a sign-in and at a renewal. Somebody whose age is not known is
  let in: the limit is there to stop those who are known to be too young.
- **Asking everybody.** With `age_gate.require_dob`, nobody has a session without a date
  of birth. The refusal carries `DOBRequiredDetails` with a ticket that lasts ten
  minutes. The app asks for the date and sends both with `SubmitDateOfBirth`, and the
  sign-in goes on where it stopped. The date can be given once. Accounts from before are
  asked at their next renewal, so tell the people who write your apps before you turn it
  on.
- **Children.** A child who signs up alone has no session until a parent consents. A
  parent can also make the account, and then looks after it: its username, its password,
  its sessions, whether it is open at all. Every such call needs the bond between the
  two and a recent proof of the parent. The bond ends when the parent takes the consent
  back, and it gives no more rights from the day the child is of age.

[Children's accounts](https://elloloop.github.io/identity/docs/users/managed-minors)

## How the parts fit

A call goes through three layers, and each knows only the one below it:

1. **The edge** finds the project, checks the token, and asks what the table of calls
   says of that one: who may make it, with which role, how recent a proof. This happens
   before any of the call's own code runs.
2. **One package for each area** decides. Accounts, proofs, sessions, tenants, members,
   connections, directories, apps, messages, non-human identities and children each have
   one, and they know each other through small interfaces.
3. **The stores** are SQL and nothing else. A statement joins the transaction of its
   caller, so that what belongs together is written together or not at all.

[Architecture](https://elloloop.github.io/identity/docs/concepts/architecture)

**The contract** is [`identity.proto`](../proto/identity/v1/identity.proto). What a call
asks of its caller is written on the call there, and the server, the reference and the
tests all read it from the same place. **The tables** are the migrations in
[`internal/repo/postgres/migrations`](../internal/repo/postgres/migrations), with a
comment on each table and on every column that needs one.

### Keys

Tokens are signed with RS256 by a `jwt.Signer`. By default the keys are in a file, which
is read again on `SIGHUP`, so the image needs nothing from outside. With
`GATEWAY_JWT_SIGNER=kms_aws` they stay in a key service and never leave it. Another
service is another implementation of the interface. The server refuses to start when a key
it signs with is not among those it publishes, so nobody ever gets a token that cannot be
checked.

[Signing keys](https://elloloop.github.io/identity/docs/installation/jwt-keys),
[rotating them](./key-rotation.md)

What projects store, such as a provider's secret or a signing key of an app, is encrypted
in the database with `GATEWAY_PROJECT_SECRETS_KEY`.

### Limits

There are two kinds, and they stop different things:

- **By network address**, for what anybody may call. Each server counts in its own
  memory, per project, over `GATEWAY_RATE_LIMIT_WINDOW_SECONDS` (60). Beside each
  project's own count stands one for the whole server, `GATEWAY_RATE_LIMIT_HOST_WIDE_FACTOR`
  times as large. The variables that begin with `GATEWAY_RATE_LIMIT_` set them.
- **By name**, for wrong answers. How often somebody guessed at one address, one number or
  one account is counted in the database, all servers together, so a guesser gains nothing
  by changing networks or servers.

A call beyond a limit is refused with `RESOURCE_EXHAUSTED`.

### Events

What changes writes its own news in the same transaction: an account was made, a session
ended, somebody left a tenant. A sender takes them from there and delivers them to the
project's own endpoints, signed, again and again until they are taken or too old. So an
event is never sent for something that did not happen, and never lost because a server
stopped. It may arrive twice; its id says so.

The audit log is written the same way, so a change without its line does not exist.

[Webhooks](https://elloloop.github.io/identity/docs/installation/configuration#webhook-subscriptions),
[audit log](https://elloloop.github.io/identity/docs/operations/audit-logging)

### What runs by the clock

Beside answering calls, each server sends messages and events, tells apps what changed,
ends the places of guests whose time is over, deletes accounts whose waiting time has
passed, and clears away what has run out. They share the work through the database, so it
does not matter how many servers there are. `identity_sweeper_runs_total` and
`identity_sweeper_errors_total` count each piece by name.

[Observability](https://elloloop.github.io/identity/docs/operations/observability)

## How it is run

- **One deployment for each product or family of products**, with its own database. Two
  products that share no accounts can be two projects of one server, or two servers.
- **Any number of servers beside each other.** They keep nothing that another one needs.
  What each has in memory is a copy that runs out within a minute, and the counts by
  network.
- **`identity migrate` before the new version serves**, as a step of its own.
- **Inside a Go program** as well as a container: see [embedding](./embedding.md).

## What it does not do

- **Sessions across deployments.** Two servers share none. An app of one can sign people
  in with the other by OpenID Connect, like any app.
- **Accounts across projects.** Somebody with an account in two projects has two accounts.
- **Rights inside a product.** See the first section.
- **Taking over the accounts of another service.** A project's admins can make accounts by
  API, and people prove their addresses the first time they come. There is no import of
  passwords.

## Decisions

Why something is as it is stands in a record of its own. If you want to change one, write
down what is different now, in a new record that names the old one.

| Record | What it decides |
| --- | --- |
| [0001](./adr/0001-two-service-split-identity-vs-workspace.md) | Sign-in and tenants here, rights inside a product elsewhere |
| [0002](./adr/0002-project-is-the-isolation-shard.md) | The project is what keeps products apart |
| [0003](./adr/0003-global-user-pool-per-project-login-by-email.md) | One pool of accounts for each project |
| [0010](./adr/0010-per-project-oauth-providers.md) | Each project brings its own clients at the providers |
| [0011](./adr/0011-hub-oauth-provider-sharing.md) | A project may use the server's clients, if it asks for it |
| [0012](./adr/0012-client-assurance-layer.md) | Showing that a call comes from the real app |
| [0013](./adr/0013-anonymous-identity.md) | Accounts without a name, which can get one later |
| [0014](./adr/0014-agent-accounts.md) | Accounts that no human signs in to |
| [0015](./adr/0015-native-oauth-client-registry.md) | Which apps on a device may use a provider's own sign-in |
| [0016](./adr/0016-delegated-agent-oauth.md) | A program acting for somebody, with their consent |
| [0017](./adr/0017-durable-agent-machine-access.md) | A program's lasting access, which its owner manages |
| [0018](./adr/0018-self-service-tenants-and-tenant-selection.md) | People make tenants themselves, and choose one for a token |
| [0019](./adr/0019-per-host-oauth-clients.md) | A provider client for each host of a project |
| [0020](./adr/0020-per-host-passkey-relying-parties.md) | Passkeys for each host of a project |
| [0021](./adr/0021-tenant-managed-accounts.md) | Accounts that belong to a tenant |
| [0022](./adr/0022-project-console-and-project-members.md) | A project's own people manage it |
| [0023](./adr/0023-staff-and-developer-projects.md) | The staff and the console have projects of their own |
| [0024](./adr/0024-non-human-identity-keys.md) | Keys of non-human identities |
| [0025](./adr/0025-non-human-identities.md) | Non-human identities are identities like any other |
| [0026](./adr/0026-openid-connect-provider.md) | Apps sign people in by OpenID Connect |
| [0027](./adr/0027-project-integrations-and-secrets.md) | A project's own integrations, and secrets nobody can read back |
| [0028](./adr/0028-one-account-many-ways-in.md) | One account with many ways in, and a door each tenant sets |
