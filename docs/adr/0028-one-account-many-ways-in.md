# ADR-0028 — One account, many ways in; a door each tenant sets

## Status

Accepted (2026-12-25), for v8.0.0.

**Supersedes** [ADR-0003](0003-global-user-pool-per-project-login-by-email.md)
where it says that login is always by email and that an account is found by the
one address it has. Its first half stays: the pool of people is a project's
and not a tenant's. **Supersedes** what
[ADR-0018](0018-self-service-tenants-and-tenant-selection.md) says of login
policies: a tenant has a rule instead, and the rule is asked at another moment.

## Context

An account was its address. It had one email, which was how it was found, and
everything else hung on that: a password, passkeys, provider links, places in
tenants. Four things followed from it, and none could be mended by itself.

- **A second address was a second account.** Somebody who signed up with a
  personal address and was later invited at work had two accounts, two sets of
  passkeys, and no way to make them one. A provider that knew another address
  of theirs made a third.
- **A tenant could not decide how people enter.** Its login policy took effect
  at sign-in, on the whole account, and reached people by the domain of their
  one address. A member with another address could not meet it, so a tenant
  with a policy refused them whatever they had used. Nobody could be asked for
  one more step when they entered.
- **Whoever ran the mail of a domain had the account.** A code to an address
  opened the whole account, a person's own part of it included, so a tenant
  that controlled a domain controlled every account with an address on it.
- **Each way in had calls and tables of its own.** A password, a mailed code, a
  mailed link, a phone code, a provider and a passkey were six pairs of calls,
  six ways of limiting guesses and six places to forget a rule. There was no
  record of what a session had proved, so nothing could ask it for a second
  thing.

## Decision

### Names are rows, and each belongs to one account

Every address, phone number, username, account at a provider and account at a
tenant's own sign-in is a row of one table, `identifiers`. A live row belongs
to one account, and no two accounts of a project hold the same name. A row says
what it may do: sign in, only get the account back, or be used on one account a
tenant made. The email, phone number and username of a user record are for
showing. Nothing is found by them.

### Every way in is a proof of one kind

`StartProof` begins a proof and `FinishProof` ends it, whichever way it is
made. One place makes codes, keeps their digests, counts wrong answers and
limits how often somebody may ask. What a proof is for is said when it begins:
to sign in, to add to a session, or for one call. A proof made for one purpose
is worth nothing for another.

### A session keeps what it has proved

A session has a row for each proof it was given: the way, the identifier or
credential, whether it counts as one step or two, and when. What is asked
later is compared with those rows. A session is brought up to more by one more
proof, and never by signing in again.

### A place hangs on an address

A member belongs to a tenant by one of their identifiers. An address that is
taken back takes the place with it. The rest of the account stays as it is.

### The door asks the tenant's rule at each entry

A tenant has a rule: which ways it takes, how many steps, how recent, whether
an address on its own domains is needed, what it asks of guests and of
non-human identities. The rule is asked when somebody enters that tenant, and
again when a token for it is renewed. It says nothing of the person's other
tenants, but for the tenant's own addresses, which follow its rule wherever
they are used. A refusal names what is missing, so an app can ask for exactly
that. A project says which rule a tenant starts with and which parts of it an
admin may change.

### A tenant controls only what is its own

A tenant controls the names on its verified domains, and what was added while
only those names had opened the account. It can take these back. It never
reaches a person's own addresses, passwords or passkeys, and a way in that a
tenant controls never opens the person's own space. An account the tenant made
is the tenant's until it lets it go.

### Weighed, and not taken

- **One account for each tenant.** Each tenant would have full say over its
  accounts and need no rule about what is whose. A person with three tenants
  would have three passwords and three passkeys for one product, and a personal
  account beside them. It is what people had when their two addresses made two
  accounts, and what they asked to have mended.
- **Joining accounts by an equal address.** An account would take over another
  one whenever a provider or a directory named the same address. That is how
  somebody who comes to control an address, by a lapsed domain or as the next
  person in a job, gets the account of the one before. Two accounts become one
  only when somebody proves both.
- **Writing the older and the newer tables side by side.** The server could
  write both for some releases, and go back at any time. Every rule would then
  have to hold in two forms, and the older one has no words for most of them: a
  second address, a paused place, what a session proved. A difference between
  the two would be found in the worst case by somebody in the wrong account.
- **The tenant's rule on the whole account.** One question at sign-in is
  simpler than one at each door. It lets one tenant lock a person out of
  everything else they have, or lets the weakest tenant's rule open the others.

## Consequences

- One migration moves every account at once, `0100_copy_names_and_rules`, and
  nothing is written to the older tables after it. **The way back is a copy of
  the database**: what was written since is lost with it.
  [UPGRADE.md](../UPGRADE.md) has the check that says beforehand what the
  migration will meet, and the order of the steps.
- Where two accounts had one name, one of them keeps it. The other keeps
  everything else and is told.
- A session from before has one proof, of an earlier way. It counts as one step
  and never as two, so a tenant or an app that asks for more asks those people
  once.
- The calls that knew one way each stay for a time, and run as the two new
  ones. They have no words for a step that is missing, so they refuse where the
  new ones would ask. They go in a release of their own.
- A client that shows a sign-in has to follow an answer: signed in, one more
  step, an address nobody holds, or several accounts to choose from. It no
  longer decides by itself which way to offer.
- Entering a tenant reads its rule and what the session proved. Both are read
  in one statement by keys, at entry and at a token's renewal, and not at every
  request: a rule that is made stricter reaches a session within the life of a
  tenant token.
- A new way in is one implementation behind the two calls, one word in a
  project's settings and one in a tenant's rule. It has no calls and no table
  of guesses of its own.
- `users.email_fold`, `login_policies` and the tables of codes, one for each
  way, are read by nothing and go in a later migration.
- Emails an account had, and lost, stay as rows. They are personal data, and
  are deleted with the account and by the project's retention.
- Postgres is the one database. A rule for each tenant is judged in statements
  over many rows, with locks, and one that held on two of three stores would not
  be a rule. The stores in a SQLite file and in memory are gone, so what older
  records here say of them no longer holds.
