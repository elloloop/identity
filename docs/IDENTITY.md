# Identity service: what it is, what it isn't

This document is the **charter** for the identity service. It exists so
that future contributors (human or agent) don't have to re-derive what
the service is *for* every time they touch the code. If you find
yourself making an architectural decision and you can't tell which
shape the answer should take, read this first — most of those decisions
are already made here.

The companion engineering rules ([AGENTS.md](../AGENTS.md)) say *how*
to write code in this repo. This document says *what* the code is.

---

## v1.0 breaking changes (read first if you upgraded)

v1.0 is the Project/Tenant/Domain redesign (ADR-0001..0009). It removed
several pre-v1.0 features that older copies of this document still
described as live. Upgrading from a pre-v1.0 deployment is a **breaking
schema reset — there is no in-place data migration in this release** (a
legacy-data migration script is the remaining tracked v1.1 follow-up;
Postgres row-level-security hardening already shipped in v1.0 via migration
`0016_enable_rls_data_plane`). What changed:

- **`OrganizationSignup` removed**, along with the `Organization` /
  `OrganizationMembership` storage. Multitenancy is now modelled by
  **Projects** (the isolation shard) with **Tenants** auto-formed from
  verified email domains inside a project (ADR-0002, ADR-0004). Since
  [ADR-0018](./adr/0018-self-service-tenants-and-tenant-selection.md) a
  project may also let a signed-in user create a tenant of their own.
- **`mode=single | multi` removed**, together with its env vars
  (`GATEWAY_IDENTITY_MODE`, `GATEWAY_TENANT_HOST_BASE_DOMAIN`,
  `GATEWAY_TENANT_RESOLUTION_SOURCES`). There is one code path now: every
  request resolves a **Project** first, then a **Tenant**.
- **Data-plane storage re-keyed `tenant_id` → `project_id`** (ADR-0002);
  `project_id` is the leading column of every data-plane index.
- **`TenantAdmin` / `RepositoryForTenant` embedding options removed**;
  the per-project repository is resolved internally from the request's
  project scope (`RepositoryForProject`).

The decision log at the end of this document still records the pre-v1.0
rationale where it remains useful as history; the ADRs under
[`docs/adr/`](./adr/) supersede the entries they reference.

---

## One-line summary

Identity is a **reusable, Firebase-style authentication and account
service**. One codebase, deployed per product; multitenancy is resolved
per request as **Project → Tenant**, not chosen by a boot-time mode flag.

## What identity is for

Identity is **not** specific to any one product. It is a shared service
that other products at the company depend on for:

- Account creation (password signup, OAuth, passkeys, invitation,
  admin-provisioned)
- Login (password, TOTP, recovery code, passkey, QR cross-device, OAuth
  IdP)
- Session and refresh-token issuance, rotation, and revocation
- Identity verification (IDV) gating for tenants that require it
- Account-level role/status (admin/member/guest, active/locked/
  deactivated/suspended)
- Audit of every state-changing identity event
- A console where a project's own members configure it and manage its
  users, signed in with an account instead of the operator's admin secret
  ([Project console](#project-console))

It is **not**:

- A general-purpose authorisation engine (RBAC for product features
  lives in the consuming product).
- A user-profile / preferences / settings store (the consuming product
  owns its own user-attached data).
- A multi-product "single sign-on across products" service (each
  product deployment is independent).

## The products it's designed for

Two shapes. The Project/Tenant model is designed so any new product fits
into one of them. Both run the
**same** code path — the difference is how many tenants form inside a
project, not a boot-time mode.

### Shape 1 — B2C, one project, consumer signups

**Example:** a coursera-/pluralsight-style learning product.

- The product is **one Project.** Every end-user signing up joins that
  project's global user pool, keyed by email (ADR-0003).
- Consumer signups (gmail/outlook/…) do **not** form a tenant — public
  email domains never imply a company. If the product has groups,
  classes, teams etc., those are application-level concepts owned by the
  product (or the separate workspace service), not by identity.
- Signup is self-serve; scale is millions of end-users.

### Shape 2 — B2B, tenants auto-form from email domains

**Example:** a Microsoft-Workspace- / Google-Workspace-style productivity
suite (email, productivity tools).

- The product is **one Project per customer-shard** (or a single project
  serving many companies). **Tenants** form automatically: the first user
  of a non-public email domain (`acme.com`) auto-creates a `latent`
  tenant; it becomes `claimed` once that domain is verified (ADR-0004).
- Membership is derived from a verified domain or materialised by an
  explicit invite / admin grant (`tenant_memberships`). There is no
  "organisation" object — a Tenant IS the company entity.
- Where the project allows it (`tenants.self_service`), a signed-in user
  can also create a tenant with no domain (`CreateTenant`), becoming its
  owner, and invite others to it. It is the same entity as a domain tenant,
  claimed from creation (ADR-0018).
- An owner hands a tenant on to another member with
  `TransferTenantOwnership`, becoming an admin. When no owner can act but
  an admin both can sign in and holds an active membership, the admin
  invites a new owner; once no owner or admin who is a human both can sign
  in and holds an active membership, an operator appoints one with
  `AdminRecoverTenantOwnership` (ADR-0018, Ownership).
- An owner or admin makes a member an admin, or an admin a member, with
  `SetTenantMemberRole`. An owner's role changes only by a transfer, only an
  account that could own a tenant is made an admin, and no change leaves a
  tenant without an active owner or admin (ADR-0018, Setting a member's
  role).
- An owner or admin stops a member acting in a tenant for a while with
  `SuspendTenantMember`, which keeps the membership's role and source at
  status `suspended`, and lets them back with `RestoreTenantMember`. A
  suspended member cannot select the tenant, administer it, or come back
  through an invitation or a domain join on their own (ADR-0018,
  Suspending a member).
- Onboarding:
  1. **Domain self-service** — a user with a company email signs up; the
     tenant auto-forms; once a domain owner verifies the domain, other
     domain users are members by derivation.
  2. **Invitation** — a tenant admin invites someone by email
     (`InviteUser` / `AcceptInvitation`, backed by `tenant_invitations`),
     optionally with a note: one line of plain text, at most 280
     characters, that the email and the invitation page show as the
     inviter's own words, escaped. A note gives no authority (an invitation
     never gives ownership or more than the inviter's role, and acceptance
     asks whether the inviter may still give it), and a tenant made through
     self-service, a non-human identity and a managed account's set-up link
     take none.
  3. **Joining by domain** — once a tenant admin turns it on for a verified
     domain (`SetDomainJoin`), a human on that domain who is in no tenant
     of it finds the tenant (`ListJoinableTenants`) and joins it as a
     domain member (`JoinTenantByDomain`) without an invitation: someone
     left in the domain's latent tenant when a different tenant verified
     the domain, someone whose email moved onto the domain after signup, or
     someone whose membership ended (ADR-0018, Joining by domain). A
     human an owner or admin removed (`RemoveTenantMember`) cannot join
     this way until an invitation or an operator's grant lets them back
     in (`tenant_member_removals`), and a suspended one cannot until they
     are restored.
- Per-request resolution is **Project first, then Tenant**: the project
  is resolved from an `X-Project-Key` credential or the `Host` header (a
  project auth-domain), and the tenant from the authenticated user's
  email domain / membership.

## Tenancy model: Project, Tenant, storage scope

The redesign keeps three "tenant-like" concepts strictly distinct
(ADR-0002; full table in [`docs/redesign/schema.md`](./redesign/schema.md)):

| Concept | Plane | What it is | Cardinality |
|---|---|---|---|
| **Storage scope** | physical | The physical shard the data lives on (a tenant-shard-db tenant, or a Postgres scope). Equals `GATEWAY_DEFAULT_TENANT_ID` for the default project. | 1 per Project |
| **Project** | control plane | A *logical* control-plane isolation entity (a Firebase project). Maps onto exactly one storage scope, but `Project.id != storage_scope_id`. | 1 per storage scope |
| **Tenant** | data plane | A *logical* company or team entity: auto-formed per non-public email domain (claimed once a tenant verifies it), created by an operator, or created by a signed-in user where the project allows it (ADR-0018). | many per Project |

The **Project is the isolation shard** (ADR-0002 inverted the old
"tenant = shard" model). Every data-plane row carries `project_id` as the
leading column of every unique and secondary index; a mandatory
`WHERE project_id = $1` predicate is injected once at the repository
boundary (`RepositoryForProject`). The old `tenant_id`-keyed storage and
the `mode=single | multi` boot flag are gone.

**Resolution is Project-then-Tenant, per request.** The project-resolution
middleware (`internal/middleware/project.go`) resolves the project in this
precedence:

1. the **`X-Project-Key`** credential header (a publishable/secret/mTLS
   key's `public_id`); an explicit key that does not resolve is rejected
   (`Unauthenticated`), never silently downgraded;
2. the request **`Host`**, matched against a `project_auth_domains`
   hostname (a serving hostname like `auth.acme.example` — NOT a tenant
   email domain);
3. the **default project** (the zero-config pin: `GATEWAY_DEFAULT_PROJECT_ID`,
   default `"default"`, mapped onto the `GATEWAY_DEFAULT_TENANT_ID`
   storage scope).

Only the **postgres** driver has a control plane (the `projects` /
`project_credentials` / `project_auth_domains` registry); the sqlite and
memory drivers run with a nil resolver, so every request pins to the
default project (steps 1–2 are skipped). The resolved project scope rides
the request context; services read it to pick the per-project repository.

Once the project is fixed, the user's **Tenants** are the company or team
entities inside that project they belong to through a `tenant_memberships`
row: from their email's domain (counted only while the email is verified and
on a domain the tenant has verified), an invitation, a grant, or creating the
tenant. `ListMyTenants` lists them; they do not set the token. A token's
`tenant` claim is the deployment default, `GATEWAY_DEFAULT_TENANT_ID`, unless,
with tenant selection on, the user chose one of their tenants on
`RefreshToken` (ADR-0018). A user with a `gmail.com`/`outlook.com`
address forms no tenant — public providers are blocklisted at signup,
domain-verify, and derived-membership (`GATEWAY_PUBLIC_EMAIL_DOMAINS`
extends the built-in set).

**The storage layer** (Postgres or SQLite) stores the data. SQLite is the
single-file, single-project embedded tier (`internal/repo/sqlite/`): it
seeds the boot-default project but has no control-plane registry or
governance stores — those stay Postgres-only.

## Configuration: Project resolution, not a mode flag

There is no boot-time tenancy mode. The relevant knobs:

```
GATEWAY_REPO_DRIVER                 = postgres | sqlite | memory  # postgres has the control plane
GATEWAY_DEFAULT_PROJECT_ID          = <string>   # default "default"; the seeded control-plane Project id
GATEWAY_DEFAULT_TENANT_ID           = <string>   # the storage scope the default project maps onto
GATEWAY_DEFAULT_PROJECT_AUTH_DOMAINS= <csv>      # serving hostnames seeded (verified) on the default project; first is primary
GATEWAY_DEFAULT_PRODUCT             = <string>   # default "default"; product slug attributed to a request with no X-Product header
GATEWAY_REQUIRE_VERIFIED_AUTH_DOMAIN= <bool>     # default true; primary auth-domain (branded links) must be DNS-verified. false lets an unverified is_primary host drive links
GATEWAY_ADMIN_API_SECRET            = <secret>   # authenticates control-plane admin RPCs; empty disables them, except the tenant operations called with a tenant_operator credential and no secret, which check it (a live one is admitted, any other refused)
GATEWAY_PUBLIC_EMAIL_DOMAINS        = <csv>      # extra public domains that never auto-form a tenant
GATEWAY_PROJECT_RESOLUTION_CACHE_TTL_SECONDS = <int>  # default 30; in-process cache for credential/Host→project resolution; 0 disables
GATEWAY_PROJECT_RESOLUTION_CACHE_MAX_ENTRIES = <int>  # default 10000; LRU bound on cached resolution keys
GATEWAY_TENANT_SELECTION_ENABLED    = <bool>     # default false; RefreshToken may choose the token's tenant (postgres only)
GATEWAY_TENANT_STATUS_CACHE_TTL_SECONDS = <int>  # default 30, at most 300; cache for a selected tenant's status; 0 reads it per request
```

Per-request project resolution (credential-key→project and Host→project)
runs ahead of the rate limiter and on every CORS preflight, so each
uncached request would issue 2-3 control-plane queries — a DoS-amplification
and scaling liability. A short-TTL, LRU-bounded in-process cache fronts both
resolution paths. The TTL is deliberately short so a suspended project or
revoked credential is never served stale beyond it; there is no explicit
invalidation. The cache caches misses as well as hits (so a flood of unknown
keys cannot bypass it) but never caches transient store errors.

A token whose `tenant` was chosen on `RefreshToken` makes the auth middleware
read that tenant's status, to refuse a suspended one. A second in-process
cache, keyed by project and tenant and bounded at 10000 entries, fronts that
read with its own TTL (`GATEWAY_TENANT_STATUS_CACHE_TTL_SECONDS`), so a
suspension takes effect within it. It never caches an error: a read that
fails answers the request 503. The histogram
`identity_token_tenant_lookup_duration_seconds` times the reads, labelled
`outcome` (`hit`, `miss`, `error`).

On boot, the postgres driver seeds the default `Project` (mapped onto the
`DefaultTenantID` storage scope) and any `DefaultProjectAuthDomains`
(seeded verified, since they are deployer-owned). Additional projects,
credentials, and tenants are provisioned out-of-band by a platform
operator through the control-plane admin RPCs (`AdminCreateProject`,
`AdminCreateProjectCredential`, `AdminCreateTenant`, `AdminAddTenantAdmin`,
`AdminAddTenantMember`),
and read back with `AdminGetTenant` and `AdminListTenants` (a tenant's own
record, never its members or domains; every status, newest first, paged by
an opaque cursor, 50 by default and at most 200), and suspended and restored
with `AdminSuspendTenant` and `AdminRestoreTenant` (each with a reason the
audit trail keeps), and given an owner again with
`AdminRecoverTenantOwnership` once none of its owners or admins who is a
human both can sign in and holds an active membership (also with a
reason). Until a claimed tenant has such an owner or admin, the operator also
sets it up: `AdminRegisterTenantDomain` and `AdminVerifyTenantDomain` prove
its domains, and `AdminCreateTenantInvitation` creates its first managed
accounts. `AdminListTenantDomains` reads a tenant's domains at any time. They
authenticate via the `GATEWAY_ADMIN_API_SECRET`
shared secret rather than a user token. With the secret empty (the default) those RPCs return
`CodeUnimplemented`, so a deployer who never sets it cannot reach them. The
one exception is the tenant operations below called with a `tenant_operator`
credential and no secret: the credential is checked, a live one admitted and
any other refused with `CodePermissionDenied`.

The tenant operations among them (`AdminGetTenant`, `AdminListTenants`,
`AdminSuspendTenant`, `AdminRestoreTenant`, `AdminRecoverTenantOwnership`,
`AdminCreateTenant`, `AdminAddTenantAdmin`, `AdminAddTenantMember`,
`AdminRegisterTenantDomain`, `AdminVerifyTenantDomain`,
`AdminListTenantDomains` and `AdminCreateTenantInvitation`), and
the operator's `GetLoginPolicy`, also accept a `tenant_operator` project
credential (`ok_…`), presented in `X-Tenant-Operator-Key` in place of the
secret, so a service that runs one project's tenants, creating them,
appointing their first owners and adding their members included, never
holds the secret that governs every project.
It is confined to its own project: each call must name it, and the tenant
and account an `AdminAddTenantAdmin` or `AdminAddTenantMember` names must
be the project's, whoever calls it. Its `AdminAddTenantAdmin` appoints only a tenant's first owner or
admin, under `AdminRecoverTenantOwnership`'s rules, so it never overrides or
lowers people who can govern. `AdminAddTenantMember`, with either
credential, adds an active member to any claimed or suspended tenant of the
project, governed ones included, without their owners' invitation; it never
changes a membership already active, nor lets back in a human the tenant
suspended or removed. So whoever holds a credential can put any signed-up
human of the project into any of its tenants: mint one only for a service
trusted with that, and revoke it if it leaks. The three calls that set a
tenant up are refused, whoever makes them, once an owner or admin who is a
human can sign in and holds an active membership. A set-up link one of them
sent before then keeps working until it expires, an owner or admin revokes it
or a newer one replaces it, and revoking the credential does not stop it. A
credential restores a suspended tenant a credential created even when nobody governs
it; every other restore still needs a creator, owner or admin. It is read
uncached on every call, as a directory reader's is, so a revocation or a
suspended project refuses it from the next call. It works with the secret
empty too, though minting and revoking one take the secret. What it changes
is audited with the credential as the actor (`credential:<id>`), a
creation as `tenant_created`, a grant as `tenant_admin_added`, an
addition as `tenant_member_added`, a domain as `tenant_domain_registered` and
`tenant_domain_verified` and a managed account as `managed_account_created`,
and its refusals as `tenant_operator_refused` under its project. The calls that
present it share one per-IP budget (`GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP`)
on both transports.

#### Reading all configuration through the API

A host that builds its own admin screens does not have to know the config
by heart. Three read-only operator RPCs, taking the admin secret or a platform
admin's token like every operator RPC, describe it:

- `AdminDescribeProjectSettings` returns a catalog of every key a project's
  `config_json` can hold: its path (`access.mode`,
  `products.*.minimum_age_band`), type, allowed values, bounds, default,
  format, whether it is a write-only secret and which RPC sets it, and
  whether the project's own members may change it. Its paths and types are
  read from the types the server decodes `config_json` into, and its allowed
  values are the lists the validators check, so it describes exactly the
  config this server accepts.
- `AdminGetServerSettings` returns every `GATEWAY_*` setting with its
  default and the value in use, read from the configuration the server
  loaded, not its environment, so it is right for an embedded server too.
  Redaction is default-deny: a boolean or integer is shown, and a string
  only when it is on a reviewed list of settings that hold nothing secret
  (`publicServerSettings`). Every other one reports only whether it is set.
- `AdminListProjects` pages through the projects in id order, 50 by default
  and at most 200, each with its status, storage scope, config version and
  primary auth domain.

`GetProjectConfig` returns the config's version, and `UpsertProjectConfig`
given it back as `expected_version` writes only if no other write has landed
since (`ABORTED` otherwise). Without it a write replaces whatever is stored,
as before.

Secrets are write-only through both. Neither returns the value of a setting
the catalog marks `secret` (a client secret, a private key, a service-account
key), in any letter case, and `UpsertProjectConfig` keeps a stored secret the
written config leaves out wherever the object it sits in is still there. A
config read, changed and written back keeps every secret, so a platform
admin's browser never holds one; removing a provider's object removes its
secret. Set or rotate a secret with the RPC its descriptor names.

#### The first platform admin

Platform admins are accounts of the staff project (`GATEWAY_STAFF_PROJECT_ID`)
that hold a grant; see "Platform admins" below. `CreateFirstPlatformAdmin`
makes the first one: an active account of the staff project, its email taken
as verified, with the in-project admin role so it can invite the other staff,
granted platform admin. If the request omits a password the server generates
one and returns it **once**; a supplied one must meet the strength policy, and
only its bcrypt hash is stored.

- It **always requires the admin secret**. An account it makes can act as the
  operator, so there is no zero-config, first-come path.
- It makes **only the first**: once the staff project has any grant it is
  `FAILED_PRECONDITION`. The check and the grant are one locked decision, so
  concurrent bootstraps make exactly one platform admin. Later ones are
  granted with `AdminGrantPlatformAdmin`.
- It never takes over an account: an address the staff project already has an
  account for is `ALREADY_EXISTS`. Grant that account instead.
- `GATEWAY_DISABLE_FIRST_ADMIN_BOOTSTRAP=true` closes it entirely, for a host
  that grants its first platform admin another way.

Like the other control-plane RPCs it is postgres-only.

### Per-product age guardrails

A project owns one account pool, and one account signs into every product
that pool serves. A product's audience rating is therefore not a property
of the account — it is a check at that product's door. Identity enforces a
per-product **minimum age band** at sign-in and at token refresh: the
Google model completed, where one account authenticates everywhere but
each product decides who it will issue a session to.

**Products identify themselves per request** with the `X-Product: <slug>`
header (e.g. `product-a`, `product-b`). A request with no header is
a client that predates it and is attributed to `GATEWAY_DEFAULT_PRODUCT`,
so a legacy client is gated as the app it actually is rather than escaping
the gate. Slugs are case-insensitive.

**Policy lives in the resolved project's `config_json`**, under `products`,
written with the existing `UpsertProjectConfig` admin RPC — there is no new
admin surface, and no deploy is needed to add a product or change a rating:

```json
{
  "products": {
    "product-a": { "minimum_age_band": "teen" },
    "product-b": {},
    "product-c": {}
  }
}
```

A product may also carry a `branding` block with the fields of the
project's `branding` block. It brands the password-reset and
email-verification emails whose request names that product in its
`product` field, field by field over the project's branding; it plays no
part in the guardrail.

`minimum_age_band` is `child`, `teen`, or `adult` — the lower-cased
`AgeBand` spellings. It **fails OPEN**, the inverse of `access.mode`: an
absent `products` block, an absent slug, and an absent `minimum_age_band`
all mean "no age restriction", so enabling the feature changes no existing
deployment's behavior. What fails LOUD is a malformed policy: an
unrecognized band string is rejected by `ParseProjectConfig`, so a typo
fails the config write (and makes the resolver refuse the project) rather
than quietly serving a missing guardrail as "unrestricted".

**Enforcement** sits at `issueTokensWithSessionStart` — the single point
every token pair is minted from. That covers every session-issuing path
(password login and signup, email-code redeem, magic-link redeem, OAuth
redeem, hosted-OAuth callback and redeem, native mobile OAuth, passkey
login and signup, TOTP second factor, QR poll, invitation acceptance) plus
**token refresh**, so a session issued before a product was restricted
stops renewing once it is. The check runs strictly AFTER authentication
succeeded, so a denial can never disclose whether an email exists.

An account below the product's minimum is refused with ConnectRPC
`permission_denied` and a message containing the stable token
`product_age_restricted`. Clients match on that token and show kind,
child-appropriate copy — never a raw error.

**Unknown age passes.** `AGE_BAND_UNSPECIFIED` — an account with no date of
birth on file, or any account when `GATEWAY_AGEGATE_ENABLED` is off — is
admitted. The gate exists to stop accounts KNOWN to be too young, not to
force birthdate collection on everyone, which would be the worse privacy
outcome. Child accounts always have a date of birth by construction (the
kid signup flows require one), so the gate still catches exactly the
population it exists for. When a deployment must close even that gap —
"we must know everyone's age" — that is `GATEWAY_AGEGATE_REQUIRE_DOB`,
below.

### Required date of birth (the completion step)

A control-plane project can set `age_gate.require_dob: true` in its
`config_json` to require this completion step for that project alone. It is
additive to `GATEWAY_AGEGATE_REQUIRE_DOB`; false or absent never relaxes the
deployment requirement. Age classification must be enabled; a project that
requires a DOB while classification is disabled refuses session issuance.
The stored project policy is checked on default, explicit-project and native
routes, before refresh consumption or profile writes.

Use the optional `date_of_birth_unix_ms` field on signup, managed-child creation
and `SubmitDateOfBirth`. Omitted means unknown; explicit zero is 1970-01-01;
negative timestamps represent earlier dates. The original `date_of_birth_ms`
field remains accepted with zero meaning unknown. Conflicting supplied values
are rejected. User responses include both fields, with presence retained in
`date_of_birth_unix_ms`.

Hosted OAuth returns its opaque one-time code even when DOB completion is
required. Redeeming that code returns `DOBRequiredDetails`; completion tickets
never appear in redirect URLs. Other authentication and access denials still
refuse the callback, and a redeemed code cannot be reused.

**Storage rollout:** PostgreSQL migration 0062 and SQLite migration 0030 add
an explicit presence marker, backfilled from existing positive dates. Legacy negative dates remain unknown
until the authenticated user completes the profile again; new presence-aware
negative dates are known historical dates. Upgrade
all serving replicas before accepting presence-aware writes: older replicas
interpret epoch zero as missing and cannot enforce its set-once semantics.
Downgrading removes that marker and makes an epoch-zero DOB unknown again;
stop completion/signup writes during rollback. Existing nonzero dates survive
both directions. DOB presence changes revoke non-human identity authority just like date
changes.

`GATEWAY_AGEGATE_REQUIRE_DOB` (with `GATEWAY_AGEGATE_ENABLED`) makes a date
of birth a precondition of holding a session, on **every** session-issuing
path — not just password signup. Without it, only `PasswordSignup` collects
a DOB; OAuth, passwordless, passkey, TOTP, QR, and invitation flows create
or activate accounts with `date_of_birth_ms = 0`, which classifies as
`AGE_BAND_UNSPECIFIED` → `is_minor = false` — an adult-classified account
of unknown age, and a complete child-protection bypass.

Enforcement sits at the same chokepoint as the product guardrail,
`issueTokensWithSessionStart`. When the flag is on and authentication
succeeds for an account with no DOB on file, **no session is minted**. The
RPC fails with `failed_precondition`, a message leading with the stable
token `dob_required`, and an error detail (`DOBRequiredDetails`) carrying a
**completion ticket** — a 10-minute JWT with a `purpose` claim, which
authenticates no other RPC. The client collects the date of birth and calls
`SubmitDateOfBirth(completion_token, date_of_birth_unix_ms)`, the only RPC that
accepts the ticket. The DOB is validated (not missing, not future, not
implausibly old), stored, run through the normal jurisdiction-aware band
derivation, and only then is a session issued. A CHILD-band result lands in
`USER_STATUS_PENDING_PARENTAL_CONSENT` with no tokens — the correct dead
end on a self-signup path, where a child was never supposed to arrive
unaccompanied. The DOB can be set exactly once through this RPC; an account
that already has one gets `FAILED_PRECONDITION`. The account's status and,
with `GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL`, its verified email are checked
again before the DOB is stored, so a refused submission stores nothing.

Three deliberate consequences:

- **Pre-existing accounts are caught at their next login or refresh.** An
  account created before the flag was enabled has no DOB, so its next token
  issuance — including a routine `RefreshToken` — returns `dob_required`.
  That is the flag working, not an outage; document it to client teams
  before enabling.
- **Admin-created accounts (`CreateUser`) need no DOB field.** The RPC
  mints no tokens, so nothing is bypassed at creation; the account meets
  the completion step at its first sign-in like any pre-flag account.
- **Anonymous accounts are exempt.** They structurally carry no DOB — their
  age guardrail is the product `minimum_age_band` door — and a CHILD-band
  result would strand an email-less account in `PENDING_PARENTAL_CONSENT`
  with no channel to reach a parent. Promoting an anonymous account to an
  identified one ends the exemption: the OAuth upgrade arm re-issues
  through the chokepoint and hits the completion step, and the password arm
  is refused outright (it cannot collect a DOB).

Both the refusal and the completion are audit-logged (a `login_failure`
with `reason: dob_required` and the `gate` that refused, `sign_in` or
`refresh`, a refused refresh at most once per account per 10 minutes, and a
`login_success` with
`method: dob_completion` plus the derived `age_band`). With the flag off,
behaviour on every path is byte-identical to before.

Two operational prerequisites, both easy to miss:

- **`GATEWAY_AGEGATE_ENABLED` must be true.** With age-gating off no
  account has a derived band, every account is UNSPECIFIED, and the
  guardrail is inert.
- **The request must resolve to a control-plane project.** The env
  default-project pin (step 3 of project resolution) has no `config_json`
  and therefore no product policy. Reach a real project row by sending
  `X-Project-Key`, or by mapping the serving host onto the project with
  `GATEWAY_DEFAULT_PROJECT_AUTH_DOMAINS`.

### Per-jurisdiction age thresholds

The child-protection ceiling is jurisdiction-specific — COPPA's under-13 in
the US, the DPDP Act's under-18 in India — so one deployment-wide
`GATEWAY_AGEGATE_CHILD_MAX_AGE` cannot classify a cross-market account pool
correctly. A project declares per-market thresholds in `config_json` under
`jurisdictions`, and each account carries a **market** (`users.market`,
`User.market`) captured at signup (`PasswordSignupRequest.market`) or changed
later via the authenticated `SetAccountMarket` RPC:

```json
{
  "jurisdictions": {
    "default": "IN",
    "thresholds": {
      "IN": { "child_max_age": 17, "adult_age": 18 },
      "US": { "child_max_age": 12, "adult_age": 18 }
    }
  }
}
```

Codes are case-insensitive (canonicalized trimmed, upper-cased). The block
**fails CLOSED at author time**, like `access`: a threshold pair violating
`0 <= child_max_age < adult_age`, a `default` naming no configured threshold,
or a blank code is rejected by `ParseProjectConfig`, so a malformed policy
refuses the project rather than classifying children under a typo.

**Resolution order** for the thresholds an account's band derives from
(server-side signals only, never IP-derived):

1. the account's stored `market`, when it names a configured threshold;
2. the project's `jurisdictions.default`;
3. the **strictest configured ceiling** (highest `child_max_age`, tie-broken
   by lowest `adult_age`) when the project configures thresholds but neither
   of the above resolves — an unresolvable market never drifts an account
   toward a more permissive regime;
4. the deployment-wide `GATEWAY_AGEGATE_*` pair when the project configures
   no `jurisdictions` block at all — the pre-existing behaviour, unchanged.

The classification feeds every place the env pair used to: signup gating
(child band lands in `PENDING_PARENTAL_CONSENT`), the `is_minor`/`age_band`
stamps at token issue, and the per-product `minimum_age_band` door — the
jurisdiction decides the band, the product decides whether that band may
enter; the two are evaluated independently.

`SetAccountMarket` is audited (`account_market_changed`, with the old and new
market in the details) and re-derives the band immediately. An account the
change moves INTO the child band with no active parental consent is re-gated
to `PENDING_PARENTAL_CONSENT` and its sessions are revoked at once. The
reverse is deliberately NOT symmetric: moving out of the child band never
reactivates an account — guardian-granted rights come from guardian edges
checked at guard time, not from the band. With age-gating off the market is
stored and audited but has no status effect. A granted `ConsentRecord`
snapshots the market the child's classification resolved under, so the
artifact says WHICH jurisdiction's thresholds it proves consent against.

### Guardian edges (the account graph)

A **guardian edge** (`guardian_user_id → child_user_id`) is the
authorization fact that one account manages another. It is stored
relationally, in its own `guardian_edges` table. It is deliberately distinct from the parental-consent
**record**: the record is an audit/compliance artifact that survives account
deletion, while the edge is live authorization state — it carries `users`
foreign keys with `ON DELETE CASCADE`, so it dies with either account it
references.

Edges enter the graph from three sources:

1. **Migration backfill** (postgres 0031 / sqlite 0016): one edge per active
   (non-revoked) consent whose adult and child both still exist, with the
   consent's `granted_at_ms` as the edge's creation instant.
2. **Consent grant**: `GrantParentalConsent` upserts the edge in the same
   write sequence as the consent record, before the child's status flips to
   active (audited as `guardian_edge_created`).
3. **Managed-account creation**: `CreateManagedChildAccount` writes the edge
   in the same atomic write as the child account and its consent record.

`RevokeParentalConsent` removes the revoking adult's edge (audited as
`guardian_edge_removed`) and applies the **last-guardian rule**: the child is
re-gated to `PENDING_PARENTAL_CONSENT` (sessions revoked) only when no active
consent remains for it afterwards — under today's single-active-consent model
that is every revoke; once multiple guardians can hold consent concurrently,
revoking one leaves the child active under the other.

Two RPCs read the edge set, both paged (`limit` default 50 / max 200, plus an
opaque `cursor`) and both returning SUMMARIES — id, username, display name,
avatar, role, status, market, age band — never contact details or date of
birth, which need `GetManagedChildProfile` and its step-up.
`ListManagedChildren` is self-only: the request carries no user id field, so
the guardian is always the session user and a client cannot steer the query at
another account; it also omits accounts that have aged past the adult
threshold. `GetGuardians` lists a
child's guardians and is callable by a guardian of the child or a project
admin; any other caller receives the identical `PERMISSION_DENIED` whether or
not the child account exists, so the surface discloses nothing about account
existence.

### Parent-creates-child accounts

There are TWO routes to a consented child account, and the deploying product
chooses which it exposes:

1. the child signs up, lands in `PENDING_PARENTAL_CONSENT`, and an adult later
   calls `GrantParentalConsent`; or
2. an authenticated adult calls `CreateManagedChildAccount` and the child's
   account exists, working, in one call.

Route 2 exists because route 1 requires the child to hold an email address,
complete a signup, and sit in a dead-end state until an adult reaches them —
and it is impossible outright under access modes `invite` and `closed`, where
self-signup is denied. A product that wants children created only by a parent
gets that by closing the project to self-signup; the server does not make that
choice for it.

Via route 2 the account is **born `ACTIVE` under guardianship** — it never
passes through `PENDING_PARENTAL_CONSENT`, because that state exists for a
child who signed up with no consenting adult present, and here one is present
and authenticated.

The child is identified within the project by a **parent-chosen username**
(lowercase alphanumerics plus `_`/`-`/`.`, 3–32 characters, unique per
project) — children below the ceiling frequently have no email address of
their own. The credential is either a parent-chosen password or a passkey
**enrolment ticket** the child's own device redeems through the WebAuthn
registration ceremony within 15 minutes.

Consent is implicit in the act of creation and explicit in the record: the
call writes a `ConsentRecord` with `policy_version` and `stepped_up` on
exactly the terms `GrantParentalConsent` sets — a strong verified factor on
the adult's account **and** a step-up password re-entry, with
`consenting_user_id` derived from the session and never from the body. One
regulator-facing evidence format, two ways of arriving at it.

The child account, the guardian edge and the consent record commit in a
**single repository transaction**: no partial state (an account without an
edge, an edge without a record) is reachable on failure at any step. The
supplied date of birth must classify as a minor under the thresholds the
child's market resolves to — an adult-band DOB is rejected, because this is
not a route to creating adult accounts on someone else's behalf.

This is **not self-signup**, so the per-project access mode
(`open | allowlist | invite | closed`) does not gate it. The guard is the
*calling adult's* standing — an active, authenticated, non-minor account in
the project — so a parent can create children under `invite` and `closed`
alike. Creation is audited as `managed_child_account_created` on success and
on every refusal, with a `step` detail naming the failing check.

### Parental account management

Once the account exists the parent owns its day-to-day operation, without the
child's credentials and without an admin credential:

| RPC | What it does |
|---|---|
| `GetManagedChildProfile` | Reads the stored child record (deliberately little — minor data-minimization suppresses optional PII at every write path) |
| `SetManagedChildPassword` | Sets the password directly; no email round-trip, and the child's sessions are cut |
| `SetManagedChildUsername` | Renames the handle, with the same format and uniqueness rules creation enforces |
| `RevokeManagedChildSessions` | Invalidates every session and refresh token immediately (the lost-tablet case) |
| `DeactivateManagedChildAccount` | Suspends the account and cuts access; reversible by the same guardian |
| `ReactivateManagedChildAccount` | Returns a guardian-deactivated account to `ACTIVE`; refuses to move an account out of `PENDING_PARENTAL_CONSENT`, so it can never bypass the consent gate |
| `DeleteManagedChildAccount` | Runs the same hard-delete erasure cascade as the admin `DeleteUser` RPC; the consent record and audit trail survive by design |

Every one of them passes through **one guard**, so an operation added later is
gated by construction. The guard requires both:

1. an **active guardian edge** from the caller to the child — the caller is
   the session user, never a request field. `RevokeParentalConsent` deletes
   the edge, so revocation takes effect on the very next call: no cached
   authorization, no grace period; and
2. a **step-up re-authentication** at the moment of action — the same bar
   consent sets, for the same reason: a stolen session token must not be
   enough to take over a child's account.

A caller with no edge is refused with an account-agnostic `PERMISSION_DENIED`,
identical whether or not the child account exists, so the surface is not an
enumeration oracle over children.

**Scope and ageing out.** These RPCs act on accounts in the minor bands only.
A guardian edge to a user who has passed the adult threshold that applies to
them stops conferring management rights (`FAILED_PRECONDITION`) — an adult's
account is their own. The band is re-derived on every call, so rights lapse on
the birthday itself; the now-adult account's own live sessions are
deliberately left untouched, because ageing out is not a security event for
the account holder. Only a *definitive* adult band refuses: with the age gate
off, or with no date of birth on file, no band can be derived and the edge
alone authorizes under the default policy. A project can opt into
`guardian.require_adult_profile` to instead require a known adult guardian
with a date of birth; age gating must then be enabled.

The Postgres project policy can also set `guardian.require_step_up` to require
fresh password proof even when passwordless guardians are allowed globally.
Both settings default off and apply to child creation, consent grants and all
management calls. Consent withdrawal remains available. A backend can mint a
`managed_child_reader` credential for `GetManagedChildAuthorization`: it returns
only a live boolean for an active known-minor/known-adult guardian pair in one
project. Recheck each protected use and deny false or errors; no profile or
session capability is granted.

Each operation emits its own audit event naming the acting guardian
(`guardian_child_profile_viewed`, `guardian_child_password_set`,
`guardian_child_username_changed`, `guardian_child_sessions_revoked`,
`guardian_child_deactivated`, `guardian_child_reactivated`,
`guardian_child_deleted`), on success **and** on refusal — a refusal carries
`success=false` and a `step` detail naming which check failed, so probing a
child account is as visible in the trail as managing one.

### Why one code path, not a mode flag

Same code, same tests, same release. A single-project B2C deployment and a
many-tenant B2B deployment run the identical Project-then-Tenant
resolution; the difference is data (how many tenants auto-form), not a
boot flag. The pre-v1.0 `mode=single | multi` fork is gone (ADR-0002).

## Access policy: a mode, plus a deny layer

A project's `access` block answers two separate questions, and it is worth
keeping them separate when reading a config.

**`access.mode` answers "who may enter"** — `open`, `allowlist`, `invite`, or
`closed`. Under `invite` an account is created only by an admin invitation,
or, when the project sets `access.admit_tenant_invitations` (off by default),
for an address a pending invitation from a tenant not made through
self-service names, or, when it sets `access.admit_domain_join` (off by
default), for an address on a domain such a tenant has verified and opened to
joining, once its owner proves it (an OAuth provider that verified
it, or a redeemed emailed code or link; an invited address also by the
invitation's own emailed link, `SignUpWithTenantInvitation`). It **fails DENY**: an unset, empty, or unrecognized mode denies
everyone, so a project nobody has explicitly opened cannot authenticate
anyone. `allowed_emails` / `allowed_domains` belong to `allowlist` mode and
are rejected with any other mode, where they would be inert.

**The deny layer answers "who is turned away regardless"** — it subtracts from
whatever the mode admitted. No mode can express "open to every company, closed
to consumer mailboxes" on its own: an allowlist would force an operator to
enumerate every domain they will ever hire from. So it is a separate layer
rather than a fifth mode, and it composes with all four:

```json
{
  "access": {
    "mode": "open",
    "block_public_email_domains": true,
    "blocked_domains": ["rival.example"],
    "exempt_emails": ["contractor@gmail.com"]
  }
}
```

- **`block_public_email_domains`** refuses addresses at public / consumer
  mailbox providers — gmail.com, outlook.com, yahoo.com, icloud.com,
  proton.me, and the rest. This is the "work email only" switch. It consults
  the **same** provider set that decides whether a verified address may
  auto-form a Tenant, `GATEWAY_PUBLIC_EMAIL_DOMAINS` additions included —
  there is one list, so a domain an operator declares consumer-grade is
  consumer-grade to both questions. That set is representative, not
  exhaustive: it covers the major global providers, and a project that needs a
  gap closed adds the domain via `GATEWAY_PUBLIC_EMAIL_DOMAINS` or
  `blocked_domains`. Treat the switch as friction, not a boundary.
- **`blocked_domains`** refuses specific domains on top of that. Matching is
  exact, as it is for `allowed_domains`: blocking `rival.example` does not block
  `mail.rival.example`, so list subdomains you care about individually.
- **`exempt_emails`** passes the deny layer for named individuals. It exempts
  from the **deny layer only** — it is not a second allowlist and cannot admit
  anyone `mode` itself refuses: on an `invite` project an exempt address may log
  in, but it still cannot self-signup.

The layer can only ever **subtract**: it is evaluated after the mode has
already admitted the address, so no combination of these fields lets anyone
in who was not already permitted.

**It gates login, not just signup.** A project that switches to work-email-only
stops authenticating the consumer addresses that registered before the switch.
Gating only signup would leave the restriction permanently half-applied with no
path to convergence — the same reason `allowed_domains` has always gated login
too. Individuals who must keep their existing address go in `exempt_emails`.

**Enforcement sits at `enforceProjectAccess`**, the chokepoint every
credential-driven entry path runs through — password and passwordless signup
and login, passkeys, OAuth (headless, hosted and native), anonymous upgrade,
invitation acceptance, and **token refresh**, so a session issued before a
project tightened its policy stops renewing. **Email change** is gated too, at
both request and redemption; redemption is re-checked because a change token
outlives the request that created it, and a project that tightens its policy in
between would otherwise have every outstanding token as a hole in the new
policy.

**QR login** is gated at completion as well as at approval: polling mints an
independent session for the scanning device, which outlives the approval that
authorized it, so the approval alone cannot stand in for the check. An approval
is refused, with the codes a sign-in uses, from an account that could not sign
in itself (deactivated, invited, locked, or unverified while identity
verification is required); rejecting a hand-off is always allowed. The poll
runs the checks every sign-in runs (account status and lockout, project access,
the verified-email gate) before it consumes the hand-off, so a refused poll
leaves the session approved and a later poll completes once the account is
eligible. Because a refused poll can be replayed at will, its audit row
(`gate: qr_poll`) is written at most once per account and reason per 10
minutes, and so is a locked approver's (`gate: qr_approve`), which can repeat
the approval with the access token it still holds. An approved session expires with its window like a pending one, plus
a 30-second grace so an approval landing just before the window closes can
still be collected by the device's next poll. `InitiateQrLogin` counts against the per-IP
login limit, and `PollQrLogin` against its own per-IP limit,
`GATEWAY_RATE_LIMIT_QR_POLL_PER_IP` (default 120 per window), sized for a
device that polls by design.

**SCIM provisioning** is deliberately outside the gate. It writes user records
on an operator's instruction rather than an end user's, so an IdP can create or
re-address an account on a refused domain — that account simply cannot
authenticate.

Like the allowlist, a malformed deny layer **fails LOUD** at
`ParseProjectConfig`: a deny rule on a `closed` project, an `exempt_emails`
entry with no deny layer to be exempt from, or a `blocked_domains` entry that
is an address rather than a bare domain all reject the config write rather than
serve a field that silently does nothing.

For the env-configured default project the same policy is
`GATEWAY_DEFAULT_PROJECT_BLOCK_PUBLIC_EMAIL_DOMAINS`,
`GATEWAY_DEFAULT_PROJECT_BLOCKED_EMAIL_DOMAINS`, and
`GATEWAY_DEFAULT_PROJECT_EXEMPT_EMAILS`, validated identically — a deployment
cannot express a policy a project could not.

**`access.admit_tenant_invitations`** (`GATEWAY_DEFAULT_PROJECT_ADMIT_TENANT_INVITATIONS`
for the default project) is valid only with mode `invite` and off by default.
It lets a proven sign-in create the account a pending invitation names, from a
tenant not made through self-service `CreateTenant` whose inviter is still an
active owner or admin there. That trust filter (`tenants.created_by` empty)
admits operator- and admin-API-created tenants, and also tenants auto-formed
from an email domain and claimed by DNS verification, whose owners and admins
then decide who gets in. Turning it on delegates admission along a chain:
an operator, or a `tenant_operator` credential, creates a tenant and appoints
its first owner; that owner can make others admins; and every active owner or
admin of such a tenant can then bring new accounts into the project by
inviting them. The account joins no tenant, not even its email
domain's, until it accepts, and outlives a later revocation.
`SignUpWithTenantInvitation` makes such an account from the invitation's
own link, with a name and a password: the token's invitation must itself be
open as above, and the call is refused outright on a server with no mail
provider, which hands invitation tokens to their inviters. Each invitation
records whether its token went only into its email
(`tenant_invitations.token_only_in_email`, schema 67), so the token of one
created without mail settings, or stored before that was recorded, creates
no account even once the server has them. Postgres only:
per-project `config_json` lives only in the Postgres control plane, and the
default project's variable refuses to boot on memory or SQLite. See the
multi-tenancy docs, "invited sign-up".

**`access.admit_domain_join`** (`GATEWAY_DEFAULT_PROJECT_ADMIT_DOMAIN_JOIN`
for the default project) is valid only with mode `invite` and off by default.
It lets a proven sign-in create the account of an address whose domain a
claimed tenant not made through self-service `CreateTenant` has verified and
opened to joining (`SetDomainJoin`), and that is not a public mail domain: the
rule `JoinTenantByDomain` applies, asked before the account exists. A
self-service tenant admits nobody, since anyone could make one and verify a
domain they own. The deny layer still refuses, `accounts.email_signup` must be
`self`, a password or passkey sign-up stays refused, and no emailed code goes
where redeeming it would be refused. The account joins no tenant, and forms
none, until it calls `JoinTenantByDomain`; its admission is audited as
`signup_admitted_by_domain_join`. Turning joining off later leaves the account,
like any other, able to sign in under `invite`. Postgres only, as above: the
default project's variable refuses to boot without the domain and tenant
stores. See the multi-tenancy docs, "domain-join sign-up".

**`access.admit_managed_accounts`** and
**`access.admit_managed_accounts_self_service`**
(`GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS` and
`GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS_SELF_SERVICE` for the default
project, which refuse to boot on memory or SQLite; off by default; valid with
every mode) let the
project's tenant owners and admins create **tenant-managed accounts**:
accounts on a domain verified for the tenant, created before their first
sign-in and belonging to that tenant only. The second extends the first to
tenants made through self-service `CreateTenant`, and is refused without it.
The server must also enable them with `GATEWAY_MANAGED_ACCOUNTS_ENABLED`, which
needs the postgres driver, `GATEWAY_REVOCATION_MODE=session` and
`GATEWAY_SESSION_CACHE_TTL_SECONDS` of at most `60`, the longest another replica
may serve a session a suspension, removal or reset revoked. A managed
account is a `users` row with `managed_by_tenant_id` set; its set-up link is a
`tenant_invitations` row with its `user_id`, which never admits a sign-up or
acceptance by email.

A managed account's access tokens carry `managed: true` and, with every token of a non-human identity it owns, last
`GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS` (default 60, never more than 60
whether or not managed accounts are enabled, never longer than
`GATEWAY_JWT_EXPIRY_SECONDS`; a non-human identity with no owner gets it too),
so a service that verifies access tokens itself stops honouring one within a
minute of the account's suspension, removal or reset; the refresh that
follows checks the account's standing in its tenant and is refused. Calls
that attach a credential or administer a tenant also read a managed caller's
account and session from the store, never the session cache.

## Platform admins: the host's staff act as the operator

The operator RPCs (`Admin*`, project config, auth domains, login policies, the
tenant operations) are how a host runs its deployment. They accept the admin
secret, which suits machines: bootstrap, automation, break-glass. For people
they also accept a **platform admin's** own access token
([ADR-0023](./adr/0023-staff-and-developer-projects.md)), so a host can build
its own admin UI on them without putting the secret in a browser.

- **The staff project.** `GATEWAY_STAFF_PROJECT_ID` names it. The server
  creates it at boot when absent, with sign-up by invitation only. Its
  accounts sign in with identity's own sign-in, under its own access policy.
- **The grant.** A platform admin is a staff-project account holding a grant
  (`platform_admin_grants`). Only a staff-project account can hold one.
  `AdminGrantPlatformAdmin`, `AdminRevokePlatformAdmin` and
  `AdminListPlatformAdmins` manage grants.
- **Every call is checked live.** The grant, the account and the session
  are read from the store on each call. The session must have been opened by
  a sign-in that proved a second factor, never by a recovery email, and a
  change needs a recent sign-in (`GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS`). So a
  revoked grant, an ended session or a deactivated account is refused on the
  next call. Session revocation mode is required.
- **The admin secret keeps three things to itself:** the first-admin
  bootstrap (`CreateFirstPlatformAdmin`, which always requires it),
  revoking the last platform admin, and a change to the staff project that
  would end the changer's own sign-in.

## Project console

A project's settings decide how its users authenticate, and the human who
owns a project is often not the human who operates the server. The console
([ADR-0022](./adr/0022-project-console-and-project-members.md)) is how that
human manages their project, and its users, without the admin secret, which
reaches every project. It is off unless `GATEWAY_CONSOLE_ENABLED` is set,
needs `GATEWAY_DEVELOPER_PROJECT_ID`, and is postgres only.

- **Console accounts are the developer project's accounts.**
  `GATEWAY_DEVELOPER_PROJECT_ID` names the project; it is never the default
  project, whose accounts are a product's own users, nor the staff project,
  whose accounts are the host's people.
  - The server ensures it at boot (`ensureDeveloperProject`): created as its
    own storage scope with an empty config and one publishable credential,
    or adopted unchanged when a project already has the id. A storage scope
    of that name held by another project fails boot.
  - An empty config has no access mode, so nobody signs in until the
    operator chooses one. Its ordinary settings (access mode, login methods,
    `login.require_2fa`) govern console accounts; there is no second sign-in
    system.
  - The console RPCs accept a token only on a request that resolved to the
    developer project, and only from an active human with a verified email:
    not a non-human identity, an anonymous account or a tenant-managed one.
- **The page** at `/console/` is served only on a request that resolved to
  the developer project: by its auth domain, or by `?project_key=` with its
  publishable key. Its options carry that key and it sends `X-Project-Key`
  with every call, sign-in included.
- **The console's settings are the `console` section of the developer
  project's `config_json`** (`ProjectConsoleConfig`), read from the store on
  every call. In any other project's config the section is validated and
  ignored.

  | Setting | Default | Meaning |
  |---|---|---|
  | `self_service_projects` | `false` | A console account may create projects. |
  | `max_projects_per_account` | `10` | 1 to 100. |
  | `owner_admission` | `["invitation", "existing_account"]` | How an operator may appoint an owner: `invitation`, `verified_email`, `existing_account`. |
  | `owner_user_actions` | all except `delete` | What an owner may do to a project's users: `invite`, `deactivate`, `reactivate`, `send_password_reset`, `set_role`, `delete`. |
  | `owner_non_human_identity_actions` | all except `delete` | What an owner may do to a project's non-human identities: `create`, `update`, `deactivate`, `reactivate`, `delete`, `transfer`, `add_key`, `revoke_key`, `revoke_sessions`, `set_role`, `set_allowed_networks`, `suspend_all`, `manage_resource_servers`. A list of its own, so a host can allow users and refuse credentials, or the reverse. |
  | `owner_integrations` | all | Which integrations owners may change from the console: `webhooks`, `scim`. Reading them needs neither. |
  | `owner_editable_settings` | the list below | Sections owners may edit. Never `oauth`, `assurance` or `console`. |
  | `reauthentication_max_age_seconds` | `900` | 60 to 3600. |

  A list left out takes its default; an empty list allows nothing. Signing
  in and creating projects are separate switches: the first is the developer
  project's access mode, the second `self_service_projects`.
- **A project has members.** A `project_members` row (role `owner` or
  `admin`) is what authorizes a console call on a project. A project the
  caller does not belong to is refused exactly as one that does not exist.
  The developer and staff projects have no members (`hostProject`): a member
  of either would decide who signs in to the console or to the host's tools.
- **Creating a project** (`CreateProject`) needs `self_service_projects` and
  is bounded per account by `max_projects_per_account`, and per address by
  the sign-up budget. The project comes with one publishable credential and
  no access mode: it admits nobody until its owner chooses one.
- **An operator appoints owners** of the projects it created
  (`AdminAppointProjectOwner`, by a method `owner_admission` lists), sees
  them with every appointment still pending (`AdminListProjectMembers`), and
  removes either (`AdminRemoveProjectMember`). They authorize as every
  operator RPC does: the admin secret, or a platform admin's token, whose
  account is then the actor of what the call records.
  - `existing_account`: an active, verified human of the developer project
    becomes an owner at once.
  - `invitation`: an account invitation of the developer project, the
    machinery `InviteUser` and `AcceptInvitation` already are, with a pending
    row in `project_owner_admissions`. The link goes only into the email and
    lands on the console. Accepting it sets the account's password, marks its
    address verified, and makes it an owner of every project with an
    unexpired invitation waiting on that account, in one transaction that
    spends them. It works while the developer project's sign-up is closed
    (mode `invite`). An account already set up is never given a new password
    or a session by such a link.
  - `verified_email`: a claim row. Every console call redeems the claims for
    its caller's verified address (`ClaimOwnerships`); the delete that takes
    a claim is what makes the first account win.
- **Members edit part of the config** (`GetProjectSettings`,
  `UpdateProjectSettings`): the sections `owner_editable_settings` lists,
  which by default are `access`, `age_gate`, `anonymous`, `cors`,
  `guardian`, `jurisdictions`, `login`, `recovery_emails`, `return_urls`, `tenants` and
  `accounts`. Two rules hold for every list: of `accounts` only
  `email_signup` and `username_signup` are theirs (`memberRestrictedFields`),
  and `oauth`, `assurance` and `console` never are (`ownerSettingsCeiling`).
  While a project has a product age guardrail, `age_gate` and
  `jurisdictions`, which it is built on, are the operator's too. Settings
  are read and stored through the config parser, so a member sees, and
  writes, exactly what is enforced.
- **Members manage the project's users** (`ListProjectUsers`,
  `GetProjectUser`, `InviteProjectUser`, `DeactivateProjectUser`,
  `ReactivateProjectUser`, `DeleteProjectUser`,
  `SendProjectUserPasswordReset`, `SetProjectUserRole`).
  - The console service scopes the call to the member's project and runs the
    account logic `AdminService`'s own RPCs run (`inviteAccount`,
    `deactivateAccount` and the rest), so there is one implementation of each
    action and its audit event lands in the project's own log with the owner
    as actor.
  - A write needs its action in `owner_user_actions`, a sign-in within
    `reauthentication_max_age_seconds` (the token's `auth_time`), and a
    session no recovery hold binds.
  - An owner is handed no credential: an invitation's token and a reset link
    go only to the user's mailbox, and `ProjectUser` has no field for a
    password hash, a second-factor seed, a passkey or a provider's token. An
    account a guardian manages shows its id, username, role and status
    alone.
- **Members manage the project's non-human identities**
  (`ListProjectNonHumanIdentities`, `GetProjectNonHumanIdentity`,
  `CreateProjectNonHumanIdentity`, `UpdateProjectNonHumanIdentity`,
  `DeactivateProjectNonHumanIdentity`, `ReactivateProjectNonHumanIdentity`,
  `DeleteProjectNonHumanIdentity`, `TransferProjectNonHumanIdentity`,
  `AddProjectNonHumanIdentityKey`, `ListProjectNonHumanIdentityKeys`,
  `RevokeProjectNonHumanIdentityKey`, `ListProjectNonHumanIdentitySessions`,
  `RevokeProjectNonHumanIdentitySessions`, `SetProjectNonHumanIdentityRole`,
  `SetProjectNonHumanIdentityAllowedNetworks`,
  `SuspendProjectNonHumanIdentities`).
  - Each calls the method the owner's and the operator's RPCs call, through
    the same authorization (`authorizeNonHumanIdentity`), as a console
    caller: membership of the target project is the authority, the audit
    actor is the console account, and an identity is created for a human of
    the project the call names (`owner_user_id` is required).
  - A write needs its action in `owner_non_human_identity_actions` and a
    sign-in within `reauthentication_max_age_seconds`. Adding a key also
    needs a session that proved a second factor, a sign-in within the
    stricter of that window and the project's
    `non_human_identities.enrollment_reauth_max_age_seconds`, and no
    recovery hold. The key is the public half only (PEM or base64 DER,
    Ed25519 or ECDSA P-256); nothing a human could sign in with is ever
    returned.
  - The kill switch suspends the project's identities or one owner's; the
    console never suspends a tenant's (`INVALID_ARGUMENT`).
  - `ListProjectNonHumanIdentities` returns `allowed_actions`, so a client
    offers only what the server accepts.
- **The operator's path is unchanged.** `AdminCreateProject`,
  `UpsertProjectConfig` and the other admin-secret RPCs work as before, on
  every project, console-created ones and the developer project included.
- **Non-human identity authority.** A change to the `console` section revokes no non-human identity
  authorization (postgres `0076`, SQLite `0037`): only the
  console reads it.

## Recovery emails

A project can let its accounts keep **recovery emails**: additional addresses
the account has proved it controls (`recovery_emails.enabled`, off by
default; a control-plane project's `config_json` only).

- An address is stored only after the 6-digit code mailed to it is confirmed
  (`RequestRecoveryEmail` then `VerifyRecoveryEmail`), so nothing unproved is
  ever held.
- Within a project an address belongs to one account, as its primary email or
  as one of its recovery emails. The request never says whether an address is
  taken; only a caller who proves the address learns it.
- An account holds at most `recovery_emails.max` addresses (default 5).
- Adding and removing need a sign-in within
  `recovery_emails.reauth_max_age_seconds` (default 900), and every change is
  mailed to the account's other addresses.
- With `recovery_emails.sign_in`, an emailed code or link sent to a recovery
  email signs in to the account that holds it, which is the way back in for an
  account whose primary mailbox is gone. Any second factor the account or its
  tenant requires is asked for as at any sign-in.
- Such a sign-in opens a session marked with the `amr` value
  `recovery_email` and tied to the address by `recovery_email_id`, an opaque
  reference that never names it, and once every factor is proved it starts a
  hold for
  `recovery_emails.hold_seconds` (default seven days) and tells the account's
  other addresses. During the hold that session makes no account security
  change: it cannot add or remove a recovery email, the phone, a second
  factor or its recovery codes, a passkey or a linked identity provider,
  change the password or the primary email, end the account's other
  sessions, or delete the account. Nor does it hand out access that would
  outlast the hold, from any seat the account holds: it connects no non-human identity,
  approves no non-human identity key, registers or changes no
  OAuth client, takes or uses no guardian's control over a child, gives no non-human identity away,
  changes no tenant's members or roles (domains included), and, as a project
  admin, adds, merges or reactivates no account and sets no role or other
  account's password. So whoever got into one recovery mailbox can neither
  take the rest of the account, nor take it away from the owner, nor hand out
  what removing the address would not take back, before the owner has read
  the notice. The
  notice says what to check if the owner acts only after the hold. The
  session can still sign itself out. It never approves a QR sign-in, hold or not. A session opened any
  other way is not held: the owner can always remove an address they do not
  recognise (`ListRecoveryEmails` says when each last signed in and when the
  latest hold it started began), and removing every address whose hold is
  still in force ends the hold. A sign-in from the same address does not
  extend a hold already in force.
- Over native gRPC the session's `amr` and `recovery_email_id` reach
  identity only from a host that forwards them and says so (`GRPCTrustAMR`).
  Until then every session there is treated as one a recovery email may have
  opened that cannot name its address: in a project with
  `recovery_emails.sign_in` on it makes none of the changes a hold refuses,
  approves no QR sign-in and `ListMyTenants` lists only its explicit
  memberships; elsewhere it is held during a hold.
- Removing a recovery email ends every session it opened, in the same
  transaction: their refresh tokens are deleted, rotated ones included, and
  under `GATEWAY_REVOCATION_MODE=session` their access tokens stop working at
  once on the replica that removed it and within the session cache's TTL on
  others. Under either mode an access token left over makes none of the
  changes a hold refuses until it expires: it names an address the account
  no longer holds. A session being opened by the address as it is removed is
  refused, and the account's other sessions are untouched.
- While a hold is in force on either account, a merge is refused, whoever
  asks.
- A session a recovery email opened acts in a tenant only through an explicit
  membership: a tenant that admits members by their email's domain does not
  admit it. The limit binds that session, not the account: once the hold has
  ended it may register a passkey or link a provider, whose sign-ins are
  ordinary and act through the email's domain again. Disabling a member's
  organisational mailbox therefore does not by itself end their access; the
  organisation ends it with `SuspendTenantMember` or `RemoveTenantMember`, or
  requires SSO in the tenant's login policy.

## Phone verification

A signed-in user proves a phone number with a one-time code
(`RequestPhoneVerification`, `VerifyPhoneCode`) and can remove it
(`RemovePhone`). A phone is a proof of ownership, never a way to sign in or to
recover an account.

The deployment decides which senders exist: an SMS provider
(`GATEWAY_SMS_*`), and optionally a messaging-app template sender, the
WhatsApp Business Cloud API (`GATEWAY_TEMPLATEMSG_*`) or one an embedder wires
(`pkg/templatemsg`). A local deployment can capture either channel instead
(`local_capture`): each code is mailed to the account's own address, and the
server refuses to start with it unless every public address it is configured
with is a loopback host. A project's `phone` block narrows the rest and can
turn nothing on that the deployment lacks:

- `phone.enabled: false` switches verification off for the project.
- `phone.channels` orders the delivery channels (`"message"`, `"sms"`) and
  drops the ones left out.
- `phone.allowed_calling_codes` limits the calling codes a code is sent to
  (one code can cover several countries).
- `phone.unique` keeps a verified number on one account; it moves only when
  its holder releases it or, with `phone.reassign_after_seconds` (at most ten
  years), after that long.

A tenant can require a verified phone (`LoginPolicy.require_verified_phone`,
optionally under some calling codes): until the account has one, a selection
of the tenant is refused and no token for it is minted. The refusal's
`TenantSelectionRefusedDetails.phone_calling_codes` names the calling codes
the tenant accepts (empty for any), so an app can offer only those. The
account still signs in and verifies a phone with that unselected session.

A service holding a `directory_reader` credential can ask which members of
one of its project's tenants hold any of a set of phone numbers, sent as
SHA-256 hashes of their E.164 text (`MatchTenantMemberPhones`, at most 3000
per call). Only a verified number matches, only members who may act in the
tenant are returned, and the hashes are never stored or logged. Each
credential has a budget per tenant
(`GATEWAY_RATE_LIMIT_PHONE_MATCH_PER_TENANT`). No end user can call it.

## Onboarding flows

Every signup creates a `User` inside the resolved project's data plane,
keyed by email (one identity per human per project — ADR-0003). The repo
layer writes the user under the project scope; there is no separate
storage-layer "tenant member" registration step in the redesigned model.

A **Tenant** forms as a side effect, not via a dedicated signup RPC:

1. A user signs up with a non-public email domain (`acme.com`).
2. If no tenant exists for that domain in the project, a `latent` tenant
   plus a `pending` `domains` row are created.
3. When a domain owner verifies the domain, the tenant becomes `claimed`
   and other users of that domain are members by derivation.

Explicit membership is added by **invitation** (`InviteUser` /
`AcceptInvitation`, backed by `tenant_invitations`), by a platform
operator's `AdminAddTenantAdmin` grant, or by an operator's
`AdminRecoverTenantOwnership` — each writes a `tenant_memberships` row
whose materialised `status` is authoritative over derived membership.
The page a tenant invitation's email links to reads the invitation by its
token with `GetTenantInvitation`, which needs no session and changes
nothing, to say who invites the human where and whether their address
already has an account.
Where a tenant admin has turned joining on for a verified domain
(`SetDomainJoin`), a human on that domain who is in no tenant of it (left
in the domain's latent tenant when a different tenant verified the domain,
moved onto the domain after signup, or whose membership ended) joins with
`JoinTenantByDomain`, which writes a `domain` membership like the one
signup would have. `RemoveTenantMember` records the removal in
`tenant_member_removals`, and while that record stands neither a join nor
auto-formation makes the human a member again; any of the explicit grants
above deletes it. `SuspendTenantMember` keeps the row at status `suspended`:
neither a join nor an accepted invitation lifts that, and an email leaving
the domain does not end it. `RestoreTenantMember`, checked against the
restorer in the same transaction, or an operator's grant or recovery does,
and each lift is audited.

## Identity's role model vs tenant-shard-db's role model

These are different axes that are easy to conflate:

| Layer | What "role" means | Allowed values today |
|---|---|---|
| Identity (`User.Role`) | What can this user *do in the product*? Gate on this when serving identity RPCs (e.g., "only admin can invite users"). | `admin`, `member`, `guest` |
| tenant-shard-db (`TenantMember.Role`) | Is this actor *allowed to write to this tenant at all*? Gate on this at the storage layer only. | `owner`, `admin`, `member` (upstream's enum) |

Every identity user that exists in a tenant is at minimum a
`"member"` at the storage layer. Identity's own admin-promotion never
changes the storage-layer role: an identity-`admin` user is still a
storage-layer `"member"`. The two systems are intentionally
decoupled — identity manages product roles, tenant-shard-db just
manages "can write to this scope or not."

## What the schema lives in

- **Proto / API schema** — `proto/identity/v1/identity.proto` (package
  `identity.v1`). Declares the RPC surface and request/response message
  types; generated Go code lives in `gen/go/identity/v1/`.
- **Storage schema** — the data-plane tables (`User`, `RefreshToken`,
  `PasswordResetToken`, `PasskeyCredential`, `OAuthIdentity`, `Session`,
  …) are defined by the SQL migrations each driver applies at boot:
  `internal/repo/postgres/migrations/` for Postgres and
  `internal/repo/sqlite/migrations/` for the embedded SQLite tier. Field
  types, single-field uniqueness, and composite uniqueness are enforced by
  SQL constraints and indexes.
- **Repo wiring** — `internal/repo/postgres/` and `internal/repo/sqlite/`
  translate between identity's domain types (`service.User`,
  `service.RefreshTokenRecord`, …) and the backing SQL, behind the shared
  `service.Repository` / `service.DB` interfaces; `internal/repo/memory/`
  is the in-process store used by tests.

The `Organization` / `OrganizationMembership` types were **removed in
v1.0**. The company entity is now the **Tenant**, and membership is the
`tenant_memberships` table in the per-project data plane. Project, Tenant,
Domain, login-policy, membership, and invitation state live in the Postgres
control plane / data plane described in
[`docs/redesign/schema.md`](./redesign/schema.md).

`OAuthIdentity` carries a unique index on `(provider, provider_user_id)`.
Two concurrent `CreateOAuthIdentity` calls for the same provider tuple
collide on that SQL unique constraint — the repository's pre-query is kept
as a fast path for friendly errors and for the in-memory fake, not as the
only enforcement.

## Runtime

Background goroutines launched by `identityserver.Server.Start` and
drained by `Shutdown` (the container binary and any embedding host
control when they run — `New` starts nothing):

- **Async audit flusher** — `pkg/audit` enqueues `AuditEvent` writes
  on a bounded channel and drains them off the auth hot path.
  Configured by `GATEWAY_AUDIT_QUEUE_SIZE`; drops are counted and
  exposed on `/metrics`.
- **Expired-row sweeper** — `internal/app/sweeper.go` walks five
  ephemeral tables (`WebAuthnChallenge`, `EmailVerificationToken`,
  `PasswordResetToken`, `EmailChangeToken`, `LoginChallenge`) every
  `GATEWAY_SWEEPER_INTERVAL_SECONDS` and deletes up to
  `GATEWAY_SWEEPER_BATCH_SIZE` rows per table whose `expires_at` is
  older than `now() - GATEWAY_SWEEPER_GRACE_SECONDS`. Set the
  interval to 0 to disable the sweeper entirely (useful in tests and
  for deployers running their own GC). Deletions and errors are
  counted as `identity_sweeper_deleted_total{node_type}` and
  `identity_sweeper_errors_total{node_type}` on `/metrics`. All three
  shipping backends (memory, Postgres, SQLite) run the real sweep;
  the `ErrSweepNotImplemented` soft-skip remains for any future
  backend whose CRUD methods land ahead of its sweep.

## Deployment topology

- **One identity deployment per product.** Each product runs its own
  identity, and deployments share zero infrastructure beyond what they
  happen to colocate. There is no "one identity serves two unrelated
  products" mode — one deployment can host many **Projects**, but a
  deployment is still per-product, not cross-product.
- Each deployment has its own datastore — **Postgres** (which carries the
  Project/Tenant/Domain control plane) or **SQLite** (the single-file,
  single-project embedded tier with no control plane).
- A deployment serves every Project on the same code path; projects are
  resolved per request, not chosen at boot.

## What we don't promise (yet)

The Project/Tenant/Domain model is delivered. The items below are
deliberately deferred so future contributors don't try to fit features
that don't belong:

- **In-place upgrade from pre-v1.0 data.** v1.0 is a breaking schema reset
  with no automatic data migration. A legacy-data migration script (to
  materialise one `Project` per old org-shard and backfill `project_id`)
  is the remaining tracked **v1.1** follow-up (ADR-0002, ADR-0007).
  Postgres row-level-security hardening already shipped in v1.0 (migration
  `0016_enable_rls_data_plane`, `internal/repo/postgres/rls.go`).
- **Cross-product SSO.** Two products running their own identity
  deployments do not share sessions. If we ever need this, it'll be a
  separate service (an IdP that the per-product identities consume).
- **Multi-tenant users.** A single user belonging to two tenants in the
  same project is constrained by the per-project, login-by-email pool
  (ADR-0003); cross-project user federation is not modelled.
- **Workspaces / fine-grained authorization.** Workspaces, workspace
  membership, and ReBAC authorization are a **separate service**
  (ADR-0001). Identity stops at AuthN + Project/Tenant membership.
- **Federated identity migration.** Importing accounts from an existing
  IdP (Auth0, Cognito, custom) is out of scope. Per-product one-shot
  import scripts are fine; a general-purpose migration RPC is not.

## Decision log — read this before changing the tenancy model

The choices below are deliberate. If you're tempted to undo one,
write down what new constraint forced your hand and tell the team
before you ship.

1. ~~**Per-deployment mode flag, not per-request.**~~ **Superseded by
   [ADR-0002](./adr/0002-project-is-the-isolation-shard.md).** The
   `mode=single | multi` boot flag is removed. One code path resolves a
   **Project** (shard), then a **Tenant** (logical), per request.
2. ~~**Identity tenant ↔ tenant-shard-db tenant is 1:1.**~~ **Superseded
   by [ADR-0002](./adr/0002-project-is-the-isolation-shard.md).** The
   isolation shard is now the **Project** (one storage scope per Project,
   `Project.id != storage_scope_id`); many logical Tenants live inside a
   Project. The old "one tenant == one shard, same string" rule is gone.
3. ~~**Single-mode never exposes `OrganizationSignup`.**~~ **Removed in
   v1.0.** `OrganizationSignup` and the `Organization` concept no longer
   exist; the company entity is the **Tenant**, which auto-forms from a
   verified email domain (ADR-0004) rather than being created by an RPC.
   **Amended by [ADR-0018](./adr/0018-self-service-tenants-and-tenant-selection.md):**
   where a project turns on `tenants.self_service`, a signed-in user may
   create a tenant through `CreateTenant`. That is not `OrganizationSignup`
   back: there is still no organisation object, only a tenant, claimed
   from creation, with no domain, created at a per-user rate limit.
4. **Identity's `User.Role` does not flow into
   tenant-shard-db's `TenantMember.Role`.** They evolve
   independently. An identity admin demoted to member shouldn't lose
   their write rights at the storage layer (or vice-versa).
5. ~~**tenant-shard-db enforces identity's schema as of v2 (ADR-031).**~~
   **Superseded — the tenant-shard-db/EntDB backend was removed.** The
   third shipping backend is now **SQLite** (`internal/repo/sqlite/`): a
   single-file, single-project embedded tier whose storage schema is
   enforced by ordinary SQL DDL in the driver's migrations
   (`internal/repo/sqlite/migrations/`), not by a self-attached proto
   descriptor. The only proto is `proto/identity/v1/identity.proto`
   (package `identity.v1`, the API surface, generated to
   `gen/go/identity/v1`).
6. **JWT signing is a pluggable `jwt.Signer` interface, default
   file-backed.** Issue #90. The OSS image must work with no external
   KMS dependency, so the default backend reads a JSON keys file on
   disk and reloads on SIGHUP — every deployer can rotate keys without
   running anything else. One in-tree KMS backend ships as the worked
   example (`pkg/jwt/kmsaws`, AWS KMS): chosen over GCP KMS because
   the AWS SDK has the smaller transitive dependency footprint and
   the RSASSA_PKCS1_V1_5_SHA_256 + DIGEST flow maps 1:1 onto RS256
   without an extra envelope. Adding GCP-KMS / Vault / HSM is a
   matter of implementing `jwt.Signer` in a sibling package — every
   caller in this repo speaks only to the interface. A startup
   assertion fails fast if the JWKS endpoint does not include every
   active kid the signer reports, so signing and verification cannot
   drift. Rotation runbook lives at `docs/key-rotation.md`.
7. **Refresh-token revocation: ship both models, config-driven.**
   Different deployers have different tolerances for the access-token
   replay window after `DeleteRefreshTokensForUser`. We ship two
   models behind one knob (`GATEWAY_REVOCATION_MODE`) and pick the
   cheapest safe default (`ttl`).

   - `mode=ttl` (default). When a refresh token is revoked, in-flight
     access tokens stay valid until their natural JWT expiry. Zero
     hot-path cost; no extra repo reads on authenticated requests. A
     hard startup assertion (`GATEWAY_JWT_EXPIRY_SECONDS <= 900`)
     stops a deployer from silently raising the access-token lifetime
     without switching modes. Suitable for low-stakes deployments.

   - `mode=session` (opt-in). Access tokens carry a `sid` claim
     referencing a `Session` row (proto type_id 35); the verification
     middleware reads the row via an in-process cache
     (`GATEWAY_SESSION_CACHE_TTL_SECONDS`, default 60s; 0 = strict).
     `DeleteRefreshTokensForUser` additionally triggers
     `RevokeSessionsForUser`, so the existing replay-detection path
     also kills the access tokens. Logout, a per-tenant session-timeout
     breach, expired-refresh-token cleanup, and a refresh refused over the
     account's own state (an unverified address, an inactive account; not
     a lockout) likewise revoke the matching session (scoped to its `sid`),
     so an invalidated refresh token never leaves its access token usable. Same-process
     revocation is synchronous; cross-replica revocation is bounded by
     the cache TTL. Required for deployers handling sensitive data.

   The two paths share no fallback or translation layer — `mode=ttl`
   is the existing zero-cost path with the startup assertion added,
   and `mode=session` is a clean new code path selected by the
   config knob. The decision to ship both flows from identity being
   an OSS server image: the deployer-not-the-vendor picks the
   trade-off. Adding a third model in the future means a new value
   on this knob, not a translation layer wrapping the existing ones.
8. ~~**`OrganizationSignup` rollback is best-effort compensating
   deletes, not transactional.**~~ **Removed in v1.0.** `OrganizationSignup`
   and the on-demand `Admin.CreateTenant` tenant-provisioning flow no
   longer exist; tenants auto-form from verified email domains (ADR-0004)
   and projects are provisioned by the control-plane admin RPCs. The
   half-created-tenant rollback problem this entry described is moot.
   **Amended by [ADR-0018](./adr/0018-self-service-tenants-and-tenant-selection.md):**
   `CreateTenant` lets a signed-in user create a tenant again; it writes the
   tenant and its owner membership in one transaction, so the problem stays
   moot.
9. **tenant-shard-db v1.14.0 alignment — sweeper contract, page
   cap, typed errors.** The v1.14.0 bump (SDK + server image)
   reworked three identity-side seams:

   - **Sweeper contract drops the row count, raw transport stays.**
     v1.14.0 ships `OpDeleteWhere` (#540), a single-RPC predicate-
     based delete that would collapse the existing `QueryNodes +
     batched OpDeleteNode` pair into one round trip. The upstream
     primitive **does not return a deleted-row count by design**
     ("applied, no count for v1"), so the `Repository.DeleteExpired*`
     contract changed from `(deleted int, err error)` to `error`
     across every backend (memory, postgres, entdb). The app-layer
     sweeper now publishes `identity_sweeper_runs_total{node_type}`
     (a per-tick "GC is alive" counter) instead of the v1.13.x
     `identity_sweeper_deleted_total{node_type}` (a rows-deleted
     counter); operators that scrape the old metric must update
     dashboards. Errors continue to bump
     `identity_sweeper_errors_total{node_type}`.
     **The entdb backend keeps the v1.13.x raw-transport
     QueryNodes + ExecuteAtomic(OpDeleteNode) implementation**:
     v1.14.0's typed `entdb.DeleteWhere[T]` requires server-side
     schema-aware resolution of `Filter.Field`, which the
     schemaless server identity runs against rejects with
     "cannot translate filter key 'expires_at' without a schema."
     Tracked upstream at elloloop/tenant-shard-db#545 — once the
     SDK exposes a numeric-field-id escape hatch on `Filter` (or
     the schemaless resolver accepts numeric-string field names
     directly, parallel to how `transport.QueryNodes` already
     does), the entdb sweeper migrates to the single-RPC primitive
     and `expiresAtSweepSpec` plus the QueryNodes batch loop in
     `sdkScope.deleteExpired` go away.
   - **Page-cap drain loops for user-scoped bulk deletes (#530,
     SEC-4).** v1.14.0's server caps `QueryNodes` at 1000 rows
     per call. The three delete-for-user paths
     (`DeleteRefreshTokensForUser`, `DeleteTotpCredentialsForUser`,
     `DeleteRecoveryCodesForUser`) drain in a
     `query → delete → re-query` loop until the next query is
     empty — capped at 100 iterations
     (`bulkDrainMaxIterations`) so a buggy backend cannot pin a
     goroutine. `RevokeSessionsForUser` is the one bulk-mutation
     path that **cannot** drain: it transitions
     `revoked_at_ms = 0 → atMs` rather than deleting the row, so
     already-revoked rows still match `user_id = X` and would
     occupy the cap window forever; a `revoked_at_ms = 0`
     filter on the query is not usable either because proto3
     zero scalars are not serialised on the wire (json_extract on
     an absent field returns NULL, so the predicate matches
     nothing on a freshly-created session). It runs a single
     QueryNodes and revokes every un-revoked row in the cap-sized
     result set; the tail beyond the cap (a user with > 1000
     active sessions) is left for the next revocation call —
     deliberately, because that count is an abuse signal worth
     alerting on rather than silently iterating through. The
     other unbounded list endpoints (`ListPasskeyCredentials`,
     `ListOAuthIdentitiesForUser`, the OAuth dup-checks, the
     duplicate-user safety net `queryUsersByEmail`) are bounded by
     reasonable per-user counts (well under 1000) and accept the
     server-side cap as the implicit limit. If a deployer starts
     hitting the cap on a list endpoint that's a product issue (a
     single user shouldn't legitimately accumulate 1000+ passkeys),
     not a cap-tuning issue.
   - **Typed error matching for `ALREADY_EXISTS` (#533, SEC-5).**
     The v1.14.0 SDK now wraps every gRPC status from the
     transport into a typed error: `*sdk.EntDBError` with
     `Code == "ALREADY_EXISTS"` for plain duplicate detections,
     and `*sdk.UniqueConstraintError` for single-field unique-key
     collisions. Identity's `isAlreadyExists` and
     `dbAdapterIsAlreadyExists` helpers were rewritten to match
     those typed errors via `errors.As`; the v1.13.x raw
     `status.FromError` path is gone, and so are the legacy
     substring matchers ("ALREADY_EXISTS" / "already exists" in
     `err.Error()`). The SEC-5 sanitization only rewrites the
     `codes.Internal` / `codes.Unknown` text on the wire, so
     `tenant not opened` (FailedPrecondition) and the typed
     ALREADY_EXISTS / NOT_FOUND paths the helpers care about are
     preserved verbatim. The
     `TestSEC4_DeleteRefreshTokensForUser_DrainsBeyondQueryCap`
     regression and the typed-error matrix on `TestIsAlreadyExists`
     / `TestDBAdapterIsAlreadyExists` are the unit-level
     guardrails; the conformance suite and `Integration (real
     entdb)` cover the live-server path.

10. **Hosted OAuth flow ships alongside the headless RPCs, off by
    default.** Issue #126. identity offers two OAuth shapes and the
    deployer picks; neither replaces the other.

    - **Headless (existing).** The SPA supplies its own `redirect_uri`
      to `BeginOAuthLogin`, hosts the provider callback page itself,
      and posts the `?code=` back to `OAuthLogin`. The state token
      (`pkg/oauth/state.go`) round-trips the PKCE verifier through the
      SPA. Kept for native/mobile (custom URL schemes can't use a
      hosted web callback cleanly) and for callers who want full
      control. **Its shape is unchanged by this work** — no claim was
      added to the headless state token.

    - **Hosted (new).** `GET /oauth/start/{provider}?return_to=` and
      `GET/POST /oauth/callback/{provider}` are plain `http.Handler` routes
      (not Connect RPCs — the browser is 302-redirected through them).
      They are thin wrappers over the same `BeginOAuthLogin` /
      `OAuthLogin` service internals; there is no forked exchange path.
      The single redirect URI registered with the provider is
      `<identity-origin>/oauth/callback/{provider}`, derived from the
      request so `/start` and `/callback` agree.

    Four deliberate choices inside the hosted flow:

    - **One-time code, not fragment-token or cookie, for the SPA
      handover.** The callback mints an opaque single-use code, stores
      only its SHA-256 hash (proto type_id 36, `OAuthOneTimeCode`)
      bound to the user id with a 60s TTL, and 302-redirects to
      `return_to?code=<otc>`. The SPA exchanges it via the new
      `RedeemOAuthCode` RPC, which atomically consumes the code
      (`ConsumeOAuthOneTimeCode` — the same single-winner CAS shape as
      the refresh-token and QR-login consume paths) and mints a fresh
      token pair through the normal `issueTokens` path. **No token
      material is persisted at rest** — only the user id (and the app's
      PKCE challenge, when it sent one) is stored, so
      a leaked code store yields nothing redeemable after the 60s
      window or a single redeem. Chosen over URL-fragment tokens (leak
      to browser history / `Referer`) and httpOnly cookies (awkward
      cross-origin and unusable for native callers).

    - **`return_to` is a separate signed artifact, not a headless
      state-token claim.** The hosted state token
      (`pkg/oauth/hosted_state.go`, `flow=hosted`) carries provider +
      PKCE verifier + `return_to` and IS the OAuth `state` parameter,
      so the callback recovers everything tamper-proof. It is distinct
      from the headless state token precisely so binding `return_to`
      did not become a breaking change to the headless flow.

    - **`return_to` allowlist, fail-closed, disabled by default.**
      `GATEWAY_OAUTH_ALLOWED_RETURN_URLS` is a comma-separated list of
      exact origins / origin-bound path prefixes. A `return_to` must match
      the configured origin and, for a path entry, that path or one of its
      descendants; anything else is rejected with 400 at `/oauth/start`
      before any provider round-trip. Since v6.2.0 the list is each
      project's own (`return_urls`, on the ADR-0027 source mechanism) and
      this variable is the host's default, used by the host's own projects
      (default, developer, staff) while their `return_urls.source` is unset
      and by the projects whose
      `return_urls.source` is `host_default`. **With no list and no control plane the hosted flow
      is off** — the `/oauth/*` routes are not registered (404) and only
      the headless RPCs work; a project with no list is refused with 400. This is the
      provider-facing-redirect allowlist that did not exist before:
      with the headless flow the SPA owned the redirect URI as a
      free-form client param; now that identity owns the single
      provider-facing redirect, "where to send the user back" becomes
      an identity-side allowlist instead. The active allowlist is
      logged at startup.

    - **An app may bind the one-time code with its own PKCE pair; the
      code page shows only bound codes.** An app that cannot take the
      redirect (a CLI on a remote server) returns to identity's own
      `/auth/code`, which shows the code for the human to paste. A code
      shown on a screen and copied through a clipboard is more exposed
      than one consumed by a redirect, so the app sends
      `code_challenge` (S256 only) to `/oauth/start`, the challenge rides
      in the hosted state token as `app_code_challenge`, is stored with
      the code, and `ConsumeOAuthOneTimeCode` consumes only on an equal
      challenge — a mismatch spends nothing, so a stray paste cannot burn
      the code for the app holding the verifier. Codes minted with a
      challenge start with `pkce_`; the page shows nothing else, so it
      never displays a code redeemable without the verifier, whatever host
      or path variant led the browser there. The page sits on identity's
      origin and anyone can link to it, so it shows the app's `state`
      only as 16-64 lowercase hex characters, an alphabet no one can
      write instructions in. Because a human is asked to hand over what
      it shows, the page is opt-in by name, host by host: it shows a code
      only where an allowlist entry names it exactly for the scheme and
      host the request reached (an origin, prefix or wildcard entry that
      covers it does not count), and answers 404 elsewhere. The page
      checks this itself rather than trusting `/oauth/start`, so the
      opt-in holds however `return_to` spelled the host and whichever
      host the sign-in started on. `/oauth/start` repeats the checks for
      a return to its own hostname so the app hears of a mistake before
      the human signs in: the exact entry, a challenge, and a state the
      page shows. PKCE stops
      anyone who sees a code from using it, but not whoever started the
      sign-in, who holds the verifier: a human talked into signing in
      through someone else's start URL and handing the code over gives
      away their account. That consent-phishing risk is the one every
      copy-and-paste or device-code sign-in carries. Its mitigations are
      the page's warning and leaving the page off where it is not needed.
      Chosen over the device authorization grant (RFC 8628), which needs
      a polling endpoint, a typed user code and an approval page; the
      paste reuses the hosted flow end to end.

11. **identity is embeddable as a library, not only a container.**
    Issue #127. The full wiring already lived in `internal/app`; it was
    promoted to a public `identityserver` package so a host program can
    `import` identity and mount it into its own Go server instead of
    standing up the dedicated container. See `docs/embedding.md` for the
    API. Three deliberate choices:

    - **Both mount surfaces ship in v1.** `Server.Handler()` returns the
      Connect `http.Handler` (the primary path: gRPC, gRPC-Web, Connect,
      plus health/JWKS, behind the full middleware chain).
      `Server.RegisterGRPC(*grpc.Server)` registers identity natively on a
      host's existing grpc-go server. Connect and grpc-go are different
      stacks, so the native path needs a bridge: `buf.gen.yaml` adds the
      pinned `buf.build/grpc/go:v1.5.1` plugin to emit the grpc-go server
      stub, and `identityserver/grpc_bridge.go` implements that stub by
      delegating every RPC to the same `*connect.Handler` the HTTP surface
      serves. There is **no duplicated handler logic** — one service-layer
      wiring backs both surfaces. The bridge copies incoming gRPC metadata
      into the Connect request headers, so client IP, user-agent and the
      authenticated user id are read the same way over both transports.

    - **The HTTP middleware chain is HTTP-only; native gRPC auth is the
      host's job.** The JWT-verifying auth middleware, CORS, rate-limit,
      health and JWKS live in the `http.Handler` and do not run on the
      native gRPC path. A host mounting via `RegisterGRPC` supplies its
      own server interceptor that verifies the bearer token and forwards
      identity's expected metadata (`x-authenticated-user-id`). This keeps
      the bridge a pure transport adapter rather than re-implementing the
      middleware twice. The exceptions are `GetManagedChildAuthorization` (its independent
      `GATEWAY_RATE_LIMIT_MANAGED_CHILD_AUTH_PER_IP` budget), the directory reads
      (`LookupUsers`, `MatchTenantMemberPhones`) and the tenant
      operations called with a `tenant_operator` credential
      (see `docs/embedding.md`): the bridge charges them
      against the same per-IP limiters the HTTP chain uses, so each budget
      holds whichever transport a caller picks.

    - **Background workers are consumer-controlled.** `New` does no I/O
      beyond construction-time setup (datastore dial, AWS config, OTel init)
      and starts no goroutines. `Start(ctx)` launches the audit flusher,
      sweeper, and signer SIGHUP reload; `Shutdown(ctx)` drains them and
      releases everything `New` acquired, in reverse order. `cmd/identity`
      is now a thin shim: it loads `OptionsFromEnv()`, calls `New` / `Start`
      / `Shutdown`, and serves `Handler()` — the container behaves
      identically to embedding identity over HTTP, with no wiring
      duplicated between the binary and the library.

12. ~~**Per-request tenant resolution: host/jwt sources, JWT reuses the
    existing `tenant` claim, membership checked at the middleware.**~~
    **Superseded by [ADR-0002](./adr/0002-project-is-the-isolation-shard.md)
    (ADR-0009 covers per-project serving auth-domains).** The
    `internal/middleware/tenant.go` resolver and its
    `GATEWAY_TENANT_RESOLUTION_SOURCES` / `GATEWAY_TENANT_HOST_BASE_DOMAIN`
    config are removed. Resolution is now **Project-then-Tenant**: the
    project-resolution middleware (`internal/middleware/project.go`)
    resolves the project from an `X-Project-Key` credential, the `Host`
    header (a `project_auth_domains` hostname), or the default-project pin,
    and threads a project scope through the request context. The access
    token carries both a `tenant` and a `project` claim, surfaced to the
    project-scope guard via internal headers so the token is verified once.
    The logical Tenant is then derived from the user's verified email
    domain / `tenant_memberships` row.

13. ~~**Tenant-aware invitations: the invitation is the tenant binding,
    redemption mints the identity-layer membership.**~~ **Reworked for
    v1.0.** `Organization` / `OrganizationMembership` are removed.
    `InviteUser` / `AcceptInvitation` now operate on `tenant_invitations`
    and `tenant_memberships` (both `project_id`-scoped, see
    [`docs/redesign/schema.md`](./redesign/schema.md)): an invite is bound
    to a `(project_id, tenant_id)`; redemption resolves-or-creates the
    user by email inside the project's data plane and writes a
    `tenant_memberships` row whose materialised `status` overrides derived
    domain membership. Cross-tenant safety is still structural — the invite
    only exists in its issuing `(project, tenant)` scope.

14. **Passwordless email login (OTP code + magic link), unified by
    email.** Issue #136. A user can authenticate by proving control of an
    email — no password — via a 6-digit one-time code or a clickable magic
    link. Choices:

    - **One account per email, resolved through a single shared helper.**
      The by-email resolve-or-create logic was factored out of
      `upsertOAuthUser` into `resolveOrCreateUserByEmail`
      (`internal/service/auth_login.go`), and OAuth, OTP, and magic link
      all call it. A passwordless login for an address that already has a
      password or OAuth account links to the SAME user — it never mints a
      duplicate. OAuth's behaviour is unchanged: it still does its
      `(provider, sub)` fast-path lookup first, then falls through to the
      shared helper for the email leg, then applies its profile-update and
      identity-link side effects.

    - **Accounts are created only on verify/redeem, never on request.** An
      attacker cannot manufacture accounts for emails they don't control,
      because the account is provisioned only after a valid code is
      submitted or a valid link is clicked. Auto-create is gated by
      `GATEWAY_PASSWORDLESS_SIGNUP_ENABLED` (default true, mirroring
      `GATEWAY_PASSWORD_SIGNUP_ENABLED`). When false, an unknown email
      that proves control still cannot log in — it returns the same
      `Unauthenticated` shape every other failure does, so the endpoint
      reveals nothing about which addresses exist.

    - **Token storage is a small extension of the existing token
      node-type pattern, not a new framework** (decision log discipline,
      AGENTS.md rule 4). `EmailLoginCode` (proto type_id 37) is keyed by
      *email* (unique), because a 6-digit code is not globally unique and
      brute-force protection must find the active code for an address even
      when the guess is wrong (to bump `attempt_count`); a re-request
      overwrites the previous code so at most one is live per inbox.
      `MagicLinkToken` (type_id 38) is keyed by a high-entropy
      `token_hash` (unique), bound to the email and the
      allowlist-validated `return_to` — the same single-use `consumed_at`
      compare-and-set `OAuthOneTimeCode` uses. Both land across all three
      backends (memory, postgres, sqlite) with the conformance suite
      extended, and both are swept by the existing GC sweeper.

    - **Spam controls are layered.** Per-IP rate limits on the two Request
      endpoints (`GATEWAY_RATE_LIMIT_PASSWORDLESS_PER_IP`, default 5/min,
      via the existing `PathLimit` middleware); a per-email send cooldown
      reusing `GATEWAY_EMAIL_SEND_COOLDOWN_SECONDS` so one inbox can't be
      flooded; an OTP brute-force cap (`GATEWAY_PASSWORDLESS_CODE_MAX_
      ATTEMPTS`, default 5) that invalidates the code once exhausted, every
      guess counted against it in the one write that reads the code
      (`CountEmailLoginCodeAttempt`) so concurrent guesses cannot pass it; a
      short OTP TTL (`GATEWAY_PASSWORDLESS_CODE_TTL_SECONDS`, default
      300); single-use replay rejection on both arms via the `consumed_at`
      CAS; and anti-enumeration on every Request response (identical
      output regardless of account existence). The magic link's
      `return_to` is validated against the same allowlist the hosted
      OAuth flow uses, the project's own (decision log §10) — the validator
      (`service.ReturnAllowlist`) was moved into the service package so
      both flows share one fail-closed implementation.

    - **Project/Tenant interaction: auto-create the user, but tenant
      membership still requires a verified domain, an invitation, or an
      admin grant.** A passwordless login resolves into the request's
      project (the project-resolution middleware), so the auto-created
      user is created *inside that project's data plane* — one identity
      per human per project (ADR-0003). Auto-create does **not** grant
      tenant membership: the user belongs to a Tenant only by deriving
      from a verified email domain (ADR-0004) or by a `tenant_memberships`
      row written via invitation (§13), admin grant or creating the tenant
      (ADR-0018). They can
      authenticate, but tenant-scoped access is still gated on membership.
      This keeps passwordless login a frictionless front door without
      turning it into an unauthenticated path to tenant membership.

15. ~~**tenant-shard-db v2.0.5 alignment — self-describing schema,
    server-atomic composite uniqueness.**~~ **Superseded — the
    tenant-shard-db/EntDB backend (and its self-attaching proto schema)
    was removed.** The third shipping backend is now **SQLite**
    (`internal/repo/sqlite/`), a single-file, single-project embedded
    tier. There is no `internal/repo/entdb/entclient.New` /
    `SchemaMessages` and no `proto/identity/schema/schema.proto`; the only
    proto is `proto/identity/v1/identity.proto` (package `identity.v1`,
    generated to `gen/go/identity/v1`), and storage schema is plain SQL DDL
    in each driver's migrations.

    - **Composite uniqueness on `OAuthIdentity`.** `OAuthIdentity` carries
      a SQL unique index on `(provider, provider_user_id)`. Two concurrent
      `CreateOAuthIdentity` calls for the same tuple collide on that unique
      constraint instead of racing past a query-then-create guard
      (identity#141). The repository keeps a pre-query inside
      `CreateOAuthIdentity` so the *common* "already linked" case returns
      the friendly composite-violation error, and so the in-memory fake
      keeps the same observable behavior. The conformance suite's
      `ConcurrentDuplicate_OAuthIdentity_SingleRow` subtest asserts
      "exactly one winner among 64 concurrent identical creates" on memory,
      postgres, **and** sqlite.

      A `tenant_memberships` row could be promoted the same way (its
      "exactly one (project, tenant, user) row" invariant is structurally
      identical), but real membership writes are administrator-/invitation-
      initiated and naturally serialised, so the service-layer pre-check
      stays sufficient. The path is open if a future flow ever needs
      concurrent-safe membership creates.

If any of those needs to change, update this document in the same
commit as the code change so the next reader sees them in sync.


## Retry-safe non-human identity creation

An owner activating a non-human identity may lose the `CreateNonHumanIdentity` response. Optional
`client_request_id` on that RPC recovers the same subject instead of creating
another. The request key is scoped by project and authenticated caller, and
bound to the normalized name, avatar and resolved owner. Storage atomically
creates the subject and durable receipt; concurrent retries have one winner.
Replays recheck current authority, preserve subsequent profile edits, do not
consume capacity, and do not emit another user-created event. Conflicting
payloads are rejected. Empty keys retain independent-create behavior.

Receipts are not grants. Account revocation, actual ownership changes, merges
and erasure permanently invalidate affected receipts. A return transfer or
reactivation cannot restore them; pending offers alone do not invalidate them.
SQL lifecycle triggers fence every writer in the same transaction, while the
memory driver applies the same rule under its mutex. Tombstones survive account
erasure and contain opaque IDs and a digest, not the original profile. They
remain until project deletion so an old retry can never recreate an erased
subject. PostgreSQL migration 0039 and SQLite migration 0022 add the receipt
store and lifecycle triggers; rollback drops both and therefore discards retry
history, so clients must not replay old keys after a schema rollback.
