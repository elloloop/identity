# ADR-0023 — The console: staff and developer projects, and settings the host can see

## Status

Accepted (2026-11-29). Both sides are built: the staff side (platform
admins and the configuration API) and the developer side (the developer
project, the console section, owner admission and owners managing their
users). Where building it refined a decision, the text below says what was
built.

It supersedes these parts of
[ADR-0022](./0022-project-console-and-project-members.md):

- the decision "Console accounts are accounts of the default project";
- the decision "Who may be a member";
- the settings `GATEWAY_CONSOLE_SELF_SERVICE_PROJECTS_ENABLED` and
  `GATEWAY_CONSOLE_MAX_PROJECTS_PER_ACCOUNT`, which become stored settings
  (below);
- the fixed allow list of what members may edit, which becomes a setting
  with a ceiling.

The rest of ADR-0022 stands: project members, how settings are read and
written, and the page.

## Context

A deployment of identity serves two audiences in its console:

1. **The host's staff.** They run the server and must be able to see and
   change everything on it: every project, every setting, and how the
   console itself behaves.
2. **Project owners.** Some create their own projects. Others are made owners
   of projects the host created. Either kind signs in, manages its projects'
   settings, and manages those projects' users.

ADR-0022 made every console account an account of the default project, with
its behaviour fixed in code and environment variables. That has three
problems:

- **It serves owners only.** The host's staff can reach other projects only
  through the admin secret. That secret opens every project, records nobody's
  name, cannot be revoked for one person and has no second factor.
- **It mixes owners into the default project.** That project is often a
  product's own end-user pool, with that pool's sign-up policy.
- **The host cannot see the console's behaviour.** It sits in environment
  variables and code, where no one can see it from a page.

The host's requirement is a principle: everything that can be a setting is
one, and the host's staff can see every one.

## Decision

### Everything is a setting; the environment holds only the bootstrap

Every console behaviour is a typed, validated, stored setting with a safe
default, edited like any project setting.

The environment keeps only what the server needs before it can read a
stored setting:

- whether the console is served (`GATEWAY_CONSOLE_ENABLED`);
- which projects are the staff and developer projects;
- the admin secret.

### Two built-in projects

The server creates two projects at boot, as it creates the default project.
It does not create one when the configured id names a project that already
exists, so a host can point either at a project it already has. Neither
setting has a default: setting the id is what turns that side on, so a
deployment that sets neither behaves as before.

| | Staff project | Developer project |
|---|---|---|
| Setting | `GATEWAY_STAFF_PROJECT_ID` | `GATEWAY_DEVELOPER_PROJECT_ID` |
| Created with access mode | `invite`: existing accounts sign in, nobody signs up on their own | none: nobody signs up or signs in until the host chooses a mode |
| Its accounts | The host's people | Project owners |

Both are ordinary projects, so their standard settings govern how their
people sign up and sign in: access mode, sign-in methods,
`login.require_2fa`, recovery emails, OAuth providers. Identity signs in its
own users with its own features. The default project is not a console
project.

### The console's settings live in the developer project

A new `console` section of the developer project's `config_json` holds what
the standard sections do not:

| Setting | Default | Meaning |
|---|---|---|
| `self_service_projects` | `false` | A developer may create projects. |
| `max_projects_per_account` | `10` (at most 100) | How many projects one developer may own. |
| `owner_admission` | `["invitation", "existing_account"]` | How a person becomes the owner of a project they did not create. Any of the methods below. |
| `owner_user_actions` | `["invite", "deactivate", "reactivate", "send_password_reset", "set_role"]` | What an owner may do to their projects' users. `delete` is opt-in. |
| `owner_editable_settings` | ADR-0022's list | Which sections of their projects' config owners may edit. |
| `reauthentication_max_age_seconds` | `900` (60 to 3600) | How recent an owner's sign-in must be for an action on a project's users. |

An unset list takes its default and an empty list allows nothing. Values are
matched exactly, and a write naming an unknown value, or one twice, is
refused. The section is read on every console call, and in any project but
the developer project it is validated and has no effect.

**Signing in and creating projects are separate switches.** Who may sign in
to the developer project is its access mode, and whether a developer may
create projects is `self_service_projects`. With sign-up closed and creation
off, owners of projects the host created still sign in.

**How owners of host-created projects get in** (`owner_admission`):

- `invitation`: a single-use, expiring set-up link mailed to the address the
  host names. It creates the person's developer account if they have none.
- `verified_email`: the host names an address, and the first developer
  account that signs in with that address verified becomes the owner. No
  mail is sent, and any sign-in method that proves the address counts. It is
  opt-in, because it hands a project to whoever first proves the address
  rather than to someone who accepted.
- `existing_account`: the host appoints a developer account that already
  exists.

**The ceiling on what owners may edit.** `owner_editable_settings` may
widen or narrow ADR-0022's list. It may not include a section that carries a
secret (`oauth`, `assurance`), which needs a write-only flow of its own (see
Later), nor `console`, which decides what owners may do. Of `accounts`,
owners still edit only `email_signup` and `username_signup`. The rule that
product age guardrails hold `age_gate` and `jurisdictions` (ADR-0022) still
applies.

**Only a proven address counts.** The console admits only an account whose
email is verified, whatever the developer project's sign-in rules. A
`verified_email` claim is therefore taken only by someone who proved the
address, and an invitation's link, mailed and never shown to the operator,
verifies the address it sets up.

### Host staff see everything

A **platform admin** is an account of the staff project, and only of it,
that holds a grant in `platform_admin_grants (user_id, granted_by,
created_at_ms)`. A grant to an account of any other project is refused.

A platform admin can:

- see and change every project's full `config_json`, the staff and developer
  projects included, so the console's own settings too;
- use the operator RPCs: OAuth providers, auth domains, credentials, tenants
  and login policies;
- see every project's owners and members, appoint owners by any enabled
  admission method, and remove them;
- grant and revoke platform admin;
- see the server's own configuration, read-only. That is every `GATEWAY_*`
  setting with its default and whether it is set and differs from it, and
  its effective value unless the value could be a secret. Redaction is
  default-deny: only booleans, integers and a reviewed list of settings that
  hold nothing secret show their value.

Everything a platform admin sees is described by the API itself, so a host
builds its staff screens on it: `AdminDescribeProjectSettings` is a catalog
of every setting a project's config can hold, with its type, allowed values,
bounds and default; `AdminGetServerSettings` lists the server's settings;
`AdminListProjects` pages through the projects. Secrets are write-only:
`GetProjectConfig` never returns one, `UpsertProjectConfig` keeps a stored
secret the written config leaves out, and each is set through its own RPC.

The catalog gives each setting's default, so a host's screens can tell what
it has changed.

Every grant, revocation and change is audited with the platform admin as
actor.

### Owners manage their projects' users

- **Authorization.** Owners act on their projects' users through RPCs
  authorized by project membership. Those RPCs reuse the logic of the
  existing in-project admin actions; they do not copy it.
- **Limits.**
  - The actions are limited to `owner_user_actions`.
  - An action that outlasts the session needs a sign-in within
    `reauthentication_max_age_seconds`.
  - An owner sends a reset link but never sets a password, and never sees a
    secret, a password hash or a second-factor seed.
  - Child accounts show the minimum.
- **Audit.** Every action is audited in the project's log, with the owner as
  actor.

### The admin RPCs accept a platform admin as well as the admin secret

- **Either credential.** Every operator RPC (every `Admin*` RPC, the
  project-config, auth-domain and login-policy RPCs, and the tenant
  operations) accepts the admin secret or a platform admin's access token.
  When the secret is presented it alone decides.
- **What the token must be.** An access token of the staff project, on a
  request that resolves to it, from an active person with a verified email,
  not managed by a tenant, who holds a grant.
- **A second factor, proved by the session.** Access tokens do not say how
  a session was opened, so the session records it: a TOTP or recovery code
  after the primary method, or a passkey with user verification, sets
  `sessions.second_factor` when the session is created (migration 0073), and
  a refresh keeps the session. A platform admin's session must have it, and
  must not be one a recovery email opened. Platform admins therefore need
  `GATEWAY_REVOCATION_MODE=session`.
- **Read live.** The account, the session and the grant are read from the
  store on every call, so a revocation, a sign-out or a deactivation takes
  effect on the next one.
- **Recent sign-in for every change.** Any write needs a sign-in no older
  than `GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS` (default 900); reads do not.
  Since v8.0.0 the staff project's `ways.times.recent_seconds` says it.
- **One refusal.** Every failed check is the same `PERMISSION_DENIED`,
  audited in the staff project as `platform_admin_refused` with the reason.
- **The admin secret is for machines.** Bootstrap, automation and
  break-glass. It is never put in a page.

### Bootstrap

- **The first platform admin.** `CreateFirstPlatformAdmin` creates the first
  account in the staff project (active, email taken as verified, the
  in-project admin role so it can invite the rest) and grants it platform
  admin. An account it makes can act as the operator, so it **always
  requires the admin secret**: the zero-config, first-come path is gone. It
  makes only the first, and never takes over an existing account.
- **`platform_admins` is dropped** (migration 0074). Nothing ever signed in
  its rows, so they conferred nothing and are not carried over.

### The staff project cannot lock its own staff out

- **Self-lockout guard.** A platform admin's change to the staff project is
  refused if it would end the caller's own sign-in. That covers:
  - an access mode of `closed`;
  - an allowlist or deny layer that excludes the caller;
  - sign-in methods that exclude every method the caller has.
- **Break-glass.** The admin secret's `UpsertProjectConfig` is not guarded,
  so it can always repair the staff project.

### The page

- **The developers' console.** `/console/` is where developers sign in to
  the developer project. It is served only on a request that names that
  project, by one of its auth domains or by `?project_key=` with its
  publishable key, and it sends that key in `X-Project-Key` with every call.
  Host staff use their own UI on the operator RPCs (above); a staff view in
  this page is Later.
- **It is the developer project's app.** It signs developers up, and the
  developer project's password-reset and email-verification links go to it,
  as owner invitations do, unless that project names its own
  `branding.email_link_base_url`. Elsewhere identity serves no such page,
  and a page the host serves could not name the developer project to redeem
  the token in, so without this a developer who signed up could never verify
  their address and so never open the console.
- **What each sees.** Developers see their own projects, the settings they
  may edit and their projects' users. Platform admins see everything above.

## Consequences

- **More settings mean more combinations.** Each setting gets a safe
  default, validation refuses a value outside its range or list, and the
  configuration API returns every effective value, so a host can see what it
  chose. Tests cover each
  setting at its default and at each value it changes behaviour for.
- **Owner admission and user management add attack surface.**
  - An invitation sent to the wrong address, or a stolen owner login,
    exposes a project's users.
  - That is why invitations are single-use, expiring and audited, and why
    owner actions need a recent sign-in and are limited by
    `owner_user_actions`.
  - The developer project should require a second factor through
    `login.require_2fa`; that is the host's setting.
- **An owner's console login is not their account inside their own
  project.** Someone who is both a user of a project and its owner has two
  accounts. The alternative would let an owner lock themselves out by
  tightening their own project's sign-in rules, and would need one login per
  project.
- **Platform admin is all-or-nothing**, until narrower staff roles exist.
- **The admin RPCs gain a second way in.** Their authorization moves from one
  constant-time secret comparison to a check that also reads a session and a
  grant. Each RPC's tests cover:
  - the secret;
  - a platform admin;
  - a revoked grant;
  - an account of another project;
  - no credential.
- **ADR-0022 is unreleased.** Console accounts move from the default project
  to the developer project with no data migration. The two removed
  environment variables were never in a release.

## Later

- Owners configuring OAuth providers for their projects, through a
  write-only secret flow.
- Narrower staff roles, for example read-only support.
- A staff view in `/console/`, for hosts that do not build their own.
- Owners managing their projects' tenants from the console.
- Co-owners invited by an owner, and transferring a project.
