# ADR-0023 — Staff and developer projects: who signs in to the console

## Status

Proposed (2026-11-29).

When accepted it supersedes these parts of
[ADR-0022](./0022-project-console-and-project-members.md):

- the decision "Console accounts are accounts of the default project";
- the decision "Who may be a member";
- the switch `GATEWAY_CONSOLE_SELF_SERVICE_PROJECTS_ENABLED`.

The rest of ADR-0022 stands: project members, the member-editable allow
list, how settings are read and written, and the page.

## Context

A deployment of identity has two audiences in its console:

1. **The host's staff.** They run the server, so they must be able to
   manage every project on it, including the settings only an operator may
   change: OAuth providers and their secrets, auth domains, credentials and
   branding.
2. **Project owners.** These are developers who build on the service. They
   sign up, create projects and manage those projects and nothing else.

ADR-0022 made every console account an account of the default project. That
serves only the second audience. It also mixes project owners into whatever
the default project already is, which is often a product's own end-user
pool, with that pool's sign-up policy.

The host's staff could reach other projects only through the admin secret.
That secret is the wrong credential for a person:

- it opens every project;
- it records nobody's name;
- it cannot be revoked for one person;
- it has no second factor;
- in a page, it would sit in a browser.

`platform_admins` (migration 0013) and `CreateFirstPlatformAdmin` record a
first operator, but nothing signs that operator in.

Identity's own unit of isolation is the project (ADR-0002). Each project
carries its own sign-up policy, sign-in methods and second-factor rule, so
two groups that need opposite policies belong in two projects.

## Decision

### Two built-in projects

The server creates two more projects at boot, as it creates the default
project, unless the configured id names a project that already exists:

| | Staff project | Developer project |
|---|---|---|
| Setting | `GATEWAY_STAFF_PROJECT_ID` | `GATEWAY_DEVELOPER_PROJECT_ID` |
| Created with id | `staff` | `developers` |
| Created with access mode | `invite`: existing accounts sign in, nobody signs up on their own | none: nobody can sign up or sign in until the host chooses a mode |
| Its accounts | The host's people | Project owners |

- **Both are ordinary projects.** Each is configured with identity's own
  settings (access mode, sign-in methods, `login.require_2fa`, OAuth
  providers), so identity signs in its own users with its own features.
- **A host can bring its own.** It may point either setting at a project it
  already has, for example a project its staff already use. Identity knows
  nothing about the host beyond these ids.
- **The default project is not a console project.** It keeps serving
  whatever product the host runs on it.

### Platform admins: accounts of the staff project, and only of it

- **The grant.** `platform_admin_grants (user_id, granted_by,
  created_at_ms)` records which accounts are platform admins. A grant to an
  account that is not of the staff project is refused. So an account
  someone signed up to the developer project can never hold one, whatever a
  role check elsewhere gets wrong.
- **What a platform admin can do.**
  - List and edit every project, the staff and developer projects included.
    That covers all of `config_json` and the operator RPCs: OAuth providers,
    auth domains, credentials, tenants and login policies.
  - Create projects and appoint their owners.
  - Grant and revoke platform admin.
- **Audit.** Every grant, revocation and change is audited with the platform
  admin as actor.

### Project members: accounts of the developer project, and only of it

- **Who.** ADR-0022's `project_members` now admits only accounts of the
  developer project. A developer creates projects and manages their own,
  within ADR-0022's member-editable allow list.
- **Who may create projects** is who may sign in to the developer project.
  The developer project's access mode is that switch:
  - `closed`: nobody;
  - `invite` or `allowlist`: the people the host lets in;
  - `open`: anyone.

  `GATEWAY_CONSOLE_SELF_SERVICE_PROJECTS_ENABLED` is removed. The
  per-account project limit stays.

### The admin RPCs accept a platform admin as well as the admin secret

- **Either credential.** Every `Admin*` RPC, `UpsertProjectConfig` and
  `GetProjectConfig` accept the admin secret or a platform admin's access
  token.
- **What the token must be.** An access token of the staff project, on a
  request that resolves to the staff project, from an active person with a
  verified email who holds a grant.
- **Read live, not cached.**
  - The grant and the session are read from the store on every call, as for
    a managed account's admin calls, so revoking a grant or ending a session
    takes effect on the next call.
  - Minting a credential, adding an OAuth provider secret and granting
    platform admin need a recent sign-in (the reauthentication RPCs that
    exist).
- **The admin secret is for machines.** Bootstrap, automation and
  break-glass. It is never put in a page.

### Bootstrap

- **The first platform admin.** `CreateFirstPlatformAdmin` creates the first
  account in the staff project and grants it platform admin. It is still
  trust-on-first-use, still gated by the admin secret when one is set, and
  still closed for good once any platform admin exists.
- **`platform_admins` is dropped.** The migration carries each row into an
  account of the staff project with the same email and password hash (both
  bcrypt) and a grant.

### The staff project cannot lock its own staff out

- **Self-lockout guard.** A platform admin's change to the staff project is
  refused if it would end the caller's own sign-in. That covers:
  - an access mode of `closed`;
  - an allowlist or deny layer that excludes the caller;
  - allowed sign-in methods that exclude every method the caller has.
- **Break-glass.** The admin secret's `UpsertProjectConfig` is not guarded,
  so it can always repair the staff project.

### The page

- **Two ways in.** `/console/` offers "Sign in" (the developer project) and
  "Staff sign-in" (the staff project). The page's options carry each
  project's publishable key, and each request sends the matching
  `X-Project-Key`.
- **What each sees.** A platform admin sees every project and every
  setting. A developer sees their own projects and the allow list.

## Consequences

- **A host with no self-service** never opens the developer project. Its
  staff use the staff project alone.
- **A host whose people already have a project** points
  `GATEWAY_STAFF_PROJECT_ID` at it. Its existing accounts become eligible for
  a grant, and nobody holds one until it is given.
- **ADR-0022 is unreleased.** Console accounts move from the default project
  to the developer project with no data migration, and a `project_members`
  row naming an account of another project is not honoured.
- **Platform admin is all-or-nothing.** The staff project should require a
  second factor (`login.require_2fa`), and that is the host's setting to
  make.
- **More is guarded.** The admin RPCs gain a second way in, so their
  authorization moves from one constant-time secret comparison to a check
  that also reads a session and a grant. Each RPC's tests cover the secret,
  a platform admin, a revoked grant, an account of another project, and no
  credential.

## Later

- Console screens for the operator-only settings: OAuth providers, auth
  domains, credentials, branding.
- Narrower staff roles (for example read-only support) in place of
  all-or-nothing.
- Project owners inviting co-admins, and transferring a project.
