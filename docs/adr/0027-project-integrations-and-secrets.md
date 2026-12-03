# ADR-0027 — Per-project integrations and write-only secrets

## Status

Accepted (2026-12-03), for v6.2.0.

## Context

This service knows nothing of the hosts that run it. A host runs many
projects, and each project is a customer of the host with its own accounts,
senders and providers. Until now every delivery integration (the WhatsApp
sender, email, SMS) was one server-wide setting, so every project sent from
the host's own number, mailbox and account, and a project could neither bring
its own nor be kept off the host's.

Two things were missing:

- a place for a project to keep a credential that nobody can read back, and
- a rule for which of the project's own and the host's configuration a send
  uses, that fails closed.

## Decision

### Projects share nothing by default

Every integration has a per-project `source` setting with three values:

| Source         | A send uses                                              |
| -------------- | -------------------------------------------------------- |
| `none`         | nothing. The feature is off for the project (the default) |
| `project`      | the project's own configuration and secrets              |
| `host_default` | the host's server-wide configuration                     |

An empty or absent `source` is `none`. A project made after the upgrade
therefore starts with every integration off.

A host server setting per integration (for the WhatsApp sender,
`GATEWAY_TEMPLATEMSG_OWNERS_MAY_CHOOSE_HOST_DEFAULT`) decides whether project
owners may choose `host_default`. It is off by default, so only the operator
may assign a project to the host's configuration. A project already on
`host_default` keeps it through unrelated edits.

### One resolver, failing closed

A send resolves its configuration in one place, with these outcomes:

- `none`: refused. The reason is `source_none`.
- `host_default`: refused, with `host_default_unavailable`, when the host has
  no default configured.
- `project`: refused, with `project_secret_unavailable`, when the project's
  own configuration is incomplete or a secret it needs cannot be opened.

A refusal never falls back to another source. Each is written to the audit
log as `project_delivery_refused` with the project, the integration and the
reason, at most once per ten minutes for the same three, so a refusing
project cannot flood the log.

A project's own configuration is validated whole when it is written: a
`project` source without everything it needs is refused with
`INVALID_ARGUMENT`, and so is clearing a secret a `project` source needs.
The resolver checks again at send time, because a secret can fail to open
(a rotated server key) after it was written.

### Secrets are write-only

A secret is declared once, in a registry (`projectSecretDefs`), by its name,
where its ciphertext lives in the project's `config_json` and how its value
is validated. Everything else derives from the registry: the settings
catalog, redaction on every read path, and the protections on the console's
whole-section writes.

- Two RPCs set one: `AdminSetProjectSecret(project_id, name, value)` for the
  operator, and `SetProjectSecret` for a console owner or admin, who needs a
  recent sign-in, a console session the server still holds, a second factor
  proved on that session (as enrolling a non-human identity's key does), and
  the secret's section among the `console.owner_editable_settings`. An empty
  value clears the secret. `UpsertProjectConfig` refuses a config that carries
  a secret and keeps the stored ones, even when it removes the object they sit
  in, so no secret changes without its audit event. A config write never spells
  one key two ways, at any depth: the parser reads the last spelling, so a check
  that read the first could be walked around.
- A value is encrypted with AES-256-GCM under `GATEWAY_PROJECT_SECRETS_KEY`.
  The sealed payload carries the project id, the secret's name, the value and
  the time it was set, so a ciphertext copied to another project or another
  setting does not open, and the set-at time cannot be forged.
- **A secret is bound to where it is sent.** A secret that authenticates to a
  destination the project names beside it (an SMTP host and login, a webhook
  URL, an endpoint) declares that destination as `BoundTo`, a list of config
  paths, each with the default its unset value means. The rule has three
  parts, and a new integration only declares the paths:
  1. *Sealed.* The sealed payload carries a digest of the canonical values of
     those paths when the secret was entered. `ProjectSecretVault.Open` takes
     the project's current section, recomputes the digest, and answers
     `ErrProjectSecretUnavailable` on any difference, so a destination changed
     by any route, a write that slipped past the next check or an edit of the
     stored config, never receives the old secret. A value, a default written
     out, an absent and a zero value are the same destination.
  2. *Entered after the destination.* Setting the secret is refused while a
     bound setting is unset, so it is never sealed for a destination that has
     not been named yet and would go to whoever names it next. Clearing needs
     none.
  3. *Refused when written.* A config write, through `UpdateProjectSettings`
     or `UpsertProjectConfig`, that changes a bound setting while the secret
     is stored and the integration uses it (`usedBy`) is refused with
     `INVALID_ARGUMENT`. The owner clears the secret, or switches the
     integration off, moves the destination, and enters the secret again,
     which needs the second factor. A write carries no secret of its own, so
     moving a destination and clearing the secret are two steps, and the
     second is audited.
  This closes the way a member with no second factor could repoint a stored
  secret at a server they control and receive it on the next send. The WhatsApp
  token declares none: it goes to one fixed host, and the number it sends from
  is not where it authenticates to.
- A read shows only whether the secret is set and when it was last set
  (`AdminListProjectSecrets`, `ListProjectSecrets`). No RPC, log line or
  audit event carries the value or the ciphertext.
- Every change writes `project_secret_set` or `project_secret_cleared` to the
  project's audit log, with the name and without the value.
- A console member editing a settings section can neither read a secret nor
  write or remove one through the section.

### Policies with a host default

A project policy the host also has a server-wide value for takes the same
`source` and the same host opt-in. The first is the identity-verification
requirement: `idv.required_source` chooses between the project's own
`idv.required` (`project`), the host's `GATEWAY_IDV_REQUIRED`
(`host_default`) and no requirement (`none`), and
`GATEWAY_IDV_OWNERS_MAY_CHOOSE_HOST_DEFAULT` decides whether owners may choose
`host_default`. A change to a project's `idv` settings does not revoke its
delegated non-human identity grants wholesale: every use of a grant checks
its owner against the requirement and revokes the grant of an owner who no
longer passes, so a delegated access token already issued stays valid until
its lifetime (`GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ACCESS_SECONDS`) ends.
A policy, unlike an integration, has a value of its own, so
an empty source reads it: `project`, which with `idv.required` unset requires
nothing. Either way a project shares nothing with the host unless its source
says `host_default`.

### The host's own projects

The server's environment names three projects of the host's own: the default
project (`GATEWAY_DEFAULT_PROJECT_ID`), the developer project, whose accounts
are the console's (`GATEWAY_DEVELOPER_PROJECT_ID`), and the staff project
(`GATEWAY_STAFF_PROJECT_ID`). In those, and only there, a source setting the
project uses and never chose a source for resolves to `host_default`,
whatever its stored config holds, an empty one included. A stored source,
`none`, `project` or `host_default`, always wins. One function,
`sourceForProject`, decides this for every setting with a source: the
WhatsApp sender, the identity-verification requirement, and every setting
added after them. It does not depend on the upgrade's adoption having run,
and an owner who clears a chosen source in one of those projects is choosing
the host's default, which the host's permission governs.

### Upgrading

Existing projects keep working. A one-time step run at boot, recorded in the
`upgrade_steps` table so it never runs twice, sets `source = host_default` for
a project only where the host has a server-wide value configured for that
integration and the project already uses it. It writes a
`project_config_updated` audit event per project it changes. Projects made
afterwards start at `none`. The step needs no operator action and cannot
grant a project a configuration the host never had.

The step is a Go step run at boot, not a SQL migration, because the host's
configuration lives in the server environment, which SQL cannot see. Each
source setting has a step of its own, and a cutoff of its own (the step's name
with `_cutoff`), so a setting a later release adds is adopted once at that
release's first boot, on a deployment that already ran the steps of the
settings before it, and reaches every project created before that boot.

## Consequences

- A new integration (SMS, CAPTCHA, an identity-verification provider,
  webhooks) adds its `source` and settings to `ProjectConfig`, its secrets to
  the registry, an entry to the host-default registry, and one resolver. The
  RPCs, redaction, audit events and console wiring are shared.
- A host that wants every customer on its own configuration does nothing; a
  host that wants none of them to send from its account leaves
  `GATEWAY_TEMPLATEMSG_OWNERS_MAY_CHOOSE_HOST_DEFAULT` off, and sets nothing
  server-wide.
- Rotating `GATEWAY_PROJECT_SECRETS_KEY` makes every sealed secret unreadable.
  Sends that need one refuse, audited, until the owner sets it again.
- Email is the second integration. A project's own SMTP server is stored in
  `email_delivery.smtp`, its password is the write-only secret
  `email_delivery.smtp.password`, and every message goes out through one
  transport that resolves the project's source at the last handoff, so no
  flow can skip it. There is no unencrypted mode, and the ports are limited
  to 25, 465, 587 and 2525. The host's own projects (default, developer, staff) take the
  host's relay where they chose no source, by the one rule every source
  setting follows (`sourceForProject`); a source they chose wins.
- A host a project names is untrusted. The connection to it goes through
  `email.Dialer`, which the app fills with the shared outbound address guard
  (`pkg/netguard`, `DialSMTP`): it resolves the name as it connects and
  refuses a private address unless the operator allowed the range. The config
  check holds the host and port to the shapes the guard dials and never
  resolves a name, since only the dial sees the address that answers. A
  transport built with no dialer refuses a project's own server at send time
  and never dials directly. Every send to a project's own server also runs
  within that server's own share of in-flight sends (four) and its own ten
  second deadline, and one with its share taken is refused at once, so a
  server that stalls cannot take the shared pool of background send slots from
  other projects.
