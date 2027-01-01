# Upgrade guide

## Next — v8.2.0: an answer that was lost signs nobody out (migration `0103_add_issued_for`, schema 103; no configuration)

A refresh token is good once. Shown again later than
`ways.times.replay_seconds`, it always counted as a copy in somebody else's
hands, and its session ended. But an app also shows it again when the answer
never reached it: a device slept in the middle of the call, the app was
stopped, a rolling update cut the connection. Those people were signed out, and
no setting could prevent it.

- **The server tells the two apart.** Each refresh token now remembers which one
  it was given out for. When a used one comes again later than `replay_seconds`:

  | What was given out for it | What happens |
  |---|---|
  | Nothing of it was ever used | The answer was lost. It is taken back and can never be used, and the app gets a new one. |
  | Its answer was lost ten times before | The token may be a copy. It is refused and the session ends. |
  | One of it was used | The token may be a copy. It is refused and the session ends, as before. |

  A token that was taken back and is shown all the same ends the session, too,
  however much later. So does a used one whose own lifetime is over, as before.
  Within `replay_seconds` all is as it was. With `replay_seconds` at 0 every used
  one that comes again ends the session, as before.
- **The table holds for programs that act for somebody and for apps that people
  open with this login, too**, with the same bound of ten, which no setting
  changes. Their refresh tokens run out with the grant or the app session, so one
  that ran out is only refused: with `program_renewal_dead`, or with
  `app_session_ended`. An app's access token stops with the refresh token that is
  taken back.
- **`ways.times.replay_seconds` has the same bounds and the same start.** 0
  stays strict: no used token is taken again there, whatever became of its
  answer, so a lost one still ends the session. Give it a second or more to have
  lost answers told apart.
- **What was renewed before this version is treated as before.** Nothing is on
  record for it, so a token that was used before and comes late ends its session.
- **Three new log lines**, at `info`: `lost_answer_accepted`,
  `program_lost_answer_accepted` and `app_lost_answer_accepted`. They say how
  many seconds after its first use the token came, how many were taken back, and
  how many had been before for the same token. That of a session also says whether
  the network or the device is another than the one the token was given to, and
  than the one that got what is taken back. Programs and apps have no such
  signal. The device is what the caller says it is, so the same one proves
  nothing. One line after a device slept is expected. Several for one session or
  grant, or another network or device, deserve a look: it is all that shows of
  somebody who uses a copy once.
  See [answers that were lost](https://elloloop.github.io/identity/docs/operations/observability#lost-answers).
  Expect fewer refusals with `refresh_token_replay`, `program_renewal_reused`
  and `app_renewal_reused`. Those that are left deserve a closer look.

### Upgrading

`0103_add_issued_for` adds two columns that may be empty to `refresh_tokens`,
`program_tokens` and `app_renewals`. It reads and writes no row. It takes
all three tables before it changes any of them, and waits at most 5 seconds for
them together. Renewals wait for that long at most, and for the moment that the
change takes. When it gives up with a statement timeout nothing has changed: end
what holds one of the tables, such as a backup or a long report, then run the two
commands below. When it fails with a deadlock error nothing has changed either,
and there is nothing to end: run the same two.

```sh
identity migrate force 102
identity migrate
```

Update one server after the other. Servers of 8.1.0 that run go on running on
the new schema, but one that is started again refuses it, so do not let the
update stand half done. Until the last of them is gone, a late token that
reaches one still ends its session, and so does one that an older server
answered.

Until then, an older server also deletes refresh tokens that were taken back: of
programs a week after they were used, as it does with every used one, and of
sessions 30 days after they ran out. Where such a token comes after that, it is
refused and its grant or its session does not end, though somebody else may hold
a copy. Servers of 8.2.0 keep these tokens, and the ones they were given out for,
for as long as the grant or the session is there.

### Rolling back

A server of 8.1.0 does not start on schema 103. Stop the servers of 8.2.0, run
[`0103_add_issued_for.down.sql`](../internal/repo/postgres/migrations/0103_add_issued_for.down.sql)
in one transaction, then with 8.1.0:

```sh
identity migrate force --override 102
```

Nobody is signed out by it. What was taken back stays written down as used, so
8.1.0 refuses it as a copy.

## Next — v8.1.0: the pages of sign-in and approval take the look of their project (no migration; no configuration)

Nothing to do, unless a test or a script of yours drives these pages by their
text: see the last points.

- **What a person sees.** The pages where they sign in, allow a program, open an
  app and sign out show one card over two quiet lights, in the project's own
  colors, for a light and for a dark screen. The page that asks about a program
  says first which program wants to get to which account: by its name where an
  app of the project or the staff stand behind it, by its address where only
  that was checked, and else as an unknown program. What a program calls itself
  stands under that as its own word. Every permission is a row, with how many
  there are over each group: what it can change first, then what it can read.
  Where it acts and for how long come after. Above the buttons stand where the
  answer goes and when to cancel. In a window with room for it, the list scrolls
  inside the card and the buttons are always in view. Else the page scrolls: the
  buttons are at its end until the first permission has been in view, and from
  then on they stay at the bottom of the window; in a window that is less than
  400 pixels high they are always at the end. A script that drives a small
  window has to scroll to them. The exact names of what it asks for are under
  "Details". The pages hold in a window of 320 pixels, at a zoom of 200% and
  from right to left.
- **The look comes from `look.color`, `look.logo_url` and `look.name`, and from
  nothing new.** Each tone is worked out of the one color and moved until it can
  be read, so any color will do. A project without a color gets an indigo, and
  one without a mark the first letter of its name. The pages without a script,
  such as the one after a sign-out, now have the look too: signed out, declined,
  a problem, the question before a sign-out, and the page that posts an answer
  to an app. So these load the project's mark from the host that
  `look.logo_url` names, which they did not before.
  At a host that no project has, none of the pages names one, where the server
  was told the hosts of its default project.
- **Titles and buttons have other words.** For whoever drives the pages by their
  text:

  | Was | Is |
  |---|---|
  | "Sign in", the title | "Sign in to", with the project's `look.name` where it has one |
  | "Let this program act for you?" | The name of a program that is vouched for, else its address, or "An unknown program", with "wants to access your … account" |
  | "Not now" | "Cancel" |
  | "Use another account", where it says who is signed in | "Switch account" |
  | "Type the code" | "Enter the code" |
  | "Go on", "Go on without it" | "Continue", "Continue without it" |
  | "You cannot let this program in" | "You cannot connect this program" |
  | "Add your name" | "Add your name first" |
  | "Go back to the program", "Go back to the other screen" | "Connected" or "Not connected" |

  The titles of the pages about signing out, of a refusal and of a problem end
  with the project's name in the browser's tab. "Allow" and "Deny" are as they
  were.
- **Nothing in the calls changed**: not which the pages make, nor their order,
  what they send, where they send the browser or what the pages may load.

## Next — v8.0.1: one project's setting stops no move and no start (no migration; no configuration)

Coming from 7, go to 8.0.1 at once and follow the entry of 8.0.0 below, with
what is said here. From 8.0.0 there is nothing to do but to start the newer
program, and to give a job that runs `identity migrate` the server's variables.

- **A project's mail never stops because its own sender is not ready**, or has
  lost a record since. It leaves from the server's own address, with the
  project's name, until the project's sender is ready again, and its admins are
  told as before. Such mail leaves by the server's own relay alone, never by the
  project's mail server. A server without a relay (`GATEWAY_SMTP_HOST`) sends
  none of it, as 8.0.0 did: what needs a mail is refused with
  `mail_not_set_up` until the sender is ready.
- **The settings are checked before anything is migrated.** `identity migrate`
  and `identity migrate check` refuse what the server would refuse to start
  with, so give them every variable the server will have.
- **What one project set stops nothing**, neither the move nor the start of the
  server. A setting that cannot be kept is set aside. One that is out of bounds
  goes back to what a project starts with, and a way nobody knows is dropped.
- **A setting that restricts and cannot be read is taken at its strictest.** It
  is of another kind than it must be, such as `"true"` for `true`, so nobody
  can say what it was meant to be:

  | Setting | What is taken |
  |---|---|
  | `login.allowed_methods` | A code by mail, and the second steps |
  | `login.require_2fa` | On |
  | `login.lockout_seconds` | 604800, the longest |
  | `tenants.self_service` | Off |
  | `recovery_emails.enabled` | Off |
  | `recovery_emails.max` | 1 |
  | `recovery_emails.hold_seconds` | 2592000, which is 30 days and the longest |
  | `recovery_emails`, the whole section | Off, with that hold |
  | `sessions.managed_access_token_seconds` | 30, the shortest |
  | `lifetimes.email_code_seconds`, `phone_code_seconds`, `email_token_seconds`, `magic_link_seconds` | 60, the shortest |
  | `non_human_identities.key_max_lifetime_days` | 1 |
  | `phone.enabled` | Off |
  | `console.owner_editable_settings` | An empty list: owners change nothing |

  A value of `branding`, of `links` or of what a product showed is left out,
  and the product keeps its age limit. The server writes
  `project_setting_set_aside` with the project, the setting and, as `taken`,
  what holds instead.
- **Settings that cannot be read at all are left as they are.** They are not one
  JSON object, or a section or a product in them is none and has no strictest
  value. The server writes `project_settings_unreadable` with the project and
  the section: that project's requests fail until somebody corrects them and
  the server is started again, and every other project is served.
- **What the environment names for such a project waits with it.** Its listeners
  in `GATEWAY_WEBHOOK_SUBSCRIPTIONS` and its directory's token in
  `GATEWAY_SCIM_BEARER_TOKEN` are taken at the first start that can read its
  settings, and every other project's listeners at once. Until then each start
  writes `webhook_subscriptions_import_waits` or `scim_token_import_waits` with
  the project. Leave the variables set, and as they are, until those lines are gone:
  what you add to them meanwhile is not taken. Nothing is taken twice, so a
  listener you removed meanwhile does not come back, and the token is not taken
  once somebody gave that project a directory token or revoked it. A listener
  that names no project belongs to the default project of the start that takes
  it, also where you name another default later.
- **A project that was left as it is gets carried later.** Correct its settings
  in the words it had them in, in the database or with `UpsertProjectConfig`,
  and restart the server: every start carries the projects that wait, and no
  other a second time. Until that start the project's requests still fail, so
  nothing it had closed is open in between. A change that gives it `ways` or
  `look`, or takes all its older settings away, is refused until then. The
  server names the projects that wait at each start, with
  `project_settings_unreadable`. One whose settings are not one JSON object can
  only be corrected in the database. Settings you give it there in `ways` or
  `look` hold as they are, and nothing is carried then. `identity migrate`
  carries no settings, and `identity migrate check` reads them only before the
  move. Once every project is carried the step is over for good: a project
  whose settings are put back in the older words after that, by hand or from a
  copy, is not carried, and its requests fail until it is given `ways` and
  `look` in the database.
- **The start looks at every company sign-in.** A sign-in at an issuer that many
  organizations share, with nothing that ties it to one, stops the server also
  in a project whose settings cannot be read.
- **The page where a program asks to act takes a name.** A program acts for no
  account without one. Where that shuts it out of every place, the page says so
  and takes the name.
- **A service is told whom a program acts for.** The answer of
  `/oauth/introspect` about a person's token now has `email`, `email_verified`
  and `name`. The address is the one their session's token has in the same
  place: in a tenant the one they belong to it by, elsewhere the main one, and
  only once it is proved. The access token stays as it was, with none of them.
  Nothing is said of a non-human identity, nor where a project has
  `ways.address_in_tokens` off: turn it off where your services must not learn
  who somebody is. A changed address or name shows after `cache_seconds`, which
  is ten seconds at the most.
- **The address a sign-in provider names is told only where it was proved.**
  Somebody can belong to a tenant by their account at a sign-in provider. Their
  address is then in tokens, in what a tenant's own app is told and in the
  answer of `/oauth/introspect` only where they hold that address as one of
  their own, proved. Before, it was told as the provider named it, with
  `email_verified` true, though a provider does not vouch for every address. An
  app that knows people by their address refuses them with `app_no_address`
  until they add the address and prove it. The same holds where a session has
  not opened its holder's own space yet: its token, and the account it reads
  and renews, name the address of the account at the provider it proved only
  where the holder has that address as one of their own, proved.

So two kinds that `identity migrate check` names stop nothing:

| Kind | What it is, and what becomes of it |
| --- | --- |
| `project_setting_to_change` | A setting of a project that cannot be kept, most often a value outside its bounds or of another kind than it must be. It is named as the entry of 8.0.0 says, and set aside as the list above says. A product by its name alone, or a section other than `recovery_emails`, `branding` and `links`, is no JSON object, and the project's requests fail until it is corrected. |
| `project_sender_not_ready` | A sender that is not ready. It is kept, and the mail leaves from the server's own address until it is, where the server has a relay of its own. A sender is ready when it is one address on a domain the project has verified, whose records pass. |

**Access tokens made before an upgrade to 8 are refused at once.** Sessions go
on, so clients renew their access token and carry on.

## Next — v8.0.0: one account with many ways in, a rule for each tenant, a look and a list of ways for each project (migrations `0099_add_identifiers_doors_and_apps`, `0100_copy_names_and_rules`, `0101_add_programs` and `0102_add_shared_mail_and_group_rules`, schema 102; Postgres is the one database, those in a SQLite file and in memory are gone; **the way back is a copy of the database**; `GATEWAY_PROJECT_WAYS` and `GATEWAY_PROJECT_LOOK` replace 24 variables; the admin secret opens one call; fourteen calls gone, 24 calls older; delegated access gives way to programs)

An account no longer is its email. It has any number of addresses, phone
numbers, provider accounts and passkeys, and any of them signs in. A tenant
says for itself what somebody has to prove to enter it. The decision is
[ADR-0028](adr/0028-one-account-many-ways-in.md); the pages to begin with are
[signing in](https://elloloop.github.io/identity/docs/auth/signing-in),
[ways in](https://elloloop.github.io/identity/docs/users/ways-in) and
[a tenant's rule](https://elloloop.github.io/identity/docs/tenants/rule).

One migration moves every account at once, and nothing goes back to the older
tables after it. Read the whole entry before you begin, and do it on a copy of
your database first.

- **You must be on schema 98**, which v6.2.0 brought. A server on an earlier
  one goes there first: steps that v6.2.0 takes at its start are not in this
  release.
- **Postgres is the one database.** Those in a SQLite file and in memory are
  gone, and with them `GATEWAY_REPO_DRIVER`, `GATEWAY_SQLITE_PATH` and
  `GATEWAY_SQLITE_MAX_CONNS`. Nothing carries a SQLite file over: such a server
  begins again with an empty Postgres. The compose file of the
  [quick start](https://elloloop.github.io/identity/docs/quickstart) runs one
  beside it.

### Before you upgrade

**1. Look at what the move would meet.** `identity migrate check` of the new
release reads the database and writes nothing, so it may run against the one
that serves. It needs the variables the new server will have, as part of what
a project shows comes from them:

```sh
identity migrate check
```

It prints how many of each kind there are in each project, with the ids of
the accounts and tenants and never an address, and ends with 1 when something
has to be put right first. Do that until it ends with 0. A setting is named one
at a time.

The seven kinds below stop the move. Each has the statement that puts one
right: `<project>` is the project of the line, and `<id>` the id under it. The
tables are under row security, so a session names its project first:

```sql
SELECT set_config('app.current_project_id', '<project>', false);
```

#### `address_unreadable`

An account with an address no rule reads: two `@`, no domain, or a domain
with letters outside ASCII that is not in punycode. It is in `users.email`, in
`users.recovery_email` or in `user_recovery_emails.email`. Correct it, or take
it off the account: `''` in `users`, no row in the other table. For many, `identity repair-emails --apply`
of the release you have now corrects those whose spelling it knows; the command
is gone from this one.

```sql
UPDATE users SET email = 'alice@xn--bro-hoa.example' WHERE project_id = '<project>' AND id = '<id>';
```

#### `phone_unreadable`

An account with a number that is not `+` and 8 to 15 digits. Correct it, or
take it off the account by storing `''`.

```sql
UPDATE users SET phone_number = '+12025550103' WHERE project_id = '<project>' AND id = '<id>';
```

#### `company_rule_unreadable`

A tenant whose login policy has a word in `allowed_methods` that is no way in,
or has only commas there. The words are `password`, `email_otp`, `passkey`,
`oauth` and `sso`.

```sql
UPDATE login_policies SET allowed_methods = 'password' WHERE project_id = '<project>' AND tenant_id = '<id>';
```

#### `company_sign_in_not_tied`

A tenant's own sign-in at an issuer that many organizations share, with nothing
that says which of them is the tenant's. Anybody at that issuer could enter.
Name the claim and its value: `hd` with the domain at Google, for example.
Where the sign-in stands under `oidc`, the path is `{oidc,must_match}`.

```sql
UPDATE login_policies SET sso_connection_json = jsonb_set(sso_connection_json, '{must_match}', '{"org":"acme-1"}') WHERE project_id = '<project>' AND tenant_id = '<id>';
```

#### `company_sign_in_unknown`

A tenant's own sign-in that can be read neither as OpenID Connect nor as SAML.
Correct it, or take it out; the owner enters it again afterwards.

```sql
UPDATE login_policies SET sso_connection_json = '{}' WHERE project_id = '<project>' AND tenant_id = '<id>';
```

#### `company_nobody_could_enter`

A tenant with members whose policy nobody could meet: most often one that takes
only its own sign-in, which arrives as a draft (see _After_). Agree with its
owner on another way for the first day, such as a code to their address.

```sql
UPDATE login_policies SET sso_required = false, allowed_methods = '' WHERE project_id = '<project>' AND tenant_id = '<id>';
```

#### `project_setting_to_change`

A setting no project may have any more, most often a value outside its bounds.
It is named by the path it has afterwards; the table says where it is now.
Change it with `AdminUpdateProjectConfig`, or take it out:

```sql
UPDATE projects SET config_json = config_json #- '{non_human_identities,key_max_lifetime_days}' WHERE id = '<project>';
```

| Named as | Set today as |
| --- | --- |
| `ways.allowed` | `login.allowed_methods` |
| `ways.max_emails` | `recovery_emails.max` |
| `ways.times.recovery_hold_days` | `recovery_emails.hold_seconds` |
| `ways.times.tenant_account_token_seconds` | `sessions.managed_access_token_seconds` |
| `ways.non_human_key_max_age_seconds` | `non_human_identities.key_max_lifetime_days` |
| `look.name`, `look.logo_url`, `look.color` | `branding.product_name`, `.logo_url`, `.primary_color` |
| `look.support`, `look.terms_url`, `look.privacy_url` | `branding.support_email`, `.terms_url`, `.privacy_url` |
| `look.sender_address`, `look.sender_name` | `branding.email_from` or `email_delivery.smtp.from`, `branding.email_from_name` |
| `look.link_base` | `branding.email_link_base_url` or `links.app_base_url`; for the console's project the console itself |
| `look.authenticator_name` | `branding.totp_issuer` |

`look.sender_address` is also named where its domain is not one the project has
verified, as the new server sends nothing from such an address. Add the domain
with `AdminAddProjectAuthDomain`. A finding without a path says that the
settings are not one JSON object, or that a value is of another kind than it
must be.

**The other twelve kinds stop nothing.** The migration settles them as said here,
and the list is for whoever answers people's questions:

| Kind | What it is, and what becomes of it |
| --- | --- |
| `name_without_account` | A name or a provider link of an account that is not there. It is left out. |
| `address_of_two` | Two accounts have one address, in another spelling. The one it was proved for keeps it, and of two the one that proved it first. Where nobody proved it, an account that a tenant, an admin or a directory made keeps it before one whose holder typed it. The other is told. |
| `phone_of_two` | Two accounts have one number. The one that claimed it keeps it, and then the one that proved it last. The other is told. |
| `username_of_two` | Two accounts have one username. The older account keeps it. The other is told. |
| `account_invited_twice` | An account with more than one open invitation to set it up. The newest stays, and the others are taken back. |
| `account_without_a_way` | An account nothing signs in to once each name has one holder. Only the project's staff can help its holder: give it an address with `UpdateUser`. |
| `member_from_before` | A member whose address was proved before the tenant verified its domain, or never. They prove it once more, at their first entry. |
| `place_without_a_name` | A member with neither an address nor a username. The place hangs on the account alone. |
| `directory_account_unknown` | An account a directory may have made, with no record that says so. The directory does not find it any more. Remove it from the directory and add it again. |
| `app_open_to_everybody` | An app that everybody of the project can open, or let act for them, as today. It stays so until its owner says who may. |
| `project_setting_not_kept` | A setting that says nothing from now on: see the list below. |
| `project_without_a_name` | A project that shows no name. Its mail had neutral words until now. From now on it sends no code, no link and no news until it has a name, and refuses with `look_name_missing`. Give it `branding.product_name` before the upgrade, or a name in its look right after. A staff project of its own is called Staff until you do. |

These say nothing any more: `branding.list_unsubscribe`,
`links.tenant_invitation_page_url` and `links.tenant_members_page_url` where
the page is not under the project's own link address,
`phone.reassign_after_seconds`, `phone.unique` set to `false`,
`recovery_emails.reauth_max_age_seconds`, and a `products.<name>.branding` that
differs from the project's. A code and a link last one time now,
`ways.times.proof_seconds`. It becomes the shortest that the project had set of
`lifetimes.email_code_seconds`, `lifetimes.phone_code_seconds`,
`lifetimes.email_token_seconds` and `lifetimes.magic_link_seconds`, where a
link's time never makes a code last longer; those of the four that said another
time are in the list.

**What a project's owners may change by themselves** follows the names. In
`console.owner_editable_settings` of the console's project, `branding` and
`links` become `look`, and `recovery_emails` goes. The part of `lifetimes`,
`login`, `non_human_identities`, `phone`, `recovery_emails`, `sessions` and
`tenants` that is said in `ways` now is no longer the owners' to change, until
you add `ways` to that list. It holds who may sign in and how as well, so the
move does not add it. A list that named one of the seven is reported under
`project_setting_not_kept`.

**An invitation to a project that its owner sent from the console** and that
nobody has accepted yet is refused after the upgrade, with the reason
`invitation_inviter_gone`: it names somebody of the console's project, who has
no account in this one. This counts those of a project that are still open. Its
owner sends them once more afterwards, and an account is not made twice by that:

```sql
SELECT count(*) FROM user_invitations i WHERE project_id = '<project>' AND accepted_at_ms = 0 AND expires_at_ms > extract(epoch FROM now()) * 1000 AND invited_by NOT IN ('', 'system:owner_admission') AND NOT EXISTS (SELECT FROM users u WHERE u.project_id = i.project_id AND u.id = i.invited_by);
```

**2. Change the server's variables.** A server that still has one of the names
on the left does not start, and names it. What each project had set is carried
by the server itself, once, at its first start; only the server's own variables
are yours to change.

| Goes | Where it is said now |
| --- | --- |
| `GATEWAY_EMAIL_BRAND_PRODUCT_NAME` | `name` in `GATEWAY_PROJECT_LOOK` |
| `GATEWAY_EMAIL_BRAND_FROM` | `sender_address` in `GATEWAY_PROJECT_LOOK` |
| `GATEWAY_EMAIL_BRAND_FROM_NAME` | `sender_name` in `GATEWAY_PROJECT_LOOK` |
| `GATEWAY_EMAIL_BRAND_LOGO_URL` | `logo_url` and `logo_hosts` in `GATEWAY_PROJECT_LOOK` |
| `GATEWAY_EMAIL_BRAND_PRIMARY_COLOR` | `color` in `GATEWAY_PROJECT_LOOK` |
| `GATEWAY_EMAIL_BRAND_SUPPORT_EMAIL` | `support` in `GATEWAY_PROJECT_LOOK` |
| `GATEWAY_EMAIL_LINK_BASE_URL` | `link_base` in `GATEWAY_PROJECT_LOOK` |
| `GATEWAY_APP_BASE_URL` | `link_base` in `GATEWAY_PROJECT_LOOK` |
| `GATEWAY_TOTP_ISSUER` | `authenticator_name` in `GATEWAY_PROJECT_LOOK` |
| `GATEWAY_TENANT_INVITATION_PAGE_URL` | nowhere: the page is under `link_base` |
| `GATEWAY_TENANT_MEMBERS_PAGE_URL` | nowhere: the page is under `link_base` |
| `GATEWAY_EMAIL_LIST_UNSUBSCRIBE` | nowhere: a message says itself whether it can be stopped |
| `GATEWAY_BRANDING_OWNERS_MAY_CHOOSE_HOST_DEFAULT` | `GATEWAY_LOOK_OWNERS_MAY_CHOOSE_HOST_DEFAULT`, which is `false` at first |
| `GATEWAY_LINKS_OWNERS_MAY_CHOOSE_HOST_DEFAULT` | `GATEWAY_LOOK_OWNERS_MAY_CHOOSE_HOST_DEFAULT` |
| `GATEWAY_SELF_SERVICE_TENANTS_ENABLED` | `companies` in `GATEWAY_PROJECT_WAYS`: `people` where it was `true`, else `staff` |
| `GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS` | `times.tenant_account_token_seconds` in `GATEWAY_PROJECT_WAYS` |
| `GATEWAY_ACCOUNT_MERGE_ENABLED` | `merge_accounts` in `GATEWAY_PROJECT_WAYS` |
| `GATEWAY_ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS` | `times.recent_seconds` in `GATEWAY_PROJECT_WAYS` |
| `GATEWAY_PASSWORDLESS_CODE_TTL_SECONDS` | `times.proof_seconds` in `GATEWAY_PROJECT_WAYS` |
| `GATEWAY_PASSWORDLESS_MAGIC_LINK_TTL_SECONDS` | `times.proof_seconds` in `GATEWAY_PROJECT_WAYS` |
| `GATEWAY_PHONE_CODE_TTL_SECONDS` | `times.proof_seconds` in `GATEWAY_PROJECT_WAYS` |
| `GATEWAY_EMAIL_TOKEN_EXPIRY_SECONDS` | `times.proof_seconds` in `GATEWAY_PROJECT_WAYS` |
| `GATEWAY_LOGIN_CHALLENGE_EXPIRY_SECONDS` | `times.proof_seconds` in `GATEWAY_PROJECT_WAYS` |
| `GATEWAY_PASSKEY_CHALLENGE_EXPIRY_SECONDS` | `times.proof_seconds` in `GATEWAY_PROJECT_WAYS` |
| `GATEWAY_REPO_DRIVER` | nowhere: `GATEWAY_POSTGRES_DSN` names the one database |
| `GATEWAY_SQLITE_PATH` | nowhere: `GATEWAY_POSTGRES_DSN` names the one database |
| `GATEWAY_SQLITE_MAX_CONNS` | nowhere: `GATEWAY_POSTGRES_MAX_CONNS` is the limit of the one database |

Each of the two is one JSON object, for example:

```sh
GATEWAY_PROJECT_WAYS='{"companies":"people","merge_accounts":true}'
GATEWAY_PROJECT_LOOK='{"name":"Acme","sender_address":"hello@acme.example","link_base":"https://acme.example"}'
```

`GATEWAY_PROJECT_WAYS` is what a **new** project starts with. A project that is
there takes from it only what it could not say for itself until now, such as
`merge_accounts` and `times.recent_seconds`. The rest stays as the project had
it: the ways it offers, two steps, who makes a tenant, and how many addresses
an account may have.

`GATEWAY_SELF_SERVICE_TENANTS_ENABLED` spoke for the default project alone. So
that project, and no other that is there, takes `companies` from
`GATEWAY_PROJECT_WAYS` at the first start, unless its own
`tenants.self_service` lets people make tenants already. New projects begin
with the same word. If they should begin with another, change the variable once
the first server has started.

`GATEWAY_PROJECT_LOOK` is shown only by a project whose `look.source` is
`host_default`.

**A provider of `GATEWAY_OAUTH_*` on a private network** has to be in
`GATEWAY_OUTBOUND_ALLOW_CIDRS` now, or nobody signs in with it. The server calls
its own providers by the rules for those of a project: at a public address or
one of that list, with no redirect followed and without the machine's proxy
settings. The older releases know the variable too, so it can be set before the
upgrade.

Nine more say nothing any more. A server that still has one of them starts, and
warns of each by its name. Take them out:

| Says nothing | What holds now |
| --- | --- |
| `GATEWAY_AUDIT_RETENTION_DAYS` | each project has `ways.times.audit_kept_days` |
| `GATEWAY_WEBHOOKS_MAX_ATTEMPTS` | an event is tried until it is taken |
| `GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS` | `ways.times.recent_seconds` of the project the staff sign in to |
| `GATEWAY_COOKIE_DOMAIN`, `GATEWAY_COOKIE_SAMESITE`, `GATEWAY_COOKIE_SECURE` | every cookie is `Secure` and for its own host only |
| `GATEWAY_SWEEPER_BATCH_SIZE`, `GATEWAY_SWEEPER_GRACE_SECONDS`, `GATEWAY_SWEEPER_INTERVAL_SECONDS` | the server times its own clean-ups |

The project setting `console.reauthentication_max_age_seconds` is gone as well:
`ways.times.recent_seconds` of the project the console's people sign in to.

**Delegated access is now programs.** Each of these stops the start. Take them
out, and say the same where it is said now (the older names
`GATEWAY_AGENT_OAUTH_…` stand for the same):

| `GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_…` | What says it now |
| --- | --- |
| `…_ENABLED` | the project setting `ways.programs.on` |
| `…_ACCESS_SECONDS` | the project setting `ways.programs.token_seconds` |
| `…_CONSENT_SECONDS` | the project setting `ways.programs.longest_days` |
| `…_REFRESH_IDLE_SECONDS` | the project setting `ways.programs.unused_days` |
| `…_PROTOCOL_PER_IP` | `GATEWAY_OIDC_PROVIDER_TOKEN_PER_IP`, `GATEWAY_OIDC_PROVIDER_PER_IP` and `GATEWAY_RATE_LIMIT_SIGNUP_PER_IP` |
| `…_INTROSPECTION_PER_IP` | nothing: the server holds how often a service may ask |
| `…_RESOURCE_CREDENTIALS_JSON` | the call `RegisterProjectResourceServer`; a deployment whose services were never imported starts the release that imports them first |

The setting `non_human_identities.delegation_reauth_max_age_seconds` is gone.
A service registered before takes no program until its owner says what a
program can do there. See
[programs](https://elloloop.github.io/identity/docs/auth/programs).

**A listener of `GATEWAY_WEBHOOK_SUBSCRIPTIONS` must be `https://`.** The
first start takes each into its project's own list, and one that is not stops
it.

**Tokens for a tenant are on** where `GATEWAY_TENANT_SELECTION_ENABLED` is not
set: `RefreshToken` and a sign-in may put a tenant of the person's in the
`tenant` claim. A service that checks the claim has to take it. Set `false` to
keep them off; no sign-in and no refresh then gives one.

**3. Make yourself a platform admin.** The server's admin secret now opens
`CreateFirstPlatformAdmin` and nothing else. Whatever calls the operator's
calls with `X-Admin-Secret` has to change before the upgrade: a person signs in
to the staff project, and a program has a credential of its own. See
[platform admins](https://elloloop.github.io/identity/docs/operations/platform-admins#programs).

**4. Build the indexes of the large tables by hand,** where a table has more
than a few million rows. The migration builds them as well, and writes to the
table wait for it meanwhile. With the columns and the indexes there, it does
nothing in their place. None of these may run inside a transaction:

```sql
ALTER TABLE tenant_memberships ADD COLUMN IF NOT EXISTS identifier_id TEXT NOT NULL DEFAULT '';
ALTER TABLE tenant_memberships ADD COLUMN IF NOT EXISTS ends_at_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '';
CREATE INDEX CONCURRENTLY IF NOT EXISTS refresh_tokens_project_sid_idx ON refresh_tokens (project_id, sid);
CREATE INDEX CONCURRENTLY IF NOT EXISTS refresh_tokens_project_expires_idx ON refresh_tokens (project_id, expires_at_ms);
CREATE INDEX CONCURRENTLY IF NOT EXISTS sessions_project_live_idx ON sessions (project_id, created_at_ms) WHERE revoked_at_ms = 0;
CREATE INDEX CONCURRENTLY IF NOT EXISTS sessions_project_ended_idx ON sessions (project_id, revoked_at_ms) WHERE revoked_at_ms > 0;
CREATE INDEX CONCURRENTLY IF NOT EXISTS tenant_memberships_by_identifier ON tenant_memberships (project_id, identifier_id) WHERE identifier_id <> '';
CREATE INDEX CONCURRENTLY IF NOT EXISTS tenant_memberships_ending ON tenant_memberships (project_id, ends_at_ms) WHERE ends_at_ms > 0 AND status = 'active';
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_by_tenant ON audit_events (project_id, tenant_id, occurred_at_ms DESC) WHERE tenant_id <> '';
```

An index whose building was broken off stays there and is not valid. This must
answer nothing before you go on; drop what it names and build it again:

```sql
SELECT indexrelid::regclass FROM pg_index WHERE NOT indisvalid;
```

**5. Try it on a copy.** Take a copy of the database, put it back somewhere
else, and run the whole upgrade there. You see how long it takes, what the check
and the migration say, and that your copies can be put back. The copy of the day
itself is taken later, just before the switch.

### Upgrading

1. Stop the older servers. Once the migration is done the database refuses the
   names and rules an older server still writes.
2. Copy the database now, with nothing writing to it. **This copy is the only
   way back.** Keep it, and the older release beside it, until you are sure.
3. Run `identity migrate` of the new release.
4. Start the new servers. The first one carries the settings of every project,
   all or none, before it listens. Where one does not fit it stops and names
   the project and the setting, which `identity migrate check` had named. If
   somebody changes a project's settings in that moment it stops as well, and
   carries them when it is started again.

`0099_add_identifiers_doors_and_apps` only adds, and takes back the older
invitations of `account_invited_twice`. It holds `sessions`,
`tenant_memberships`, `users`, `domains`, `tenant_invitations` and
`audit_events` against every other statement until it ends.
`0100_copy_names_and_rules` fills the new tables. Meanwhile people are read and
not written: whoever writes to an account, a session, a tenant or a project
waits. It takes one pass over each table: 28 seconds for a project of 100,000
accounts and a little over four minutes for one of a million, on a machine that
did much else at the time. That is about one and a half times what writing the
same rows took there. What it takes on your machine you know from the copy.
`0101_add_programs` adds the tables for programs that act for a person,
and what a tenant's own groups need. It copies each client of
`CreateOAuthClient` to the list of apps, and says how many in a notice. It holds
`groups`, `project_resource_servers`, `apps`, `tenant_rules` and both tables of
clients, each for a moment.
`0102_add_shared_mail_and_group_rules` adds what a tenant needs whose mailboxes
open with this login, a rule for one of its groups, and a child's second
guardian. It reads `identifiers` once, a few million rows in about a second,
and holds it, `domains`, `tenant_rules`, `tenant_memberships`,
`tenant_member_removals` and `project_credentials` until it ends.

Each waits at most 10 seconds for a lock. A statement that holds one longer,
such as a backup or a report that is still running, ends the migration. So does
a finding that was not put right. Nothing is left of the file then, and the
version stays marked as failed. End what held the lock, say which version the
database is at, and go on:

```sh
identity migrate force 99
identity migrate
```

That is for `0100_copy_names_and_rules`. When it was the file before, whose
work is only the columns and the indexes, it is `identity migrate force 98`.
When it was `0101_add_programs` it is `identity migrate force 100`, and when it
was `0102_add_shared_mail_and_group_rules`, `identity migrate force 101`. The
error says which.

### After

- **Whoever lost a name is told,** once, after the first start: by a mail to
  the address the account has left, by an entry `identity_unlinked` in the
  audit list and by the event `user.updated`. Accounts of a suspended project
  are not told.
- **A tenant's own sign-in is a draft.** Its client secret was readable in the
  older table, so it was not carried. The tenant's owner types it, tries it and
  turns it on. Until then the tenant takes the other ways of its rule. See
  [sign-in connections](https://elloloop.github.io/identity/docs/tenants/sign-in-connections).
- **Some members prove their address once more.** An address that was proved
  before its tenant verified the domain says nothing of who has it now. They
  are asked at their next entry, and not again. The code from the mail is not
  enough there: they give their password, a passkey or an account at a provider
  as well. A password counts as the tenant's, and not as theirs, where no
  address of the account was proved before the tenant verified its domain.
- **An address nobody proved** stays with the account a tenant, an admin or a
  directory made for its holder: whoever proves it signs in to that account.
  One that somebody typed at their own sign-up goes to whoever proves it, and
  the account that had it keeps its password and everything else. Until now
  both signed in to the account that was there.
- **An account that a project's directory switched off** is `suspended` now,
  and the directory can bring it back. One that staff, a tenant or a guardian
  switched off as well stays `deactivated`, and so does one of which no record
  says who did it. The migration says in a notice how many there are of each.
  An account that is `deactivated` when the migration runs gets no address,
  phone number or username in the new tables: if you bring it back with
  `ReactivateUser`, give it its address again with `UpdateUser`.
- **Every app is open to everybody of its project,** by a line of its own, as
  it was until now. The app's owner replaces the line with the groups or people
  who may open it. An app registered from now on opens for nobody until its
  owner writes one. See
  [who opens an app](https://elloloop.github.io/identity/docs/auth/single-sign-on#who-opens-it).
- **A client that acts for people is an app of its own.** Each client of
  `CreateOAuthClient` is in the list of apps with its name, its addresses, and
  the services and scopes it may ask for. It signs nobody in, as before. One
  registered without a scope, or without the grant `authorization_code`, may ask
  for nothing until its owner gives it a service. Where an app had the same id
  already, the client is not copied: register it again under another.
- **Sessions go on.** Each has one proof of an earlier way, which is one step
  and is not recent. A rule or an app that asks for more asks for it once.
- **The new calls share the limits of the older ones,** by network.
  `StartProof` counts with `RequestEmailLoginCode` and `RequestEmailChange`
  against `GATEWAY_RATE_LIMIT_LOGIN_PER_IP`, which starts as 30 a minute, and
  `FinishProof` with `PasswordLogin` against as many again. Raise it where many
  people sign in from behind one address. The codes that go out count apart from
  that, whichever call sends them, against
  `GATEWAY_RATE_LIMIT_PASSWORDLESS_PER_IP`, which starts as 5 a minute. And
  `ConfirmPasswordReset` with `RequestPasswordReset` against
  `GATEWAY_RATE_LIMIT_RESET_PER_IP`. `RequestAdminHelp` always has its limit,
  and not only where accounts are managed.
- **A code to a phone signs in** wherever a project has phones on. Until now it
  was only a second step. A project that does not want it takes `phone_code`
  out of `ways.allowed`.
- **A ticket for a child's passkey** that was given out before the upgrade serves
  no more. It was good for 15 minutes. `ResetManagedChildPasskeys` gives a new one.
- **Every change in the console asks for a passkey, or for two steps, of the
  last minutes:** `ways.times.recent_seconds` of the project the console's
  people sign in to. Its page asks for them itself: whoever has only a password
  adds an authenticator app there at their first change, and nobody signs in
  again. A page of your own answers `MoreProofNeededDetails` with `StartProof`
  and `FinishProof`, or `BeginTotpSetup` where a step names no way, and sends the
  call again. A change of the staff to a tenant asks for a `reason`.
- A new secret of an OAuth client stops the older one at once.
- **The pages of a sign-in at a provider are always served:** `/oauth/start/{provider}`,
  its callback and `/auth/code`. A `return_to` that nothing admits is refused, so
  with no address allowed they lead nowhere. The lines `oauth_hosted_flow_enabled`
  and `oauth_hosted_flow_disabled` are no longer written. An entry of
  `GATEWAY_OAUTH_ALLOWED_RETURN_URLS` that admits nothing is named at the start
  as before, by `oauth_allowed_return_url_ignored`.
- In the logs, `passkey_relying_party_unavailable` is `passkeys_unavailable`.
  The lines and the span of a mail that is sent have its id and kind and no
  subject, as a code may be in it. `identity_older_calls_total` counts the older calls by
  name and project: when it stays at 0 you do not need them any more.
- **A tenant sees in its own audit list that somebody asked it for help:**
  `managed_account_help_requested`, with nothing of whoever asked but the reason
  they typed. Its `outcome` is `told` where it was `notify`.
  `identity_help_requests_total` counts each request once by its `outcome`, and
  takes the place of `identity_managed_help_limited_total`.
- **Staff give no place in a tenant to themselves.** `AdminAddTenantAdmin`,
  `AdminAddTenantMember` and `AdminRecoverTenantOwnership` refuse an account that
  signs in with an address or a number the caller proved at the console:
  `PERMISSION_DENIED`, `caller_names_themself`. Somebody else on the staff does it.
- **Whoever deletes their account is told at once,** at every address, and until
  when they can still change their mind (the mail `account_closing`). When the
  account is gone, `account_closed` follows. A project can write both in its own
  words.

### For an app

Everything an app of v6 does goes on, but for this:

- **A fault that passes is `UNAVAILABLE`.** Where the database is away for a
  moment, a call answers `UNAVAILABLE` and may be sent again. It was `INTERNAL`.
- **An OAuth client of a tenant gets nobody before they are known.** A wrong
  request, one with `prompt=none` that is not in a frame, and a sign-out of
  somebody who is not signed in to it end on a page of the service
  (`app_request_invalid`), and no longer at the client's address. A client of
  the project itself is answered as before.
- **The last platform admin stays.** `DeactivateUser`, `DeleteUser` and
  `DeleteMyAccount` refuse the last person who has the role:
  `FAILED_PRECONDITION`, `platform_admin_last`.
- **Six calls are gone.** `RequestMagicLink` and `RedeemMagicLink`: the mail of
  a code has a link as well, so `StartProof` and `FinishProof` do both.
  `UpsertLoginPolicy`, `GetLoginPolicy` and `DeleteLoginPolicy`: `SetTenantRule`
  and `GetTenantRule`, and `SetSignInConnection` for the tenant's own sign-in.
  `MergeUsers`: nobody but the person joins two accounts, with `MergeAccounts`,
  in a project that has `ways.merge_accounts` on.
- **Eight calls of delegated access are gone.**
  `GetNonHumanIdentityAuthorization`, `DecideNonHumanIdentityAuthorization`,
  `ListNonHumanIdentityDelegations`, `RevokeNonHumanIdentityDelegation`,
  `CreateOAuthClient`, `GetOAuthClient`, `UpdateOAuthClient` and
  `ListOAuthClients`. A client is an app, and a person sees and ends what
  programs do for them with the calls of
  [programs](https://elloloop.github.io/identity/docs/auth/programs). No older
  code, access token or refresh token of a client is good any more: each person
  is asked once more, at the addresses the client already had.
- **The only owner of a tenant stays as well.** `DeleteMyAccount` refuses them
  until somebody else is an owner: `FAILED_PRECONDITION`, `member_last_owner`. An
  owner whose own account waits to be deleted does not count as another.
- **A child changes no address.** `RequestEmailChange` is `PERMISSION_DENIED`
  with `caller_is_child`, as their guardian decides on it.
- **24 calls are older ones.** They stay for now and go in a later release:
  `PasswordLogin`, `VerifyTotp`, `BeginPasskeyLogin`, `CompletePasskeyLogin`,
  `BeginOAuthLogin`, `OAuthLogin`, `RedeemOAuthCode`, `NativeOAuthLogin`,
  `RequestEmailLoginCode`, `VerifyEmailLoginCode`, `SendEmailVerification`,
  `VerifyEmail`, `RequestEmailChange`, `ConfirmEmailChange`,
  `RequestPhoneVerification`, `VerifyPhoneCode`, `RemovePhone`,
  `RequestRecoveryEmail`, `VerifyRecoveryEmail`, `ListRecoveryEmails`,
  `RemoveRecoveryEmail`, `LinkIdentity`, `ListLinkedIdentities` and
  `UnlinkIdentity`. [The older calls](https://elloloop.github.io/identity/docs/auth/signing-in#older-calls)
  has what takes the place of each.
- **`email`, `phone_number` and `username` of a `User` are for showing.** None
  of them finds an account, and each may be empty. `ListIdentifiers` has the
  account's names. Keep the account's `id`, never an address.
- **A call may ask for more first.** It answers `FAILED_PRECONDITION` with
  `MoreProofNeededDetails`, which has the steps that are missing: prove one with
  `StartProof` and `FinishProof` and send the call again as it was.
  `RefreshToken` for a tenant answers with `TenantSelectionRefusedDetails`,
  whose `MORE_PROOF_NEEDED` has the same steps.
- **A second step the older calls have no field for** is
  `FAILED_PRECONDITION` with a sentence that can be shown. Only `PasswordLogin`
  and `VerifyEmailLoginCode` answer `totp_required`.
- **What the older calls no longer do.** `BeginPasskeyLogin` does not list the
  passkeys of an address. Only the link of the newest mail serves.
  `VerifyEmail` and `ConfirmEmailChange` need the account signed in that asked.
  That an address is taken is said at the end, to whoever proved it. A changed
  address ends only the sessions it had opened. `tenant` and `code_verifier` of
  `BeginOAuthLogin` say nothing. `LinkIdentity` takes only what the same session
  began with `BeginOAuthLogin`, so send the access token with both calls. A
  number does not go to another account after a time.
- **A guardian can ask the other parent in,** with `InviteGuardian`. The mail
  opens your page `/guardian-invitation` under `look.link_base`, which calls
  `GetGuardianInvitation` and `AcceptGuardianInvitation`. `RemoveGuardian` ends
  somebody's care of a child, and `ResetManagedChildPasskeys` is for a lost
  tablet. With a passkey these acts are `guardian.invite_guardian`,
  `guardian.accept_invitation`, `guardian.remove_guardian` and
  `guardian.reset_child_passkeys`. The audit list has two new types,
  `guardian_changed` and `guardian_child_passkeys_reset`. See
  [two parents](https://elloloop.github.io/identity/docs/users/managed-minors#two-guardians).
- **A guardian who was put out comes back only by an invitation.** Their
  `GrantParentalConsent` is `PERMISSION_DENIED` with `guardian_was_removed`:
  tell them to ask the other parent.
- **A child is not left with nobody in charge.** When a guardian's account is
  deleted, a child whom no other guardian looks after waits for a consent
  again, as after `RevokeParentalConsent`.
- **The other parent is told** when a guardian sets a child's password or
  username, takes its passkeys away, or switches off, switches on or deletes
  the account. The new mail is `child_changed`.
- **An access token says what it opens,** in `opens`: `account` or `tenants`.
  One without it is refused as run out, so the app renews it.
- **A tenant's own SAML app has addresses of its own.** Give it
  `/saml/metadata/<client_id>`: that is also the issuer it is answered by, and
  it names `/saml/sso/<client_id>` and `/saml/slo/<client_id>`. It is signed
  with a certificate of the tenant's own, which
  `AdminRotateProjectSAMLKey` renews when it is given the `tenant_id`. The
  project's own apps keep the plain three addresses and the project's key.
- **Over a limit a Connect client sees `resource_exhausted`,** no longer
  `unavailable`.
- **A native gRPC call without a project key is of the server's own project,**
  as over HTTP.
- **A call that names no project is held to everything the settings of the
  server's own project say.** Only who may enter comes from the environment.
- **An app is told the role only under the scope `roles`,** and an app of the
  project itself is told only the role of the project's admins.
- **A sign-in by a provider that does not call the address verified makes an
  account without it.** The app asks for one (`needs_address`).

### Rolling back

Only by putting back the copy taken just before the switch, with the older
servers. What was written since is lost: accounts, passwords, places. So decide
in the first hour.

`0100_copy_names_and_rules` has a down migration. It empties the new tables, and
is for tests and for a database nobody has signed in to since. The one of
`0101_add_programs` deletes every tenant's groups, every program's access and
the apps that were copied from clients.

### Go API

- `identityserver.Config` loses `RepoDriver`, `SQLitePath` and
  `SQLiteMaxConns`: `PostgresDSN` names the one database.
- `identityserver.Options` loses `Repo` and `DB`. The server opens Postgres
  itself, by `Config.PostgresDSN`, and `DatabasePool` changes the settings of
  its pool. A repository of your own cannot be passed any more: what keeps two
  requests from taking one name is the database.
- It loses `GRPCTrustAuthTime`, `GRPCTrustAMR` and `GRPCTrustSessionID`. The
  native gRPC server verifies the bearer token in `authorization` itself and
  reads no `x-authenticated-…` metadata, whoever set it. Take your own
  interceptor out, and pass the token on.
- It loses `SynchronousEmailSend`. A call writes its mail in the transaction of
  its change and never waits for it to be sent: a test calls `Server.Work`,
  with `ByHand` set.
- It gains `Outside` (private networks, certificates, names and providers the
  server may reach), `Clock` and `ByHand`, with `Server.Work`.
- `Server.RepairStoredEmails` and its three types are gone.
  `identityserver.CheckMove` is `identity migrate check`.
- A `Signer` of your own signs that a session ended, and the tokens of
  programs, as well. It has
  `SignLogoutToken(ctx context.Context, claims map[string]any) (string, error)`
  and `SignProgramToken` of the same shape, or the server does not start.

What changed in the packages that a program outside this repository may use:

- **`pkg/email`.** `ErrNoMailbox` is a mailbox that is not there. It is wrapped
  beside `ErrTransport`, and trying again does not help. `Chain.Send` does not
  ask the next provider after it, and counts under `attempts` those it asked.
  The transport of `NewSMTP` gives no error once the relay has taken the
  message, also when the connection ends badly after that. `Message` has `ID`,
  `Kind` and `Language`, which go into headers, and `Message.Validate` checks
  them; its errors no longer repeat an address. A name in From or Reply-To
  leaves quoted or encoded, and so does a subject that is not ASCII. Both bodies
  leave as `quoted-printable`, so whatever reads a raw mail, such as a test, has
  to decode them. No log line
  has the subject any more, neither `Chain`'s nor that of `NewLogOnly`. The
  package sends mail and writes none: `Render` with its `Template…` names and
  files, `ValidateListUnsubscribe`, `MaxListUnsubscribeLen`,
  `Message.ListUnsubscribe` and `NewMessage` are gone, and so is
  `ContextWithLogFields`, as the lines about a mail name its `ID` and `Kind`.
- **`pkg/oauth`.** `ExchangeParams.AllowUnverifiedEmail` and
  `NativeVerifyParams.AllowUnverifiedEmail` return an account whose address the
  provider does not vouch for, or that has none. Then `Identity.EmailVerified`
  is false and `Identity.Email` may be empty. Whoever does not set them gets the
  error they had. `Identity.OrganisationDomain` is new.
  `NativeVerifyParams.NonceSHA256` is a nonce to be found in the token as it is,
  for every provider. `ErrUnreachable`, `ErrClientRefused` and `ErrExpired` say
  why, beside `ErrCodeExchangeFailed` and `ErrIdentityVerification`, and no
  error holds what the provider wrote or an address. `NewX` signs in with X.
  `NewIssuers` speaks with any OpenID Connect provider by its issuer: `Page`,
  `Redeem` and `Reach`. `Endpoints` and `AppleConfig.AuthorizationURL` set other
  addresses of a provider. The server keeps what a sign-in began with, so
  `IssueStateToken`, `VerifyStateToken` and `StateClaims` are gone, with
  `IssueHostedStateToken`, `VerifyHostedStateToken` and `HostedStateClaims`.
- **`pkg/jwt`.** `Claims` has `Opens`, `TenantRole`, `TenantDuties`,
  `BreakGlass`, `Child` and `Carried`, with `Claims.Subject` and
  `Claims.ServesOwn`. `VerifyAccessToken` refuses a token in which one of them
  has the wrong form, and an `opens` that is neither `account` nor `tenants`.
  `VerifyRequestToken` takes a token to pick a tenant as well. Every check of a
  token reads the clock of its `KeyProvider` where that has a `Now`, as the
  signers of `pkg/jwt/file`, `pkg/jwt/kmsaws` and `pkg/jwt/jwttest` do.
  `LogoutTokenSigner` signs that a session ended. `jwttest.NewSigner` takes
  `Options`. What an ID token says is the server's own: `IDTokenClaims` and the
  `OIDC…Claims` in it are gone.
- **`pkg/totp`.** `StepOf` says which 30 seconds a code was for, so that a
  caller can refuse one that was used, and `StepStart` when they began.
  `VerifyCode` and `VerifyRecoveryCode` are gone: ask `StepOf`, and compare what
  is kept with `HashRecoveryCode`.
- **`pkg/passkeys`.** `WebAuthnService.Assert` checks an answer against a passkey
  as it was `Kept`, and returns as `Asserted` what is to be kept for the next
  one, the backup state among it. A counter that did not move on is `ErrCopied`.
  `CompleteAuthentication` and its two sisters are gone.
- **`pkg/passwords`.** `ValidateStrength` is gone. `ValidateStrengthWithPolicy`
  with an empty `StrengthPolicy` says the same.
- **`pkg/agegate`** has one judge, `NewThreshold`. `Determiner`,
  `NoopDeterminer` and `NewNoop` are gone, and so are the methods `Name` and
  `Enabled`.
- **`pkg/samlidp`** holds the keys a project signs with: `KeyPair` with its
  `Check`, `GenerateKeyPair`, `CertificateFingerprint`, `CertificateNotAfter`
  and `MetadataPath`. Reading the requests of service providers and answering
  them is the server's own, so everything else of the package is gone.
- **`pkg/scim`.** An attribute that is not modelled is left out and not refused.
  A body that does not say `active` is of somebody who is in; `User.ActiveSaid`
  and `User.EmailSaid` tell what the body said itself, and `ListFilter.Filtered`
  that there was a filter. A store may answer `ErrTooMany`, which is 429 with
  `Retry-After`. A body too long is 413.
- **`pkg/events`** is what a subscriber receives and the signed delivery of it,
  and has `EventTypes`. The outbox is the server's own: `Publisher`, `Discard`,
  `OutboxPublisher`, `OutboxStore`, `MemoryOutbox`, `Worker`, `RetryPolicy`,
  `Subscriptions`, `DeliveryStatus`, `FailureHook`, `IDFunc` and
  `ErrDeliveryExists` are gone, and `Delivery` keeps `EventID`, `ProjectID`,
  `SubscriptionID` and `Payload`.
- **`pkg/audit`** has `EventTypes` and `EventType.Valid`, and
  **`pkg/netguard`** has `Policy.Allowing` and `Dialer.HTTPClientTrusting`.

## Next — `TransferTenantOwnership` works in every project again (postgres; no migration; no configuration)

Since v6.0.0, on postgres with a role bound by row-level security (which
[postgres-rls.md](postgres-rls.md) requires), `TransferTenantOwnership`
answered `NOT_FOUND` ("the new owner is not an active member of the tenant")
for every tenant outside the server's default project, whoever the new owner
was: it read their account bound to the default project. It now reads it in
the tenant's own project. A refused transfer changed nothing, so there is
nothing to repair: the owner makes the transfer again.

## Next — v7.0.0: opt-in OpenTelemetry observability (`OTEL_*`), `stdout` JSON logs, OTLP metrics & linked traces (no migration; removes `GATEWAY_OTEL_ENABLED` and sibling legacy OTel settings; adds `GATEWAY_TRACE_TRUSTED_CALLERS` / `GATEWAY_TRACE_TRUST_ALL_CALLERS`; additive telemetry & OTLP export off by default)

OpenTelemetry tracing, metrics, and logs are now configured with the standard
`OTEL_*` environment variables (opt-in and **off by default** when no OTLP
endpoint is configured):

- **Removed legacy OTel settings (migrate before upgrading):**
  - `GATEWAY_OTEL_ENABLED` -> `OTEL_EXPORTER_OTLP_ENDPOINT` (any configured URL must begin with `http://` or `https://` and omit query/fragment/userinfo)
  - `GATEWAY_OTEL_EXPORTER_ENDPOINT` -> `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`
  - `GATEWAY_OTEL_EXPORTER_PROTOCOL` -> `OTEL_EXPORTER_OTLP_PROTOCOL` or `OTEL_EXPORTER_OTLP_TRACES_PROTOCOL` (`http/protobuf` or `grpc`)
  - `GATEWAY_OTEL_SAMPLE_RATIO` -> `OTEL_TRACES_SAMPLER` and `OTEL_TRACES_SAMPLER_ARG`
  - `GATEWAY_OTEL_DEPLOYMENT_ENV`, `GATEWAY_OTEL_SERVICE_VERSION` -> `OTEL_RESOURCE_ATTRIBUTES`
  - `GATEWAY_OTEL_LOGS_ENABLED`, `GATEWAY_OTEL_LOGS_ENDPOINT` -> `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`
- **Trusted trace-joining boundary (`GATEWAY_TRACE_TRUSTED_CALLERS`, `GATEWAY_TRACE_TRUST_ALL_CALLERS`):**
  - Defaults to empty allowlist and `false`: incoming `traceparent` headers from untrusted callers start a new root trace linked to the caller's span via `trace.Link` and `caller_trace_id`. Verified callers named in `GATEWAY_TRACE_TRUSTED_CALLERS` (or all callers when `GATEWAY_TRACE_TRUST_ALL_CALLERS=true`) join the caller's trace directly.
- **Structured JSON logs on `stdout` + OTLP log export:**
  - All server logs write JSON to `stdout` (instead of `stderr`). Requests emit a single `request` line carrying `method`, `result_code`, `duration_ms`, `trace_id`, `request_id`, `calling_service`, and `verified_caller_ids`, plus a single `refusal` (fixed `reason_code`) or `request_error` (`cause`) line when applicable. Exporter errors are throttled (`otel_export_failed`, at most once per minute), and providers flush up to 5 seconds on shutdown.
- **Prometheus `/metrics` and OTLP metric push:**
  - The `/metrics` endpoint stays unchanged and, when OTLP metrics export is enabled, the same metric families are pushed under identical names (`identity_rpc_requests_total`, `identity_rpc_duration_seconds`, `identity_session_lookup_duration_seconds`, `identity_token_tenant_lookup_duration_seconds`, `identity_sweeper_runs_total`, `identity_sweeper_errors_total`, `identity_email_send_dropped_total`, `identity_managed_help_limited_total`) with no user, tenant, or free-text labels.

## Next — v6.3.0: the request line carries the caller's trace id, request id and User-Agent product (no migration; no configuration; additive log fields)

The `request` line identity writes for every HTTP request carried a
`trace_id` only when a span was already on the request's context, which the
stock server never has: the RPC's span starts inside the logging middleware.
Calls could not be matched to the caller's own logs. The line now adds, each
left out when the caller sent nothing usable:

- `trace_id`: the trace of the caller's W3C `traceparent` header, whether or
  not tracing is on.
- `request_id`: the caller's `X-Request-ID`, when it is at most 128 letters,
  digits and `- . _ : /`.
- `user_agent_product`: the first product token of the `User-Agent` (for
  example `connect-go/1.19.1`), at most 64 of the same characters; never a
  browser's full string.

A value outside those limits is dropped, not shortened. A log query or
dashboard that parses the line sees three new optional fields and nothing
else changes.

## Next — v6.2.0: adding a scope to an OAuth client no longer revokes its delegated grants (migration `0098_add_oauth_client_consent_revision`, schema 98; SQLite `0049`; additive; additive field `consent_revision` on `OAuthClient`; **behaviour change for `UpdateOAuthClient`**; `service.OAuthClient` gains `ConsentRevision` and drivers of `service.Repository` must store it (Go API))

Every `UpdateOAuthClient` used to revoke every delegated grant of the
client, so an administrator adding an optional scope to a registered
resource signed out every non-human identity using the client. An OAuth
client now has two revisions:

- `revision` advances on every update, as before, and is still the
  `expected_revision` an update names.
- `consent_revision` is the one delegated grants are bound to. It advances,
  and revokes every grant of the client, on every update **except** one that
  only adds scopes to `resources[].scopes` of resources already registered,
  in the same order, and changes nothing else.

Removing or renaming a scope, an update that adds one scope and removes
another, and any change to the name, redirects, resources, products, grant
types or `disabled` still advance `consent_revision` and revoke, as does an
update the server cannot show to be purely additive. An update that changes
nothing keeps it.

A grant keeps exactly the scopes it was approved for. Its tokens, issued or
refreshed after a scope is added, never carry the new scope, and a refresh
that asks for it is refused with `invalid_grant`. The new scope reaches an
identity only when the client starts a new authorization request for it and
the owner approves it on the consent page, as for any other request. A
request still pending when the scope is added is shown for consent as it was
asked.

### Upgrading

The migration sets every client's `consent_revision` to its `revision`, the
revision its grants were approved under, so the upgrade revokes no grant.
It moves the `non_human_identity_delegation_client_update` trigger from
`revision` to `consent_revision`, and holds an `ACCESS EXCLUSIVE` lock on
`oauth_clients`, one row per registered client, for the migration's short
transaction (PostgreSQL `lock_timeout` 10s; on a timeout, `identity migrate
force 97` and migrate again).

A custom `service.Repository` stores `ConsentRevision` beside `Revision`,
creates a client with both at 1, and applies an update as
`(*service.OAuthClient).Updated` computes it, revoking the client's grants
when `ConsentRevision` changes; the conformance suite checks it.

### Rolling back

The down migration drops `consent_revision` and moves the trigger back to
`revision`. A grant approved while the client's two revisions differed is
bound to a revision the earlier release no longer finds, so that release
refuses it: the identity's owner approves it again.

## Next — v6.2.0: per-project webhook subscriptions and SCIM tokens (migration `0093_add_project_webhooks_and_scim_tokens`, schema 93; additive; `GATEWAY_WEBHOOK_SUBSCRIPTIONS` and `GATEWAY_SCIM_BEARER_TOKEN` become import sources on postgres; fourteen additive RPCs; seven audit events; **behaviour changes for webhooks on a private address and for SCIM at a project other than the default**)

Webhook subscriptions and the SCIM token now belong to one project each,
under the integration model of [ADR-0027](adr/0027-project-integrations-and-secrets.md).
A project's events go only to its own subscriptions, each signed with that
subscription's own secret, and a project's SCIM token provisions that project
and no other.

### Before you upgrade (postgres)

If `GATEWAY_WEBHOOK_SUBSCRIPTIONS` is set, set `GATEWAY_PROJECT_SECRETS_KEY`
before the first boot of v6.2.0. The import below stores each subscription's
signing secret sealed with it, and refuses the boot without it, naming both
variables; nothing is imported until it is set. The key is also needed to
create a subscription afterwards. The SCIM token needs no key.

### What changes, by driver

**Postgres** (the driver with a control plane):

- A project's subscriptions and SCIM token are stored in the new tables
  `project_webhook_subscriptions` and `project_scim_tokens`, under forced
  row-level security on `app.current_project_id` like the project data
  tables. They are
  managed with the operator RPCs `AdminCreateWebhookSubscription`,
  `AdminListWebhookSubscriptions`, `AdminDeleteWebhookSubscription`,
  `AdminRotateWebhookSubscriptionSecret`, `AdminRotateProjectSCIMToken`,
  `AdminRevokeProjectSCIMToken` and `AdminGetProjectSCIMToken` (the operator;
  a `tenant_operator` key is refused), and the console RPCs
  `CreateProjectWebhookSubscription`, `ListProjectWebhookSubscriptions`,
  `DeleteProjectWebhookSubscription`, `RotateProjectWebhookSubscriptionSecret`,
  `RotateProjectSCIMToken`, `RevokeProjectSCIMToken` and `GetProjectSCIMToken`
  (owners and admins of the project; a change needs a recent sign-in in a
  live session that proved a second factor, as `SetProjectSecret` does).
  The new developer-project setting `console.owner_integrations` (`webhooks`,
  `scim`; unset allows both) decides which of the two owners may change
  from the console; a change it leaves out is refused with
  `FAILED_PRECONDITION` (`owner_action_disabled`). Reading needs neither.
- A subscription's signing secret and a SCIM token are generated by the
  server and returned **once**, by the call that creates or rotates them. The
  signing secret is stored sealed with `GATEWAY_PROJECT_SECRETS_KEY`, which is
  required to create one; the SCIM token is stored only as a SHA-256 digest.
  No read returns either.
- A subscription URL must be `https`, and is checked against the outbound
  address guard when it is registered and again on every connection, so a
  name that later resolves to a private address is refused. A host that
  does not resolve and one the guard blocks get the same `INVALID_ARGUMENT`,
  so the answer does not tell which internal names exist; the cause is in
  the server's log (`webhook_endpoint_refused`). A project has at most 16
  subscriptions.
- `GATEWAY_WEBHOOK_SUBSCRIPTIONS` and `GATEWAY_SCIM_BEARER_TOKEN` /
  `GATEWAY_SCIM_PROJECT_ID` are read **only** by the one-time import below.
  After it, they never serve and are not even parsed, so a stale or malformed
  value cannot stop the server; the server logs
  `webhook_subscriptions_environment_ignored` or
  `scim_token_environment_ignored` at every boot while they are still set.
  Remove them once the import has run.

**SQLite and memory** (one project, the default):

- `GATEWAY_WEBHOOK_SUBSCRIPTIONS` and `GATEWAY_SCIM_BEARER_TOKEN` stay the
  configuration, read once at boot as the default project's. An entry or a
  `GATEWAY_SCIM_PROJECT_ID` that names another project refuses the boot.
  The RPCs above answer `FAILED_PRECONDITION`.
- `GATEWAY_SCIM_ENABLED=true` still needs both `GATEWAY_SCIM_BEARER_TOKEN`
  and `GATEWAY_SCIM_PROJECT_ID`, and the project must be the default.
  On postgres it no longer does: SCIM can be on with no token in the
  environment, and a project without a token refuses every SCIM request.
  The two variables are set together or not at all.

**Every driver:**

- Every webhook delivery connects through the outbound address guard. **A
  subscription on loopback or a private network** (a local receiver, an
  internal service) is now refused at delivery. Set
  `GATEWAY_OUTBOUND_ALLOW_CIDRS` to the narrowest ranges that cover it, for
  example `127.0.0.1/32` for local development.
- A delivery is made only to a subscription of the project the event
  happened in, read afresh at each attempt: a deleted subscription receives
  nothing more, and a retry after a rotation is signed with the new secret.
- A delivery that fails before an answer is logged and stored with the
  endpoint's host and the cause only, never its path or query.
- A project's audit log records a refused SCIM request
  (`scim_auth_failed`) at most once a minute; the next entry counts the
  refusals in between (`refusals_not_recorded`). The `scim_auth_failed` log
  line is still written for each, and now names the project.

### What happens to existing deployments (postgres)

At the first boot of v6.2.0 a one-time step, recorded in `upgrade_steps`,
imports the environment:

- Each `GATEWAY_WEBHOOK_SUBSCRIPTIONS` entry goes to the project named by its
  `project_id`, or to the default project when it names none, which is the
  project it served before. Its secret is kept, so subscribers verify as
  before.
- `GATEWAY_SCIM_BEARER_TOKEN` goes to `GATEWAY_SCIM_PROJECT_ID`, as a digest
  the identity provider's token still matches. Nothing needs rotating.
- An entry that cannot be placed refuses the boot with a message naming it:
  a project that is not active, a missing default project, an `http` URL, or
  one entry more than the 16 subscriptions a project may have. Subscriptions
  without `GATEWAY_PROJECT_SECRETS_KEY` refuse it too (see above). Fix the
  variable and restart; nothing has been imported.
- Each part is one transaction with its record written last: a crash imports
  everything or nothing, and a boot after a success imports nothing again,
  even if the variables have changed since.

**SCIM at a project other than the default.** Before, the bare
`/scim/v2/...` path served `GATEWAY_SCIM_PROJECT_ID` on any host. It now
serves the project the request resolves to (by its domain), like every other
route. An identity provider provisioning a project other than the default
must use that project's own domain, or
`https://<main host>/scim/v2/projects/<project id>/`. A deployment whose
`GATEWAY_SCIM_PROJECT_ID` is the default project changes nothing.

### New audit events

`webhook_subscription_created`, `webhook_subscription_deleted`,
`webhook_subscription_secret_rotated`, `webhook_subscriptions_imported`,
`scim_token_rotated`, `scim_token_revoked` and `scim_token_imported`. None
carries a secret, a token or a digest.

### Rolling back

The down migration drops both tables and the imports' records
(`webhook_subscriptions_from_environment` and `scim_token_from_environment`
in `upgrade_steps`), so upgrading again imports the environment afresh.
**Before upgrading again, remove from `GATEWAY_WEBHOOK_SUBSCRIPTIONS` every
subscription that was deleted or whose secret was rotated since the first
upgrade, and unset `GATEWAY_SCIM_BEARER_TOKEN` if the project's token was
rotated or revoked**: the import brings back whatever the variables still
hold, old secrets and tokens included. Each import logs what it brought
back (`webhook_subscriptions_imported` with the subscription ids per
project, `scim_token_imported` with the project), and audits it.

### Go API

`pkg/events`: the outbox no longer stores subscriptions
(`OutboxStore.ListActiveSubscriptions` and `MemoryOutbox.AddSubscription` are
gone). `NewOutboxPublisher` and `WorkerConfig` take an `events.Subscriptions`,
and `Sender.Deliver` takes the subscription. `pkg/scim`: `Provider.Handler`
takes the base path it is mounted under (`scim.DefaultBasePath`).
`identityserver` deps gain `WebhookSubscriptions` and `SCIMTokens` through the
repository driver.

## Next — v6.2.0: per-project resource servers for delegated non-human identity OAuth (migration `0094_add_project_resource_servers`, schema 94; additive; `GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON` becomes an import source on postgres; eight additive RPCs; four audit events; a new value `manage_resource_servers` in `console.owner_non_human_identity_actions`)

The resource servers that accept delegated non-human identity access tokens
and authenticate to the introspection endpoint now belong to one project
each, under the integration model of
[ADR-0027](adr/0027-project-integrations-and-secrets.md). A resource server
is registered under a `resource` (its tokens' audience) unique in its
project, with a credential id and a secret the server generates and returns
once; only the secret's SHA-256 digest is kept. A credential of one project
never authenticates for another. A project may register at most 64. A
`resource` is at most 2048 bytes of printable characters with no space.

### What changes, by driver

**Postgres** (the driver with a control plane):

- A project's resource servers are rows in the new table
  `project_resource_servers`, under forced row-level security on
  `app.current_project_id` like the project data tables, so a connection
  bound to one project reads and writes only its rows. The operator manages
  them with
  `AdminRegisterResourceServer`, `AdminListResourceServers`,
  `AdminRotateResourceServerSecret` and `AdminDeleteResourceServer` (the admin
  secret or a platform admin; a `tenant_operator` key is refused), and a
  project's owners and admins with `RegisterProjectResourceServer`,
  `ListProjectResourceServers`, `RotateProjectResourceServerSecret` and
  `DeleteProjectResourceServer`, from a card on the console's non-human
  identities page. A console change needs a recent sign-in in a live session
  that proved a second factor, as `SetProjectSecret` does.
- `manage_resource_servers` is a new value of the developer project's
  `console.owner_non_human_identity_actions`. **Unset, owners get it, as they
  get every action but `delete`**. A deployment that lists the actions
  explicitly does not get it until it is added; one that wants owners kept
  out of it and leaves the list unset should set the list without it.
- `GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON` is read
  **only** by the one-time import below, and may now be empty with delegation
  on. After the import it is never read, not even parsed, so a stale or
  malformed value cannot stop the server; the server logs
  `resource_servers_environment_ignored` at every boot while it is still set.
  Remove it once the import has run.

**SQLite and memory** (one project, the default):

- `GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON` stays the
  configuration, read once at boot as the default project's resource servers.
  **An entry whose `project_id` is not the default project, or a `resource`
  declared twice, now refuses the boot**; before, such an entry was accepted
  and served the project it named. The RPCs above answer
  `FAILED_PRECONDITION`.
- It may be empty with delegation on, in which case no resource is delegated.

### What happens to existing deployments (postgres)

At the first boot of v6.2.0 a one-time step, recorded in `upgrade_steps` as
`resource_servers_from_environment`, imports the variable:

- Each entry goes to the project its `project_id` names, keeping its `id` and
  `secret_sha256`, so each resource server keeps authenticating with the
  secret it holds. Nothing needs rotating.
- A value that does not parse (it holds at most 64 entries) refuses the
  boot, naming the variable, as does an entry that cannot be placed, named:
  a project that is not active, or a `resource` declared twice for one
  project. Fix the variable and restart; nothing has been imported.
- The import is one transaction with its record written last: a crash
  imports everything or nothing, and a boot after a success imports nothing
  again, even if the variable has changed since.

### New audit events

`resource_server_registered`, `resource_server_deleted`,
`resource_server_secret_rotated` and `resource_servers_imported`. None
carries a secret or a digest.

### Rolling back

The down migration drops the table and the import's record
(`resource_servers_from_environment` in `upgrade_steps`), so upgrading again
imports the variable afresh. The secrets were only ever kept as digests, so
put the registrations back in
`GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON` for the
release rolled back to. **Before upgrading again, remove from the variable
every resource server that was deleted or whose secret was rotated since the
first upgrade**: the import brings back whatever the variable still holds,
old secrets included. It logs the credential ids it brought back, per
project (`resource_servers_imported`), and audits them.

### Go API

`service.NewNonHumanIdentityDelegationService` takes a third argument, the
`service.ResourceServers` it authenticates resource servers against
(`service.NewSingleProjectResourceServers` on a server without a control
plane). `identityserver` deps gain `ResourceServers` through the repository
driver.

## Next — v6.2.0: each project's SAML identity and signing key are its own, and native product routing is the operator's (migrations `0095_add_native_product_claims` and `0096_add_saml_idp_settings_authority`, schema 96; SQLite `0047`; additive; `GATEWAY_RATE_LIMIT_SAML_METADATA_PER_IP`; **breaking for a deployment that sets `GATEWAY_SAML_ENTITY_ID`, `GATEWAY_SAML_SSO_URL` or `GATEWAY_SAML_SLO_URL`: the settings are removed and refuse boot**; **behaviour change: a non-default project serves SAML only on a key source the operator chose**; a `saml_idp` section in `config_json` with `enabled` and `key_source`; four additive RPCs; three audit events; `GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS` is read once)

Three settings that were one value for the whole server become per project, and
**one project never serves another's**.

### SAML: the entityID and URLs come from the project's own origin

`GATEWAY_SAML_ENTITY_ID`, `GATEWAY_SAML_SSO_URL` and `GATEWAY_SAML_SLO_URL`
are removed. A server that still sets one refuses to boot, naming the
replacement, because a removed setting that was ignored would silently change
the identity a service provider trusts.

- A project's identity is derived from its **primary auth domain**:
  `https://<domain>/saml/metadata` is its entityID, and `https://<domain>/saml/sso`
  and `https://<domain>/saml/slo` are its endpoints. The default project, which
  has no auth domain of its own, uses `GATEWAY_JWT_ISSUER`. The metadata, the
  assertion's issuer and its destination are all that project's, so a service
  provider registered against one project never receives an assertion issued
  as another.
- `GATEWAY_SAML_IDP_ENABLED` stays the host's switch, and now also needs an
  HTTPS `GATEWAY_JWT_ISSUER` (without one the boot is refused, naming the
  setting), since the default project's identity comes from it. It is the whole
  switch for the default project. Every other project also sets
  `saml_idp.enabled` to `true`; until it does, its metadata and sign-in answer
  `404`, and it no longer answers with the default project's identity.
  The whole `saml_idp` section is the operator's: it is above the owner
  ceiling, so no `console.owner_editable_settings` can hand it to owners.
- **Each project signs with its own key.** `saml_idp.key_source` says whose
  key: `project` (a key generated for that project), `host_default` (the
  server's `GATEWAY_SAML_SIGNING_KEY` and `GATEWAY_SAML_SIGNING_CERT`, shared by
  every project on it; the operator assigns it) or `none`, the default, under
  which the project serves nothing. A project's metadata publishes its own
  certificate only, never the host's or another project's, and an assertion
  one project signed does not verify against another's metadata. The default
  project, the host's own, is on the host's key unless its `key_source`
  says otherwise, so a deployment that serves SAML for its default project
  needs no config written.
- `AdminRotateProjectSAMLKey` (operator: the admin secret or a platform admin;
  never a `tenant_operator` credential) generates the project's key, and again
  replaces it. The key is stored sealed with `GATEWAY_PROJECT_SECRETS_KEY`,
  which it needs, as the secrets `saml_idp.signing_key` and
  `saml_idp.retiring_certificate`; they appear in the secret lists, are
  generated and never supplied (`AdminSetProjectSecret` and `SetProjectSecret`
  refuse them), and no read returns them. `key_source` `project` is refused
  until the key exists.
- A rotation has an **overlap**: the new key signs at once, and the
  certificate of the key it replaced stays in the metadata, signing nothing,
  for `overlap_seconds` (default 14 days, at most 90) so service providers
  that have not refreshed the metadata keep trusting what they were sent.
  Rotating again while an overlap is running is refused;
  `drop_previous` removes the replaced key from the metadata at once, for a key
  that must stop being trusted now. The response names the new certificate by
  its SHA-256 fingerprint; the audit event `project_saml_key_rotated` records
  the project and fingerprint, never key material.

#### What to do

1. Remove `GATEWAY_SAML_ENTITY_ID`, `GATEWAY_SAML_SSO_URL` and
   `GATEWAY_SAML_SLO_URL`.
2. Make sure `GATEWAY_JWT_ISSUER` is the HTTPS origin the default project's
   service providers already use. If your entityID was a different value,
   re-register it with each service provider as the new
   `<origin>/saml/metadata`.
3. For every other project that serves SAML, give it a primary auth domain,
   generate its key with `AdminRotateProjectSAMLKey`, and set
   `saml_idp.enabled` to `true` and `saml_idp.key_source` to `project`
   (or to `host_default` to keep the server's key).

#### What happens to existing projects

A one-time step recorded in `upgrade_steps` as `host_default_sources_saml_idp`,
a name of its own so a database that already ran the WhatsApp step still runs
it, sets `saml_idp.key_source` to `host_default` for a project **only if** the
host serves SAML (`GATEWAY_SAML_IDP_ENABLED` with its key and certificate) and
the project already has `saml_idp.enabled` with no source chosen, and writes a
`project_config_updated` audit event for each project it changes. The
default project needs nothing, as above. Every other project served the
default project's identity before this release and has no SAML identity of its
own to carry forward, so none is recorded for it: until the operator sets it
up as above it answers `404`. Projects created afterwards start at `none`.
Like the WhatsApp step, it reaches only projects created before it first
began, a moment kept in its own row, `host_default_sources_saml_idp_cutoff`
(each area has its own cutoff), and a project whose stored config does not parse
is skipped, audited once, and keeps the step pending.

### SAML metadata is rate limited

The public `/saml/metadata` document now has a per-IP budget,
`GATEWAY_RATE_LIMIT_SAML_METADATA_PER_IP` (default 120 requests per window; `0`
disables it), applied only where `GATEWAY_SAML_IDP_ENABLED` is on. A project's
own signing key is parsed once and kept until it is rotated, so the document is
not built from the sealed key on every request.

### SAML settings do not revoke delegated grants (migration `0096_add_saml_idp_settings_authority`)

Rotating a project's SAML signing key rewrites its `saml_idp` section. The
section joins the settings whose change does not revoke the project's
delegated non-human identity grants, as delegation admission never reads it
(Postgres `0096`, SQLite `0047`; both replace the list the previous migration
wrote with `saml_idp` added).

### Native sign-in: a product selector is a claim only the operator makes

A native client names the `product` it signs in for, and a selector routes the
sign-in to a project. The routing was `GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS`,
one server-wide map. It is now a claim in the control plane (migration
`0095_add_native_product_claims`; Postgres only, since only Postgres has a
control plane), and no project setting can claim one: a project that could
would receive another product's sign-ins.

- `AdminClaimNativeProduct`, `AdminReleaseNativeProduct` and
  `AdminListNativeProducts` are the operator's (the admin secret or a platform
  admin; never a `tenant_operator` credential). A selector is lower-cased
  and held by one project at a time; a claim of one another project holds
  answers `ALREADY_EXISTS`. A claim of another project's id is refused, as a
  native client may send a project's id as its product.
- An unclaimed selector is still read as a project id, as before. Without a
  control plane a native login names its project by id.
- A selector is 1 to 128 letters, digits, `.`, `_` and `-`, starting with a
  letter or digit, matched without regard to case. A claim is refused when the
  selector is **another project's id in any case** (a login routes a claimed
  selector before it reads the product as a project id, so the claim would
  take that project's sign-ins); a project may claim its own id. A project
  that does not exist answers `NOT_FOUND` before anything else, including
  `ALREADY_EXISTS`.
- New audit events: `native_product_claimed` and `native_product_released`,
  with the project, the selector and the `source` (`operator` or `upgrade`).
  Claiming a selector the project already holds changes nothing and writes no
  event.

#### What happens to an existing deployment

At the first boot of this version, a step recorded in `upgrade_steps` claims
every pair of `GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS` for its project, so the
deployment routes as it did, and writes a `native_product_claimed` audit event
(source `upgrade`) for each. A pair whose selector has the wrong shape, or
whose project does not exist, is logged as `native_product_import_skipped` and
left out: a login through it did not reach a working project before either.
**A selector that is the id of another project (in any case), or that another
project already holds, stops the boot.** Left out, those sign-ins would reach a
different project after the upgrade than the map sent them to before. The
import claims every other pair, then the server refuses to start with an error
that names each such selector, the project the map sent it to and the project
involved, and the step stays unrecorded. Correct
`GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS` (remove the entry, or give the selector
to one project: two entries that differ only in case name the same selector)
and start again; what was claimed already is not claimed twice. **The setting is not read again** once the import succeeds: remove it
once the claims are there, and any change after that is an operator call. A server with the
setting set and `GATEWAY_REPO_DRIVER` other than `postgres` refuses to boot.

### Go API

`AuthService.WithNativeOAuth` no longer reads the product map; wire it with
`AuthService.WithNativeProductRoutes`. `NativeProductStore.ClaimNativeProduct`
reports whether it inserted the claim. `service.SAMLIDPIdentities` is replaced
by `service.SAMLIDPResolver`, which returns the issuer holding the key as well
as the identity; `service.NewSAMLSigningKeys` and
`ControlPlaneAdminService.WithSAMLSigningKeys` wire the rotation, and
`HostDefaultAdoption` runs one step per area (`integrationSourceSettings`
entries carry a `Step`). `config.Config` loses `SAMLEntityID`,
`SAMLSSOURL` and `SAMLSLOURL`. `samlidp.MetadataProvider.Metadata` and
`samlidp.AssertionIssuer.Issue` take the per-call `samlidp.Identity`, and
`samlidp.Options` carries the key and certificate only. `samlidp.GenerateKeyPair`
and `samlidp.NewRSAIssuerFromKeyPair` make an issuer for a project's own key.

## Next — OAuth sign-in failures keep their cause, and an unreachable provider is `UNAVAILABLE` with no host in the message (no schema change; the error codes below change)

The following changed in how a failed OAuth sign-in, link or upgrade is reported.

- **The cause is no longer lost.** A failed provider code exchange in
  `OAuthLogin` and `LinkIdentity` was mapped from a value that was always
  empty, so the caller read the literal text `unauthenticated: %!w(<nil>)`
  and an unverified provider email never got its own message. It is now
  `UNAUTHENTICATED` with the provider's own error, and an unverified email is
  `UNAUTHENTICATED` with "provider email is not verified".
- **A transport failure is generic.** When the provider endpoint cannot be
  reached (a DNS, dial, TLS or timeout failure), the caller gets
  `UNAVAILABLE` with "the sign-in provider could not be reached" instead of
  the network error word for word. This covers every OAuth entry point:
  `BeginOAuthLogin` and `BeginHostedOAuth` (which answer callers that are not
  signed in), `OAuthLogin`, `LinkIdentity`, `UpgradeAnonymousWithOAuth`, and
  native sign-in, where a failed fetch of the provider's signing keys used to
  be `UNAUTHENTICATED` with the key endpoint's host in the message and is now
  `UNAVAILABLE`. The host, address and port stay in the server log
  (`oauth_provider_unreachable`, with the `provider` and `project`) and are
  never sent to the caller. A client that matched on the old text of such a
  message must match the code instead.
- **The hosted callback's error code changes with it.** When the provider
  cannot be reached during the hosted callback, the app is redirected with
  `error=temporarily_unavailable` where it used to get `error=access_denied`.
  A client that treats `access_denied` as "the person refused" no longer sees
  an outage as a refusal, and can offer a retry.
- **A provider URL that does not parse is a configuration error.** A
  project whose provider endpoint is not a valid URL gets an internal error
  (`INTERNAL`, and `error=server_error` on the hosted callback) rather than
  `UNAVAILABLE`: a retry cannot fix it. The URL stays in the log
  (`oauth_provider_misconfigured`).
- **A cancelled request says nothing about the provider.** A caller that goes
  away mid-request is no longer reported as an unreachable provider.

## Next — v6.2.0: each project's identity-verification provider (no migration; `GATEWAY_IDV_PROVIDER_OWNERS_MAY_CHOOSE_HOST_DEFAULT`; `idv.source`, `idv.provider` and `idv.azure.endpoint` in `config_json`, and the write-only secret `idv.azure.key`; **behaviour change for a project created after the upgrade, and for a project calling identity verification with a provider other than the host's**)

Who verifies a project's people is now the project's own setting, through
the `source` mechanism of
[ADR-0027](adr/0027-project-integrations-and-secrets.md), beside the
requirement of the entry below. `GATEWAY_IDV_PROVIDER` and its settings
(`GATEWAY_IDV_AZURE_*`) become the host's provider: a host default, which the
host pays for.

### What changes

- `idv.source` is `project` (the project's own provider), `host_default`
  (the server's `GATEWAY_IDV_PROVIDER`) or `none` (no identity
  verification). Empty is `none`, except in the host's own projects (the
  default, developer and staff projects), which take `host_default`, as on a
  deployment with no control plane.
- `project` needs `idv.provider` (`azure`), `idv.azure.endpoint` and the key
  `idv.azure.key`, set with `AdminSetProjectSecret` or, by owners who may
  edit `idv`, `SetProjectSecret`; a config without them is refused. The
  endpoint must be the https origin of an Azure AI services resource
  (`https://NAME.cognitiveservices.azure.com`, no path, port or query), and
  every connection to it goes through the outbound address guard. One
  project's key never opens in another. The key is kept for the endpoint it
  was entered for: changing `idv.azure.endpoint` while it is stored and
  `idv.source` is `project` is refused, and it never opens for another
  endpoint, so clear it, change the endpoint, and enter it again.
- The operator assigns `host_default`; a project's owners may choose it only
  when the server sets `GATEWAY_IDV_PROVIDER_OWNERS_MAY_CHOOSE_HOST_DEFAULT`
  (default `false`).
- `idv.required: true` with `idv.source` `none` is refused.
- A project with no provider answers `BeginIdentityVerification` and
  `GetIdentityVerificationStatus` with `FAILED_PRECONDITION` (before, a
  server with no provider answered `UNIMPLEMENTED` for every project, and a
  server with one served every project).
- A status check asks the provider the project uses now: changing
  `idv.source` or the provider expires the verifications still pending at
  the one it left.

### What happens to existing projects (postgres)

At the first boot of this release a one-time step,
`host_default_sources.idv_provider` in `upgrade_steps`, records
`idv.source: host_default` on every project that existed before it and has
chosen no source, **only if the host has a provider**, with an audit event
per project. They keep verifying with the host's provider. A project created
afterwards starts at `none`; give it its own provider, or assign it
`host_default`.

SQLite and memory have the default project alone, which keeps the host's
provider; nothing changes there.

### Go API

`service.IdentityVerificationService` gains `WithProjectProviders`, and
`service.ErrIDVUnavailable` is new; `service.HostDefaults` gains
`IDVProvider`.
## Next — v6.2.0: return-URL allowlist per project (migration `0091_exempt_return_urls_from_delegation_revocation`, schema 91; SQLite `0045`; additive; `GATEWAY_OAUTH_RETURN_URLS_OWNERS_MAY_CHOOSE_HOST_DEFAULT`; a `return_urls` block in `config_json`; **behaviour changes for a project created after the upgrade**; `AuthService.WithReturnAllowlist`, `ui.Handler`, `ui.CodePageHandler`, `ui.OIDCSignInHandler` and `ui.NonHumanIdentityConsentHandler` change shape (Go API))

The app URLs a sign-in may send a browser back to are now each project's
own, on the source mechanism of
[ADR-0027](adr/0027-project-integrations-and-secrets.md). Before this
release `GATEWAY_OAUTH_ALLOWED_RETURN_URLS` was one list for every project,
so a URL one project's app needed was accepted in every other project's
hosted OAuth flow, magic links and emailed links.

### What changes

- A project's `return_urls` holds `source` and `allowed`. With `source`
  `project` the flows accept the project's own `allowed` list, which it then
  requires; with `host_default` they accept
  `GATEWAY_OAUTH_ALLOWED_RETURN_URLS`; with `none`, or no source, they accept
  none. A URL another project allows is never accepted.
- Every flow that checks a `return_to` checks the list of the request's
  project: `GET /oauth/start/{provider}` and its callback, the `/auth/code`
  page (the list of the project its host resolves to; a `project_key` in the
  address does not turn it on), `RequestMagicLink`,
  the `return_to` of a reset or verification link, and whether the hosted
  sign-in page, the OpenID Connect sign-in page and the non-human identity
  consent page offer the hosted provider buttons.
- An entry in `allowed` is held to more than the server list was: it must be
  an `https` origin or path prefix (`http` only for a loopback host), or a
  one-label `https://*.parent` wildcard, with no userinfo, query, fragment,
  backslash or surrounding space. An entry the server list only logs as
  ignored is refused with `INVALID_ARGUMENT` when it is written, by the
  operator (`UpsertProjectConfig`) and in the console alike.
- `GATEWAY_OAUTH_ALLOWED_RETURN_URLS` is now the host's default. The host's
  own projects (the default, developer and staff projects) use it while their
  `return_urls.source` is unset, as they take the host's other defaults
  (`sourceForProject`), and every other project only when its
  `return_urls.source` is `host_default`. A request on a host no project's
  domain resolves is pinned to the default project and checks the source
  that project's stored config chose, so a stored `none` holds there too. A
  project's config that cannot be read refuses the return with 503.
- The hosted flow's routes are served when that list is set **or** the server
  has a control plane. A project whose list is empty is refused with 400,
  where a server with no list used to answer 404.
- `return_urls` is in the console's default `owner_editable_settings`.
  Owners set `source` to `project` or `none` and edit `allowed`; they may
  choose `host_default` only where the server sets
  `GATEWAY_OAUTH_RETURN_URLS_OWNERS_MAY_CHOOSE_HOST_DEFAULT` (default
  `false`). A project already on the host's list keeps it through other
  edits.
- A change to `return_urls` revokes no non-human identity delegation:
  migration 0091 (SQLite 0045) adds it to the settings delegation admission never reads, beside
  the sections the migrations before it exempt.

### What happens to existing projects

The one-time adoption at boot (the `upgrade_steps` table) gains a step of its
own, `host_default_sources.return_urls`, so it runs once even on a server that
already ran the WhatsApp sender's step. If `GATEWAY_OAUTH_ALLOWED_RETURN_URLS`
is set, every existing project with no `return_urls.source` is given
`host_default` and keeps returning where it did, with a
`project_config_updated` audit event for each. If it is not set, nothing
changes: no project had a return URL to keep. Projects created afterwards
start at `none`.

The step has its own cutoff, the `host_default_sources.return_urls_cutoff`
row: it reaches every project created before this release's first boot began,
including those created after the WhatsApp sender's step ran. Its rules are
otherwise that step's, below: a project an old replica creates after the
cutoff, or one whose config does not parse, is not adopted until it is given
its source or repaired.

Run migration 0091 before the new server boots, as `identity migrate` does:
without it the adoption's write would revoke every delegated grant of every
project.

### To give each project its own list

1. Set the project's `return_urls.allowed` to its own apps' URLs and its
   `source` to `project`. Setting `project` with no URL is refused.
2. Once no project names `host_default`, `GATEWAY_OAUTH_ALLOWED_RETURN_URLS`
   is read only by the host's own projects while their `return_urls.source`
   is unset; give them a source of their own, or empty the variable if they
   need no return URL.

### Go API

`AuthService.WithReturnAllowlist` is now `WithHostReturnAllowlist`, and
`AuthService.ReturnAllowlist(ctx)` gives a request's list.
`HostedUIOptions` gains `ReturnAllowlist`, and `ui.Handler`,
`ui.OIDCSignInHandler` and `ui.NonHumanIdentityConsentHandler` drop their
allowlist argument and read it from the options. `ui.CodePageHandler` takes a
`ui.ReturnAllowlistSource`. `AuthService.ReturnAllowlist(ctx)` returns
`(ReturnAllowlist, error)`: the project's stored config that cannot be read is
an error, never the host's list. `service.HostDefaults` gains `ReturnURLs`;
`service.AdminProject` gains `ReturnURLs`, which `ActiveProjectByID` fills.

## Next — v6.2.0: the identity-verification requirement is per project (migration `0089_exempt_idv_from_delegation_revocation`, schema 89; SQLite `0043`; `GATEWAY_IDV_OWNERS_MAY_CHOOSE_HOST_DEFAULT`; an `idv` section in `config_json`; **behaviour changes for a deployment with `GATEWAY_IDV_REQUIRED=true` that creates projects after the upgrade**)

The requirement that people pass identity verification before they get a
session is now each project's own setting, through the `source` mechanism of
[ADR-0027](adr/0027-project-integrations-and-secrets.md). One project's
requirement never reaches another project's users.

### What changes

- `config_json` gains an `idv` section: `required` (the project's own
  requirement, default `false`) and `required_source`: `project` (the
  default; `required` decides), `host_default` (the server's
  `GATEWAY_IDV_REQUIRED`) or `none` (no requirement). `required: true` with a
  source other than `project` is refused as a setting that would not be in
  force.
- `GATEWAY_IDV_REQUIRED` is now only the host default. It applies to a
  project whose `idv.required_source` is `host_default`, and to the host's
  own projects (the default, developer and staff projects) unless their own
  `idv` settings say otherwise, even with an empty stored config. On a
  deployment without a control plane, where the default project is the only
  one, nothing changes.
- The host's own projects also send phone codes from the server's WhatsApp
  sender when they list the `message` channel and have no
  `phone.whatsapp.source`, the same rule (`sourceForProject`) every setting
  with a source follows. A stored source, `none` included, always wins. In
  those projects an owner who clears a chosen source is choosing the host's
  default, which the matching `_OWNERS_MAY_CHOOSE_HOST_DEFAULT` setting
  governs.
- An owner of one of the host's own projects who may edit `idv` can lift
  the server's requirement for that project by storing
  `idv.required_source: none`, or `project` with `required` unset: a stored
  source always wins over the host default. List `idv` in
  `console.owner_editable_settings` only where that is intended.
- `GATEWAY_IDV_OWNERS_MAY_CHOOSE_HOST_DEFAULT` (default `false`) decides
  whether a project's owners may choose `host_default` in the console. The
  `idv` section is not among the sections owners edit by default; the host
  lists it in `console.owner_editable_settings` to let them set their
  project's own requirement.
- A change to a project's `idv` section no longer revokes every delegated
  non-human identity grant of the project (migration `0089`, SQLite `0043`).
  Each use of a grant checks its owner against the project's requirement and
  revokes the grant when the owner no longer passes it. A delegated access
  token already issued is not recalled: after a project newly requires
  identity verification, it stays valid until it expires, at most
  `GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ACCESS_SECONDS` after it was
  issued, and the next refresh or exchange is refused.

### What happens to existing projects

On a deployment with `GATEWAY_IDV_REQUIRED=true`, a one-time step at the
first boot (`host_default_sources.idv_required` in `upgrade_steps`, with its
own cutoff `host_default_sources.idv_required_cutoff`, so it reaches every
project created before this release's first boot) sets
`idv.required_source` to `host_default` on every existing project that has
not chosen a source and does not require verification itself, and writes a
`project_config_updated` audit event for each. Those projects stay held to
the server's requirement. A deployment with `GATEWAY_IDV_REQUIRED` unset or
`false` changes nothing at the upgrade.

After the upgrade:

- A new project, other than the host's own, starts with no requirement,
  as with `required_source: none`, until its own settings or the operator say
  otherwise.
- Turning `GATEWAY_IDV_REQUIRED` on later, or off, changes only the host's own
  projects (unless their own `idv` settings say otherwise) and the projects whose
  `idv.required_source` is `host_default`. The adoption step does not run
  again. With the flag on, the server logs `idv_required_is_a_host_default`
  at boot to say so.
- During a rolling deploy, a replica still on the old version creates
  projects without an `idv` section. A project it creates after a new
  replica's adoption step has run gets no requirement, even with
  `GATEWAY_IDV_REQUIRED=true`. Once the rollout finishes, check the projects
  created during it, and set `idv.required` or `idv.required_source` on
  those that need it.

To keep requiring verification on projects you create later, set
`idv.required` on them, or assign them `idv.required_source: host_default`.

### Go API

`service.HostDefaults` gains `IDVRequired`. `ProjectScope`,
`ResolvedProject` and `AdminProject` gain `IDV`.

## Next — v6.2.0: per-project SMS accounts, web CAPTCHA and assurance enforcement (no migration; `GATEWAY_SMS_OWNERS_MAY_CHOOSE_HOST_DEFAULT`, `GATEWAY_ASSURANCE_WEB_OWNERS_MAY_CHOOSE_HOST_DEFAULT`; a `sms` block in `phone` and a `web` and an `enforce` block in `assurance` in `config_json`; four additive project secrets; **behaviour change: a project uses the server's SMS account or CAPTCHA only if its source says `host_default`**)

Three more integrations follow the per-project mechanism of the entry below
([ADR-0027](adr/0027-project-integrations-and-secrets.md)): the SMS
channel of phone verification, the web CAPTCHA, and which endpoints demand an
assurance token. A `GATEWAY_*` value for the first two is now only a **host
default**.

### What changes

- **SMS.** `phone.sms.source` is `none` (the default), `project` or
  `host_default`. With `project` the project sends from its own Twilio, SNS or
  Azure account: `phone.sms.provider` and that provider's plain settings
  (`twilio.account_sid`, `twilio.from`; `sns.region`, `sns.access_key_id`,
  `sns.sender_id`; `azure.from`). Its credential is a **write-only secret**, set
  through `AdminSetProjectSecret` or `SetProjectSecret` as
  `phone.sms.twilio.auth_token`, `phone.sms.sns.secret_access_key` or
  `phone.sms.azure.connection_string`. With `none`, or `host_default` on a
  server with no SMS sender, a code that would go by SMS is refused and
  audited as `project_delivery_refused`; it never falls back to another
  source. `GATEWAY_SMS_*` is used only by a project on `host_default`, and
  `local_capture` is the host's and applies to such a project alone.
- **Web CAPTCHA.** `assurance.web.source` is `none` (the default), `project` or
  `host_default`. With `project`: `provider` (`turnstile` or `recaptcha_v3`),
  `site_key` (plain), `score_threshold_percent` (reCAPTCHA v3 only; 0 selects
  the default), and the secret key as the write-only secret
  `assurance.web.secret`. A project with `none` cannot obtain a web assurance
  token. The hosted sign-in pages render the request's project's own Turnstile
  widget.
- **Which endpoints demand a token.** `assurance.enforce.*`
  (`password_login`, `password_signup`, `password_reset`, `magic_link`,
  `email_login_code`, `passkey_signup`, `anonymous`) are set per project. The
  server's `GATEWAY_ASSURANCE_ENFORCE_*` and
  `GATEWAY_ANONYMOUS_REQUIRE_ASSURANCE` settings are the **floor**: an endpoint
  the server enforces is enforced for every project, and a project can add
  endpoints but not take one off. `GATEWAY_ASSURANCE_ENABLED` is still the
  switch for the whole layer. The server's enforce settings default on, so on a
  server that keeps them on a project's own flags change nothing; they matter
  where the host turned one off.
- **A new project cannot use a browser for an enforced endpoint.** The
  server's `GATEWAY_ASSURANCE_ENFORCE_*` settings default on and are the floor,
  and a new project's `assurance.web.source` is `none`, so it has no CAPTCHA a
  browser could get a token from: browser password sign-in, sign-up and reset
  are refused until the project has a source (apps that attest with iOS or
  Android are not affected). Each refusal is logged and audited as
  `project_delivery_refused` for `assurance.web` with the reason
  `enforced_without_web_captcha`, paced like the other refusals. Existing
  projects keep working through the adoption below.
- **Who may set what.** `GATEWAY_SMS_OWNERS_MAY_CHOOSE_HOST_DEFAULT` and
  `GATEWAY_ASSURANCE_WEB_OWNERS_MAY_CHOOSE_HOST_DEFAULT` (both default `false`)
  decide whether a project's owners may choose `host_default` themselves; by
  default only the operator can. The new
  `GATEWAY_ASSURANCE_WEB_OWNERS_MAY_CHOOSE_OWN` (default `false`) decides
  whether they may choose `source: project` for the web CAPTCHA: the enforced
  endpoints are the host's floor, and a CAPTCHA the owner controls can pass any
  token, so bringing one is the operator's unless the host opts in. Without
  the opt-in, an owner cannot change `assurance.web` at all (the site key, the
  provider, the threshold, or the secret key through `SetProjectSecret`) except
  to move its `source` to `none` or `host_default`, with the rest left as it
  was. A project the operator already put on its own CAPTCHA keeps it through
  unrelated edits. The developer project's
  `console.owner_editable_settings` may now name `assurance`, which gives
  owners `assurance.web` and `assurance.enforce` and nothing else: the iOS and
  Android app identities and the Play service-account key stay the operator's
  (`assurance` used to be refused there).
- **A secret is kept for the destination it was entered for.** Like the SMTP
  password of the email entry, the Twilio auth token is bound to the account
  SID, the SNS secret access key to the access key id and the region, and the
  CAPTCHA secret key to the provider and the site key. The destination is
  sealed with the secret and checked when it is opened, so a secret never
  opens for another account, region or site; while the secret is stored and in
  use, a config write that changes one of them is refused (the secret is
  cleared first, or the source set to `none`, the destination changed, and the
  secret entered again). Enter the secret after the settings it is for: a
  secret set while they are empty is refused. The Azure connection string
  carries its endpoint inside itself, so there is no setting beside it to
  repoint: a different endpoint is a different connection string.
- `assurance.web.site_key` is written into the hosted sign-in page, so it is
  held to 1 to 128 letters, digits, hyphens and underscores when it is saved
  and again when the page is rendered; `GATEWAY_ASSURANCE_TURNSTILE_SITE_KEY`
  is held to the same rule at boot. A key outside it is refused, and never
  rendered.
- Every value that ends up in a URL or a signed request is checked when the
  setting is saved: the Twilio account SID, the AWS region, the sender ids and
  the Azure endpoint, which must be a host under `.communication.azure.com`
  with no port or path. A project's own SMS provider and CAPTCHA site are
  called through the outbound address guard.
- The console gains the SMS account on its *Message delivery* page and a new
  *Bot protection* page for the web CAPTCHA and the enforced endpoints. Each
  keeps its secret in a write-only card, and each reads and writes the section
  the developer project's `console.owner_editable_settings` lists.
- The host's own projects (the default, developer and staff projects) take
  `host_default` for SMS and the web CAPTCHA wherever their stored config has
  chosen no source, an empty config included, by the same rule
  (`sourceForProject`) as WhatsApp and the identity-verification requirement:
  they are the host's own, so they need no opt-in. A source their config does
  set, `none` included, is kept. A request that carries no project is the
  default project's.

### What happens to existing projects

Two one-time boot steps, `host_default_sources.sms` and
`host_default_sources.web_captcha` in `upgrade_steps` (each its own record, so
a database that already ran another setting's step still runs them), run in
the same adoption pass as every other setting's. The first sets
`phone.sms.source` to `host_default` for a project that **uses the server's
SMS sender today** (`GATEWAY_SMS_ENABLED`, the one answer the send, its
refusal and this step share: an embedder's sender sends only where it is on;
the project has not switched phone verification off or left `sms` out of its
`channels`, and has chosen no source). The second sets
`assurance.web.source` to `host_default` for every project where the server
has a web CAPTCHA configured, whether or not assurance is on at this boot. One
`project_config_updated` audit event is written for each project the adoption
changes, naming the settings. A host with no SMS sender or no CAPTCHA changes
nothing, and projects created after the upgrade start at `none`. On a first
upgrade the steps run in one pass, and a project gets one event. Each step
runs once. A project's `assurance.enforce` starts empty and the server's floor
holds as before.

Each step has the same shape as the other settings': it reaches only projects
created before it first began (its own `..._cutoff` record, for example
`host_default_sources.sms_cutoff`), and a project whose config does not parse
is skipped, audited and logged, and keeps every pending step pending until its
config is repaired.

Where a host's SMS account or CAPTCHA is shared by projects that should not
share it, move each project to its own: set `source` to `project`, its plain
settings, and its secret with `SetProjectSecret`; `source` `project` before
every value and the secret are present is refused.

### Go API

`service.HostDefaults` gains `SMS` and `WebCaptcha`, and
`config.Config.HasDefaultSMS` is the one answer to whether the host has an SMS
sender. `config.ValidWebSiteKey` is the rule a CAPTCHA site key is held to. `ProjectPhoneConfig` gains
`SMS`; `ProjectAssuranceConfig` gains `Web` and `Enforce`.
`service.HostedUIOptions` gains `Captcha`, and
`AuthService.AssuranceEnforced` replaces reading the server's enforce flags.
`ui.ConsoleSignUp` and `ui.ConsolePasswordReset` take the project's
`service.HostedUICaptcha` instead of the server's configuration.
`AssuranceResolver.WithOutboundPolicy` sets the policy of its CAPTCHA calls.
New package `pkg/sms` functions: `ValidateTwilioAccountSID`,
`ValidateAWSRegion`, `ValidateAWSAccessKeyID`, `ValidateSNSSenderID`,
`ValidateSender` and `ValidateAzureConnectionString`.

## Next — v6.2.0: per-project sign-up rules, password policy, session lengths, lockout and code lifetimes (migration `0092_exempt_policy_settings_from_delegation_revocation`, schema 92; SQLite `0046`; additive; `GATEWAY_PROJECT_POLICY_BOUNDS`, `GATEWAY_PROJECT_POLICY_OWNERS_MAY_CHOOSE_HOST_DEFAULT`, `GATEWAY_PASSWORD_MIN_LENGTH`, `GATEWAY_CODE_GUESS_BUDGET`; new `sessions`, `lifetimes` and `cooldowns` sections and new `login` settings in `config_json`; **a cooldown below 5 seconds is no longer reachable by a project**; the throttle keys are per project; `NewDirectoryService` changes shape (Go API))

Each project now sets its own sign-up rules, password rule, lockout, session
lengths, link and code lifetimes and message cooldowns. **Projects share
nothing with the host by default**: a project that has not opted in runs on the
compiled defaults, whatever the server's `GATEWAY_*` values say. The server's
values are only a host default, used by a project whose section sets
`source: host_default`. The mechanism is the same `source` setting as in the
integrations entry below.

### What changes

- New settings in `config_json`, each listed in the settings catalog and on the
  console's Settings page:
  - `login`: `source`, `require_verified_email`, `password_signup`,
    `passkey_signup`, `passwordless_signup`, `password_reset` (each `on`,
    `off` or unset), `password_min_length`, `lockout_max_failed_attempts` and
    `lockout_seconds`.
  - `sessions`: `source`, `access_token_seconds`, `refresh_token_seconds` and
    `managed_access_token_seconds`.
  - `lifetimes`: `source`, the emailed link and code lifetimes, the QR
    sign-in and organization-invitation lifetimes, the wrong-guess limits of
    an emailed and a phone code, and `code_guess_budget`.
  - `cooldowns`: `source`, and the waits between emails, sign-ups and phone
    codes to one address.
- An unset value is the compiled default under `none`, and the server's own
  value under `host_default`. Zero means unset.
- **The operator sets bounds per value.** `GATEWAY_PROJECT_POLICY_BOUNDS` is a
  JSON object of `{"<setting path>": {"min": n, "max": n}}`, each side
  optional, for example `{"login.password_min_length": {"min": 12},
  "sessions.refresh_token_seconds": {"max": 2592000}}`. A project may pick any
  value inside them; a write outside them is refused with
  `INVALID_ARGUMENT` that says which limit it broke. A switch counts as 0
  (off) and 1 (on), so `{"min": 1}` keeps it on. A bound must lie inside what
  no project may ever leave (for example 8 to 72 for the password length, and 5
  to 3600 seconds for a cooldown). A bound holds a value a project leaves
  unset as well as one it sets, so a project with an empty config gets the
  compiled default only as far as the bounds allow: bounding the verified-email
  switch to on, or the password length to at least 12, applies to every
  project. A value a project stored before a bound tightened is held to the
  new bound when it is read. A cooldown the server itself runs without (0) is
  still allowed.
- Boot refuses bounds that allow no value, bounds outside what no project may
  ever leave, and a server whose own value for a setting lies outside the
  bounds the operator set, naming the setting. With no bounds set, boot checks
  nothing about the server's own values: a server that already runs on a
  cooldown of 1 second, a lockout of 10 seconds or a 30-second access token
  boots and keeps running on it, and a project on `host_default` gets it as it
  is. The compiled ranges apply to what a project chooses and to the bounds an
  operator sets.
- **New projects ignore the server-wide sign-up switches.** A project created
  after the upgrade, and an existing project that does not get `host_default`,
  takes the compiled default for each switch (sign-up on, password reset on)
  whatever `GATEWAY_PASSWORD_SIGNUP_ENABLED`, `GATEWAY_PASSKEY_SIGNUP_ENABLED`,
  `GATEWAY_PASSWORDLESS_SIGNUP_ENABLED` and `GATEWAY_PASSWORD_RESET_ENABLED`
  say. To keep a kind of sign-up off for every project, bound it off:
  `GATEWAY_PROJECT_POLICY_BOUNDS='{"login.password_signup":{"max":0}}'`, and
  likewise `login.passkey_signup`, `login.passwordless_signup` and
  `login.password_reset`. A bound holds a project that sets nothing as well as
  one that does.
- Where the server revokes by token expiry alone (the default revocation
  mode), an access token may not be longer than the 900-second revocation
  cache, so a project's `access_token_seconds` is capped there; with
  `GATEWAY_REVOCATION_MODE=session` it may go to a day.
- `GATEWAY_PROJECT_POLICY_OWNERS_MAY_CHOOSE_HOST_DEFAULT` (default `false`)
  decides whether a project's owners may choose `host_default` for these four
  sections. By default only the operator can.
- `GATEWAY_PASSWORD_MIN_LENGTH` (default 8) is the host default for the
  minimum password length. It must lie inside the bounds. An organization's own
  policy can still raise the minimum for its members, never lower it.
- **A budget of wrong guesses per address.** A code's own limit
  (`email_code_max_attempts`, `phone_code_max_attempts`, at most 10) resets with
  every new code, so asking for a code again every few seconds allowed
  thousands of guesses at one address in an hour. `lifetimes.code_guess_budget`
  (compiled default 20, from 5 to 50, host default `GATEWAY_CODE_GUESS_BUDGET`)
  now caps the wrong guesses at emailed sign-in, phone and recovery-email codes
  per address (an email address, or a phone number) per hour in the project,
  across every code sent to it there. The first wrong guess opens a one-hour
  window; once the budget is spent, verification for that address in that
  project is refused with the same error as a wrong code until the window ends, even with the right code,
  and sending a new code does not reset it. The first refusal in a window is
  audited as `login_failure` with `reason` `code_guess_budget_exhausted`. A
  right guess, and a guess when no code is pending, spend nothing. The count is
  kept in memory in each replica, like the cooldowns. A project sets the value
  inside the operator's bounds; a project that sets nothing gets the default.
  Projects share nothing, so the count is each project's own: guesses in one
  project spend none of another's. A caller can use up an address's budget in a
  project by guessing wrong, which ends that address's code sign-in there for the
  hour (password and passkey sign-in are unaffected); the threat model records
  the trade.
- The in-memory trackers behind the cooldowns now forget, when full, the keys
  whose own window has passed before any other, then the least recently used,
  where they dropped an arbitrary key; the one-hour retention is gone, so a
  cooldown longer than an hour is held for its whole length.
- The wait between emails to one address, and between sign-ups and phone codes,
  is now kept per project: the same address in two projects is two cooldowns,
  where one project's message used to hold back another's, and nothing shared
  is left to hold back a project's mail: a caller who has one project send to an
  address every few seconds would otherwise keep every other project's mail to
  it from going out. The mail one address receives is therefore the sum of what
  each project sends it. A project cannot choose a cooldown below 5 seconds or
  turn it off; a server can still set `GATEWAY_EMAIL_SEND_COOLDOWN_SECONDS=0`
  for its own default. **Deployments that let people create their own projects
  (`console.self_service_projects`) should set a minimum for
  `cooldowns.email_send_seconds` in `GATEWAY_PROJECT_POLICY_BOUNDS`**, for
  example `{"cooldowns.email_send_seconds":{"min":60}}`: the least a project
  may choose is otherwise 5 seconds, and with many projects the mail one
  address can receive is the sum of what each sends it. Do the same for
  `cooldowns.signup_email_seconds` and `cooldowns.phone_code_seconds` if you
  want the same limit on sign-up emails and phone codes.
- **The in-memory trackers are held per project.** The cooldowns and the guess
  budget keep each project's keys in a store of its own (10,000 keys), and at
  most 200 projects' stores at once, so a busy or hostile project can forget
  only its own keys and never another project's spent budget or cooldown. When
  more projects than that are active, the store of the least recently active
  project is dropped.
- The directory lookup reads the credential's project's
  `login.require_verified_email`, not the server's. A project whose policy cannot
  be read is held to requiring a verified address.

### Migration

`0092` (SQLite `0046`) replaces one function (a trigger in SQLite) so that a
change to `sessions`, `lifetimes` or `cooldowns` does not revoke a project's
delegated non-human identity grants, as the other sections that delegation
never reads do. A grant's end is stored when the human approves it, and the
live session lifetime is only ever read against that end, so raising a
project's lifetime never extends a grant already issued, and lowering it ends
grants sooner. A change to `login.source` alone, which is what the step below
writes, is ignored the same way, so the first boot after the upgrade does not
revoke any delegated grant; any other change to `login` still revokes. It
rewrites no row and takes no table lock.

### What happens to existing projects

One-time steps of their own, recorded as `host_default_sources.login`,
`host_default_sources.sessions`, `host_default_sources.lifetimes` and
`host_default_sources.cooldowns` (each source setting has its own step, so a
database that already ran the others still runs these), each with its own start
time in `<step>_cutoff` and the same rules as those steps, record
`source: host_default` in each of
`login`, `sessions`, `lifetimes` and `cooldowns` for a project that has not
chosen a source, **only for a section where the server runs with a value
different from the compiled default**: a server with every `GATEWAY_*` value on
its default changes nothing here. It writes a `project_config_updated` audit event
for each project it changes. Projects created after the upgrade start at `none`.

The host's own projects (the default, developer and staff projects) take the
server's values for each of these sections that names no `source`, with or
without a stored config, by the same rule (`sourceForProject`) as every other
setting with a source. A section of one that names a source keeps it.

A project that does not get `host_default` now runs on the compiled defaults,
which are the same as the server's own defaults: verified email required,
password and passkey sign-up, passwordless sign-up and password reset on, 15-minute
access tokens, 7-day refresh tokens, a lockout after 5 failures for 15 minutes.
Check that nothing in your deployment relied on a project differing from them.

### Go API

`service.NewDirectoryService` takes the server's configuration and a
`ProjectScopeReader` where it took a `requireVerifiedEmail` bool.
`ProjectScope`, `ResolvedProject` and `AdminProject` gain the `Sessions`,
`Lifetimes` and `Cooldowns` sections. `ProfileService` gains `WithServerConfig`
and `WithActiveProjects`.

## Next — v6.2.0: per-project integrations and write-only secrets (migrations `0088_add_upgrade_steps` and `0097_exempt_links_from_non_human_identity_revocation`, schema 97; SQLite `0048`; additive; `GATEWAY_TEMPLATEMSG_OWNERS_MAY_CHOOSE_HOST_DEFAULT`, `GATEWAY_EMAIL_OWNERS_MAY_CHOOSE_HOST_DEFAULT`, `GATEWAY_BRANDING_OWNERS_MAY_CHOOSE_HOST_DEFAULT`, `GATEWAY_LINKS_OWNERS_MAY_CHOOSE_HOST_DEFAULT`; **`GATEWAY_QR_LOGIN_BASE_URL` removed**; a `whatsapp` block in `phone`, `source` and `smtp` in `email_delivery`, new `branding` fields and a `links` section in `config_json`; a `source` on every OAuth provider and a `prompt` on Google and Microsoft in `config_json`; **`GATEWAY_OAUTH_HUB_SHARING` is replaced: it is read once by the upgrade and then ignored with a warning (a server with no control plane refuses to boot with it)**; additive fields `source` and `prompt` on `ProjectOAuthProviderConfig`; four additive RPCs; four audit events; **a project that has not chosen an email source sends no email; behaviour changes for email branding, the TOTP issuer and the addresses in emails and QR codes**)

Each project can now bring its own delivery configuration, and **projects share
nothing with the host by default**. The design is
[ADR-0027](adr/0027-project-integrations-and-secrets.md). This release moves
the WhatsApp phone-code sender and email; every other integration follows the
same mechanism.

### What changes

- Every integration has a per-project `source`: `none` (the default), `project`
  (the project's own settings and secrets) or `host_default` (the server-wide
  settings). With `none`, the feature is off for the project and a send is
  refused and audited as `project_delivery_refused` with a reason. A refusal
  never falls back to another source.
- For the WhatsApp sender, `phone.whatsapp` holds `source`, `phone_number_id`
  and `code_button`. The access token is a **write-only secret**, set through
  `AdminSetProjectSecret` (operator) or `SetProjectSecret` (console owners and
  admins, who need a recent sign-in, a live session that proved a second
  factor, and the secret's section, here `phone`, among
  `console.owner_editable_settings`). `UpsertProjectConfig` refuses a config
  that carries a secret and keeps the stored one. **A config write that spells
  one key more than one way, at any depth and ignoring case (`"phone"` and
  `"Phone"`, or a key repeated), is now refused with `INVALID_ARGUMENT`**, for
  `UpsertProjectConfig` and a project owner's `UpdateProjectSettings` alike:
  the parser reads the last spelling, and a check that read the first could
  be walked around. Write each key once. Its name is
  `phone.whatsapp.access_token`. An empty value clears it. A read shows only
  whether it is set and when; no API, log line or audit event carries the
  value. `AdminListProjectSecrets` and `ListProjectSecrets` list the status.
- `GATEWAY_PROJECT_SECRETS_KEY` is required to set or use a project secret,
  as it already is for other per-project secrets. Without it the RPCs answer
  `FAILED_PRECONDITION` and a send from a project's own sender is refused.
- `GATEWAY_TEMPLATEMSG_OWNERS_MAY_CHOOSE_HOST_DEFAULT` (default `false`)
  decides whether project owners may choose `host_default` themselves. By
  default only the operator can assign a project to the host's sender.
- Email has the same switch. `email_delivery.source` is `none` (the
  default), `project` or `host_default`. With `project`, the project's own
  SMTP server is `email_delivery.smtp`: `host`, `port` (25, 465, 587 or 2525),
  `tls_mode` (`starttls`, the default, or `implicit` for port 465; there is no
  unencrypted mode), `username` and `from`. Its password is the write-only
  secret `email_delivery.smtp.password`, set the same way as the WhatsApp
  token. The host must be a bare host name or IP address and the port one the
  guard lists; what the host resolves to is judged when the server connects.
  `email_delivery.disabled` still switches email off whatever the source.
  `GATEWAY_EMAIL_OWNERS_MAY_CHOOSE_HOST_DEFAULT` (default `false`) lets
  project owners choose `host_default` themselves.
- **A project that has not chosen an email source sends no email**, and every
  flow that needs one answers as it does for `email_delivery.disabled`. The
  host's own projects are the exception, by the one rule every source setting
  follows (`sourceForProject`): the default project (`GATEWAY_DEFAULT_PROJECT_ID`,
  which has no stored config), the developer project (`GATEWAY_DEVELOPER_PROJECT_ID`,
  whose accounts are the console's, so its invitations and resets) and the staff
  project (`GATEWAY_STAFF_PROJECT_ID`) send through the host's relay where they
  chose no source. A source they chose, or `email_delivery.disabled`, wins.
- The connection to a project's own SMTP server goes through the outbound
  address guard (below): the name is resolved as the connection is made and an
  address on a private network is refused unless
  `GATEWAY_OUTBOUND_ALLOW_CIDRS` allows it. The server's own relay is not
  guarded. A self-hosted setup whose projects use an internal mail relay lists
  its range there. The transport takes an `email.Dialer`, `app.Deps.SMTPDialer`
  when set, else the guard; a transport built with none refuses every project's
  own server (`project_delivery_refused`, `smtp_unguarded`) and never dials
  directly.
- **A secret is kept for the destination it was entered for.** The SMTP
  password is bound to `email_delivery.smtp.host`, `port`, `tls_mode` and
  `username`: it opens only while they are as they were, a write that changes
  one while the password is stored and `source` is `project` is refused
  (`INVALID_ARGUMENT`), and setting the password is refused until all four are
  set, so it is entered after the server. To move to another server, clear the
  password (or set `source` to `none`), change the settings, and set the
  password again; setting it needs the console's second factor. A login with no
  password yet is saved and sends nothing (`project_secret_unavailable`) until
  the password is set. Other secrets declare `BoundTo` the same way
  (ADR-0027); the WhatsApp token declares none.
- Sends to a project's own SMTP server are limited to four in flight per
  server and ten seconds each; one over its share is refused at once and
  audited as `project_delivery_refused` (`smtp_busy`).
- New audit events: `project_secret_set`, `project_secret_cleared` and
  `project_delivery_refused`.

### What happens to existing projects

A one-time step at boot, recorded in the new `upgrade_steps` table (migration
`0088_add_upgrade_steps`), keeps existing projects working. It sets
`phone.whatsapp.source` to `host_default` for a project **only if** the host
has a server-wide WhatsApp sender configured
(`GATEWAY_TEMPLATEMSG_WHATSAPP_PHONE_NUMBER_ID` and `GATEWAY_TEMPLATEMSG_WHATSAPP_ACCESS_TOKEN`) and the project
already lists `message` in `phone.channels` with no source chosen. It sets
`email_delivery.source` to `host_default` for a project **only if** the host
has a mail relay (`GATEWAY_SMTP_*`, or a transport an embedder supplied), the
project has not switched email off and it has not chosen a source. It writes a
`project_config_updated` audit event for each project it changes. Projects
created after the upgrade start at `none`. A host with no server-wide sender
changes nothing.

It is a Go step and not a SQL migration because the host's configuration is
in the server environment, which SQL cannot see. A failed step is retried at
the next boot; one that succeeded never runs again.

The step reaches only projects **created before it first began**. That moment
is recorded once (the `host_default_sources_cutoff` row of `upgrade_steps`) and
kept by every retry and every replica, so a project a new replica creates
while a rolling upgrade is still going starts at `none` and is never adopted.
A project an *old* replica creates after that moment is not adopted either:
give it its source by hand. The cutoff compares the replicas' clocks.

A project whose stored config does not parse cannot be read, so it is skipped:
the step records `project_config_updated` with `success: false` and the reason
`host_default_adoption_skipped_unparseable_config` for it, logs
`host_defaults_adoption_skipped_projects` at error with the project ids (never a
config), and is **not** recorded as finished. Repair the config and restart: the
step runs again, adopts the project, and finishes once none is skipped. A boot
that adopted projects logs `host_defaults_adopted` (named
`host_default_senders_adopted` in pre-release builds of this version).

### OAuth providers: a `source` per provider, and `GATEWAY_OAUTH_HUB_SHARING` replaced

The OAuth providers follow the same mechanism. Before, `GATEWAY_OAUTH_HUB_SHARING`
let **every** project with no provider of its own use the host's
`GATEWAY_OAUTH_*` providers, through the central hub. Now each provider block in
`oauth` has a `source` (`project`, `host_default` or `none`), and a non-default
project uses the host's provider only when its source for that provider is
`host_default`, which only the operator assigns (the `oauth` section is above
what owners can edit, and no server setting lets them). A non-default project
with no block for a provider has `none`. The host's own projects (the default, developer and staff
projects, the rule every setting with a source follows) take the host's provider
with no block for it, and can say `none`.
Details are in [docs/oauth.md](oauth.md).

- `source: none` also turns native sign-in off for the provider.
- Google and Microsoft blocks take a `prompt` (`select_account`, `login` or
  `consent`). It replaces `GATEWAY_OAUTH_PROMPT` for the project's users,
  through the host's client and its own alike; a project's own client sent none
  before and still sends none unless it sets one.
- A block with `source` `host_default` or `none` needs no client. Writing
  `source: project`, or a block with a half-filled client, is refused unless it
  is complete; Google, Microsoft and Apple also accept `native_audiences` alone
  (native sign-in only), as such blocks always have. A `prompt` on any provider but Google and Microsoft is refused.
- `ProjectOAuthProviderConfig` gains `source` (24) and `prompt` (25), and
  `AdminSetProjectOAuthProvider` audits the source it set.

**What happens to existing projects.** A second one-time step, recorded as
`host_default_sources_oauth` (its cutoff `host_default_sources_oauth_cutoff`,
with the same rules as the step above: only projects created before it first
began, unparseable configs skipped and audited, retried until none is skipped),
runs at the first boot of this version. Its name is its own, so a database that
already ran `host_default_sources` still runs it. **Only with
`GATEWAY_OAUTH_HUB_SHARING=true`**, it sets `oauth.<provider>.source` to
`host_default` for each provider the host has configured, on each project that
has no block of its own for that provider and has not chosen a source, and writes
`project_config_updated` for each project it changes (one event per project).
With the setting off, which is the default, no project was using the host's
providers, so none is given them. Projects created afterwards start at `none`.

**The setting is then spent and ignored.** The boot that runs the step reads it;
once the step is recorded, every later boot, including the other replicas of
the same rolling upgrade, ignores it and logs `oauth_hub_sharing_ignored` at
warn level, so no replica crash-loops while the rollout finishes. Ignoring it is
safe: it could only widen sharing, and each project's sharing is now in its own
config. A server with no control plane (the memory driver) has no projects to
share with, so the setting never meant anything there, and it refuses to boot
with it on. **Remove `GATEWAY_OAUTH_HUB_SHARING` from the environment once the
upgrade has finished.**

A project that borrowed a host provider under a custom
`GATEWAY_OAUTH_OIDC_PROVIDER_KEY` other than `oidc` is not given it: a project
can name only the five built-in provider keys, so assign `oauth.oidc` by hand if
the host's OIDC provider is registered as `oidc`, or give the project its own.

### To move a project to its own number

1. Set the project's `phone.whatsapp.source` to `project` and its
   `phone_number_id`, then set the token with `SetProjectSecret`. Setting
   `source` to `project` before both are present is refused. So is listing the
   `message` channel without `phone.message_language`: a project's own sender
   never uses the server's language.
2. Or, to keep the host's number, leave `host_default`. To stop a project
   sending, set it to `none`.

### Passkey relying party, CORS origins and age rules

Four more server-wide settings used to reach every project and now reach only
the projects that take them. Each has a per-project `source` in `config_json`
(`none`, `project` or `host_default`, as above), and the server's value is only
the host default:

| Setting in `config_json` | The server's value it takes with `host_default` |
| --- | --- |
| `passkey.source` | `GATEWAY_PASSKEY_RP_ID`, `GATEWAY_PASSKEY_ORIGIN`, `GATEWAY_PASSKEY_RELYING_PARTIES` |
| `cors.source` | `GATEWAY_ALLOWED_ORIGINS` |
| `age_gate.source` | `GATEWAY_AGEGATE_REQUIRE_DOB`, `GATEWAY_MINOR_DATA_MINIMIZATION` |
| `jurisdictions.source` | `GATEWAY_AGEGATE_CHILD_MAX_AGE`, `GATEWAY_AGEGATE_ADULT_AGE` |
| `guardian.source` | `GATEWAY_GUARDIAN_STEPUP_ALLOW_NO_PASSWORD` |

What changes for a project that does **not** take the host default:

- **Passkeys.** The project has no passkeys until it names its own relying
  party in `passkey` (`rp_id`, `origin`, and optionally `rp_name`, which
  defaults to `rp_id`). The `rp_id` must be a registrable parent of one of the
  project's **verified auth domains**, and `origin` an `https` origin on that
  `rp_id` whose host is itself a verified auth domain or a subdomain of one.
  A passkey works wherever its `rp_id` does, so an `rp_id` is also refused when
  it is the host's relying party (`GATEWAY_PASSKEY_RP_ID`, or the `rp_id` of an
  entry in `GATEWAY_PASSKEY_RELYING_PARTIES`) or a parent of it, or when it is,
  or is a parent of, a verified auth domain of **another project**: projects
  share no passkeys. `GATEWAY_PASSKEY_RP_ID` must be a lower-case DNS name,
  as the `rp_id` of a `GATEWAY_PASSKEY_RELYING_PARTIES` entry already had to
  be, and **the server refuses to boot with any other spelling** (for example
  `Example.com`); the comparison with a project's `rp_id` ignores case in any
  event. `passkey.source: none` means the project has no passkeys: an `rp_id`
  or `origin` beside it is refused when written, and a stored one is not
  served. (An empty source beside an own `rp_id` is still the project's own
  relying party, as before.) A write that breaks any of this is refused,
  whether it comes from the operator or from the console. A stored block that no longer
  holds (for example after a domain is removed, or after another project
  verifies a domain under the `rp_id`) gives the project no passkeys at the
  next ceremony. That is logged as `passkeys_unavailable` at warn
  level; a project that never set a relying party is logged at debug level. A
  `host_default` project cannot also set `rp_id` or `origin`. Each replica
  caches a project for `GATEWAY_PROJECT_RESOLUTION_CACHE_TTL_SECONDS` (default
  30) and nothing invalidates the cache sooner, so a domain that is unverified
  or removed stops bounding the relying party, and a domain another project
  verifies stops its passkeys, on a replica up to that long afterwards.
- **CORS.** The project's `cors.allowed_origins` are matched against its own
  requests only, and the server's `GATEWAY_ALLOWED_ORIGINS` is added only with
  `cors.source` set to `host_default`. A request, including a preflight, from
  an origin that is not allowed for the project now gets **no**
  `Access-Control-*` headers at all; a preflight from a non-admitted origin
  used to receive the allow-method and allow-header lists.
- **Age gate.** The server's date-of-birth requirement and data minimization
  apply only with `age_gate.source: host_default`. A project asks for them
  itself with `age_gate.require_dob` and `age_gate.minor_data_minimization`.
  A project with no `jurisdictions` thresholds of its own classifies with the
  compiled-in 12 and 18; the server's tuned thresholds apply only with
  `jurisdictions.source: host_default`.
- **Guardians.** A guardian with no password must prove a passkey unless the
  project takes `guardian.source: host_default` and the server allows it.

New settings, each `false` by default: `GATEWAY_PASSKEY_OWNERS_MAY_CHOOSE_HOST_DEFAULT`,
`GATEWAY_CORS_OWNERS_MAY_CHOOSE_HOST_DEFAULT`,
`GATEWAY_AGEGATE_OWNERS_MAY_CHOOSE_HOST_DEFAULT` (age gate and jurisdictions)
and `GATEWAY_GUARDIAN_OWNERS_MAY_CHOOSE_HOST_DEFAULT`. Without them only the
operator can assign `host_default`; a project's owners can still choose
`none` or `project`.

Each of these settings has its own boot step, like the WhatsApp sender's, so
a deployment keeps behaving as it did, and a database that already ran the
earlier steps (`host_default_sources`, `host_default_sources.idv_required`)
still runs these: `host_default_sources.cors`, `.passkey`, `.age_gate`,
`.jurisdictions` and `.guardian` in `upgrade_steps`, each with its own cutoff
(`<step>_cutoff`). For each setting the host has configured (allowed origins
set; a relying party other than the development one; a date-of-birth rule or
data minimization on; age thresholds other than 12 and 18 with the gate on; the
passwordless guardian exception on) a step sets `host_default` on every project
**created before it first began** that has no source chosen, **except** a
project with its own `passkey.rp_id` or `origin`, its own `jurisdictions`
thresholds, or `guardian.require_step_up`, which already did not use the host's
value. Each project changed gets a `project_config_updated` audit event naming
the settings. A project whose stored config does not parse is skipped, audited
and logged by id, and keeps the steps pending until its config is repaired.

The host's own projects, the default (`GATEWAY_DEFAULT_PROJECT_ID`), developer
and staff projects, take the host default for every one of these settings
whose stored source is empty, however a request reaches them: by the
unclaimed-host pin, their key or their auth domain. One rule decides it for
every setting (`sourceForProject`). A source an admin of such a project set
(`none`, `project` or `host_default`) is their choice and stays, so the host
default never overrides it; a passkey relying party it names itself is kept. A
deployment with no control plane takes every host default too. A project
created afterwards starts at `none`.

**Check before upgrading.** A project that already has its own passkey
relying party and no verified auth domain under the `rp_id` will have no
passkeys after the upgrade. Verify the domain, or move the `rp_id` under one
that is verified, first.

### Go API

`service.ProjectConsoleDeps` gains `Secrets` and `ServerConfig`;
`identityserver` deps gain `UpgradeSteps` through the repository driver. No
existing function changes shape.

### Branding is per project

Email branding and the authenticator issuer no longer reach a project from the
server unless the project chose them. `branding.source` is `none` (the
default), `project` or `host_default`, the same switch as above.

- With `none` or `project`, a project shows only its own `branding`
  fields. The `GATEWAY_EMAIL_BRAND_*` values, `GATEWAY_EMAIL_LIST_UNSUBSCRIBE`
  and `GATEWAY_TOTP_ISSUER` are not used for it. An unset From is the mail
  transport's own address (`GATEWAY_SMTP_FROM`).
- With `host_default`, the server values fill only the fields the project
  leaves empty. A product's `branding` block follows its project's source and
  cannot set one. The default project (`GATEWAY_DEFAULT_PROJECT_ID`), the
  developer project and the staff project are the host's own: they take the
  server values unless they chose another source, even with no stored config. A deployment with no project resolved keeps the
  server values as before.
- `GATEWAY_BRANDING_OWNERS_MAY_CHOOSE_HOST_DEFAULT` (default `false`) lets
  project owners choose `host_default` themselves in the console.
- New `branding` fields, also available per product: `list_unsubscribe`
  (the `List-Unsubscribe` header; up to three `<mailto:...>` or `<https://...>`
  entries), `terms_url` and `privacy_url` (https; every email links to them
  when set) and `totp_issuer`. There is no server value for the two legal
  pages. The issuer is, in order, the product's issuer, the project's issuer,
  the server's issuer under `host_default` (so a project that adopted the
  server's defaults keeps the label its accounts are enrolled with, whatever
  its product name), the product name, the project name, then the neutral
  default `Identity`. A name is used only when it is a valid issuer: one with a
  colon, a space at either end, a control character or more than 64 bytes is
  skipped. It no longer falls back to the server's
  `GATEWAY_TOTP_ISSUER` for a project that did not choose it, so the
  authenticator label of such a project changes the next time someone enrols.
  Accounts already enrolled keep the label they have.
- `branding.email_from` must be a bare address whose domain is one the project
  has verified as an auth domain, or a subdomain of one. A new or changed value
  on another domain is refused at write time, by the operator as by an owner. A
  value stored before the upgrade is kept until it is changed.
- `GATEWAY_EMAIL_LIST_UNSUBSCRIBE` and `GATEWAY_TOTP_ISSUER` are checked at
  boot against the same rules; an invalid value stops the server.
- The `branding` section is now editable by project owners in the console, like
  the other sections an operator allows them. That includes
  `branding.email_link_base_url`, under the link-base rules below.

For an existing deployment: a one-time step of its own, recorded as
`host_default_sources.branding` (so a database that already ran the steps
before it still runs it, with a cutoff of its own), sets `branding.source` to
`host_default` on every existing project **only if** the host has any of the
values above configured, so those projects look as they did. It writes a
`project_config_updated` audit event for each project it changes. Projects
created later start at `none`, and a project created after the first boot that
ran any step is not adopted (the cutoff above). A host with no branding
configured changes nothing. To give a project its own look, set its fields and `source` to
`project` or `none`.

### Links are per project

The addresses the server puts in emails and QR codes no longer reach a project
from the server unless the project chose them. A new `links` section holds
`source` (`none`, the default, `project` or `host_default`, the same switch as
above) and three addresses: `app_base_url`, `tenant_invitation_page_url` and
`tenant_members_page_url`. `branding.email_link_base_url`, also settable per
product, is the base of the password-reset and email-verification pages.

- A link to the app (magic link, email change, account set-up, tenant
  invitation) and the cross-device sign-in QR code are built on, in order, the
  project's `links.app_base_url`, its primary auth domain, then
  `GATEWAY_APP_BASE_URL` **only under `host_default`**. A project with none of
  them has no address to link to: the send is refused (a console call answers
  `FAILED_PRECONDITION` with `link_base_unavailable`; a password reset still
  answers as for any account, so it reveals nothing, and sends nothing). No
  token is stored for a link that is not sent.
- `GATEWAY_EMAIL_LINK_BASE_URL`, `GATEWAY_TENANT_INVITATION_PAGE_URL` and
  `GATEWAY_TENANT_MEMBERS_PAGE_URL` are host defaults, used only under
  `host_default` and only for the fields the project leaves empty. Before, the
  email link base applied to every project without one of its own. A
  tenant-members notice has no Open Members button without a page.
- **`GATEWAY_QR_LOGIN_BASE_URL` is removed** and no longer read. A QR code now
  follows the app base above. Remove the variable from your environment;
  a deployment that set it to something other than `GATEWAY_APP_BASE_URL`
  should set `links.app_base_url` on the projects concerned instead.
- `GATEWAY_LINKS_OWNERS_MAY_CHOOSE_HOST_DEFAULT` (default `false`) lets project
  owners choose `host_default` themselves in the console. The `links` section
  and `branding.email_link_base_url` are editable by owners in the console, like
  the other sections an operator allows them. An operator who does not want
  owners to move these addresses removes `links` and `branding` from
  `console.owner_editable_settings` (`branding` also holds the look of the
  emails; removing it takes that from owners too).
- Every address takes the rules of `GATEWAY_EMAIL_LINK_BASE_URL`: an absolute
  `https` URL (`http` for a loopback host only), no userinfo, query or
  fragment, at most 2048 bytes. Another value is refused at write time.
- Moving a link base (setting, changing or clearing one of the four addresses,
  or a product's page base) is held, in the console, to what setting a
  project secret is: **only a project's owner** can do it (an admin gets
  `PERMISSION_DENIED`), with a recent sign-in (`FAILED_PRECONDITION`,
  `reauthentication_required`) from a live session that proved a second factor
  (`FAILED_PRECONDITION`, `second_factor_required`), because where reset and
  verification links point decides who receives the tokens that take an
  account over. An edit that moves no base needs none of this. A move is audited as the new
  `project_link_base_changed` event (the path, the old and the new address,
  who changed it; the event's target is the project) and sends a notice that
  names the path, not the address, to every owner of the project and to the
  account that made the change. The operator's write is audited the same way.
  Changing `source` alone is not a move.
- The default project, the developer project and the staff project are the
  host's own: they take the host's values unless they chose another source,
  even with no stored config. This is for **every** host default, not only
  links: the developer and staff projects now take the WhatsApp sender and the
  branding defaults too, as the default project already did. That is intended,
  since they are the host's own projects and not another party's. A deployment
  with no project resolved keeps the server values as before.

Migration `0097` (SQLite `0048`) adds `links` to the settings sections whose
change does not revoke delegated non-human identity grants, as `branding` is:
delegation never reads an address an email points at. It replaces one function
(a trigger on SQLite) and is reversible.

For an existing deployment: a one-time step of its own, recorded as
`host_default_sources.links`, sets `links.source` to `host_default` on every
existing project **only if** the host has any of the values above configured
(an app base other than the built-in `http://localhost:9002`, an email link
base, an invitation page or a members page), so those projects keep their
links. It writes a `project_config_updated` audit event for each project it
changes. Like the other steps it has a cutoff of its own, recorded at the first
boot that ran it: a project created after that boot is not adopted. Projects
created later start at `none`; to give one its own links, set its addresses and
`source` to `project` or `none`.

## Next — outbound address guard (`GATEWAY_OUTBOUND_ALLOW_CIDRS` and `GATEWAY_OUTBOUND_NAT64_PREFIXES`, default empty; no migration; **behaviour change for a project whose own provider endpoints are not public**; new Go package `pkg/netguard`)

The server now refuses to connect to a non-global address on behalf of a
project. Every call to a URL a project supplied (today: the token, JWKS,
userinfo and discovery URLs of a project's own Google, GitHub and OpenID
Connect providers, including their host clients) resolves the name and checks
the address that answered as the connection is made, so a name that later
resolves somewhere private (DNS rebinding) is refused too. Refused are
loopback, private (RFC 1918, unique-local), link-local (including the
`169.254.169.254` metadata address), carrier-grade NAT, multicast,
unspecified, documentation and reserved ranges, and IPv6 forms wrapping those
(IPv4-mapped, NAT64, 6to4). The client follows no redirects and ignores the
environment's proxy settings. Endpoints set in the server's own environment are
the operator's and are not guarded: the server's own SMTP relay, and until
v8.0.0 the providers of `GATEWAY_OAUTH_*` too. Webhook deliveries are guarded too, from v6.2.0 (see the webhook
entry above).

**If a project's provider is on a private network** (a self-hosted identity
provider, a test double on loopback), its sign-in now fails, and the server's
log names the address. Set `GATEWAY_OUTBOUND_ALLOW_CIDRS` to the narrowest
ranges that cover it, for example `10.20.0.0/16`. The list is separated by
commas or whitespace, each entry a CIDR with no host bits set; `/0` and a
malformed entry stop the server at boot.

**If your network translates IPv6 to IPv4 with its own NAT64 prefix**, list it
in `GATEWAY_OUTBOUND_NAT64_PREFIXES` (separated by commas or whitespace; each an
IPv6 CIDR of length /32, /40, /48, /56, /64 or /96, no host bits set). The guard
judges an address in a NAT64 prefix by the IPv4 address inside it, and knows
only the well-known `64:ff9b::/96` unless told; without the setting an address
in your own prefix that wraps a private IPv4 address looks public.

**A refusal no longer shows the address to the caller.** The sign-in is
answered `unavailable` with a generic message; the address and the reason are
in the server's log (`oauth_provider_endpoint_refused`).

**The Play Integrity client now uses the guarded client and a pinned token
endpoint.** Its OAuth token URL must be `https://oauth2.googleapis.com/token`:
a service-account key whose `token_uri` names anything else is refused when the
verifier is built, for the default project and for a project's own key alike.
Its HTTP client (token exchange and verdict decoding) is the guarded one, so it
no longer follows redirects or uses the environment's proxy settings; an
operator who reached Google through an HTTP proxy for Play Integrity must give
the server direct egress to `googleapis.com`.

**A provider that answers with a redirect** (for example a JWKS URL that
redirects to a CDN) now fails where the redirect was followed before. Point the
project at the final URL.

Saving a project's config now also refuses a URL that embeds credentials
(`https://user:pass@host/`) or carries a port outside 1-65535, and no longer
repeats the rejected URL in its error.

### Go API

`pkg/netguard` is new: `Policy` (`NewPolicy`, `Check`), the `Dialer` it builds
(`DialContext`, `DialSMTP`), `NewHTTPClient`, `SMTPPorts`, and the validators
`ParseCIDRs`, `ParseNAT64Prefixes`, `ValidateHTTPSURL`, `ValidateHost` and
`ValidatePort`. `config.Config` gains
`OutboundAllowCIDRs`, `OutboundNAT64Prefixes` and `OutboundPolicy`.
`playintegrity.New` refuses a service-account key whose `token_uri` is not
Google's token endpoint, and its default HTTP client is the guarded one.

## Next — every refused call is logged with a stable reason code (no schema, wire or configuration change; **five log messages are replaced: `refresh_token_replay_detected`, `oauth_login_refused`, `hosted_oauth_csrf_mismatch`, `hosted_oauth_provider_mismatch` and `hosted_oauth_project_mismatch`**; Go API: `middleware.NewProjectScopeGuard` and `middleware.NonHumanIdentityGate` take a logger, and `pkg/jwt` exports `ErrTokenExpired`, `ErrTokenAudience` and `ErrTokenPurpose`)

A refused token refresh, tenant selection, provider sign-in, non-human
identity sign-in, and a request the auth middleware refuses, now each write
one structured `warn` line with a stable `reason` code, so "why was this
caller refused" is a search on `reason` and not on error text. Two messages
carry them: `auth_refused` from the HTTP middleware (a missing, invalid,
expired, foreign-audience or purpose token, a tenant the token names that
is not accepted, an ended session, a token issued for another project, a
non-human identity on a call it may not make) and `rpc_refused` from the
services (the refresh, the tenant a refresh selects, the provider sign-in,
and the non-human identity's own refusals). The fields are `reason`,
`project_id`, `tenant_id`, `user_id`, `session_id`, `path`, `provider`,
`gate` and `trace_id`, each left out when unknown. No line carries a token,
a refresh token, a one-time code or a password, and a token that fails
verification is not read for who it claims to be. Every reason, with what
it means, is on the docs site under *Operations > Observability >
Refusals*; a code never changes meaning.

Not every refusal has a code yet: password, passkey, second-factor,
email-code and magic-link sign-ins, account merges, SCIM, and the admin
API's refusals of a non-human identity keep the logs and audit events they
had.

The process samples its log by message, which would let a flood of one
refusal drop another's line, so the two refusal messages are left out of that
sampling. The refusals a caller with no credential can cause at will
(`missing_bearer`, `token_invalid`, `token_expired`, `token_audience`,
`token_purpose`, `refresh_token_missing`, `refresh_token_invalid`,
`oauth_state_invalid`, `oauth_code_invalid`, `code_exchange_failed`,
`malformed`, `assertion_invalid`, `key_unknown`, `rate_limited`) are sampled
instead by message and reason, 100 a second and then one in 100. Four
reasons that are the only record of an attempt but that the same caller can
cause (`token_project_mismatch`, `session_revoked`, `oauth_csrf_mismatch`,
`oauth_provider_mismatch`) have a larger budget of their own, 1000 a second
and then one in 1000, never shared with another reason. Every other reason, a
replayed refresh token among them, is always written. The logged `path` is cut
at 256 bytes and the logged `provider` at 64.

Nothing a client sees changes: the same errors, codes and messages answer
the same calls. The reasons the audit trail already records for these
refusals (`refresh_token_replay`, `call_not_allowed`, the non-human identity
assertion reasons, the provider sign-in reasons and the others it names) are
the same strings in the log, from one list.

**If you alert on, or dashboard, a log message, move to the reason.** Five
lines each described one refusal under a name of their own and are replaced
by the one structured line:

| Was | Now |
| --- | --- |
| `refresh_token_replay_detected` | `rpc_refused`, `reason` `refresh_token_replay` |
| `oauth_login_refused` | `rpc_refused`, `reason` `provider_address_is_a_recovery_email` or `provider_address_does_not_prove_account` |
| `hosted_oauth_csrf_mismatch` | `rpc_refused`, `reason` `oauth_csrf_mismatch` |
| `hosted_oauth_provider_mismatch` | `rpc_refused`, `reason` `oauth_provider_mismatch` |
| `hosted_oauth_project_mismatch` | `rpc_refused`, `reason` `oauth_project_mismatch` |

The audit events for these refusals are unchanged. The diagnostic lines that
carry a store's error (`token_tenant_lookup_failed`,
`tenant_selection_lookup_failed`) stay as they were, beside the refusal line
that says the request could not be judged.

Go API: an embedder that builds the middleware chain passes the logger to
`middleware.NewProjectScopeGuard(logger)` and
`middleware.NonHumanIdentityGate(refusals, logger)`, and sets
`TokenTenants.Logger` for the auth middleware's refusals as it already did
for its tenant lookups (a nil logger records nothing). `pkg/jwt`'s
`VerifyAccessToken` now returns errors matching `ErrTokenExpired`,
`ErrTokenAudience` or `ErrTokenPurpose` for those refusals.

## Next — three unused settings removed (`GATEWAY_GRPC_PORT`, `GATEWAY_EMAIL_SERVICE_HOST`, `GATEWAY_EMAIL_SERVICE_PORT`; no behaviour change; `config.Config` loses three fields and a method (Go API))

`GATEWAY_GRPC_PORT`, `GATEWAY_EMAIL_SERVICE_HOST` and
`GATEWAY_EMAIL_SERVICE_PORT` are ignored and removed. The server never opened
a gRPC listener and never called an email service (mail goes out over SMTP),
so no value of these variables ever had an effect. A deployment that still
sets them boots as before; delete them from your environment or manifests at
your convenience.

### Go API

`config.Config` no longer has the `GRPCPort`, `EmailServiceHost` and
`EmailServicePort` fields or the `EmailServiceAddress` method. Nothing in this
module used them.

## Next — an invitation can carry a note from its inviter (migration `0087_add_tenant_invitation_note`, schema 87; additive; additive field `note` on `CreateTenantInvitationRequest`, `TenantInvitation` and `GetTenantInvitationResponse`; `MembershipService.CreateTenantInvitation` takes a `note` (Go API))

A tenant owner or admin who invites someone can now add a line of their own
to the invitation, such as "Your account will be jane@example.com". The
invitation email shows it under "A note from the inviter, in their own
words", and the invitation page reads it from `GetTenantInvitation`.

**Nothing changes for a caller that sends no note.** The email is the one it
was, the new `tenant_invitations.note` column holds `''` for every
invitation that exists, and the migration is a catalog-only change (a
constant default, a `lock_timeout` of ten seconds). It is Postgres only: no
other driver stores invitations. Roll back with the down migration, which
drops the column and the notes in it.

What a note is:

- **Untrusted text.** It is one line of plain text, at most 280 characters,
  held to the same rules as every name a human types: no control character,
  line break or invisible formatting character (the bidirectional
  overrides, the zero-width space and the line and paragraph separators
  included; the zero-width joiner and non-joiner stay, for emoji and
  scripts). A blank note is none. A refusal is `INVALID_ARGUMENT` and never
  repeats the note. The HTML email escapes it, the text email quotes it, and
  `note` on the page is for the page to escape: it is never markup.
- **No more authority than before.** A note changes nothing about who may
  invite or what an invitation gives: it never gives ownership, never more
  than the inviter's own role, and accepting it still asks whether the
  inviter may still give that role.
- **Judged after the caller's authority.** A caller who may not invite
  learns nothing from a refusal of the note, not whether it is valid and not
  how the tenant was made.
- **Not for every tenant or caller.** A tenant made through self-service
  `CreateTenant` takes no note (`FAILED_PRECONDITION`): its creator was not
  vetted, and its name stays out of the email for the same reason. A
  non-human identity writes none (`PERMISSION_DENIED`, audited as
  `tenant_admin_refused` with the reason `non_human_note`). A managed
  account's set-up link takes none (`INVALID_ARGUMENT`).

A resend is a new `CreateTenantInvitation` and carries the note its own call
passes: a note is never copied from the invitation it revokes.

Go API: `MembershipService.CreateTenantInvitation` takes `note` after
`role`; `TenantInvitation.Note` and `TenantInvitationView.Note` hold it.
Pass `""` for none.

## Next — v6.2.0: per-project limits, caps and retention (migration `0090_add_project_limits_settings`, schema 90; SQLite `0044`; additive; `GATEWAY_ACCOUNT_DELETION_GRACE_DAYS_MIN`/`_MAX`, `GATEWAY_ANONYMOUS_RETENTION_DAYS_MIN`/`_MAX`, `GATEWAY_EXPORT_MAX_AUDIT_EVENTS_MIN`/`_MAX`, `GATEWAY_RATE_LIMIT_HOST_WIDE_FACTOR`; `rate_limits`, `invitations`, `managed_help` and `retention` sections and two keys in `tenants` in `config_json`; **behaviour changes: rate-limit buckets are counted per project, and the anonymous retention sweep now covers every project**; `middleware.PathLimit.Allow`, `middleware.RateLimiter`, `ProfileService` and `app.Built` change shape (Go API))

Each project now has budgets, caps and a retention window of its own, and the
host's settings are the **ceilings** it tunes within.

### What changes

- **Rate limits are counted per project.** A limit's bucket was keyed by the
  client address alone, so one project being flooded spent the budget of every
  other project the same address called. It is now keyed by project and
  address (and the "username taken" answers by project and address too).
- **One address is also held across all projects together.** Every limit that
  is on keeps a host-wide bucket for the address beside the per-project one, at
  `GATEWAY_RATE_LIMIT_HOST_WIDE_FACTOR` times the limit (default 4), so an
  address cannot multiply the mail, SMS and password hashing the host pays for
  by spreading its requests over projects. It is checked first and needs no
  project, so over native gRPC an address over it is refused before the
  `x-project-key` it sent is looked up.
- **A project may tighten the limit of each customer-facing surface** in
  `rate_limits.<surface>_per_ip` (`login`, `signup`, `reset`, `verify`,
  `passwordless`, `phone`, `assurance`, `idv`, `invitation`, `username_taken`).
  The value is at most the host's `GATEWAY_RATE_LIMIT_<SURFACE>_PER_IP`, which
  stays the ceiling and is also what a project that chose none gets. Surfaces
  with no customer meaning (bootstrap, SCIM, the OpenID Connect token endpoint,
  non-human identities, the directory) stay the operator's alone.
- **Per-owner caps are the project's within the host's value.**
  `tenants.max_per_user` and `tenants.window_seconds`, `invitations.*` and
  `managed_help.*` may only be stricter than `GATEWAY_SELF_SERVICE_TENANTS_*`,
  `GATEWAY_TENANT_INVITATION_*` and `GATEWAY_MANAGED_HELP_*`: fewer, over a
  longer window, with a longer wait before inviting the same address again.
  They protect the mail the host's transport delivers, so the host's value is
  never exceeded.
- **Retention is the project's within a range the host sets.**
  `retention.account_deletion_grace_days`, `retention.anonymous_days` and
  `retention.export_max_audit_events` must lie within the new
  `GATEWAY_ACCOUNT_DELETION_GRACE_DAYS_MIN`/`_MAX`,
  `GATEWAY_ANONYMOUS_RETENTION_DAYS_MIN`/`_MAX` and
  `GATEWAY_EXPORT_MAX_AUDIT_EVENTS_MIN`/`_MAX`. A project that chooses none
  gets `GATEWAY_ACCOUNT_DELETION_GRACE_DAYS`,
  `GATEWAY_ANONYMOUS_RETENTION_DAYS` and `GATEWAY_EXPORT_MAX_AUDIT_EVENTS`,
  which must themselves lie within the range. A project's anonymous window can
  never fall to the refresh-token lifetime or below.
- **Operators with data-access or erasure obligations: set the floors.** The
  retention floors default to 1 (`GATEWAY_ACCOUNT_DELETION_GRACE_DAYS_MIN`,
  `GATEWAY_EXPORT_MAX_AUDIT_EVENTS_MIN`, `GATEWAY_ANONYMOUS_RETENTION_DAYS_MIN`),
  so until you set them a project's owners may cut the deletion grace period
  to one day and a person's data export to one audit event. If you must
  guarantee a grace period, or that an export includes at least a given number
  of events, to the people of every project, set
  `GATEWAY_ACCOUNT_DELETION_GRACE_DAYS_MIN` and
  `GATEWAY_EXPORT_MAX_AUDIT_EVENTS_MIN` to your legal floor before upgrading, since
  the `retention` section is editable by project owners by default, and set the `_MAX` values to your ceiling.
  Values already stored are never rewritten; one a floor later rules out is read
  as the floor.
- **Writes outside the bounds are refused** (`InvalidArgument`), whoever makes
  them, the operator included. Only the values a write changes are checked, so
  a host narrowing a range later does not make a project's other settings
  unwritable, and a stored value outside the narrowed range is read as the
  nearest end of it.
- **The anonymous retention sweep now covers every project.** It reaped the
  boot-default project only, so anonymous users of other projects accumulated.
  After the upgrade its first runs reap those whose last activity is older than
  their project's window (the host's `GATEWAY_ANONYMOUS_RETENTION_DAYS`, 30 days
  by default, for a project that chose none). A project whose window is 0 is
  skipped. A deployment that does not want
  that sets the project's `retention.anonymous_days` or, to keep them, the
  host's window to 0 before upgrading.
- The console's Settings page has an Organizations section for the caps and a
  "Limits and retention" page. Members may edit the new sections unless the
  developer project's `console.owner_editable_settings` leaves them out (a
  list that names its sections explicitly is not changed).

### Upgrading

The migration replaces the list of settings sections whose change does not
revoke delegated non-human identity grants (ADR-0016) with the four new
sections added, and writes no data. A project with none of these set gets the
host's value, so the behaviour of an existing deployment is unchanged apart
from the two corrections above. `GATEWAY_*_MIN` and `_MAX` default to 1 and to
the larger of 3650 days (grace), 10000 days (anonymous) or 10000 events
(export) and the host's own value, so nothing set today falls outside its
range. Boot refuses a range that is empty, or one the host's own value lies
outside.

### Go API

`middleware.PathLimit.Allow` takes the project's scope before the address
(`AllowHostWide` and `AllowProject` are its two halves, and `HostWide` the
host-wide limiter),
`middleware.RateLimiter` gains `AllowWithin`,
`ProfileService.WithAccountDeletionGraceDays` and `WithExportMaxAuditEvents`
become `WithHostBounds`, `service.DefaultAccountDeletionGraceDays` and
`service.DefaultExportMaxAuditEvents` move to `config`, and `app.Built` gains
`DefaultProjectID`.

## Next — v6.1.1: OpenID Connect provider hardening (migration `0086_add_oidc_authorization_requester`, schema 86; SQLite `0042`; additive; no API or configuration change; **behaviour changes for a deployment with `GATEWAY_OIDC_PROVIDER_ENABLED`**; `OIDCProviderRepository.CreateOIDCAuthorization`, `OIDCProviderService.ConfirmEndSession` and `jwt.VerifyOIDCLogoutTicket` change shape (Go API))

Four fixes to the provider of v6.1.0
([ADR-0026](adr/0026-openid-connect-provider.md), amended). Nothing changes
for a deployment that has not turned the provider on, beyond the migration.

**A sign-out confirmation counts only from the browser shown its page.**
An `id_token_hint` older than the immediate logout window still asks the
human to confirm, and on its own still ends nothing. The page now also sets
a `__Host-oidc-logout` cookie (`Secure`, `HttpOnly`, `SameSite=Strict`, five
minutes) whose secret the confirmation ticket is bound to, and the POST
must carry it. The POST must also say it came from the identity origin: by
its `Origin`, or by its `Referer` from a browser that sends no `Origin`. A
POST that says neither is refused 403, where v6.1.0 let it through. The page
now sends its origin as its referrer (`strict-origin`, never its URL), since
under `no-referrer` browsers post its form with `Origin: null`. A
confirmation page served by v6.1.0 and still open at the upgrade carries a
ticket with no browser binding; it is refused, and the human signs out
again from the application. Each confirmation page replaces the browser's
cookie, so with two sign-out pages open only the one opened last confirms;
the other answers 400.

**A decision takes only a sign-in made at or after its request.** The hosted page's
`GetOIDCAuthorization` and `DecideOIDCAuthorization` refuse, with
`reauthentication_required`, a token whose sign-in is older than the
authorization request, however recent, as v6.1.0 did only for
`prompt=login` and `max_age=0`. The hosted page already signs the human in
for every request, so it is unaffected. A page of your own that calls these
RPCs with a token it held before the application's request must sign the
human in again first.

**Pending requests are bounded per requester.** Besides the 10000 requests
a client may have awaiting a decision, at most 32 may come from one address
(an IPv6 caller's /64), so a few addresses cannot fill the client's bound
and turn everyone else's sign-in away. Past either, the application is
answered `temporarily_unavailable`. Many humans behind one shared address,
a carrier-grade NAT included, share one budget: more than 32 sign-ins to the
same application within ten minutes, left undecided, are refused until
those expire.

The requester is the client address the server resolves, so check that
`GATEWAY_TRUSTED_PROXIES` names exactly the proxies in front of the service.
With a proxy missing from it, every request through that proxy counts as
one address, and a busy application is soon answered
`temporarily_unavailable`. A request whose address the server did not
resolve is refused.

Each pending request records an unsalted SHA-256 digest of its requester's
address, only to count this bound. The digest is not a privacy protection;
an address is easily recovered from it. It is cleared when the human
decides, and the sweep deletes an unanswered request, digest and all, once
it expires.

**End-session bounds what it echoes.** `state` longer than 1024 bytes or
`post_logout_redirect_uri` longer than 2048 is refused with a bare 400, on
the request and on the confirmation's POST, instead of being put in a page
or a redirect.

### Migration

`0086_add_oidc_authorization_requester` adds `oidc_authorizations.requester_digest`
with a constant default, which PostgreSQL stores without rewriting the
table, and builds an index on it non-concurrently; the table holds only
authorizations not yet past their retention, so the build is short.
Requests pending at the upgrade count toward their client's total until
they expire, ten minutes at most, and toward no requester's share. Rolling
back drops the column and the index; v6.1.0 then bounds pending requests in
total only.

### Go API

- `OIDCProviderRepository.CreateOIDCAuthorization` takes an
  `OIDCPendingCaps` (`PerClient`, `PerRequester`) in place of one bound;
  `DefaultOIDCPendingCaps()` is the provider's. `OIDCAuthorization` gains
  `RequesterDigest`, which a new authorization must carry.
- `OIDCAuthorizationRequest` gains `ClientIP`.
- `OIDCProviderService.ConfirmEndSession` takes an `OIDCEndSessionConfirm`,
  whose `Browser` is the cookie's secret, and `OIDCEndSessionConfirmation`
  gains `Browser`.
- `jwt.OIDCLogoutTicket` gains `Browser`, the secret's digest, and
  `jwt.VerifyOIDCLogoutTicket` takes the digest to match.

## Next — v6.1.0: OpenID Connect provider (migration `0085_add_oidc_provider`, schema 85; SQLite `0041`; additive and off by default; `GATEWAY_OIDC_PROVIDER_ENABLED`, `GATEWAY_OIDC_PROVIDER_PER_IP`, `GATEWAY_OIDC_PROVIDER_TOKEN_PER_IP`; an `oidc_provider` section in `config_json`; additive RPCs; nine audit events)

A project can now be an OpenID Connect provider for the applications it
registers, such as Grafana or Gitea, so they sign people in with their
account in the project. The design is
[ADR-0026](adr/0026-openid-connect-provider.md); the setup, with Grafana
and Gitea examples, is on the docs site under *Single sign-on (OpenID
Connect)*.

**Nothing changes unless you turn it on.** With `GATEWAY_OIDC_PROVIDER_ENABLED`
unset, no route is mounted and the new tables stay empty. The new RPCs
answer `FAILED_PRECONDITION`, or `UNIMPLEMENTED` where the operator or
console surface is not served at all.

### To turn it on

1. Set `GATEWAY_OIDC_PROVIDER_ENABLED=true`. It requires the Postgres
   driver (`GATEWAY_REPO_DRIVER=postgres`, the default), the only one that
   stores clients, `GATEWAY_REVOCATION_MODE=session`, an HTTPS `GATEWAY_JWT_ISSUER` origin
   without a path, query, fragment or trailing slash, and
   `GATEWAY_JWT_AUDIENCE` with `GATEWAY_JWT_REQUIRE_AUD=true`; the server
   refuses to start otherwise, naming what is missing. The audience may not
   begin with `oidc_`. ID tokens are signed by the key that signs access
   tokens and name their client as audience, so a required audience on
   access tokens is what keeps any verifier from taking one for the other.
   If your applications verify access tokens without checking `aud`, make
   them check it before you turn the provider on.
2. For each project that serves it, the default project included, set
   `oidc_provider.enabled` to `true` in its stored settings
   (`AdminUpdateProjectSettings`). The server switch alone turns no project
   on. A project serves the provider on its
   origin, `https://` and its primary auth domain; the default project
   without one uses `GATEWAY_JWT_ISSUER`. The issuer is that origin followed
   by `/oidc` (for example `https://id.example.com/oidc`), never the access
   tokens' issuer, and discovery is at
   `<origin>/oidc/.well-known/openid-configuration`.
3. Register clients with `AdminCreateOIDCClient` (the admin secret or a
   platform admin), or in the project console (an owner or admin of the
   project). A confidential client's secret is returned once.
4. For social sign-in on the hosted page, add
   `https://<origin>/auth/oidc` to `GATEWAY_OAUTH_ALLOWED_RETURN_URLS`.
5. Check how your own services verify access tokens. The keys that sign
   them also sign ID tokens, whose issuer ends in `/oidc` and whose audience
   is a client, and single-purpose tickets, which carry a `purpose` claim.
   A verifier must pin `iss` to `GATEWAY_JWT_ISSUER` and `aud` to
   `GATEWAY_JWT_AUDIENCE`, and refuse a token with a `purpose` claim; one
   that checks only the signature would take either for an access token.

### New configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `GATEWAY_OIDC_PROVIDER_ENABLED` | `false` | Serves the provider. |
| `GATEWAY_OIDC_PROVIDER_PER_IP` | `60` | Per-address budget of authorize, userinfo, end-session and the provider's RPCs, per rate-limit window. |
| `GATEWAY_OIDC_PROVIDER_TOKEN_PER_IP` | `30` | Per-address budget of the token endpoint. |

A zero budget selects the default; a negative one refuses boot.

The project section `oidc_provider` takes `enabled` (default `false`),
`sign_in_max_age_seconds` (default 300, 60–3600) and
`max_access_token_seconds` (default 3600, 60–86400). `AdminDescribeProjectSettings`
describes them. Changing the section does not revoke delegated non-human
identity grants.

### New routes

These are served on the project's origin only when the provider is on:

- `/oidc/.well-known/openid-configuration`
- `/oidc/authorize`
- `/oidc/token`
- `/oidc/userinfo`
- `/oidc/end-session`
- the hosted pages `/auth/oidc` and `/auth/oidc/signed-out`

Keys are the existing `/.well-known/jwks.json`.

### New RPCs

All additive:

- The hosted page calls `GetOIDCAuthorization` and `DecideOIDCAuthorization`.
- The operator's calls are `AdminCreateOIDCClient`, `AdminGetOIDCClient`,
  `AdminListOIDCClients`, `AdminUpdateOIDCClient` and
  `AdminRotateOIDCClientSecret`.
- The console's calls are `CreateProjectOIDCClient`, `GetProjectOIDCClient`,
  `ListProjectOIDCClients`, `UpdateProjectOIDCClient` and
  `RotateProjectOIDCClientSecret`.

### New audit events

`oidc_client_created`, `oidc_client_updated`, `oidc_client_secret_rotated`,
`oidc_authorization_decided`, `oidc_authorization_refused`,
`oidc_token_issued`, `oidc_code_reused`, `oidc_client_authentication_failed`
and `oidc_session_ended`.

### Behaviour to know

- A human signs in on every authorization: v6.1 keeps no browser session at
  the identity origin, so `prompt=none` always answers `login_required`.
- No refresh token is issued. `offline_access` is ignored. An application
  that ties its session to the access token, as Grafana does, asks the human
  to sign in again when it expires: set the client's `access_token_seconds`
  to the session length you want.
- The hosted sign-in page offers password with a second factor, the
  project's own social providers and CAPTCHA, not passkeys, and not a
  social provider the project borrows from the hub. It belongs to the
  project of the host it is served on and ignores any `project_key`.
- Approving and denying a request both need a human the project admits, in
  a session the store holds, signed in recently enough. A human the project
  refuses is shown why; the application gets no `access_denied` and the
  request expires.
- A client has at most 10000 requests awaiting a decision at once; past
  that the application is answered `temporarily_unavailable`. A `state`
  longer than 1024 bytes is refused with a page, never redirected, and a
  `max_age` above a year is `invalid_request`.
- Every limiter keyed on the client's address, the provider's and every
  other, now charges an IPv6 caller by its /64 rather than by its single
  address. Callers sharing a /64 share a budget.
- Single-page applications that call the token and userinfo endpoints from
  the browser are not supported: use a backend that holds the tokens.
- ID tokens carry no age signal. An application for adults must not rely on
  the provider for age gating.
- RP-initiated logout ends a session at once only for an `id_token_hint`
  issued within the session's absolute limit. An older hint shows the human
  a page asking to sign out, and nothing ends until they confirm.
- An access token is checked against the human's session on every userinfo
  call. Ending the session, editing or disabling the client, or a reused
  code ends it at once.

### Migration

Postgres `0085_add_oidc_provider` (schema 85) and SQLite `0041_add_oidc_provider`
make these changes:

- They create `oidc_clients`, `oidc_authorizations` and `oidc_consents`.
  Postgres puts all three under forced row-level security.
- They add the `oidc_provider` section to the settings whose change does not
  revoke delegated grants. In Postgres that is
  `non_human_identity_delegation_authority_settings`; in SQLite it is the
  `non_human_identity_delegation_project_policy` trigger.

The tables are new and empty, and the migration holds only a short lock.

Rolling back drops every client, consent and authorization, and restores the
settings list as 0082 (Postgres) and 0040 (SQLite) wrote it. Applications
registered with the provider must then be registered again: their client ids
and secrets are gone.

### Changed: RPC span attributes follow the current OpenTelemetry conventions (no migration; affects only deployments with `GATEWAY_OTEL_ENABLED=true`)

The `otelconnect` interceptor moves from v0.9 to v0.12, which emits the
current OpenTelemetry RPC semantic conventions instead of the v1.21 ones.
Queries, dashboards and alerts on the server spans need these changes:

| Before | After |
| --- | --- |
| `rpc.system` = `connect_rpc` | `rpc.system.name` = `connectrpc` |
| `rpc.service` and a bare `rpc.method` | `rpc.method` holds the fully qualified method, such as `identity.v1.IdentityService/SignInAnonymously`; `rpc.service` is gone |
| `rpc.grpc.status_code`, `rpc.connect_rpc.error_code` | `rpc.response.status_code`, in upper case (`OK`, `NOT_FOUND`), set on every call; a failed call also gets `error.type` |
| `net.peer.name`, `net.peer.port` on server spans | not recorded; the client's address and port are no longer on server spans |
| header attributes | `rpc.request.metadata.<key>` and `rpc.response.metadata.<key>` |

The per-message `rpc.message` span events are gone. The server runs the
interceptor with metrics off, so the renamed duration histogram does not
affect it. There is no setting to restore the old attribute names.

### Clarifications for v6.0.0 upgrades

These correct and complete what the v6.0.0 notes below say. They change no
behaviour of v6.0.0.

**The `kind` claim.** Every access token minted since v6.0.0 carries `kind`:
`human` for a human and `non_human` for a non-human identity. It is absent
only on a token minted before v6.0.0. A downstream verifier should take
`human`, or no `kind`, as a human, take `non_human` as a non-human identity,
and refuse a token with any other value.

**A preflight check before migrating.** Run the
[v5 account-data preflight](#preflight-the-v5-account-data) while v5 is still
running so you can fix accounts that would stop the migration.

**Pre-v6 keys are not remembered.** v6.0.0 keeps every public key a
non-human identity has held in `non_human_identity_retired_keys`, so a key
that was revoked can never be enrolled again. Migration 0079 dropped the
pre-v6 key tables without recording their public keys there. A public key
registered before v6.0.0, including one revoked as compromised, can
therefore be enrolled again. Generate a fresh key for every non-human
identity you enroll after the upgrade, and never re-enroll a public key from
before it.

## Next — v6.0.0: non-human identities sign in by themselves

v6.0.0 brings Postgres migrations `0079` through `0084` (schema 84) and
SQLite migrations `0038` through `0040`. Each is described below with the
change it carries:

- `0079`: a non-human identity signs in with a key of its own (SQLite `0038`).
- `0080`: agent machines are removed (SQLite `0039`).
- `0081`: no invitation gives ownership.
- `0082` and `0083`: agent becomes non-human identity (SQLite `0040`).
- `0084_add_membership_role_granted_by`: every tenant membership records
  who granted its role, in a new `tenant_memberships.role_granted_by`
  column. Postgres only; existing memberships get `''`, which the reach
  rule treats as granted outside the rules (see "nobody widens the reach"
  below).

Migrate before starting v6.0.0: with auto-migrate off, the server refuses
to start on a schema older or newer than the one it was built for.

### Changed: a passwordless sign-in asks for the second factor (no migration; additive fields; **behaviour change for clients of `VerifyEmailLoginCode` and `RedeemMagicLink`**)

An account with TOTP enrolled, or one its tenant's policy requires a second
factor of, no longer finishes signing in with an email code or a magic
link alone. `VerifyEmailLoginCodeResponse` and `RedeemMagicLinkResponse`
gain `totp_required` and `login_challenge_id`, as `PasswordLoginResponse`
has. When `totp_required` is true the response carries no tokens: the
client asks for the code and finishes with `VerifyTotp` (or a recovery
code), passing `login_challenge_id`, exactly as after a password. A client
that reads only the tokens sees an empty access token for such an account
and must handle the new fields.

### Renamed: agent becomes non-human identity and person becomes human, in the API, the configuration and the stored data (migrations `0082_rename_agents_to_non_human_identities` and `0083_validate_non_human_identity_kind`, schema 83; SQLite `0040`; **breaking for every deployment: the upgrade is not rolling, an access token issued before it that carries `kind: agent` is refused, the two `kind` values change in tokens, events and webhooks, and nine configuration variables are renamed**)

This release names the two kinds of account for what they are: a **human**
and a **non-human identity**. v5 said person and agent. The rename is
complete and carries nothing forward: no alias for an old name, no
translation of an old name on the wire.

#### Before you upgrade

1. **Stop every v5 replica before you migrate; the upgrade is not
   rolling.** The migration renames the column that holds the kind
   (`users.kind` becomes `users.identity_kind`) and replaces its values. A v5
   replica that is still running afterwards fails every read and write of an
   account with `column "kind" does not exist`: it cannot sign anyone in, and
   it cannot mistake a non-human identity for a human, which it would if the
   column kept its name and read `non_human` as anything but `agent`. There
   is no window in which both versions are safe.
2. **Expect every non-human identity's token to be refused once.** An
   access token issued before the upgrade that carries `kind: agent` is
   refused, and so is one with any other `kind` the server does not know; a
   human's token without `kind` is still read as a human's. A non-human
   identity signs in again with a new assertion (it has no refresh token), so
   a client that signs in only at start must do so again. A delegated access
   token issued before the upgrade is refused for the rest of its short life;
   the grant and its refresh token are untouched, so the client's next
   refresh mints a token that is accepted.
3. **Rename the variables** (the server refuses to start while a v5 name is
   set, and the message names its replacement):

   | v5 | v6 |
   | --- | --- |
   | `GATEWAY_AGENTS_ENABLED` | `GATEWAY_NON_HUMAN_IDENTITIES_ENABLED` |
   | `GATEWAY_AGENT_OAUTH_ENABLED` | `GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ENABLED` |
   | `GATEWAY_AGENT_OAUTH_ACCESS_SECONDS` | `GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ACCESS_SECONDS` |
   | `GATEWAY_AGENT_OAUTH_CONSENT_SECONDS` | `GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_CONSENT_SECONDS` |
   | `GATEWAY_AGENT_OAUTH_REFRESH_IDLE_SECONDS` | `GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_REFRESH_IDLE_SECONDS` |
   | `GATEWAY_AGENT_OAUTH_RESOURCE_CREDENTIALS_JSON` | `GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON` |
   | `GATEWAY_AGENT_OAUTH_PROTOCOL_PER_IP` | `GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_PROTOCOL_PER_IP` |
   | `GATEWAY_AGENT_OAUTH_INTROSPECTION_PER_IP` | `GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_INTROSPECTION_PER_IP` |

   `GATEWAY_AGENTS_MAX_PER_OWNER` has no replacement here; the cap is the
   project setting `non_human_identities.max_per_owner` (see above). The
   `/oauth/*` paths are unchanged.
4. **Update what reads a token's `kind`, a webhook's or an event's.** The
   values are `human` and `non_human`; they were `person` and `agent`. Every
   access token carries the claim. A verifier that checks for `agent` must
   check for `non_human`.
5. **Regenerate clients and update callers** for the renamed calls and fields
   in the table below. The wire changes: a client built against v5 does not
   call the renamed procedures, and the enum numbers it sends are unchanged
   (`USER_KIND_HUMAN` is 1 and `USER_KIND_NON_HUMAN` is 2, as `PERSON` and
   `AGENT` were).
6. **Point links to the hosted consent page at its new path**,
   `/auth/non-human-identity-consent`. The authorization-server paths under
   `/oauth/` are unchanged.
7. **Find any account that breaks v5's rules of the two kinds.** Run the
   [v5 account-data preflight](#preflight-the-v5-account-data) before the
   upgrade. v5 added its checks on `users.kind` without validating them
   (`NOT VALID`). If `0082` (SQLite `0040`) still finds invalid rows, it stops
   before changing the accounts and reports how many each project holds.
   Fix the accounts, then clear the failed migration's dirty state with
   `identity migrate force 81` (SQLite: `force 39`) and run `identity migrate`
   again.
8. **Apply the migrations before the server starts, or start it with
   `GATEWAY_POSTGRES_AUTO_MIGRATE=true`.** With auto-migrate off (the
   default), v6 reads the schema version at start and refuses to serve from a
   schema that is older than its own, newer than its own, or marked dirty by a
   migration that failed. The error names both versions and what to do: run
   `identity migrate` first (for a dirty schema, read the failed migration's
   error, then `identity migrate force <version>`), or run the release that
   migrated a newer schema. `identity migrate` does not run the check and
   works against an older schema. A SQLite database always migrates when
   opened, so SQLite refuses only a newer or dirty schema.
9. Roll out the server.

#### Preflight the v5 account data

The upgrade is not rolling. Stop v5 before migrating. Of the v6.0.0
migrations (Postgres 0079–0084, SQLite 0038–0040), one refuses existing data:
`0082_rename_agents_to_non_human_identities` (SQLite `0040`) refuses an
account that breaks the v5 kind rules: an agent with no owner, a person with
an owner, a pending owner on anything but an agent, or a kind other than
`person` and `agent`. The constraints `0083_validate_non_human_identity_kind`
validates are the same rules under the new names, so a database that passes
0082's check passes 0083's. The others only add, drop or delete; they can
fail on a lock timeout, not on your rows.

Running the check first, while v5 is still live, tells you whether the
upgrade will refuse, so you can fix the accounts before taking v5 down. It
makes no writes. On Postgres, run it as the role the service migrates with. `users` is under forced row-level security, so it reads one
project at a time, as the migration does:

```sql
BEGIN TRANSACTION READ ONLY;

DO $$
DECLARE
    project TEXT;
    n BIGINT;
BEGIN
    FOR project IN SELECT id FROM projects ORDER BY id LOOP
        PERFORM set_config('app.current_project_id', project, true);
        SELECT count(*) INTO n FROM users
         WHERE project_id = project
           AND (kind NOT IN ('person', 'agent')
                OR (kind = 'agent') <> (owner_user_id <> '')
                OR (pending_owner_user_id <> '' AND kind <> 'agent'));
        IF n > 0 THEN
            RAISE NOTICE 'project %: % account(s) the upgrade will refuse', project, n;
        END IF;
    END LOOP;
END $$;

ROLLBACK;
```

A check that prints no notices found no accounts that this migration
would refuse. To list the accounts of a project a notice names:

```sql
BEGIN TRANSACTION READ ONLY;
SELECT set_config('app.current_project_id', '<project>', true);
SELECT project_id, id, kind, owner_user_id, pending_owner_user_id FROM users
 WHERE project_id = '<project>'
   AND (kind NOT IN ('person', 'agent')
        OR (kind = 'agent') <> (owner_user_id <> '')
        OR (pending_owner_user_id <> '' AND kind <> 'agent'));
ROLLBACK;
```

Fix each returned account while v5 is still running. Set `owner_user_id`
to the human that owns an agent account. For a person account, set `kind`
to `person` and clear `owner_user_id` and `pending_owner_user_id`. On
SQLite, which has no row-level security, the check is one query:

```sql
SELECT project_id, id, kind, owner_user_id, pending_owner_user_id FROM users
 WHERE kind NOT IN ('person', 'agent')
    OR (kind = 'agent') <> (owner_user_id <> '')
    OR (pending_owner_user_id <> '' AND kind <> 'agent');
```

#### What was renamed

| Surface | v5 | v6 |
| --- | --- | --- |
| Account kind (`UserKind`, stored, tokens, events) | `USER_KIND_PERSON`, `person`, `USER_KIND_AGENT`, `agent` | `USER_KIND_HUMAN`, `human`, `USER_KIND_NON_HUMAN`, `non_human` |
| Identity of an account in a request or message | `agent_user_id`, `agent_user_ids`, `agent_id` | `non_human_identity_id`, `non_human_identity_ids` |
| RPCs | `CreateAgent`, `UpdateAgent`, `DeactivateAgent`, `ReactivateAgent`, `DeleteAgent`, `ListAgents`, `TransferAgent`, `AcceptAgentTransfer`, `DeclineAgentTransfer`, `CancelAgentTransfer`, `ListIncomingAgentTransfers` | `CreateNonHumanIdentity`, `UpdateNonHumanIdentity`, `DeactivateNonHumanIdentity`, `ReactivateNonHumanIdentity`, `DeleteNonHumanIdentity`, `ListNonHumanIdentities`, `TransferNonHumanIdentity`, `AcceptNonHumanIdentityTransfer`, `DeclineNonHumanIdentityTransfer`, `CancelNonHumanIdentityTransfer`, `ListIncomingNonHumanIdentityTransfers` |
| Delegated access (ADR-0016) | `GetAgentAuthorization`, `DecideAgentAuthorization`, `ListAgentDelegations`, `RevokeAgentDelegation`, `AgentDelegation` | `GetNonHumanIdentityAuthorization`, `DecideNonHumanIdentityAuthorization`, `ListNonHumanIdentityDelegations`, `RevokeNonHumanIdentityDelegation`, `NonHumanIdentityDelegation` |
| Fields | `include_agents`, `agents`, `all_agents`, `agent_offset`, `next_agent_offset`, `agent_public_key`, `excluded_agent_user_ids`, `agents_left_deactivated` | `include_non_human_identities`, `non_human_identities`, `all_non_human_identities`, `non_human_identity_offset`, `next_non_human_identity_offset`, `non_human_identity_public_key`, `excluded_non_human_identity_ids`, `non_human_identities_left_deactivated` |
| Audit event types written from now on | `agent_created`, `agent_updated`, `agent_deactivated`, `agent_reactivated`, `agent_deleted`, `agent_transferred` and `agent_transfer_*`, `agents_listed`, `agent_oauth_consent`, `agent_oauth_issued`, `agent_oauth_revoked`, `agent_sign_in_refused` | `non_human_identity_created`, `…_updated`, `…_deactivated`, `…_reactivated`, `…_deleted`, `…_transferred` and `…_transfer_*`, `non_human_identities_listed`, `non_human_identity_delegation_consent`, `…_delegation_issued`, `…_delegation_revoked`, `non_human_identity_interactive_sign_in_refused` |
| Hosted consent page | `/auth/agent-consent` | `/auth/non-human-identity-consent` |

`owner_user_id` and `pending_owner_user_id` keep their names: an owner is a
human, and the word is not retired. The Go API follows the same renames
(`AgentOAuth…` becomes `NonHumanIdentityDelegation…`, `Agent…` becomes
`NonHumanIdentity…`, `UserKindPerson` and `UserKindAgent` become
`UserKindHuman` and `UserKindNonHuman`); recompile and let the compiler
list what to change. Unchanged on purpose: the HTTP `User-Agent` header and
its columns, and the creation-receipt fingerprint, whose hashed tag is part
of every stored receipt.

#### What changes in the data

- **`users.kind` is replaced by `users.identity_kind`, not updated.** A new
  column defaulting to `human` is added (a catalog change, no row written),
  the non-human rows are found through `users_project_owner_idx` and set to
  `non_human`, and the old column is dropped. An in-place `UPDATE` would
  rewrite every row of `users` and every index entry, and would fire the
  triggers below for each identity. The column is renamed on purpose: a v5
  replica that survives the migration selects `kind`, so it fails on every
  account read instead of reading `non_human` as a human. The Go field, the
  proto field and the token claim keep the name `kind`; only the column
  changed. Rolling back renames it back.
- **A relabel is not a change of authority.** The triggers that revoke a
  delegated grant when its human's password, email, status or standing
  changes, and that invalidate a creation receipt, used to watch `kind`.
  Postgres refuses to drop a column a trigger names, so both are re-created
  under their new names without it. They lose nothing: the check
  `users_non_human_identity_owner_check` ties `identity_kind` to `owner_user_id`, which
  they still watch. Nothing is dropped with `CASCADE`. Grants made before the
  upgrade are live after it, with no revision change.
- **Renamed in the database:** the tables `non_human_identity_authorizations`,
  `non_human_identity_creation_receipts` and
  `non_human_identity_delegation_refresh_tokens`, their `agent_id` column
  (now `non_human_identity_id`), constraints, indexes and policies; fourteen
  functions and fourteen triggers. The three checks on `users.identity_kind`,
  `owner_user_id` and `pending_owner_user_id` and the partial index of
  `users` are re-created for the new column.
- **The stored grants' JSON key `AgentID` becomes `NonHumanIdentityID`**, in
  `non_human_identity_authorizations.data_json`, one project at a time under
  row-level security. Without it every stored grant would read back with no
  identity.
- **Audit rows are history.** `audit_events` keeps the event types and the
  actor (`system:agent_authority`) it was written with; only new events carry
  the new names. A query over both must name both until the old rows age out
  of retention.
- **Accounts are relabelled by their kind alone.** `0082` and SQLite `0040`
  relabel every `agent` as `non_human` and every `person` as `human`, after
  refusing any row v5's rules forbid (see step 7 above). An agent with no
  owner is never relabelled a human.
- **Locks.** `0082` holds `ACCESS EXCLUSIVE` on `users` and on the three
  renamed tables until it commits, and rewrites only the non-human rows. The
  re-created checks are added `NOT VALID`; `0083` builds the two partial
  indexes of `users` (humans, and non-human identities, which the sweep reads)
  and validates them, in its own transaction, so the scan does not run under
  `0082`'s locks. Both set `lock_timeout` to ten seconds. After a timeout or
  any failure, `0082` rolls back and leaves version 82 dirty: run
  `identity migrate force 81`, then `identity migrate`; for `0083`, force 82.
- **SQLite** `0040` does the same in one transaction; it replaces `kind`,
  `owner_user_id` and `pending_owner_user_id` together, as SQLite cannot alter
  a check, and recreates the indexes and triggers. Its rollback restores the
  v5 names and values.
- **Rollback.** Both Postgres migrations and the SQLite one have down
  migrations that put the v5 names and values back. Roll the server back
  first, and do not run v5 against a v6 schema.

#### Added: the re-sign-in window of delegated access is a project setting

A human approving delegated access had to have signed in within a fixed five
minutes. The window is now the project setting
`non_human_identities.delegation_reauth_max_age_seconds`: default 300, from
60 to 900. The default is the old window, so no project changes behaviour
until it sets one. The setting is separate from
`enrollment_reauth_max_age_seconds`, which bounds adding a key. The fixed window
is gone from the code; no variable replaces it.

#### Changed: the boot refusal of a removed variable

A removed variable that is still set stops the server, as before, and the
message now names the release and, where there is one, its replacement:
`GATEWAY_AGENTS_ENABLED (removed in v6.0.0; use
GATEWAY_NON_HUMAN_IDENTITIES_ENABLED)`.

#### Fixed: a window, lifetime or lockout set to zero is the default, and a negative one is refused

A zero in these settings meant "no limit" in some places: a rate-limit
window of zero renewed on every call, a lockout of zero seconds ended as it
began, a zero failed-login threshold locked on the first failure, and a zero
refresh lifetime left a non-human identity's session with no idle limit.
Zero now selects the documented default in all of them:
`GATEWAY_RATE_LIMIT_WINDOW_SECONDS` (60), `GATEWAY_JWT_EXPIRY_SECONDS` (900),
`GATEWAY_REFRESH_EXPIRY_SECONDS` (7 days),
`GATEWAY_PASSWORD_RESET_EXPIRY_SECONDS` (900),
`GATEWAY_LOGIN_CHALLENGE_EXPIRY_SECONDS` (300),
`GATEWAY_PASSKEY_CHALLENGE_EXPIRY_SECONDS` (300),
`GATEWAY_QR_LOGIN_EXPIRY_SECONDS` (300), `GATEWAY_LOGIN_MAX_FAILED_ATTEMPTS`
(5), `GATEWAY_LOGIN_LOCKOUT_SECONDS` (900) and `GATEWAY_HTTP_MAX_BODY_BYTES`
(1 MiB). A negative value in any of them, or in the two email cooldowns
and the phone-code cooldown (where 0 still turns the cooldown off), now stops
the server at boot, naming the variable. Unset a variable to take its default;
a deployment that set one of these to zero expecting "off" now gets the
default.


### Added: a non-human identity signs in with a key of its own (migration `0079_add_non_human_identity_sign_in`, schema 79; SQLite `0038`; **breaking for a deployment that sets `GATEWAY_NON_HUMAN_IDENTITIES_ENABLED`: it now needs `GATEWAY_REVOCATION_MODE=session` and `GATEWAY_JWT_ISSUER`, `GATEWAY_AGENTS_MAX_PER_OWNER` is removed and refuses boot, every key a provisioning service registered is dropped, an owner's standing no longer reaches the identities it owns, and every access token carries `kind`; **breaking for every deployment: `ListUsersRequest.include_agents` is replaced by `kind`, a generic admin call on a non-human identity is refused, and deleting another account's passkey or session answers `NOT_FOUND`**)

A non-human identity holds its own keys, ES256 or EdDSA,
and signs in with a one-minute assertion its key signs (ADR-0025). A human
with authority over it approves each first key once; from then on it is an
identity like any other, with its own sessions, status, role and
memberships. There is no refresh token: it renews with a new signature.

#### Before you upgrade

1. **Where `GATEWAY_NON_HUMAN_IDENTITIES_ENABLED=true`**, set
   `GATEWAY_REVOCATION_MODE=session` and `GATEWAY_JWT_ISSUER`. Without them
   the server refuses to start.
2. **Remove `GATEWAY_AGENTS_MAX_PER_OWNER`.** The cap is the project setting
   `non_human_identities.max_per_owner` (default 25). A server that still
   finds the variable refuses to start.
3. **Plan the enrollment of a key for each identity.** The keys of v5's
   provisioning service are dropped by the migration, with its approvals,
   challenges and provisioner credentials; the accounts survive without
   keys. A human with authority over each identity (its owner or a project
   admin, signed in within `enrollment_reauth_max_age_seconds` with a second
   factor), or the operator, adds its key with `AddNonHumanIdentityKey` or
   `AdminAddNonHumanIdentityKey`. See `examples/non-human-identity`.
4. **Check what reads a token's `kind`.** Every access token now carries
   `kind`: `person` for a human and `agent` for a non-human identity. An
   application that treats an absent `kind` as a human still reads a human's
   token correctly. The server itself refuses a token whose `kind` it does
   not know.
5. **Replace `include_agents` in admin `ListUsers` calls** with `kind`
   (`USER_KIND_FILTER_HUMAN`, the default, `USER_KIND_FILTER_NON_HUMAN` or
   `USER_KIND_FILTER_ALL`). Fields 6 and 7 are reserved; a client that still
   sends `include_agents: true` gets people only.
6. **Move admin tooling that deactivates, reactivates, deletes, updates or
   sets the quota of a non-human identity through the generic user calls**
   to the identity's own calls (`DeactivateNonHumanIdentity`,
   `ReactivateNonHumanIdentity`, `DeleteNonHumanIdentity`,
   `UpdateNonHumanIdentity`, `SetNonHumanIdentityRole`, or their
   `Admin*` forms). The generic calls now answer `FAILED_PRECONDITION` for
   an identity.
7. Apply the migrations and roll out the server.

#### What changes

- **The owner answers for an identity and does not run it.** Suspending,
  deprovisioning or deleting the owner, a tenant's suspension, removal or
  reset of an owner it manages, or the owner's loss of email verification,
  admission or identity verification, no longer ends or refuses the
  identity's own sessions; `RestoreTenantMember` no longer answers
  `agents_left_deactivated`, since nothing was deactivated. An owner or admin
  of the tenant that manages the owner may run the owner-scoped kill switch. Deleting the owner starts the
  identity's `orphan_grace_days`, after which the sweep suspends it unless it
  was transferred. The kill switch (`SuspendNonHumanIdentities`, owner scope)
  suspends an owner's identities on request. Delegated OAuth still holds the
  human to their standing.
- **A non-human identity never holds a refresh-token session.** A refresh
  token, or any human sign-in, into one is refused (`PERMISSION_DENIED`), and
  its session is ended.
- **Its token reaches only the calls listed for it** (default-deny): its own
  sessions and sign-out (ListMySessions, RevokeSession, RevokeAllSessions
  with no password, Logout of the session its token names), GetCurrentUser,
  ListMyTenants, the assertion calls, a tenant admin's calls on members and
  invitations, and, while its role is admin, a project admin's user and
  group calls that hand it no credential for another account. Every other
  call, over HTTP or native gRPC, is refused before its handler runs with
  `PERMISSION_DENIED` and recorded as `non_human_identity_call_refused`. The
  services refuse the human-only calls (ChangePassword, RequestEmailChange,
  passkey registration, phone verification, DeleteMyAccount, UpdateProfile,
  SetAccountMarket, LinkIdentity, BeginReauthentication,
  CreateManagedChildAccount, GrantParentalConsent, SendEmailVerification) as
  well. Password reset sends nothing to one.
- **No non-human caller acts on a non-human identity**, through any call, and
  none invites a user, creates one with a temporary password or resets a
  password (`PERMISSION_DENIED`, recorded as `tenant_admin_refused` with
  reason `non_human_target` or `non_human_credential`). A human admin's
  generic user calls on an identity answer `FAILED_PRECONDITION` and point to
  its own calls, so the reach rule, its audit events and its owner's notice
  always apply. `InviteUser` and `CreateUsernameUser` never give a role above
  the caller's own.
- **Its sessions in a tenant end with its membership**: a suspension or
  removal of the member, or the tenant's suspension or deletion, ends them
  in the same transaction, and a session opens in a tenant only while, in the
  transaction that stores it, the membership is active and the tenant may
  act. A session opens only while the identity is active, judged the same
  way, so a sign-in racing the kill switch or the sweep leaves no live
  session. A sign-in refused there is refused like any other, recorded as
  `tenant_not_member`, `tenant_concurrent_change` or
  `identity_not_active`. An operator's tenant suspension also empties the
  session cache.
- **Another account's passkey or session reads as one that does not exist.**
  `DeletePasskey` and `RevokeSession` answer `NOT_FOUND` for both, with the
  same message; they answered `PERMISSION_DENIED`-style "does not belong"
  errors before.
- **No merge involves a non-human identity**, on either side, whoever calls
  `MergeUsers`: `FAILED_PRECONDITION`, recorded as a failed `account.merged`
  with reason `non_human_identity`. A non-human identity calling `MergeUsers`
  is `PERMISSION_DENIED` (`tenant_admin_refused`, reason
  `non_human_credential`), whatever its role. Merging two people moves the
  retired person's identities to the survivor and changes nothing else about
  them: they stay active and keep their sessions and keys.
- **A project role is validated wherever it is set.** `UpdateUser`,
  `InviteUser`, `CreateUser` (by email or username) and the console's
  `SetProjectUserRole` and `InviteProjectUser` accept `admin`, `member` or
  `guest` (empty is `member`, or unchanged for `UpdateUser`), never above the
  caller's effective role (`PERMISSION_DENIED`, which `owner` also gets);
  any other value is `INVALID_ARGUMENT`. `UpdateUser` stored any string
  before. `ReactivateUser` issues no link, password or token, so an
  admin-role identity may still reactivate a human.
- **`ReactivateUser` and the console's `ReactivateProjectUser` reactivate
  only a deactivated account.** An active, invited or pending-deletion
  account, or one in a status the server does not know, is
  `FAILED_PRECONDITION` with nothing written; one pending parental consent
  is refused as before. Reactivating an account that is already active was a
  success before; a client that retried it treats the new answer as done.
- **`ReactivateNonHumanIdentity` and `AdminReactivateNonHumanIdentity`
  answer an active non-human identity the same way**, `FAILED_PRECONDITION`
  with nothing written, no event and no audit record, as `ReactivateUser`
  does for an active human. A caller that retries a reactivation treats the
  answer as done.
- **The operator reaches every control** through new `Admin*NonHumanIdentity*`
  calls that name their project, admitted by the admin secret or a platform
  admin's token.
- **An admin role takes effect only while the project's `allow_admin_roles`
  is on**; switched off, the identity acts, and is minted, as a member, and
  its stored role is kept. Nobody gives a role above their own, and nobody
  widens the reach of an identity whose role is above their own.
- **A v5 agent keeps its place through the upgrade, and the first sweep
  suspends none of them.** The sweep suspends an identity dormant for
  `dormant_suspend_days` (default 90), measured from its last activity or,
  when it has none, from its account's creation, and suspending one revokes
  the delegated grants its owner approved, for good. A v5 agent has no
  recorded activity, so without a record every agent created more than 90
  days before the upgrade would be suspended by the first sweep. `0079`
  (SQLite `0038`) writes a state for every existing agent with its last
  activity set to the time of the migration: each has the full dormancy
  period from the upgrade to sign in or be used. Run the upgrade, then
  expect the first suspensions for dormancy no sooner than
  `dormant_suspend_days` later.
- **A delegated token issue or refresh is the identity's activity.** An
  identity that works only through a grant its owner approved never signs in;
  issuing it a token (the code exchange) or refreshing it now sets its last
  activity, so a grant in use keeps its identity out of the dormant sweep. The
  write is in the transaction of the exchange, and happens at most once an
  hour per identity (a refresh within the hour of the last activity writes
  nothing). A refused or replayed exchange is not activity.
- **An identity orphaned under v5 meets the orphan rule.** An agent whose
  owner's account was deleted before the upgrade still names it. The upgrade
  stamps it as unowned from the time of the migration (`unowned_since`), so
  `orphan_grace_days` runs for it as for one orphaned afterwards, and the
  sweep suspends it at its end unless it is transferred. Without the stamp
  nothing would ever start its grace.
- **Rolling `0079` back ends the sessions of non-human identities.** The
  down migration drops the table that records which session belongs to an
  identity; it first revokes each such session's record (the one an access
  token is checked against), in every project, so a token an identity was
  issued stops authenticating instead of outliving the schema that knew it.

#### What is added

- **RPCs** on `IdentityService`: `SignInNonHumanIdentity`,
  `RenewNonHumanIdentitySession` and `RotateNonHumanIdentityKey`, which an
  assertion alone authenticates; `AddNonHumanIdentityKey`,
  `ListNonHumanIdentityKeys`, `RevokeNonHumanIdentityKey`,
  `ListNonHumanIdentitySessions`, `RevokeNonHumanIdentitySessions`,
  `SetNonHumanIdentityRole`, `SetNonHumanIdentityAllowedNetworks`,
  `SuspendNonHumanIdentities` and `AddNonHumanIdentityTenantMember`; and the
  operator's `AdminCreateNonHumanIdentity`, `AdminListNonHumanIdentities`,
  `AdminGetNonHumanIdentity`, `AdminUpdateNonHumanIdentity`,
  `AdminDeactivateNonHumanIdentity`, `AdminReactivateNonHumanIdentity`,
  `AdminDeleteNonHumanIdentity`, `AdminTransferNonHumanIdentity`,
  `AdminAddNonHumanIdentityKey`, `AdminListNonHumanIdentityKeys`,
  `AdminRevokeNonHumanIdentityKey`, `AdminListNonHumanIdentitySessions`,
  `AdminRevokeNonHumanIdentitySessions`, `AdminSetNonHumanIdentityRole`,
  `AdminSetNonHumanIdentityAllowedNetworks`,
  `AdminSuspendNonHumanIdentities` and
  `AdminAddNonHumanIdentityTenantMember`.
- **Project settings**, section `non_human_identities`: `who_may_create`,
  `max_per_owner`, `key_max_lifetime_days`, `self_rotation`,
  `rotation_overlap_hours`, `enrollment_reauth_max_age_seconds`,
  `access_token_seconds`, `dormant_suspend_days`, `orphan_grace_days` and
  `allow_admin_roles`. A change to the section revokes no delegated grant.
- **Server settings**: `GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IP`
  (default 120 per window, per call surface) and
  `GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IDENTITY` (default 30 per
  window, counted once an assertion's signature verifies). Neither can be
  switched off.
- **Audit events**: `non_human_identity_key_added`,
  `non_human_identity_key_revoked`, `non_human_identity_key_rotated`,
  `non_human_identity_keys_listed`, `non_human_identity_signed_in`,
  `non_human_identity_sign_in_refused`, `non_human_identity_session_renewed`,
  `non_human_identity_sessions_listed`, `non_human_identity_sessions_revoked`,
  `non_human_identity_role_set`, `non_human_identity_allowed_networks_set`,
  `non_human_identities_suspended`, `non_human_identity_kill_switch` and
  `tenant_admin_refused`.
- **User fields** on a non-human identity: `allowed_networks`,
  `unowned_since` and `last_active_at`; and on every account
  `effective_role`, output only, the role it acts with: a human's role, and
  a non-human identity's role while `allow_admin_roles` is on, `member`
  otherwise.
- **`ListUsersRequest.kind`** (`UserKindFilter`), replacing `include_agents`
  (6) and the unused `kind_filter` (7), both reserved.
- **Audit event** `non_human_identity_call_refused`: a non-human identity's
  token refused on a call, with the identity and the call and nothing of the
  request.

#### Go API

- `service.NonHumanIdentityRepository.CreateNonHumanIdentitySession` refuses
  with `ErrNonHumanIdentityNotActive`, `ErrNonHumanIdentityTenantRefused` and
  `ErrNonHumanIdentityTenantChanging`; a store implemented outside this
  repository must judge both in the step that stores the session.
- `service.UserListFilter.IncludeAgents` (v5) becomes `Kinds` (`UserKinds`), and
  `AdminService.ListUsers` takes `UserKinds`.
- `service.ErrUseNonHumanIdentityControls` is new;
  `ControlPlaneAdminService.WithSessionInvalidator` is new.
- `middleware.NonHumanIdentityGate`, `CallerMayCall`, `WithVerifiedCaller`
  and `VerifiedCallerFrom` are new; a host that builds its own chain runs the
  gate inside the auth middleware.
- `conformance.Driver.AdmitToTenant` is new: a driver whose store keeps
  tenant memberships sets it.

### Changed: no invitation gives ownership (migration `0081_revoke_owner_invitations`, schema 81; Postgres only; **breaking: `CreateTenantInvitation` and a managed account's set-up refuse the role `owner` with `INVALID_ARGUMENT`, for every inviter**)

Ownership of a tenant moves only by `TransferTenantOwnership`. An invitation,
or a managed account's set-up, gives `member` or `admin`, at most the role
its inviter holds in the tenant, and only `member` from a non-human
identity. Before, an owner or admin could invite an owner.

- **Migration `0081_revoke_owner_invitations` (schema 81) revokes every
  pending invitation and set-up link that would grant the owner role**, in
  every project: an ordinary invitation sent as `owner`, and a managed
  account's set-up link sent as `owner` to an account that holds no
  membership of the tenant. A managed owner's reset link is kept: the account
  keeps its own membership and role, and the link grants nothing. Accepted
  invitations are not touched. The statement takes row locks on the rows it
  revokes, bounded by a 10-second `lock_timeout`; on a timeout, run
  `identity migrate force 80`, then `identity migrate` again. Rolling it back
  changes no schema and restores none of the revoked rows.
- **What to do instead.** Invite the person as an admin, or set the managed
  account up as one, and once they have accepted, the tenant's owner hands
  ownership on with `TransferTenantOwnership`. A recipient whose owner
  invitation was revoked gets nothing; tell them to expect the new
  invitation.
- **Refused from now on**, besides at creation: accepting an ordinary
  invitation sent as `owner` (`PERMISSION_DENIED`, logged as
  `tenant_invitation_accept_refused` with reason `owner_invitation`), and
  completing a set-up link that would grant ownership, whoever issued it
  (`PERMISSION_DENIED`).

### Changed: nobody widens the reach of a non-human identity above them, and a tenant admin cannot take one out of its owner's reach (migration `0084_add_membership_role_granted_by`, schema 84; Postgres only; **behaviour changes: `AddNonHumanIdentityTenantMember` and `SetTenantMemberRole` need authority over the identity, the tenant kill switch is no longer a project admin's, and the reach rule reads stored roles**; `MembershipStore.AddMember` takes the granting account; `UserTenantReader.ListTenantRolesForUser`, `AuthService.WithTenantReach`, `MembershipService.WithNonHumanIdentityReach` (Go API))

Three defects in the reach rule (ADR-0025, "Nobody widens the reach of an
identity above them") are closed.

- **Adding an identity to a tenant, or raising its role there above member,
  takes authority over the identity as well as over the tenant.** Before, an
  owner or admin of any tenant could add any active non-human identity of
  the project by its id, make it the tenant's admin, and so put it out of
  its own owner's reach. Now the caller must also be the identity's owner or
  a project admin, as for every other control of the identity; only the
  operator is exempt. A caller with no such authority is
  refused with `PERMISSION_DENIED`, the same whether the id names an
  identity, a human or nothing, and the refusal is audited. A project admin
  who is no owner or admin of the tenant is refused the add, too. Raising
  the role of an identity that is already a member needs the same pair and
  the project's `allow_admin_roles`; making it a member again is a tenant
  admin's alone.
- **The reach rule reads every tenant role the identity holds above member,
  whatever the status of the membership or the tenant** (suspended, ended,
  pending, a suspended or latent tenant), and compares against the roles that
  are stored, with `allow_admin_roles` on or off. A key can no longer be added
  to an identity while a role it will have again is out of sight. The
  caller's own tenant role must be active.
- **The tenant scope of `SuspendNonHumanIdentities` is the tenant's owner or
  admin's and the operator's.** A project admin who is no member of the
  tenant is refused with `PERMISSION_DENIED`; the project and owner scopes,
  and the suspension of one identity, are unchanged. A deployment that ran a
  tenant's kill switch as a project admin runs it as a member of the tenant,
  or as the operator.
- **Migration `0084_add_membership_role_granted_by` (schema 84) adds
  `tenant_memberships.role_granted_by`**, the account that granted the role
  the membership holds (`operator` for the operator). Every row that exists
  gets `''`: nothing says who granted it, and a role with no recorded grantor
  never counts against an identity's owner, though it counts against every
  other caller. The column is added with a constant default, so the table is
  not rewritten; the statement takes an `ACCESS EXCLUSIVE` lock on
  `tenant_memberships` for the length of a catalog change, bounded by a
  10-second `lock_timeout`. On a timeout, run `identity migrate force 83`,
  then `identity migrate` again. Rolling it back drops the column and its
  contents. SQLite and the in-memory driver keep no tenants or memberships, so
  have no counterpart.
- **Go API.** `MembershipStore.AddMember` takes `grantedBy`;
  `TenantMembership.RoleGrantedBy`, `TenantRole` and
  `UserTenantReader.ListTenantRolesForUser` are new. A deployment that wires
  `AuthService` and `MembershipService` itself calls `AuthService.WithTenantReach`
  with a reader of every tenant role, and `MembershipService.WithNonHumanIdentityReach`
  with the `AuthService`; without the latter, adding or raising a non-human
  identity in a tenant is refused with `UNAVAILABLE`.

### Added: the console manages a project's non-human identities (no migration; additive RPCs; new setting `console.owner_non_human_identity_actions`)

A member of a project manages its non-human identities from the console:
sixteen RPCs (`ListProjectNonHumanIdentities` and the fifteen that follow it
in `proto/identity/v1/identity.proto`) and a switch on the Users page. They
call the same service methods as the owner's and the operator's RPCs, so
there is one authorization for all three.

- **New setting.** `console.owner_non_human_identity_actions` in the
  developer project's config lists what a member may do: `create`, `update`,
  `deactivate`, `reactivate`, `delete`, `transfer`, `add_key`, `revoke_key`,
  `revoke_sessions`, `set_role`, `set_allowed_networks`, `suspend_all`. Unset
  selects every action except `delete`. It is a list of its own so a host can
  let members manage users and keep them away from service credentials.
- **Adding a key** needs a console session that proved a second factor, and a
  sign-in within the stricter of `console.reauthentication_max_age_seconds`
  and the project's `non_human_identities.enrollment_reauth_max_age_seconds`.
  A console account without a second factor is refused with
  `second_factor_required`.
- **On by default for owners.** Where the server enables non-human
  identities (`GATEWAY_NON_HUMAN_IDENTITIES_ENABLED`), every owner of a project gets every
  one of the actions above except `delete` in its console until the host
  narrows the list. To keep owners away from service credentials, set
  `console.owner_non_human_identity_actions` in the developer project's
  config to the actions to allow, or to `[]` for none.
- **A console member's creation is re-checked in the write**, and a session
  past a refresh token's life no longer enrolls a key, for a console member or
  a person of the project: a session record carries no expiry, so it is held
  to the life its grants are.
- **Roles.** An identity's `User.effective_role` is the role it acts with in
  the project, filled on every identity a console RPC answers with. The page
  shows a held admin role the project does not allow as `admin (inactive)`.
- **Idempotent creation.** A creation's `client_request_id` is the caller's
  own: the console account that made it (`console:<account id>`), or, for the
  operator, `operator:<platform admin id>` or `operator:admin-secret`. Two
  callers that reuse an id each create an identity; neither is handed the
  other's. A receipt the operator stored under the earlier shared caller is
  not replayed by a retry; it creates once more.
- **Nothing to do** for a server that does not set the new list. While
  `GATEWAY_NON_HUMAN_IDENTITIES_ENABLED` is off, every one of the RPCs is refused, as the
  owner's and the operator's are.

### Removed: agent machines (migration `0080_remove_agent_machines`, schema 80; SQLite `0039`; **breaking for a deployment that sets `GATEWAY_AGENT_MACHINE_ENABLED` or `GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP`: both settings are removed and refuse boot, nine RPCs leave `IdentityService`, the `agent_machine` grant type is refused, and every registered machine and the delegations it held are dropped**; delegated OAuth is unchanged)

For a server that never set `GATEWAY_AGENT_MACHINE_ENABLED`, the migration
applies and nothing else changes.

An agent machine was a second way for something unattended to act as an
agent: an owner registered an engine's key, the engine enrolled a key for
each agent, and each agent key exchanged a signed challenge for a short
token (ADR-0017). A non-human identity now signs in by itself, with a key of
its own (ADR-0025), so the second way is removed and nothing of it is kept:
no RPC, setting, grant type or table answers to it. Delegated OAuth
(ADR-0016), where an agent acts for a person with that person's consent, is
not part of this and works as before.

#### Before you upgrade

1. **Remove both settings** from every environment, compose file and chart,
   whatever their value: `GATEWAY_AGENT_MACHINE_ENABLED` and
   `GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP`. A server that still finds either
   set refuses to start and names it.
2. **Plan how each service that ran through a machine will sign in.**
   Nothing carries over: the registrations, the engine keys and the agent
   keys are dropped by the migration. After the upgrade each non-human
   identity enrolls a key of its own (`AddNonHumanIdentityKey`) and signs in with a
   signed assertion (`SignInNonHumanIdentity`). Between the migration and
   that enrollment the service has no access, so schedule the two together.
3. **Stop calling the removed RPCs**, from engines, from the application an
   owner manages machines in, and from every resource: a resource that
   called `IntrospectAgentMachine` on its control requests has nothing to
   call.
4. **Take `agent_machine` out of whatever registers OAuth clients.** The
   migration removes it from the registrations already stored.
5. Apply the migration and roll out the server.

#### What is removed

- **RPCs**, all on `IdentityService`: `RegisterAgentMachine`,
  `ListAgentMachines`, `SelectAgentMachineAgents`, `RevokeAgentMachine`,
  `CreateAgentMachineChallenge`, `RegisterAgentMachineAgentKey`,
  `ExchangeAgentMachineCredential`, `ListAgentMachineAgents` and
  `IntrospectAgentMachine`, with their messages and the
  `AgentMachineOperation` enum. None is served any more, over HTTP or over
  native gRPC.
- **`NonHumanIdentityDelegation.machine_id`** (field 10; the number and the name are
  reserved). `ListNonHumanIdentityDelegations` lists the grants a human approved, and
  nothing else exists to list.
- **The `agent_machine` grant type.** `CreateOAuthClient` and
  `UpdateOAuthClient` refuse a registration that names it with
  `INVALID_ARGUMENT`: `authorization_code` is required and `refresh_token`
  is the one optional grant type.
- **Settings**: `GATEWAY_AGENT_MACHINE_ENABLED` and
  `GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP`. The delegated OAuth budgets,
  `GATEWAY_AGENT_OAUTH_PROTOCOL_PER_IP` and
  `GATEWAY_AGENT_OAUTH_INTROSPECTION_PER_IP`, now count only the delegated
  OAuth calls.
- **Audit events**: `agent_machine_registered`,
  `agent_machine_agent_enrolled`, `agent_machine_selection` and
  `agent_machine_revoked` are no longer written. **Events already recorded
  are not rewritten or deleted.** A project settings or login-policy change
  records only `non_human_identity_delegation_revoked`, with actor
  `system:non_human_identity_delegation_authority`.
- **Rate-limit tags** `agent_machine_challenge` and
  `agent_machine_introspection`. Update dashboards and alerts that name
  them.

#### Migration

`0080` runs before `0082` renames what it touches, so this section names
the tables and functions as `0080` finds them.

- **`0080_remove_agent_machines` drops `agent_machines` and
  `agent_machine_challenges` with every row**, which revokes every
  registration at once. It deletes the delegations machines held (the
  `agent_authorizations` rows with a `machine_id`) and drops that column
  and its two indexes. A token a machine's agent key was exchanged for
  before the upgrade keeps its own expiry, at most
  `GATEWAY_AGENT_OAUTH_ACCESS_SECONDS` later (300 by default, 900 at most),
  for a resource that verifies it without asking; `/oauth/introspect`
  answers inactive for it from the migration on.
- **It removes `agent_machine` from the grant types of every stored OAuth
  client and leaves the client's revision as it is**, so the grants owners
  approved through that client stand. The accounts, the clients and those
  grants are otherwise untouched.
- **It replaces six database functions** that named the dropped table or
  column, each as it was less the machine statement:
  `revoke_agent_oauth_user_authority`,
  `revoke_agent_oauth_session_authority`,
  `revoke_agent_oauth_client_authority`,
  `revoke_agent_oauth_guardian_authority`, `invalidate_agent_oauth_project`
  and `invalidate_agent_oauth_governed`. PostgreSQL does not record what a
  function's body reads, so without this each would have failed the write
  that fires it: a change of a user's password, email or status, the
  deletion of a user or a guardian edge, a new revision of an OAuth client,
  the end of a session, a project settings or login-policy write, or a
  change of a tenant or a verified domain. If you have replaced any of the
  six by hand, your version is overwritten.
- It takes ACCESS EXCLUSIVE on the two dropped tables, on
  `agent_authorizations`, and, to remove the dropped tables' foreign keys,
  on `projects` and `oauth_clients`, for its transaction; every change is
  to the catalog, and no table is rewritten. `lock_timeout` bounds each wait
  at 10 seconds. On a timeout it rolls back and leaves version 80 dirty: run
  `identity migrate force 79`, then `identity migrate` again. It deletes and
  rewrites one project at a time with `app.current_project_id` set, so it
  lifts no table's row-level security.
- SQLite `0039` does the same. There the eight triggers that named a
  dropped table or `machine_id` are dropped and created again without the
  machine statement.
- Between the migration and the last replica of the previous release going
  away, that replica fails every machine call, and its sweeper logs an error
  each pass when it deletes expired agent authorizations, which it selects
  by `machine_id`. Delegated OAuth on that replica is unaffected.
- Rolling it back restores the two tables, empty, the column, null in every
  row, the indexes, and the six functions and eight triggers as they were.
  The registrations, the delegations they held and the `agent_machine`
  grant type of each client that had it are not restored: under the previous
  release an owner registers a machine again, after a project admin adds the
  grant type back to the client.

#### Go API

`service.AgentMachine`, `AgentMachineRepository`, `AgentMachineRegistration`,
`AgentMachineChallenge`, `AgentMachineChallengeRequest`, `AgentMachineProof`
and `AgentMachineMutation`, the `NonHumanIdentityDelegationService` methods that served
machines, `service.OAuthGrantAgentMachine`,
`OAuthClient.ValidateMachineRequest` and
`service.ErrAgentMachineChallengeLimit` are removed.
`service.NonHumanIdentityAuthorization` loses `MachineID`, `MachinePublicKey` and
`RetiredMachinePublicKeys`, and `service.NonHumanIdentityDelegationAuthority` loses
`Machine`. `config.Config` loses `AgentMachineEnabled` and
`AgentMachineChallengePerIP`, and `config.DefaultAgentMachineChallengePerIP`
and `config.AgentMachineRequestMaxBytes` are removed. The four
`audit.EventAgentMachine*` constants are removed. The conformance suite
loses `conformance.RunAgentMachineConformance`; what it checked of delegated
grants (a project settings or policy change revokes and records them) runs
under `conformance.RunNonHumanIdentityDelegationConformance`.

## Next — built with Go 1.27.4 (no API or schema change)

The image and every CI job build with Go 1.27.4, up from Go 1.26.11, and the
builder image is `golang:1.27.4-alpine3.23`. Go 1.27.4 carries the standard
library fixes that govulncheck reports against Go 1.27.1 through 1.27.3,
among them GO-2026-6859 (`net/http`) and GO-2026-6809 (`crypto/x509`). The
`go` directive in `go.mod` stays at 1.26.0, so anyone embedding identity's
`pkg/` libraries can keep building on Go 1.26.11 or later on the 1.26 line.

## Next — v5.0.0: teammate keys become non-human identity keys (migration `0078_rename_non_human_identity_keys`, schema 78; **breaking for a deployment that sets `GATEWAY_TEAMMATE_KEYS_ENABLED`: the setting is removed and refuses boot, `TeammateKeyService` and `HireGrantService` are replaced by `NonHumanIdentityKeyService`, three request fields become one `labels` map, and the credential kind, its header, the token's claims, the audit events, the metrics and the Go API are renamed**; no change for a deployment that never set it)

For a server that does not set `GATEWAY_TEAMMATE_KEYS_ENABLED`, the migration
applies and nothing else changes.

The feature that lets an agent account get tokens through a registered key
was built under names that described one way of using it. Nothing it does is
specific to that use, so v5.0.0 gives it neutral ones (ADR-0024). A
non-human identity is an identity that is not a person; in this service it is
an agent account, and a **non-human identity key** is a key registered for
one. The person who allows a key gives an **approval**. The service that
registers keys is a **provisioning service**. Its identifier for one
registration is an **external id**, and whatever else it says about a key is
a set of **labels**.

The old names are gone, not deprecated: no RPC, field, setting, credential
kind or table answers to one. The feature is off by default, and one surface
served under two sets of names is a compatibility layer this project does not
keep. This is why the release is a major one.

Apart from the names, two things behave differently; each is described
below: one `labels` map replaces `company_id`, `placement_id` and
`workstation_id`, and the removed setting stops the server from starting.

### Before you upgrade

Everything that calls the feature has to move with the server, in one step:

1. **Change the setting.** Replace `GATEWAY_TEAMMATE_KEYS_ENABLED` with
   `GATEWAY_NON_HUMAN_IDENTITY_KEYS_ENABLED`, and remove the old variable
   from every environment, compose file and chart, whatever its value. A
   server that still finds it set refuses to start and names it, so an
   upgrade cannot switch the feature off unnoticed.
2. **Update the provisioning service**: the service path and methods, the
   request fields, the header its credential travels in, and the revocation
   reasons (tables below). Its credential keeps its public id and its secret;
   only the kind stored beside it is renamed, by the migration.
3. **Update the application a person approves in**: `CreateHireGrant` on
   `HireGrantService` is `CreateNonHumanIdentityKeyApproval` on
   `NonHumanIdentityKeyService`, with `labels`.
4. **Update whatever holds the keys**: the key id field of
   `CreateAgentMachineChallenge` and `ExchangeAgentMachineCredential` is
   `non_human_identity_key_id`.
5. **Update every resource that verifies the tokens**: one claim is renamed
   and two move into `labels`.
6. Apply the migration and roll out the server.

Between the migration and the last replica of the previous release going
away, that replica fails every call of the feature (its tables are renamed)
and its sweeper logs an error each pass; nothing else it serves is affected.
A token issued before the upgrade keeps the old claims until it expires, at
most 300 seconds later.

### What was renamed

**Setting**

| Before | v5.0.0 |
| --- | --- |
| `GATEWAY_TEAMMATE_KEYS_ENABLED` | `GATEWAY_NON_HUMAN_IDENTITY_KEYS_ENABLED` |

**Services and methods** (Connect and HTTP; the path is
`/identity.v1.NonHumanIdentityKeyService/<method>`)

| Before | v5.0.0 |
| --- | --- |
| `TeammateKeyService` | `NonHumanIdentityKeyService` |
| `HireGrantService` | folded into `NonHumanIdentityKeyService` |
| `HireGrantService.CreateHireGrant` | `NonHumanIdentityKeyService.CreateNonHumanIdentityKeyApproval` |
| `RegisterTeammateKey` | `RegisterNonHumanIdentityKey` |
| `RevokeTeammateKey` | `RevokeNonHumanIdentityKey` |
| `ListTeammateKeys` | `ListNonHumanIdentityKeys` |
| `StopTeammateKey` | `StopNonHumanIdentityKey` |

Who may call each method is unchanged: the provisioning service's credential
for the register and revoke calls, a person's access token for the other
three. `CreateNonHumanIdentityKeyApproval` keeps its own per-address budget.

**Messages and fields.** Every request and response message is renamed with
its method (`RegisterTeammateKeyRequest` is
`RegisterNonHumanIdentityKeyRequest`, and so on); the message `TeammateKey`
is `NonHumanIdentityKey`. A field that only changes name keeps its number.

| Before | v5.0.0 | Where |
| --- | --- | --- |
| `teammate_id` | `agent_user_id` | every request, and the key |
| `claim_id` | `external_id` | register, revoke, the key |
| `company_id`, `placement_id`, `workstation_id` | `labels` (a map) | the approval, register, the key |
| `grant_id` | `approval_id` | the approval's reply, register |
| `granted_by_user_id` | `approved_by_user_id` | the key |
| `teammate_key_id` | `non_human_identity_key_id` | `CreateAgentMachineChallengeRequest` (6), `ExchangeAgentMachineCredentialRequest` (4) |

**Revocation reasons** (`TeammateKeyRevocationReason` is
`NonHumanIdentityKeyRevocationReason`; every value keeps its number)

| Number | Before | v5.0.0 | Meaning |
| --- | --- | --- | --- |
| 1 | `TEAMMATE_KEY_REVOCATION_REASON_RELEASED` | `NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNENROLLED` | the registration ended in the ordinary way |
| 2 | `..._RECLAIMED` | `..._RETIRED` | whatever held the key was taken out of service |
| 3 | `..._REMOVED` | `..._REMOVED` | removed for a reason the others do not name; also set by a migration |
| 4 | `..._DRIFTED` | `..._KEY_COMPROMISED` | the provisioning service no longer trusts the key's holder to keep it private |
| 5 | `..._STOPPED` | `..._STOPPED` | the agent's owner or a project admin stopped the key |

**The provisioning service's credential**

| Before | v5.0.0 |
| --- | --- |
| kind `teammate_key_manager` | kind `non_human_identity_key_provisioner` |
| header `X-Teammate-Key-Manager-Key` | header `X-Non-Human-Identity-Key-Provisioner-Key` |

An existing credential keeps working with the new header: the migration
renames its kind and leaves its public id, secret and status alone. A
credential minted from now on has a public id that starts `nk_`; one minted
earlier keeps the id it has, which starts `tk_`. Nothing reads the prefix.

**The token.** It is still an `at+jwt` access token with `sub` the agent and
`act.sub` the person who approved the key.

| Claim before | Claim in v5.0.0 |
| --- | --- |
| `claim_id` | `external_id` |
| `workstation_id` | `labels.workstation_id`, for a key registered before the upgrade |
| `company_id` | `labels.company_id`, for a key registered before the upgrade |

`labels` is always present: an object of the key's labels, empty for a key
with none. A key registered from now on carries whatever labels its
provisioning service gives it. In Go, `jwt.VerifyTeammateAccessToken` is
`jwt.VerifyNonHumanIdentityAccessToken`. The challenge a key's holder signs is
still signed exactly as the server returns it; in its JSON the field
`teammate_key` is `non_human_identity_key` and the operation
`exchange_teammate` is `exchange_non_human_identity_key`, which matters only
to a holder that reads the message before signing it.

**Audit events**

| Before | v5.0.0 |
| --- | --- |
| `hire_grant_created` | `non_human_identity_key_approval_created` |
| `hire_grant_refused` | `non_human_identity_key_approval_refused` |
| `teammate_key_registered` | `non_human_identity_key_registered` |
| `teammate_key_revoked` | `non_human_identity_key_revoked` |
| `teammate_keys_listed` | `non_human_identity_keys_listed` |
| `teammate_key_manager_refused` | `non_human_identity_key_provisioner_refused` |
| `teammate_access_issued` | `non_human_identity_key_token_issued` |

In their details, `claim_id` is `external_id`, `grant_id` is `approval_id`,
`has_grant_id` is `has_approval_id`, `teammate_owner_id` is
`agent_owner_user_id`, and `owner_user_id`, which named the person who
granted, is `approved_by_user_id`. `company_id`, `placement_id` and
`workstation_id` give way to one `labels` object, on the approval's events
and on the key's. **Events already recorded are not rewritten**: a query that
spans the upgrade names both the old and the new event types.

**Metrics, rate-limit tags and logs**

| Before | v5.0.0 |
| --- | --- |
| `identity_teammate_keys_registered_total` | `identity_non_human_identity_keys_registered_total` |
| its `result="grant_refused"` | `result="approval_refused"` |
| `identity_teammate_keys_revoked_total` | `identity_non_human_identity_keys_revoked_total` |
| `identity_agent_exchanges_total{key_kind="teammate"}` | `key_kind="non_human_identity"` |
| rate-limit tags `teammate_key_manager`, `teammate_key_owner`, `hire_grant` | `non_human_identity_key_provisioner`, `non_human_identity_key_owner`, `non_human_identity_key_approval` |
| sweep target `teammate_keys`, log `teammate_keys_enabled` | `non_human_identity_keys`, `non_human_identity_keys_enabled` |

Update dashboards and alerts that name the old series.

### What behaves differently

- **`labels` replace `company_id`, `placement_id` and `workstation_id`.**
  Identity could verify none of the three, so it no longer names them: a
  provisioning service says what it has to say about a key in labels of its
  own choosing. A key or an approval carries at most 8. A name is 1 to 32
  characters of lower-case letters, digits and `_`, starting with a letter;
  a value is 1 to 128 characters of letters, digits, `-` and `_`, the rule
  the three fields had. Outside those limits a call is `INVALID_ARGUMENT`.
  - **An approval is for its labels.** A registration consumes it only when
    it carries every label of the approval with the same value; it may add
    others, as a registration added the workstation before. An approval with
    no labels asks for none.
  - **Existing rows keep their values as labels under the old names.** A key
    has `company_id` and `workstation_id`; an approval has `company_id` and
    `placement_id`. So a provisioning service that sends its three values as
    labels under those names keeps working as it did: an approval made
    before the upgrade still registers, and a resource finds the same values
    in the token under `labels`. From there it can rename its labels at its
    own pace, with new approvals and new keys.
  - **A key registered before the upgrade has exactly those two labels.**
    Repeating its registration with any other set is `FAILED_PRECONDITION`,
    as a different registration.
- **The removed setting refuses boot.** The server exits with an error that
  names `GATEWAY_TEAMMATE_KEYS_ENABLED` and its replacement whenever the old
  variable is present, set to anything.
- **Stored revocation reasons are renamed with the enum**: a key revoked as
  released, reclaimed or drifted is listed as `UNENROLLED`, `RETIRED` or
  `KEY_COMPROMISED`.

### Migration

- **`0078_rename_non_human_identity_keys` renames in place and keeps every
  row.** Tables: `teammate_keys` is `non_human_identity_keys`,
  `teammate_key_challenges` is `non_human_identity_key_challenges`,
  `hire_grants` is `non_human_identity_key_approvals`, and
  `revoked_teammate_claims` is `non_human_identity_key_revoked_external_ids`.
  Columns follow the field names above, with `teammate_owner_id` becoming
  `agent_owner_user_id`, `used_claim_id` becoming `used_external_id`,
  `registrar_credential_id` becoming `provisioner_credential_id`, and
  `owner_user_id` on a key and on an approval becoming
  `approved_by_user_id`. Constraints, indexes and row-level security
  policies take their table's new name; row-level security stays enabled and
  forced on all four tables.
- It moves `company_id` and `workstation_id` of each key, and `company_id`
  and `placement_id` of each approval, into a `labels` column (JSONB) under
  those names, and drops the columns. It rewrites two stored values: the
  credential kind (on revoked credentials too, and in the kind constraint)
  and the three renamed revocation reasons.
- It takes ACCESS EXCLUSIVE on the four tables and then on
  `project_credentials`, all small, for its transaction; `lock_timeout`
  bounds each wait at 10 seconds. On a timeout, or a deadlock with a call
  still in flight, it rolls back and leaves version 78 dirty: run `identity
  migrate force 77`, then `identity migrate` again. It writes one project at
  a time with `app.current_project_id` set, so it lifts no table's row-level
  security.
- Rolling it back puts every old name, column and stored value back and
  keeps every row. The three columns are filled from the labels of their
  names, and every other label is lost. A key or an approval made after the
  up migration therefore works under the previous release only if its
  provisioning service still sends those names.

### Go API

`service.TeammateKeyService`, `TeammateKeyRepository`, `TeammateKey`,
`TeammateKeyRegistration`, `TeammateKeyChallenge` and `TeammateKeyRevocation`
take the prefix `NonHumanIdentityKey` in place of `TeammateKey`;
`service.HireGrant` is `NonHumanIdentityKeyApproval`; the errors are
`ErrNonHumanIdentityKeysDisabled`, `ErrNonHumanIdentityKeyConflict`,
`ErrNonHumanIdentityKeyChallengeLimit`,
`ErrNonHumanIdentityKeyApprovalRefused` and
`ErrNonHumanIdentityKeyExternalIDRevoked`. A key's fields are `ExternalID`,
`AgentUserID`, `Labels`, `ApprovalID`, `ApprovedByUserID` (was `OwnerUserID`),
`AgentOwnerUserID` (was `TeammateOwnerID`) and `ProvisionerCredentialID` (was
`RegistrarCredentialID`). `NonHumanIdentityKeyRepository.RegisterNonHumanIdentityKey`
takes the key alone, and
`NonHumanIdentityKeyService.CreateNonHumanIdentityKeyApproval` takes the
agent and the labels. The limits on labels are
`service.MaxNonHumanIdentityKeyLabels`,
`MaxNonHumanIdentityKeyLabelNameBytes` and
`MaxNonHumanIdentityKeyLabelValueBytes`. In `pkg/jwt`, `TeammateAccessClaims`,
`TeammateSigner`, `SignTeammateAccessToken` and `VerifyTeammateAccessToken`
are `NonHumanIdentityAccessClaims`, `NonHumanIdentitySigner`,
`SignNonHumanIdentityAccessToken` and `VerifyNonHumanIdentityAccessToken`; a
custom `jwt.Signer` that issues these tokens implements the renamed method.
`config.Config.TeammateKeysEnabled` is `NonHumanIdentityKeysEnabled`, and
`service.CredentialKindTeammateKeyManager` is
`CredentialKindNonHumanIdentityKeyProvisioner`.

## Next — a teammate key stops with its teammate's owner and its registering credential, and the owner or a project admin can see and stop it (migration `0077_bind_teammate_keys`, schema 77; **behaviour changes behind `GATEWAY_TEAMMATE_KEYS_ENABLED`, which now needs `GATEWAY_AGENTS_ENABLED`, `GATEWAY_REVOCATION_MODE=session` and an HTTPS `GATEWAY_JWT_ISSUER`**; additive RPCs `TeammateKeyService.ListTeammateKeys` and `StopTeammateKey`; additive enum value `TEAMMATE_KEY_REVOCATION_REASON_STOPPED`; audit event `teammate_keys_listed`, and new details on `hire_grant_created`, `teammate_key_registered` and `teammate_key_revoked`; `NewTeammateKeyService`, `TeammateKeyService.CreateHireGrant` and `TeammateKeyRepository` change shape (Go API))

For a server that does not set `GATEWAY_TEAMMATE_KEYS_ENABLED`, the migration
applies and nothing else changes.

Until this release a teammate key kept minting tokens after the project
stopped admitting the teammate's owner, after the teammate changed owner
under a project admin's grant, and after the credential that registered it
was revoked; and only the managing service could see a key or stop one. This
release closes all four. **Migration 0077 revokes some existing keys** (see
Migration below).

- **`GATEWAY_TEAMMATE_KEYS_ENABLED` needs what `GATEWAY_AGENT_OAUTH_ENABLED`
  needs (start-up check).** The server refuses to start with teammate keys
  on unless `GATEWAY_AGENTS_ENABLED` is set, `GATEWAY_REVOCATION_MODE` is
  `session`, and `GATEWAY_JWT_ISSUER` is an HTTPS origin with no path, query,
  fragment or trailing slash. Turning agent accounts off now stops teammate
  tokens. Set all three before upgrading. The revocation mode and the issuer
  are settings of the whole deployment, not of teammate keys alone, so
  change either as its own step.
- **The exchange admits the teammate's owner as every other agent token does
  (behaviour change).** It checked that the owner was an active person in
  standing in a managing tenant. It now applies the owner's whole admission
  to the project, the rule a delegated token and a machine token are issued
  under: a verified email where `GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL` is
  set, a verified identity where `GATEWAY_IDV_REQUIRED` is, a date of birth
  where the project requires one, and the project's access mode and deny
  list. A teammate whose owner could not sign in today gets no token. A
  project admin who granted a hire for someone else's teammate must be
  admitted in the same way. A refusal is `UNAUTHENTICATED` and rewrites
  nothing: the tokens come back when the person is admitted again.
- **A key is bound to the teammate's owner (behaviour change).** A hire
  grant records who owns the teammate, and the key copies it. Once the
  teammate has another owner the key mints nothing, whoever granted the
  hire: a project admin's grant used to outlive a transfer for as long as
  they stayed an admin. A grant made before a transfer registers nothing
  after it (`PERMISSION_DENIED`, `hire_grant_refused`). The key works again
  only if the teammate returns to the owner it was granted under.
- **Revoking a `teammate_key_manager` credential stops the keys it
  registered (behaviour change).** Each key records its registering
  credential and is refused at its next challenge or exchange once that
  credential is revoked; repeating the registration under another credential
  returns the same `key_id` and does not bring it back. **If you rotate
  manager credentials by revoking the old one, its workstations now stop.**
  Register new claims with the new credential first, then revoke the old.
- **`CreateHireGrant` needs a recent sign-in from a live session (behaviour
  change).** Like `RegisterAgentMachine`, it is refused with
  `FAILED_PRECONDITION` (`reauthentication_required`) unless the caller
  signed in within the last five minutes and the store still holds their
  session; the session is read on the call, so an access token left over
  from a sign-out on another replica grants nothing. A hiring application
  that calls it long after sign-in must send the person to sign in again. A
  caller the project no longer admits gets the answer a sign-in would give
  them, audited as `hire_grant_refused` with step `caller_not_admitted`.
- **`TeammateKeyService.ListTeammateKeys(teammate_id, after_key_id, limit)`
  and `StopTeammateKey(teammate_id, key_id)`** are new, called with a
  person's access token: the teammate's owner or a project admin, as for
  every action on an agent, and every other caller gets one
  `PERMISSION_DENIED`. The list shows each key's claim, company,
  workstation, who granted the hire, whose teammate it was, and when and why
  it stops. A stop is immediate and final, with reason
  `TEAMMATE_KEY_REVOCATION_REASON_STOPPED` (5), which `RevokeTeammateKey`
  refuses with `INVALID_ARGUMENT`. The two calls share one
  `GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP` budget per address, counted apart
  from the managing service's. They are not on the JWT-exempt list, so a
  managing credential alone cannot call them.
- **Revoking a claim that has no key ends the claim (behaviour change).**
  `RevokeTeammateKey` for such a claim still answers with no `revoked_at`,
  and now records the claim, at once whatever the deadline: a
  `RegisterTeammateKey` that arrives for it afterwards is
  `FAILED_PRECONDITION`, where it used to store a working key. The record is
  kept for a year, as a revoked key is.
- **Audit.** `hire_grant_created` carries `grant_id` and
  `teammate_owner_id`; `teammate_key_registered` carries `placement_id` and
  `teammate_owner_id` beside `grant_id`, so a grant can be joined to its key
  after the sweeper deleted the grant; `teammate_access_issued` carries
  `teammate_owner_id` too. `teammate_key_revoked` now has the
  key as its target and `key_registered` in its details (false for a claim
  revoked before it had a key); its actor is the credential, or the person
  who stopped the key. `teammate_keys_listed` records a project admin's look
  at someone else's teammate, and every look refused to someone who may not
  act on the teammate.
  `identity_teammate_keys_revoked_total` counts `StopTeammateKey` too, as
  `schedule="immediate"`.
- **One log field.** A managed owner or grantor refused at a teammate
  exchange or a hire grant is logged as `managed_account_refused` with
  `surface` `agent_owner`, as on every other agent token; it was
  `teammate_exchange` or `hire_grant`.
- **Go API.** `service.NewTeammateKeyService` takes the `*AuthService` whose
  owner rules it applies, the credential store, the repository and the
  metrics registry; `TeammateKeyService.WithManagedStanding` is gone, since
  that standing is the auth service's. `CreateHireGrant` takes an
  `AgentOAuthHuman`. `TeammateKeyRepository` gains `ListTeammateKeys`;
  its `RevokeTeammateKey` returns a `TeammateKeyRevocation`, and its
  `RegisterTeammateKey` matches the grant's `TeammateOwnerID` and can return
  `ErrTeammateClaimRevoked`. `TeammateKey` gains `TeammateOwnerID` and
  `RegistrarCredentialID`, and `HireGrant` gains `TeammateOwnerID`.

### Migration

- **`0077_bind_teammate_keys` revokes every existing key it cannot bind,
  whatever `GATEWAY_TEAMMATE_KEYS_ENABLED` is set to**, with reason `removed`
  and no drain, as 0055 did. It keeps a key when both of these hold:
  - the person who granted its hire is the teammate's owner today. A key a
    project admin granted for someone else's teammate, or one whose teammate
    has changed owner or is gone, cannot say whose teammate it was, and is
    revoked;
  - its project has only ever had one `teammate_key_manager` credential,
    revoked ones counted. Credentials are never deleted, so that one
    registered the key. In a project with several, nothing recorded which
    one did, and its keys are revoked.

  A key bound to a credential that is already revoked is kept and stops
  working. A key already revoked keeps its time and reason; one that was
  draining stops now. To recover a revoked key, have the teammate's owner or
  a project admin call `CreateHireGrant` again and register a new key pair
  under a new claim: the old public key stays unique in its project for the
  year a revoked key is kept.
- **Hire grants not yet used** when the migration runs were made before the
  owner was recorded and register nothing (`PERMISSION_DENIED`). Create them
  again.
- **Roll out the server before anything registers a key.** A server of the
  previous release still running once 0077 is applied fails
  `RegisterTeammateKey` with an internal error, because its keys name no
  owner or credential, makes hire grants that register nothing, and keeps
  exchanging without the new checks until it is replaced.
- It adds `hire_grants.teammate_owner_id`, `teammate_keys.teammate_owner_id`
  and `teammate_keys.registrar_credential_id`, the constraint
  `teammate_keys_bound` (a working key names both), the index
  `teammate_keys_teammate_idx` and the table `revoked_teammate_claims`, with
  row-level security like its neighbours. It takes ACCESS EXCLUSIVE on
  `hire_grants` and `teammate_keys`, both small, for its transaction;
  `lock_timeout` bounds the wait at 10 seconds. On a timeout it rolls back
  and leaves version 77 dirty: run `identity migrate force 76`, then
  `identity migrate` again. It reads `users` and writes `teammate_keys` one
  project at a time with `app.current_project_id` set, so it lifts no
  table's row-level security and does not lock `users`.
- Rolling it back drops the three columns, the constraint, the index and
  `revoked_teammate_claims`. The keys it revoked stay revoked, and an older
  release reads the rest without either binding.

## Next — two managed-account refusals are logged as what they are (no migration; no API change; `ErrManagedResetLimited` is renamed `ErrManagedSetupLimited` (Go API))

- **A capped set-up link.** A new managed account's set-up link refused
  past the per-delivery-address cap (`GATEWAY_TENANT_INVITATION_MAX_PER_RECIPIENT`)
  logs `managed_account_create_refused` with `reason=limited`, as a reset
  past the cap already did. It logged `store_error`, which reads as a
  database failure and hid the limit from whoever watches for abuse. The
  caller's answer, `RESOURCE_EXHAUSTED`, is unchanged.
- **An owner's set-up link.** An admin revoking an owner's set-up link logs
  `tenant_invitation_revoke_refused` with `reason=not_permitted` instead of
  `store_error`. The answer, `PERMISSION_DENIED`, is unchanged.
- **Go API.** The cap's error covers both kinds of set-up link, so
  `ErrManagedResetLimited` is renamed `ErrManagedSetupLimited`.

## Next — the console signs developers up and redeems the developer project's reset and verification links (no migration; no API change; `ConsoleEmailLinks`, `AuthService.WithConsoleLinks`, `ProjectConsoleService.ConsoleEmailLink`, `ConsoleOptions.SignUp`, `ConsoleOptions.PasswordReset` (Go API))

For a server that does not set `GATEWAY_CONSOLE_ENABLED`, nothing changes.

- **The developer project's reset and verification links go to the
  console.** A password-reset or email-verification email to a developer
  account now links to `/console/?token=…&page=reset-password` or
  `…&page=verify-email`, with the project's publishable key, on the
  developer project's primary auth domain, else on `GATEWAY_APP_BASE_URL`:
  where owner invitations already link. Before, they went to
  `/auth/reset-password` and `/auth/verify-email`, which identity does not
  serve, so a developer who signed up on their own could not verify their
  address and so could not open the console.
  - Make sure that address reaches this server.
  - `GATEWAY_EMAIL_LINK_BASE_URL` no longer applies to the developer
    project. Its own `branding.email_link_base_url` still does, if you
    would rather serve those pages yourself.
- **The console signs developers up.** Where the developer project lets
  people create their own email accounts, *Create an account* opens a form
  on the page instead of linking to `/auth/`. Where the server asks for a
  check that a person is human at sign-up (`GATEWAY_ASSURANCE_ENABLED` with
  `GATEWAY_ASSURANCE_ENFORCE_PASSWORD_SIGNUP`), the page still links to
  `/auth/?project_key=…`, which can show that check. Where the project lets
  nobody sign up, the page no longer offers to.
- **The console resets a forgotten password.** The sign-in form offers a
  reset link where `GATEWAY_PASSWORD_RESET_ENABLED` is on and the server
  asks for no check first (`GATEWAY_ASSURANCE_ENFORCE_PASSWORD_RESET` with
  assurance on). The link opens a page that sets the new password.
- **Go API.** `AuthService.WithConsoleLinks` takes the `ConsoleEmailLinks`
  that `ProjectConsoleService` implements; `app.New` wires it whenever the
  console is built.

## Next — the console takes developer-project accounts, and its settings are stored (migrations `0075_add_project_owner_admissions`, `0076_exempt_console_from_agent_revocation`, schema 76; SQLite `0037`; `GATEWAY_DEVELOPER_PROJECT_ID` (required by the console); a `console` section in `config_json`; additive RPCs `AdminAppointProjectOwner`, `AdminListProjectMembers`, `AdminRemoveProjectMember`, `ListProjectUsers`, `GetProjectUser`, `InviteProjectUser`, `DeactivateProjectUser`, `ReactivateProjectUser`, `DeleteProjectUser`, `SendProjectUserPasswordReset`, `SetProjectUserRole`; additive fields `GetProjectSettingsResponse.editable_sections`, `ListProjectUsersResponse.allowed_actions`; audit events `project_owner_admission_pending`, `project_owner_appointed`, `project_member_removed`, `user_role_changed`)

For a server that does not set `GATEWAY_CONSOLE_ENABLED`, the migrations
apply and an admin's `UpdateUser` that changes a role now records
`user_role_changed`; nothing else changes. The console, added in the entry
below, has not been in a release before, so this entry and that one together
describe it as it ships.

- **Console accounts are accounts of a developer project**, kept apart from
  the default project's.
  - Set `GATEWAY_DEVELOPER_PROJECT_ID` to the id the project should have,
    for example `developers`. `GATEWAY_CONSOLE_ENABLED` refuses to boot
    without it, and the id must differ from `GATEWAY_DEFAULT_PROJECT_ID` and
    from `GATEWAY_STAFF_PROJECT_ID`.
  - The server creates the project at boot when no project has that id: its
    own storage scope, one publishable key, an empty config. A project that
    already has the id is used as it is. Boot fails when another project
    already holds a storage scope of that name.
  - **A new developer project admits nobody.** Nobody signs up or signs in
    to the console until you give the project an access mode with
    `UpsertProjectConfig`.
- **Creating projects** is `console.self_service_projects` and
  `console.max_projects_per_account` in the developer project's
  `config_json`, read on every call:

  ```json
  {"access": {"mode": "invite"}, "console": {"self_service_projects": true, "max_projects_per_account": 10}}
  ```

  `CreateProject` is off until you store `self_service_projects: true`.
- **The `console` section** also holds `owner_admission`,
  `owner_user_actions`, `owner_editable_settings` and
  `reauthentication_max_age_seconds`. It takes effect only in the developer
  project's config. See
  [Project console](../docs-site/src/pages/docs/operations/project-console.astro)
  for each setting, its default and its range.
- **Opening the page.** `/console/` now answers only on a request that names
  the developer project: on one of its auth domains, or as
  `/console/?project_key=<its publishable key>`. The key is logged at boot
  (`developer_project_ensured`). On the default project's address the page
  is 404. The page sends the key in `X-Project-Key` with every call, and a
  script that calls the console RPCs must do the same.
- **Appointing owners.**
  `AdminAppointProjectOwner` makes someone the owner of a project you
  created: an existing developer account at once, an address by a mailed
  single-use invitation that sets its account up, or, where you list
  `verified_email`, the first account to prove an address.
  `AdminListProjectMembers` shows members and pending appointments, and
  `AdminRemoveProjectMember` removes either. An invitation's token goes
  only into its email, so that method needs a mailer that delivers. The
  three take the admin secret or a platform admin's token, as every operator
  RPC does. The developer and staff projects have no members.
- **Owners manage their projects' users** through the eight new console
  RPCs and the page's Users tab. Each action must be listed in
  `owner_user_actions` (all but `delete` by default) and needs a sign-in
  within `reauthentication_max_age_seconds` (900 by default). An owner never
  sets a password or sees a credential. Each action is recorded in the audit
  log of the project acted on, with the owner as actor.
- **What members may edit** is now `owner_editable_settings`, with the list
  from the entry below as its default. It cannot name `oauth`, `assurance`
  or `console`, and of `accounts` members still edit only `email_signup` and
  `username_signup`.
- **Agent machines.** A change to the `console` section leaves a project's
  agent machines and agent authorizations standing.
- **Go API.** `service.NewProjectConsoleService` takes a
  `ProjectConsoleDeps`; `ProjectMemberStore` gains the appointment methods;
  `ui.ConsoleHandler` takes a function that returns the page's options;
  `middleware.ScopeFromResolved` is now `(*service.ResolvedProject).Scope`.

### Migrations

- `0075_add_project_owner_admissions` creates `project_owner_admissions`
  with foreign keys to `projects` and `users`, taking SHARE ROW EXCLUSIVE on
  both for the length of the catalog change; `lock_timeout` bounds the wait
  at 10 seconds. On a timeout it rolls back and leaves version 75 dirty: run
  `identity migrate force` with the version applied before it, then
  `identity migrate` again. Rolling back drops the pending appointments and
  keeps the memberships.
- `0076_exempt_console_from_agent_revocation` (SQLite `0037`) replaces one
  function in place and locks no table.

## Next — configuration reference: every project setting and server setting, described through the API (no migration; additive RPCs `AdminDescribeProjectSettings`, `AdminGetServerSettings`, `AdminListProjects`; additive fields `GetProjectConfigResponse.version`, `UpsertProjectConfigRequest.expected_version`, `UpsertProjectConfigResponse.version`; `ControlPlaneProjectStore.ListProjects`, `ControlPlaneAdminService.WithServerConfig`, `Config.ServerSettings` (Go API))

Nothing changes for an existing caller. See
[Reading all configuration through the API](./IDENTITY.md#reading-all-configuration-through-the-api).

- **What it is.** Three read-only operator RPCs, authorized by the admin
  secret or a platform admin's token like the other `Admin*` RPCs, so that a
  host can build its own admin
  screens from the API alone. `AdminDescribeProjectSettings` is a catalog of
  every key a project's `config_json` can hold: path, type, allowed values,
  bounds, default, format, whether it is a write-only secret and which RPC
  sets it, and whether the project's members may change it.
  `AdminGetServerSettings` lists every `GATEWAY_*` setting with its default
  and the value in use. `AdminListProjects` pages through the projects.
- **Secrets stay out.** `AdminGetServerSettings` shows a boolean or an
  integer, and a string only when it is on a reviewed list of settings that
  hold nothing secret. Every other setting, and any value with credentials
  inside a URL, reports only whether it is set and whether it differs from
  its default. In the catalog a secret project setting is marked
  `secret`: set it with the RPC `set_by_rpc` names, never by typing a value
  into `config_json`.
- **Secrets are write-only in the whole config.** `GetProjectConfig` and
  `UpsertProjectConfig` no longer return the stored ciphertext of any secret
  setting (client secrets, private keys, the Play service-account key).
  `UpsertProjectConfig` keeps a stored secret the written config leaves out,
  wherever the object it sits in is still there, so writing back a config
  read with `GetProjectConfig` keeps every secret; removing the object
  removes its secret. A caller that copied ciphertext between projects
  through these RPCs must set each secret with its own RPC instead.
- **Guarded config writes.** `GetProjectConfig` now returns the config's
  `version`. Send it back as `UpsertProjectConfigRequest.expected_version`
  and the write lands only if no other write has landed since; otherwise it
  is `ABORTED` and nothing is written, so two operators editing one project
  cannot silently overwrite each other. Left unset, a write replaces whatever
  is stored, exactly as before. `0` is a real version (a config never
  written), so the field is `optional`: unset and `0` differ.
- **An older server** does not know the new RPCs: over HTTP it answers
  `UNAUTHENTICATED`, and through an embedder's native gRPC server
  `UNIMPLEMENTED`. It ignores `expected_version`, so a guarded write to it is
  an unguarded one: check for `version` in a `GetProjectConfig` response
  before relying on the guard during a rollout.
- **Embedders.** `AdminGetServerSettings` reads the `Config` the server was
  built with, not the environment, so it describes an embedded server
  correctly. A type that implements `service.ControlPlaneProjectStore` must
  add `ListProjects`. `ControlPlaneAdminService.GetProjectConfig` and
  `UpsertProjectConfig` now also return the version, and `UpsertProjectConfig`
  takes the expected version (`nil` for none).
- **Reference docs.** Six agent settings whose defaults the configuration
  reference showed as empty now show them
  (`GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP` and the
  `GATEWAY_AGENT_OAUTH_*` limits). Their values did not change.

## Next — platform admins: the staff project's accounts can act as the operator, with their own sign-in (migrations `0073_add_session_second_factor` and `0074_add_platform_admin_grants`, schema 74; SQLite `0036`; additive RPCs `AdminGrantPlatformAdmin`, `AdminRevokePlatformAdmin`, `AdminListPlatformAdmins`; audit events `platform_admin_refused`, `platform_admin_granted`, `platform_admin_revoked`; `GATEWAY_STAFF_PROJECT_ID`, `GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS`; **`CreateFirstPlatformAdmin` now always requires the admin secret**; `OperatorCredentials`, `PlatformAdminStore`, `ControlPlaneAdminService.WithStaff` (Go API))

See [ADR-0023](./adr/0023-staff-and-developer-projects.md). Nothing changes until `GATEWAY_STAFF_PROJECT_ID` is set, except the bootstrap (below).

- **What it is.** Set `GATEWAY_STAFF_PROJECT_ID` to name a staff project. The server creates it at boot if no project has that id, with sign-up by invitation only; point it at an existing project to use that one. Accounts of the staff project can then be granted **platform admin**, and every operator RPC (every `Admin*` RPC, the project-config, auth-domain and login-policy RPCs, and the tenant operations) accepts a platform admin's access token in `Authorization` as it accepts the admin secret. A host can build its own admin UI on the operator RPCs without putting the admin secret in a browser.
- **Requirements.** `GATEWAY_STAFF_PROJECT_ID` needs the postgres driver and `GATEWAY_REVOCATION_MODE=session`, and must differ from the default project; boot refuses otherwise.
- **When a token is admitted.** On every call, read from the store:
  - the request resolves to the staff project (send its publishable key in `X-Project-Key`, minted with `AdminCreateProjectCredential`, or use its auth domain);
  - the account is an active person with a verified email, not managed by a tenant, and holds a grant;
  - the token's session exists, is not revoked, and was opened by a sign-in that proved a second factor: a TOTP or recovery code, or a passkey with user verification. A recovery-email session never qualifies;
  - a change needs a sign-in no older than `GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS` (60 to 3600, default 900); otherwise `FAILED_PRECONDITION` `reauthentication_required`.

  Every other refusal is `PERMISSION_DENIED`, the same for every check, and is audited in the staff project as `platform_admin_refused` with the reason.
- **Second factor on sessions.** Each session now records whether its sign-in proved a second factor. Sessions that existed before the upgrade read as not, so a platform admin signs in again after upgrading.
- **What only the admin secret may do.** `CreateFirstPlatformAdmin`; revoking the last platform admin; and a change to the staff project that would end the caller's own sign-in to it (an access policy that no longer admits them, or `login.allowed_methods` that exclude every method their account has), which a platform admin gets as `FAILED_PRECONDITION`.
- **Getting started.**
  1. Set `GATEWAY_STAFF_PROJECT_ID`, `GATEWAY_REVOCATION_MODE=session` and `GATEWAY_ADMIN_API_SECRET`.
  2. Mint the staff project a publishable key: `AdminCreateProjectCredential{project_id: <staff>, kind: "publishable"}`.
  3. `CreateFirstPlatformAdmin{email}` with the admin secret. It makes an active, verified account of the staff project with the in-project admin role, and grants it.
  4. Sign in as that account (with the staff project's key), enroll TOTP (`BeginTotpSetup`, `VerifyTotpSetup`) or a passkey, and sign in again with it. That session's token now acts as the operator.
  5. Invite more staff into the staff project (`InviteUser`, as its in-project admin) and grant them with `AdminGrantPlatformAdmin`.
- **Browsers.** A host UI on another origin calls the operator RPCs cross-origin. The preflight carries no project key, so it resolves by `Host`: add the UI's origin to `GATEWAY_ALLOWED_ORIGINS`.

### Breaking: the first-admin bootstrap

`CreateFirstPlatformAdmin` used to be trust-on-first-use, open without a credential when no admin secret was set, and wrote a row to `platform_admins` that nothing ever signed in. An account it makes can now act as the operator, so:

- it always requires `GATEWAY_ADMIN_API_SECRET` (`UNIMPLEMENTED` without one, `PERMISSION_DENIED` for a wrong one) and `GATEWAY_STAFF_PROJECT_ID` (`FAILED_PRECONDITION` without one);
- it refuses an address the staff project already has an account for (`ALREADY_EXISTS`): grant that account instead;
- `platform_admins` is dropped by migration 0074. Its rows conferred nothing and are not carried over; make the first platform admin again.

### Go API

- Every operator method on `ControlPlaneAdminService` takes `caller service.OperatorCredentials` in place of `secret string`. `OperatorCredentials` gains `Staff StaffCaller`, the verified token identity; the Connect handler fills it from the identity headers the auth middleware sets.
- `PlatformAdminStore` is now the grant store (`GrantPlatformAdmin`, `RevokePlatformAdmin`, `IsPlatformAdmin`, `ListPlatformAdmins`); `PlatformAdmin` and its statuses are gone.
- `ControlPlaneAdminService.WithStaff(StaffAccess{...})` turns platform admins on; `identityserver` does it from `GATEWAY_STAFF_PROJECT_ID`.
- `audit.ContextWithActor` names the actor of every event logged under a context that names none.

### Migration

`0073_add_session_second_factor` adds a boolean with a constant default to `sessions`: a catalog-only change that briefly takes ACCESS EXCLUSIVE on `sessions`. `0074_add_platform_admin_grants` creates `platform_admin_grants` with foreign keys to `projects` and `users` (SHARE ROW EXCLUSIVE on both while the triggers are added) and drops `platform_admins`. Both bound the lock wait with `lock_timeout` 10s; on a timeout, `identity migrate force` the previous version and migrate again. Rolling back restores an empty `platform_admins` and leaves no platform admin.

## Next — project console: a project's own members manage it, signed in with an account (migration `0072_add_project_members`, schema 72; additive RPCs `CreateProject`, `ListMyProjects`, `GetProjectSettings`, `UpdateProjectSettings`; audit events `project_created`, `project_settings_updated`; `GATEWAY_CONSOLE_ENABLED` (off by default); a page at `/console/`; `ProjectMemberStore`, `ProjectConsoleService` (Go API))

Nothing changes until `GATEWAY_CONSOLE_ENABLED` is set. See
[ADR-0022](./adr/0022-project-console-and-project-members.md) and, for the
developer project, the `console` settings and appointing owners, the entry
above and [ADR-0023](./adr/0023-staff-and-developer-projects.md).

- **What it is.** With `GATEWAY_CONSOLE_ENABLED=true` (postgres only; any
  other driver refuses to boot) the server serves a page at `/console/`
  where an account of the **developer project** (`GATEWAY_DEVELOPER_PROJECT_ID`)
  signs in and manages the projects it is a member of. The operator's admin secret is not involved
  and its RPCs are unchanged.
- **Creating projects.** `console.self_service_projects: true` in the
  developer project's config lets a console account create a project it owns
  (`CreateProject`), up to `console.max_projects_per_account` (1 to 100;
  unset selects 10), and spends a per-address budget the size of
  `GATEWAY_RATE_LIMIT_SIGNUP_PER_IP` over HTTP. Through an embedder's native
  gRPC server that budget is the host's to enforce, as it is for
  `CreateTenant`. It needs `GATEWAY_CONSOLE_ENABLED`. A project made this way
  has one publishable credential and **no access mode, so nobody can sign up
  or sign in to it until its owner chooses one** in the console.
- **Who can reach it.** Console accounts are the developer project's
  accounts, so its access mode decides who can have one. With that mode
  `open` and self-service projects on, anyone can create a project. A caller must be an active person with a verified email; an
  agent, an anonymous account and a tenant-managed account are refused.
- **What a member can change.** By default (`console.owner_editable_settings`
  changes it) only these sections of a project's `config_json`: `access`, `age_gate`, `anonymous`, `cors`, `guardian`,
  `jurisdictions`, `login`, `recovery_emails`, `tenants`, and in `accounts`
  the fields `email_signup` and `username_signup`. Everything else (`oauth`,
  `accounts.domain`, `branding`, `email_delivery`, `phone`, `passkey`,
  `assurance`, `products`) stays the operator's and is neither shown to nor
  writable by a member. A member's write passes the same validation as
  `UpsertProjectConfig`. Settings are shown as the server reads them: under
  their canonical names, with a field at its default left out, whatever
  letter case an operator's blob used, and a member's section is stored the
  same way. A key this version does not know is refused on a write and not
  shown on a read, and saving a section replaces it, so let a rollout finish
  before members edit a section it adds a field to.
- **Agent machines.** A member's change to `access`, `age_gate`,
  `jurisdictions`, `login` or `recovery_emails` revokes the project's agent
  machines and agent authorizations, as the same change by an operator does
  (migration 0071); the other member-editable sections leave them.
- **Product age guardrails.** While any product of a project sets
  `minimum_age_band`, its members cannot change `age_gate` or
  `jurisdictions`, which the guardrail is built on. A project with no
  guardrail leaves both to its members, with no floor: review them before
  adding a guardrail.
- **Existing projects.** A project an operator created has no members until
  the operator appoints an owner with `AdminAppointProjectOwner` (the entry
  above).
- **Deleting an account** deletes its memberships. A project whose only
  owner is deleted keeps running and is the operator's to manage.

### Migration

`0072_add_project_members` creates `project_members` with foreign keys to
`projects` and `users`. Creating them takes SHARE ROW EXCLUSIVE on both
tables for the length of the catalog change, blocking writes, not reads;
`lock_timeout` bounds the wait at 10 seconds. On a timeout the migration
rolls back and leaves version 72 dirty: run `identity migrate force 71`, then
`identity migrate` again. Rolling back drops the memberships and keeps the
projects.

## Next — a project settings write ends agent machines and grants only when it changes what their authority depends on (migration `0071_scope_project_agent_revocation`, schema 71; SQLite `0035`; no API or configuration change)

- **What still ends them.** A change to the project's status, or to any
  `config_json` setting other than `branding` (and each
  `products.<slug>.branding`), `cors`, `email_delivery`, `accounts`,
  `tenants`, `phone`, `anonymous` and `guardian`, revokes every agent machine
  and agent authorization in the project, as before. A key this version does
  not know revokes too, as does a value that is not a JSON object. A
  login-policy change still revokes project-wide.
- **What no longer does.** A write that changes only the settings listed
  above, or writes the same settings again, leaves machines and grants as
  they are. Before, any change to `config_json` revoked them all, so each
  machine's owner had to sign in again to register it.
- **Audit.** Each machine and grant a project settings or login-policy change
  revokes is now recorded, by the database in the same transaction, as
  `agent_machine_revoked` or `agent_oauth_revoked` with actor
  `system:agent_authority`, the machine or grant as target and details
  `cause` (`project_settings` or `login_policy`), `owner_id` and, for project
  settings, `changed`: the names of the settings that changed (`config_json`
  for a value that is not an object), with `status` when the status did. Find
  an owner's revocations by `owner_id`, not by actor. A write that revokes
  nothing records nothing. A request no owner has approved is not recorded,
  and a machine's grants, which its revocation ends with it, are not recorded
  one by one. These rows go to the datastore only, not the audit log line.
- **Migration.** 0071 replaces the `agent_oauth_project_policy` trigger and
  `invalidate_agent_oauth_project`, which now takes the cause, and adds
  `agent_authority_settings` and `agent_authority_changes`. It revokes
  nothing itself. It takes an ACCESS EXCLUSIVE lock on `projects` briefly; on
  a lock timeout, `identity migrate force 70` and `identity migrate` again.
  Rolling back restores the old trigger; the audit events written stay.
- **SQLite.** The comparison is the same, but on the stored text: a setting
  whose nested keys are written in another order counts as changed.

## Next — managed-account polish: a deactivated agent comes back only behind an owner in standing; the managed token ceiling always holds; `owners_notice_due`; `identity_managed_help_limited_total`; an unread standing is `UNAVAILABLE` (no migration; an audit detail and a log field renamed; one metric; one stricter start-up check)

- **`ReactivateAgent` needs the owner's standing.** An agent whose owner is a
  managed account that is suspended, removed or not set up, or an owner that
  is not active, is not reactivated, by its owner or by an admin:
  `FAILED_PRECONDITION`, audited as `agent_reactivated` unsuccessful with
  `step` `owner_not_eligible`. An owner whose standing cannot be read is
  refused with that error (`step` `owner_standing_unread`) and may be
  retried. An orphan, whose owner is gone, is reactivated as before.
- **The one-minute ceiling always holds.**
  `GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS` above 60 is used as 60 even
  with `GATEWAY_MANAGED_ACCOUNTS_ENABLED` off (boot still refuses it with the
  switch on), so managed accounts that exist when the switch is turned off
  keep one-minute tokens. An agent with no owner now gets the short lifetime
  too, as one whose owner cannot be read already did.
- **Switching managed accounts off.** The switch gates new managed accounts,
  set-ups, resets and the tenant routing of help requests; the accounts that
  exist keep their restrictions, and suspending or removing one still ends
  its sessions at once. Boot no longer requires
  `GATEWAY_REVOCATION_MODE=session` or a session cache TTL of at most 60 once
  the switch is off: keep both while any managed account exists, or another
  replica may serve a suspended account's session until its cache expires.
- **Suspension and restore.** After a managed account is suspended or
  removed, its refresh tokens are refused with `UNAUTHENTICATED`, and its
  access tokens stop within a minute. Restoring the membership does not
  reactivate the agents the suspension, removal or reset deactivated:
  `RestoreTenantMemberResponse.agents_left_deactivated` counts them at the
  moment of the restore (every agent of the account then deactivated), and
  the owner reactivates each with `ReactivateAgent`.
- **Audit detail renamed.** `managed_account_reset`'s `owners_told` is now
  `owners_notice_due`: it says the reset was one admin's of another, so the
  owners are due a notice, which is sent off the request path;
  `managed_account_reset_owners_notified` records how many it reached.
  Readers of the old key should read both until their retained events age
  out.
- **Greetings.** The reset notice greets the account as the set-up email
  does: by the name its admin typed only for a tenant an operator created,
  and by the address's local part for a self-service tenant.
- **Help requests.**
  - A request a daily cap kept from its tenant is counted in
    **`identity_managed_help_limited_total{outcome}`** (`tenant_limited`,
    `source_limited`). Alert when it rises: a tenant is being flooded, or
    one member keeps asking.
  - The reason is trimmed and cut to 1024 bytes once, on a character
    boundary, so the filed request and the managed audit entry carry the
    same text.
  - A request about a managed account goes to its tenant, not the project's
    admins, except when the tenant has no active owner or admin to tell, the
    lookup could not run, or managed accounts are off; those are filed for
    the project's admins as before.
  - The source key is an HMAC under a key derived from
    `GATEWAY_TOTP_RECOVERY_PEPPER`; rotating the pepper restarts every
    source's daily count.
- **An unread standing is retryable.** When a managed account's standing in
  its tenant cannot be read (the membership or tenant store failing), the
  account, or an agent it owns, is refused with `UNAVAILABLE` (`server_error`
  from the agent OAuth token endpoint), never `FAILED_PRECONDITION`, and
  nothing is revoked: retry. Agent creation, transfer, offer acceptance and
  reactivation refused this way are audited unsuccessful with `step`
  `owner_standing_unread`. With `GATEWAY_MANAGED_ACCOUNTS_ENABLED` on, boot
  now refuses to start without the membership and tenant stores, so this
  answer never stands for a missing store, which would set managed accounts
  apart from personal ones. A host that injects its own repository and keeps
  managed accounts off must wire both stores itself if any managed account
  exists in its data.
- **One log field.** Every `managed_account_refused` line names where the
  refusal happened in `surface` (it was `path` on the credential fence, the
  personal-only refusals, SCIM and ordinary invitations); alerts and queries
  on `path` should move to `surface`.
- **Config reference.** `GATEWAY_MANAGED_HELP_*` is listed under Projects &
  tenancy, `GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS` under JWT & tokens
  and `GATEWAY_TENANT_MEMBERS_PAGE_URL` under Email & branding.

## Next — restoring a managed account says how many of its agents stay off (additive field `RestoreTenantMemberResponse.agents_left_deactivated`; no migration; `MembershipService.RestoreTenantMember` returns a `RestoredMember` (Go API))

Suspending, removing or resetting an account a tenant manages deactivates its
agents, and restoring the membership does not bring them back: their owner
reactivates each with `ReactivateAgent`. So the admin who restores knows that:

- **`agents_left_deactivated`** on `RestoreTenantMemberResponse` counts the
  managed account's agents that are still deactivated; it is 0 for a personal
  member, whose agents a tenant never deactivates.
- **Audit and logs.** A managed account's restore records
  `tenant_member_restored` with `managed: true` and `agents_left_deactivated`
  in the details, and logs `managed_account_restored` with the count. A
  personal member's restore is audited as before.
- **Refusal.** Where the account store is not wired, a managed account's
  restore is refused (`INTERNAL`) before anything is written, as its agents
  cannot be counted.
- **Go API.** `MembershipService.RestoreTenantMember` returns
  `*RestoredMember` (`Membership`, `AgentsLeftDeactivated`) in place of
  `*TenantMembership`.

## Next — a managed account's credential and admin calls need a live session; managed accounts own agents (no migration; every tenant-admin call reads a managed caller's session; `GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS` (default 60); `MembershipService.ListTenantMembers`, `ListTenantInvitations`, `CheckManagedAddresses`, `DomainService.ListTenantDomains` and `AuthService.CreateAgent` take a `SessionSignIn` (Go API))

A reset, suspension or removal ends a managed account's sessions at once on
the replica that wrote it, but another replica may keep serving its cached
answer for up to `GATEWAY_SESSION_CACHE_TTL_SECONDS`. Nothing such a token
does there may outlast the reset.

- **The fence.** Passkey registration (begin and complete), two-step
  enrolment (`BeginTotpSetup`, `VerifyTotpSetup`), `RequestPhoneVerification`, `VerifyPhoneCode`,
  `LinkIdentity`, `ChangePassword`, `CreateAgent` and every tenant-admin call
  (each one that needs an active owner or admin of the tenant, in the
  membership and the domain services) read the caller's account and the
  token's session from the store, never the session cache. A managed caller
  whose account is not active is `FAILED_PRECONDITION`; one whose session has
  ended, belongs to another account or is not named (a token without `sid`)
  is `UNAUTHENTICATED`. The credential calls also hold a managed caller to its
  standing in its tenant: set up, an active membership, a tenant that is not
  suspended (`FAILED_PRECONDITION` otherwise). Each refusal logs
  `managed_account_refused` with the
  `path` and `reason`. Personal callers are not read for; they cost one
  account read on a tenant-admin call.
- **Agents.** An account a tenant manages may now own agents (created for
  it, transferred or offered to it, or reassigned to it) while it stands in
  its tenant: set up, active, with an active membership of a tenant that is
  not suspended. `CreateAgent` from the account itself also needs a live
  session (the fence). An agent whose managed owner falls out of standing
  holds no session, and a suspension, removal or reset deactivates the
  account's agents, which stay deactivated until the owner reactivates them.
- **Short access tokens.** A managed account's access tokens last
  `GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS` (default 60; boot refuses more
  than 60 while `GATEWAY_MANAGED_ACCOUNTS_ENABLED` is on, and a negative value
  always; never longer than `GATEWAY_JWT_EXPIRY_SECONDS`), and a sign-in
  reports that in `expires_in`. The same cap applies to every token of an
  agent a managed account owns: its session tokens, its delegated and machine
  tokens, and its teammate-key tokens (an agent whose owner cannot be read
  gets the short lifetime). Services that verify access tokens themselves
  therefore stop honouring a suspended, removed or reset managed account, and
  its agents, within a minute, and its refresh is refused. Personal accounts'
  and their agents' tokens are unchanged.
- **With managed accounts off** no managed account exists, so nothing
  changes but the account read on tenant-admin calls.
- **Go API.** `MembershipService.ListTenantMembers`,
  `ListTenantInvitations`, `CheckManagedAddresses`, `DomainService.ListTenantDomains` and
  `AuthService.CreateAgent` gain a `SessionSignIn` after the caller's id. A
  `DomainService` with no account store (`WithAccounts`) refuses every
  tenant-admin call, as it cannot read the caller.

## Next — a help request about a managed account goes to its tenant (migration `0070_add_managed_help_notices`, schema 70; audit event `managed_account_help_requested`; `GATEWAY_MANAGED_HELP_MAX_PER_TENANT`, `GATEWAY_MANAGED_HELP_MAX_PER_SOURCE`, `GATEWAY_TENANT_MEMBERS_PAGE_URL`; `ManagedHelpStore`, `AdminHelpRouter` (Go API))

Someone who cannot sign in to an account a tenant manages can only be helped
by that tenant, so `RequestAdminHelp` about such an account now tells the
tenant's owners and admins instead of filing it for the project's admins.

- **What changes, with `GATEWAY_MANAGED_ACCOUNTS_ENABLED` on.** The reply is
  the same fixed, empty answer for every address, and the lookup runs off the
  request path, as a password reset's does. When the address is a managed
  account whose membership of its tenant is active or suspended, the tenant's
  active owners and admins (active accounts, the account itself excepted) are
  mailed "<name> (<address>) asked for help signing in.", naming the account
  by its stored display name (its address alone when it has none), with an
  Open Members button to `GATEWAY_TENANT_MEMBERS_PAGE_URL?tenant_id=<tenant>`
  when that variable is set (no button when it is not; it is validated like
  `GATEWAY_TENANT_INVITATION_PAGE_URL`). The notice carries nothing
  the caller wrote: no reason, IP address or user agent; those stay in the
  audit entry. Any other address, and an account whose tenant has no active
  owner or admin to tell, is filed as before. Where the project sends no
  email, every request is filed at once, as before, and a lookup the server
  cannot run (every background slot taken, or the project's email policy
  failing to load) files the request instead.
- **Limits.** The tenant is told about one account at most once in 24 hours;
  at most `GATEWAY_MANAGED_HELP_MAX_PER_TENANT` notices (default 20, up to
  1000) go to one tenant in 24 hours, and requests from one client address
  cause at most `GATEWAY_MANAGED_HELP_MAX_PER_SOURCE` of them (default 3, up
  to 1000); an IPv6 client counts as its /64. A tenant with nobody to tell
  uses no cap and no day. The store decides under a per-tenant lock, so racing requests keep
  the caps. `RequestAdminHelp` gets the passwordless code's per-IP budget
  (`GATEWAY_RATE_LIMIT_PASSWORDLESS_PER_IP`), over HTTP and native gRPC.
- **Migration.** `0070_add_managed_help_notices` adds `managed_help_notices`:
  one row per notice sent, with an HMAC of the client address under a key
  derived from the server's TOTP recovery pepper, never the address; rows
  older than a day are deleted by the next request for the tenant. It takes
  the locks 0052 took on `projects`, `tenants` and `users` while it adds its
  foreign keys; on a lock timeout, `identity migrate force 69`, then
  `identity migrate`.
- **Audit and logs.** A notice sent records `managed_account_help_requested`
  (target the account, the requester's IP address and user agent, and the
  tenant id, `outcome` `notify`, the number of `recipients` and the caller's
  `reason` as `RequestAdminHelp` truncated it); a request a
  cap refuses records it unsuccessful with `outcome` `tenant_limited` or
  `source_limited`. Logs: `managed_account_help_requested`,
  `managed_account_help_not_sent` with the `outcome` (`duplicate` and
  `no_recipients` included),
  `managed_account_help_send_failed`, and `managed_account_help_failed` at
  ERROR when the store fails, in which case nothing is filed.
- **With the switch off** nothing changes: every request is filed at once and
  `RequestAdminHelp` has no per-IP budget of its own.
- **Postgres only**, like every managed-account write.
- **Go API.** `HelpService.WithAdminHelpRouter` and `AuthService.WithManagedHelp`;
  `app.Deps` gains `ManagedHelp`.

## Next — a tenant takes back its managed accounts: `ResetManagedAccount`, and suspending or removing a managed account signs it out (additive RPC and audit event `managed_account_reset`; no migration; `MembershipService.WithManagedMembers` (Go API))

An account a tenant manages (`managed_by_tenant_id`) belongs to the tenant, so
its owners and admins can now act on the account itself, not only on its
membership.

- **`SuspendTenantMember` and `RemoveTenantMember` on a managed account** end
  the account's sessions and refresh tokens, and deactivate its agents, in the
  same transaction as the membership change, and drop the ended sessions from
  this replica's session cache after it commits, so its access tokens stop
  working on the next request. A removal also deactivates the account,
  keeping its id and address, and revokes its pending set-up links; it is not
  resettable or restorable afterwards. A managed account cannot remove itself
  (`INVALID_ARGUMENT`). The audit entries gain `managed: true`,
  `sessions_ended` and `agents_deactivated`. Personal members are unchanged:
  their access tokens still last until they expire. This holds with
  `GATEWAY_MANAGED_ACCOUNTS_ENABLED` off too: switching managed accounts off
  stops new ones, but suspending or removing one that exists still ends its
  sessions at once.
- **`ResetManagedAccount(tenant_id, user_id, delivery_address)`** takes a
  managed account back in one transaction: it signs the account out
  everywhere, spends its outstanding password-reset, sign-in, email-change,
  verification and recovery-email links and codes, clears its password,
  passkeys, linked providers, recovery emails, TOTP, backup codes and phone,
  resets its lockout, deactivates its agents, makes it `invited` with its
  membership unchanged, and issues a new set-up link with the member's role,
  mailed to `delivery_address`; `email_send_status` reports that send, made
  on the request path. The notices, to every address the account had and to
  the owners, go off the request path.
- **Who may call it.** An active owner or admin of the managing tenant, a
  tenant that is not suspended, from a session no recovery hold binds and
  signed in within `GATEWAY_ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS`
  (`PERMISSION_DENIED`, the message leading with `reauthentication_required`,
  otherwise). Only an owner resets an owner; an admin may reset another
  admin, and then every active owner of the tenant is mailed who reset which
  account, the admin named by address only (`owners_told` in the reset's
  audit details, and `managed_account_reset_owners_notified` with the
  owners the notice reached); naming yourself is `INVALID_ARGUMENT`. A `user_id` that is not one of the tenant's managed
  accounts with an active or suspended membership is `NOT_FOUND`.
- **What it needs.** `GATEWAY_MANAGED_ACCOUNTS_ENABLED`, the project's
  `access.admit_managed_accounts` (and `access.admit_managed_accounts_self_service`
  for a self-service tenant), and a mail provider, as the link's token travels
  only by email: `FAILED_PRECONDITION` otherwise.
- **Limits.** A reset is exempt from the resend cooldown and the
  per-recipient cap, counts toward `GATEWAY_TENANT_INVITATION_MAX_PER_TENANT`
  and `GATEWAY_TENANT_INVITATION_MAX_PER_INVITER`, and the set-up links sent
  to one canonical delivery address across the project are capped at
  `GATEWAY_TENANT_INVITATION_MAX_PER_RECIPIENT` per invitation window
  (`RESOURCE_EXHAUSTED`).
- **Password reset of a managed account.** `RequestPasswordReset` mails a
  managed account only while it is active, set up and an active member of a
  tenant that is not suspended, and only at its own address;
  `ConfirmPasswordReset` refuses, and spends, a link whose managed account is
  no longer active, as an invalid token. A managed account is never
  recovered through a recovery email: once it cannot sign in, only its
  tenant brings it back, with a reset.
- **Session cache across replicas.** The ended sessions leave the cache of
  the replica that wrote the change at once; another replica may serve its
  cached answer for up to `GATEWAY_SESSION_CACHE_TTL_SECONDS`, which boot
  holds to 60 seconds or less while managed accounts are enabled.
- **Audit and logs.** A reset records `managed_account_reset`: actor the
  caller, target the account, the caller's IP address and user agent, and the
  project and tenant ids, the `role`, the redacted `delivery_email`,
  `sessions_ended`, `agents_deactivated` and a `review` note in the details:
  whoever held the account may have invited people or made accounts, and the
  responder should review them. Each call logs `managed_account_reset` or
  `managed_account_reset_refused` with the `reason`: `no_project`,
  `unauthenticated`, `unimplemented`, `held_session`,
  `reauthentication_required`, `invalid_argument`, `own_account`,
  `not_permitted`, `policy`, `no_mailer`, `email_delivery`, `not_found`,
  `limited` or `store_error`. A managed suspension or removal logs
  `managed_account_suspended` or `managed_account_removed`, and a refused
  password reset `password_reset_refused_managed_not_active`.
- **Postgres only**; the memory and SQLite drivers return `UNIMPLEMENTED`.
- **Go API.** `MembershipService.WithManagedMembers(ManagedMemberStore,
  SessionInvalidator)` wires the store and the session cache;
  `MembershipService.ResetManagedAccount` serves the RPC, refusing with
  `service.ErrManagedAccountsNotAdmitted`, `ErrManagedSetupNeedsMailer`,
  `ErrManagedResetReauthenticationRequired` and `ErrManagedResetLimited`
  among the existing errors. `app.Deps` gains `ManagedMembers`.

## Next — the default project can admit tenant-managed accounts: `GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS` and `GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS_SELF_SERVICE` (off by default; no migration)

The environment-configured default project had no way to set
`access.admit_managed_accounts`, which a control-plane project sets in its
`config_json`.

- **`GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS`** is the default project's
  `access.admit_managed_accounts`, and
  **`GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS_SELF_SERVICE`** its
  `access.admit_managed_accounts_self_service`. Both default to `false`.
- **Boot refuses** the self-service variable without the first, as
  `config_json` refuses the key, and the first on the memory or SQLite driver,
  which keep no tenants. The server must still enable managed accounts with
  `GATEWAY_MANAGED_ACCOUNTS_ENABLED`.
- **Go API.** `config.Config` gains `DefaultProjectAdmitManagedAccounts` and
  `DefaultProjectAdmitManagedAccountsSelfService`, which
  `service.NewDefaultProjectAccess` maps.

## Next — data and store for tenant-managed accounts (migration `0068_add_managed_accounts`, schema 68; SQLite `0034`; `GATEWAY_MANAGED_ACCOUNTS_ENABLED`, `access.admit_managed_accounts`, `access.admit_managed_accounts_self_service` (all off by default); `ManagedSetupStore`, `ManagedMemberStore` (Go API))

A tenant-managed account is an account a tenant owner or admin creates on a
domain verified for the tenant, before its first sign-in, and that belongs to
that tenant only. This release adds its data and store writes; nothing in the
API creates one yet, and with the settings below off nothing changes.

- **Settings.** `GATEWAY_MANAGED_ACCOUNTS_ENABLED` (default `false`) turns the
  writes on for the server. Boot refuses it unless `GATEWAY_REPO_DRIVER` is
  `postgres` and `GATEWAY_REVOCATION_MODE` is `session`, since suspending,
  removing or resetting a managed account must end its sessions at once, and
  refuses it with `GATEWAY_SESSION_CACHE_TTL_SECONDS` above `60`: a revoked
  session is dropped at once only from the cache of the replica that revoked
  it, so the setting bounds how long another replica still serves it.
  A project opts in with `access.admit_managed_accounts`;
  `access.admit_managed_accounts_self_service` extends it to tenants made
  through self-service `CreateTenant`, and is refused without the first.
- **Migration 0068** adds `users.managed_by_tenant_id` (`''` for a personal
  account), `users.set_up_at_ms` and `users.setup_epoch`, and
  `tenant_invitations.user_id`, `delivery_email` and `setup_epoch`, all with
  constant defaults, so existing rows read as personal accounts and ordinary
  invitations and nothing is rewritten. It also adds
  `tenant_invitations_pending_user_idx`, which takes `SHARE` on
  `tenant_invitations` while it builds, blocking invitation writes but not
  reads; `lock_timeout` bounds the wait for each lock. To build it without
  blocking writes, add the columns and the index before upgrading; the
  migration then does nothing:

```sql
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS managed_by_tenant_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS set_up_at_ms BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS setup_epoch BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tenant_invitations
    ADD COLUMN IF NOT EXISTS delivery_email TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS user_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS setup_epoch BIGINT NOT NULL DEFAULT 0;
CREATE INDEX CONCURRENTLY IF NOT EXISTS tenant_invitations_pending_user_idx
    ON tenant_invitations (project_id, user_id)
    WHERE user_id <> '' AND status = 'pending';
```

- **Migration 0069** adds partial indexes on `qr_login_sessions`,
  `oauth_one_time_codes` and `login_challenges` by `(project_id, user_id)`,
  which suspending, removing or resetting a managed account uses to end the
  sign-ins under way for it. Each takes `SHARE` on its table while it builds.
  To build them without blocking writes, run before upgrading; the migration
  then does nothing:

```sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS qr_login_sessions_approved_user_idx
    ON qr_login_sessions (project_id, user_id)
    WHERE status = 'approved';
CREATE INDEX CONCURRENTLY IF NOT EXISTS oauth_one_time_codes_unconsumed_user_idx
    ON oauth_one_time_codes (project_id, user_id)
    WHERE consumed_at_ms = 0;
CREATE INDEX CONCURRENTLY IF NOT EXISTS login_challenges_project_user_idx
    ON login_challenges (project_id, user_id);
```

- **Do not roll migration 0068 back once managed accounts exist.** Its down
  migration drops the columns, which turns every managed account into a
  personal one that nothing then restricts, and every pending set-up link into
  an ordinary invitation to the account's address.
- **Set-up links are not invitations by email.** `OpenInvitationForEmail` and
  `OpenInvitationForToken` never return an invitation with a `user_id`, so a
  set-up link admits no sign-up or acceptance by email. `RemoveMembership`
  revokes the removed account's pending set-up links, so no old link brings a
  removed member back.
- **Go API.** `service.ManagedSetupStore` (`CreateManagedSetup`,
  `CompleteManagedSetup`, `RevokeManagedSetup`, `ManagedAddressHolders`) is
  implemented by the postgres `InvitationStore`, and `service.ManagedMemberStore`
  (`SuspendManaged`, `RemoveManaged`, `ResetManaged`) by the postgres
  `MembershipStore`. Each write is one transaction that takes its locks in one
  order: the membership's advisory lock, the account's `users` row (then its
  agents' rows, and the domain row `FOR SHARE` where read), the tenant's
  memberships in one ordered pass, then `tenant_invitations`. `User` gains
  `ManagedByTenantID`, `SetUpAtMs` and `SetupEpoch`; `TenantInvitation` gains
  `UserID`, `DeliveryEmail` and `SetupEpoch`; `ProjectAccessConfig` gains
  `AdmitManagedAccounts` and `AdmitManagedAccountsSelfService`;
  `config.Config` gains `ManagedAccountsEnabled`.

## Next — an owner or admin sets a member's role: `SetTenantMemberRole` (additive RPC and audit event `tenant_member_role_changed`; no migration; `MembershipStore.SetMemberRole` (Go API))

A tenant member's role changed only by `TransferTenantOwnership`, so an
application whose owners and admins promote or demote members could not tell
identity, which went on enforcing the old role on its own tenant calls.

- **`SetTenantMemberRole(tenant_id, user_id, role)`**, `role` `admin` or
  `member`, makes a member an admin or an admin a member, and returns the
  membership as it then stands. `owner`, a blank or any other role is
  `INVALID_ARGUMENT`: ownership moves only by `TransferTenantOwnership`.
- **Who may call it.** An active owner or admin of `tenant_id`, a tenant that
  is not suspended, from a session no recovery hold binds; anyone else is
  `PERMISSION_DENIED`. The caller's membership is checked again where the
  change is written, so a caller suspended or made a member while the call is
  in flight changes nothing. Naming yourself is allowed, so an admin can step
  down.
- **What it refuses.** A `user_id` that is not an active or suspended member,
  or a member only through their email's domain once the tenant no longer
  verifies it, is `NOT_FOUND`. `FAILED_PRECONDITION` for an owner; for a
  promotion of an account that is not an active, signed-up person's with a
  verified email, as an admin sends the tenant's invitations (so an agent
  account is never made one); and for a change that would leave the tenant
  with no active owner or admin.
- **What it keeps.** A suspended member stays suspended with the new role. A
  member through the email's domain made an admin becomes an `added` member,
  as a transfer makes an owner. Setting the role a member holds returns the
  membership unchanged and records nothing.
- **When it counts.** At once. No access token carries a tenant role (the
  `tenant` claim names the tenant only), and `ListMyTenants`,
  `ListTenantMembers` and every call that needs an owner or admin read the
  membership as it stands.
- **Concurrency.** The store locks the tenant's active owner and admin
  memberships with the member's and the caller's, in the order every
  membership write takes them, and counts who is left once it holds them: of
  two admins of a tenant with no owner stepping down at once, one is refused.
- **Audit and logs.** A change records `tenant_member_role_changed`: actor the
  caller, target the member, the caller's IP address and user agent, and the
  project and tenant ids, the new `role`, `previous_role`, `source` and
  `status` in the details. Each call logs one info line carrying the project,
  tenant, member (`user_id`) and caller (`caller_id`) ids and never an
  address: `tenant_member_role_changed` with `from_role` and `to_role`,
  `tenant_member_role_unchanged`, or `tenant_member_role_change_refused` with
  the `reason`: `no_project`, `unauthenticated`, `held_session`,
  `invalid_argument`, `not_permitted`, `not_found`, `member_is_owner`,
  `ineligible_admin`, `last_governor` or `store_error`.
- **Postgres only**, like the other membership calls; the memory and SQLite
  drivers return `UNIMPLEMENTED`. It is served on the native gRPC bridge, and
  has no per-IP budget of its own, as it sends no email.
- **Go API.** `MembershipStore` gains `SetMemberRole(ctx, MemberRoleChange)`;
  an embedder with its own implementation adds it.
  `MembershipService.SetTenantMemberRole` serves the RPC, refusing with
  `service.ErrMemberIsOwner`, `ErrIneligibleTenantAdmin` and
  `ErrLastTenantGovernor` among the existing errors.

## Next — a tenant invitation whose token was handed out never creates an account (migration `0067_add_tenant_invitation_token_only_in_email`, schema 67; `SignUpWithTenantInvitation` now on the sign-up budget over native gRPC too; `TenantInvitation.TokenOnlyInEmail` (Go API))

A server with no mail settings hands each new invitation's token to its
inviter (`raw_token`), and nothing recorded that, so once mail was configured
an owner or admin still holding such a token could create a verified account
with a password on the invited address with `SignUpWithTenantInvitation`, and
learn from `GetTenantInvitation` whether an address had an account first.
Each invitation now records where its token went.

- **`tenant_invitations.token_only_in_email`** is true for an invitation whose
  token went into its email and nowhere else: `CreateTenantInvitation` writes
  it true only where the mailer delivers, the one case it returns no
  `raw_token`. An invitation created without mail settings stores false, and
  so does every invitation stored before this migration, whose token may have
  gone anywhere.
- **`SignUpWithTenantInvitation`** refuses an invitation whose token did not
  go only into its email, whatever the server's mail settings are now, with
  the refusal a server without mail gives: `FAILED_PRECONDITION` with the
  stable `invitation_signup_unavailable` token. It logs
  `tenant_invitation_signup_refused` with `reason` `token_outside_email`.
- **`GetTenantInvitation`** does not answer `account_exists` (false) for such
  an invitation, and its `tenant_invitation_read` line carries
  `account_exists_withheld`: `token_outside_email`, or `mail_not_delivered`
  where the server's mailer does not deliver.
- **Such invitations still let the invitee in.** They accept it with
  `AcceptTenantInvitation` after a sign-in that proves the address (and in a
  project with `access.admit_tenant_invitations`, that sign-in creates the
  account). Nothing needs revoking before mail is configured or a project
  opts in; to give an invitee the link that creates the account, invite the
  address again once mail is configured.
- **`SignUpWithTenantInvitation` over native gRPC** now spends the sign-up
  budget per client IP (`GATEWAY_RATE_LIMIT_SIGNUP_PER_IP`) it spends over
  HTTP, one budget across both: over it a native call is
  `RESOURCE_EXHAUSTED` with `retry-after` metadata.
- **Go API.** `TenantInvitation` gains `TokenOnlyInEmail`. An embedder with
  its own `InvitationStore` stores it on `CreateInvitation` and returns it
  from every read; its zero value refuses the sign-up, so a store that drops
  it fails closed.

### Migration

`0067_add_tenant_invitation_token_only_in_email` adds
`token_only_in_email BOOLEAN NOT NULL DEFAULT false` to `tenant_invitations`.
A constant default rewrites no row, so it holds the table's lock only for the
moment of the catalog change; `lock_timeout = 10s` bounds the wait to acquire
it. A server older than it that is still running during a rolling upgrade
writes invitations that keep the default, false, so their tokens create no
account. Its down migration drops the column.

## Next — tenant invitation decisions are logged (new info log lines; no API, schema or configuration change)

Reading, signing up from and accepting a tenant invitation each log one info
line for the decision they reach, so an operator can follow an invitation
from its link to its membership. Each carries `project_id` and, once the token
names an invitation, `tenant_id`, `invitation_id` and, when the request is
traced, `trace_id`; never the address, the token, a password or a name.

- **`GetTenantInvitation`** logs `tenant_invitation_read` with the `status`
  it answered (`pending`, `expired`, `accepted` or `revoked`) and, where it
  is answered, `account_exists`, or else `account_exists_withheld` with why:
  `mail_not_delivered` or `token_outside_email`; or
  `tenant_invitation_read_refused` with `reason` `not_found`.
- **`SignUpWithTenantInvitation`** logs `tenant_invitation_signup_created`
  with the new account's `user_id` (after which the admission line
  `signup_admitted_by_tenant_invitation` follows, as for every account an
  invitation admits), or `tenant_invitation_signup_refused` with the `reason`:
  `not_opted_in`, `mail_not_delivered`, `not_found`, `token_outside_email`,
  `invitation_closed` (with its `status`), `deny_layer` (with the address's
  `email_domain`), `invitation_not_open`, `account_exists`, `login_policy` or
  `password_rule`.
- **`AcceptTenantInvitation`** logs `tenant_invitation_accepted` with the
  caller's `user_id` and the membership's `role` and `source`, and `changed`
  false when the caller already held that role or a higher one and was kept
  as they were; or `tenant_invitation_accept_refused` with `user_id` and the
  `reason`: `not_found`, `invitation_closed` (with its `status`),
  `caller_not_found`, `email_mismatch`, `email_unverified`,
  `tenant_not_governable` or `member_suspended`.

## Next — sign up from a tenant invitation's link: `SignUpWithTenantInvitation` (additive RPC; no migration; off unless a project sets `access.admit_tenant_invitations`; spends the `GATEWAY_RATE_LIMIT_SIGNUP_PER_IP` budget; `OpenInvitationReader` gains `GetInvitationByTokenHash` and `OpenInvitationForToken`, `AuthService.WithMailDelivery`, `service.ErrInvitationSignupUnavailable`, `service.ErrInvitationRevoked` (Go API))

An invite project that lets tenant invitations create accounts did so only
after a sign-in that proves the address, through an OAuth provider or an
emailed code or link, so an invitee with no account and no such provider had
to wait for a code. The invitation's own emailed link proves the address as
well, and can now create the account with a name and a password.

- **`SignUpWithTenantInvitation(token, name, password)`** creates the account
  the invitation names: the invited address, verified, active, with that name
  and password, and returns `user`, `access_token`, `refresh_token` and
  `expires_in` as `PasswordSignup` does. It does not accept the invitation:
  the account joins no tenant, not even its email domain's (it skips domain
  auto-formation), and the invitation stays pending until the account calls
  `AcceptTenantInvitation`, which its new session can do at once.
- **Where it works.** Only on a project with `access.mode: invite`,
  `access.admit_tenant_invitations: true` and `accounts.email_signup: self`,
  on a server whose mail settings name a provider (or an embedder's
  `EmailTransport`), with `GATEWAY_AUTH_ALLOW_LOCAL` and
  `GATEWAY_PASSWORD_SIGNUP_ENABLED` on; anywhere else it is
  `FAILED_PRECONDITION` with the stable `invitation_signup_unavailable` token
  (or, for the two switches, the refusals `PasswordSignup` gives), before the
  token is looked up. A server with no mail settings hands an invitation's
  token to its inviter (`raw_token`), so holding it proves nothing there, and
  the invitation records that: its token creates no account even once the
  server has mail settings (the same refusal), nor does the token of an
  invitation stored before schema 67.
- **Which invitations.** The token's own invitation must be pending and
  unexpired, from a claimed or latent tenant not made through self-service
  `CreateTenant`, sent by someone still an active owner or admin there who can
  sign in: the rule a proven sign-up applies, read for the one invitation.
  Another open invitation to the address does not stand in for it.
- **Refusals.** A token no invitation of the project has is `NOT_FOUND`; an
  invitation that was accepted, revoked or has expired `FAILED_PRECONDITION`;
  one that does not count, or an address the deny layer refuses,
  `PERMISSION_DENIED`; an address an account holds, as its email or as a
  recovery email, `ALREADY_EXISTS`. The password meets the deployment's rules
  and the address's tenant's password policy (`INVALID_ARGUMENT`), the
  address's login policy is applied before anything is written (single
  sign-on or two-factor authentication required: `FAILED_PRECONDITION`;
  passwords not allowed: `PERMISSION_DENIED`), and the name is required, at
  most 100 characters, with no control or invisible formatting characters.
- **Abuse limits.** The call is JWT-exempt and gated as `PasswordSignup` is:
  the `X-Assurance-Token` header while
  `GATEWAY_ASSURANCE_ENFORCE_PASSWORD_SIGNUP` is on, and the per-IP sign-up
  budget it shares with `PasswordSignup` and `UsernameSignup`, on HTTP and,
  for this call, native gRPC.
- **Audit.** The admission records `signup_admitted_by_invitation` naming the
  token's invitation, and the sign-in `login_success` with method
  `tenant_invitation_signup`.
- **Go API.** `OpenInvitationReader` gains `GetInvitationByTokenHash` (moved
  from `InvitationStore`, which still has it) and `OpenInvitationForToken`;
  an embedder with its own invitation store adds the latter. An embedder that
  builds `AuthService` itself calls `WithMailDelivery(true)` when its mailer
  delivers; without it the call is refused.

## Next — read a tenant invitation by its token: `GetTenantInvitation` (additive RPC; no migration; new per-IP budget sized by `GATEWAY_RATE_LIMIT_VERIFY_PER_IP`; `MembershipService.GetTenantInvitation` (Go API))

The page a tenant invitation's email links to had no way to say who invites
the person where, or whether to ask them to sign up or sign in, until they had
a session. It can now read the invitation by the token on its link.

- **`GetTenantInvitation(token)`** needs no session and changes nothing. It
  answers `tenant_id`; `tenant_name`, the name the invitation email shows (an
  operator's or domain tenant's name, else its primary domain, and empty for a
  self-service tenant); the inviter's `inviter_name` and `inviter_email`
  (empty once that account is gone); the invited `email`; `role`;
  `expires_at_ms`; `status` (`pending`, `expired`, `accepted` or `revoked`);
  and `account_exists`. A pending invitation past its expiry reads `expired`
  but is not marked so, and the token is not used up: the invitee still
  accepts it with `AcceptTenantInvitation` afterwards.
- **`account_exists`** is true when an account of the project holds the
  address, as its email or as a recovery email. A server with no mail settings
  hands an invitation's token to the inviter (`raw_token`), so there it is
  always false, and so it is for an invitation created on such a server, or
  stored before schema 67, once the server has mail settings: answering would
  tell a tenant admin whether any address they invite has an account.
- **Refusals.** A token no invitation of the resolved project has is
  `NOT_FOUND`, whatever project it belongs to, and a blank one
  `INVALID_ARGUMENT`. The memory and SQLite drivers return `UNIMPLEMENTED`.
- **Rate limit.** Calls are limited per client IP to
  `GATEWAY_RATE_LIMIT_VERIFY_PER_IP` per `GATEWAY_RATE_LIMIT_WINDOW_SECONDS`,
  a budget of their own shared by the HTTP handler and the native gRPC
  registration: HTTP 429 with `Retry-After` (Connect clients surface
  `UNAVAILABLE`), and native gRPC `RESOURCE_EXHAUSTED` with `retry-after`
  metadata. The RPC is POST only, so this call puts the token in no URL, and
  the response carries `Cache-Control: no-store`. The emailed link does carry
  the token in its URL (`?token=`), and the token can create the account, so
  the page it opens should send `Referrer-Policy: no-referrer`, take the token
  out of its URL once it has read it (`history.replaceState`), and load no
  third-party resources.
- **Go API.** `MembershipService.GetTenantInvitation` returns a
  `TenantInvitationView`; it reads the account store `WithAccounts` sets, and
  refuses with `ErrUnavailable` without one where mail is delivered. A tenant
  that cannot be read for an invitation email is now logged as
  `tenant_invitation_tenant_lookup_failed`; the email still goes, inviting to
  "a team".

## Next — an invite project can let a domain open to joining create the account: `access.admit_domain_join` and `GATEWAY_DEFAULT_PROJECT_ADMIT_DOMAIN_JOIN` (off by default; no migration; additive audit event `signup_admitted_by_domain_join`; `AuthService.WithDomainJoin` (Go API))

A tenant admin can let the people on a verified domain join it themselves
(`SetDomainJoin`, `JoinTenantByDomain`), but an `invite` project refuses to
create an account, so a person on that domain with no account could not get
far enough to join. A project can now opt in to creating that account.

- **Nothing changes until a project opts in.** `access.admit_domain_join` in a
  project's `config_json` (or `GATEWAY_DEFAULT_PROJECT_ADMIT_DOMAIN_JOIN=true`
  for the env-configured default project) is `false` by default and valid only
  with `access.mode: invite`; with any other mode the config is rejected (the
  default project's refuses to boot). It needs the Postgres driver, which alone
  keeps tenant domains: the default project's switch without the domain and
  tenant stores refuses to boot. The boot logs `domain_join_signup_enabled` or
  `domain_join_signup_disabled`.
- **What it admits.** With it on, a sign-in that proves the address, through an
  OAuth provider that verified it or a redeemed emailed code or link, creates
  the account when the address's domain is one `JoinTenantByDomain` would let
  it join by: verified by a claimed tenant that has turned joining on, and not
  a public mail domain. The tenant must **not** have been made through
  self-service `CreateTenant` (`tenants.created_by` empty), as for
  `access.admit_tenant_invitations`: anyone could make a tenant, verify a domain
  they own and admit any number of accounts. An emailed code is sent to such
  an address.
- **What it still refuses.** A password sign-up, a passkey sign-up and the
  anonymous-account upgrade; any address the deny layer refuses;
  `accounts.email_signup` `admin` or `off`; and, for code and link sign-up,
  `GATEWAY_PASSWORDLESS_SIGNUP_ENABLED=false`. In each case no code is sent to
  such an address that has no account. Any other address is refused with the
  same `PERMISSION_DENIED` as before, and the code-send decision runs the same
  lookups for every address. A failed lookup refuses.
- **The account joins nothing by itself.** It skips domain auto-formation, so
  it forms no tenant and joins none, the domain's included, until it calls
  `JoinTenantByDomain`. Turning joining off afterwards leaves an account that
  can still sign in under `invite` (as every existing account can) but belongs
  to no tenant; suspend or delete it to remove access.
- **Both opt-ins on.** An address an open invitation names is admitted by the
  invitation and recorded as such.
- **Audit.** Once the account exists, each admission records
  `signup_admitted_by_domain_join` (target the new account, the sign-in's IP
  address and user agent; the project, tenant and domain ids and the address's
  domain in the details).
- **Logs.** On a project that opted in, each decision about an address with no
  account logs one INFO line carrying `project_id` and `email_domain`, never
  the address: `signup_admitted_by_domain_join` (with `user_id`, `tenant_id`,
  `domain_id`, `method`, `provider`) when the account is created,
  `signup_not_admitted_by_domain_join` (with `method`, `provider`, `reason`)
  when the domain refuses it, and `signup_code_allowed_by_domain_join` (with
  `tenant_id`, `domain_id`) or `signup_code_withheld_by_domain_join` (with
  `reason`) when a sign-in code is asked for. `reason` names the rule:
  `public_mail_domain`, `domain_not_verified`, `joining_off`,
  `tenant_not_claimed`, `self_service_tenant`, `email_signup_not_self`,
  `passwordless_signup_off` (code requests only), `lookup_failed`,
  `unavailable` or `no_domain`. A refusal by the deny layer is the existing
  `project_access_denied` line's.
- **Go API.** An embedder that builds `AuthService` itself calls
  `WithDomainJoin` with its domain and tenant stores.

## Next — an owner or admin revokes a pending tenant invitation: `RevokeTenantInvitation` (additive RPC and audit event `tenant_invitation_revoked`; no migration; `InvitationStore.RevokeInvitation` (Go API))

A tenant's owners and admins could invite and list invitations, but the only
way to withdraw one was to invite the same address again, which revoked the
open invitation and sent a new one.

- **`RevokeTenantInvitation(tenant_id, invitation_id)`** makes a pending
  invitation `revoked`, and `AcceptTenantInvitation` refuses its token from
  then on (`PERMISSION_DENIED`, as for any invitation that is not pending). The
  response carries the invitation as it now stands.
- **Who may call it.** An active owner or admin of `tenant_id`, a tenant that is
  not suspended; anyone else is `PERMISSION_DENIED` before the invitation is
  read. A session a recovery email opened is held from it as from
  `CreateTenantInvitation`.
- **What it refuses.** An `invitation_id` that is not one of `tenant_id`'s
  invitations, another tenant's or nobody's, is `NOT_FOUND`; an accepted
  invitation is `FAILED_PRECONDITION` (remove the member with
  `RemoveTenantMember`); a missing id is `INVALID_ARGUMENT`. Revoking a revoked
  invitation, or one `AcceptTenantInvitation` already marked expired, returns
  it unchanged and records nothing.
- **Concurrency.** The store reads and writes the invitation in one locked
  transaction, so a revoke never overwrites an invitation accepted before it,
  and of two concurrent revokes one alone is audited. An accept that already
  read the invitation as pending when the revoke landed still completes: its
  invitee becomes a member and the invitation ends accepted. A caller must not
  take a successful revoke as proof that nobody joined; read
  `ListTenantMembers` where that matters.
- **Audit.** A revocation records `tenant_invitation_revoked`: actor the
  caller, target the invitation, the caller's IP address and user agent, and
  the project and tenant ids, the role offered and the inviter in the details.
- **Logs.** Each call logs one INFO line with `project_id`, `tenant_id`,
  `invitation_id` and `user_id` (the caller): `tenant_invitation_revoked`,
  `tenant_invitation_revoke_unchanged` (with the `status` it kept), or
  `tenant_invitation_revoke_refused` with `reason` (`not_permitted`,
  `not_found`, `accepted`, `invalid_argument`, `held_session`,
  `unauthenticated`, `no_project` or `store_error`) and the error.
- **Postgres only**, like the other invitation calls; the memory and SQLite
  drivers return `UNIMPLEMENTED`. It is served on the native gRPC bridge, and
  has no per-IP budget of its own, as it sends no email.
- **Go API.** `InvitationStore` gains `RevokeInvitation`; an embedder with its
  own implementation adds it. `MembershipService.RevokeTenantInvitation` serves
  the RPC.

## Next — ID-only account classification (PostgreSQL 0066)

`ClassifyAccounts` returns coarse live standing for one or two exact account
IDs: denied, active known adult or active known minor (child or teen). It
returns no DOB, profile, contacts or authentication data. Unknown age, missing
or foreign-project users, anonymous/agent/merged accounts and every inactive
state are denied. Empty/unknown account status or kind also denies.
Disabled age gating also denies; project and user-market
thresholds are authoritative.
Known age is derived from stored DOB, not independent identity verification.

Only the new `account_classifier` credential kind in
`X-Account-Classifier-Key` authorizes the RPC. Its `ak_` raw key is shown once
by `AdminCreateProjectCredential`; keep it on the backend in encrypted secret
storage. A user JWT, admin secret, directory key or guardian-reader credential
cannot substitute. The resolved project must match; native gRPC requires an
explicit `X-Project-Key`. The classifier key never selects a project itself.
Revocation and project suspension are checked on every call.

This is standing, not permission. Applications still check their household,
contacts, consent, devices and live `GetManagedChildAuthorization` for every
minor. Recheck standing at admission, refresh and reconciliation; never cache
an affirmative result. An omitted/unknown enum, missing result or any error
must deny access. Each successful response has exactly one result per input
in request order. Email discovery and batches over two IDs are refused.

`GATEWAY_RATE_LIMIT_ACCOUNT_CLASSIFICATION_PER_IP` is an independent shared
HTTP/native budget per rate-limit window (default 1200; zero selects the
default; negative is invalid). It cannot be disabled. Audit events use
`accounts_classified` with a credential actor and count, never profile data.
Without project resolution and control-plane credential storage this surface
is disabled (`UNIMPLEMENTED`). Migration 0066 widens only the credential kind
constraint. Its down migration removes classifier credentials and leaves all
other credential kinds and accounts intact; rotate/remint after re-upgrading.

Run migration 0066 before starting this release. The constraint change uses a
10-second lock acquisition timeout. Existing RPCs remain usable during a roll;
wait until every replica supports the new RPC before minting classifier keys
or enabling its consumers. Roll back only with consumers stopped or failing
closed and a coordinated schema downgrade; older images do not support schema
66. Prefer a fix-forward release rather than deleting the new credentials.

## Next — current-user age classification (no migration or protocol change)

`GetCurrentUser` derives `age_band` and `is_minor` from the stored DOB and
the current project's jurisdiction policy on each read, matching sign-in
responses. Unknown or implausible dates and disabled classification remain
unknown. This changes no stored profile, account status, consent or session;
clients must continue to refuse unknown age where a known adult is required.
No configuration change is needed.

## Next — passkey provenance for sensitive reauthentication (PostgreSQL 0065 / SQLite 0033)

Passkeys and sessions now carry server-written enrollment provenance.
Existing keys and refresh records migrate with eligibility false, preserving
ordinary sign-in while refusing their use as sensitive step-up credentials.
Creation time alone never establishes eligibility. Owner-only
`PasskeyCredentialInfo.reauthentication_eligible` (tag 5) exposes the decision
through registration metadata, `ListPasskeys` and the owner's data export.
Only literal true is affirmative. No request accepts an eligibility flag.

`BeginReauthentication` offers only eligible keys. When none exists it returns
`FAILED_PRECONDITION` with stable token
`reauthentication_key_enrollment_required`. Offer an independent fresh
OAuth/password or other trusted primary sign-in, then enroll a new passkey or
explicitly verify an existing one. Fresh normal registration and verified
passkey-first signup create eligible keys. Managed-child ticket bootstrap
keys remain ordinary sign-in credentials until independently verified or a
trusted enrollment adds an eligible key. All normal registration and
provider-link attachment require trusted provenance and the existing
five-minute sign-in window.

For same-device migration, `BeginPasskeyEligibilityVerification` takes the
owned `credential_id` and returns UV-required assertion options plus a
two-minute challenge. `CompletePasskeyEligibilityVerification` takes that
credential ID, challenge ID and assertion JSON. Both steps require a fresh
independent primary sign-in, never a passkey-derived session. The challenge
binds project, caller, purpose and target, and is atomically consumed once.
Only the exact still-present credential version is then marked eligible.
Begin/cancellation changes no key metadata. No key is deleted or replaced.
Failures do not promote the key, and a consumed proof cannot be replayed.
The response carries owner metadata and the audit event is
`passkey_eligibility_verified`. This purpose cannot be minted by generic
`BeginReauthentication`.

A legacy-key session, recovery session, old unmarked session or QR handoff
cannot enroll a trusted replacement, link an independent provider or move
credentials through self-service account merging to launder its authority.
Merging retains its configured fresh-sign-in window and also requires
trusted enrollment provenance. Password changes still require the existing
password. Completing an administrator-issued temporary-password sign-in
counts as independent primary proof: the administrator is already authorized
to issue that account's password, and the original sign-in time is retained.
An eligible-key login with verified UV may authorize enrollment; a
presence-only assertion still signs in but grants no enrollment trust. The source key is
rechecked: removing that key removes this authority without revoking ordinary
sign-in. Refresh and tenant selection preserve provenance and original
`auth_time`. DOB completion preserves the interrupted sign-in. QR approval
and polling carry no enrollment trust and no fresh authentication time.

The signed `amr` claim uses public markers `credential_enrollment` and, for
an eligible-key source, `credential_enrollment_passkey:<credential_id>`.
The latter exposes a public credential identifier to that account's token
consumer; it is metadata, never a bearer credential. Hosts must forward the
verified claim unchanged and never derive it from key counts, request fields or a
client's metadata. Native-gRPC hosts must vouch for verified AMR with
`GRPCTrustAMR`; unvouched claims fail closed. App/product-session exchanges
must preserve token provenance rather than minting a new trusted sign-in.

Go token-issuance methods now take explicit enrollment provenance, and
`WebAuthnService.CompleteAuthenticationWithUserVerification` exposes the
verified UV flag alongside the counter. The existing public counter-only
method keeps its signature for versioned Go consumers.
Repository gains `MarkPasskeyReauthenticationEligible` for an exact verified
credential version. Refresh
records gain `CredentialEnrollmentEligible` and
`CredentialEnrollmentPasskeyID`; credentials gain `ReauthenticationEligible`.
Profile passkey metadata reads the typed repository, including on embedded
drivers, so embedders must supply that repository. Migrate first, upgrade all
replicas, and only then enable sensitive client flows. Older replicas ignore
the new metadata and lose trust on rotation, which fails closed. Stop these
flows before rollback. Down migrations remove provenance while retaining
keys and refresh rows, so re-upgrading defaults them to untrusted again.

## Next — durable guardian erasure acknowledgements (PostgreSQL 0064 / SQLite 0032)

`DeleteManagedChildAccount` records an exact project, initiating guardian and
child completion receipt in the same transaction that erases the user. That
transaction locks and rechecks the guardian edge and current participant
status, also checked before session revocation or group cleanup. Active,
deactivated and pending-self-deletion children remain erasable. A child re-gated for withdrawn consent, an inactive guardian or a
removed edge prevents final erasure and creates no receipt. Ordinary/admin
`DeleteUser` never creates guardian completion receipts.

If the successful response or a caller's completion update is lost, the
original actor may retry with a newly consumed `guardian.delete_child`
passkey proof bound to the same child ID. The actor must still be an active
known adult. A completed receipt may acknowledge the prior erasure after its
guardian edge is gone, but grants no new guardian authority. Missing receipts,
wrong actors/projects, replayed assertions, contradictory account state and
storage failures do not acknowledge completion. Do not treat a generic
`NOT_FOUND` or `PERMISSION_DENIED` as successful erasure. Password-only
requests retain normal live-edge authorization and do not replay receipts.

The new table retains opaque actor/child identifiers and completion time,
without a user foreign key, alongside the consent and erasure audit evidence.
Project deletion removes it. Repository implementations gain
`DeleteUserWithGuardianReceipt` and `HasGuardianDeletionReceipt`, and
`AccountPurger` gains `PurgeManagedChildAccount`. The shared erasure cascade
still handles revocation and ordinary group-membership cleanup first.

Run migrations before the new server, then upgrade every replica before
depending on replay acknowledgements. During rollback, stop retry-dependent
flows first: the down migration drops completion receipts, so an older server
will deny retries whose guardian edges have already been erased.

## Next — fresh passkey reauthentication (PostgreSQL 0063 / SQLite 0031, additive RPCs and fields, Go API change)

An active known-adult account can authorize an individual operation with an
enrolled passkey even when it has no Identity password. `BeginReauthentication`
binds a challenge to the caller, project, action and resource. The browser runs
the returned WebAuthn options, which require user verification. The challenge
expires after two minutes. `VerifyReauthentication` checks the assertion and
atomically consumes that exact binding. It returns the authenticated user ID
and creates no session or bearer credential. Callers must check authorization
for their own resource before applying a change.

Guardian requests accept `step_up_passkey` as an alternative to password
re-entry. Use the fixed actions below when beginning the challenge. Each action
uses the child ID as its resource, except creation, whose resource is empty.

| RPC | Action |
| --- | --- |
| CreateManagedChildAccount | `guardian.create_child` |
| GrantParentalConsent | `guardian.grant_consent` |
| GetManagedChildProfile | `guardian.view_child` |
| SetManagedChildPassword | `guardian.set_child_password` |
| SetManagedChildUsername | `guardian.set_child_username` |
| RevokeManagedChildSessions | `guardian.revoke_child_sessions` |
| DeactivateManagedChildAccount | `guardian.deactivate_child` |
| ReactivateManagedChildAccount | `guardian.reactivate_child` |
| DeleteManagedChildAccount | `guardian.delete_child` |

Each assertion is consumed once, so collecting a profile and deleting an
account require distinct challenges. Password and passkey proof are mutually
exclusive. Consent still requires a known adult and a strong verified factor,
and persists the policy version the caller explicitly accepted. OAuth sign-in
alone does not satisfy these checks. Existing password flows retain their
behavior. The Go service guardian methods take an additional optional passkey
proof argument, and Repository implementations must implement atomic
`ConsumeReauthenticationChallenge`.

Normal passkey registration in every project now requires a trusted sign-in
from the last five minutes at both Begin and
Complete. Missing or stale `auth_time` and unvouched native-gRPC claims fail
with `reauthentication_required`. Recovery-email sessions are also refused,
retaining their existing recovery-session or hold refusal when applicable. Refresh retains the
original sign-in time and cannot renew this window. Ask the user to sign in
again before enrolling the first passkey. A verified managed-child enrolment
ticket continues to authorize its separate bootstrap flow. Go callers pass the
new registration `enrolment` flag only after validating that ticket. A recent
OAuth, email-code or other trusted non-recovery sign-in can enroll a passkey,
including on an account that also holds a password. Its user-verified proof
then satisfies passkey step-up without re-entering that password.

Migrations add constant-default action/resource columns to the existing
challenge table. PostgreSQL takes a table lock with a ten-second acquisition
timeout. Run migrations before the new image, then wait for every replica
before enabling clients that use the new proof fields. Older replicas ignore
them. For rollback, disable those client flows and wait two minutes for their
challenges to expire. The down migration deletes bound challenges before
dropping their binding columns. Ordinary login and registration challenges
are retained.

## Next — project outbound email policy (additive config and RPC)

After upgrading every replica, set `config_json.email_delivery.disabled: true`
on any project that must send no email. An omitted or false value leaves the
deployment's existing email behavior in effect for that project. The deny also
applies to embedded mail transports, synchronous notifications and detached
credential emails. If the active policy cannot be read, Identity refuses the
send. Wait for in-flight sends to finish when switching an active project.
Do not roll back to a version that lacks the policy while relying on the deny.

Clients can call `GetProjectEmailDelivery` without a user session. The response
contains only `disabled` for the project selected by the usual routing. Check it
before presenting an email-dependent action. If an anonymous request has a
generic response to protect account privacy, that response remains generic when
mail is disabled. Direct refusals use `failed_precondition` with the
`email_delivery_disabled` reason. Already-issued email credentials keep their
normal expiry, and existing password sign-in and previously verified factors
remain governed by the usual authentication policies.

## Next — project DOB completion and historical dates (off by default; PostgreSQL 0062 / SQLite 0030; additive protobuf fields; Go API change)

Projects can require an age profile with `config_json.age_gate.require_dob: true`.
The deployment's `GATEWAY_AGEGATE_REQUIRE_DOB` remains an independent floor.
Age classification must be enabled; a required profile with disabled classification
fails closed. Existing identified users complete their DOB at sign-in or refresh;
refresh refusal leaves their refresh credential unconsumed. Default HTTP, explicit
project routing and native OAuth/gRPC use the stored project policy.

Clients should send optional `date_of_birth_unix_ms` on signup, managed-child
creation and `SubmitDateOfBirth`. Explicit zero means 1970-01-01; negative values
are valid historical dates; omission means unknown. The original `date_of_birth_ms`
remains supported with zero meaning unknown. Conflicting values are rejected.
Responses populate the optional field to retain presence. Supplied dates at signup
are now validated even when optional: future dates and ages above 150 years are
rejected. Implausible stored dates never classify as known adults, and cannot
satisfy a required-DOB policy; an operator must correct such existing records. The internal Go
`User.DateOfBirthMs`, signup parameters and age determiner now use `*int64`;
embedding users must update callers, passing nil for an absent date.

Hosted OAuth carries only an opaque one-time code in its redirect, then returns
`DOBRequiredDetails` from `RedeemOAuthCode` when completion is needed. The existing
`SubmitDateOfBirth` RPC consumes the completion credential. A completion credential
is never an access token or a query parameter. Other callback denials are unchanged.

Migrations add a presence marker, backfilled only for existing positive dates.
Legacy negative values remain stored but unknown, matching their prior age
classification; their authenticated owners can complete the profile again. New
presence-aware negative values are known historical dates. Upgrade
all serving replicas before enabling presence-aware writes: older replicas treat
zero as absent and cannot protect its set-once semantics. Pause completion/signup
writes for rollback; down migration removes presence, so explicit epoch-zero dates
become unknown again, while all nonzero dates survive. DOB presence changes revoke
agent delegation authority. The previously documented pre-1970 limitation is fixed.

## v4.41.0 — project guardian admission and live machine authorization (off by default; migration 0061; additive RPC, credential, audit event and rate-limit config; Go API)

Projects may opt in with `config_json.guardian.require_step_up: true` and
`config_json.guardian.require_adult_profile: true`. Both default to false; no
other project's deployment policy changes. The former overrides
`GATEWAY_GUARDIAN_STEPUP_ALLOW_NO_PASSWORD` for child creation, consent grants,
and guardian account management. Passwordless guardians must establish a
password through the existing verified account flow before these calls; a
registered factor or session alone is not fresh proof. The latter requires a
permanent, active person whose age band is known ADULT under the project age
policy, before those operations write. Admission reads the authoritative
active-project policy by ID, including the default-project fallback and native
gRPC, rather than trusting the presence of a transport-supplied project scope.
A missing/suspended project or a failed policy read denies the operation.
Known adult admission requires `GATEWAY_AGEGATE_ENABLED=true` and a guardian
date of birth; disabled age gating denies every strict adult-profile admission.
The existing DOB validator accepts only positive epoch milliseconds, so guardians
born on or before 1970-01-01 cannot currently satisfy the known-adult requirement.
The authoritative lookup also applies project jurisdiction thresholds to
default HTTP and native guardian operations that previously used env thresholds.
Consent withdrawal remains available without adding barriers to removing access.

Migration 0061 adds `managed_child_reader` project credentials (minted through
`AdminCreateProjectCredential`). Keep their once-shown raw keys server-side.
`GetManagedChildAuthorization` accepts `child_user_id` and `guardian_user_id`,
a private `X-Managed-Child-Key`, and the matching resolved project (normally
`X-Project-Key`). It returns only `authorized`, true for active permanent people
with a live guardian edge, a known minor child and a known adult guardian.
Unknown ages and disabled age gating return false. No account profile or
credential is returned. A credential from another project, a revoked credential,
or an invalid explicit project is refused. The service binds all reads to the
credential's project and uses that project's jurisdiction thresholds.

This is a point-in-time decision: consumers must recheck before issuing,
refreshing, or using their child-device credentials and fail closed on false,
errors or unavailability. It grants no other RPC. Requests use the independent
`GATEWAY_RATE_LIMIT_MANAGED_CHILD_AUTH_PER_IP` budget (default 1200 per
`GATEWAY_RATE_LIMIT_WINDOW_SECONDS`, default 60 seconds), shared across HTTP
and native gRPC. Native gRPC requires explicit `x-project-key` metadata and
resolves it through the HTTP project resolver; invalid keys never fall back.
Requests emit `managed_child_authorization`
audit events. Size this budget for aggregate backend egress: 100 devices
with one protected operation every 30 seconds require 200 checks per minute,
plus refresh and retry headroom. Each decision writes an audit row (288,000
rows per day at that example rate); size audit storage, queue capacity and
retention alongside the request budget. Every check also reads the active project
and parses its policy afresh, in addition to the credential, guardian edge, account
and audit operations; include these database operations in capacity planning.
The limit is per IP per replica; larger
installations must configure it for their measured peak, without raising the
separate directory lookup budget. Zero retains the default and negative values
refuse boot. The Postgres control plane is required to mint/read keys, and a project
resolver must supply the project policy. Without either, the RPC is
unimplemented; legacy memory/sqlite project-key routing is unchanged. Rollback
deletes only this new credential kind
before restoring the previous constraint. No account tables or data change.

Internal wiring names the shared policy dependency `ActiveProjectStore` /
`ActiveProjects`, with an unconditional `WithActiveProjects` setter independent
of `WithNativeOAuth`; SCIM and native sign-in use the same authoritative store.
## Next — match phone-number hashes against a tenant's members: `MatchTenantMemberPhones` (additive RPC for `directory_reader` credentials; new setting `GATEWAY_RATE_LIMIT_PHONE_MATCH_PER_TENANT`, default 60; additive audit event `directory_phone_match`; `MembershipStore.MatchTenantMemberPhones` (Go API))

A service that holds a person's contacts had no way to tell which of them are
members of a tenant short of resolving them one by one, and phone numbers
could not be looked up at all.

- **What it does.** `MatchTenantMemberPhones` takes a `tenant_id` and 1 to
  3000 SHA-256 digests of E.164 numbers (the hash of the number's text with
  its leading `+`), and returns the ids of the tenant's members whose
  **verified** number is among them, in ascending order. A member is one who
  may act in the tenant, as `ListMyTenants` judges it; a suspended or latent
  tenant has none. An unverified number never matches. The hashes are
  compared and dropped, never stored or logged.
- **Who can call it.** Only a `directory_reader` project credential in
  `X-Directory-Key`, as for `LookupUsers`; the RPC is JWT-exempt, and a
  user's access token authorizes nothing. A tenant the credential's project
  does not hold is `PERMISSION_DENIED`. **An existing `directory_reader`
  credential can call it from this release on**: a holder that should only
  resolve email addresses needs no change, since it never calls the new RPC,
  but review who holds these keys, and revoke any not needed.
- **Rate limits.** Each credential may make
  `GATEWAY_RATE_LIMIT_PHONE_MATCH_PER_TENANT` calls (default 60) against each
  tenant per `GATEWAY_RATE_LIMIT_WINDOW_SECONDS` window, counted per replica;
  over it the call is `RESOURCE_EXHAUSTED`. Like
  `GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP` it cannot be switched off: zero keeps
  the default and a negative value fails the boot. The RPC is also held to
  `GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP` per client IP, a budget of its own,
  on HTTP and on the native gRPC bridge.
- **Audit.** Each answered call records `directory_phone_match` with the
  credential as actor, the tenant and how many hashes were asked for and
  matched; a tenant outside the project is recorded with `success=false` and
  `reason: tenant_not_in_project`.
- **No migration.** Postgres computes the hash of each member's stored number
  in the query. The memory and SQLite drivers have no tenant memberships and
  answer `UNIMPLEMENTED`.
- **Go API.** `service.MembershipStore` gains `MatchTenantMemberPhones`
  (through `service.TenantMemberPhoneMatcher`); `DirectoryService` gains
  `WithTenantMemberPhones` and `MatchTenantMemberPhones`; `config.Config`
  gains `RateLimitPhoneMatchPerTenant`.

## Next — a refusal for a missing phone names the countries the tenant accepts: `TenantSelectionRefusedDetails.phone_calling_codes` (additive error-detail field)

A `RefreshToken` that selects a tenant requiring a verified phone
(`TENANT_SELECTION_REFUSAL_PHONE_VERIFICATION_REQUIRED`) said only that a
phone was missing, so an app could not tell which countries' numbers the
tenant would accept until the account had verified one and been refused again.

- **What changes.** The refusal's `TenantSelectionRefusedDetails` now carries
  `phone_calling_codes`: the tenant's `LoginPolicy.phone_calling_codes`, as
  digits without the `+`, in the policy's order. Empty means the tenant
  accepts a verified number of any country. Every other refusal reason
  carries none.
- **Nothing else changes.** The code, the stable `phone_verification_required`
  token and the unspent refresh token are as before. A client that does not
  read the field is unaffected.
- **Go API.** `service.TenantSelectionRefusedError` gains `PhoneCallingCodes`,
  and `service.LoginPolicy` gains `CallingCodes()`.

## Next — a local deployment can capture phone codes by email: `GATEWAY_SMS_PROVIDER=local_capture`, `GATEWAY_TEMPLATEMSG_PROVIDER=local_capture` (off by default; new email template `phone_code_capture`)

A local stack has no SMS or messaging account, so it could not finish the
phone step at all. It can now capture the codes instead, and nothing changes
until one of these is set.

- **What it does.** `GATEWAY_SMS_PROVIDER=local_capture` (with
  `GATEWAY_SMS_ENABLED=true`) and `GATEWAY_TEMPLATEMSG_PROVIDER=local_capture`
  mail each code of that channel to the account's own email address through
  the configured mailer, instead of sending it to the phone, so a stack with a
  mail catcher (`GATEWAY_SMTP_HOST` pointed at it) can read the code and finish
  the step. Template capture makes the message channel usable with no
  template sender. Capture takes precedence over a sender an embedder set. An
  account with no email address, or a send the mailer refuses, fails that
  channel, and the project's next channel is tried.
- **Only on a local deployment.** Capture proves no phone, so choosing it by
  name is not enough: **the boot is refused unless every public address the
  config names is a loopback host** (`localhost`, `*.localhost`,
  `127.0.0.0/8` or `[::1]`). Checked: `GATEWAY_JWT_ISSUER`,
  `GATEWAY_APP_BASE_URL`, `GATEWAY_EMAIL_LINK_BASE_URL`,
  `GATEWAY_TENANT_INVITATION_PAGE_URL`, `GATEWAY_QR_LOGIN_BASE_URL`,
  `GATEWAY_PASSKEY_RP_ID`, `GATEWAY_PASSKEY_ORIGIN`, every host, `rp_id` and
  origin in `GATEWAY_PASSKEY_RELYING_PARTIES`,
  `GATEWAY_DEFAULT_PROJECT_AUTH_DOMAINS`, `GATEWAY_COOKIE_DOMAIN`, every entry
  of `GATEWAY_ALLOWED_ORIGINS` and `GATEWAY_OAUTH_ALLOWED_RETURN_URLS`, and
  `GATEWAY_SAML_ENTITY_ID`, `GATEWAY_SAML_SSO_URL` and `GATEWAY_SAML_SLO_URL`,
  each where set. An issuer that is not a URL names no host and is refused
  too, as is an application-scheme origin. Addresses of other parties (OAuth
  providers, webhook receivers, the mail server, `GATEWAY_JWT_AUDIENCE`) are
  not checked.
- **It says so.** A booted capture logs `phone_codes_captured_to_email` at
  WARN, naming the channels, and each captured code logs
  `phone_code_captured_to_email` at WARN, with the redacted number and
  address and never the code.
- **Go API.** `config.Config` gains `CapturesSMS` and
  `CapturesTemplateMessages`.

## Next — the message channel sends through the WhatsApp Business Cloud API: `GATEWAY_TEMPLATEMSG_*` (off by default; `templatemsg.NewWhatsAppCloud` (Go API))

Phone codes on the message channel needed a sender only an embedder could
supply, so the server's own image could not send one. It can now, and nothing
changes until `GATEWAY_TEMPLATEMSG_PROVIDER` is set.

- **WhatsApp Business Cloud API.** `GATEWAY_TEMPLATEMSG_PROVIDER=whatsapp_cloud`
  wires the message channel (`"message"` in a project's `phone.channels`) to
  the Cloud API. Each code is sent as the template the project names
  (`phone.message_template`, in `phone.message_language`), its one body
  parameter the code.

  | Variable | Default | Meaning |
  | --- | --- | --- |
  | `GATEWAY_TEMPLATEMSG_PROVIDER` | `""` (none) | `whatsapp_cloud`, or `local_capture` (in the entry above). |
  | `GATEWAY_TEMPLATEMSG_WHATSAPP_ACCESS_TOKEN` | — (required) | A system user's access token with the `whatsapp_business_messaging` permission. Sent only as the request's bearer token; never logged. |
  | `GATEWAY_TEMPLATEMSG_WHATSAPP_PHONE_NUMBER_ID` | — (required) | The id of the business phone number the messages come from (WhatsApp Manager, API Setup), digits only; not the number itself. |
  | `GATEWAY_TEMPLATEMSG_WHATSAPP_API_VERSION` | `v26.0` | The Graph API version called. |
  | `GATEWAY_TEMPLATEMSG_WHATSAPP_LANGUAGE` | `""` | The template language (e.g. `en_US`) for a project whose `phone.message_language` is empty. With neither, the send is refused and the next channel is tried. |
  | `GATEWAY_TEMPLATEMSG_WHATSAPP_CODE_BUTTON` | `true` | The templates have a copy-code (one-time password) button, as an authentication template does, so each send gives the button the code too. Set `false` for a template without one: the Cloud API refuses a send whose parameters do not match its template. |

  The boot is refused when the token or the phone number id is missing, the
  token has whitespace, the id is not digits, or the version is not shaped
  like `v26.0`. On Meta's side the operator needs an approved authentication
  template (with a copy-code button, in each language a project names) on the
  WhatsApp Business Account that owns the number. A send the Cloud API refuses
  fails with `templatemsg.ErrTransport`, naming the HTTP status, the Graph API
  error code and its `fbtrace_id`, never the error's message or details (which
  can quote the recipient); the service logs it and tries the project's next
  channel. A sender an embedder sets in `identityserver.Options.TemplateMessageSender`
  still takes the place of the one these variables build.
- **Go API.** `templatemsg.NewWhatsAppCloud(WhatsAppCloudConfig)` builds the
  Cloud API sender (it takes no default API version: a caller pins its own)
  and `WhatsAppCloudConfig.Validate` checks a config; `config.Config` gains the
  `TemplateMessage*` fields and `WhatsAppCloud`.

## Next — an admin RPC does not reset the caller's own password or merge another account into it (behaviour change; no migration; `service.ErrAdminOwnAccount` (Go API))

An admin RPC asks for no password and no recent sign-in, so on the caller's
own account it was a way round the account's own rules: a recovery session on
an admin's account, its hold over, could reset that account's password and
sign in with it, an ordinary session no recovery email marks. (While the hold
is in force, `ResetUserPassword` refuses such a session for any account; see
the recovery-email sign-in entry below.)

- **`ResetUserPassword` on the caller's own account** answers
  `PERMISSION_DENIED`, temporary password or reset token alike, and writes
  nothing. An admin changes their own password with `ChangePassword` or the
  reset email.
- **`MergeUsers` with the caller as `survivor_user_id`** answers
  `FAILED_PRECONDITION`, as merging the caller's account away already did. An
  admin merges another account into theirs with `MergeAccounts`, which asks
  for that account's password and holds a recovery session.
- **`DeleteUser` on the caller's own account** answers `PERMISSION_DENIED`, as
  `DeactivateUser` on it does, where it answered `INTERNAL`.
- **Go API.** `service.ErrAdminOwnAccount` is what `ResetUserPassword`,
  `DeleteUser` and `DeactivateUser` return for the caller's own account.

## Next — the emailed sign-in code and the phone code count each guess in the write that reads them (no configuration; two `Repository` methods replace four (Go API))

The emailed sign-in code (`VerifyEmailLoginCode`, and the code passkey sign-up
mails) and the phone code (`VerifyPhoneCode`) read their attempt count, then
counted the guess in a second write, so guesses sent at once all read the
same count and together went past `GATEWAY_PASSWORDLESS_CODE_MAX_ATTEMPTS` or
`GATEWAY_PHONE_CODE_MAX_ATTEMPTS`. Each guess is now counted against the cap
in the one write that reads the code, as the recovery-email code's already
is, so no more guesses are compared than the cap allows.

- **A guess that cannot be counted is refused.** A store error while counting
  now fails the call (`INTERNAL`) and compares nothing, where it was logged
  and the guess compared anyway; the code stays unspent for a retry.
- **A phone guess for another number counts.** A code checked against a
  number other than the one it was sent to is refused as before, and now
  spends one of its attempts.
- **Go API.** `service.Repository` loses `FindEmailLoginCodeByEmail`,
  `IncrementEmailLoginCodeAttempts`, `FindPhoneVerificationCodeByUser` and
  `IncrementPhoneVerificationCodeAttempts`, and gains
  `CountEmailLoginCodeAttempt` and `CountPhoneVerificationCodeAttempt`: count
  one guess against the live code (unconsumed, unexpired at the given time,
  under its cap) and return it with the guess counted, or nil when there is
  none, in one atomic write. A custom driver must implement them (the
  conformance suite checks it, concurrent guesses included).

## Next — phone verification per project: its own switch, one account per number, accepted calling codes, a message channel, and a tenant that requires a verified phone: `phone.*` in a project's config, `LoginPolicy.require_verified_phone` (all off by default; migration 0060; additive RPC `RemovePhone`, `LoginPolicy` / `UpsertLoginPolicyRequest` fields, `TENANT_SELECTION_REFUSAL_PHONE_VERIFICATION_REQUIRED`; additive audit event `phone_removed`; new package `pkg/templatemsg`; two `Repository` methods, `ErrSMSDisabled` renamed (Go API))

Phone verification was one switch for the whole deployment
(`GATEWAY_SMS_ENABLED`), a number could sit on any number of accounts, every
calling code was texted, and nothing could require a phone. Each of those is
now a setting, and none changes until it is set.

- **Nothing changes until a project or a tenant opts in.** A project with no
  `phone` block verifies phones exactly as the deployment does, by SMS, and a
  tenant with no phone rule is selected as before. The block is control-plane
  only: the env-configured default project has no `config_json`.

  | Key | Default | Meaning |
  | --- | --- | --- |
  | `phone.enabled` | unset (follows the deployment) | `false` turns phone verification off for the project: both RPCs answer `UNAVAILABLE`, as when the deployment has no sender. `true` changes nothing: a project cannot verify phones without a sender. |
  | `phone.unique` | `false` | A verified number belongs to one account of the project. |
  | `phone.reassign_after_seconds` | `0` (never; at most `315360000`, ten years) | With `unique`: how long after its holder verified a number another account that proves it may take it. A larger value is rejected as `INVALID_ARGUMENT`. |
  | `phone.allowed_calling_codes` | `[]` (every code) | Country calling codes accepted, as 1 to 3 digits without the `+`. One code can cover several countries. |
  | `phone.channels` | `[]` (`["sms"]`) | Delivery order: `"sms"`, `"message"`. A channel left out is never used. |
  | `phone.message_template` | `""` | The template the message channel sends; required when `channels` lists `"message"`. |
  | `phone.message_language` | `""` | The template's language code, when the provider needs one. |

- **A project can only narrow.** It can switch verification off, drop a
  channel and refuse countries. It cannot use a channel the deployment has no
  sender for: SMS needs `GATEWAY_SMS_ENABLED` and a provider, and the message
  channel needs a template-message sender (below). A project whose
  channels all lack a sender answers `UNAVAILABLE`. That refusal, and the one
  for a code no channel delivered, no longer names SMS: its message is
  `phone verification is not available`, and never carries a sender's error,
  which is logged as `phone_verification_send_failed`. The log says why a
  project cannot verify phones: `phone_verification_unavailable`, with the
  `project_id`, and `reason: switched_off_by_project` or
  `reason: no_channel_has_a_sender`, the second a warning when the project
  lists its `channels`. `GATEWAY_SMS_ENABLED` now turns on the
  SMS channel only: a project whose channels list `"message"` verifies phones
  without it.
- **One account per number** (`phone.unique`). `RequestPhoneVerification`
  sends a code to a number another account holds like any other;
  `VerifyPhoneCode` then answers `ALREADY_EXISTS` with the stable
  `phone_number_taken` token, only to a caller whose code was right. A number
  is free again when its holder removes it (`RemovePhone`), verifies another,
  or is deleted. With `phone.reassign_after_seconds`, a number also moves to
  another account that proves it once that long has passed since its holder
  verified it: the previous holder's phone is cleared, `phone_removed` is
  audited with the account that proved it as actor and the previous holder as
  target (`reason: verified_by_another_account`), and the previous holder's
  addresses are mailed. **Numbers verified before a project turned `unique`
  on are not claimed**: an older account keeps such a number, and it is held
  to one account from the next time it is verified. A merged-away account
  claims no number.
- **Calling codes** (`phone.allowed_calling_codes`). A number outside the
  list is refused by both RPCs before anything is sent, with
  `FAILED_PRECONDITION` and the stable `phone_country_not_allowed` token.
- **Channels.** `"sms"` is the deployment's SMS provider. `"message"` sends a
  pre-approved messaging-app template message through a
  `templatemsg.Sender`: the template's name and language come from the
  project, and its one parameter is the code. The channels are tried in the
  project's order and the first that accepts the message wins; one that fails
  is logged and the next is tried. The sender is the WhatsApp Business Cloud
  API (`GATEWAY_TEMPLATEMSG_*`, in the entry above) or one an embedder sets in
  `identityserver.Options.TemplateMessageSender` (or `app.Deps`); without
  either the channel is skipped. A `Sender` must never log the code, nor put
  it in an error it returns: identity logs those errors.
- **A merge moves the phone.** When the survivor has no phone, the retired
  account's number, its verified state and its claim move to it; when the
  survivor has one, the survivor keeps it and the retired account's claim is
  released, so no number stays held by an account that can no longer sign
  in. `AccountMerge` gains `MovePhone`, which a custom driver's
  `ApplyAccountMerge` must apply (the conformance suite checks it).
- **`RemovePhone`** clears the caller's number and its verified state and
  returns the user; a caller with no number gets their user back unchanged.
  It works whether or not the project verifies phones, mails the account's
  addresses, audits `phone_removed` (`reason: removed_by_user`), is refused
  during a recovery hold like a change of number, and spends the per-IP
  budget `RequestPhoneVerification` does (`GATEWAY_RATE_LIMIT_PHONE_PER_IP`).
- **A tenant can require a verified phone.** `LoginPolicy.require_verified_phone`
  makes `RefreshToken` refuse a selection of the tenant for an account with no
  verified phone, so no token for that tenant is minted;
  `phone_calling_codes` narrows it to numbers under those calling codes, each
  entry 1 to 3 digits, not starting with 0, listed once, and stored as
  given: anything else is `INVALID_ARGUMENT`. The refusal
  is `FAILED_PRECONDITION` with the stable `phone_verification_required` token
  and `TenantSelectionRefusedDetails.reason =
  TENANT_SELECTION_REFUSAL_PHONE_VERIFICATION_REQUIRED`; like every selection
  refusal it leaves the refresh token unspent. The account keeps signing in:
  it refreshes without `tenant_id`, verifies a phone with that session, and
  selects again. A session the policy would refuse anyway (sign-in rules,
  timeouts) is refused for that first. It is checked at each selection:
  removing the phone ends access at the next refresh. `phone_calling_codes`
  without `require_verified_phone` is rejected. Writing a login policy still
  needs the admin secret; a tenant operator credential can read it only. The
  rule is saved whatever the project can do: in a project that cannot verify
  phones, every selection by an account without a verified phone is refused,
  so check the project first: there each refusal is logged as a warning,
  `tenant_selection_refused_phone_required` with `phone_unverifiable`
  saying why the project cannot verify phones.
- **A login-policy writer built before this release turns the phone rule
  off.** `UpsertLoginPolicy` replaces the whole policy, and a client that does
  not know `require_verified_phone` and `phone_calling_codes` sends neither,
  so each of its writes stores `false` and no codes. Update every client that
  writes login policies before a tenant relies on the rule.
- **Migration 0060** adds `phone_number_claims` (SQLite: 0029), new and empty,
  and two constant-default columns on `login_policies`
  (`require_verified_phone`, and `phone_calling_codes`, a `TEXT[]`).
- **Before the roll, check that no stored project config already holds a
  `phone` block.** An earlier release ignored the key as unknown; this one
  refuses to resolve a project whose block does not pass (an unknown or
  repeated channel, `"message"` without a template, a calling code that is not
  1 to 3 digits or starts with 0, `reassign_after_seconds` past its cap or
  without `unique`, a value of the wrong type): every request resolved to
  that project, sign-in included, fails with `unavailable` (HTTP 503) and
  logs `project_resolve_by_host_failed` or `project_resolve_by_key_failed`
  until the config is fixed. On Postgres:

  ```sql
  SELECT id FROM projects WHERE config_json ? 'phone';
  ```

  Confirm each block it finds passes, or remove it.
- **Set `phone.*` and a tenant's `require_verified_phone` only once every
  replica runs this release.** Replicas of the previous release keep working
  against the new schema, but read nothing it adds:
  - they ignore the `phone` block, so under `GATEWAY_SMS_ENABLED` they text
    any number whatever `phone.enabled`, `allowed_calling_codes` and
    `channels` say, and verify a number another account holds under
    `phone.unique` without claiming it;
  - they ignore `require_verified_phone` and `phone_calling_codes`, so they
    select the tenant, and mint a token for it, for an account with no
    verified phone;
  - their `UpsertProjectConfig` stores a `phone` block without checking it,
    and a value this release refuses leaves the project unresolvable on every
    replica of this release, as above.
- **Rolling back** is running the previous release again, against the new
  schema. It enforces none of the above: it selects a tenant whose policy
  requires a verified phone for any account, and texts any number. Turn every
  tenant's `require_verified_phone` off first, so the stored policy says what
  is enforced, each such tenant learns it no longer holds, and replicas of the
  two releases do not answer differently while the rollback rolls out. **The
  down migration deletes every phone claim and every tenant's phone rule**
  (`phone_number_claims`, and the two `login_policies` columns): verified
  numbers stay on their accounts, nothing keeps them unique afterwards, and
  after a later upgrade a number is claimed again only once it is verified
  again.
- **Go API.** `service.Repository` gains `ClaimPhoneNumber` and
  `ReleasePhoneNumber`; a custom driver's `ClaimPhoneNumber` must refuse an
  account merged into another with `ErrNotFound`, and its `DeleteUser` must
  release the account's claim (the conformance suite checks both);
  `AuthService` gains `WithTemplateMessages` and `RemovePhone`; `service.LoginPolicy` gains
  `RequireVerifiedPhone` and `PhoneCallingCodes` (`[]string`).
  `service.ErrSMSDisabled` is renamed `ErrPhoneVerificationUnavailable`, since
  it no longer means SMS alone.

## Next — a recovery email signs in to its account, and the session it opens is held from account security changes and from handing out lasting access: `recovery_emails.sign_in`, `recovery_emails.hold_seconds` (off by default; migration 0059; additive access-token claims `amr` and `recovery_email_id`, `ListRecoveryEmailsResponse.hold_until`, `RecoveryEmail.last_sign_in_at` and `hold_started_at`, error detail `RecoveryHoldDetails` and stable token `recovery_session`; additive audit event `recovery_email_sign_in`; native-gRPC hosts: new `identityserver.Options.GRPCTrustAMR`, **action required**; two `Repository` methods, more asked of `CreateRefreshToken` and `RemoveRecoveryEmail`, new record fields and changed `AuthService`, `ProfileService`, `AdminService`, `MembershipService`, `DomainService` and `TeammateKeyService` signatures (Go API))

A project whose accounts sign in by emailed code had no way back in for a
person who lost their primary mailbox: the email change and the account merge
both ask for a password. A recovery email can now be that way.

- **Nothing changes until a project opts in.** With `recovery_emails.sign_in`
  unset, a code or link redeemed for an address that is an account's recovery
  email is refused exactly as a wrong code is (`UNAUTHENTICATED`), and no
  account is made on it.

  | Key | Default | Meaning |
  | --- | --- | --- |
  | `recovery_emails.sign_in` | `false` | An emailed code or link sent to a recovery email signs in to the account that holds it. Independent of `recovery_emails.enabled`: turning `enabled` off leaves held addresses signing in, so clear `sign_in` to stop recovery sign-ins. |
  | `recovery_emails.hold_seconds` | `604800` (`0` selects it; at most `2592000`) | How long after such a sign-in the session it opened is held from account security changes (below). Cannot be turned off. |

- **What it does.** `RequestEmailLoginCode` / `VerifyEmailLoginCode` and
  `RequestMagicLink` / `RedeemMagicLink` on a recovery email sign in to the
  holding account: never a new account, with the account's status, lockout,
  required second factor and tenant login policy applied as at any sign-in.
  The project's access policy and the login policy go by the account's primary
  email; a recovery email need not be on an allowlist, and one on a blocked
  domain, or in a `closed` project, is mailed nothing. OAuth and passkey
  sign-in are unchanged: a provider asserting a recovery email does not sign
  in to the holding account.
- **A second factor comes first.** An account with two-step verification, or
  a tenant policy requiring it, gets the usual `totp_required` challenge, and
  nothing below happens until `VerifyTotp` proves the factor: a code alone
  starts no hold and sends no notice.
- **The session says how it was opened.** Its access tokens carry the claim
  `amr: ["recovery_email"]` (RFC 8176) and `recovery_email_id`, an opaque
  reference to the address that opened it which never names the address
  (both absent on every other token, whose bytes are unchanged), and its
  refresh token keeps that reference across rotations, a date-of-birth
  completion included. A relying party that wants to treat such a session as
  weaker can read the `amr`.
- **Removing the address ends the sessions it opened.** `RemoveRecoveryEmail`
  deletes, in the same transaction as the address, every refresh token a
  sign-in by that address wrote, rotated ones included, and revokes the
  access session each names. Under `GATEWAY_REVOCATION_MODE=session` their
  access tokens stop working at once on the replica that removed the address,
  and within `GATEWAY_SESSION_CACHE_TTL_SECONDS` on others; under `ttl` they
  last to their expiry and can no longer be refreshed. Under either mode such
  a token makes no account security change in that time, although the hold
  its address started may have ended with it: the held calls below, and
  `MergeAccounts`, answer `UNAUTHENTICATED`, since its `recovery_email_id`
  names an address the account no longer holds (an address removed and added
  again is a new one). A merge's retired account now leaves the session cache
  at once on its replica too; a removal of an address the account does not
  hold, and a merge refused before it writes (a conflict, or past
  `recovery_emails.max`), leave the cache as it is, since they end no
  session. The account's other sessions,
  including those its other recovery emails opened, are untouched, and the
  refused refreshes do not set off replay detection. A session being opened
  by that address while it is removed (a second factor or a date of birth
  being completed) is refused `UNAUTHENTICATED` instead. The ended sessions
  are audited as `session_revoked` with `scope: recovery_email` and
  `revoked_count`.
- **The primary email is not proved by it.** A sign-in by a recovery email
  leaves `email_verified` as it was.
- **Every other address is told.** The account's primary email and its other
  recovery emails are mailed a notice naming the address that signed in and
  when the hold ends, listing what the session cannot do until then, and
  saying to remove the address, signed in another way (the primary email, a
  password, a passkey or a linked provider), which ends the session. Because
  a session that outlived the hold may already have handed out access that
  removing the address does not take back, it also says what to check: the
  account's sign-in methods, connected agents and their delegations, agent
  machines and teammate keys, and its tenants' owners and roles.
- **The hold binds that session, not the owner.** From that sign-in, for
  `recovery_emails.hold_seconds`, a session a recovery email opened makes no
  account security change: it is refused with `FAILED_PRECONDITION`, the
  stable `recovery_hold` token and a `RecoveryHoldDetails` saying when it
  ends, by these calls: those that add a way in or a way to recover the
  account (`RequestRecoveryEmail`, `VerifyRecoveryEmail`,
  `RequestPhoneVerification`, `VerifyPhoneCode`, `BeginTotpSetup`, `VerifyTotpSetup`,
  `RegenerateRecoveryCodes`, `BeginPasskeyRegistration`,
  `CompletePasskeyRegistration`, `LinkIdentity`), takes one away
  (`RemoveRecoveryEmail`, `RemovePhone`, `DisableTotp`, `DeletePasskey`,
  `UnlinkIdentity`), replaces one (`ChangePassword`, `RequestEmailChange`),
  ends another session (`RevokeSession` of any session but its own,
  `RevokeAllSessions`, `SignOutEverywhere`) or deletes the account
  (`DeleteMyAccount`). Nor does it hand out access that would outlast the
  hold and the address, from any seat the account holds: it cannot connect an
  agent or an agent machine (`GetAgentAuthorization`,
  `DecideAgentAuthorization` either way, `RegisterAgentMachine`,
  `SelectAgentMachineAgents`), hire out a teammate (`CreateHireGrant`, whose
  grant is what `RegisterTeammateKey` registers a key for), register or change
  an OAuth client (`CreateOAuthClient`, `UpdateOAuthClient`), take or use a
  guardian's control over a child (`GrantParentalConsent`,
  `CreateManagedChildAccount`, and `GetManagedChildProfile`,
  `SetManagedChildPassword`, `SetManagedChildUsername`,
  `RevokeManagedChildSessions`, `DeactivateManagedChildAccount`,
  `ReactivateManagedChildAccount`, `DeleteManagedChildAccount`), give an agent
  to someone else (`TransferAgent`), change who belongs to a tenant or with
  what role (`CreateTenantInvitation`, `RemoveTenantMember`,
  `SuspendTenantMember`, `RestoreTenantMember`, `TransferTenantOwnership`,
  `CreateDomain`, `VerifyDomain`, `SetDomainJoin`), or, as a project admin,
  add, merge or reactivate an account or set a role or another account's
  password (`InviteUser`, `CreateUser`, `UpdateUser`, `ResetUserPassword`,
  `MergeUsers`, `ReactivateUser`). Nothing else is held:
  the other reads, calls that take access away (revoking a delegation, a
  machine, an agent transfer or a parental consent, a project admin's
  `DeactivateUser` and `DeleteUser`), the account's own agents, accepting a tenant invitation or
  creating a tenant, and the other project-admin calls. Once the hold has
  ended a recovery session makes every one of these calls, a project admin's
  included: a project whose admins, guardians or tenant owners must not be
  reachable through a second mailbox leaves `sign_in` off.
  Without the removals in that list, whoever got into a recovery mailbox
  could strip the owner's passkeys, providers and sessions during the hold and
  leave the owner with nothing but that address. The held
  session can still sign itself out: `Logout`, or `RevokeSession` of its own
  session, which it can name only under `GATEWAY_REVOCATION_MODE=session`,
  where its token carries a `sid`. Replaying one of its own rotated refresh
  tokens still sets off replay detection, which signs the whole account out,
  owner included, as for any session. A session opened any other way (the
  primary email, a password, a passkey, a provider) is never held, so the
  owner can remove an address they do not recognise at any time.
  `ListRecoveryEmails` returns the hold's end as `hold_until`, and for each
  address `last_sign_in_at`, its latest sign-in, and `hold_started_at`, when
  the latest hold it started began, so the owner can tell which one is
  keeping the account held. A sign-in from an address whose own hold is still
  in force moves its `last_sign_in_at` but not its `hold_started_at`, so it
  does not extend the hold. The hold runs from the latest `hold_started_at`
  among the account's addresses, so removing addresses ends it early only
  once every address whose hold is still in force is gone. The hold is
  measured with the length configured now, not the one in force at the
  sign-in.
- **Merges are held for everyone.** `MergeAccounts` and the admin
  `MergeUsers` answer the same `recovery_hold` refusal while a hold is in
  force on either account, whoever asks; the other account's hold is read only
  once its password is proved.
- **No hand-off, no domain membership.** `ApproveQrLogin` from a session a
  recovery email opened answers `FAILED_PRECONDITION` with the stable
  `recovery_session` token, hold or not (rejecting is still allowed): the
  session the hand-off would open could not say a recovery email stands
  behind it. And
  such a session acts in a tenant only through an explicit membership:
  `RefreshToken` refuses to select, and `ListMyTenants` leaves out, a tenant
  the account belongs to only through its email's domain. These limits bind
  the sessions a recovery email opens, not the account: once the hold has
  ended, such a session may register a passkey or link a provider, and a
  sign-in with either is an ordinary session that acts through the email's
  domain again while the primary email is verified and on it. So disabling a
  member's organisational mailbox does not by itself end their access; an
  organisation ends it with `SuspendTenantMember` or `RemoveTenantMember`, or
  a tenant login policy with `sso_required`.
- **Native gRPC: action required once a project turns `sign_in` on.** The
  bridge passes `x-authenticated-amr` and `x-authenticated-recovery-email-id`
  to the handlers only once the host sets the new
  `identityserver.Options.GRPCTrustAMR`, separate from `GRPCTrustAuthTime`.
  Until then it replaces the `amr` with `unvouched` and drops the id,
  whatever the client sent, and treats every native-gRPC session as one a
  recovery email may have opened that cannot name its address. In a project
  with `recovery_emails.sign_in` on, such a session makes none of the calls
  above, `MergeAccounts` included, and approves no QR sign-in, hold or not
  (`FAILED_PRECONDITION`, `recovery_session`), and `ListMyTenants` lists only
  its explicit memberships, leaving out every tenant it belongs to through
  its email's domain (`RefreshToken` still selects such a tenant: its refresh
  token records how the session was opened). Elsewhere it is refused the
  calls and the approval only while a hold is in force on its account. A
  project that never turns `sign_in` on has no hold and sees no change.
  Hosts already on `GRPCTrustAuthTime` are affected too: the embedding
  guide's earlier sample interceptor forwarded no `amr`, which would otherwise
  let every recovery session over native gRPC past the hold; `RegisterGRPC`
  now logs `grpc_amr_not_trusted` for a host that trusts `auth_time` or the
  session id but not the `amr`. To have sessions treated by how they were
  opened, make the interceptor delete any `x-authenticated-amr` and
  `x-authenticated-recovery-email-id` the client sent and set them from the
  verified token, `strings.Join(claims.AMR, " ")` and `claims.RecoveryEmailID`
  (each left out when the token has none), then set `GRPCTrustAMR`. An
  interceptor that forwards the `amr` but not the id leaves every recovery
  session refused those calls (`recovery_session`).
- **One more read on every emailed-code or link sign-in**: whether the proved
  address is a recovery email.
- **Migration 0059**, the one the recovery-emails entry below describes,
  also gives `user_recovery_emails` its `last_sign_in_at_ms` and
  `hold_started_at_ms`, and `refresh_tokens` and `login_challenges` each a
  `recovery_email_id` column, each with a constant default. A recovery
  session's refresh token is inserted with a `FOR SHARE` read of its
  address's row, so it waits on a removal in progress rather than outliving
  it.
- **Set `recovery_emails.sign_in` only once every replica runs this
  release**, besides the recovery-emails entry's rule for every
  `recovery_emails` key. A replica of the previous release holds nothing,
  and it turns a recovery session into an ordinary one: its refresh writes
  the next refresh token without the `recovery_email_id` and mints access
  tokens without the `amr`, so from then on, on every replica, the session is
  held from nothing, removing its address no longer ends it, and it acts in
  tenants through the email's domain.
- **Rolling back:** turn `recovery_emails.sign_in` off in every project, then
  end the sessions recovery emails opened, which the previous release would
  refresh into ordinary ones. On Postgres this ends their refreshes (each
  access token lasts to its expiry):

  ```sql
  DELETE FROM refresh_tokens WHERE recovery_email_id <> '';
  ```

  The down migration of 0059 drops the columns that record how a session was
  opened, with the rest of the recovery emails.
- **Go API.** `service.Repository` gains `FindRecoveryEmailHolder` and
  `MarkRecoveryEmailSignIn` (by the address's ID); `RecoveryEmail` gains
  `ID`, the row's id, which `ListRecoveryEmails` and
  `FindRecoveryEmailHolder` must return (`ListRecoveryEmails` oldest first,
  by `VerifiedAt` then `ID`); `RefreshTokenRecord` and `LoginChallengeRecord`
  gain `RecoveryEmailID`, which a custom driver must store. Its
  `CreateRefreshToken` must refuse, with `ErrNotFound`, a token whose
  `RecoveryEmailID` is not one of its account's recovery emails, atomically
  against `RemoveRecoveryEmail`, and `RemoveRecoveryEmail` (which takes the
  time of the removal and returns how many unrotated sessions it ended, or
  `ErrNotFound` for an address the account does not hold) must delete the
  tokens carrying the removed address's ID and revoke their sessions in its
  transaction (the conformance suite checks all of it, a race between the
  two included). `jwt.Claims` gains `AMR` and `RecoveryEmailID`. Every
  `AuthService`, `ProfileService`, `AdminService`, `MembershipService`,
  `DomainService` and `TeammateKeyService` call listed under the hold,
  `MergeAccounts`, `ApproveQrLogin` and `MembershipService.ListMyTenants`
  take a `service.SessionSignIn` (the token's `auth_time`, `amr`,
  `recovery_email_id` and `sid`) after the caller's id, where the
  recovery-email calls and `MergeAccounts` took the bare `auth_time`.
  `AgentOAuthHuman` carries a `SignIn SessionSignIn` in place of its `SID`
  and `AuthTime`. `MembershipService` and `DomainService` gain
  `WithAccounts`, the account store a hold is read from (without one, every
  session a recovery email may have opened is refused those calls), and
  `NewTeammateKeyService` takes a `*zap.Logger` after the audit logger.
  `AuthService.ListRecoveryEmails` also returns the hold's end.
  `identityserver.Options` gains `GRPCTrustAMR`.

## Next — recovery emails: an account keeps additional addresses it has proved: `recovery_emails.enabled` per project (off by default; migration 0059; additive RPCs `RequestRecoveryEmail`, `VerifyRecoveryEmail`, `ListRecoveryEmails`, `RemoveRecoveryEmail`; additive audit events `recovery_email_added`, `recovery_email_removed`; six `Repository` methods and one sweep (Go API))

`User.recovery_email` is one unverified string nothing reads. An account can
now keep a list of addresses it has proved it controls.

- **Nothing changes until a project opts in.** `recovery_emails` in a project's
  `config_json` is off by default: `RequestRecoveryEmail` and
  `VerifyRecoveryEmail` answer `FAILED_PRECONDITION` with the stable
  `recovery_emails_disabled` token. The block is
  control-plane only: the env-configured default project has no `config_json`
  and keeps none.

  | Key | Default | Meaning |
  | --- | --- | --- |
  | `recovery_emails.enabled` | `false` | Lets a signed-in user add recovery emails. |
  | `recovery_emails.max` | `5` (`0` selects it; at most `20`) | Recovery emails one account holds. |
  | `recovery_emails.reauth_max_age_seconds` | `900` (`0` selects it; at most `3600`) | How recent a sign-in adding or removing an address needs. Cannot be turned off. |

- **An address is stored only once proved.** `RequestRecoveryEmail` refuses,
  as `INVALID_ARGUMENT`, an address a sign-up would (malformed, disposable,
  or under a reserved TLD), and otherwise mails a 6-digit code (the
  passwordless code's lifetime and attempt cap, `GATEWAY_PASSWORDLESS_CODE_*`)
  to the address; `VerifyRecoveryEmail` stores it. The request answers the
  same whether or not another account holds the address: that is told, as
  `ALREADY_EXISTS`, only to a caller whose code was right. Past the cap both answer `RESOURCE_EXHAUSTED`. Each request is held to
  `GATEWAY_EMAIL_SEND_COOLDOWN_SECONDS` per account and per address (the
  recovery codes' own per-address cooldown, so a request holds back no
  sign-in code, magic link or password reset to the address), and
  `RequestRecoveryEmail` and `VerifyRecoveryEmail` each to their own per-IP
  budget of `GATEWAY_RATE_LIMIT_PASSWORDLESS_PER_IP`, which
  `RemoveRecoveryEmail` shares with `RequestRecoveryEmail`. It is the emailed
  sign-in code's variable, so `0` turns both off. Like every per-IP limit
  these are the HTTP chain's: a native-gRPC host limits the new RPCs in its
  own interceptor (see `docs/embedding.md`). Every guess at a code, right or
  wrong, counts against its attempt cap.
- **One address, one account, per project.** An address that is an account's
  recovery email cannot become any account's primary email, and no answer to
  a caller who is not signed in tells it apart from a free or a taken one:
  `PasswordSignup` and passkey sign-up give the success-shaped decoy a taken
  primary email gets (the same timing floor, and a notice to the address),
  and an OAuth sign-in gets the `UNAUTHENTICATED` "sign in and link this
  provider" an account the provider cannot prove gets. Callers that already
  hold an account or an admin's authority are told plainly with
  `ALREADY_EXISTS`: an anonymous account's upgrade, an admin or SCIM create,
  invitation or update, and a confirmed email change. An address that is a
  primary email cannot be added as a recovery email. Both directions hold
  under the same ASCII fold primary emails use.
- **Changes need a recent sign-in.** Adding and removing answer
  `FAILED_PRECONDITION` with the stable `reauthentication_required` token when
  the session's sign-in (`auth_time`) is older than the project's window: sign
  the user in again and retry. Listing needs none. Anonymous accounts and
  agents hold no recovery email, and with `GATEWAY_MINOR_DATA_MINIMIZATION`
  on, `RequestRecoveryEmail` refuses a child account `FAILED_PRECONDITION`
  as `RequestPhoneVerification` does.
- **An account whose own email is unproven keeps none.** `RequestRecoveryEmail`
  and `VerifyRecoveryEmail` answer it `FAILED_PRECONDITION` (`email
  verification required`): whoever signed it up may not own the mailbox. The
  first proof of the address removes every recovery email the account holds,
  with the sessions each opened, as it voids the password, passkeys and
  provider links added before it; `unproven_credentials_voided` gains
  `recovery_emails_cleared`, and each removal is audited as
  `recovery_email_removed`.
- **Every change is mailed.** An added address is announced to the account's
  other addresses; a removal to those and to the removed address. The notice
  uses the project's email branding.
- **Turning it off keeps what is held.** Addresses already stored can still be
  listed and removed, and still cannot be taken as a primary email.
- **A merge moves them.** `MergeAccounts` and `MergeUsers` move the retired
  account's recovery emails to the survivor in the merge's transaction, so
  each still signs in to, and is removed from, a live account. A merge that
  would leave the survivor holding more than `recovery_emails.max` is refused
  `FAILED_PRECONDITION`, saying to remove some first. `AccountMerge` gains
  `RecoveryEmailsMax` and `RecoveryHold`, and a custom driver's
  `ApplyAccountMerge` must move the rows, refuse past the cap with
  `ErrRecoveryEmailLimit`, and refuse while a recovery hold is in force on
  either account with `AccountMerge.HoldRefusal`'s `RecoveryHoldError`, read
  in the merge's transaction (the conformance suite checks all three).
- **`User.recovery_email` is unchanged** and still unverified and unread. It is
  not a recovery email in this sense; prefer the new RPCs.
- **Migration 0059** adds `user_recovery_emails` and `recovery_email_codes`
  (SQLite: 0028), both new and empty, under row-level security like every
  data-plane table. On Postgres every write of `users.email` to a non-empty
  address, the graph writes behind an admin's `InviteUser` included, now runs
  in a transaction that takes a per-address advisory lock and reads
  `user_recovery_emails` once: that lock, shared with the insert of a recovery
  email, is what keeps an address on one account across the two tables.
- **Before the roll, check that no stored project config already holds a
  `recovery_emails` block.** An earlier release ignored the key as unknown;
  this one refuses to resolve a project whose block does not pass (`max` past
  20, `reauth_max_age_seconds` past 3600, `hold_seconds` past 2592000, a
  negative value, a value of the wrong type): every request resolved to that
  project, sign-in included, fails with `unavailable` (HTTP 503) and logs
  `project_resolve_by_host_failed` or `project_resolve_by_key_failed` until
  the config is fixed. On Postgres:

  ```sql
  SELECT id FROM projects WHERE config_json ? 'recovery_emails';
  ```

  Confirm each block it finds passes, or remove it.
- **Set `recovery_emails.*` only once every replica runs this release.**
  Replicas of the previous release keep working against the new schema, but
  do not read `user_recovery_emails`: a sign-up, an email change, an admin's
  or SCIM's create or update, or an emailed code or link that signs an
  account up, made through one, can take as an account's primary email an
  address another account holds as a recovery email. Their
  `UpsertProjectConfig` also stores a `recovery_emails` block without
  checking it, and a value this release refuses leaves the project
  unresolvable on every replica of this release, as above.
- **Rolling back** is running the previous release again, against the new
  schema: it ignores the stored addresses, so nothing keeps an address on one
  account while it runs (see the recovery-email sign-in entry above for what
  to do first when `sign_in` is on). **The down migration deletes every
  recovery email** an account proved, and every pending code
  (`user_recovery_emails`, `recovery_email_codes`); after a later upgrade the
  owners prove their addresses again.
- **Go API.** `service.Repository` gains `UpsertRecoveryEmailCode`,
  `CountRecoveryEmailCodeAttempt` (which counts a guess and reads the code in
  one write, so concurrent guesses never pass the attempt cap),
  `ConsumeRecoveryEmailCode`, `AddRecoveryEmail`, `ListRecoveryEmails`,
  `RemoveRecoveryEmail` and `DeleteExpiredRecoveryEmailCodes`; a custom driver
  must implement them, store from an `AddRecoveryEmail` only the address and
  `VerifiedAt` (an id of its own, no sign-in yet), refuse with `ErrNotFound`
  one for an account that is missing, not active or merged away, atomically
  against a merge, and refuse a recovery email in `CreateUser`, `UpdateUser` and
  `UpdateUserEmail` (the conformance suite checks all three).

## Next — `CreateTenantInvitation` reports whether its email was sent: `email_send_status` (additive field and enum; no migration; behaviour change for mail logs and spans when every SMTP provider fails, and for SMTP settings that name no valid provider; `email.ContextWithLogFields`, `service.EmailSendStatus`, `CreatedInvitation.EmailStatus`, a nil mailer in `NewMembershipService` (Go API))

`CreateTenantInvitation` stores the invitation and then sends its email once,
synchronously, in the same call, and a failed send does not fail the call.
Until now the response did not say whether the email went out, and when every
SMTP provider failed the server still logged `email_sent`. The order and the
sending are unchanged; the outcome is now reported.

- **`CreateTenantInvitationResponse.email_send_status`** (`EmailSendStatus`)
  reports that one attempt: `EMAIL_SEND_STATUS_SENT` when a configured mail
  provider accepted the email (not proof it reached the inbox);
  `EMAIL_SEND_STATUS_FAILED` when no provider accepted it, the SMTP settings
  name no valid provider, or the email could not be built (an invalid sender
  address, say); and `EMAIL_SEND_STATUS_NOT_CONFIGURED` when the server has no
  SMTP settings at all, the one case `raw_token` is populated. The status is
  returned only, never stored; a caller that needs it later records it. A
  server older than this returns `EMAIL_SEND_STATUS_UNSPECIFIED`.
- **Recovering from `FAILED`.** The invitation is stored and open, but its
  token reached nobody. Call `CreateTenantInvitation` again for the same
  address once the resend cooldown
  (`GATEWAY_TENANT_INVITATION_RESEND_COOLDOWN_SECONDS`) has passed: that
  revokes the open invitation and sends a new one.
- **A provider chain no longer ends in the log-only transport.** The chain
  built from `GATEWAY_SMTP_HOST` or `GATEWAY_SMTP_PROVIDERS` holds only the
  configured providers, so when every one of them fails its send fails: the
  chain logs `email_send_failed` (ERROR) where it used to log `email_sent`
  followed by `email_disabled_no_transport`, and the `email.Send` span is
  marked as an error. No call changes its response: sign-in codes, magic
  links, password resets, email verification, email change, admin
  invitations, account-merge and duplicate-signup notices still succeed, and
  each now logs its own `*_send_failed` warning. Alert on `email_send_failed`
  rather than `email_disabled_no_transport` to catch a mail outage.
- **SMTP settings that name no valid provider are now an error, not "email
  disabled".** When `GATEWAY_SMTP_HOST` or `GATEWAY_SMTP_PROVIDERS` is set but
  no provider in it is valid, the server used to fall back to the log-only
  transport, so every email was silently dropped. It now boots with an empty
  provider chain: every send fails with `email_send_failed`, and a tenant
  invitation reports `EMAIL_SEND_STATUS_FAILED` and still withholds
  `raw_token`. Boot logs `email_smtp_no_valid_provider` at ERROR, and
  `smtp_providers_parse_failed`, `smtp_providers_empty_after_validation` and
  `smtp_single_provider_invalid` are raised from WARN to ERROR. Fix the
  settings, or unset them to run with no mail.
- **Spans.** An `email.Send` span that fails now records the email package's
  sentinel (`email: transport failure` or `email: invalid message`) rather
  than the provider's error text, which can quote the recipient's address.
  The logs keep the full error.
- **Logs.** The lines logged for an invitation's email (`email_sent`,
  `email_send_attempt_failed`, `email_send_failed`,
  `email_disabled_no_transport`, `tenant_invitation_send_failed`,
  `tenant_invitation_render_failed`) carry `invitation_id` and, when the
  request is traced, `trace_id`.
- **Go API.** `email.ContextWithLogFields` puts fields on a context that a
  `Chain` or `LogOnly` transport adds to every line it logs for a send under
  it. `service.CreatedInvitation` gains `EmailStatus` (`service.EmailSendStatus`:
  `EmailSent`, `EmailSendFailed`, `EmailNotConfigured`). `NewMembershipService`
  takes a nil mailer as the log-only transport, which never delivers, as the
  other services do. An embedder that supplies `EmailTransport` is taken to
  deliver, as before: its `Send` returning nil reports the invitation's email
  as sent, and an error as failed.

## Next — built with Go 1.26.11 for the `net/http` advisory (no API or schema change)

The image and every CI job build with Go 1.26.11, which fixes GO-2026-6859
(CVE-2026-97054): when a request body read through `http.MaxBytesReader`
passes its limit, an HTTP/1 server sets `Connection: close` without
synchronization, and a handler that writes a response header while the body
is still being read can crash the process. Identity wraps request bodies in
`http.MaxBytesReader` on its form endpoints (the OAuth form posts, the hosted
sign-in callback and the agent OAuth endpoints); each reads the whole body
before it writes a response, so none is known to hit the race. Anyone building identity or
embedding its `pkg/` libraries should build on Go 1.26.11 or later on the
1.26 line, or on the patched 1.27 release that
https://pkg.go.dev/vuln/GO-2026-6859 lists.

## Next — an invite project can let a tenant invitation create the invitee's account: `access.admit_tenant_invitations` and `GATEWAY_DEFAULT_PROJECT_ADMIT_TENANT_INVITATIONS` (off by default; migration 0058; additive audit event `signup_admitted_by_invitation`; `InvitationStore.OpenInvitationForEmail`, `AuthService.WithOpenInvitations` (Go API))

A tenant invitation is accepted by a signed-in account, but an `invite` project
refuses to create one, so a person invited to a tenant who had no account yet
could not accept. A project can now opt in to creating that account.

- **Nothing changes until a project opts in.** `access.admit_tenant_invitations`
  in a project's `config_json` (or `GATEWAY_DEFAULT_PROJECT_ADMIT_TENANT_INVITATIONS=true`
  for the env-configured default project) is `false` by default and valid only
  with `access.mode: invite`; with any other mode the config is rejected (the
  default project's refuses to boot). It needs the Postgres driver, which alone
  keeps tenant invitations: the default project's switch on another driver
  refuses to boot. The boot logs `invited_signup_enabled` or
  `invited_signup_disabled`.
- **What it admits.** With it on, a sign-in that proves the address, through an
  OAuth provider that verified it or a redeemed emailed code or link, creates
  the account when a tenant of the project holds a pending, unexpired invitation
  to it, and the emailed code is sent to such an address. The tenant must be
  claimed or latent and must **not** have been made through self-service
  `CreateTenant` (`tenants.created_by` empty): a person who makes a tenant
  cannot invite others into the project this way. That leaves tenants an
  operator or the admin API created, and also tenants formed from an email
  domain and claimed by DNS verification: on those, whoever is an owner or
  admin decides who gets in. The inviter must still be an active owner or admin
  of the tenant when the invitee signs in, with an account that can sign in
  and is a person (not deactivated, merged away, anonymous or an agent); an
  invitation from someone since removed, demoted, suspended or deactivated
  admits nobody. An invitation with no expiry
  (`expires_at_ms` 0) counts, as `AcceptTenantInvitation` reads it.
- **What it still refuses.** A password sign-up, a passkey sign-up and the
  anonymous-account upgrade, none of which proves the address before the
  account exists; any address the deny layer refuses; `accounts.email_signup` `admin` or `off`; and, for code and link
  sign-up, `GATEWAY_PASSWORDLESS_SIGNUP_ENABLED=false`. In each case no code is
  sent to an invited address that has no account. An address with no qualifying invitation is refused with the same
  `PERMISSION_DENIED` as before, and the code-send decision runs the same
  lookups for every address.
- **The account outlives the invitation.** It joins no tenant until it calls
  `AcceptTenantInvitation`: an account an invitation admitted skips domain
  auto-formation, so it does not join the tenant that verified its email
  domain either. Revoking or expiring the invitation afterwards leaves an
  account that can still sign in under `invite` (as every existing account
  can) but belongs to no tenant; suspend or delete it to remove access.
- **Audit.** Once the account exists, each admission records
  `signup_admitted_by_invitation` (target the new account, the sign-in's IP
  address and user agent; the project, invitation, tenant and inviter ids and
  the address's domain in the details) and logs
  `signup_admitted_by_tenant_invitation`.
- **Do not roll migration 0044 down and up on a project that uses this.** Its
  down migration drops `tenants.created_by`; re-adding it fills every row with
  `''`, so every self-service tenant would then count as operator-made and its
  invitations would admit accounts.
- **Migration 0058** adds `tenant_invitations_pending_email_idx` on
  `(project_id, lower(email COLLATE "C")) WHERE status = 'pending'`, which the
  lookup reads. It takes `SHARE` on `tenant_invitations` while it builds,
  blocking invitation writes but not reads; `lock_timeout` bounds the wait to
  acquire it. To build it without blocking writes, run
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS tenant_invitations_pending_email_idx ON tenant_invitations (project_id, lower(email COLLATE "C")) WHERE status = 'pending';`
  before upgrading; the migration then does nothing.
- **Go API.** `InvitationStore` gains `OpenInvitationForEmail`; an embedder with
  its own implementation adds it, and one that builds `AuthService` itself calls
  `WithOpenInvitations` with its store.

## Next — an operator adds a tenant's members, and a `tenant_operator` credential restores the tenants credentials created: `AdminAddTenantMember` (migration 0057; behaviour change for existing `tenant_operator` credentials and for a credential's `AdminRestoreTenant`; additive RPC and audit event; `MembershipStore.AddMember`, `Tenant.CreatorOperatorKind` (Go API))

A service holding a `tenant_operator` credential could create its project's
tenants and appoint their first owner, but every other member had to be
invited by that owner, and a tenant it created and suspended before anyone
governed it could not be restored. Both now work, on its own project alone.

- **Credentials already minted gain `AdminAddTenantMember` on upgrade, and it
  reaches tenants that have their own owners.** Unlike the first-governor
  appointment, which a credential may make only where nobody governs, an
  addition works on any claimed or suspended tenant of the project: tenants
  with active owners and admins, and tenants people created themselves. A
  credential's holder can make any signed-up person of the project with a
  verified email a member of any of them without their owners' invitation.
  It cannot raise anyone, lower anyone, or let back in a person the tenant
  suspended or removed. Before upgrading, review which services hold a
  credential, and revoke with `AdminRevokeProjectCredential` any whose holder
  should not add people to the project's tenants. An empty
  `GATEWAY_ADMIN_API_SECRET` does not close the call, as it closes none of
  the tenant operations.
- **`AdminAddTenantMember(project_id, tenant_id, user_id)`** makes the
  account an active member of the tenant (role `member`, source `added`). It
  takes the admin secret or a `tenant_operator` credential in
  `X-Tenant-Operator-Key`, refused another project exactly as the other
  tenant operations are, and spends their shared per-IP budget
  (`GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP`) on HTTP and native gRPC. The
  account must be one of the project's (else `NOT_FOUND`) and the tenant
  claimed or suspended (`FAILED_PRECONDITION` for a latent one).
- **An active member is returned unchanged.** A person who already holds an
  active membership, of any role and source, keeps it: the call returns it
  and records nothing, before it judges the account, so a retry gets the
  first answer. A membership through the email's domain stays one, bound to
  the domain as before. Anyone else must be an active, signed-up person with
  a verified email, else `FAILED_PRECONDITION`, whose message says which.
- **It never overrides the tenant's owners and admins.** A person whose
  membership the tenant suspended, or whom its owners or admins removed, is
  `FAILED_PRECONDITION`, and the suspension or removal stands; only the
  tenant's owners and admins restore or invite them. The admin secret is held
  to the same rule. A membership that has ended (inactive) comes back as an
  active member one, not at its earlier role. The store decides under the
  membership's lock, so a concurrent removal or suspension is ordered against
  the addition.
- **Audited** as `tenant_member_added`, a new event: the credential as the
  actor (`credential:<credential id>`) or none for the admin secret, the
  person as the target, the operator's IP address and user agent, and the
  project and tenant ids and the role in the details, with the
  `previous_role` and `previous_status` of an ended membership it renews. A
  call that changes nothing records nothing.
- **A credential restores a tenant a credential created, with nobody
  governing it.** Migration 0057 adds `tenants.creator_operator_kind`:
  `AdminCreateTenant` now records whether the admin secret (`admin_secret`) or
  a `tenant_operator` credential made the tenant. `AdminRestoreTenant` called
  with a `tenant_operator` credential restores a suspended tenant whose
  record is `tenant_operator` even when it has no creator, owner or admin,
  audited as `tenant_restored` like any restore. The admin secret, and a
  credential on any other tenant, still need a creator, owner or admin. The
  record is not returned on the `Tenant` message.
- **Tenants created before this release have no record**, so a credential
  cannot restore one of them that nobody governs: appoint its first owner
  with `AdminAddTenantAdmin`, which a credential may do on a suspended tenant
  nobody governs, then restore it.
- **Migration 0057** adds the column with a constant default and its `CHECK`
  `NOT VALID`, so neither rewrites nor scans `tenants`; each takes `ACCESS
  EXCLUSIVE` only for a catalog change, and a 10s `lock_timeout` bounds the
  wait for it. **Run it before any replica of this release serves traffic**
  (or set `GATEWAY_POSTGRES_AUTO_MIGRATE`): until it has run, this release
  fails every tenant read and `AdminCreateTenant` on the missing column. If
  the lock times out, the migration rolls back and version 57 is recorded
  dirty: run `identity migrate force 56`, then `identity migrate` again. An
  earlier release ignores the column, so replicas of both can run during a
  roll; a tenant an earlier replica creates is unrecorded. To roll back, run
  the previous release first, then the down migration, which drops the
  column and what this release recorded.

A caller of the admin secret's other operator RPCs sees no change.

### Go API

- New: `ControlPlaneAdminService.AdminAddTenantMember(ctx, caller, projectID,
  tenantID, userID, ip, ua)`, `MembershipStore.AddMember`, which a custom
  store implements with the lock and refusals the postgres store's doc
  describes, `Tenant.CreatorOperatorKind`, `service.OperatorKindAdminSecret`
  and `service.OperatorKindTenantOperator`, `service.ErrIneligibleTenantMember`,
  `service.ErrMemberRefusedByTenant`, and `audit.EventTenantMemberAdded`.
- `app.TenantOperatorProcedures` lists `AdminAddTenantMember`.

## Next — a `tenant_operator` credential creates its project's tenants and appoints their first owner: `AdminCreateTenant` and `AdminAddTenantAdmin` (behaviour change for existing `tenant_operator` credentials and for `AdminAddTenantAdmin`; no migration; both calls now audited; the two methods take `service.OperatorCredentials` and the operator's client (Go API))

A service holding a `tenant_operator` credential could run its project's
tenants but not make one: creating a tenant and appointing its first owner
took the admin secret, which governs every project. Both calls now accept the
credential too, on its own project alone.

- **Credentials already minted gain both calls on upgrade.** The previous
  release documented the kind as accepted on six calls and nowhere else. From
  this release every live `tenant_operator` credential, wherever it is held,
  can also create claimed tenants in its project and appoint a tenant's first
  owner or admin. There is no narrower kind. Before upgrading, review which
  services hold one, and revoke with `AdminRevokeProjectCredential` any whose
  holder should not create tenants.
- **An empty secret no longer closes these two calls.** With
  `GATEWAY_ADMIN_API_SECRET` unset, `AdminCreateTenant` and
  `AdminAddTenantAdmin` used to return `UNIMPLEMENTED` whatever was presented;
  now, like the other tenant operations, they accept every live
  `tenant_operator` credential. To cut the credentials off, revoke them, which
  takes the secret: set it again first if it was emptied.
- **Present it** in `X-Tenant-Operator-Key` on
  `AdminCreateTenant(project_id, name, primary_domain)` and
  `AdminAddTenantAdmin(project_id, tenant_id, user_id, role)`, as on the other
  tenant operations. Each must name the credential's own `project_id`: another
  project is `PERMISSION_DENIED` and recorded as `tenant_operator_refused` with
  the reason `other_project`, and a revoked credential is refused from the next
  call.
- **A credential appoints only a tenant's first governor.** Its
  `AdminAddTenantAdmin` is held to `AdminRecoverTenantOwnership`'s rules: the
  tenant must be claimed or suspended, the account an active, signed-up person
  with a verified email, and no owner or admin who is a person may still be
  able to sign in with an active membership; otherwise `FAILED_PRECONDITION`,
  and nothing is written. So it can stand up a tenant it created, or one nobody
  governs any more, but never override or lower people who can act. A retry
  of a grant that landed returns the membership unchanged and records nothing.
  Further admins come from the tenant's own owner, by invitation. The admin
  secret's `AdminAddTenantAdmin` keeps setting any role on any tenant.
- **`AdminAddTenantAdmin` names the project's own tenant and account,
  whoever calls it (behaviour change for the secret).** A `tenant_id` or
  `user_id` the project does not hold is now `NOT_FOUND`, and nothing is
  written. Before, the secret's call wrote a membership naming another
  project's tenant or account, which no one could use, or failed with
  `INTERNAL` for an id that exists nowhere. If you provision a tenant's first
  admin with the secret, sign the account up in that tenant's project.
- **A tenant the credential creates is trusted as one the secret creates.** It
  is claimed at once, its name appears in the tenant's invitation emails, and
  its primary domain is taken as given, unverified: when the tenant's status
  changes, the agent grants and machines of the project's accounts on that
  domain are revoked, as for any tenant. `AdminCreateTenant` is not idempotent:
  each call makes a new tenant, so keep the returned `tenant_id` before you
  retry. The only bound on how many tenants a credential creates is the
  per-IP budget below.
- **Both calls are audited, whichever credential makes them.**
  `AdminCreateTenant` records `tenant_created` with the project and tenant ids
  and the `primary_domain`, and `AdminAddTenantAdmin` a new event,
  `tenant_admin_added`, with the account as the target and the `role`, plus the
  `previous_role` and `previous_status` of a membership the account already
  held, so a grant that lowers an owner shows as one. Each carries the
  operator's IP address and user agent and names the credential as the actor
  (`credential:<credential id>`), or no actor for the admin secret. Before,
  neither call was audited. A `tenant_created` record used to mean a person
  creating a tenant they own; an operator's names no target, so its target
  repeats its actor. The `tenant_member_restored` of a suspension a grant
  lifts now carries the operator's actor, IP address and user agent.
- **Rate limit:** calls that present the header spend the per-IP budget the
  other tenant operations share (`GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP`), on
  HTTP and an embedding host's native gRPC registration alike. Calls made with
  the secret alone are not counted.

Rolling back is running the previous release again: it refuses the credential
on these two calls, accepts a secret's grant that names another project's
tenant or account, and records neither call; the tenants and memberships the
credential made are ordinary rows and stay.

### Go API

- `ControlPlaneAdminService.AdminCreateTenant(ctx, caller, projectID, name,
  primaryDomain, ip, ua)` and `AdminAddTenantAdmin(ctx, caller, projectID,
  tenantID, userID, role, ip, ua)` take a `service.OperatorCredentials` in
  place of the secret string, and the operator's client IP and user agent.
- `app.TenantOperatorProcedures` lists `AdminCreateTenant` and
  `AdminAddTenantAdmin`.
- New: `audit.EventTenantAdminAdded`.

## Next — a revoked machine registers again under its installation id (behaviour change; no migration; `AgentMachine.RenewedAfterRevokedAtMs`, `AgentMachine.RetiredPublicKeys`, `AgentAuthorization.RetiredMachinePublicKeys` (Go API))

A machine registration that governance revoked — a change of the project's
configuration or status, of a tenant's status or domains, of the owner's
account, of the OAuth client, or a guardian edge removed — could not come
back: `RegisterAgentMachine` for the same installation id answered
`already_exists` unless the request repeated the revoked registration exactly,
and that replay returned the revoked record. Every installation a routine
configuration change touched had to be set up again as a new machine.

Now the same owner registers the installation again with a new key, on a sign-in
recent enough for `RegisterAgentMachine` as before: the registration is
replaced in place (next revision, no revocation, the challenges issued to the
old key dropped), and the record remembers the revocation it recovered from
(`RenewedAfterRevokedAtMs`) and every engine key it has retired
(`RetiredPublicKeys`). Nothing else changes hands: another owner, a registration
that is still active, or any key the installation has ever held (whatever else
the request changes, and however many renewals ago the key was retired) is refused
with `already_exists`; so is an exact replay of an earlier registration, since it
presents a retired key. An exact replay of the current revoked registration
still returns the revoked record. An owner's own `RevokeAgentMachine` is
renewable the same way, since the renewal is the owner's fresh, recent sign-in.
The renewed registration's agent selection is the one the request presents; a
selection the owner narrowed after the old registration does not carry over, so
present the selection you mean.

The delegations that same revocation ended come back only when each is ensured
again for the renewed registration (`EnsureAgentMachineDelegation`): a
delegation whose `revoked_at_ms` equals the revocation the machine recovered
from is renewed in place (same id, next revision) under an agent key it has
never held; the key it held, and every key it retired before
(`RetiredMachinePublicKeys`), is refused with `permission_denied`, so each agent
generates a fresh key after its machine registers again. One ended at any other
time, such as by the owner excluding the agent, stays ended, and the renewed
registration's own agent selection decides who may connect at all. A delegation
not ensured again before the machine is revoked and renewed once more follows to
the latest revocation, so it is never stranded behind an earlier renewal.

Outside verifiers see `agent_machine_registered` audited for the renewal with
`renewed_after_revoked_at_ms` and `revision` in its details, which a first
registration lacks. Rolling back is running the previous release again: a
renewed registration keeps working (the row is an ordinary active machine); a
machine revoked after the rollback waits for this release to come back.

## Next — a project's own reset and verification link base: `branding.email_link_base_url` (additive; no migration; a stored value is now validated; a native sign-in's mail is now the project's)

The link base changes nothing unless you set it; a native sign-in's
verification email now uses the project's existing branding (below). A
project's `branding` block, and a product's `branding` block under
`products`, can name the base URL of the
pages that redeem its password-reset and email-verification links, as
`GATEWAY_EMAIL_LINK_BASE_URL` does for the whole server. For that project's
emails, or a request that names that product, it wins over the variable:
the precedence is product, then project, then `GATEWAY_EMAIL_LINK_BASE_URL`,
then `/auth/…` on the project's primary auth domain (or
`GATEWAY_APP_BASE_URL`). A server whose projects each serve those pages on
their own domain could not say so before: the one variable sent every
project's links to the same place. Set the project's base, not only its
products', when its pages are not at the variable's: an email that names no
product, such as the verification email a sign-in refused under
`GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL` sends, uses the project's.

The value takes the variable's rules: an absolute `https` URL (`http` only for
a loopback host, for local development) with no userinfo, query or fragment,
and nothing a URL must percent-encode left bare. `UpsertProjectConfig`
refuses any other value with `invalid_argument`.

**Before the roll, check that no stored project config already holds the
key**, in `branding` or in a product's `branding`. An earlier release ignored
it as unknown; this one refuses to resolve a project whose value does not
pass, until the config is fixed: a request resolved to that project by Host
or key fails with `unavailable` and logs `project_resolve_by_host_failed` or
`project_resolve_by_key_failed`, naming the project and the field; a native
sign-in for a product mapped to it fails with `internal`; and with
`GATEWAY_SCIM_ENABLED`, a project named by `GATEWAY_SCIM_PROJECT_ID` stops
the server from starting. On Postgres:

```sql
SELECT id FROM projects
WHERE config_json -> 'branding' ? 'email_link_base_url'
   OR EXISTS (
     SELECT 1 FROM jsonb_each(CASE WHEN jsonb_typeof(config_json -> 'products') = 'object'
                                   THEN config_json -> 'products' ELSE '{}'::jsonb END) AS p(slug, v)
     WHERE v -> 'branding' ? 'email_link_base_url');
```

Confirm each value it finds passes the rules above, or remove it. **Set the
key only once every replica runs this release**: an older replica ignores it,
so it keeps sending that project's links to the variable or the primary auth
domain, and its `UpsertProjectConfig` stores a value this release would
refuse to resolve.

The page at the base redeems the token through `ConfirmPasswordReset` or
`VerifyEmail` against the project that sent it, so it must call Identity on a
host that resolves to that project, and its origin must be admitted for that
project, by the project's `cors.allowed_origins` or by
`GATEWAY_ALLOWED_ORIGINS`.

A native sign-in (`NativeOAuthLogin`) resolves its project from the product
rather than the Host, and its scope now carries the project's `branding`
block: the verification email it sends for an unverified address comes from
the project's sender, with the project's name and link base, where it used to
fall back to the server-wide defaults. With no link base set, its link still
falls back to `GATEWAY_APP_BASE_URL` rather than the primary auth domain,
which the native scope does not carry, so set the project's base.
`service.AdminProject` gains `Branding` (Go API); a `NativeOAuthProjectStore`
outside this tree must fill it from the project's config to keep that mail
branded.

Rolling back is running the previous release again. It ignores the key, so
the project's new links go back to `GATEWAY_EMAIL_LINK_BASE_URL` or the
primary auth domain, and a native sign-in's verification email goes back to
the server-wide defaults; a link already sent keeps working wherever its page
is still served, since the token does not name the host.

## Next — a refreshed access token carries the sign-in's `auth_time` (migration 0056; behaviour change; `RefreshTokenRecord.AuthTimeMs` (Go API))

A token minted by `RefreshToken` used to carry no `auth_time`: the refresh is
not a sign-in, so the claim was left out, and a reader that needs a recent
sign-in (a step-up check comparing `auth_time` with now) refused every
refreshed token, however recently the person had signed in. Now the refresh
record remembers when the person authenticated the session, set by the sign-in
and copied unchanged across rotations, and a refreshed token's `auth_time` is
that moment. It still ages as it should: a sign-in from an hour ago is an hour
old on every token refreshed from it.

Two built-in checks change outcome. `MergeAccounts` needs a sign-in within
`GATEWAY_ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS` (default 300), and agent OAuth
consent and agent-machine selection need one within 5 minutes: both used to
refuse every refreshed token and now pass one whose sign-in is inside the
window, as OpenID Connect's `auth_time` intends. That is a widening: inside the
window, holding the refresh token is enough to mint a token that passes the
step-up check, where before only the sign-in's own first access token did.
Lowering `GATEWAY_ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS` is the one way to
narrow the merge window; the agent window is fixed. A verifier outside this
repository that took the presence of `auth_time` as proof of a recent sign-in
must now compare it with now, as the built-in checks do. Accepting an
invitation proves the mailbox it went to, so it is a sign-in and its session
carries `auth_time`, as before.

A required date-of-birth step reached from a refresh now continues the
session's sign-in as one reached from a sign-in always did: its tokens carry
the sign-in's `auth_time`, its absolute timeout keeps measuring from that
sign-in instead of restarting at the completion, and a canonical-email rewrite
it causes is audited as a sign-in's, as the step's own `login_success` audit
already said.

Nothing changes for a session no sign-in opened. A QR hand-off or an anonymous
session records 0 and its tokens keep carrying no `auth_time`.

**Migration 0056** adds `refresh_tokens.auth_time_ms` (`BIGINT NOT NULL
DEFAULT 0`; the SQLite driver's 0027 does the same). A row from before the
migration has 0, so a session that was open when you upgraded keeps
producing tokens without `auth_time` until the person signs in again; a reader
that needs a recent sign-in asks for one, as it did before. Rolling back is
running the previous release again: the behaviour lives in the binary, and
the column can stay. Down drops the column.

`RefreshTokenRecord` gains `AuthTimeMs int64` (epoch ms). A repository
implementation outside this tree must persist it and return it unchanged; the
conformance suite's round-trip checks that it does.

## Next — passkey relying parties per host: `GATEWAY_PASSKEY_RELYING_PARTIES`

Nothing changes unless you set it. Set, it chooses the relying party by the
host a request arrived on (ADR-0020), and the server refuses to start if an
entry's `rp_id` is not a registrable suffix of its host and of each of its
origins.

**Once it is set, a host with no entry and no complete project `passkey` block
is refused** with `FAILED_PRECONDITION`, rather than getting the global
`GATEWAY_PASSKEY_RP_ID`. List every host that runs a ceremony, including the one
your existing passkeys were made on, with the same `rp_id` and origin they have
today, so those keep working. A credential cannot move to a new relying party:
users moved to one register a new passkey there.

The key is the `Host` header as received, not `X-Forwarded-Host`, so a proxy must
preserve the public host. A refused host logs
`passkeys_unavailable`, and boot logs the configured hosts. A complete
project block names `rp_id` and `origin`. An Apple native app needs
`https://<rp_id>` among the origins; an Android native app's origin form is not
accepted yet. Passkey ceremonies through native gRPC (`RegisterGRPC`) are refused
once the variable is set. A browser origin that calls Identity directly must also
be in the CORS allowlist.

Credentials do not record their relying party, so if one project serves several, a
user with a passkey from one can be offered an allow list on another that no
authenticator can satisfy, and `ListPasskeys` shows both. ADR-0020 says more.

## Next — teammate keys need a hire grant and take a revoke deadline: `HireGrantService.CreateHireGrant`, `grant_id` and `placement_id` on `RegisterTeammateKey`, `deadline` on `RevokeTeammateKey`, P-256 only, `GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP` (migration 0055; behaviour change behind `GATEWAY_TEAMMATE_KEYS_ENABLED`; `TeammateKeyRepository`, `TeammateKeyService.RevokeTeammateKey` and `jwt.TeammateAccessClaims` change shape (Go API))

A teammate key is now registered with a single-use grant a signed-in person
made, and that person owns every token the key is exchanged for. A
revocation can carry a drain deadline that Identity enforces on its own.

**Migration 0055 revokes every existing teammate key at once, whatever
`GATEWAY_TEAMMATE_KEYS_ENABLED` is set to**: a key registered without a grant
has no owner. A workstation using one is refused at its next challenge, with
no drain. To recover, upgrade the managing service so it sends `grant_id`
and `placement_id`, have each teammate's owner (or a project admin) sign in
and call `CreateHireGrant`, and have each workstation make a new P-256 key
pair, which the managing service registers under a new claim with that
grant. The old public key cannot be registered again: a public key stays
unique in a project for the year a revoked key is kept. Roll
out in that order: this release, then the managing service, then the
services that verify teammate tokens with `pkg/jwt` (see `act.sub` below).

- **`HireGrantService.CreateHireGrant(teammate_id, placement_id, company_id)`**
  is new, served over Connect and HTTP while `GATEWAY_TEAMMATE_KEYS_ENABLED` is
  on, and called with the hiring person's access token. The caller must be an
  active person who owns the teammate, or a project admin, as for every other
  action on an agent; anyone else, and a `teammate_id` that is not an active
  agent account, gets the same `PERMISSION_DENIED`, audited as
  `hire_grant_refused` with its `step`. The grant expires after 24 hours
  unused and is audited as `hire_grant_created`.
  It shares the `GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP` budget, counted on its
  own. Like `TeammateKeyService`, an embedding host's native gRPC registration
  does not carry it.
- **`RegisterTeammateKey` requires `grant_id` (7) and `placement_id` (8)
  (behaviour change).** The grant must name the request's teammate, placement
  and company, be unexpired and be unused, or used by this claim; otherwise the
  call is `PERMISSION_DENIED`, counted as `result="grant_refused"` and audited
  as `hire_grant_refused`. A caller built for the previous release sends
  neither field and is refused with `INVALID_ARGUMENT` (`result="invalid"`),
  because `placement_id` is checked first: upgrade the managing service with
  this release. A retry of a registered claim with its grant succeeds after the
  grant expired. A claim still has one key for life, and registering it again
  under another grant is `FAILED_PRECONDITION`.
- **Teammate keys are ECDSA P-256 only (behaviour change).**
  `KEY_ALGORITHM_ED25519` is deprecated and refused with `INVALID_ARGUMENT`.
- **`RevokeTeammateKey.deadline` (3)** is when the key stops working, at most
  an hour away; unset or past means now, as before. From the deadline every
  challenge and exchange is refused with no further call, and a token issued
  after the call expires at the deadline at the latest (`expires_in` says
  so); a token issued before the call keeps its own expiry, at most 300
  seconds later. A later call can bring the
  time forward, never move it back. `RevokeTeammateKeyResponse.revoked_at` (1)
  is when the key stops working, unset for an unknown claim.
  `identity_teammate_keys_revoked_total` gains a `schedule` label
  (`immediate` or `deadline`).
- **The teammate token carries `act.sub`**, the person who granted the hire,
  and every exchange applies the grant rule again: it is refused once that
  person is no longer active, or neither owns the teammate (after a transfer)
  nor is a project admin (after a demotion).
  `jwt.TeammateAccessClaims.Actor` is required, so `VerifyTeammateAccessToken`
  refuses a token an older release issued: upgrade the server before the
  services that verify with `pkg/jwt` (old tokens last at most 300 seconds).
- **`CreateAgentMachineChallenge` has its own per-address budget,**
  `GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP` (default 60 per
  `GATEWAY_RATE_LIMIT_WINDOW_SECONDS`; zero selects the default and a
  negative value fails boot), whenever agent OAuth or teammate keys are on,
  beside the 16 pending challenges per key. It no longer draws on
  `GATEWAY_AGENT_OAUTH_PROTOCOL_PER_IP`, which keeps budgeting the exchange
  and the other machine calls. If you lowered that budget to throttle
  challenges, set `GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP` to match.
- **Migration 0055** adds `hire_grants` and gives `teammate_keys` a
  `grant_id` and `owner_user_id`, and revokes every unrevoked key (reason
  `removed`), as above. A server of the previous release still running once
  0055 is applied fails `RegisterTeammateKey` with an internal error, because
  its keys carry no grant: finish the server rollout before the managing
  service registers keys. It lifts `FORCE ROW LEVEL SECURITY` on
  `teammate_keys` for its own transaction to see every project's rows, so it
  must run as the table's owner, as every migration does. Rolling it back
  drops the grants and the two columns; the keys it revoked stay revoked, and
  a deadline still ahead reads as already revoked to the older release.
- Go API: `service.TeammateKeyRepository` gains `CreateHireGrant` and
  `DeleteHireGrantsExpiredBefore`, and `RegisterTeammateKey` and
  `RevokeTeammateKey` change signature; `TeammateKeyService.RevokeTeammateKey`
  takes the deadline and returns when the key stops working;
  `service.TeammateKeyEd25519` is removed.

## Next — a project can give one auth host its own OAuth client (additive RPCs and field; no migration; `oauth.hosts` is now validated; `HostedUIOptions` and `AdminListProjectOAuthProviders` change shape (Go API))

A provider's consent screen names the application its client is registered
as, so a project served on several auth hosts showed the same name on all of
them. A project can now name a different client for one callback host
(ADR-0019), for each provider its precedence already selects: its own, the
default project's env provider, or a hub provider borrowed under
`GATEWAY_OAUTH_HUB_SHARING`. Only the client changes; every other setting comes
from that provider. See the `oauth.md` section "A client per auth host".

- **Stored in `config_json.oauth.hosts`**, keyed by lower-case host, then by
  provider: `client_id`, and `client_secret_enc` for every provider but Apple,
  whose override is a Services ID signed with the base's team, key id and
  private key. Only the built-in provider keys are read, so an env OIDC
  provider registered under a key of its own takes no override.
- **Keyed by the callback host**: the host the hosted page and
  `/oauth/start` are served on, or the host of the headless flow's
  `redirect_uri`. The callback completes with the client its start used.
- **Never enables a provider**, and a broken override (a secret that will not
  decrypt, or an env base that cannot be rebuilt) makes the provider
  unavailable on that host. It never falls back to the base client.
- **The hosted page** starts a provider with an override for its own host on
  that host, with no `project_key`.
- **Admin API (additive):** `AdminSetProjectOAuthHostClient` writes an override
  from a `ProjectOAuthHostClient` (`provider`, `callback_host`, `client_id`,
  `client_secret`; an empty secret keeps the stored one, and Apple takes none),
  and `AdminDeleteProjectOAuthHostClient` removes one. A write's
  `callback_host` must be an LDH hostname: two or more labels of a-z, 0-9 and
  `-`, none starting or ending with `-`, at most 63 characters each and 253 in
  all, an IDN in its punycode form. A whole-config write
  (`UpsertProjectConfig`) holds each `oauth.hosts` key it adds, under any
  letter case of `oauth` and `hosts`, to the same rule in the lower-case form
  the override RPC stores, and writes a key already stored back as it is, even
  when the rest of the stored config no longer parses. Neither override RPC
  touches the base provider. A server that predates the override RPCs refuses
  them and changes nothing: over HTTP it answers `UNAUTHENTICATED`, because it
  does not know them as admin-secret calls, so during a rolling upgrade that
  code means the call reached an old replica, not that the admin secret is
  wrong. Through an embedder's native gRPC server an older build answers
  `UNIMPLEMENTED`. `AdminListProjectOAuthProvidersResponse.host_clients` (2)
  returns the overrides, redacted. Setting or deleting a base provider leaves
  its overrides in place. Writing or removing an override is audited as
  `project_oauth_provider_set` or `project_oauth_provider_removed` with a
  `callback_host` detail.
- **`oauth.hosts` is validated** when a project's config loads: a host key
  must be a lower-case DNS name with no scheme, port, path or trailing dot,
  and each built-in provider's override must be complete. An older version
  ignored the key, so a project that already stores an `oauth.hosts` value for
  some other purpose fails to load after the upgrade until it is removed.
- **`UpsertProjectConfig` refuses data after the config object**
  (`{…} {}`, say) with `INVALID_ARGUMENT`. The Postgres store already refused
  such a blob, as an internal error, so no stored config is affected.
- **Rollout:** register each override's client with the callback URL of the
  flows that use it (`https://<host>/oauth/callback/<provider>` for the hosted
  flow, the app's own `redirect_uri` for the headless flow), and configure an
  override only once every replica runs this version. An older replica ignores
  `oauth.hosts`, so a flow it completes would exchange the code with the base
  client and fail.
- **Rollback:** delete the overrides before rolling back below this version.
  An older version signs in on their hosts with the base client, which is not
  registered there.

Nothing changes for a project without overrides.

### Go API

- `AuthService.HostedUIOptions` takes the page's origin:
  `HostedUIOptions(ctx, pageOrigin string)`.
- `ControlPlaneAdminService.AdminListProjectOAuthProviders` returns the host
  overrides as a second slice:
  `(providers []*ProjectOAuthProviderView, hostClients []*ProjectOAuthHostClientView, err error)`.
- New: `ControlPlaneAdminService.AdminSetProjectOAuthHostClient` and
  `AdminDeleteProjectOAuthHostClient`, with `ProjectOAuthHostClientInput` and
  `ProjectOAuthHostClientView`; `ProjectOAuthConfig.Hosts`, a
  `ProjectOAuthHosts` (callback host to that host's `ProjectOAuthHostClients`,
  each provider key to its `ProjectOAuthHostClient`; only the built-in keys
  are decoded); and `AuthService.WithEnvOAuthProviders`, which
  takes a `service.EnvOAuthProviderBuilder`. An embedder that supplies its own
  `OAuthRegistry` gets no builder, so an override whose base is an env
  provider is unavailable there.

## Next — a `tenant_operator` credential runs one project's tenants without the admin secret (migration 0054; additive credential kind and header; `ControlPlaneAdminService`'s tenant operations take `service.OperatorCredentials` and `ControlPlaneProjectStore` reads a credential by its public id (Go API))

The admin secret (`GATEWAY_ADMIN_API_SECRET`) governs every project, so a
service that only runs one project's tenants, such as a support console, had
to hold it. It can now hold a `tenant_operator` credential of that project
instead.

- **Mint one** with the secret:
  `AdminCreateProjectCredential(project_id, kind = "tenant_operator")`
  returns a `raw_key` (`<public id>.<secret>`, the public id beginning
  `ok_`), shown once. Revoke it with `AdminRevokeProjectCredential`.
- **Present it** in `X-Tenant-Operator-Key`, in place of `X-Admin-Secret`, on
  six calls: `AdminGetTenant`, `AdminListTenants`, `AdminSuspendTenant`,
  `AdminRestoreTenant`, `AdminRecoverTenantOwnership` and `GetLoginPolicy`.
  Each must name the credential's own `project_id`. No other call accepts it:
  creating projects, tenants and credentials, adding a tenant's admin, and
  writing or deleting a login policy still take the secret.
- **It is checked on every call**, read uncached, so a revocation or a
  suspended project refuses it from the next call. It works whether or not
  `GATEWAY_ADMIN_API_SECRET` is still set. A call that presents both headers
  is checked against the secret alone, as before.
- **An empty secret no longer closes these six calls.** Unsetting
  `GATEWAY_ADMIN_API_SECRET` still disables every other admin call, but the
  six keep accepting every live `tenant_operator` credential. To cut the
  credentials off, revoke them with `AdminRevokeProjectCredential`, which
  takes the secret: set it again first if it was emptied.
- **Every refusal is `PERMISSION_DENIED`** and does not say why. A refusal of
  a `tenant_operator` credential of an active project (a wrong secret, a
  revoked credential, or a call naming another project) records
  `tenant_operator_refused` under the credential's own project, with the
  `reason`. An unknown public id, another kind's credential and a suspended
  project's record nothing.
- **Attribution:** `tenant_suspended`, `tenant_restored`,
  `tenant_ownership_recovered`, and the `tenant_member_restored` of a
  suspension a recovery lifts, name the credential as their actor,
  `credential:<credential id>`. With the admin secret they name no actor, as
  before.
- **Rate limit:** the calls that present the header share one per-IP budget,
  `GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP` (default 120) per
  `GATEWAY_RATE_LIMIT_WINDOW_SECONDS`, across the six calls and across HTTP and
  an embedding host's native gRPC registration. It is counted separately
  from the budgets of `LookupUsers` and `TeammateKeyService`, but the setting
  is shared: raising it raises those two budgets as well. It is per client
  IP, not per credential. Calls made with the secret alone are not counted.
- **Migration 0054** widens `project_credentials_kind_check` with
  `tenant_operator`. It holds `ACCESS EXCLUSIVE` on `project_credentials`
  while it validates the new check, bounded by a 10s `lock_timeout`. Run it
  (or set `GATEWAY_POSTGRES_AUTO_MIGRATE`) before minting one. Rolling it back
  deletes every `tenant_operator` credential, so a service that held one needs
  the secret again.

Nothing changes for a caller that keeps using the secret.

### Go API

- `ControlPlaneAdminService.AdminGetTenant`, `AdminListTenants`,
  `AdminSuspendTenant`, `AdminRestoreTenant`, `AdminRecoverTenantOwnership`
  and `GetLoginPolicy` take a `service.OperatorCredentials{AdminSecret,
  TenantOperatorKey}` in place of the secret string.
- `ControlPlaneProjectStore` embeds `DirectoryCredentialStore`, so a custom one
  implements `CredentialByPublicIDInActiveProject`, read uncached.
- New: `service.CredentialKindTenantOperator`,
  `middleware.TenantOperatorKeyHeader`, `app.TenantOperatorProcedures`,
  `audit.EventTenantOperatorRefused`, and `middleware.PathLimit.Header` with
  `PathLimit.Counts`, which confine a limit to the requests that carry a
  header.

## Next — an owner or admin can suspend and restore a member (migration 0053; additive RPCs; behaviour change for suspended members; `MembershipStore.SuspendMembership`, `RestoreMembership` (Go API))

Two RPCs are new, each for an active owner or admin of a tenant that is not
suspended:

- `SuspendTenantMember(tenant_id, user_id)` sets an active member's
  membership to the new status `suspended`, keeping its role and source.
  Suspending a suspended member returns it unchanged. Naming yourself is
  `INVALID_ARGUMENT`, the tenant's last active owner is
  `FAILED_PRECONDITION`, and anyone not an active or suspended member is
  `NOT_FOUND`.
- `RestoreTenantMember(tenant_id, user_id)` makes a suspended member
  active again, with the role and source they had. A membership through the
  email's domain whose email is not on a domain the tenant has verified when
  it is restored becomes `inactive` instead, and the response shows it.
  Restoring an active member returns it unchanged. When the restore is
  written, the caller must still hold an active owner or admin membership,
  so one suspended or removed while the call is in flight is
  `PERMISSION_DENIED` and lifts nothing. Naming yourself is
  `INVALID_ARGUMENT`.

Each change is audited, as `tenant_member_suspended` or
`tenant_member_restored`: the caller as actor, the member as target, the
request's IP and user agent, and `project_id`, `tenant_id` and the
membership's `role`, `source` and resulting `status` in the details. A call
that changes nothing records nothing. Both are served on the postgres
control-plane driver only; the memory and SQLite drivers return
`UNIMPLEMENTED`. `tenant_member_removed` gains a `status` detail too: the
status the membership had, so the removal of a suspended member shows as
one.

While a member is suspended:

- `ListTenantMembers` lists them with status `suspended`, a value
  `TenantMembership.status` did not take before. A client that switches on
  the status should handle it.
- `RefreshToken` refuses to select the tenant for them (`PERMISSION_DENIED`
  with the `NOT_A_MEMBER` detail, token unspent), and `ListMyTenants` and
  `ListJoinableTenants` leave it out.
- They cannot administer the tenant or have ownership transferred to them.
- `AcceptTenantInvitation` for the tenant and `JoinTenantByDomain` are
  `PERMISSION_DENIED`, with the message "your membership of this tenant is
  suspended; an owner or admin must restore it". The invitation stays
  pending.
- Their email leaving the tenant's verified domains does not end a
  suspended domain membership.

An operator's `AdminAddTenantAdmin` or `AdminRecoverTenantOwnership` lifts a
suspension, as a restore does, and records the lift as
`tenant_member_restored` with no actor (a recovery adds its `reason`). An
owner or admin whose membership is suspended does not count as one who can
govern, so it does not stop a recovery. A suspension takes effect at the
member's next refresh. It ends no session and revokes no agent grant or
machine, so an access token that already names the tenant works until it
expires.

Removing the last active owner was already refused; suspending one is
refused too, and the error text changed with that. `RemoveTenantMember` on
the last owner is still `FAILED_PRECONDITION`, but its message is now "a
tenant must keep an active owner: cannot remove the last owner of a
tenant". Match on the code, not the text.

### Migration 0053

0053 widens `tenant_memberships_status_check` to admit `suspended`. The
check is re-added `NOT VALID`: every existing row satisfies the wider check,
so no scan runs, and every later write is checked. `VALIDATE CONSTRAINT` may
be run later, but nothing needs it. 0053 also replaces 0047's
`end_domain_memberships_off_domain()` so that it skips suspended rows.

The `ALTER`s take an `ACCESS EXCLUSIVE` lock on `tenant_memberships` until
the migration commits. Membership reads and writes wait for it, sign-in's
tenant reads included, but the rest of the migration is catalog changes
only. Waiting for the lock is bounded by a 10-second `lock_timeout`. On a
timeout the migration rolls back and version 53 is recorded dirty: run
`identity migrate force 52`, then `identity migrate` again.

Run `identity migrate` before the deploy. Until 0053 has run, a suspension
fails on the check and nothing else changes. Replicas of the previous
release keep working against the new schema, and their active-membership
reads leave suspended members out. They do not refuse a suspended member,
though: an invitation accepted or a join made through one of them
reactivates the membership. Keep the rolling deploy short, suspend no one
until every replica runs this release, and do not roll the image back while
suspensions stand. Whether any do:

```sql
SELECT count(*) FROM tenant_memberships WHERE status = 'suspended';
```

The down migration refuses to run while that count is not zero, because
the schema before 0053 cannot hold a suspension and would let each person
back on their own. Each suspension is decided first. The tenant's owners
and admins can do it: `RestoreTenantMember`, or `RemoveTenantMember`, whose
removal record keeps a domain member from joining again. An invitation the
person already holds stays pending through a removal, as it did through the
suspension, and after the removal they can accept it. An operator who
cannot wait for them removes every suspended member in SQL instead, and
revokes each one's pending invitations to the tenant, so each stays out
until someone invites them again.

Both blocks below need a role with `BYPASSRLS`, or a superuser
(`docs/postgres-rls.md`). `users` is under row-level security, and without
`row_security = off` any other role would remove the members and revoke
none of their invitations; with it, such a role fails and changes nothing.
Each block is one transaction that turns it off with `SET LOCAL`, which
ends with the transaction, so a pooler in transaction mode, such as
PgBouncer, keeps the setting and the statements it guards on one
connection and hands no other client a connection that still has it. Run
them, then the down migration, with this release's replicas stopped, so
that no suspension, invitation or join lands in between.

An invitation admits whoever holds its canonical mailbox. SQL computes that
form only for an all-ASCII address, as 0034 did, so first list the
suspended members whose email is not all ASCII, and the pending invitations
to an address that is not all ASCII in the tenants they are suspended from:

```sql
BEGIN;
SET LOCAL row_security = off;
SELECT m.project_id, m.tenant_id, m.user_id, u.email
  FROM tenant_memberships m
  JOIN users u ON u.project_id = m.project_id AND u.id = m.user_id
 WHERE m.status = 'suspended' AND u.email <> '' AND u.email !~ '^[!-~]+$';
SELECT i.project_id, i.tenant_id, i.id, i.email
  FROM tenant_invitations i
 WHERE i.status = 'pending' AND i.email !~ '^[!-~]+$'
   AND (i.project_id, i.tenant_id) IN
       (SELECT project_id, tenant_id FROM tenant_memberships WHERE status = 'suspended');
COMMIT;
```

Revoke by hand each pending invitation that would admit a suspended member
back to the tenant they are suspended from and that the statement below
cannot match:

- each invitation in the second list whose address is the mailbox of a
  member suspended from its tenant;
- for each member in the first list, that tenant's pending invitations to
  their mailbox, which `SELECT id, email FROM tenant_invitations WHERE
  project_id = '…' AND tenant_id = '…' AND status = 'pending'` lists.

Two addresses are one mailbox when they are equal once each is trimmed and
lower-cased, its local part cut at its first `+`, one trailing dot dropped
from its domain, an internationalized domain written in its `xn--` form,
`googlemail.com` read as `gmail.com` and, at `gmail.com`, the dots removed
from its local part. Revoke an invitation with `UPDATE tenant_invitations
SET status = 'revoked' WHERE project_id = '…' AND id = '…'`. A suspended
member with no email has no mailbox, and no invitation admits them.

Then remove every suspended member, recording each removal, and revoke each
one's pending invitations to the tenant. The statement lists each member it
removed, and each invitation it revoked, with its id; keep that output,
since nothing else records which invitations it revoked. It expects tables
the planner has statistics for, as autovacuum keeps them; on a database
never analyzed, run `ANALYZE tenant_memberships, tenant_invitations, users;`
first:

```sql
BEGIN;
SET LOCAL row_security = off;
WITH removed AS (
  DELETE FROM tenant_memberships WHERE status = 'suspended'
  RETURNING project_id, tenant_id, user_id
), addresses AS (
  SELECT r.project_id, r.tenant_id, NULL::text AS invitation_id, u.email
    FROM removed r
    JOIN users u ON u.project_id = r.project_id AND u.id = r.user_id
  UNION ALL
  SELECT i.project_id, i.tenant_id, i.id, i.email
    FROM tenant_invitations i
   WHERE i.status = 'pending'
     AND (i.project_id, i.tenant_id) IN (SELECT project_id, tenant_id FROM removed)
), parts AS (
  SELECT project_id, tenant_id, invitation_id,
         substring(lower(email COLLATE "C") FROM '^(.*)@') AS local_part,
         regexp_replace(substring(lower(email COLLATE "C") FROM '@([^@]*)$'), '\.$', '') AS domain
    FROM addresses
), mailboxes AS (
  SELECT project_id, tenant_id, invitation_id,
         CASE WHEN domain IN ('gmail.com', 'googlemail.com')
              THEN replace(split_part(local_part, '+', 1), '.', '') || '@gmail.com'
              ELSE split_part(local_part, '+', 1) || '@' || domain
         END AS mailbox
    FROM parts
), revoked AS (
  UPDATE tenant_invitations i SET status = 'revoked'
    FROM mailboxes invitation
    JOIN mailboxes member
      ON member.invitation_id IS NULL
     AND member.project_id = invitation.project_id
     AND member.tenant_id = invitation.tenant_id
     AND member.mailbox = invitation.mailbox
   WHERE i.project_id = invitation.project_id AND i.id = invitation.invitation_id
  RETURNING i.project_id, i.tenant_id, i.id, i.email
), recorded AS (
  INSERT INTO tenant_member_removals (project_id, tenant_id, user_id, removed_at_ms)
  SELECT project_id, tenant_id, user_id,
         (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT
    FROM removed
  ON CONFLICT (project_id, tenant_id, user_id)
    DO UPDATE SET removed_at_ms = EXCLUDED.removed_at_ms
  RETURNING project_id, tenant_id, user_id
)
SELECT 'removed' AS change, project_id, tenant_id, user_id AS id, NULL::text AS email
  FROM recorded
UNION ALL
SELECT 'revoked', project_id, tenant_id, id, email
  FROM revoked
ORDER BY change, project_id, tenant_id, id;
COMMIT;
```

The mailbox is the service's canonical form of an all-ASCII address:
lower-cased, one trailing dot dropped from the domain, `googlemail.com`
read as `gmail.com`, the local part cut at its first `+` and, at
`gmail.com`, its dots removed. The statement computes it for each pending
invitation whose address is all ASCII too, as accepting one does: an
invitation is stored canonicalized once, so one typed with two trailing
dots keeps one, and `a.b@googlemail.com.` still admits `ab@gmail.com`. The
others are the second list, decided by hand above. Nothing records the
statement in the audit trail. A tenant whose only remaining owner was
suspended has no owner afterwards: an admin who can still act invites one,
and otherwise an operator appoints one with `AdminRecoverTenantOwnership`.

A refused down migration rolls back and records version 52 dirty: run this
release's `identity migrate force 53`, decide the suspensions, then migrate
down again. Once none stands, it takes an `ACCESS EXCLUSIVE` lock on
`tenant_memberships` first and counts the suspended rows, reading the whole
table, so membership reads, sign-in's tenant reads included, wait while it
runs. It then re-adds the narrower check `NOT VALID` (its own count has
just read every row), and restores 0047's trigger body.

### Go API

- `MembershipStore` gains `SuspendMembership(ctx, projectID, tenantID,
  userID) (*TenantMembership, bool, error)` and `RestoreMembership(ctx,
  projectID, tenantID, userID string, by service.Restorer)
  (*TenantMembership, bool, error)`. Each returns the membership as it now
  stands and whether the call changed it. A suspension refuses the last
  active owner with `ErrLastOwner`, taking the same locks as a removal. A
  restore by `service.RestoredByMember(restorerID)` checks, in its own
  transaction, that restorerID holds an active owner or admin membership
  (`ErrPermissionDenied` otherwise); `service.RestoredByOperator()` is an
  operator, and is not checked; the zero `Restorer`, for which
  `Restorer.NamesNobody` reports true, is refused before any lock or read.
  A restore makes a `domain` membership `inactive` when the account's
  email, read in that transaction, is not on a domain the tenant has
  verified, and takes the account's row only for a suspended membership.
- `MembershipStore.GrantMembership` and `JoinByDomain` must refuse a
  suspended membership with `service.ErrMemberSuspended` and write nothing.
  `UpsertMembership`, an operator's write, lifts it; `AdminAddTenantAdmin`
  restores a suspended membership first, so the lift is audited.
- New: `MembershipService.SuspendTenantMember` and `RestoreTenantMember`;
  `service.MembershipStatusSuspended`; `service.Restorer`,
  `service.RestoredByMember` and `service.RestoredByOperator`;
  `service.ErrMemberSuspended`, mapped to `PERMISSION_DENIED`;
  `audit.EventTenantMemberSuspended` and `audit.EventTenantMemberRestored`.
- `service.ErrLastOwner`'s text is now "a tenant must keep an active owner".

## Next — `GATEWAY_TENANT_INVITATION_PAGE_URL`: the page a tenant invitation email links to (additive; one stricter start-up check; no migration)

No schema change and no migration. A deployment that sets nothing new sends
exactly the same emails as before, unless its `GATEWAY_EMAIL_LINK_BASE_URL`
holds a character the start-up check now refuses (see the last point).

- **`GATEWAY_TENANT_INVITATION_PAGE_URL`** (default empty) is where the page
  that accepts a tenant invitation lives. Identity does not serve that page:
  by default a `CreateTenantInvitation` email links to
  `/auth/accept-invitation?token=…` on the project's primary auth domain,
  else on `GATEWAY_APP_BASE_URL`, and a deployment whose app has no page
  there sends a link that does not resolve. **If your app accepts
  invitations somewhere else, set the variable to that page** — for example
  `https://app.example.com/invitations/accept/`. The link then becomes
  `<page>?token=…` for every project, and takes precedence over any
  project's primary auth domain. The path is kept exactly, trailing slash
  included. The page signs the invitee in and redeems the token with
  `AcceptTenantInvitation`. The value has the same rules as
  `GATEWAY_EMAIL_LINK_BASE_URL`: an absolute `https` URL (`http` only for a
  loopback host) with no userinfo, query, fragment, space or other
  character a URL must percent-encode. Any other value stops the server
  from starting (`config: GATEWAY_TENANT_INVITATION_PAGE_URL …`). The link
  does not name the project, so on a server hosting several projects set it
  only when that one page accepts every project's invitations.
  `GATEWAY_EMAIL_LINK_BASE_URL` still does not move the invitation link, and
  the account-setup link `InviteUser` sends still goes to
  `/auth/accept-invitation` on the app base URL.
- **`GATEWAY_EMAIL_LINK_BASE_URL` is checked the same way**, so it now also
  refuses a space, a `"`, `<`, `>`, `\`, `^`, `` ` ``, `{`, `|` or `}`. Such a
  value already sent reset and verification links that broke at that
  character; percent-encode it (a space is `%20`) and the server starts.

## Next — built with go-jose v4.1.6 for CVE-2026-116587; v4.26.0 withdrawn (no API or schema change)

The binary now links `github.com/go-jose/go-jose/v4` v4.1.6, which fixes
CVE-2026-116587, a denial of service when parsing a JSON Web Key that holds an
RSA key. Every release from v4.19.0 to v4.26.0 links the vulnerable v4.1.4:
v4.19.0 brought go-jose in with the OpenID provider library behind the agent
OAuth endpoints (`internal/app/agent_oauth.go`), its only user. Those endpoints
are mounted only with `GATEWAY_AGENT_OAUTH_ENABLED=true`, or
`Config.AgentOAuthEnabled` in a program that builds `identityserver.Config`
itself (off by default), so a deployment with the flag off does not serve them;
upgrade either way, since an image scanner flags the library regardless. govulncheck has no entry for the
advisory yet, so it gives no reachability answer, and the release image scan
gates on any fixable HIGH finding, so the fix is the upgrade rather than a
suppression.

Code that imports only `pkg/...` does not link go-jose. A program embedding
`identityserver` links it through the same provider library: require the commit
of `github.com/elloloop/identity` that carries this entry, or a later one, or
run `go get github.com/go-jose/go-jose/v4@v4.1.6` in the host module. A host
module that also uses go-jose v4 itself should know that v4.1.6 no longer
exports `RandReader` and refuses RSA keys over 4096 bits in a JSON Web Key by
default (`MaxRSAModulusBits`).

v4.26.0 is singled out only because its release scan ran after the advisory was
published: its image was built, signed and published before the scan failed.
Do not deploy it. Move any deployment running v4.19.0 through v4.26.0 to
v4.26.1, which is v4.26.0 plus this entry. Coming from an earlier release, you
also owe every entry added since it: `git diff <your tag> v4.26.1 --
docs/UPGRADE.md` lists them. Until v4.26.1 is published, the `4.26`, `4` and
`latest` image tags resolve to v4.26.0's image, so pin `4.26.1` rather than a
floating tag. v4.26.1 adds no other upgrade entry, so the three entries below
that v4.26.0 introduced (joining a tenant by domain with migration 0051, a
suspended tenant's login policy, and the removal record with migration 0052,
with their rollout notes) apply to it unchanged.

## Next — a member removed from a tenant cannot rejoin it by domain (migration 0052; behaviour change; `RemoveTenantMember` audited; `MembershipStore.RemoveMembership`, `JoinByDomain`, `IsRemoved` and `MembershipService.RemoveTenantMember` (Go API))

Until now `RemoveTenantMember` deleted the membership and kept no trace of
it. While the tenant let its domain's people join (`SetDomainJoin`), a
member removed who was still on the domain could join again at once with
`JoinTenantByDomain`, and nothing recorded the removal.

A removal is now recorded, and while it stands the person removed:

- does not see the tenant in `ListJoinableTenants`;
- is refused by `JoinTenantByDomain` with `PERMISSION_DENIED` and the
  message "you were removed from this tenant; an owner or admin must invite
  you back";
- is not added back by auto-formation, which matters only for an account
  promoted from an anonymous one, as auto-formation runs for new accounts.

A membership from any other source lets them back in and deletes the
record: an invitation they accept, or an operator's `AdminAddTenantAdmin` or
`AdminRecoverTenantOwnership`. An admin who removes themselves is recorded
the same way. A domain membership that ends because the email left the
domain is not a removal, and records nothing.

`RemoveTenantMember` is now audited as `tenant_member_removed`: the caller
as actor, the person removed as target, the request's IP and user agent,
and `project_id`, `tenant_id` and the membership's `role` and `source` in
the details. A call that removes nothing, and a refused one, record
nothing.

A join now decides, in the transaction that writes the membership, whether
the domain is still verified on the tenant with joining on, the tenant is
still claimed, and no removal stands. Joins, grants and removals of one
person in one tenant take a transaction-scoped advisory lock first, so a
removal racing a join leaves the person outside the tenant with the record
standing, whichever lands first. One window remains, as before: the
caller's email domain is read before that transaction, because accounts
are under row-level security. A confirmed email change off the domain that
lands in between leaves a `domain` membership the tenant does not count
while the email is off the domain.

Removals made before this release left no trace, so they have no record. A
person removed earlier who is still on the domain can join again while
joining is on. Removing them after they rejoin records it.

### Migration 0052

0052 creates `tenant_member_removals`, keyed by `(project_id, tenant_id,
user_id)` with `removed_at_ms`, and an index on `user_id`. Each id is a
foreign key that cascades, so deleting the project, the tenant or the
account deletes the record. Like `tenant_memberships`, it is a governance
table without row-level security (0016).

Creating a table with foreign keys takes `SHARE ROW EXCLUSIVE` locks on
`projects`, `tenants` and `users`. Those block writes to the three tables,
signups and account changes included, while the catalog changes. While the
migration waits for the locks behind a transaction that has one of the
tables open, new writes to it queue behind the migration too, for up to its
10-second `lock_timeout`. On a lock timeout the file rolls back and version
52 is recorded dirty: run `identity migrate force 51`, then `identity
migrate` again.

This release reads or writes `tenant_member_removals` on every membership
write, auto-formation at signup included, and on every join, so until 0052
has run those calls fail on its replicas. `GATEWAY_POSTGRES_AUTO_MIGRATE`
is off by default, so run `identity migrate` as its own job, and let it
finish, before the deploy starts.

Replicas of the previous release keep working against the new schema, but
they neither record removals nor check them. During the rolling deploy a
removal one of them serves records nothing, and a join one of them serves
admits a removed person. The down migration drops the table, and with it
every record, so everyone removed can join by domain again.

### Go API

- `MembershipStore.RemoveMembership(ctx, projectID, tenantID, userID)` now
  returns `(*TenantMembership, error)`: the membership as it stood when
  removed, or `nil` when there was none. It must record the removal in the
  same step, and record nothing when it removes nothing.
- `MembershipStore.JoinByDomain(ctx, projectID, tenantID, userID,
  domainID) (*TenantMembership, bool, error)` is new. It makes an active
  `member` with source `domain` only while the domain is verified on the
  tenant with joining on, the tenant is claimed and no removal stands, all
  decided where it writes. It returns `nil` when the domain or the tenant
  does not let the user join, `service.ErrRemovedFromTenant` while a
  removal stands, and otherwise the membership and whether it wrote it.
- `MembershipStore.IsRemoved(ctx, projectID, tenantID, userID) (bool,
  error)` is new.
- `MembershipStore.UpsertMembership` and `GrantMembership` must delete the
  removal record when they write a source other than `domain`.
- `MembershipService.RemoveTenantMember` takes the request's `ip` and
  `userAgent` after `targetUserID`, for the audit entry.
- New: `service.ErrRemovedFromTenant`, mapped to `PERMISSION_DENIED`, and
  `audit.EventTenantMemberRemoved`.

## Next — a suspended tenant's login policy keeps governing sign-in (behaviour change; no migration)

A tenant's login policy now governs the sign-ins through its verified
domains while the tenant is suspended, as it does while it is claimed.
Until now the policy was looked up only for a claimed tenant, so suspending
a tenant, through `AdminSuspendTenant` or in SQL, put the accounts on its
verified domains under the project's default controls, and where the
tenant's policy was stricter than the project's, the suspension loosened
them. A suspension stops a tenant being chosen for a token and administered
by its members; it never loosens sign-in controls
([ADR-0018, Suspension](adr/0018-self-service-tenants-and-tenant-selection.md#suspension)).

While a tenant is suspended, the accounts on its verified domains get the
same answers from its policy as while it is claimed:

- a method the policy does not allow is `PERMISSION_DENIED`;
- any method but SSO, when the policy requires SSO, is
  `FAILED_PRECONDITION` (`ErrSSORequired`);
- a single-factor sign-in, when the policy requires 2FA, goes on to the
  second-factor step, and is `FAILED_PRECONDITION` (`ErrTotpRequired`)
  for an account with no second factor enrolled;
- a new password must be at least the policy's minimum length;
- sessions end at the policy's idle and absolute timeouts, which also
  bound how long an agent the account connects keeps its grant.

This works in both directions. A tenant's policy replaces the project's
defaults rather than adding to them, so where a suspended tenant's policy
is looser than the project's, its accounts now sign in under the looser
policy, as they did before the suspension, where the previous release put
them under the project's stricter defaults. Before upgrading, check the
policies of the tenants you have suspended (`GetLoginPolicy`), and tighten
any that should be stricter while the tenant is investigated with
`UpsertLoginPolicy`.

Restoring the tenant leaves sign-in as it was. A latent tenant still
governs nothing. An operator who wants a suspended tenant's accounts to
sign in under other controls changes or deletes its policy with
`UpsertLoginPolicy` or `DeleteLoginPolicy`, which work on a suspended
tenant as on a claimed one and are audited.

There is no new setting and no schema change, and a rolling deploy needs
no care beyond the usual: until every replica runs this release, a replica
of the previous one still applies the project's defaults to a suspended
tenant's accounts.

## Next — join a tenant by its domain: `SetDomainJoin`, `ListJoinableTenants` and `JoinTenantByDomain` (migration 0051; additive RPCs; `Domain.allow_join`; `DomainStore.SetDomainAllowJoin` (Go API))

A person who signs up, or promotes an anonymous account, with a verified
email joins the tenant of that email's domain through auto-formation
(ADR-0004): the latent tenant formed for the domain, which becomes the
domain's tenant once it verifies the domain. Some people on a verified
domain are in no tenant of it all the same, and until now could join only
by an invitation:

- people auto-formation put in the domain's latent tenant before a
  *different* tenant verified the domain;
- people whose email moved onto the domain after they signed up, since
  auto-formation runs only at signup and promotion;
- people whose membership ended, for example when their email left the
  domain and later came back.

A tenant admin can now let such people join themselves, domain by domain.
It is off on every domain, existing ones included, until an admin turns it
on, so no tenant admits anyone it did not before.

- **`SetDomainJoin(domain_id, allow_join)`**, called by an owner or admin
  of the domain's tenant with their access token, turns joining by that
  domain on or off and returns the `Domain`, which now carries
  `allow_join`. It may be set before the domain is verified and takes
  effect once it is. A change is recorded as `domain_join_set` (the caller
  as actor, the domain as target, `allow_join` in the details); setting the
  value the domain already has records nothing.
  - `PERMISSION_DENIED`: the caller is not an active owner or admin, or the
    tenant is suspended.
  - `NOT_FOUND`: an unknown domain.
  - `INVALID_ARGUMENT`: a blank `domain_id`.
- **`ListJoinableTenants()`** returns the tenant the caller's verified
  email's domain lets them join, as `JoinableTenant` (`tenant_id`, `name`):
  the `claimed` tenant that has verified the domain, while it allows
  joining and the caller is not an active member. A project holds a
  verified domain on one tenant at most, so the list has at most one entry.
  It is empty for an unverified email, a public provider's domain, an
  anonymous, agent or inactive account, or a person removed from the
  tenant.
- **`JoinTenantByDomain(tenant_id)`** makes the caller an active `member`
  of that tenant with source `domain`, so the membership ends when the
  email leaves the domain, as a membership auto-formation made does. It
  returns the membership and records `tenant_joined_by_domain`. A caller
  who is already a member, as `ListMyTenants` counts membership, gets
  their membership back unchanged, whatever its role or source, and
  nothing is recorded. That is checked before whether the domain lets them
  join, so a retry after joining was turned off still returns it.
  - `PERMISSION_DENIED`: the caller is not an active, signed-up person, was
    removed from the tenant, or `tenant_id` is not the tenant their domain
    lets them join. An unknown,
    suspended or latent tenant gets the same answer, so the call reveals
    nothing about tenants the caller cannot join.
  - `FAILED_PRECONDITION`: the caller's email is not verified.
  - `INVALID_ARGUMENT`: a blank `tenant_id`.

Turning joining off ends no membership; remove members with
`RemoveTenantMember`, which keeps them from joining again by domain until an
invitation they accept lets them back in. Two joins racing for one account
make one membership and are recorded once.

### Migration 0051

0051 adds `domains.allow_join BOOLEAN NOT NULL DEFAULT false`. A constant
default rewrites no rows, but the `ALTER TABLE` takes an `ACCESS EXCLUSIVE`
lock on `domains` while the catalog changes, so reads and writes to it,
signup's auto-formation included, wait that long. While the `ALTER` waits
for that lock behind a transaction that has `domains` open, new reads and
writes to `domains` queue behind it too, for up to the migration's 10-second
`lock_timeout`. The agent-governance
trigger of 0046 fires on a domain's status, tenant or name only, so writing
`allow_join` signs no agent out.

This release reads `allow_join` on every read of `domains`, so until 0051
has run every such read fails on its replicas. A call that reads a domain
fails with an error, except the login-policy lookup, which fails open for
people by design:
sign-ins on a tenant's domains stop applying its login policy (SSO only,
allowed methods, 2FA, password length), and the only trace is a
`login_policy_domain_lookup_failed` WARN line. `GATEWAY_POSTGRES_AUTO_MIGRATE`
is off by default, so run `identity migrate` as its own job, and let it
finish, before the deploy starts. Replicas of the previous release keep
working against the new schema.

During the rolling deploy, replicas of the previous release answer the
three new RPCs with `UNIMPLEMENTED` and return a `Domain` without
`allow_join`, which reads as `false`. A client should not offer the toggle
or the join until every replica runs this release.

On a
lock timeout the file rolls back and version 51 is recorded dirty: run
`identity migrate force 50`, then `identity migrate` again. The down
migration drops the column, and with it every tenant's choice.

### Go API

`Domain` gains `AllowJoin`. `DomainStore` gains
`SetDomainAllowJoin(ctx, projectID, domainID, allowJoin) (*Domain, bool, error)`,
which returns the domain as it then stands and whether the call changed it:
`nil` for an unknown domain, and the domain with `false` when it already
has the value. It must not change the domain's status, tenant or name. `MembershipService.WithDomains(DomainStore)` enables
`ListJoinableTenants` and `JoinTenantByDomain` (without it both return
`UNIMPLEMENTED`), and `DomainService.WithAudit` records `SetDomainJoin`;
`internal/app` wires both.

## Next — teammate keys: `TeammateKeyService`, and `teammate_key_id` on the machine challenge and exchange (migration 0050; additive RPCs and fields behind `GATEWAY_TEAMMATE_KEYS_ENABLED`, off by default; the `teammate_key_manager` credential kind; `jwt.TeammateSigner` and `jwt.VerifyTeammateAccessToken` (Go API))

A service that manages workstations can register a key for an agent account,
bound to one claim on one workstation, and revoke it when the claim ends. The
workstation exchanges a single-use challenge signed with that key, Ed25519 or
ECDSA P-256, for a 300-second `at+jwt` access token whose `sub` is the agent
and which carries `claim_id`, `workstation_id` and `company_id` from the key.

- Migration 0050 adds `teammate_keys` and `teammate_key_challenges` and widens
  `project_credentials_kind_check` with `teammate_key_manager`. It holds
  ACCESS EXCLUSIVE on `project_credentials` while it validates the new check.
  Rolling it back deletes teammate keys and their credentials.
- `GATEWAY_TEAMMATE_KEYS_ENABLED` (default `false`) mounts
  `identity.v1.TeammateKeyService` and lets `CreateAgentMachineChallenge` and
  `ExchangeAgentMachineCredential` take `teammate_key_id`. Turning it on needs
  the postgres driver, `GATEWAY_JWT_ISSUER` and `GATEWAY_JWT_AUDIENCE`; boot
  fails without them. Off, a request naming a teammate key answers
  `FAILED_PRECONDITION` and the service is not served. The challenge and
  exchange share the `GATEWAY_AGENT_OAUTH_PROTOCOL_PER_IP` budget.
  `TeammateKeyService` is served over Connect and HTTP; an embedding host's
  native gRPC registration (`Server.RegisterGRPC`) does not carry it,
  while the teammate challenge and exchange work there as on HTTP.
- `RevokeTeammateKey` refuses the key for every challenge and exchange that
  starts after it returns. A token issued by an exchange that consumed its
  challenge just before the revocation committed stays valid until it expires,
  at most 300 seconds.
- The two `TeammateKeyService` RPCs share the `GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP`
  budget, applied to them separately from `LookupUsers`.
- Mint the managing service's credential with
  `AdminCreateProjectCredential(kind = "teammate_key_manager")` and present it
  in `X-Teammate-Key-Manager-Key`.
- Machine-agent exchanges are unchanged. They are now counted in
  `identity_agent_exchanges_total{key_kind="agent_machine"}`.
- Go API: `jwt.TeammateAccessClaims`, `jwt.TeammateSigner` (implemented by the
  file, AWS KMS and jwttest signers) and `jwt.VerifyTeammateAccessToken`.

## Next — tenant ownership moves: `TransferTenantOwnership` and `AdminRecoverTenantOwnership` (additive RPCs; no migration; removing a tenant's last owner refused atomically (behaviour change under concurrency); `MembershipStore.TransferOwnership`, `MembershipStore.RemoveMembership`, `MembershipStore.GrantMembership` and a required `UserDirectory` argument to `NewControlPlaneAdminService` (Go API))

A tenant's ownership could not move before: an owner could not hand the
tenant on, and a tenant that nobody could govern any more, because its
owners and admins had all lost their accounts, could not be governed again
without an `UPDATE` on `tenant_memberships`. Two RPCs fix that, each
audited.

- **`TransferTenantOwnership(tenant_id, user_id)`**, called by an owner with
  their access token, makes `user_id`, another active member of the tenant,
  an owner and the caller an admin, in one transaction, so the tenant is
  never left without an owner. It returns both memberships (`owner`,
  `previous_owner`) and records `tenant_ownership_transferred`, the caller
  as actor and the new owner as target. The new owner may already be a
  co-owner: the caller then steps down to admin and the tenant has one owner
  fewer. They must be an active, signed-up person with a verified email, as
  `CreateTenant` requires of its caller, since an owner sends the tenant's
  invitations. A member only through their email's domain must still be
  one, on a domain the tenant verifies. Their membership becomes an `added`
  one, so it does not end when the email leaves the domain; any other
  source is kept.
  - `PERMISSION_DENIED`: the caller is not an active owner, or the tenant
    is suspended. The tenant's status is read before the transfer's own
    transaction, so a suspension that lands in between does not stop it.
  - `NOT_FOUND`: `user_id` is not an active member.
  - `FAILED_PRECONDITION`: `user_id` cannot own a tenant.
  - `INVALID_ARGUMENT`: a blank id, or the caller's own.
  - A transfer is not idempotent: once it succeeds the caller is an admin,
    so a retry of it is `PERMISSION_DENIED`, as is the losing call of two
    racing transfers. A client that lost the response reads
    `ListTenantMembers` to see where ownership now stands.
- **`AdminRecoverTenantOwnership(project_id, tenant_id, user_id, reason)`**,
  with the `X-Admin-Secret` header, appoints an owner to a tenant nobody can
  govern: no owner or admin of it who is a person can sign in, because each
  was deleted, deactivated or merged away. The account must be one that
  could own a tenant (the same rule), and need not be a member; it gets an
  active `owner` membership, with source `added` unless it already held one
  with another source (`invited`, `created`), which is kept. It returns that
  membership and records `tenant_ownership_recovered` with the `reason`
  (required, at most 500 characters) and the operator's IP and user agent.
  - `FAILED_PRECONDITION`: an owner or an admin who is a person can still
    sign in, the account cannot own a tenant, or the tenant is `latent` (it
    has never had an owner). A `suspended` tenant can be recovered. An
    account pending deletion can still sign in (signing in cancels the
    deletion), so an owner or admin in that state still governs the tenant.
    While an owner can sign in, they transfer the tenant; while an admin
    can, they invite a new owner with `CreateTenantInvitation(role =
    "owner")`. A suspended tenant refuses both, so restore it first;
    recovering it before a restore helps only when nobody can sign in.
  - `NOT_FOUND`: an unknown tenant or account, or an account of another
    project.
  - `INVALID_ARGUMENT`: a blank id, or a reason that is blank, longer than
    500 characters, or holds a control or invisible formatting character.
  - `UNIMPLEMENTED` while `GATEWAY_ADMIN_API_SECRET` is unset, and
    `PERMISSION_DENIED` for a wrong `X-Admin-Secret`, like the other
    operator RPCs.
  - Naming an account that is already an owner who can sign in returns its
    membership unchanged and records nothing, before the account is judged
    again, so a retry after a lost response gets the first answer.
  - A refused recovery is not audited.
  - A deactivated or suspended account can be reactivated. An owner whose
    account comes back after a recovery is still an owner, beside the one
    the operator appointed, so make sure the account will not come back
    before recovering.

When every owner is gone and the admins left cannot be reached or will not
act, recovery stays refused while they can sign in. A project admin who
decides the tenant must be governed again deactivates those admins' accounts
with `DeactivateUser`, which is audited and reversible with `ReactivateUser`
but signs each account out everywhere, not only in this tenant, and the
operator then recovers the tenant. A reactivated admin is still an admin.

Recovery does not reuse `AdminAddTenantAdmin`, which provisions a tenant: it
is not audited, checks neither the account nor who governs the tenant, and
sets the role it is given, so it can lower an owner. An operator holding the
admin secret can therefore appoint an owner with it whoever governs the
tenant, without a record. Keep using it to seed a tenant's first admins, and
use recovery for a tenant nobody can govern.

Removing a tenant's last active owner was already refused, but the check
read the owners before the removal deleted, so two removals at once, or a
removal racing a transfer to the member removed, could leave the tenant
without an owner. `RemoveTenantMember` now checks and deletes in one
transaction that locks the tenant's owners, as a transfer does, so the
second of two such writes sees what the first did and is refused
(`FAILED_PRECONDITION`) or finds the member gone (`NOT_FOUND`).

One race is known: recovery reads who governs the tenant and then grants,
so two operators recovering one tenant at once, naming different accounts,
may each appoint an owner; both are audited.

### Go API

- `MembershipStore` gains `TransferOwnership(ctx, projectID, tenantID,
  fromUserID, toUserID) (from, to *TenantMembership, err error)`. It must
  lock the tenant's active owners and both memberships, refuse with
  `ErrPermissionDenied` unless `from` is an active owner and with
  `ErrNotFound` unless `to` is an active member, then make `to` an owner (a
  `domain` source becomes `added`) and `from` an admin in the same
  transaction.
- `MembershipStore.RemoveMembership` must refuse with `ErrLastOwner` to
  remove the tenant's last active owner, deciding under the same locks as
  `TransferOwnership`, so neither a concurrent removal nor a transfer can
  leave the tenant without an owner. `RemoveTenantMember` no longer checks
  first.
- `MembershipStore.GrantMembership` also returns whether it wrote anything:
  `(granted *TenantMembership, changed bool, err error)`, `changed` false
  when the membership already held the role and kept its source.
- `NewControlPlaneAdminService` takes a `users UserDirectory` after
  `memberships`, which it requires; `service.RepositoryUserDirectory(repo)`
  builds one.

## Next — an operator suspends and restores a tenant: `AdminSuspendTenant` and `AdminRestoreTenant` (additive RPCs; no migration; `TenantStore.SetTenantStatus` replaces `ClaimLatentTenant` (Go API))

A platform operator can now suspend a tenant and restore it over the API,
with the `X-Admin-Secret` header, where before it took an `UPDATE` on the
`tenants` table. Each call takes a required `reason` (at most 500
characters) and records it in the audit trail.

- **`AdminSuspendTenant(project_id, tenant_id, reason)`** moves a `claimed`
  tenant to `suspended` and records `tenant_suspended`. The suspension does
  what the SQL did ([Suspending a tenant](#suspending-a-tenant)): a refresh
  that chooses the tenant is `PERMISSION_DENIED`, the tokens that already
  chose it are refused by identity's HTTP chain within
  `GATEWAY_TENANT_STATUS_CACHE_TTL_SECONDS` (default 30, at most 300) and by
  a host that verifies tokens itself only when they expire, its owners and
  admins can no longer administer it, and the agent grants and machines of
  its members, in any membership status, and of the accounts on its verified
  domains and its primary domain are revoked. Its
  domains, members and invitations are kept, and its login policy keeps
  governing the sign-ins through its verified domains (see
  [Suspending a tenant](#suspending-a-tenant)).
- **`AdminRestoreTenant(project_id, tenant_id, reason)`** moves a
  `suspended` tenant back to `claimed` and records `tenant_restored`.
  Administration works again at once, and so does a refresh that chooses the
  tenant; identity's HTTP chain accepts the tokens that chose it within the
  same cache TTL, as each replica's cached status expires. Like any change
  of a tenant's status, **a restore revokes again** the agent grants and
  machines of the same members and accounts, including any connected while
  it was suspended; no grant revoked by the suspension comes back. A tenant
  with no creator and no owner or admin is `FAILED_PRECONDITION`: an
  auto-formed tenant suspended in SQL while it was still `latent` looks like
  that, and restoring it would make it selectable without anyone having
  verified its domain. A tenant you created with `AdminCreateTenant` and
  never gave an owner or admin is refused the same way, and so is one whose
  owners and admins were all deleted. Appoint an owner with
  `AdminRecoverTenantOwnership`, which is audited (or add an admin with
  `AdminAddTenantAdmin`), then restore it.

Both return the tenant as it now stands, and record the operator's IP
address and user agent with the reason. A tenant already in the status asked
for is returned unchanged and nothing is recorded, so a retry after a lost
response is safe; only the call that changes the status records its reason.
A tenant in any other status is `FAILED_PRECONDITION`: a `latent` tenant
governs nothing yet, so it cannot be suspended. An unknown tenant is
`NOT_FOUND`. A blank id is `INVALID_ARGUMENT`, and so is a reason that is
blank, longer than 500 characters, or holds a control or invisible
formatting character such as a newline; a reason is trimmed. The change is
compare-and-set, so two operators racing on one tenant record one change
between them; a call whose tenant changed status between its read and its
write is `ABORTED`, and reading the tenant again shows where it now stands.

Stop suspending tenants in SQL: an `UPDATE` is not audited. A tenant already
suspended that way is restored with `AdminRestoreTenant`.

### Go API

`TenantStore.ClaimLatentTenant(ctx, projectID, tenantID)` is replaced by
`SetTenantStatus(ctx, projectID, tenantID, from, to) (bool, error)`, which
moves the tenant only while it is in `from` and reports whether it moved; a
domain's verification claims a latent tenant with `SetTenantStatus(…,
"latent", "claimed")`. A custom `TenantStore` must implement it with the
same compare-and-set, and refuse with `service.ErrInvalidArgument` a status
that `service.IsTenantStatus` does not accept or a `from` equal to `to`. The
new `service.ErrTenantStatusChanged` is the lost race, mapped to `ABORTED`.

## Next — an operator reads a project's tenants: `AdminGetTenant` and `AdminListTenants` (migrations 0048 and 0049; additive RPCs; `TenantStore.ListTenants` takes a `TenantListQuery` (Go API))

A platform operator can now read a project's tenants with the
`X-Admin-Secret` header, as for the other control-plane admin RPCs. Both
return a tenant's own record (`Tenant`: id, name, primary domain, status,
creator and timestamps), never its members, domains or login policy. With
`GATEWAY_ADMIN_API_SECRET` unset they return `UNIMPLEMENTED`, as the other
admin RPCs do.

- **`AdminGetTenant(project_id, tenant_id)`** returns the tenant in any
  status. A tenant the project does not hold is `NOT_FOUND`; a blank id is
  `INVALID_ARGUMENT`.
- **`AdminListTenants(project_id, limit, cursor)`** returns one page of the
  project's tenants, latent, claimed and suspended alike, newest first by
  creation time, then id. `limit` defaults to 50 and is capped at 200. Pass
  each page's `next_cursor` back as `cursor` to read the next; it is empty on
  the last page. A blank `project_id`, or a cursor that does not decode, is
  `INVALID_ARGUMENT`. The cursor holds the last tenant's position, not an
  offset, so paging never repeats or skips a tenant that existed when it
  began; a tenant created meanwhile may or may not appear, since its
  creation time comes from the creating replica's clock. A cursor is not
  bound to the project it came from: the page is always of `project_id`'s
  tenants alone, and a project with no tenants, or one that does not exist,
  is an empty page.

### Migrations 0048 and 0049

0048 builds `tenants_project_created_idx` on `tenants (project_id,
created_at_ms, id)`, which serves the listing's order. The build holds a
`SHARE` lock on `tenants` for its duration: reads continue, and writes to
`tenants` (auto-formation at signup, `CreateTenant`, `AdminCreateTenant`, a
domain's verification) wait for it. 0049 then drops `tenants_project_idx`,
which the new index makes redundant, in its own transaction: its `ACCESS
EXCLUSIVE` lock is held for a moment, but while it waits for transactions
already using `tenants`, new reads and writes of `tenants` queue behind it,
for at most the 10s `lock_timeout`.

On a large `tenants` table, build the index first without blocking writes,
and 0048 then skips the build:

```sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS tenants_project_created_idx
    ON tenants (project_id, created_at_ms, id);
```

Use exactly this name and definition: the migration skips what exists
without comparing it. A `CONCURRENTLY` build that fails leaves an invalid
index under that name, which `IF NOT EXISTS` skips too; 0049 would still
drop `tenants_project_idx`, and every listing would then read and sort the
project's tenants with nothing reporting an error. Check the index before
migrating, and drop and rebuild it if it is not valid:

```sql
SELECT indisvalid FROM pg_index
 WHERE indexrelid = 'tenants_project_created_idx'::regclass;
-- false: DROP INDEX CONCURRENTLY tenants_project_created_idx; then build it again.
```

Once it is valid, drop the old index the same way, and 0049 has nothing
left to wait for (it drops `IF EXISTS`):

```sql
DROP INDEX CONCURRENTLY IF EXISTS tenants_project_idx;
```

Replicas of the previous release keep working against the new schema, so the
migrations can run before or during a rolling deploy. Each file rolls back on
its own failure. If 0048 fails (a lock timeout, or a build that fails),
version 48 is recorded dirty: run `identity migrate force 47`, then
`identity migrate` again. If 0049 times out, version 49 is recorded dirty:
run `identity migrate force 48`, then `identity migrate` again. The down
migrations restore `tenants_project_idx` and drop the new index; nothing else
changes.

### Go API

`TenantStore.ListTenants(ctx, projectID)` is now
`ListTenants(ctx, service.TenantListQuery{ProjectID, After, Limit})`: it
returns at most `Limit` tenants, newest first, after the position `After`. A
custom `TenantStore` must implement the new signature.

## Next — self-service tenants and tenant selection on `RefreshToken` (migrations 0044, 0045, 0046, which rewrites `users`, and 0047; stop every earlier replica before migrating; `RefreshTokenRequest.tenant_id` behind `GATEWAY_TENANT_SELECTION_ENABLED`, off by default (additive); contested domain claims, a per-tenant TXT challenge, domain and invitation limits, agent sign-outs scoped to the users a change governs, domain memberships that need a verified email on a verified domain and end when the email leaves it, the product age gate checked before a refresh token is spent, a suspended tenant's admin calls refused, accepting an invitation only with a verified email (behaviour changes); `MembershipStore`, `TenantStore`, `DomainStore`, `InvitationStore`, `UserDirectory`, `AuthService.RefreshToken` and the auth middleware (Go API); verifiers that pin the `tenant` claim (behaviour change when used))

A signed-in person can now create a tenant they own, list the tenants they
belong to, and get an access token for one of them. The rationale, and what
the `tenant` claim does and does not assert, is
[ADR-0018](./adr/0018-self-service-tenants-and-tenant-selection.md).

- **`CreateTenant(name)`** creates a claimed tenant and the caller's active
  `owner` membership (source `created`) in one transaction, and records a
  `tenant_created` audit event. It is off by default. A project turns it on
  in its `config_json`:

  ```json
  { "tenants": { "self_service": true } }
  ```

  The default project takes the same setting from
  `GATEWAY_SELF_SERVICE_TENANTS_ENABLED` (default `false`), but only for a
  request that falls through to it, naming no project by key or auth
  hostname. A request that reaches the default project by its own project
  key or auth hostname reads that project's `config_json`, so set
  `tenants.self_service` there too if clients reach it that way. Refusals:
  no caller → `UNAUTHENTICATED`; the setting off, or a caller who has not
  verified their email → `FAILED_PRECONDITION`; a
  name that is blank after trimming, longer than 100 characters, invalid
  UTF-8 or carrying control or format characters → `INVALID_ARGUMENT`; an
  anonymous, agent, merged or inactive account → `PERMISSION_DENIED`; over
  the limit → `RESOURCE_EXHAUSTED`, audited as a failed `tenant_created`
  with reason `creation_limit`.
- **The limit** is deployment-wide: at most
  `GATEWAY_SELF_SERVICE_TENANTS_MAX_PER_USER` tenants (default 10, at most
  1000; `0` selects the default) per user per project in
  `GATEWAY_SELF_SERVICE_TENANTS_WINDOW_SECONDS` (default 86400, at most 30
  days). Concurrent calls by one user are serialised, so the limit holds
  under a race. The RPC also has a per-IP budget of its own, tag
  `tenant_create`, the size of the signup budget
  (`GATEWAY_RATE_LIMIT_SIGNUP_PER_IP`) but not shared with it, on the HTTP
  surface only ([Per-IP budgets are HTTP only](#per-ip-budgets-are-http-only)).
  `CreateTenant` takes no idempotency key: a retried call can create a
  second tenant, bounded by the limit. Reconcile with `ListMyTenants`.
- **`ListMyTenants()`** returns `{tenant_id, name, role}` for every claimed
  tenant in the project where the caller's membership is active, ordered by
  name. A membership that came from the email's domain is listed only while
  that email is verified and on a domain the tenant has verified (see
  [Domain memberships](#domain-memberships-follow-the-verified-email-behaviour-change)).
  It does not depend on the setting.
- **`RefreshTokenRequest.tenant_id`** (field 2) asks for an access token
  whose `tenant` claim is that tenant. It is off by default: a server
  answers it only with `GATEWAY_TENANT_SELECTION_ENABLED=true` on the
  Postgres driver, and otherwise refuses it with `FAILED_PRECONDITION`.
  When on, it is granted only to an active member of a claimed tenant in
  the session's project, and a member only through their email's domain
  must have verified that email and still be on a domain the tenant has
  verified, and the tenant's login policy must admit the session (see What
  the claim asserts). Anything else is `PERMISSION_DENIED` (`UNAVAILABLE`
  when the membership or the policy could not be read; the message is
  generic, and the store's error is logged as
  `tenant_selection_lookup_failed`). Each of these refusals carries a
  `TenantSelectionRefusedDetails` error detail naming its reason
  (`NOT_ENABLED`, `NOT_A_MEMBER`, `LOGIN_POLICY` or `UNAVAILABLE`), issues no token and does
  **not** consume the refresh token, so a client that finds the detail
  refreshes again without `tenant_id`. The code alone does not say which
  refusal it is: `RefreshToken` refuses an account over its own state (not
  active, or needing an identity verification) with the same codes, before
  it looks at the tenant, and that refusal may have consumed the token,
  which a retry would replay, signing the account out everywhere. So retry
  only when the detail is present. Omitting the field, or sending the
  default tenant, keeps today's behaviour: the claim is the deployment default
  (`GATEWAY_DEFAULT_TENANT_ID`). The selection is not sticky: each refresh
  chooses again, and one without `tenant_id` returns to the default. A
  client reads the tenant it got from the access token's `tenant` claim.
  A `tenant_id` longer than 64 characters, or holding anything but ASCII
  letters, digits, `-` and `_`, is `INVALID_ARGUMENT`, with no detail,
  before the refresh token is read. A server with selection on and
  `GATEWAY_DEFAULT_TENANT_ID` empty refuses to start.
- **The product age gate is checked before the refresh token is spent.**
  For an active account, `RefreshToken` now refuses a product the account is
  too young for (`PERMISSION_DENIED`, as before) before it consumes the
  refresh token, as it already did for anonymous sessions, so a product that
  gains a minimum age mid-session no longer spends the account's token.
  The refusal carries no selection detail: refreshing again without
  `tenant_id` is refused the same way.
- **What the claim asserts.** A selected `tenant` asserts membership, and
  that the tenant's login policy admitted the session when the token was
  issued. The `role` claim is still the account's role and is **never** a
  role in that tenant; a service that needs the tenant role reads it from
  `ListMyTenants`. A policy that limits how its users sign in (SSO
  required, 2FA required, or allowed methods) admits only a session it
  governed at sign-in, one whose account's email is on a domain the tenant
  has verified: a session does not record how it signed in, so a member
  from another domain is refused with `LOGIN_POLICY` whatever method they
  used. The policy's session timeouts apply to every selection, and a
  session past them is refused the same way, logged as
  `tenant_selection_refused_by_login_policy`.
- **Revocation.** Identity's own HTTP middleware accepts a token whose
  `tenant` claim is the default or a claimed tenant of the token's project.
  It reads a selected tenant's status through an in-process cache, so
  suspending a tenant refuses its tokens within
  `GATEWAY_TENANT_STATUS_CACHE_TTL_SECONDS` (default 30, at most 300; `0`
  reads the store on every request). A read that fails is never cached: the
  request is answered `503`, on auth-exempt paths too, and logged as
  `token_tenant_lookup_failed` without the token. The histogram
  `identity_token_tenant_lookup_duration_seconds` times the reads, labelled
  `outcome` (`hit`, `miss`, `error`). Ending a membership takes
  effect at the next refresh, so a selected token outlives it by at most the
  access-token lifetime (`GATEWAY_JWT_EXPIRY_SECONDS`), in `mode=session`
  too: removing a member ends none of their sessions. Over native gRPC the
  host verifies tokens itself, so a suspension takes effect there when the
  token expires unless the host checks the tenant's status as
  `docs/embedding.md` describes.
- **Accounts in other projects.** `CreateTenant` and
  `AcceptTenantInvitation` look the caller up in the request's project.
  `AcceptTenantInvitation` used to look in the default project, so a caller
  signed in to any other project could not accept an invitation; that is
  fixed.

### Domain registrations are claims until verified (behaviour change)

Self-service tenants make anyone a tenant admin, so registering a domain no
longer captures its signups:

- **Several tenants may register the same domain.** `CreateDomain` refuses a
  domain only when the same tenant already holds it, or another tenant has
  verified it (`ALREADY_EXISTS`). The tenant that verifies first holds the
  only verified row; `VerifyDomain` for a later claimant then fails with
  `ALREADY_EXISTS` ("verified by another tenant"). That answer tells a
  tenant admin that another tenant in the project has onboarded the domain.
  The disclosure is accepted; every such call, refused or not, counts
  toward the tenant's attempt limit below, so it cannot sweep a project's
  domains.
- **Auto-formation joins only a proven tenant.** A signup on a non-public
  domain joins the tenant that verified the domain, or else the latent tenant
  auto-formation made for it (creating it on the domain's first signup). It
  never joins a tenant that merely registered the domain, and no longer
  joins a suspended tenant, whether it verified the domain or auto-formation
  made it: the next signup on the domain joins or forms a latent tenant
  instead, and a reinstated tenant takes the domain's signups again. A signup that already holds a membership in the tenant,
  invited, added or created, keeps that source; auto-formation used to
  relabel it `domain`.
- **The DNS TXT challenge now names the tenant.** `CreateDomain` returns a
  value derived from the project, the tenant and the domain, so the record
  one claimant publishes verifies no other claim. A `dns_txt` registration
  made before migration 0045 keeps accepting the value it was issued, so a
  record you already published still verifies; new registrations must
  publish the value they are given.
- **Domain registrations and verifications are limited.** A tenant may make
  `GATEWAY_TENANT_DOMAIN_ATTEMPTS_MAX_PER_TENANT` (default 100, at most
  10000; `0` selects the default) `CreateDomain` and `VerifyDomain` calls
  together in `GATEWAY_TENANT_DOMAIN_ATTEMPTS_WINDOW_SECONDS` (default
  86400, at most 30 days). Past that they are `RESOURCE_EXHAUSTED`, logged as
  `tenant_domain_attempts_limited`. Only a caller who administers the tenant
  spends its budget. Both RPCs also share a per-IP budget,
  `GATEWAY_RATE_LIMIT_DOMAIN_PER_IP` (default 20 per rate-limit window, tag
  `tenant_domain`; `0` switches it off), on the HTTP surface only
  ([Per-IP budgets are HTTP only](#per-ip-budgets-are-http-only)).
- **A failed check no longer un-verifies a domain.** `VerifyDomain` on a
  verified domain whose TXT record has gone leaves it verified; only an
  unverified claim is marked `failed`. An operator removes a domain its
  tenant no longer holds.
- **A suspended tenant verifies nothing.** Its `VerifyDomain` is
  `PERMISSION_DENIED`: verifying claims the tenant, which would lift the
  suspension.

### Domain memberships follow the verified email (behaviour change)

A membership with source `domain` comes from the account's email, so it
counts only while the email is the tenant's. `ListMyTenants` lists it and
a refresh selects its tenant only while the account's email is verified
and on a domain the tenant has verified; before, an account that signed up
unverified on the domain, or moved its email off it, kept the tenant.
Memberships from an invitation, a grant or a tenant's creation are not
affected.

Migration 0047 also ends a domain membership when the email leaves the
tenant's verified domains: confirming an email change, a SCIM or admin
update of the email and an account merge set it `inactive` in the same
transaction as the change. Coming back to the domain does not rejoin the
tenant; invite the account again.

### Agent sign-outs follow the users a change governs (behaviour change)

A tenant or domain change used to revoke every delegated agent grant and
agent machine in the project, on every write to those rows. With
self-service tenants that let any tenant owner sign out a whole project's
agents: a failed `VerifyDomain` on an unproven claim was enough. Migration
0046 narrows it:

- **Only a change that moves governance revokes.** A domain row that is, or
  becomes, verified changing status, tenant or name, or one inserted
  verified or deleted while verified; a tenant changing status or primary
  domain. A pending claim turning `failed`, or a status written again
  unchanged, revokes nothing, and the service no longer makes such writes.
- **It revokes only the governed users' agents:** the members of the tenants
  involved, in any membership status, and the accounts whose email is on
  the domains involved. A pending agent request with no owner yet is not
  revoked by these changes.
- **Login-policy and project changes still revoke project-wide.** They are
  operator actions.

### Suspending a tenant

An operator suspends a tenant with `AdminSuspendTenant` and restores it with
`AdminRestoreTenant` (above); suspending it in SQL leaves no audit record.

A suspension revokes the agent grants and machines of the tenant's members,
in any membership status, and of the accounts on its verified domains and
its primary domain. Its selected tokens are refused by identity's HTTP chain
within the tenant-status cache TTL, and by a host that verifies tokens
itself only when they expire. Its owners and admins are refused
(`PERMISSION_DENIED`) by every domain and membership RPC, and an invitation
to it can no longer be accepted; its domains, members and pending
invitations are kept. Its members keep their accounts and their
default-tenant tokens, and the tenant's login policy keeps governing the
sign-ins through its verified domains: its allowed methods, SSO and 2FA
requirements, password minimum and session timeouts apply to those accounts
while it is suspended as they did while it was claimed. A suspension never
loosens sign-in controls.

Restoring it gives back selection, at once for a refresh and within the
cache TTL on identity's HTTP chain, and administration, at once. It leaves
sign-in as it was, and, like every change of a tenant's status, revokes
again the agent grants and machines of the same members and accounts,
including any connected during the suspension. It revives no grant the
suspension revoked.

### Accepting an invitation needs a verified email (behaviour change)

`AcceptTenantInvitation` now refuses a caller whose email is unverified with
`FAILED_PRECONDITION`, after checking that it is the invited address. The
invitation stays pending, so the invitee verifies their email and accepts
again. `CreateTenant` asks the same of its caller.

### Invitation limits (behaviour change)

Every `CreateTenantInvitation` sends an email, so it is now bounded five
ways. Past any limit but the per-IP one the call is `RESOURCE_EXHAUSTED`,
logged as `tenant_invitation_limited` with the recipient redacted, and
nothing is sent or stored. Past the per-IP one it is refused before the RPC
runs ([Per-IP budgets are HTTP only](#per-ip-budgets-are-http-only)):

- per client IP: `GATEWAY_RATE_LIMIT_INVITATION_PER_IP` (default 20 per
  rate-limit window, tag `tenant_invitation`; `0` switches it off), on the
  HTTP surface only;
- per tenant: `GATEWAY_TENANT_INVITATION_MAX_PER_TENANT` invitations (default
  100, at most 100000; `0` selects the default) in
  `GATEWAY_TENANT_INVITATION_WINDOW_SECONDS` (default 86400, at most 30 days),
  counting every invitation created, whatever its status;
- per inviter: `GATEWAY_TENANT_INVITATION_MAX_PER_INVITER` invitations
  (default 100, at most 100000; `0` selects the default) from one user's
  tenants together in the same window, so creating more tenants sends no
  more email;
- per tenant and recipient: `GATEWAY_TENANT_INVITATION_MAX_PER_RECIPIENT`
  invitations (default 10, at most 1000; `0` selects the default) from one
  tenant to one address in the same window. Each tenant has its own count,
  so one tenant reaching it never stops another inviting that address;
- resend cooldown: inviting the same address from the same tenant again
  within `GATEWAY_TENANT_INVITATION_RESEND_COOLDOWN_SECONDS` (default
  300, at most 86400; `0` selects the default) is refused.

The limits apply to every tenant, operator-created ones included. Bulk
onboarding meets three of them: a tenant inviting more than 100 people a
day needs a higher `GATEWAY_TENANT_INVITATION_MAX_PER_TENANT`, an admin
sending them a higher `GATEWAY_TENANT_INVITATION_MAX_PER_INVITER`, and one
client sending more than 20 per rate-limit window a higher
`GATEWAY_RATE_LIMIT_INVITATION_PER_IP`. The invitation email no longer
names a self-service tenant, whose name its creator typed; it invites to "a
team". Operator-created and domain tenants are named as before.

Accepting an invitation never lowers a role. An owner or admin who accepts
a `member` invitation keeps the role they hold; it used to replace it, so an
invitation could demote a tenant's last owner.

### Per-IP budgets are HTTP only

The three per-client-IP budgets above, `tenant_create` (`CreateTenant`),
`tenant_domain` (`CreateDomain` and `VerifyDomain`) and `tenant_invitation`
(`CreateTenantInvitation`), are enforced by identity's HTTP middleware
before the RPC runs. Past one, the call gets HTTP status 429 with a
`Retry-After` header of the rate-limit window in seconds
(`GATEWAY_RATE_LIMIT_WINDOW_SECONDS`), which a Connect client surfaces as
`UNAVAILABLE`, not `RESOURCE_EXHAUSTED`: retry after that many seconds. A
host that serves identity's services over native gRPC (`docs/embedding.md`)
gets none of these budgets and applies its own.

### Migration

`0047_end_domain_memberships_off_domain` adds the function
`end_domain_memberships_off_domain` and an `AFTER UPDATE OF email` trigger
on `users`, `tenant_domain_membership_email`, which fires only when
`users.email_domain` changes. It is catalog-only: it rewrites nothing and
ends no existing membership, since the read rule above already refuses a
domain membership whose email left the domain before the upgrade. Creating
the trigger takes a `SHARE ROW EXCLUSIVE` lock on `users`, which blocks
writes, not reads, for the moment it holds it; `lock_timeout = 10s` bounds
the wait to acquire it. If it fails, version 47 is left dirty: confirm the
function is absent, then run `identity migrate force 46` and `identity
migrate` again. Its down migration drops the trigger and the function;
memberships it ended stay ended.

`0046_scope_governance_revocation` **rewrites `users`.** It adds
`users.email_domain`, a stored generated column holding the address's
domain under 0034's ASCII fold, and `users_project_email_domain_idx` on
`(project_id, email_domain)`, through which the scoped triggers above find
the accounts on a domain. It is a column rather than an index on an
expression for 0034's reason: under `FORCE ROW LEVEL SECURITY` only a
leakproof comparison can use an index, and `lower()` and `substring()` are
not leakproof, so an expression index would serve only `project_id` and
every trigger that fires would read every account in the project. The
migration also replaces the tenant and domain agent governance triggers
with the guarded, scoped ones above, adds the `domain_attempts` table,
replaces `tenant_invitations (project_id, tenant_id)` with three indexes
over `created_at_ms` (per tenant, per inviter, and per tenant and recipient)
for the limits,
adds a partial index on email-method `domains` rows for auto-formation,
drops `domains (project_id, tenant_id)`, which 0045's unique index covers,
and validates 0044's widened `tenant_memberships.source` check.

**Locking and sizing.** It takes these locks in this order, and holds each
until it commits:

- adding the column rewrites the whole `users` table under an `ACCESS
  EXCLUSIVE` lock, and its index is then built in the same transaction:
  sign-in, token refresh, SCIM and every other read or write of `users`
  waits until both finish, for a time that grows with the table;
- each other `CREATE INDEX` holds a `SHARE` lock on its table, which blocks
  writes to it but not reads;
- `VALIDATE CONSTRAINT` holds a `SHARE UPDATE EXCLUSIVE` lock on
  `tenant_memberships`, which blocks neither;
- the `DROP INDEX` and `DROP TRIGGER` statements come last and take `ACCESS
  EXCLUSIVE` locks on `tenant_invitations`, `domains` and `tenants`, so from
  then until the commit reads of those tables wait too.

Estimate the rewrite by timing the migration on a restored copy of
production, or at least check the table's size:

```sql
SELECT pg_size_pretty(pg_total_relation_size('users'));
```

**Do not rely on auto-migrate for a large `users` table**, for the reason
given under [migration 0034](#migration-0034-rewrites-users-postgres): a
probe that gives up first restarts the booting replica part-way through the
rewrite. Auto-migrate is in any case unsafe for this release while an
earlier replica runs (see Rolling out). `lock_timeout = 10s` bounds only the
wait to acquire each lock, not the rewrite.

**Pre-building the column.** Both statements are guarded with `IF NOT
EXISTS`, so you can add the column and build its index yourself beforehand,
as a role that owns the tables, while the earlier release still serves (it
reads only the columns it names):

```sql
-- 1. In a window: the rewrite (ACCESS EXCLUSIVE on users for its duration).
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_domain TEXT COLLATE "C"
    GENERATED ALWAYS AS (substring(lower(email COLLATE "C") FROM '@([^@]*)$')) STORED;
-- 2. Afterwards, without blocking writes (not inside a transaction):
CREATE INDEX CONCURRENTLY IF NOT EXISTS users_project_email_domain_idx
    ON users (project_id, email_domain) WHERE email_domain IS NOT NULL;
-- 3. Then, with the earlier replicas stopped, `identity migrate`.
```

Use exactly these names and definitions: the migration skips what exists
without comparing it. A `CONCURRENTLY` build that fails leaves an invalid
index under that name, which `IF NOT EXISTS` skips too, and the triggers
would then scan the project's accounts. Check the index before migrating,
and drop and rebuild it if it is not valid:

```sql
SELECT indisvalid FROM pg_index
 WHERE indexrelid = 'users_project_email_domain_idx'::regclass;
-- false: DROP INDEX CONCURRENTLY users_project_email_domain_idx; then step 2 again.
```

**If 0046 fails.** On a lock timeout, or any other failure, the migration
rolls back as one transaction and version 46 is left dirty: confirm the
table `domain_attempts` is absent, then run `identity migrate force 45` and
`identity migrate` again. A column and index you pre-built stay, and are
skipped.

**Its down migration** restores 0041's unguarded triggers, which revoke
project-wide again, drops `domain_attempts`, which holds only limit
history, and drops `users.email_domain` and its index (catalog-only: `users`
is not rewritten).

`0045_contest_domain_claims` adds `domains.legacy_txt_challenge` (`BOOLEAN
NOT NULL DEFAULT false`, catalog-only) and sets it on every existing `dns_txt`
row. It replaces the unique index on `(project_id, lower(domain))` with a
unique index over verified rows only, a unique index on `(project_id,
tenant_id, lower(domain))` and a plain lookup index. Its `ALTER` takes an
`ACCESS EXCLUSIVE` lock on `domains` that is held until the migration commits,
so reads and writes on `domains` wait for the index builds; `lock_timeout =
10s` bounds the wait to acquire it. If it times out, version 45 is left dirty:
confirm `domains.legacy_txt_challenge` is absent, then run `identity migrate
force 44` and `identity migrate` again. The down migration keeps one row per
domain (the verified one, else the oldest) and **deletes the others**, then
restores the old index.

`0044_add_self_service_tenants` adds `tenants.created_by` (`TEXT NOT NULL
DEFAULT ''`, catalog-only), a partial index on `(project_id, created_by,
created_at_ms)`, and widens the `tenant_memberships.source` check to admit
`created` (added `NOT VALID`, so no table scan). It takes a short `ACCESS
EXCLUSIVE` lock on both tables, bounded by `lock_timeout = 10s`. The down
migration maps `created` memberships to `added` before restoring the old
check.

Self-service tenants and tenant selection need the Postgres driver. On the
memory and SQLite drivers, setting `GATEWAY_SELF_SERVICE_TENANTS_ENABLED`
or `GATEWAY_TENANT_SELECTION_ENABLED` fails at boot, and so does a host that
injects its own repository without the tenant stores. With both off,
`CreateTenant` and `ListMyTenants` answer `UNIMPLEMENTED` there, as the
other membership RPCs do, and `RefreshToken` refuses `tenant_id` with
`FAILED_PRECONDITION`.

### Rolling out

An earlier replica enforces none of the rules above, and beside migrations
0045 and 0046 it does harm, so this release does not roll replica by
replica. In this order:

1. **On the release you run now, settle your domain registrations** in a
   window in which agents can authorize again (see "Operators who
   registered a domain" below), and pre-build `users.email_domain` if
   `users` is large (above).
2. **Stop every replica of the earlier release before migrating.** Beside
   0045 and 0046, an earlier replica forms a second latent tenant for a
   domain that already has one, puts a signup into whichever tenant's
   unverified claim it reads first, and issues and accepts the old
   project-wide TXT value for new claims, which one claimant can satisfy
   with the record another tenant published. Neither a rolling deploy nor
   `GATEWAY_POSTGRES_AUTO_MIGRATE` beside earlier replicas is safe.
3. **Migrate, then start this release.** Run `identity migrate` as its own
   job; this release's replicas need 0044 to 0047 before they serve.
4. **Turn on self-service tenants** (`tenants.self_service`,
   `GATEWAY_SELF_SERVICE_TENANTS_ENABLED`) only once every replica runs this
   release.
5. **Turn on `GATEWAY_TENANT_SELECTION_ENABLED` on every replica before any
   client sends `tenant_id`**, and only once every resource server that
   checks the `tenant` claim accepts a selected one. A replica without it,
   or an earlier one, answers a selected tenant's token with `401`. On
   refresh, a replica without it refuses `tenant_id` with
   `FAILED_PRECONDITION` and the `NOT_ENABLED` detail, leaving the refresh
   token unspent, and an earlier one ignores the field and issues a
   default-tenant token.

**Rolling back.**

- Have clients stop sending `tenant_id` first. Turning
  `GATEWAY_TENANT_SELECTION_ENABLED` off then rejects every outstanding
  selected token at once (`401`); a client refreshes without `tenant_id`,
  and its refresh token still works. Running an earlier release has the
  same effect on selected tokens.
- To migrate down, stop this release's replicas first. The earlier release
  lets any registration capture its domain's signups, verified or not, so
  while 0046 is still in place, and its triggers revoke nothing for it,
  delete the unverified claims of self-service tenants:

  ```sql
  DELETE FROM domains d USING tenants t
   WHERE t.project_id = d.project_id AND t.id = d.tenant_id
     AND t.created_by <> '' AND d.status <> 'verified';
  ```

  0047's down migration drops its trigger; memberships it ended stay
  ended. Then 0046's down migration restores 0041's project-wide triggers. 0045's
  keeps one registration per domain (the verified one, else the oldest) and
  deletes the other claims; each delete fires those triggers, so every agent
  in a project that loses a claim signs in again. 0044's maps `created`
  memberships to `added`. Self-service tenants stay, as claimed tenants with
  their owners.

### Who has to act

- **Services that verify identity's tokens themselves.** If you call
  `pkg/jwt.VerifyAccessToken` with an expected tenant, or otherwise pin the
  `tenant` claim to the default, a token with a selected tenant fails there.
  Nothing changes until a client sends `tenant_id`; before you let clients
  select, accept a non-default `tenant` and authorise on it.
- **Operators who registered a domain and rely on it.** On the earlier
  release any registration captured its domain's signups, verified or not;
  on this one only a verified registration does, or else the latent tenant
  the domain formed. A signup on a domain whose registration is unverified
  when this release starts forms its own latent tenant and is not moved
  later. Find the registrations to act on. Before the upgrade, when
  `tenants.created_by` does not exist yet:

  ```sql
  SELECT d.* FROM domains d
    JOIN tenants t ON t.project_id = d.project_id AND t.id = d.tenant_id
   WHERE d.status <> 'verified'
     AND NOT (d.verification_method = 'email' AND t.status = 'latent');
  ```

  After it, the same query with `t.created_by = ''`, which leaves out the
  claims of self-service tenants, whose admins verify them:

  ```sql
  SELECT d.* FROM domains d
    JOIN tenants t ON t.project_id = d.project_id AND t.id = d.tenant_id
   WHERE d.status <> 'verified' AND t.created_by = ''
     AND NOT (d.verification_method = 'email' AND t.status = 'latent');
  ```

  Each row is one of two kinds:

  - **`dns_txt`.** Make sure the TXT record `CreateDomain` gave you is
    published, then call `VerifyDomain(domain_id)`.
  - **`email`.** `VerifyDomain` does not implement this method, so replace
    the row with a `dns_txt` registration. Delete it (`domains` has no
    row-level security, and no RPC removes a domain):

    ```sql
    DELETE FROM domains
     WHERE project_id = '<project>' AND id = '<domain id>'
       AND verification_method = 'email' AND status <> 'verified';
    ```

    Then call `CreateDomain(tenant_id, domain, verification_method =
    "dns_txt")`, publish its `dns_txt_value` as a TXT record at
    `dns_txt_name`, and call `VerifyDomain` with the new `domain_id`. A
    record published on the earlier release stays valid after the upgrade:
    0045 marks every existing `dns_txt` registration legacy, and such a
    registration keeps accepting the value it was issued.

  Doing this **before the upgrade** is recommended. On the earlier release,
  0041's triggers revoke every agent grant and agent machine in the project
  on the `DELETE` and on each `VerifyDomain`, a failed one included (the
  pending `CreateDomain` insert revokes nothing). Done back to back, in one
  window in which agents can authorize again, that costs one project-wide
  agent sign-out and misplaces no signup. Call `CreateDomain` straight after
  the `DELETE`: the earlier release allows one registration per domain, and
  a signup in between forms a latent tenant that takes it, after which
  `CreateDomain` answers `ALREADY_EXISTS` and the domain can only be
  registered after the upgrade.

  Doing it **after the upgrade** revokes less: 0046 revokes only the agents
  of the users each change governs, and deleting an unverified row revokes
  nothing. But from the moment this release starts until each registration
  is verified, signups on its domain form a latent tenant and stay there;
  invite them to the operator's tenant afterwards.
- **Clients that select a tenant.** Send `tenant_id` only once every replica
  runs this release with `GATEWAY_TENANT_SELECTION_ENABLED` on (Rolling out,
  step 5), read the granted tenant from the access token's `tenant` claim
  rather than assuming the request was honoured. When `RefreshToken`
  refuses, refresh again without `tenant_id` only if the error carries
  `TenantSelectionRefusedDetails`; any other refusal may have spent the
  refresh token, so do not retry it.
- **Embedders with their own stores** (these are `internal/` packages, so
  this matters only to forks). `service.TenantStore` gains
  `CreateOwnedTenant` and `GetTenantStatus`, and its `SetTenantStatus`
  compares and sets (below), so a domain's verification moves a tenant to
  claimed only while it is still latent and a suspension made during a
  verification stands; `service.MembershipStore` gains
  `ListActiveTenantsForUser` and `GetActiveTenantForUser` (through the new
  `UserTenantReader`), which must only return a tenant that is claimed, in
  the given project, with the user's membership active. Both take the
  caller's email domain, `""` unless the email is verified, and must count
  a membership whose source is `domain` only when that domain is one the
  tenant has verified.
  `service.InvitationStore.CreateInvitation` takes a
  `service.InvitationLimits` and must enforce it under a per-tenant lock.
  `service.UserDirectory` is now `GetUserInProject(ctx, projectID, userID)`;
  `service.RepositoryUserDirectory` adapts a `Repository`.
  `service.DomainStore.CreateDomain` must allow several tenants' claims on one
  domain and refuse one only against the same tenant or a verified row.
  `GetDomainByName` is replaced by `GetVerifiedDomain`, which returns only
  the verified row, and `RecordDomainAttempt` must enforce
  `service.DomainAttempt`'s cap under a per-tenant lock.
  `service.MembershipStore` gains `GrantMembership`, which must never lower
  a role, and gives a kept membership whose source is `domain` the granted
  source while leaving any other source as it is. `SetTenantStatus` becomes
  a compare-and-set, `SetTenantStatus(ctx, projectID, tenantID, from, to)
  (bool, error)`, which moves a tenant only while it is in `from`; a domain's
  verification claims a latent tenant with it, and an operator suspends or
  restores one with `AdminSuspendTenant` or `AdminRestoreTenant` (see the
  entry for those RPCs above, and Suspending a tenant).
  `SetDomainStatus` should write nothing when the status is unchanged, and
  must never move a verified domain to another status: a domain stops being
  verified only by being removed. A store you supply
  must be wired for both tenant switches, or `app.New` refuses to start
  with either on.
- **Callers of the middleware constructors.** `middleware.AuthMiddleware`
  and `middleware.SessionAuthMiddleware` take a `middleware.TokenTenants`
  where they took the expected tenant string: `TokenTenants{Default: id}`
  keeps the old check, and setting `Selectable` (a `TenantLookup`, which
  `TenantStore` satisfies through `GetTenantStatus`) also accepts selected
  tenants; `middleware.NewTenantStatusCache` wraps one in the TTL cache.
  `Logger` records failed tenant reads.
- **Callers of `AuthService.RefreshToken`** pass the tenant to select as a
  new third argument, `""` for the default; `AuthService.WithTenantSelection`
  supplies the reader it checks against, and without one (or with `nil`)
  selection is off.

## Next — built with Go 1.26.10 for the `crypto/x509` advisory (no API or schema change)

The image and every CI job build with Go 1.26.10, which fixes GO-2026-6809:
`x509.Certificate.Verify` now distrusts compromised intermediate certificates,
so a chain through one of them fails verification. Identity reaches it on every
outbound TLS connection (OAuth provider token exchange, webhook delivery, SMTP,
SMS and CAPTCHA providers), because `crypto/tls` verifies a server's chain with
it, and in App Attest verification (`pkg/assurance/appattest`). Anyone building
identity or embedding its `pkg/` libraries should build on Go 1.26.10 or later
on the 1.26 line, or on Go 1.27.3 or later: Go 1.27.0 to 1.27.2 lack the fix
too.

v4.23.0 was tagged, but its release stopped at this vulnerability scan, so no
v4.23.0 image or release was published. The next release is the first to carry
the PKCE and `/auth/code` change below, the one change v4.23.0 added.

## Next — bind a hosted sign-in to the app with PKCE, and the `/auth/code` page (migration; `/oauth/start` refuses malformed PKCE parameters (behaviour change); `pkg/oauth.IssueHostedStateToken` signature (Go API); custom repositories must match the code challenge)

An app can now bind the hosted flow's one-time code to itself: it sends
`code_challenge` and `code_challenge_method=S256` to `GET /oauth/start/{provider}`
and redeems with the new `RedeemOAuthCodeRequest.code_verifier` field. An app
that cannot take the callback's redirect (a CLI on a remote server) can name
the new code page, `<identity-origin>/auth/code?state=<app-state>`, as
`return_to`: it shows `<code>#<app-state>` with a copy button for the person to
paste into the app. The page shows only codes bound to a challenge, and a
`state` only when it is 16-64 lowercase hex characters. See the hosted flow in
`docs/oauth.md`, including what PKCE does not protect against there.

Apps that send no challenge are unaffected: their codes redeem without a
verifier, as before. A verifier sent for such a code is refused.

**An app that already sent a challenge is affected.** `/oauth/start` used to
ignore `code_challenge` and `code_challenge_method`. It now binds the code to
a valid S256 pair, so an app that already sent one (a generic OAuth helper
may add PKCE to every authorization URL) must redeem with `code_verifier`, or
`RedeemOAuthCode` answers `Unauthenticated`. Check your apps before
upgrading: drop the parameters, or send the verifier.

An app's verifier must be at least 32 random octets from a cryptographically
secure generator, base64url-encoded, and fresh for every sign-in (RFC 7636
§4.1). Identity checks its alphabet and length, not its randomness.

Operators:

- **Migration.** Postgres `0043_add_oauth_one_time_code_challenge` and SQLite
  `0026_add_oauth_one_time_code_challenge` add `oauth_one_time_codes.code_challenge`
  (`TEXT NOT NULL DEFAULT ''`, a catalog-only change). Rolling back drops it,
  and the outstanding bound codes then redeem without a verifier for the rest
  of their 60 seconds.
- **Roll out before apps rely on it.** While old and new replicas serve
  together, an old replica ignores `code_challenge` at `/oauth/start` and
  consumes a bound code without checking a verifier, and an old replica that
  serves `/oauth/callback` mints an unbound code from a new replica's state
  token, whose verifier a new replica then refuses. Finish the rollout before
  enabling an app that sends a challenge.
- **To offer the code page,** add it exactly to the allowlist, on each host it
  should show codes on, for example
  `GATEWAY_OAUTH_ALLOWED_RETURN_URLS=…,https://auth.example.com/auth/code`. It is
  served only while the hosted flow is enabled. An existing origin, path-prefix
  or wildcard entry that covers identity's own host does not enable it: on a
  host whose exact entry is missing, the page answers 404 and shows no code,
  whichever host the sign-in started on. The page compares the scheme and
  host the request reached, as `X-Forwarded-Proto` and `X-Forwarded-Host`
  report them, the values the provider redirect URI is already built from.
  `/oauth/start` also answers 400, before the person signs in, to a return to
  the code page on its own hostname that lacks the exact entry, an S256
  `code_challenge`, or a `state` the page shows. That check matches the
  hostname on any port, so an app of your own that serves `/auth/code` on
  identity's hostname at another port (a local development setup, say) now
  needs the same exact entry, challenge and hex state, or another path. Leave the page out unless an
  app needs it. A person persuaded to sign in through someone else's start URL
  and hand over the code gives away their account (see `docs/oauth.md`).
- `/oauth/start` now answers 400 to a `code_challenge_method` other than
  `S256`, to either parameter without the other, and to a malformed challenge.
  It used to ignore them.

Embedders: `oauth.IssueHostedStateToken` takes the app's challenge after the
CSRF token. `service.Repository.ConsumeOAuthOneTimeCode` takes the challenge
after the code hash, and a custom repository must consume only on an equal
challenge (the conformance suite checks it).

## Next — export log lines to an OpenTelemetry collector (additive)

The `identity` command can send its log lines to an OTLP/HTTP collector beside
the JSON it writes to its own output. It is off by default: set
`GATEWAY_OTEL_LOGS_ENABLED=true` and `GATEWAY_OTEL_LOGS_ENDPOINT` to the
collector's base URL, and records are posted to `<endpoint>/v1/logs`. They
carry the trace resource's `service.name`, `service.version`
(`GATEWAY_OTEL_SERVICE_VERSION`) and `deployment.environment.name`
(`GATEWAY_OTEL_DEPLOYMENT_ENV`); `OTEL_SERVICE_NAME` and
`OTEL_RESOURCE_ATTRIBUTES` override or add to them. No schema, proto or wire
change, and no operator action is required.

- With the export enabled, an empty or malformed endpoint stops the process at
  start; `Config.Validate` checks it too.
- While the export is on, OpenTelemetry export failures, trace export included,
  are reported as `otel_export_failed` at most once a minute.
- Servers embedding `identityserver` are unaffected; they supply their own logger.
- The internal constant `observability.TracerName` is now `InstrumentationName`,
  since it names the scope of exported log records too.

## Next — the log-only email and SMS senders no longer log message content

`email_disabled_no_transport` and `sms_disabled_no_sender` are written when a
message is dropped: no SMTP server or SMS provider is configured, or every SMTP
provider in the chain failed. They used to carry the full recipient and the
first 240 characters of the body, which for sign-in codes, magic links and
reset links is a live credential. They now carry the redacted recipient
(`a***@example.com`, `+1********67`), the email's subject, and the body's size
(`text_bytes` / `html_bytes`, `body_bytes`); the `preview` field is gone.

Anyone who read sign-in codes from these lines during local development reads
them from a mail catcher or SMS provider sandbox instead. No configuration,
schema or wire change.

## Next — isolate machine challenge and account creation rate limits

`CreateAgentMachineChallenge` now uses the configured
`GATEWAY_AGENT_OAUTH_PROTOCOL_PER_IP` budget instead of accidentally sharing
`CreateAgent`'s signup budget. Rate-limit prefixes match complete path segments,
so distinct RPC names cannot capture one another. Directory prefixes such as
`/scim/v2/` still cover their descendants. No quota, environment variable, schema,
or wire format changes; no operator action is required.

## Next — hosted provider sign-in for agent consent

The agent review page now offers only the current project's enabled hosted
OAuth providers, alongside any enabled password sign-in. Add the exact public
consent page, for example `https://auth.example.com/auth/agent-consent`, to
`GATEWAY_OAUTH_ALLOWED_RETURN_URLS` if provider sign-in should return there.
An existing nonempty allowlist is insufficient unless it actually admits that
page. No allowlist, provider, project or authentication policy is widened.
Hub-shared providers still require the original `project_key` and start on the
configured hub origin.

The browser keeps a short-lived nonsecret login intent in tab session storage;
no access or refresh token is persisted. The one-time code leaves the address
bar before redemption, and the intent is consumed before redemption or refusal.
Provider cancellation returns `access_denied` only after the signed state,
project/provider and browser CSRF binding validate. Invalid state still fails
without redirecting. Sign-in never approves an agent: selection and Allow remain
explicit. Existing password/TOTP behavior is unchanged; the current hosted
redemption response cannot carry a required TOTP challenge, and such sign-ins
fail closed rather than issuing access. There is no schema or proto change.

## v4.19.0 → v4.20.0 — CORS allow-lists accept an exact origin on an application's own scheme (additive); a stored project CORS list that fails closed today can come back (behaviour change)

No schema change and no migration.

- **`GATEWAY_ALLOWED_ORIGINS` and a project's `cors.allowed_origins` accept
  an exact origin on an application's own scheme**, such as
  `app://example-desktop`. A desktop or mobile shell that serves its web
  client from a scheme it registers as standard (an Electron app, or a native
  web view with a custom scheme handler) runs those pages at that origin, and
  its browser engine sends it as their `Origin`. The entry is
  `scheme://host` with a lower-case scheme and a host of lower-case DNS
  labels, and no port, path, trailing slash, query, fragment or userinfo. It
  matches byte for byte, like any exact entry, and the response echoes it with
  credentials. The host must be a DNS name: a placeholder such as `app://-`,
  a host with an underscore, an IP address (`app://127.0.0.1`) and a host
  whose last label is a number (`app://1`, which Chromium sends rewritten as
  `app://0.0.0.1`, or `app://0x7f`) are refused.
  Where the helper that serves a shell's pages defaults to a placeholder, set
  its host name option to a distinctive name instead.
- **Still refused:** `*`, `null` and empty entries; a wildcard on any scheme
  but `https`; any other form of entry on an application scheme; and the
  schemes the URL standards give a meaning of their own (`file:`, `data:`,
  `blob:`, `javascript:`, `about:`, `filesystem:`, `ws:`, `wss:`, `ftp:`),
  whose pages send `null`, the origin of a URL inside them, or an origin every
  local file shares, or which name sockets or pages browsers no longer load;
  and the schemes a browser or a platform keeps for its own pages (`chrome:`,
  `chrome-untrusted:`, `chrome-search:`, `devtools:`, `edge:`,
  `view-source:`, `resource:`, `content:`). An extension's scheme
  (`chrome-extension:`, `moz-extension:`) is accepted. Such an entry fails
  startup in `GATEWAY_ALLOWED_ORIGINS`, and the admin API
  refuses it in a project's list.
- **A misspelled http(s) scheme is still refused.** A scheme one edit away
  from `http` or `https` (`htps://`, `hhttps://`, `httsp://`) is refused as a
  misspelling, not loaded as an application scheme.
- **Logged apart.** The startup line `cors_allowed_origins` lists the
  application-scheme entries of `GATEWAY_ALLOWED_ORIGINS` again under a new
  field, `app_scheme_origins`. Its `origins` field still lists every exact
  entry, these included, so a log reader that expects only http(s) values
  there sees the new schemes too.
- **http(s) entries and patterns are unchanged.** Every
  `GATEWAY_ALLOWED_ORIGINS` that starts today starts unchanged and admits the
  same origins. An entry refused for its scheme (a non-http(s) scheme, an
  upper-case scheme, or none) gets a new message naming the rule it breaks,
  at startup and in the admin API's `InvalidArgument` for a project's list.
  The error code is unchanged. `GATEWAY_OAUTH_ALLOWED_RETURN_URLS` still
  takes http(s) URLs only.
- **A project list that fails closed today can come back.** A stored
  `cors.allowed_origins` holding an entry an older release refused is
  dropped whole, and each resolution logs
  `project_cors_config_invalid_failing_closed`. If every such entry is one
  this release accepts, the upgrade turns the whole list back on, its http(s)
  entries included. Review stored entries that are not http(s) before
  upgrading. Only the Postgres driver serves per-project CORS lists:

  ```sql
  SELECT p.id, o.entry
  FROM projects p,
       jsonb_array_elements_text(
         CASE WHEN jsonb_typeof(p.config_json -> 'cors' -> 'allowed_origins') = 'array'
              THEN p.config_json -> 'cors' -> 'allowed_origins' ELSE '[]'::jsonb END
       ) AS o(entry)
  WHERE o.entry !~ '^https?://';
  ```
- **Why this admits no website.** A browser sets `Origin` itself; page script
  cannot change it. A page loaded over http or https presents that origin,
  a sandboxed or `data:` page presents `null`, and a `file:` page presents
  `null` or, in some shells, `file://` (both refused), so no web page can
  present `app://example-desktop`. Only an application that registered the
  scheme, and loads its own pages from it, does. A non-browser client can
  send any `Origin` whether or not the entry exists. The origin is not an
  application's identity: another application can register the same scheme,
  and a framework's default origin (`capacitor://localhost`) is shared by
  every app built on it. Give a shell a distinctive host.
- **Rolling back:** a release before v4.20.0 refuses an application-scheme
  entry. Remove it from `GATEWAY_ALLOWED_ORIGINS` first, or the older release
  fails startup. A project whose stored `cors.allowed_origins` holds one keeps
  serving on the older release, but its whole per-project list is dropped and
  each resolution logs `project_cors_config_invalid_failing_closed`, and that
  release's `UpsertProjectConfig` refuses the project's whole config until the
  entry is gone (targeted writes, such as OAuth providers and assurance, are
  unaffected). Remove such entries before rolling back.

## v4.18.0 → v4.19.0 — native delegated agent OAuth

The new feature remains off unless `GATEWAY_AGENT_OAUTH_ENABLED=true`. It requires
agent accounts, `GATEWAY_REVOCATION_MODE=session`, an HTTPS origin for
`GATEWAY_JWT_ISSUER` without a path, query, fragment or trailing slash, and
dedicated resource credentials. PostgreSQL migration 0041 / SQLite 0024
add consent, code and refresh-family state plus terminal security fences. Down
migrations erase that state and revoke its usefulness; retain needed audit
evidence before rollback. Ordinary sign-in and legacy human JWT compatibility
are unchanged. A human without a durable SID must sign in normally again only
when beginning this new consent flow.

Native resource registrations can now supply `product` alongside `resource`
and `scopes`; delegated authorization requires it. Existing registrations
without a product remain valid registry metadata but cannot issue grants.
An update advances the registration revision and requires fresh consent.

The four new session RPCs GetAgentAuthorization, DecideAgentAuthorization,
ListAgentDelegations and RevokeAgentDelegation implement explicit human consent
and access management. HTTP publishes only OAuth code+S256 and rotating refresh,
not OIDC. Resources must use authenticated current introspection on every call;
verifying the JWT signature alone is insufficient. See ADR-0016 and the runnable
`examples/agent-delegation` journey before enabling the feature.

## v4.17.0 → v4.18.0 — native public OAuth client registrations

PostgreSQL migration 0040 (SQLite 0023) adds the project-scoped `oauth_clients`
table. It contains public registration metadata only: no client secrets, codes,
tokens or consent. Rolling back drops these registrations; export them before
using the down migration. Existing sign-in and token behavior is unchanged.

Four admin-session RPCs create, read, list and replace native public clients.
Updates require the exact revision and advance it, including disable/re-enable.
Custom `service.Repository` implementations must implement the four OAuth-client
methods with the documented atomic and project-isolation semantics.

This does not enable an OAuth authorization server or agent delegation. No
provider endpoints or discovery claims are added. See the native-client registry
documentation for validation limits and the remaining protocol work.

## v4.16.0 → v4.17.0 — agent accounts; custom repositories must implement ownership and transfer semantics

**Migration 0038** (SQLite 0021) adds `users.kind` (`'person'` or
`'agent'`), `users.owner_user_id` and `users.pending_owner_user_id`, all with
constant defaults (catalog-only), three `NOT VALID` CHECK constraints, and
partial indexes on `(project_id, owner_user_id)` and
`(project_id, pending_owner_user_id)` that index no existing row, plus a
person-only `(project_id, created_at_ms, id)` directory index
(`lock_timeout = 10s`; on timeout confirm `kind` is absent, then
`identity migrate force 37` and `identity migrate`). Every existing account
becomes a person.

For large PostgreSQL deployments, migration 0038 holds `ACCESS EXCLUSIVE`
while building its indexes. To keep those builds outside that lock, first
add the columns, then build the indexes concurrently, outside a transaction:

```sql
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'person',
  ADD COLUMN IF NOT EXISTS owner_user_id TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS pending_owner_user_id TEXT NOT NULL DEFAULT '';
CREATE INDEX CONCURRENTLY IF NOT EXISTS users_project_owner_idx
  ON users (project_id, owner_user_id) WHERE owner_user_id <> '';
CREATE INDEX CONCURRENTLY IF NOT EXISTS users_project_pending_owner_idx
  ON users (project_id, pending_owner_user_id) WHERE pending_owner_user_id <> '';
CREATE INDEX CONCURRENTLY IF NOT EXISTS users_project_created_id_person_idx
  ON users (project_id, created_at_ms, id) WHERE NOT is_anonymous AND kind <> 'agent';
```

Then run `identity migrate`; it reuses those columns and indexes. If a
concurrent build fails, drop its invalid index before retrying. The earlier
anonymous-excluding directory index stays available for callers opting into
agents.

**Migration 0039** (SQLite 0022) adds `agent_creation_receipts` and lifecycle
invalidation triggers. Apply it before running this service version. The table
is scoped by project; PostgreSQL enables and forces row-level security using
`app.current_project_id`, matching the other data-plane tables. Its primary key
is `(project_id, caller_id, request_id)`, with additional owner and subject
indexes. The project FK removes receipts on project deletion; there are no user
FKs because an erased subject must not be recreated by an old request.

**Custom repositories must implement the new atomic
`CreateAgent(context.Context, AgentCreation) (*User, bool, error)` operation.**
The boolean is true only for a newly committed subject. In one transaction or
critical section, recheck current caller/owner eligibility and caller authority,
look up an optional scoped receipt, enforce the owner limit for a new subject,
and commit the subject and receipt together. Do not implement this as a
separate receipt write around `CreateUser`. All calls, including those without
a key, use this operation and share its atomic capacity check.

`CreateAgentRequest.client_request_id` is optional. An empty key preserves
independent creation on every successful call. A nonempty, case-sensitive key
is at most 128 UTF-8 bytes without controls. It is bound to the trimmed name,
avatar URL and resolved owner (an omitted owner is the caller). Matching retries
return the existing subject's current profile without consuming quota or
emitting another creation event; a different normalized payload is
`ALREADY_EXISTS`. Current authority is checked even on a matching retry.

Receipts are permanently invalidated by actual ownership changes, account
revocation/deactivation, merging, erasure, or removal of the caller's admin
role. Reassignment back or reactivation does not restore replay access. Pending
transfer offers and profile edits do not invalidate receipts. Custom stores
must fence these changes atomically across every lifecycle writer. The SQL
triggers cover all user writers; memory applies the equivalent rule under its
mutex. PostgreSQL creation locks caller/owner person rows in ID order before
an existing agent, matching merge's person-before-agent lock order. SQLite
acquires its writer before reading so concurrent connections cannot upgrade a
stale read transaction. The PostgreSQL migration bounds schema lock waits at
10 seconds; creation lock waits remain bounded by the request context.

**Destructive rollback loses retry history.** The down migrations remove the
triggers and receipt table, including invalidation tombstones. They leave agent
accounts intact. After such a rollback, do not replay previously used creation
keys: without their receipts they could create another subject. A normal
application rollback must retain this additive schema and its durable receipts.
Send keyed retries only to a service version implementing this field; retaining
the schema cannot make an older application version retry-safe.
Receipts contain opaque identifiers and a request digest and remain until
project deletion, including after individual account erasure.

- **Custom `Repository` implementations must persist the three new `User`
  fields**, default `Kind` to person, and honor `IncludeAgents` (false by
  default), `OwnerUserID` and `PendingOwnerUserID` identically in `ListUsers`
  and `CountUsers`. Implement `SetAgentOwnership` and `SettleAgentTransfer`
  as conditional, atomic writes that return false on a stale owner or offer,
  and extend `ApplyAccountMerge` to re-point owned agents and pending offers,
  clearing offers that become self-transfers. The service's pure in-memory
  row helpers express those rules; SQL drivers must preserve them within
  their transactions.
- **`CreateAgent` has its own per-IP rate-limit bucket, `agent_create`,**
  using `GATEWAY_RATE_LIMIT_SIGNUP_PER_IP`. Include that bucket in monitoring.
- **Agent accounts (new, off by default).** A non-human account a person
  owns, with no way to sign in. `CreateAgent`, `ListAgents`, `UpdateAgent`,
  `TransferAgent`, `CancelAgentTransfer`, `DeactivateAgent`,
  `ReactivateAgent` and `DeleteAgent` serve the owner and a project admin,
  and `AcceptAgentTransfer`, `DeclineAgentTransfer` and
  `ListIncomingAgentTransfers` serve a transfer's recipient, once
  `GATEWAY_AGENTS_ENABLED=true`
  (new, default `false`); until then each answers `FAILED_PRECONDITION`.
  At most `GATEWAY_AGENTS_MAX_PER_OWNER` (new, default 25, 1 to 500; 0
  selects the default and anything else outside the range is refused at
  boot) per owner. See *Agent accounts* in the docs and
  [ADR-0014](./adr/0014-agent-accounts.md).
- **A transfer is an offer the recipient accepts.** `TransferAgent` sets the
  agent's `pending_owner_user_id`; ownership moves only on
  `AcceptAgentTransfer`, which checks the recipient's limit then. The agent
  stays with its owner meanwhile. An offer or an answer that raced a change
  (the agent changed hands, or the offer was cancelled or replaced) is
  refused with `PERMISSION_DENIED`; re-read and retry. A project admin's transfer of an orphan
  (an agent whose owner was deleted) takes effect at once, with no
  acceptance, because nobody is left to hand it over.
- **An agent is admitted as its owner is.** In an `allowlist` or `closed`
  project, under a deny rule, or with `GATEWAY_IDV_REQUIRED`, an agent's
  refresh is judged by its owner's address and verification.
  With `GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL`, the owner must also have a
  proven address. A refused agent refresh preserves its refresh token and,
  under session revocation, ends its access session until a fresh rotation.
- **`User` gains `kind`, `owner_user_id` and `pending_owner_user_id`.** Every existing account
  reports `USER_KIND_PERSON`. A client that treats every user as a person
  should check `kind` before showing an account as one.
- **An access token issued to an agent carries `"kind": "agent"`.** No path
  issues one from outside the service yet (delegation is follow-up work). A
  person's token carries no `kind`, so verifiers see no change.
- **The admin `ListUsers` leaves agents out** unless the new
  `include_agents` is set. The directory lookup and SCIM never return them.
- **Webhook payloads for an agent carry `kind` and `owner_user_id`**, and
  `pending_owner_user_id` while a transfer is pending. A person's payload
  is unchanged.
- **Deactivating or deleting a person also revokes their agents' sessions**,
  and an agent's token is refused at refresh while its owner is not active.
  Deleting a person does not delete their agents: an admin transfers (at
  once) or deletes them (`ListAgents` with the deleted owner's id finds them).
- **Merging moves the retired account's agents to the survivor**, and
  transfers offered to it now wait on the survivor. An agent
  account cannot itself be merged.
- **The admin `UpdateUser` refuses an agent**; edit one with `UpdateAgent`.
- **Eleven new audit event types:** `agent_created`, `agent_updated`,
  `agent_transfer_requested`, `agent_transferred`,
  `agent_transfer_declined`, `agent_transfer_cancelled`,
  `agent_deactivated`, `agent_reactivated`, `agent_deleted`,
  `agents_listed`, `agent_sign_in_refused`.

## v4.15.0 → v4.16.0 — sign-in hardening follow-ups (behaviour changes); `GATEWAY_RATE_LIMIT_QR_POLL_PER_IP` and `gate` on `login_locked` audit rows (additive); `Repository.DeletePasskeyCredential` (custom repositories must add it)

No schema change and no migration.

### QR sign-in (behaviour changes)

- **A refused QR poll is audited at its own gate, paced (behaviour change).**
  A `PollQrLogin` refused for an unverified address or a lockout leaves the
  hand-off approved, so the device replays the refusal on every poll, and each
  poll wrote a row. The `login_failure` row (`reason: email_not_verified`) of
  a refused poll now carries `gate: qr_poll` instead of `gate: sign_in`, and
  its `login_locked` row carries `gate: qr_poll` (see below). Both are written
  at most once per account and reason per 10 minutes per replica, like a
  refused refresh. Every poll is still refused. Alerting that counted QR
  refusals under `gate: sign_in` should add `qr_poll`.
- **An account that could not sign in cannot approve a QR hand-off (behaviour
  change).** `ApproveQrLogin` with `approve: true` is refused, with the codes a
  sign-in uses, when the approving account is deactivated, has a pending
  invitation, is locked by failed sign-ins (`resource_exhausted`, audited as
  `login_locked` with `gate: qr_approve`), or is unverified while identity
  verification is required; the hand-off stays `pending`. A locked approver
  keeps its access token and can repeat the approval, so its `login_locked`
  row is written at most once per account per 10 minutes per replica, like a
  refused poll's. An approver whose account no longer exists gets
  `not_found`. Rejecting (`approve: false`) is unchanged. The poll still
  re-checks the account at collection.
- **An approved QR hand-off can be collected for 30 seconds past its window
  (behaviour change).** v4.15.0 made an approved hand-off expire with
  `GATEWAY_QR_LOGIN_EXPIRY_SECONDS` like a pending one, so an approval landing
  in the device's last poll interval was reported `expired`. `PollQrLogin` now
  collects an approved hand-off until 30 seconds after the window; a pending
  one still expires at the window, and approval itself must still happen
  within it. Clients should poll more often than every 30 seconds.
- **QR sign-in RPCs are rate-limited per client IP (behaviour change).**
  `InitiateQrLogin` now counts against `GATEWAY_RATE_LIMIT_LOGIN_PER_IP` (its
  own budget of that size), and `PollQrLogin` against the new
  **`GATEWAY_RATE_LIMIT_QR_POLL_PER_IP`** (default 120 per
  `GATEWAY_RATE_LIMIT_WINDOW_SECONDS`; 0 disables it; negative refused at
  boot). An over-limit call gets HTTP 429 with a `Retry-After` header, which
  Connect clients report as `unavailable`, as for the other per-IP limits.
  A client polling faster than every half second from one address, or many
  devices behind one NAT, should poll less often or raise the limit. Like the
  other sign-in limits, these are enforced on the HTTP surface only; a host
  serving identity through `RegisterGRPC` must apply its own.

### Audit

- **`login_locked` rows name the gate that refused (additive).** A
  `login_locked` row now carries a `gate` detail, as a refused session's
  `login_failure` row already did: `sign_in` for a sign-in by any method,
  `refresh` for a refresh, `qr_approve` for a QR approval, `qr_poll` for a QR
  poll. Rows written before the upgrade have no `gate`. Filter on it to tell
  a lockout replayed through a refresh or a QR approval or poll, which is
  paced, from a sign-in attempt, which is audited every time.

### Proving an address voids credentials added while the proof runs (behaviour change)

- The first proof of an unverified account's address (a verified provider
  sign-in, an emailed sign-in code, or a verification link for an address a
  provider claimed) now also voids credentials added *while the proof runs*:
  it clears whatever password the account holds when it marks the address
  verified (not only one it saw earlier), and lists the account's passkeys
  again after that write, deleting any that escaped the first listing and
  ending the account's sessions.
- `CompletePasskeyRegistration` on an account whose address was unverified
  when the call began now re-reads the account after storing the passkey. If
  the address was proven in the meantime, the passkey it just stored is
  deleted and the call fails with `unauthenticated` ("the account's address
  was proven while registering; sign in again"), audited as `passkey_added`
  with `success=false` and `reason=address_proven_while_registering`. Clients
  should prompt the user to sign in again and register the passkey once
  more. This mirrors what `LinkIdentity` already does for provider links.
  Only that one passkey is withdrawn: passkeys the account registered earlier
  are left to the proof, so a verification link, which voids none, keeps
  them. If the re-read fails, the new passkey is deleted the same way and the
  call fails with `unavailable`; if the account was deleted meanwhile, it
  fails with `not_found`.
- Custom `Repository` implementations must add
  `DeletePasskeyCredential(ctx, userID, credentialID)`: delete the one
  passkey with that WebAuthn credential id, only when `userID` owns it, and
  return `ErrNotFound` when no row matches. No migration is needed.
- The `unproven_credentials_voided` audit event's `password_cleared` field
  now reports whether the verified write actually cleared a password. A
  proof racing another proof of the same address no longer reports a
  password the other one already cleared.
- In `GATEWAY_REVOCATION_MODE=ttl` (the default), an access token minted
  before the proof stays valid for the rest of its lifetime (at most 15
  minutes) and can still add a passkey or provider link after the proof
  completes. Deployments that need that window closed should use
  `GATEWAY_REVOCATION_MODE=session`, where the proof's session revocation
  also ends those access tokens.

### Credential mail and linking

- **Credential emails sent in the background are capped (behaviour
  change).** Password-reset, email sign-in code and magic-link mails now run
  at most 128 at once per instance. A request arriving while all 128 are in
  flight still gets its usual answer, but its mail is dropped. Every drop is
  counted in the new **`identity_email_send_dropped_total{op}`** metric
  (`op` is `password_reset`, `email_login_code`, `magic_link` or
  `email_verification`); alert on it to learn when mail is being shed. The drops are also logged as
  `email_send_dropped_at_capacity` (WARN), at most once per `op` per minute,
  with the number `dropped` since that `op`'s previous line.
- **The verification email a refused sign-in or QR poll sends goes out in
  the background (behaviour change).** With
  `GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL` on, a sign-in or `PollQrLogin`
  refused for an unverified address sends a verification email, throttled
  per address by `GATEWAY_EMAIL_SEND_COOLDOWN_SECONDS`. It used to send inline
  before answering; it now sends like the other credential mail, under the
  same cap (`op` `email_verification`), and a refusal whose resend is
  throttled no longer reads the account again. The refusal is unchanged.
- **`SynchronousEmailSend` is for tests only.** With
  `identityserver.Options.SynchronousEmailSend` set, reset, code and
  magic-link responses take as long as the account lookup and send they
  trigger, so their timing tells a caller whether an address has an account.
  Leave it false in any deployment.
- **`LinkIdentity` on an account deleted mid-call returns `not_found`
  (behaviour change).** It returned `unauthenticated` ("the account's address
  was proven while linking") and wrote an `identity_linked` failure row with
  reason `address_proven_while_linking`; it now writes no such row.

## v4.14.0 → v4.15.0 — sign-in hardening (behaviour changes); an `email_unverified` and an `unproven_credentials_voided` audit event (additive)

No schema change and no migration. `password_reset_tokens.email`, empty until
now, records the address a reset link was mailed to (see below).

### A GitHub sign-in needs a verified GitHub address (behaviour change)

- **A GitHub sign-in needs a verified address from `/user/emails`
  (behaviour change).** When GitHub listed no verified address, or
  `/user/emails` could not be read (a token without the `user:email`
  scope), the sign-in fell back to the profile's public email, which GitHub
  lets a user set to any address without proving it, and treated it as
  verified. That sign-in is now refused with `unauthenticated`. A user who
  hits this verifies an address at GitHub and signs in again. The verified
  primary address is still preferred, then the first verified one.

### A QR sign-in checks the account before completing (behaviour change)

- **A QR sign-in runs the account checks every sign-in runs, before it
  consumes the hand-off (behaviour change).** `PollQrLogin` issued a session
  to an approved hand-off whatever the approving account's state: a
  deactivated, invited or locked account still signed the device in. Now:
  - It is refused with the codes a passkey sign-in gets:
    `failed_precondition` for a deactivated account, a pending invitation or
    (with identity verification required) an unverified identity, and
    `resource_exhausted` for an account locked by failed sign-ins (the
    approver has already signed in, so naming the lock reveals nothing). This
    differs from `PasswordLogin`, which during a lockout now answers
    `unauthenticated` like an unknown address. The access-policy and
    verified-email refusals are unchanged.
  - A refused poll leaves the hand-off approved instead of spending it, so
    once the account is eligible (its address verified, say) the device's
    next poll completes without a new QR code.
  - An approved hand-off now expires at the end of its window
    (`GATEWAY_QR_LOGIN_EXPIRY_SECONDS`) like a pending one; a poll after it
    reports `expired`.

### A password-reset link works only while the account holds the address it was issued for (behaviour change)

- **A reset link is bound to the address it was mailed to (behaviour
  change).** `ConfirmPasswordReset` used to reset the password of the
  account the token named, whatever address the account held by then. Once
  the account holds another address (after `ConfirmEmailChange` or a SCIM
  write), a link mailed to the old one is refused with `unauthenticated`,
  exactly as an invalid link, and spent; request a new one. Another spelling
  of the same mailbox still resets. A reset token from `ResetUserPassword` is
  bound to the address the account held when the admin issued it.
- **Reset links issued before the upgrade stop working** for every account
  with an email address. They carry no address, so they cannot show the
  account still holds one, and are refused the same way. Users with an outstanding link request a new one; an admin
  re-issues a `ResetUserPassword` token.

### A refused hosted OAuth callback redirects to `return_to` with an error code (behaviour change)

- **A refused hosted OAuth sign-in returns to the app (behaviour change).**
  `/oauth/callback/{provider}` answered every failure with a bare `400` on the
  identity origin. Once the signed state token verifies, a refused sign-in is
  now 302-redirected to `return_to?error=<code>` (no `code` parameter):
  `email_not_verified`, `account_disabled`, `account_locked`, `access_denied`,
  `temporarily_unavailable` or `server_error` — see
  [callback errors](oauth.md#callback-errors). A page at `return_to` that
  only looks for `code` should handle `error`. A callback whose state token
  or CSRF cookie does not verify still answers `400`.

### A password sign-in into an account with no password is refused as for an unknown address (behaviour change)

- **`PasswordLogin` no longer says an account has no password (behaviour
  change).** A password sign-in into an account created through a provider or
  passwordless sign-in answered `failed_precondition` ("no password set for
  this account") without checking anything, which told any caller the account
  exists. It now gets the `unauthenticated` "invalid email or password" an
  unknown address gets, after the same password-check cost. A client that
  showed "sign in with your provider" on that error can offer the provider
  and passwordless options, and password reset, beside every
  invalid-credentials message instead. `ChangePassword` and the other
  signed-in calls still return `no password set`.

### `RequestPasswordReset` returns before the account is looked up or mailed

- **`RequestPasswordReset` no longer waits on the reset mail.** It looked up
  the account and minted and mailed its reset link before answering, so a
  request for an existing account took measurably longer than one for an
  unknown address. That work now runs off the request, as the passwordless
  code and magic-link requests already do; the answer is unchanged (always
  success), and a send failure is logged as before.

### A password sign-in during lockout is refused as for an unknown address (behaviour change)

- **`PasswordLogin` no longer says an account is locked (behaviour change).**
  After `GATEWAY_LOGIN_MAX_FAILED_ATTEMPTS` failures it answered
  `resource_exhausted` ("account temporarily locked") before checking the
  password, so anyone could confirm an address has an account by failing
  against it a few times. It now gets the `unauthenticated` "invalid email or
  password" an unknown address gets, after the same password-check cost. The
  lockout itself is unchanged: the correct password is still refused until
  `GATEWAY_LOGIN_LOCKOUT_SECONDS` pass, the `login_locked` audit event is
  still written, and a password reset still lifts it. A client that showed a
  "locked, try later" message should mention password reset beside every
  invalid-credentials message instead. Paths that check lockout after the
  credential is proven (refresh, the required password change) still return
  `account temporarily locked`.

### A refresh refused over the account's state ends its access token under `GATEWAY_REVOCATION_MODE=session`; a replayed refused refresh is audited once per window; a refresh refused over a lockout keeps its token (behaviour changes)

- **A refresh refused over the account's own state revokes its session
  (behaviour change, `GATEWAY_REVOCATION_MODE=session` only).** A refresh
  refused because the account's address is unverified (with
  `GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL`) or because the account is no longer
  active (deactivated, suspended, back to invited, or failing a required
  identity verification) left the access token issued with that refresh
  token working until its natural expiry. That session is now revoked, so
  the access token is rejected at its next session check (within
  `GATEWAY_SESSION_CACHE_TTL_SECONDS` on other replicas).
  - An unverified account keeps its refresh token, which rotates into a new
    session once the address is verified, but a client can no longer call
    `SendEmailVerification` with the old access token after the refusal:
    send the user to sign in again, which is refused but mails a
    verification link.
  - A refresh refused because the account is locked out after failed
    sign-ins, or by a transient failure, does not revoke the session: a
    lockout can be triggered by anyone guessing at the password.
  - `GATEWAY_REVOCATION_MODE=ttl` (the default) is unchanged.
- **A refused refresh is audited once per window, not on every replay
  (behaviour change).** A refresh refused because the account's address is
  unverified or because it has no date of birth on file
  (`GATEWAY_AGEGATE_REQUIRE_DOB`) keeps its token, so a client could replay it
  without limit and write one `login_failure` row per replay. Each account's
  refused refresh is now recorded at most once per 10 minutes for each reason
  (`email_not_verified`, `dob_required`) on each replica; every replay is
  still refused the same way. Refused sign-ins are recorded every time.
  - The `dob_required` row now carries `gate` (`sign_in` or `refresh`), as
    `email_not_verified` does. Alerting that counts refused refreshes counts
    accounts per window, not attempts.
- **A refresh refused because the account is locked out keeps its refresh
  token (behaviour change).** The lockout was checked after the refresh token
  was consumed, so the refusal burnt the token, and the retry a client makes
  on a failed refresh was taken for refresh-token replay: every refresh token
  the account held was deleted and, under `GATEWAY_REVOCATION_MODE=session`,
  every session revoked. Anyone guessing at an account's password until it
  locked could sign it out on every device. The lockout is now checked before
  the token is consumed: the refresh is still refused with the same error,
  but the token survives, a retry is refused the same way rather than
  treated as a replay, and the token rotates normally once the lockout ends.
  - A client that discarded its session on the lockout refusal can now keep
    the refresh token and retry after the lockout instead of sending the user
    back to sign in.
  - Like the other refusals that keep the token, its `login_locked` row is
    recorded at most once per 10 minutes per account on refresh (on each
    replica); a locked-out sign-in is still recorded every time.
  - Refreshes refused because the account is deactivated, suspended, back to
    invited or failing a required identity verification are unchanged: they
    still spend the refresh token and, under `GATEWAY_REVOCATION_MODE=session`,
    end its session.

### An `email_unverified` audit event (additive)

- **A SCIM write that leaves an email unverified is audited.** A SCIM `PUT`
  or `PATCH` that moves an account to another mailbox, and so leaves its
  email unverified, now records an `email_unverified` audit entry: actor
  `system:scim`, target the account, details `source: scim` and
  `was_verified` (whether the account read verified before the write). The
  entry never carries the address. A consumer that rejects unknown audit
  event types should accept it.
- `account_merged` and `email_canonicalized` entries no longer log an
  `audit_unknown_event_type` warning when they are written.

### A proof of an address that cannot void the credentials added before it fails the sign-in; a verification link voids what was added to an account a tagged provider address claimed; a link added while the address is being proven is voided too (behaviour changes)

- **A proof of an address that cannot void the credentials added before it
  fails the sign-in (behaviour change).** When a passwordless email code or
  magic link, or a provider sign-in, first proves an account's address,
  identity voids the password, passkeys and provider links added while it
  was unproven. If the store failed while doing so, the sign-in used to
  succeed and verify the address anyway, leaving what it could not void.
  It now fails with `unavailable` and leaves the address unproven, so the
  next proof voids them; start the sign-in again.
- **The voided credentials have their own audit event.** That cleanup was
  recorded as `password_changed` (reason
  `planted_credentials_cleared_on_external_email_verification`), even when
  no password was cleared. It is now `unproven_credentials_voided`, with the
  proof `method` (`passwordless`, `oauth` or `verification_link`) and
  `password_cleared`, `passkeys_cleared` and `provider_links_cleared`; each
  voided provider link is still recorded as `identity_unlinked`. Update any alert or report that
  keyed on the old `password_changed` reason.
- **A verification link voids what was added to an account a tagged
  provider address claimed (behaviour change).** An account created, or an
  anonymous account upgraded, through a provider that asserted a `+tag`
  address outside Gmail holds the untagged address unproven, and whoever
  signed in that way may not own that mailbox. Redeeming the
  `SendEmailVerification` link for such an account now voids what was
  added while the address was unproven, as a sign-in proof does: the
  password, the passkeys and every provider link except one whose provider
  asserted the account's own address, with its sessions revoked and
  audited as `unproven_credentials_voided` with `method:
  verification_link`. The owner then signs in with an email code or link,
  or sets a password through `RequestPasswordReset`, and links the provider
  again while signed in. On any other account the verification link still
  keeps every credential: it completes the sign-up that set them. If the
  voiding cannot be done, `VerifyEmail` fails with `unavailable` and the
  link is not spent; redeem it again.
  - Provider links now record the address the provider asserted, `+tag`
    included, where sign-in and anonymous upgrade recorded it without the
    tag. `ListLinkedIdentities` shows that spelling for links made from
    now on. A link recorded before this release cannot be told apart, so an
    account it claimed keeps its credentials on a verification link; a
    sign-in proof still voids them.
- **A provider link added while the address is being proven is voided too
  (behaviour change).** A `LinkIdentity` call already in flight when an
  account's address was first proven could insert its link after the proof
  had listed the links it voids. The proof now lists them again once the
  address is marked verified, and `LinkIdentity` on an account whose
  address was unproven when the call began withdraws its link and fails
  with `unauthenticated` if the address was proven before its insert
  landed; sign in again and link the provider.

## v4.13.0 → v4.14.0 — a provider sign-in verifies only the address it asserted; a verification link proves only the address it was mailed to; a SCIM email change to another mailbox unverifies; proving an address voids provider links added before it; a tagged provider address cannot sign in to an existing account; no session or refresh for an unverified address on any path (behaviour changes); an `email_verified` access-token claim (additive)

No schema change and no migration.

- **A provider sign-in verifies an account's email only when the provider
  asserted that address (behaviour change).** Before, every OAuth sign-in
  marked the account's email verified and voided a password or passkey set
  while it was unverified, whatever address the provider asserted. Now:
  - An account found by its linked provider id whose stored address differs
    from the provider's, or that has no address (a username account), keeps
    its verified state, its password and its passkeys.
  - A new account, or an anonymous account upgraded through a provider,
    created from a `+tag` address outside Gmail (stored without the tag)
    starts unverified: a dropped tag is provably the same mailbox only at
    Gmail.
  - Consequence: `GetUser`, `LookupUsers` and webhooks report such accounts
    unverified, and with `GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL` the directory
    hides them. Offer them the email-verification flow
    (`SendEmailVerification`) if you gate features on a verified email.
- **A verification link proves only the address it was mailed to (behaviour
  change).** `VerifyEmail` used to mark the account's current address
  verified whatever address the link was sent to. Once the account holds
  another address (after a SCIM write, say), a link mailed to the old
  one is refused with `unauthenticated` and spent; send a new one. Another
  spelling of the same mailbox still verifies.
- **A SCIM email change to another mailbox unverifies the email (behaviour
  change).** A SCIM `PUT` or `PATCH` that changes an account's email to
  another mailbox kept the account's verified state, though nobody had
  proven the new address. The email is now unverified (`email_verified_at`
  cleared) until its owner verifies it, and the account address that spells
  the old email is released; a new one is issued at the account's first
  session after the new email is verified. A change that keeps the same
  mailbox (letter case, or Gmail dots and `+tag`) keeps it verified. SCIM
  stores an email without its `+tag`, so an account stored with a tag
  outside Gmail reads unverified after its next SCIM write too.
  - With `GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL` (on by default) the
    directory hides the account and its sign-ins and session refreshes are
    refused (see the next entry), until the new email is verified. A bulk
    identity-provider email or domain migration does this to every account
    it moves; plan to have those users verify.
  - The way to verify that keeps the user's credentials is
    `SendEmailVerification` and the link it mails. A passwordless email
    code or magic link, or a provider sign-in, also verifies the address,
    but as the first proof of an unverified address it voids the account's
    password and passkeys and ends its sessions.
- **`GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL` now holds on every path that
  issues a session (behaviour change, flag on only).** The flag promised no
  session for an account with an unverified address, but only sign-up,
  password sign-in and the anonymous upgrade checked it. Now:
  - A passkey sign-in, a provider sign-in, a QR sign-in, or a later
    sign-in step (TOTP, required password change, date of birth) into an
    account whose address is unverified is refused with
    `failed_precondition` (`email verification required`), audited as
    `login_failure` with `reason: email_not_verified` and
    `gate: sign_in`, and sent a verification email
    (best-effort, throttled). A sign-in that itself proves the address
    (a passwordless email code or magic link, or a provider asserting the
    account's own address) still succeeds.
  - A refresh for such an account is refused the same way (audited with
    `gate: refresh`), without an email, so a session issued before the
    address became unverified (for example by a SCIM email change) cannot be
    renewed. The refusal comes before the refresh token is consumed: a
    client retrying it gets the same error rather than a replay that signs
    the account out everywhere, and the token works again once the address
    is verified through `SendEmailVerification` and its link (a passwordless
    code, magic link or provider sign-in, as the first proof, ends the
    account's sessions instead). A client that gets this error from
    `RefreshToken` should stop retrying and ask the user to verify: call
    `SendEmailVerification` while its access token is still valid (under
    `GATEWAY_REVOCATION_MODE=session` the refusal ends it), or else
    send the user to sign in again, which is refused but mails a
    verification link. Each refused refresh is one `login_failure`
    row with `gate: refresh`; exclude those from failed-sign-in alerting
    during a bulk email migration.
  - Sessions that exist at upgrade for accounts with an unverified address
    (an accepted invitation, a passkey or provider account) cannot be
    renewed: they end at their next refresh (an access token already issued
    under `GATEWAY_REVOCATION_MODE=session` lasts until its session is
    revoked). When upgrading with the flag on, expect those users to be
    asked to verify.
  - `AcceptInvitation` for an unverified invitee activates the account and
    returns the user with empty tokens, as `PasswordSignup` does, and sends
    a verification email; the invitee signs in once it is redeemed. The
    invitation token is shown to the inviting admin, so redeeming it does
    not prove the address.
  - An anonymous upgrade through a provider whose address does not carry
    to the stored one (a `+tag` outside Gmail) is held like a typed
    address: the promoted account comes back with empty tokens, a
    verification email is sent, and the anonymous session ends.
  - Username and anonymous accounts, which have no address to verify, are
    unaffected, as is every path with the flag off.
- **Proving an account's address voids provider links added before it
  (behaviour change).** When a passwordless email code or magic link, or a
  provider sign-in, first proves an account's address, identity already
  cleared the password and passkeys set while it was unproven. It now also
  deletes every provider link but the one signing in, each audited as
  `identity_unlinked` with
  `reason: planted_link_cleared_on_external_email_verification`, and revokes
  the account's sessions. A user who had linked a provider to their own
  unverified account links it again: a provider asserting the account's own
  address does so on its next sign-in, any other through `LinkIdentity`
  while signed in.
- **A tagged provider address no longer signs in to an existing account
  (behaviour change).** A provider sign-in whose address reaches an existing
  account only by dropping a `+tag` outside Gmail (`someone+x@example.com`
  for `someone@example.com`) does not prove that account's address. It is
  now refused with `unauthenticated` (audited as `login_failure` with
  `reason: provider_address_does_not_prove_account`) instead of signing in
  and linking. The account's owner links such a provider with
  `LinkIdentity` while signed in; a provider account already linked keeps
  signing in by its provider id.
- **Access tokens carry an `email_verified` claim (additive).** Every access
  token that carries an `email` now also carries `email_verified`: `true`
  only when the account's owner proved control of the mailbox in `email`
  (that address or another spelling of the same mailbox: a verification
  link, a passwordless email code or magic link, a passkey sign-up code, or
  a provider asserting that same mailbox), `false`
  otherwise. It is absent when `email` is (anonymous and username-only
  accounts). The value is read from the account at every issue, refresh
  included. With `GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL` on (the default) no
  session is issued for an unproven address (see the entry above), so
  `false` appears on a named account's token only with the flag off.
  Verifiers that ignore unknown claims are unaffected; one that
  gates on a proven address should require `email_verified: true` and treat
  a token without the claim, minted by an earlier release and still within
  its lifetime after the upgrade, as unproven. `pkg/jwt.Claims` gains the
  `EmailVerified` field, parsed on verify.

## v4.12.2 → v4.13.0 — sign-in stores emails in canonical form and `identity repair-emails` merges duplicate accounts (behaviour changes); an optional `iss` claim and per-project token audience

No schema change and no migration.

- **Tokens can name their issuer and their project (additive, off by
  default).** Every project of a deployment signs with the deployment's
  keys, so a signature alone does not say which project a token belongs to.
  `GATEWAY_JWT_ISSUER` adds an `iss` claim to every token identity mints, so
  a verifier can pin who minted it. `GATEWAY_JWT_PROJECT_AUDIENCE=true` adds
  the minting project's id to the token's `aud`, next to `GATEWAY_JWT_AUDIENCE`
  when that is set, so a verifier serving one project can refuse another
  project's token with a standard audience check. `aud` is always a JSON
  array and, with both set, holds two values, and a token minted without
  `GATEWAY_JWT_AUDIENCE` now carries an `aud`: a verifier must check that its
  own value is a member, not read the first entry or require a string. The
  settings isolate projects only once each verifier expects its own project
  id as the audience and pins `iss`; identity's `pkg/jwt` verifier does not
  check `iss` itself, so compare `Claims.Issuer` in your code.
- **`pkg/emailaddr` gains `Mailbox`** (the canonical form, and whether a
  mailbox is left once a `+tag` is dropped), and `SameMailbox` is false
  unless both addresses are mailboxes: two empty or tag-only addresses are no
  longer "the same mailbox".
- **A sign-in stores the account's email in canonical form (behaviour
  change).** An account stored under another spelling of its mailbox (a
  dotted Gmail address, capitals or a `+tag`, saved by a release before every
  write path canonicalized, or by SCIM before v4.9) was found only by that
  spelling: a code or password sign-in with the canonical spelling created a
  second account, and `LookupUsers` never found it. Now every token identity
  issues for such an account, at a sign-in (a provider sign-in that finds the
  account by its provider id included) or at a refresh of an older session,
  first moves the stored email to the canonical form. It keeps the email's
  verified state: the canonical form is the same mailbox, the one sign-in
  already treats it as. Two spellings are left as they are, because the
  account's proof does not carry over to the canonical form: one with no
  mailbox left once its `+tag` is dropped (`+x@example.com`), and one whose
  `+tag` outside Gmail would be dropped (some providers deliver a `+tag` to
  another mailbox). SCIM-provisioned accounts are rewritten like any other,
  as a SCIM `PUT` or `PATCH` already does. Consequences:
  - The access token's `email` claim, `GetUser` and `LookupUsers` carry the
    canonical spelling from then on. Key your records on the user id (`sub`),
    not on the email; to compare an email you stored, canonicalize it with
    `pkg/emailaddr` (below).
  - No `user.updated` webhook is emitted for the rewrite. The audit log
    records `email_canonicalized` (`source`: `sign_in`, or `session` for a
    refresh) without the address.
  - When an account merged into this one still holds the canonical spelling,
    it gives it up: its email is cleared and marked unverified.
  - When another live account holds the canonical spelling (two accounts for
    one mailbox), nothing is rewritten; each sign-in logs
    `email_canonical_form_held` (warning) with the account id, and
    `identity repair-emails` below merges the pair or tells you why not.
  - The rewrite keeps no copy of the old spelling. If you need one, list the
    accounts the query under [One email comparison rule](#one-email-comparison-rule)
    finds before upgrading.
- **`identity repair-emails` repairs the rest, once.** Accounts that never
  sign in keep their old spelling, and a sign-in never merges. Run the
  subcommand with the server's environment after upgrading. Plain
  `identity repair-emails` is a dry run: it logs one
  `identity_repair_emails_item` line per mailbox that holds a non-canonical
  spelling (account ids only, never addresses) and an
  `identity_repair_emails_done` summary. `identity repair-emails --apply`
  then does exactly what the dry run listed, in every project:
  - one account under a non-canonical spelling: its email is rewritten;
  - two active accounts of one **Gmail** mailbox, **both with a verified
    email**, neither managed by an identity provider (SCIM), exactly one
    linked to a sign-in provider (Google, Apple, …): merged into the
    provider-linked account under every rule of `MergeUsers`, audited as
    `account_merged` (`source: email_repair`, no actor), announced to the
    person with the merge notice and emitted as `user.merged`; then the
    survivor's email is rewritten;
  - anything else — an unverified account (it may not be the mailbox
    owner's), a `+tag` difference outside Gmail (it may be another person's
    mailbox), a spelling the sign-in rewrite also leaves (above), more than
    two accounts, an inactive account, both or neither provider-linked, a
    pair the merge rules refuse, or a canonical spelling held by an account
    merged into a different one — is logged with its reason and left for
    `MergeUsers`.

  Turn webhooks on first if your applications keep data under user ids: the
  run delivers the `user.merged` events it queues before it exits, even when
  it stops part-way, waits up to five minutes for them, and exits 1 if any
  is still queued or was abandoned after the retry policy's last attempt
  (`identity_repair_emails_events_undelivered`); a re-run does not re-emit
  them, so deliver those by hand. With
  webhooks off it logs `identity_repair_emails_without_webhooks`. A run that
  completes exits 0, skips included; a store failure on a mailbox exits 1
  and leaves that mailbox for the next run. Running it again lists only the
  skipped mailboxes. It replaces the manual SQL under
  [One email comparison rule](#one-email-comparison-rule). Take a database
  backup before `--apply`: a merge cannot be undone.
## v4.12.1 → v4.12.2 — the recent-sign-in window for merging is capped (behaviour change); Go 1.26.9 for the net/http and http2 advisories; `pkg/emailaddr`

No schema change and no migration.

- **`GATEWAY_ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS` must be at most 3600.**
  A larger value let an hours-old session count as a recent sign-in, and is
  now refused at boot. A deployment that never set it, or set it within the
  range, sees no change. Lower a larger value before upgrading, or the new
  version will not start.
- **Merging relies on webhooks.** A merge retires an account, and
  applications learn about it only through the `user.merged` event: before
  turning on `GATEWAY_ACCOUNT_MERGE_ENABLED`, turn on
  `GATEWAY_WEBHOOKS_ENABLED` and subscribe every application that keeps data
  under user ids to `user.merged`; the admin `MergeUsers` announces its merges
  the same way. Identity already logs `account_merge_without_webhooks` at boot
  (since v4.12) when self-service merging is on and webhooks are off.
- **Built with Go 1.26.9 and `golang.org/x/net` v0.60.0** (with `x/crypto`
  v0.57.0, `x/sync` v0.23.0, `x/sys` v0.48.0 and `x/text` v0.42.0), which fix the
  `net/http` and http2 advisories GO-2026-6609 to GO-2026-6613 and
  GO-2026-6617. The published image carries the fix; anyone building identity
  or embedding its `pkg/` libraries should build on Go 1.26.9 or later.
- The graph `SearchNodes` query on Postgres matches usernames as well as
  emails and names (internal; no API change).

- **`pkg/emailaddr` (additive).** The canonical form is now a public
  package: `Canonicalize`, `CanonicalizeDomain` and `SameMailbox`. A service that stores emails
  it compares with identity's should key them by `emailaddr.Canonicalize`,
  from the identity version it runs against; a change to the rule will be
  announced here, since keys stored under the old rule would need
  recomputing.

## v4.12.0 → v4.12.1 — the admin user view shows usernames (fix)

No schema change and no migration.

- **`GetUser` and `ListUsers` return a username account's `username`**, and
  `ListUsers`' `search` matches usernames too. Before, an account made with
  `CreateUser` in username mode came back from both with no username and no
  email, and search could not find it.

## v4.11 → v4.12 — merging accounts, which needs a recent sign-in (`auth_time` on access tokens; native-gRPC hosts opt in with `GRPCTrustAuthTime`); a temporary password must be replaced at first sign-in; SCIM honours email accounts being off; the hosted page follows the account settings; gRPC client IPs come from the transport (behaviour changes); a per-IP budget for "username taken" answers

**Migration 0036** (SQLite 0019) adds `users.merged_into_user_id` with a
constant default (catalog-only; `lock_timeout = 10s`; on timeout confirm the
column is absent, then `identity migrate force 35` and `identity migrate`).

- **`MergeAccounts` (new, off by default: `GATEWAY_ACCOUNT_MERGE_ENABLED`)
  and the admin `MergeUsers` (new).** Merge one account of
  a person into another without deleting anything: the other account is
  retired (deactivated, with `User.merged_into_user_id` set, and never
  reactivatable), its linked providers move to the survivor (passkeys stay:
  register them again),
  which also takes its username, password and email where it has none, all
  in one transaction, and a `user.merged`
  event (carrying `merged_into_user_id`) tells applications to move data
  held under the retired id. See *Merging accounts* in the docs.
- **`MergeAccounts` requires a recent sign-in of the account that is kept**:
  one within `GATEWAY_ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS` (new, default
  300; 0 selects it, and it cannot be turned off), read from the access
  token's new `auth_time` claim. Otherwise it answers `FAILED_PRECONDITION`
  `reauthentication_required`.
- **Access tokens a sign-in issues carry `auth_time`** (epoch seconds;
  named after OIDC's, but deliberately narrower). A refreshed token, or one
  from a QR handoff, an anonymous sign-in or a password added to an
  anonymous account, carries none. A client that signs a user in again
  before `MergeAccounts` uses that sign-in's own access token, not a
  refreshed one.
  Verifiers that ignore unknown claims see no change. **Native-gRPC hosts**
  that use `MergeAccounts` forward it as `x-authenticated-auth-time`
  metadata, after deleting any value the client sent, and set the new
  `Options.GRPCTrustAuthTime`; without it the bridge drops the key and
  merges over native gRPC are refused (see the embedding guide).
- **Webhook subscribers receive a new event type, `user.merged`.** A
  subscription with no event-type filter receives every type, so it gets
  `user.merged` too; make sure your handler ignores (or handles) types it
  does not know. A subscription that lists its types sees it only if it
  lists it.
- **SCIM `POST /Users` answers `403` when the project's
  `accounts.email_signup` is `off`**, as admin creation already did. A
  project that never set `email_signup`, or set it to `self` or `admin`,
  sees no change.
- **The hosted page (`/auth/`) now reads `accounts.email_signup` and
  `accounts.username_signup`.** It hides email sign-up unless
  `email_signup` is `self`, offers username sign-up where `UsernameSignup`
  would accept it, and takes a username at sign-in where the project has
  username accounts. A project with default settings sees no change.
- **`GATEWAY_RATE_LIMIT_USERNAME_TAKEN_PER_IP` (new, default 5).**
  `UsernameSignup` tells a caller when a username is taken; after an IP has
  been told that this many times in one rate-limit window, every
  `UsernameSignup` from it answers `RESOURCE_EXHAUSTED` until the window
  ends. Counted per replica and per exact address; users behind one shared
  NAT share it, so raise it (or set `0` to disable) where that bites.
- **Native gRPC: the client IP handlers see is the transport's.** The gRPC
  bridge used to copy an incoming `x-client-ip` metadata entry through to
  the handlers, so a gRPC caller could choose the address its rate limits,
  budgets and audit entries were keyed on. It now always sets it from the
  connection (and a trusted proxy's `x-forwarded-for`), as HTTP does, and
  drops caller-supplied `x-forwarded-for` / `x-real-ip` from what handlers
  see. **If a gateway in front of the gRPC port set `x-client-ip`**, send the
  end user's address as `x-forwarded-for` instead and list the gateway in
  `GATEWAY_TRUSTED_PROXIES`; otherwise every call is attributed to the
  gateway and shares one set of per-IP limits.
- **Match `RESOURCE_EXHAUSTED`, not the message,** for sign-up throttling:
  its text no longer mentions the identifier.

- **A temporary password must be replaced at first sign-in (behaviour
  change).** **Migration 0037** (SQLite 0020) adds
  `users.password_change_required`, a constant default (catalog-only, the
  same `lock_timeout` rule: on timeout confirm the column is absent, then
  `identity migrate force 36` and `identity migrate`). A password an admin
  issues from now on — `InviteUser` with `create_immediately`, `CreateUser`
  in username mode, `ResetUserPassword` with `generate_temp_password` —
  sets it, and `PasswordLogin` with that password answers
  `FAILED_PRECONDITION` `password_change_required` with a
  `PasswordChangeRequiredDetails` ticket instead of tokens. The client calls
  the new `CompleteRequiredPasswordChange` (unauthenticated, per-IP login
  rate limit) with the ticket, a new password and, when the detail's
  `second_factor_required` is set, the user's two-step code. A client that signs
  admin-created users in must handle the new refusal: deploy that support
  before upgrading the server. Completing the change ends the account's
  other sessions. Temporary passwords issued before the upgrade are not
  flagged.

## v4.10 → v4.11 — account addresses on the project's domain (additive); neutral built-in defaults; invitation links follow the project (behaviour change)

**Migration 0035** (SQLite 0018) adds `users.account_address` and a partial
unique index on `(project_id, account_address)`. The column has a constant
default, so adding it does not rewrite the table. The index build blocks
writes to `users`, not reads, for one scan of the table. It waits at most
10s for its lock. If it times out, version 35 is left dirty: confirm the
column is absent, then `identity migrate force 34` and `identity migrate`
again.

- **Account addresses (new, off by default).** Set `accounts.domain` in a
  project's config, or `GATEWAY_DEFAULT_EMAIL_DOMAIN` for the default
  project. Every permanent account is then issued an address on that
  domain: `<username>@<domain>` for a username account, and the email with
  `@` written as `-at-` for an email account, once its email is verified.
  Existing accounts get theirs at their next sign-in, once their email is
  verified. `User.account_address` carries it. A deployment
  that sets neither behaves exactly as before. See *Account addresses* in
  the docs.
- **Usernames may not end in `-` and eight hex digits**, the tag a clashing
  account's fallback address carries.
- **Who creates each kind of account (new; defaults keep today's
  behaviour).** `accounts.email_signup` and `accounts.username_signup`
  (default project: `GATEWAY_DEFAULT_PROJECT_EMAIL_SIGNUP` and
  `GATEWAY_DEFAULT_PROJECT_USERNAME_SIGNUP`) take `self`, `admin` or `off`.
  Email defaults to `self` and usernames to `off`, so nothing changes until
  you choose. New: `UsernameSignup`, and `CreateUser` takes `username` and
  returns `temporary_password` for a username account.
- **Sign-in and refresh follow one access rule for every account.** An
  account with an email is judged by its email, as before. A username
  account is admitted under `open` and `invite` and refused under
  `allowlist` and `closed`; a managed child is admitted under every mode.
  Before, a managed child in a non-`open` project could sign in but its
  first refresh was refused; now it refreshes too.
- **`accounts` in a project's config is now read and validated.** A stored
  config that already had an `accounts` key with a `domain` that is not a
  fully qualified name stops that project resolving until it is fixed. An
  invalid `GATEWAY_DEFAULT_EMAIL_DOMAIN` stops the server from starting.
- **Usernames may no longer contain `-at-`, start or end with `.`, contain
  `..`, or be a reserved role name** (`abuse`, `admin`, `administrator`,
  `ftp`, `hostmaster`, `info`, `mailer-daemon`, `marketing`, `news`, `noc`,
  `no-reply`, `noreply`, `postmaster`, `root`, `sales`, `security`,
  `ssl-admin`, `support`, `usenet`, `uucp`, `webmaster`, `www`). This keeps a username's address apart from the addresses
  emails derive to, and keeps every address valid. It applies to new
  managed child usernames and to renames; existing usernames are kept and
  still sign in.

- **`GATEWAY_TOTP_ISSUER` and `GATEWAY_PASSKEY_RP_NAME` default to
  `Identity`.** The built-in defaults used to name one deployment's
  product. If you never set them, new authenticator-app enrolments and new
  passkeys now show `Identity`: set both to your product's name. Existing
  enrolments and passkeys keep the name they were created with.
- **`GATEWAY_DEFAULT_EMAIL_DOMAIN` defaults to empty, and now takes
  effect.** Its built-in default named one deployment's domain, and nothing
  read it. It is now the default project's account domain (above). **If
  you set it before, the default project starts issuing account addresses
  on that domain**: unset it unless you want that.
- **Admin invitation links (`InviteUser`) follow the request's project**,
  like magic-link, email-change and tenant-invitation links: the project's
  primary auth domain, else `GATEWAY_APP_BASE_URL`, else the localhost
  development default. A configuration built in code with an empty
  `AppBaseURL` used to point them at a fixed external host. The invitation
  email names the product from the project's `branding.product_name`, else
  `GATEWAY_EMAIL_BRAND_PRODUCT_NAME`, else `GATEWAY_TOTP_ISSUER`.
- **No email is sent with a line break in its subject.** A product name
  now reaches the invitation subject, so the email layer refuses a
  multi-line subject instead of writing it into the header.

## v4.9 → v4.10 — reset and verification links can point at a sign-in hub (additive); stricter URL boot checks

No schema change and no migration. A deployment that sets nothing new sends
exactly the same emails as before.

<a id="from-v481"></a>**On v4.8.1 and using `GATEWAY_EMAIL_LINK_BASE_URL`,
`product` or `return_to`, upgrade straight to v4.10.0, not to v4.9.0.**
v4.8.1 carried the variable and the two fields below as a patch. v4.9.0 has
none of them and ignores them without an error, so its reset and
verification links go back to `/auth/…` and lose the product and redirect.
Skipping the v4.9.0 release does not skip its notes: read
[v4.8 → v4.9](#v48--v49--scim-throttling-and-audit-directory-limit-on-every-transport-wildcard-origins-one-email-comparison-rule-migration-0034)
first, including migration 0034, which rewrites `users` under an exclusive
lock.

- **`GATEWAY_EMAIL_LINK_BASE_URL`** (default empty) is where the
  password-reset and email-verification pages live. Identity does not serve
  those pages: by default the links go to `/auth/reset-password` and
  `/auth/verify-email` on the project's primary auth domain, else on
  `GATEWAY_APP_BASE_URL`. **If you serve these pages somewhere else, set the
  variable to that base URL** — for example a sign-in hub at
  `https://signin.example.com`, which serves `/reset-password` and
  `/verify-email`. The links then become `<base>/reset-password?token=…`
  and `<base>/verify-email?token=…` for every project, and take precedence
  over any project's primary auth domain. The value must be an absolute
  `https` URL (`http` only for a loopback host) with no userinfo, query or
  fragment. A path prefix is kept, and a trailing slash is ignored. Any other
  value stops the server from starting
  (`config: GATEWAY_EMAIL_LINK_BASE_URL …`). Magic-link, email-change and
  invitation links are not affected.
- **`product` and `return_to` on `RequestPasswordReset`, `PasswordSignup`
  and `SendEmailVerification`.** Both are optional. When set, they are added
  to the emailed reset or verification link, URL-encoded after the token, as
  `&product=<slug>` and `&redirect=<return_to>`, so the page can show the
  right product and send the user back where they started. `product` is
  trimmed and lower-cased and must then be 1–64 characters of `a-z`, `0-9`,
  `-` and `_`, starting with a letter or digit. `return_to` must match
  `GATEWAY_OAUTH_ALLOWED_RETURN_URLS`, the allowlist hosted OAuth and magic
  links already use; with that allowlist empty, every `return_to` is refused.
  A refused value fails the call with `INVALID_ARGUMENT` before anything is
  created or sent. `RequestPasswordReset` used to succeed for every request;
  it now returns this one error, and only for a request that sets one of the
  new fields wrongly. The check reads only the request, so the answer is the
  same for every address and reveals nothing about which accounts exist.
  Clients that send neither field see no change. The check covers only the
  links Identity sends: anyone can put `redirect` on a link by hand next to
  a token of their own, so the page must check `redirect` against its own
  allowlist before following it (see the configuration docs' "Reset and
  verification links").
- **Per-product email branding.** A product in a project's `products`
  block may carry a `branding` block with the same fields as the project's
  `branding`. It brands the reset and verification emails of a request that
  names that product in `product`, field by field over the project's
  branding, which still applies when no product is named or the product has
  no `branding`. Write it with `UpsertProjectConfig`; a malformed address
  or a non-`https` logo URL in it is refused like one in the project's
  `branding`. It needs a project resolved from the control plane (by
  credential key or auth domain) — the env-pinned default project has no
  `products` block.
- **Webhook URL errors no longer echo userinfo.** A
  `GATEWAY_WEBHOOK_SUBSCRIPTIONS` URL that fails validation is now reported
  with any userinfo redacted.
- **A URL no request could reach stops the server from starting.** A
  `GATEWAY_WEBHOOK_SUBSCRIPTIONS` URL or `GATEWAY_EMAIL_LINK_BASE_URL` with
  no host name (`https://:443`) or a port outside 1–65535 is now refused at
  boot, as is an email link base ending in a bare `#`.
- **Dependencies**: `go.opentelemetry.io/otel` v1.45.0 (GO-2026-6505).

## v4.8 → v4.9 — SCIM throttling and audit; directory limit on every transport; wildcard origins; one email comparison rule (migration 0034)

On v4.8.1 and using `GATEWAY_EMAIL_LINK_BASE_URL`, `product` or
`return_to`, skip v4.9.0 and go to v4.10.0: see
[upgrading from v4.8.1](#from-v481).

**Postgres deployments get migration 0034, which rewrites the `users` table
under an exclusive lock.** Read
[Migration 0034 rewrites `users`](#migration-0034-rewrites-users-postgres)
**before** upgrading. Every deployment gets one rule for comparing email
addresses; see
[One email comparison rule](#one-email-comparison-rule). Four further groups
of deployments see a change in behaviour:

- **`GATEWAY_SCIM_ENABLED` deployments.** Every request under `/scim/v2/` now
  counts against a per-client-IP limit, **`GATEWAY_RATE_LIMIT_SCIM_PER_IP`**
  (default 300 per `GATEWAY_RATE_LIMIT_WINDOW_SECONDS` window; `0` turns it
  off). The limit is checked before the bearer token, so it also holds a
  caller trying tokens. Over it a request gets HTTP 429 with a `Retry-After`
  header. If your IdP pushes faster than that from one address — a first full
  import is the burstiest — raise the limit before upgrading. A request with
  a missing or wrong bearer token is now logged (`scim_auth_failed`, warning)
  and audited (`scim_auth_failed`, `success=false`, with the client IP, user
  agent and a `reason` of `missing_token` or `invalid_token`; never the token)
  under `GATEWAY_SCIM_PROJECT_ID`.

  **Consider rotating `GATEWAY_SCIM_BEARER_TOKEN`.** v4.8 made the SCIM surface
  reachable, and until this release a request carrying a wrong token was
  neither throttled nor audited; only the request log recorded its 401. Check
  any request logs you retain for 401s under `/scim/v2/` before deciding, and
  rotate if you cannot rule out guessing. Generate a new token of at least 32 characters, set it in your
  IdP's SCIM connector, then restart identity with it.
- **Hosts that serve identity through `RegisterGRPC`.** `LookupUsers` is now
  rate-limited on the native gRPC surface too, drawing on the same per-IP
  budget (`GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP`) as the HTTP handler. A
  throttled call fails with `RESOURCE_EXHAUSTED` and carries the wait, in
  seconds, in its `retry-after` response metadata. The caller is the
  connection's peer address, or the first untrusted `x-forwarded-for` hop
  when the peer is in `GATEWAY_TRUSTED_PROXIES`. A host that already throttles
  `LookupUsers` in its own interceptor can keep doing so; both limits apply.
- **Deployments with a `*` inside an origin or return-URL allowlist entry**
  (`GATEWAY_ALLOWED_ORIGINS`, a project's `cors.allowed_origins`,
  `GATEWAY_OAUTH_ALLOWED_RETURN_URLS`). Such an entry is now a one-label
  wildcard pattern (below). Before, such a return-URL entry was silently
  ignored and such a CORS entry was compared literally, so it never matched.
  Now:
  - A valid pattern admits every single-label subdomain of its parent. Check
    each one before upgrading.
  - An entry that is not a valid pattern — including one whose parent is a
    public suffix, such as `https://*.co.uk`, `https://*.vercel.app`,
    `https://*.netlify.app`, `https://*.pages.dev` or `https://*.github.io`,
    or one directly under a wildcard suffix rule such as
    `https://*.compute.amazonaws.com` —
    makes the server **refuse to start** (`cors config invalid: …` /
    `GATEWAY_OAUTH_ALLOWED_RETURN_URLS invalid: …`). Scope a preview pattern
    to your own project instead: `https://*.<project>.pages.dev`.
  - A pattern whose parent ends in a numeric label (`https://*.0.0.1`) or
    whose port is outside 1–65535 is refused the same way. A zero-padded
    port is read as the number (`:0443` means 443).
  - A **project** whose stored `cors.allowed_origins` fails these rules keeps
    serving — native login, SCIM, sessions and admin writes are unaffected —
    but its **whole per-project CORS list is dropped**: browser requests from
    its origins get no CORS grant unless `GATEWAY_ALLOWED_ORIGINS` admits
    them, and each resolution logs `project_cors_config_invalid_failing_closed`
    with the project id. This also covers malformed non-wildcard entries (a
    path, no scheme, `null`, an empty string, userinfo, an upper-case scheme,
    a trailing `?`) that the admin API used to accept; before this release
    such a project answered **503** on every request instead. The admin
    API's whole-config write (`UpsertProjectConfig`) now refuses any such
    entry. Find affected projects before upgrading (Postgres):

    ```sql
    SELECT p.id, o.entry
    FROM projects p,
         jsonb_array_elements_text(
           CASE WHEN jsonb_typeof(p.config_json -> 'cors' -> 'allowed_origins') = 'array'
                THEN p.config_json -> 'cors' -> 'allowed_origins' ELSE '[]'::jsonb END
         ) AS o(entry)
    WHERE o.entry LIKE '%*%'
       OR o.entry !~ '^https?://[^/?#@[:space:]\\]+$';
    ```

    Every row is an entry to review: a `*` entry must be a valid pattern
    under a parent you control, and any other row is malformed. Replace the
    project's config with `UpsertProjectConfig` to fix it.
- **Deployments with a malformed exact `GATEWAY_OAUTH_ALLOWED_RETURN_URLS`
  entry** (no `*`; not an absolute http(s) URL, or carrying a query or
  fragment). Such an entry still admits nothing and still does not stop the
  server, but it is now logged at startup as `oauth_allowed_return_url_ignored`.
  If the list holds no usable entry at all, the hosted OAuth routes are no
  longer registered (404, logged as `oauth_hosted_flow_disabled`) instead of
  answering every `return_to` with 400, and magic-link sign-in is off.

Also changed:

- **`Retry-After` follows the window.** Every per-IP limit's 429 now carries
  `Retry-After` equal to `GATEWAY_RATE_LIMIT_WINDOW_SECONDS` (rounded up to a
  whole second) instead of a fixed `60`. Deployments on the default 60-second
  window see no difference.
- **`GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP` is parsed like the other limits.**
  A value that is not an integer, or `0`, now leaves the default (120) in
  force instead of failing the boot; a negative value still fails it. The
  limit still cannot be switched off.
- **Boot log.** Startup logs `directory_lookup_enabled` (with the effective
  per-IP limit, window and verified-email rule) or `directory_lookup_disabled`,
  as it already does for SCIM.
- **New audit event:** `scim_auth_failed`.
- **One-label wildcard origins.** The three allowlists above accept
  `https://*.previews.example.app`, for per-branch preview deployments: the
  `*` matches exactly one DNS label under the fixed parent, `https` only, on
  a fixed port. Return-URL patterns keep the path-prefix rule
  (`https://*.previews.example.app/auth`). CORS echoes the concrete request
  `Origin`, never the pattern. Startup logs patterns next to the exact entries
  (`origin_patterns`, `allowed_return_url_patterns`). A pattern admits every
  host under its parent, so use one only for a parent whose every subdomain
  you control; parents on the public suffix list are refused. See
  [Wildcard origin patterns](../docs-site/src/pages/docs/installation/configuration.astro).
- **Stricter `GATEWAY_ALLOWED_ORIGINS` parsing.** An entry with a trailing
  empty query (`https://app.example.app?`) is now refused at startup, like
  one with a query.
- **`return_to` with a backslash is refused.** Browsers read `\` as `/` in
  an http(s) URL, so `https://app.example.app/auth/..\x` passed a `/auth`
  entry and then landed outside it. A hosted-OAuth or magic-link `return_to`
  containing a backslash is now rejected like any other disallowed one.
- **`Vary: Origin`** is sent on every response that passes through the CORS
  middleware, so a shared cache never serves one origin's CORS headers to
  another.

### Migration 0034 rewrites `users` (Postgres)

**What it does.** It adds `users.email_fold`, a stored generated column
`lower(email COLLATE "C")`: the address with its ASCII letters lowered and
every other character kept. It replaces the unique index
`users_project_email_partial_uidx` (on the locale's `lower(email)`) with
`users_project_email_fold_uidx` on `(project_id, email_fold) WHERE email <> ''`,
and `tenant_invitations_open_email_uidx` with
`tenant_invitations_open_email_fold_uidx`. It also rewrites each *pending*
tenant invitation with an all-ASCII address in the canonical form the
service now stores (see below). Where several pending invitations of a
tenant name one mailbox, it first revokes all but the newest and then
renames the newest, so it resolves those collisions itself. Pending
invitations with a non-ASCII address keep their spelling. Email lookups, the `ListUsers` and
SCIM email filters and the admin user query compare `email_fold` with `=`.
Under `FORCE ROW LEVEL SECURITY` only such a leakproof comparison can use the
index. The old `lower(email)` comparison read every row of the project on
every lookup.

**How it is applied.** Run `identity migrate` **before any replica of the new
version serves traffic**: the new version queries `users.email_fold`, and
until 0034 has run every email lookup fails with
`column "email_fold" does not exist`. The alternative is
`GATEWAY_POSTGRES_AUTO_MIGRATE`, which applies it when the first new replica
boots, before that replica serves. The SQLite driver needs no migration: its
`lower()` already folds ASCII only.

**Locking and sizing.** Adding a stored generated column rewrites the whole
`users` table under an `ACCESS EXCLUSIVE` lock. The unique index is then
built in the same transaction. Sign-in, token refresh, SCIM and every other
read or write of `users` waits until both finish, for a time that grows with
the table. Estimate it by timing the migration on a restored copy of
production, or at least check the table's size:

```sql
SELECT pg_size_pretty(pg_total_relation_size('users'));
```

**Do not rely on auto-migrate for a large `users` table.** Under auto-migrate
the rewrite runs inside the booting replica, and a startup or liveness probe
that gives up first restarts the container, killing the rewrite part-way
(the transaction rolls back and the version is left dirty; see below). Run
`identity migrate` as a separate job in a maintenance window instead, or at
least give the first new replica a startup probe longer than the rewrite
takes. The migration sets
`lock_timeout = '10s'`. That bounds only the wait to *acquire* the lock:
queued behind a long-running transaction, the `ALTER` would otherwise stall
every later query on `users`. The timeout does not bound the rewrite itself.
If it fires, the migration fails; see
[If 0034 fails](#if-0034-fails-the-version-is-left-dirty).

Every statement is guarded with `IF [NOT] EXISTS`, so you can shorten the
exclusive window by applying the pieces yourself, as a role that owns the
tables:

```sql
-- 1. In the window: the rewrite (ACCESS EXCLUSIVE for its duration).
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_fold TEXT COLLATE "C"
    GENERATED ALWAYS AS (lower(email COLLATE "C")) STORED;
-- 2. Afterwards, without blocking writes (not inside a transaction):
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS users_project_email_fold_uidx
    ON users (project_id, email_fold) WHERE email <> '';
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS tenant_invitations_open_email_fold_uidx
    ON tenant_invitations (project_id, tenant_id, lower(email COLLATE "C"))
    WHERE status = 'pending';
-- 3. Then `identity migrate`: it rewrites the pending invitations and drops
--    the two old indexes, skipping what exists.
```

**Pre-flight: no two rows may collide under the new indexes.** Addresses equal
under the ASCII fold were already equal under the old `lower()` in every
locale that lowers ASCII letters to ASCII. A Turkic locale does not (`I`
lowers to a dotless `ı`), so a colliding pair can exist there. If one does,
the index build fails and so does the migration
([If 0034 fails](#if-0034-fails-the-version-is-left-dirty)). `users` has
`FORCE ROW LEVEL SECURITY`, so run this as a role with `BYPASSRLS` or as a
superuser. `SET row_security = off` makes any other role fail instead of
reporting an empty result:

```sql
SET row_security = off;
SELECT project_id, lower(email COLLATE "C") AS email_fold, array_agg(id) AS ids
FROM users WHERE email <> ''
GROUP BY 1, 2 HAVING count(*) > 1;
```

Resolve any rows this returns (merge the accounts, or change one address)
before upgrading. Pending tenant invitations need no pre-flight: the
migration revokes all but the newest invitation per canonical mailbox before
it builds their index.

**Rolling back.** The down migration restores the locale `lower()` indexes and
drops `users.email_fold`. It does not undo the invitation rewrite: pending
invitations keep their canonical addresses, and the ones it revoked stay
revoked. It fails if accounts or open invitations created after the upgrade differ only in
the case of a non-ASCII letter (`é` and `É`) and the database locale folds
them. Its SQL then rolls back, leaving 0034 in place, but the runner records
version **33** as dirty (it marks the version a migration moves to). Clear
that with `identity migrate force 34`, which is the version the schema is
really at. Find such rows
before migrating down, as a `BYPASSRLS` role:

```sql
SET row_security = off;
SELECT project_id, lower(email) AS email_lower, array_agg(id ORDER BY created_at_ms) AS ids
FROM users WHERE email <> ''
GROUP BY 1, 2 HAVING count(*) > 1;
```

Resolve them before migrating down.

#### If 0034 fails, the version is left dirty

When the lock timeout fires or the index build fails, the migration's SQL
rolls back as one transaction and changes nothing. The migration runner
still records schema version 34 as *dirty*. Every later `identity migrate`,
and every boot with `GATEWAY_POSTGRES_AUTO_MIGRATE`, then refuses to run, and
replicas that auto-migrate fail to boot until it is cleared. The error says
which version to record ("record version 33"), and `identity migrate` logs
the command that records it (`record_version_with`). To recover:

1. Confirm the migration did not apply. The column is absent unless you
   added it by hand:

   ```sql
   SELECT count(*) FROM information_schema.columns
   WHERE table_name = 'users' AND column_name = 'email_fold';  -- 0
   SELECT version, dirty FROM schema_migrations;               -- 34, true
   ```

2. Remove the cause (end the long-running transaction, or resolve the
   collisions the pre-flight query lists).
3. Run `identity migrate force 33`, which records version 33, clears the flag
   and runs nothing. Then run `identity migrate`, which applies 0034 again.

Because every statement in 0034 is guarded with `IF [NOT] EXISTS`, forcing 33
and re-running is also right when you added the column or the new indexes by
hand: the re-run skips what exists and finishes the rest. Any failed migration
leaves the same dirty state, and the refusal names the version to record for a
failed apply and for a failed rollback. If it says the dirty version is newer
than this build, a newer identity release migrated the database: recover with
that release, never with this one.

#### `identity migrate` refuses other arguments

`identity migrate` now accepts no argument except
`force [--override] <version>`.
Anything else — a flag such as `--verbose`, a stray word — exits with status 2
instead of being ignored. Check any migrate Job or script that passes extra
`args` before upgrading, or the step will fail.

### One email comparison rule

The service canonicalizes every address it is given before any store sees it.
Canonicalizing trims the address, lower-cases it, drops a `+tag`, drops Gmail
dots and punycodes an internationalized domain. Sign-up and sign-in already
did this. This release applies it to SCIM, `LookupUsers`, tenant invitations,
admin `InviteUser` and email change as well. The stores then compare what they are
given under one rule: ASCII letters fold, every other character must match
exactly. Before this release Postgres compared by the database locale's
`lower()`, while SQLite and the memory driver compared by ASCII case, so the
same addresses could match on one deployment and not on another.

- **Accounts stored in a non-canonical form stop matching.** Lookups,
  `LookupUsers` and the admin `InviteUser` duplicate check all compare the
  canonical form of the address they are given with the stored address under
  the ASCII fold. An account whose stored address is not canonical is
  therefore found only by its own spelling (up to ASCII case), and not at all
  by `LookupUsers`, which canonicalizes. Sign-up and sign-in always stored
  canonical addresses. Earlier releases did not canonicalize in:
  - SCIM, which stored the address as the IdP sent it (capitals, `+tag`,
    Gmail dots);
  - email change and admin `InviteUser`, which stored it lower-cased but kept
    a `+tag` or Gmail dots.

  On a Postgres database whose locale folds non-ASCII letters (for example
  `en_US.UTF-8`), a stored `Élodie@corp.com` also used to match
  `élodie@corp.com` and no longer does. List every account whose stored
  address differs from its canonical form, as a `BYPASSRLS` role. The query
  computes the canonical form the way the service does, except that it does
  not punycode an internationalized domain; list those separately with
  `WHERE email ~ '@.*[^!-~]'`.

  ```sql
  SET row_security = off;
  WITH parts AS (
      SELECT project_id, id, email,
             substring(lower(email) FROM '^(.*)@') AS local_part,
             regexp_replace(substring(lower(email) FROM '@([^@]*)$'), '\.$', '') AS raw_domain
      FROM users WHERE email <> ''
  ), domains AS (
      SELECT *, CASE WHEN raw_domain = 'googlemail.com' THEN 'gmail.com' ELSE raw_domain END AS domain
      FROM parts
  )
  SELECT project_id, id, email,
         CASE WHEN domain = 'gmail.com' THEN replace(split_part(local_part, '+', 1), '.', '')
              ELSE split_part(local_part, '+', 1)
         END || '@' || domain AS canonical_email
  FROM domains
  WHERE email <> CASE WHEN domain = 'gmail.com' THEN replace(split_part(local_part, '+', 1), '.', '')
                      ELSE split_part(local_part, '+', 1)
                 END || '@' || domain
  ORDER BY project_id, canonical_email;
  ```

  Fixing them:
  - Re-sync a SCIM-provisioned account from your IdP (a SCIM `PUT` or `PATCH`
    of the user); that stores the canonical form.
  - Two rows of one project that share a `canonical_email` are two accounts
    for one mailbox. Decide which one to keep before changing either.
  - Every other row can be rewritten in place after the upgrade, as a
    `BYPASSRLS` role. There is no API that sets an account's address to
    another spelling of the same mailbox, because email change refuses it.
    The statement below skips any row whose canonical form another account in
    the project already holds, or that shares it with another listed row.
    It records no audit event.

  ```sql
  SET row_security = off;
  WITH parts AS (
      SELECT project_id, id, email,
             substring(lower(email) FROM '^(.*)@') AS local_part,
             regexp_replace(substring(lower(email) FROM '@([^@]*)$'), '\.$', '') AS raw_domain
      FROM users WHERE email <> '' AND email !~ '@.*[^!-~]'
  ), domains AS (
      SELECT *, CASE WHEN raw_domain = 'googlemail.com' THEN 'gmail.com' ELSE raw_domain END AS domain
      FROM parts
  ), canonical AS (
      SELECT project_id, id, email,
             CASE WHEN domain = 'gmail.com' THEN replace(split_part(local_part, '+', 1), '.', '')
                  ELSE split_part(local_part, '+', 1)
             END || '@' || domain AS canonical_email
      FROM domains
  ), fixable AS (
      SELECT c.* FROM canonical c
      WHERE c.email <> c.canonical_email
        AND (SELECT count(*) FROM canonical o
             WHERE o.project_id = c.project_id AND o.canonical_email = c.canonical_email) = 1
  )
  UPDATE users u
  SET email = f.canonical_email,
      updated_at_ms = (extract(epoch FROM clock_timestamp()) * 1000)::bigint
  FROM fixable f
  WHERE u.id = f.id;
  ```

- **SCIM.** `userName` and `emails` are stored in canonical form, so a
  provisioned account is the one sign-in finds, and a later self-sign-up with
  the same mailbox is refused as a duplicate instead of creating a second
  account outside SCIM deprovisioning. Responses carry the canonical address
  as `userName`, which can differ from what your IdP sent. The `userName eq` /
  `emails eq` filter canonicalizes its value, so an IdP searching by its own
  spelling still finds the user. An account provisioned by an earlier release
  (stored as the IdP spelled it) is still found by that spelling, so an IdP
  that filters before it creates does not create a second account. The next
  `PUT` or `PATCH` of that account stores the canonical form.
- **`LookupUsers`.** Each requested address is canonicalized exactly as
  sign-in canonicalizes it, so the lookup finds the account sign-in with that
  address would. Addresses that canonicalize to the same address produce one
  entry. The entry's `email` is the address on file, which can differ from
  the requested spelling in case, a `+tag` or Gmail dots, so each entry now
  also carries **`requested_emails`** (`requestedEmails` in JSON): every
  address you sent that found it, each distinct spelling once. Pair results
  with requests by that field, not by `email`. The field is additive; older
  clients ignore it.
- **`LookupUsers` error order.** The batch is now validated before the
  directory key is looked up. A request with a missing key, or one not shaped
  `<public id>.<secret>`, is still `UNAUTHENTICATED`. A request with a
  well-formed but wrong key and a malformed batch (empty, more than 100
  addresses, a blank or over-320-byte address) now gets `INVALID_ARGUMENT`
  instead of `UNAUTHENTICATED`.
- **Tenant invitations** are stored in canonical form. Accepting one compares
  the caller's address and the invited address in canonical form, so a `+tag`
  variant of the invited mailbox may accept, and an address differing in a
  non-ASCII letter may not (`PERMISSION_DENIED`). A new invitation revokes the pending one for the same mailbox, and
  concurrent invitations to one mailbox leave one pending instead of failing.
  That holds for every invitation created from this release on, and for the
  pending all-ASCII ones 0034 canonicalized. A pending invitation with a
  non-ASCII address stored before this release keeps its spelling: if that
  spelling is not canonical (a `+tag`, a Gmail variant), a new invitation to
  the same mailbox leaves it pending beside the new one until it expires or
  is revoked.
- **Admin `InviteUser`** stores the invited address in canonical form, and
  refuses it as a duplicate when an account already holds that canonical
  form. An account stored in a non-canonical form (see above) is not
  recognised by that check.
- **Addresses that are nothing but a `+tag`** (`+x@corp.com`) pass the
  address format check but have no mailbox left once canonical. Every path
  that stores or looks up an account's address now refuses them: sign-up and
  sign-in (`INVALID_ARGUMENT`), passkey sign-up, the anonymous upgrade, admin
  `InviteUser`, email change, tenant invitations, SCIM (`invalidValue`) and
  the first-admin bootstrap. OAuth sign-in refuses such a provider address as
  unauthenticated. Passwordless requests and password resets still answer as
  before but send nothing, and `LookupUsers` returns no entry for them.
- **Email change** stores the new address in canonical form, and refuses one
  whose canonical form equals the current address, for example
  `me+x@corp.com` for `me@corp.com`, because sign-in already resolves it to
  the same account.

## v4.7 → v4.8 — directory lookup for services (additive); session-mode and SCIM fixes (behaviour changes)

This release adds a read-only lookup RPC and the credential kind that
authorizes it. It also fixes two defects, and those fixes change behaviour for
two groups of deployments:

- deployments running `GATEWAY_REVOCATION_MODE=session` with more than one
  project serving traffic — read
  [Session revocation mode](#session-revocation-mode-binds-each-request-to-its-project)
  **before** upgrading;
- deployments with `GATEWAY_SCIM_ENABLED` set.

Every other deployment sees only the additions.

### Additions

- **Directory reader credentials.** Mint one with the existing
  `AdminCreateProjectCredential` (`X-Admin-Secret`),
  `kind: "directory_reader"`. The response's `raw_key`
  (`dk_<public>.<secret>`) is shown once; keep `credential_id`.
- **`LookupUsers`.** Send `{ emails: [...] }` (1–100 addresses, each at most
  320 bytes) with the raw key in the `X-Directory-Key` header. The response
  holds `{id, email, name, avatar_url, email_verified}` for each distinct
  address that names an **active** account in the credential's project.
  Matching is exact, ignoring case, and addresses that differ only in case
  count once. Omitted addresses leave no gap, so match entries to your request
  by `email`, not by position. While `GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL` is
  on (the default), accounts whose email is unverified are not returned.
  Otherwise whoever signed up with an address first would be returned as its
  owner. With the setting off they are returned with `email_verified: false`.
  The key authorizes this RPC and no other. It reads only the project it was
  minted for, whatever the request's `Host` or `X-Project-Key`, and it is not
  itself a project key. Call it from server-side code only: the header is not
  CORS-allowed.
- **`AdminRevokeProjectCredential { project_id, credential_id }`**
  (`X-Admin-Secret`). It revokes credentials of every kind, is idempotent,
  and returns `NOT_FOUND` for a credential the project does not own. A revoked
  directory key is refused on its next lookup. A revoked publishable, secret
  or mTLS key keeps selecting its project until each replica's
  project-resolution cache expires it, which takes up to
  `GATEWAY_PROJECT_RESOLUTION_CACHE_TTL_SECONDS` (default 30 s).
- **Migration 0033** (Postgres only, like every project credential): **run
  `identity migrate`** or set `GATEWAY_POSTGRES_AUTO_MIGRATE`. It widens the
  `project_credentials.kind` constraint. Its down migration deletes any
  directory credentials, because the narrower constraint cannot hold them. On
  the memory and SQLite drivers `LookupUsers` returns `UNIMPLEMENTED`.
- **`GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP`** (default 120 per
  `GATEWAY_RATE_LIMIT_WINDOW_SECONDS` window) caps `LookupUsers` per client
  IP. For a service behind one egress address, that is a cap for the whole
  service. It must be a positive integer: zero, negative or malformed fails
  the boot, and a `Config` built in code with the field left zero gets the
  default. A throttled call gets HTTP 429 with `Retry-After: 60`, which
  Connect clients report as `UNAVAILABLE`. The limit is enforced by the HTTP
  handler only; a host serving identity through `RegisterGRPC` must apply its
  own.
- **Audit events**: `directory_lookup` (actor `credential:<id>`, counts only,
  never addresses), `project_credential_created` and
  `project_credential_revoked`. Minting was not audited before. All three are
  written in the credential's project.
- **Dependencies**: `google.golang.org/grpc` v1.83.2 (GO-2026-6443) and
  `golang.org/x/net` v0.58.0.

### Behaviour changes

#### Session revocation mode binds each request to its project

Under `GATEWAY_REVOCATION_MODE=session`, the repository that clears the
session cache on revoke could not be bound to a request's project. Every
request — sign-up, sign-in, profile, admin, SCIM, identity verification — read
and wrote the default project (`GATEWAY_DEFAULT_PROJECT_ID`), whatever project
its `Host` or `X-Project-Key` resolved to. An account created through another
project was stored under the default project, together with its sessions,
refresh tokens and sign-in credentials. v4.8 binds every request to the
project it resolved to, and the session cache reads a session in that project.
Nothing moves the rows already written.

**Am I affected?** Only if both hold on the version you are upgrading from:

1. `GATEWAY_REVOCATION_MODE=session`, and
2. requests resolved to a project other than the default one, by an
   auth-domain `Host` or an `X-Project-Key`.

TTL mode (the default) and single-project deployments are not affected.

**What happens at upgrade.** For each account created through a non-default
project:

1. **Its user is signed out.** Its sessions are stored in the default project.
   The session check now looks in the account's own project, finds nothing and
   refuses the access token.
2. **Signing in on that project finds no account.** Password sign-in fails as
   it does for an unknown address. A method that creates an account on first
   use (OAuth, passwordless email) creates a new one.
3. **Signing up again mints a new `sub`.** Anything downstream keyed on the
   old id no longer matches, and the old account stays in the default project.

**Finding the affected accounts.** The misplaced rows carry the default
project's id, and nothing on them records the project the request was for. On
their own they cannot be told apart from genuine default-project accounts. The
audit trail can tell some of them apart: audit events were always written in
the project the request resolved to, including under session mode. Run this
against the database **before** upgrading, with your default project's id.

`users` and `audit_events` have `FORCE ROW LEVEL SECURITY` keyed on
`app.current_project_id` (migration 0016), so under the application role — which
must not have `BYPASSRLS` (`docs/postgres-rls.md`) — the query silently returns
no rows and reads as an all-clear. Run it as a role with `BYPASSRLS` or as a
superuser. The `SET row_security = off` line makes a role without `BYPASSRLS`
fail with an error instead of returning an empty result:

```sql
SET row_security = off;
SELECT u.id, u.email, a.project_id AS used_through, count(*) AS events
FROM users u
JOIN audit_events a ON a.actor = u.id AND a.project_id <> u.project_id
WHERE u.project_id = '<GATEWAY_DEFAULT_PROJECT_ID>'
GROUP BY u.id, u.email, a.project_id
ORDER BY u.email, a.project_id;
```

Read the result as follows:

- **One `used_through` project, and no events of its own in the default
  project**: the account was created through that project and belongs there.
- **Events in more than one project**: the account was used through several.
  The data does not say which project it belongs to.
- **Accounts with no surviving audit event** — retention
  (`GATEWAY_AUDIT_RETENTION_DAYS`, default 730) removed them, or they were
  never written — do not appear at all. Nothing distinguishes them from
  genuine default-project accounts.

**What to do.**

- If the query (run as described above, without an error) returns no rows,
  no account with a surviving audit trail is
  misplaced; upgrade normally. An account whose events are gone can still be
  misplaced, and its user will find it missing as described above.
- If it returns rows, **hold the upgrade** until you have chosen, for each
  account, one of two paths. identity ships no tool for either.
  - **Let the user sign up again** on their project after the upgrade. This
    creates a new `sub`. Re-key anything downstream on the email address, then
    delete the stale default-project account.
  - **Move the account before upgrading.** With the server stopped, in one
    transaction and as a role with `BYPASSRLS` (under row-level security an
    `UPDATE` of another project's rows changes zero rows without an error),
    set `project_id` to the target project on the account's `users` row and on
    every row that references the account in the other data-plane tables —
    every table migration `0016_enable_rls_data_plane.up.sql` and later
    migrations put under `FORCE ROW LEVEL SECURITY` that carries a user id
    (`SELECT relname FROM pg_class WHERE relforcerowsecurity` lists them).
    Check each `UPDATE`'s row count. The move fails on the per-project unique email index
    where the target project already has an account at that address. Rehearse
    it on a copy of the database first.

  Either way, users of the affected projects must sign in again.

#### SCIM is a live write surface

The inbound SCIM server (`/scim/v2/*`) authenticates with its own bearer
token, but the JWT middleware ran first and refused that token as an invalid
access token. Every SCIM request therefore failed with `401 unauthenticated`
in a served deployment, and the public SAML metadata document
(`/saml/metadata`) was refused the same way. Both are now exempt from JWT
enforcement; SCIM still requires `GATEWAY_SCIM_BEARER_TOKEN` on every request.

**If `GATEWAY_SCIM_ENABLED` is set, SCIM starts working at upgrade.** Any
client holding `GATEWAY_SCIM_BEARER_TOKEN` can then list, create, replace,
patch and delete users in `GATEWAY_SCIM_PROJECT_ID`. This holds even if no
client ever worked against it before. Before upgrading, confirm that the
variable is set only where you intend it, and that only your provisioning
client holds the token.

## v4.6 → v4.7 — the deny layer holds at every door

Follow-up to v4.6.0, from the review of the deny layer. Four behaviour changes,
all corrective; nothing to configure.

**QR login is now gated by the access policy.** `PollQrLogin` mints an
independent session for the scanning device and consulted no access policy, so
a project that tightened its rules kept issuing sessions through QR until every
pre-existing approval expired. The approval only proves the approver was
admitted at approval time, and the session issued at completion outlives it, so
the check runs where the session is actually minted. A user the project now
refuses cannot complete a QR login, including one approved before the change.

**Password-reset mail is suppressed for refused addresses.** It was still sent
to accounts the project would not authenticate — mail the project pays for,
restoring an account that cannot log in, and confirming the address to whoever
received it. The refusal is silent, so the RPC stays enumeration-safe.

**A denied refresh no longer consumes the refresh token.** The access check ran
after the token was consumed, so tightening a policy for an existing population
sent SDK retries into replay detection: every refresh token deleted, sessions
revoked, and `refresh_token_replay_detected` in the audit log for what was a
routine config change. The refusal now happens before the token is spent, so it
is clean and retryable. If you deferred enabling `block_public_email_domains`
because of that, this is the release to do it on.

**Domain entries that could never match are now rejected — check your stored
configs BEFORE upgrading.** A `blocked_domains` or `allowed_domains` value that
canonicalization cannot resolve to a bare domain — a wildcard, a leading or
doubled dot, a scheme or a path — is now refused instead of being stored as a
rule that silently matches nothing. Wildcards are the common case, since
matching is exact-domain.

This is validated on READ, not only on write: the project resolver parses each
project's stored `config_json` on resolution, and a parse failure makes it
refuse that project. **A project whose `access` block already carries such an
entry stops resolving entirely once you upgrade — every request to it fails,
not just its next config write.** Audit your projects' `access.allowed_domains`
and `access.blocked_domains` for entries that are not bare domain names and fix
them before rolling out. The entries were enforcing nothing either way, so
removing them changes no policy that was actually in effect.

## v4.5 → v4.6 — work-email-only projects (additive)

A project's `access` block gains a **deny layer** that subtracts from whatever
`access.mode` admits: `block_public_email_domains` (the "work email only"
switch), `blocked_domains`, and `exempt_emails`. All three are additive and
default off, so a project that sets none of them keeps exactly the access its
mode already granted. The env-configured default project gets the same policy
via `GATEWAY_DEFAULT_PROJECT_BLOCK_PUBLIC_EMAIL_DOMAINS`,
`GATEWAY_DEFAULT_PROJECT_BLOCKED_EMAIL_DOMAINS` and
`GATEWAY_DEFAULT_PROJECT_EXEMPT_EMAILS`.

Two things to know before switching it on:

**It gates login, not just signup.** Turning on `block_public_email_domains`
stops authenticating accounts already registered on consumer domains, not just
new ones. That is deliberate — gating only signup leaves the restriction
permanently half-applied — but it means enabling it on a live project logs
those users out at their next authentication. List anyone who must keep their
existing address in `exempt_emails` **in the same config write**.

**Email change is now gated by the access policy.** This is a fix, not
just a new feature: `RequestEmailChange` and `ConfirmEmailChange` previously
consulted no access policy, so on any restricted project a user could move
their account to an address the project refuses — an `allowlist` project's
member could walk to an unlisted domain. Both now enforce the policy (as a
login, so `invite` projects still permit it), and redemption re-checks because
a change token outlives the request. If you relied on unrestricted email change
on an allowlist or invite project, that door is closed.

**A trailing dot in a configured domain now matches.** `canonicalizeDomain`
strips a trailing FQDN dot, so an existing `allowed_domains` entry written as
`corp.example.` previously matched nothing and now admits everyone at
`corp.example`. That widens an allowlist, so check your `access` blocks for
entries with a trailing dot before upgrading. The same fix is what makes
`blocked_domains` entries reliable.

**The deny layer needs a mode that admits someone.** Setting
`GATEWAY_DEFAULT_PROJECT_BLOCK_PUBLIC_EMAIL_DOMAINS` (or the blocked/exempt
variables) while `GATEWAY_DEFAULT_PROJECT_ACCESS_MODE` is left at its default
`closed` fails the boot: a deny layer subtracts from what the mode admits, and
on a mode that admits nobody it can never fire. Set the access mode to `open`,
`allowlist` or `invite` in the same change.

## v4.4 → v4.5 — guardian listings are paged (additive)

`ListManagedChildren` and `GetGuardians` gain `limit` (default 50, max 200)
and an opaque `cursor`, and their responses gain `next_cursor`. The fields are
additive, but the default is a real change: a client that ignores them gets
the first 50 rather than everything. That is the point — neither listing was
bounded before, and neither was the query behind it.

Walk the pages with `next_cursor` (empty on the last page) if you need the
full set.

The summary-only responses and the omission of aged-out accounts are NOT new
here — both shipped in v4.3.0 with the managed-minor epic. See that release's
notes if you are upgrading across it.

## v4.2 → v4.3 — managed minor accounts (additive)

The managed-minor epic: guardian edges, parent-created child accounts, a
guardian-authorized management surface, per-jurisdiction age thresholds, and
date-of-birth collection on every signup path. Every proto change is additive
and nothing changes with the age gate off, no `jurisdictions` block, and
`GATEWAY_AGEGATE_REQUIRE_DOB` unset. Six migrations apply with
`identity migrate`.

**Both guardian listings return summaries, not full records.**
`ListManagedChildren` and `GetGuardians` carry id, username, display name,
avatar, role, status, market, age band and is_minor. Email, recovery email,
phone number, date of birth and login state are reachable only through
`GetManagedChildProfile`, which requires a step-up re-authentication — the same
bar that already applied to reading one child. `GetGuardians` is trimmed for
the same reason in the other direction: it hands one guardian the records of
their co-guardians. `ListManagedChildren` additionally omits accounts that have
aged past the adult threshold; the edge survives as consent history, but every
management RPC already refuses such an account.

If your client renders a child's email or phone from a listing, switch it to
`GetManagedChildProfile` and collect the step-up password.

### Required-DOB completion step (behavior change if `GATEWAY_AGEGATE_REQUIRE_DOB` is already on)

Extends what `GATEWAY_AGEGATE_REQUIRE_DOB` covers. Previously it bound only
`PasswordSignup`; every other session-issuing path (OAuth, hosted-OAuth
redeem, native mobile OAuth, passwordless code and magic link, passkey
signup and login, TOTP second factor, QR poll, invitation acceptance, token
refresh) created or activated accounts with `date_of_birth_ms = 0` —
adult-classified by default, a complete child-protection bypass. With the
flag on, those paths now refuse token issuance for a dob-less account at
the shared chokepoint and return `FAILED_PRECONDITION` with the stable
`dob_required` message token and a `DOBRequiredDetails` error detail
carrying a 10-minute **completion ticket**. The client submits the date of
birth with the new unauthenticated `SubmitDateOfBirth` RPC; a TEEN/ADULT
result completes the sign-in with tokens, a CHILD-band result lands in
`USER_STATUS_PENDING_PARENTAL_CONSENT` with none.

**Wire additions are additive**: the `SubmitDateOfBirth` RPC, its
request/response messages, and the `DOBRequiredDetails` error-detail
message. Access tokens gain an optional `purpose` claim (absent on every
existing token).

**If you verify identity's JWTs yourself, you must reject purpose tokens.**
A completion ticket is signed with the same key, carries the same `aud`, and
is handed to an *unauthenticated* caller inside an error detail — the only
thing separating it from a session token is the `purpose` claim. Inside
identity the rule is enforced in the shared verifier (`jwt.VerifyAccessToken`
refuses any token with a non-empty `purpose`; the redeeming flow uses
`jwt.VerifyPurposeToken`), so the HTTP middleware, the native-gRPC surface,
and anything else on that path are covered. **Outside** identity — an
embedding host's own gRPC interceptor, an API gateway, or a downstream
resource server validating through the published JWKS — you own the check:
reject any token whose `purpose` claim is set. See `docs/embedding.md`.

**Boot-time invariant.** `GATEWAY_AGEGATE_REQUIRE_DOB=true` now requires
`GATEWAY_AGEGATE_ENABLED=true` and the server refuses to boot otherwise.
Enforcement short-circuits when the gate is off, so the pair used to boot
clean and enforce nothing while claiming the opposite.

**Nothing changes unless you enable the flag.** With
`GATEWAY_AGEGATE_REQUIRE_DOB` unset, every path behaves exactly as before.

Two operator-visible consequences of turning it on:

- **Pre-existing accounts without a DOB hit the completion step at their
  next login or refresh.** `RefreshToken` included — a long-lived session
  stops rotating until the user submits a date of birth. That is the flag
  working; brief client teams on the `dob_required` handling before
  enabling. The refusal is deliberately non-destructive: the presented
  refresh token is NOT consumed, so a client that retries it gets the same
  refusal rather than tripping replay detection (which would sign the user
  out on every device).
- **Anonymous sessions are unaffected** (they never carry a DOB; the
  product `minimum_age_band` gate remains their age guardrail), and
  admin-created accounts (`CreateUser`) simply meet the step at first
  sign-in, since creation mints no tokens.

### Guardian edges (additive)

Adds the guardian edge: the authorization fact that one account
(`guardian_user_id`) manages another (`child_user_id`), stored in a new
project-scoped `guardian_edges` table.

**Wire additions are additive** — two new RPCs: `ListManagedChildren`
(self-only: the guardian is always the session user; the request carries no
user id field) and `GetGuardians` (callable by a guardian of the child or a
project admin, with an account-agnostic `PERMISSION_DENIED` for everyone
else). Two new audit events: `guardian_edge_created` (on consent grant) and
`guardian_edge_removed` (on consent revocation).

**Migrations** (postgres 0031, sqlite 0016), applied with
`identity migrate`, create the `guardian_edges` table and **backfill one edge
per active parental consent whose adult and child both still exist**, with the
consent's grant instant as the edge's creation time. Existing active consents
gain edges automatically; revoked consents and consents referencing a deleted
account are deliberately skipped (the consent record outlives account
deletion; the edge must not).

**Size the migration window.** On PostgreSQL the backfill has to suspend row-
level security on `users` and `parental_consents` (the migrate connection sets
no `app.current_project_id`, so a forced RLS read would silently backfill zero
rows). Those `ALTER TABLE` statements take `ACCESS EXCLUSIVE`, and the pgx
driver runs the migration in one transaction — so reads and writes of `users`
block for the length of the backfill. Migration 0032 then builds the username
unique index non-concurrently, blocking writes again. Both are brief on a
small `users`/`parental_consents` table and worth scheduling on a large one.

One behavior note: `RevokeParentalConsent` now also removes the revoking
adult's guardian edge, and the child is re-gated to
`PENDING_PARENTAL_CONSENT` only when **no active consent remains** for it.
Under the current single-active-consent model that is exactly the previous
behavior; the rule is structured for concurrent multi-guardian consent.

### Parent-creates-child managed accounts (additive)

Adds `CreateManagedChildAccount`: one authenticated call from an adult
creates a working child account, born `USER_STATUS_ACTIVE` under the
caller's guardianship (it never passes through
`USER_STATUS_PENDING_PARENTAL_CONSENT`), with the guardian edge and a
`ConsentRecord` committed in the same transaction. The consent bar is
`GrantParentalConsent`'s, unchanged: a strong verified factor on the adult's
account **and** a step-up password re-entry, with the guardian derived from
the session.

**Wire additions are additive**: the `CreateManagedChildAccount` RPC and its
messages, `User.username` (field 28), and the
`managed_child_account_created` audit event. The child is identified by a
parent-chosen username rather than an email; the credential is either a
parent-set password or a passkey **enrolment ticket** the child's device
redeems through `BeginPasskeyRegistration` / `CompletePasskeyRegistration`
within 15 minutes (those two RPCs now accept an `enrolment_token` for a
session-less child device; presenting both a session and a ticket is
`INVALID_ARGUMENT`).

**Migrations** (postgres 0032, sqlite 0017), applied with `identity migrate`,
add `username TEXT NOT NULL DEFAULT ''` to `users` plus a **partial** unique
index on `(project_id, username) WHERE username <> ''`, so existing
email-identified accounts (all of which have an empty username) are
unaffected.

Two things to know before enabling the flow:

- **The project access mode does not gate it.** This is not self-signup: an
  active adult in the project may create children under `invite` and
  `closed` as well as `open`. A minor caller, an inactive caller, or a date
  of birth that classifies as ADULT is rejected.
- **Username-identified accounts sign in with `PasswordLogin`** using the
  username in place of the email. If your client validates that the login
  identifier looks like an email address, relax it before rolling out child
  accounts.
- **`PasswordLogin`'s response code changed for identifiers with no `@`,
  unconditionally.** Such a value is now a username candidate, so an unknown
  one gets the uniform `UNAUTHENTICATED` invalid-credentials refusal instead
  of the old `INVALID_ARGUMENT` "malformed email" — the same answer an unknown
  email gets, so the endpoint discloses neither which identifier form was
  tried nor whether the account exists. An *empty* identifier is still
  `INVALID_ARGUMENT`, and a malformed address that does contain `@` still
  fails email validation. A client branching on `INVALID_ARGUMENT` to render
  a "not a valid email" hint must move that check client-side.
- **The verified-email gate does not apply to accounts with no email.**
  `GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL` (default on) is scoped to accounts
  that actually have an address; a managed child has none to verify, so the
  parent-set password works on a stock deployment.
- **A parent needs a password.** Step-up re-authentication is a password
  re-entry, so an adult who signed up through OAuth or passkey-only and has
  no password set cannot create or manage a child account. Inherited from
  the `GrantParentalConsent` bar (#448) and unchanged here; if your product
  onboards parents through social login only, give them a password before
  rolling out managed children.

### Parental account management (additive)

Adds the guardian-authorized management surface over a child account:
`GetManagedChildProfile`, `SetManagedChildPassword`,
`SetManagedChildUsername`, `RevokeManagedChildSessions`,
`DeactivateManagedChildAccount`, `ReactivateManagedChildAccount`, and
`DeleteManagedChildAccount`. Parents can now run their child's account
without the child's credentials and without an admin credential — a
requirement under COPPA, the UK Children's Code, and India's DPDP Rules 2025.

**Wire additions are additive**: seven RPCs and their request/response
messages, plus seven audit events (`guardian_child_profile_viewed`,
`guardian_child_password_set`, `guardian_child_username_changed`,
`guardian_child_sessions_revoked`, `guardian_child_deactivated`,
`guardian_child_reactivated`, `guardian_child_deleted`). No migrations, no
new configuration.

Every one of the RPCs is gated on **both** an active guardian edge from the
session user to the child **and** a `step_up_password` re-entry on the call
itself — holding a valid session is never enough. A caller without an edge
receives an account-agnostic `PERMISSION_DENIED` that does not disclose
whether the child account exists.

Three behaviors worth briefing client teams on:

- **Rights lapse when the child ages out.** A guardian edge to a user who has
  passed the adult threshold that applies to them stops conferring management
  rights (`FAILED_PRECONDITION`, evaluated per call, so it takes effect on the
  birthday). The now-adult account's own sessions are deliberately left
  running. With age-gating off no band can be derived and the edge alone
  authorizes, so gate-off deployments see no change.
- **Revoking consent ends management immediately.** `RevokeParentalConsent`
  deletes the edge, and the next management call from that adult is refused —
  no cached authorization, no grace period.
- **Deletion is immediate and irreversible.** `DeleteManagedChildAccount`
  runs the same hard-delete cascade as the admin `DeleteUser` RPC (not the
  30-day self-service grace window). The `ConsentRecord` and the audit trail
  survive the erasure, per the retention posture consent records already had.

**One response-shape fix ships with this.**
`RevokeParentalConsentResponse.child_status` previously always reported
`USER_STATUS_PENDING_PARENTAL_CONSENT`. It now reports the status the child
account was actually left in — which differs only when another guardian's
consent remains active, in which case the child correctly stays
`USER_STATUS_ACTIVE`.

### Per-jurisdiction age thresholds (additive)

Adds per-market age thresholds: a project's `config_json` gains a
`jurisdictions` block (`default` + `thresholds`, each entry a
`child_max_age`/`adult_age` pair), and accounts gain a **market** that
selects which pair their age band derives from (resolution: stored market →
project default → strictest configured ceiling → the env
`GATEWAY_AGEGATE_*` pair).

**Nothing changes unless you configure it.** A project with no
`jurisdictions` block classifies exactly as before. The wire additions are
additive (`User.market` field 27, `ConsentRecord.market` field 12,
`PasswordSignupRequest.market` field 6, and the new authenticated
self-service `SetAccountMarket` RPC, audited as `account_market_changed`),
and `buf breaking` stays clean against the previous release.

**Migrations** (postgres 0030, sqlite 0015), applied with
`identity migrate`, add `market TEXT NOT NULL DEFAULT ''` to both `users`
and `parental_consents`. Both are metadata-only on PostgreSQL (constant
default, no table rewrite); existing rows read as "no market on file" and
keep their current classification.

One behavior note: when a project DOES configure `jurisdictions`,
`SetAccountMarket` (and signup with a `market`) rejects a code the project
has not declared, and an account whose new market moves it into the child
band without active parental consent is re-gated to
`PENDING_PARENTAL_CONSENT` with its sessions revoked immediately.

## v4.1 → v4.2 — product-agnostic defaults (one behavior change)

v4.2 removes every consumer-specific value that had accreted in the repo:
product names, project slugs, domains, and operator addresses are deploy-time
`GATEWAY_*` config, never server literals.

**One behavior change.** The default for `GATEWAY_DEFAULT_PRODUCT` — the
product slug attributed to a request with no `X-Product` header — changes
from a consumer-specific slug to `"default"`. If you never set the variable,
your untagged (legacy-header) clients were previously stamped with that old
slug; after upgrade they are stamped `"default"`, which matches no entry in
your project's `products` policy. Because an absent slug imposes no age
restriction, **legacy clients would silently stop receiving age-gate
enforcement**.

**Action required before rollout** if you rely on the default (i.e. you have
never set `GATEWAY_DEFAULT_PRODUCT`): set it explicitly to your primary app's
slug — the same slug your `config_json` `products` block keys on. If you
already set the variable, nothing changes.

## v4.0 → v4.1 — anonymous identity (additive)

v4.1 adds anonymous sign-in: credential-less accounts with a stable id that
can later gain a credential without changing it (see
[ADR-0013](./adr/0013-anonymous-identity.md) and the
[docs-site page](../docs-site/src/pages/docs/auth/anonymous.astro)).

**Nothing changes unless you turn it on.** The feature defaults off, the
new RPCs return `UNIMPLEMENTED` until a project enables it, the wire
additions are additive (`User.is_anonymous` field 26; two new RPCs), and
the `anonymous` JWT claim is emitted only for anonymous accounts, so
tokens for identified users are byte-identical to v4.0.

**Migrations** (postgres 0028, sqlite 0013), applied with
`identity migrate`, add `users.is_anonymous` and **rebuild the per-project
email unique index as a partial index** over non-empty addresses — every
anonymous account carries an empty email, so a total index would make the
second one a duplicate-key error. Uniqueness still binds, case-insensitively,
for every user that has an address.

> On a large `users` table the index builds take a SHARE lock (blocks
> writes, allows reads) for their duration, and **two** of the three new
> indexes build over every existing row: the partial email unique index and
> `users_project_created_id_nonanon_idx` (its `WHERE NOT is_anonymous`
> predicate is true for all pre-existing rows). Their predicate columns do
> not exist pre-migration, so neither can be pre-built directly — instead,
> pre-add the columns (metadata-only on PostgreSQL 11+, matching the
> migration's own DDL so its `IF NOT EXISTS` clauses no-op), then pre-build
> both heavy indexes concurrently, outside a transaction:
>
> ```sql
> ALTER TABLE users ADD COLUMN IF NOT EXISTS is_anonymous BOOLEAN NOT NULL DEFAULT FALSE;
> ALTER TABLE users ADD COLUMN IF NOT EXISTS anonymous_last_seen_ms BIGINT NOT NULL DEFAULT 0;
> CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS users_project_email_partial_uidx
>     ON users (project_id, lower(email)) WHERE email <> '';
> CREATE INDEX CONCURRENTLY IF NOT EXISTS users_project_created_id_nonanon_idx
>     ON users (project_id, created_at_ms, id) WHERE NOT is_anonymous;
> ```
>
> The third index — the sweep's `users_project_anonymous_last_seen_idx` —
> needs no pre-build: its `WHERE is_anonymous` predicate is false for every
> pre-existing row, so it builds empty in constant time.

**To enable it**, per deployment (default project) or per project in
`config_json`:

| Variable | Default | Notes |
| --- | --- | --- |
| `GATEWAY_ANONYMOUS_ENABLED` | `false` | turns on `SignInAnonymously`. **Turning it back off is destructive — see the warning below.** |
| `GATEWAY_ANONYMOUS_REQUIRE_ASSURANCE` | `false` | gates it on the assurance layer; **boot fails** if set while `GATEWAY_ASSURANCE_ENABLED=false` |
| `GATEWAY_ANONYMOUS_RETENTION_DAYS` | `30`, raised automatically to exceed `GATEWAY_REFRESH_EXPIRY_SECONDS` when left unset (logged once at boot as `anonymous_retention_raised`) | days of inactivity before reaping; an **explicitly set** window that does not exceed the refresh lifetime **fails boot**; `0` disables the sweep. Deployment-wide, and the sweep reaches the **boot-default project only** — see below |

Two things to know before enabling:

1. **Sign-in is independent of `access.mode`; upgrading is not.** A project
   running `mode: closed` still hands out anonymous sessions — but
   `UpgradeAnonymousAccount` is enforced with signup semantics and returns
   `PERMISSION_DENIED` under `closed` (the default),
   `invite`, or an off-list `allowlist`. Setting only the
   `GATEWAY_ANONYMOUS_*` variables therefore gives you working sign-in and an
   upgrade path that always fails; open the project for the upgrade half to
   work. Control anonymous traffic with assurance and rate limits, not the
   access mode.
2. **The password upgrade returns no session by default.** With
   `GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL` on (the default),
   `UpgradeAnonymousAccount`'s password arm promotes the account, sends a
   verification email, revokes the anonymous session, and returns **empty**
   `accessToken`/`refreshToken` — `OK`, not an error. Clients must branch on
   an empty token rather than discarding their pair expecting replacements.
   The OAuth arm returns a new pair, because the provider verified the
   address.
3. **Age-gated (COPPA) deployments: the password upgrade is refused.** With
   `GATEWAY_AGEGATE_ENABLED=true` and `GATEWAY_AGEGATE_REQUIRE_DOB=true`,
   `UpgradeAnonymousAccount`'s password arm returns `INVALID_ARGUMENT` —
   the request cannot carry a date of birth, and admitting it would mint an
   account that skips the parental-consent flow `PasswordSignup` enforces.
   Anonymous sessions also **fail closed at product age gates**: a product
   with a `minimum_age_band` refuses them (their age is unknowable), while
   products with no minimum stay open to them. On the refresh path that
   refusal is evaluated **before** the presented refresh token is consumed,
   so a product that gains a minimum mid-session refuses future rotations
   without burning the account's only credential — removing the minimum
   restores the sessions. Collecting a DOB on the
   upgrade is a planned addition (ADR-0013 "Not shipped").
4. **Downstream services must check the `anonymous` claim** before granting
   anything that assumes a verified human. An anonymous `sub` is cheap to
   mint, and `email` is empty rather than absent-because-unverified, so code
   that only tests "is there a sub?" will treat a farmed account as a user.

> **⚠️ Disabling anonymous sign-in destroys existing anonymous accounts.**
>
> `GATEWAY_ANONYMOUS_ENABLED=false` is not a pause. The moment it flips:
>
> 1. `RefreshToken` returns `PERMISSION_DENIED` for every existing anonymous
>    user. A refresh token is that account's **only** credential, so those
>    sessions are immediately unrecoverable.
> 2. Their activity clock stops, because it only advances on a successful
>    refresh — so every one of them goes idle *by construction*.
> 3. The retention sweep runs **independently of the enable flag** (it is
>    gated only on `GATEWAY_ANONYMOUS_RETENTION_DAYS`), so one retention
>    window later — 30 days at defaults — it hard-deletes them and every
>    cascaded row.
>
> The users who lose data are precisely the active ones. Before turning the
> feature off, do one of:
>
> - set `GATEWAY_ANONYMOUS_RETENTION_DAYS=0` first, which disables the sweep
>   and leaves the rows in place (they stay unreachable, but recoverable if
>   you re-enable); or
> - drive users through `UpgradeAnonymousAccount` while the feature is still
>   on, so they hold a real credential before the switch flips.

**The retention sweep covers the boot-default project only.** A
control-plane deployment that enables anonymous sign-in on other projects
must reap those rows itself; otherwise they accumulate indefinitely from an
unauthenticated endpoint.

**Rollback** (`0028.down` / `0013.down`) **deletes anonymous users.** They
cannot be represented in the pre-0028 schema and hold no credential to sign
back in with, so the deletion is the honest outcome rather than a
half-applied rollback.

**Identity verification is hardened alongside this feature, whether or not
anonymous sign-in is enabled.** `BeginIdentityVerification` now refuses
anonymous callers (`FAILED_PRECONDITION` — every admitted call opens a paid
provider session against an account the retention sweep can still delete)
and carries a per-IP quota, `GATEWAY_RATE_LIMIT_IDV_PER_IP` (default `5`
per rate-limit window). Deployments that legitimately begin more than five
verifications per IP per window — e.g. behind a shared corporate NAT —
should raise it.

## v3.x → v4.0 — CAPTCHA becomes the client-assurance layer (breaking)

v4.0 replaces the inline-CAPTCHA design with the client-assurance layer
(App Attest / Play Integrity / Turnstile / reCAPTCHA behind one short-lived
assurance token — see
[ADR-0012](./adr/0012-client-assurance-layer.md) and the
[docs-site page](../docs-site/src/pages/docs/auth/assurance.astro)).
The new surface defaults off, so a deployment that never enabled CAPTCHA
gains no behaviour — **but read the environment section below before
pulling the image.** Every removed `GATEWAY_CAPTCHA_*` variable must be
DELETED from your environment, not merely set to `false`: the server
refuses to boot while any of them is *present*, whatever its value.

That check is deliberate. The rename would otherwise fail OPEN — a v3
operator who set `GATEWAY_CAPTCHA_ENFORCE_PASSWORD_LOGIN=true` and pulled
v4 would boot clean with zero enforcement on six auth endpoints and no
signal. Failing closed is the only safe direction, but it means a
forgotten `GATEWAY_CAPTCHA_ENABLED=false` left in a compose file, a Helm
values template, or an ECS task definition will crash-loop the v4 image.
The error names every offending variable and its replacement.

**Wire (clients):** the `captcha_token` request field is removed from
`PasswordSignup`, `PasswordLogin`, `RequestPasswordReset`,
`RequestEmailLoginCode`, `RequestMagicLink`, and `BeginPasskeySignup`
(field numbers reserved). A web client now exchanges its captcha solution
first — `IssueAssuranceToken {platform:"web", webToken:…}` — and attaches
the returned token as the `X-Assurance-Token` header on the gated call.
The storage migrations (postgres 0027, sqlite 0012) are ordinary additive
migrations applied with `identity migrate`.

**Environment:** rename / replace. **Unset the left-hand column** — the
server refuses to boot while any of these is present, even set to `false`
or the empty string:

| v3.x — must be UNSET | v4.0 |
| --- | --- |
| `GATEWAY_CAPTCHA_ENABLED` | `GATEWAY_ASSURANCE_ENABLED` |
| `GATEWAY_CAPTCHA_PROVIDER` | `GATEWAY_ASSURANCE_WEB_PROVIDER` |
| `GATEWAY_CAPTCHA_TURNSTILE_SECRET` / `_SITE_KEY` | `GATEWAY_ASSURANCE_TURNSTILE_SECRET` / `_SITE_KEY` |
| `GATEWAY_CAPTCHA_RECAPTCHA_SECRET` / `_SCORE_THRESHOLD` | `GATEWAY_ASSURANCE_RECAPTCHA_SECRET` / `_SCORE_THRESHOLD` |
| `GATEWAY_CAPTCHA_ENFORCE_*` (6 toggles) | `GATEWAY_ASSURANCE_ENFORCE_*` (same six, same defaults) |

New (all optional): `GATEWAY_ASSURANCE_IOS_TEAM_ID` / `_IOS_BUNDLE_ID` /
`_IOS_ENV`, `GATEWAY_ASSURANCE_ANDROID_PACKAGE_NAME` /
`_ANDROID_CERT_SHA256_DIGESTS` / `_ANDROID_SA_KEY_JSON`,
`GATEWAY_ASSURANCE_TOKEN_TTL_SECONDS`,
`GATEWAY_ASSURANCE_CHALLENGE_TTL_SECONDS`,
`GATEWAY_ASSURANCE_DEVICE_RETENTION_DAYS` (default 90 — how long an
attested device survives after its last refresh; 0 keeps them forever),
`GATEWAY_ASSURANCE_WEB_TOKEN_TTL_SECONDS` (default 300 — the web arm's
own, shorter token lifetime), `GATEWAY_RATE_LIMIT_ASSURANCE_PER_IP`;
plus `GATEWAY_ASSURANCE_ALLOW_PROJECT_ONLY` — optional in general, but
**required** when you enable assurance with no env-level arm (every app
identity in per-project `config_json`), since the server otherwise
refuses to boot; per-project app identities go
in `config_json` `assurance`, authored with the operator RPC
`AdminSetProjectAssurance` (it takes the Play service-account key in
plaintext and encrypts it server-side under `GATEWAY_PROJECT_SECRETS_KEY`,
mirroring `AdminSetProjectOAuthProvider`), and read back with
`AdminGetProjectAssurance` — the only way to confirm an encrypted key
survived a rotation.

**Native gRPC embedders:** the three assurance RPCs are bridged onto
`RegisterGRPC` alongside the existing ones, so a host that enables any
`GATEWAY_ASSURANCE_ENFORCE_*` toggle can still obtain a token from the
same surface (the v3 CAPTCHA solution used to ride inside the request
message; it is now the `X-Assurance-Token` metadata key).

**Embedders:** `Options.CaptchaVerifier` is now
`Options.AssuranceWebVerifier`; the handler constructor no longer takes a
verifier (it is wired into the auth service). The public `pkg/captcha`
package is gone — it moved to `pkg/assurance` with a shape-identical
`Verifier` interface, so a custom verifier only needs its import swapped.

**Token verifiers:** `pkg/jwt.VerifyAccessToken` now rejects a token with
no `sub` claim. Every access token this server has ever minted carries
one, so this affects only callers that hand it non-access tokens; it is
what keeps an assurance token (deliberately subject-less) from ever
authenticating as a user.

---

## TL;DR

Upgrading from any **pre-v1.0** release to **v1.0** is a **breaking schema
reset**. All pre-v1.0 releases are deprecated. There is no in-place data
migration in this release.

- **Greenfield / no data you must keep:** do a **fresh install** of v1.0
  against an empty database. This is the supported and recommended path.
- **You ran a pre-v1.0 build with data you must keep:** there is **no
  first-party automated data migration**. No production deployment ran the
  legacy model, so no backfill is built or maintained. If you genuinely have
  pre-v1.0 data with rows, you must migrate it manually against a backup or
  copy; you are on your own.

Within the v1.x line, upgrades are ordinary additive migrations applied with
`identity migrate`; this guide is specifically about the pre-v1.0 → v1.0 jump.

## Why it is a reset

v1.0 is the Project / Tenant / Domain redesign. It inverts the storage
cardinality of the datastore, so the leading key of every data-plane table
changes. See [ADR-0002 — Project is the isolation shard](./adr/0002-project-is-the-isolation-shard.md)
for the decision, and [`docs/IDENTITY.md`](./IDENTITY.md) plus the other ADRs
under [`docs/adr/`](./adr/) for the full model.

### What changed in the model

| Pre-v1.0 | v1.0 |
|---|---|
| `tenant_id` is the physical shard **and** the leading key of every data-plane table. | **`project_id`** is the leading key. The **Project** is the isolation shard; it references a control-plane `projects` row. |
| `mode = single \| multi` boot flag forks the deployment; in `multi` each org-shard is its own `tenant_id`. | **`mode` removed.** One code path resolves the **Project** per request (from an `X-Project-Key` credential or the `Host` header), then the **Tenant** from the user's email domain. |
| **Organization** / **OrganizationMembership** model `OrganizationSignup`. | **Organizations removed.** Multitenancy is modelled by **Projects** (the shard) containing **Tenants** auto-formed from verified email domains. |
| A tenant string is both the company and the shard (1:1, same string). | Three distinct concepts: **storage scope** (physical shard), **Project** (control-plane isolation entity, 1 per storage scope), **Tenant** (data-plane company, many per Project). |

### What changed in config

The `mode` knob and its companions are gone. Remove these env vars if you set
them:

- `GATEWAY_IDENTITY_MODE`
- `GATEWAY_TENANT_HOST_BASE_DOMAIN`
- `GATEWAY_TENANT_RESOLUTION_SOURCES`

v1.0 adds the control-plane default project. In a clean install these default
to distinct values — the project **id** (`GATEWAY_DEFAULT_PROJECT_ID`, default
`default`) is intentionally **not** equal to the storage scope
(`GATEWAY_DEFAULT_TENANT_ID`, default `local`), per ADR-0002:

- `GATEWAY_DEFAULT_PROJECT_ID` — id of the default control-plane Project.
- `GATEWAY_DEFAULT_TENANT_ID` — the physical storage scope (shard) the default
  Project maps onto.

### New required config: `GATEWAY_PROJECT_SECRETS_KEY` (postgres)

Per-project OAuth providers (each Project configures its own Google/Microsoft/
Apple/OIDC providers, Firebase-style) store provider secrets **encrypted at
rest**. The encryption key is supplied via `GATEWAY_PROJECT_SECRETS_KEY`, a
**base64-encoded 32-byte** key.

**This is a breaking change for postgres deployments:** when
`GATEWAY_REPO_DRIVER=postgres` (the default), boot now **fails fast** unless
`GATEWAY_PROJECT_SECRETS_KEY` is set. Generate one and set it **before**
upgrading:

```sh
openssl rand -base64 32
```

Drivers without a control plane (`sqlite`, `memory`) pin every request to the
default project and draw OAuth providers from the `GATEWAY_OAUTH_*` env vars, so
they do **not** require the key. Rotating or losing the key invalidates every
per-project provider secret already stored (they must be re-encrypted).

### Removed: `GATEWAY_NATIVE_OAUTH_*_AUDIENCES_BY_PRODUCT`

Native mobile sign-in accepted-audience configuration is now **per-project**,
carried in a project's `config_json` under
`oauth.<provider>.native_audiences` (an array of accepted `aud` values). This
replaces the per-product stopgap env vars shipped the prior week:

- `GATEWAY_NATIVE_OAUTH_GOOGLE_AUDIENCES_BY_PRODUCT` — **removed**
- `GATEWAY_NATIVE_OAUTH_APPLE_AUDIENCES_BY_PRODUCT` — **removed**

**Migrate:** move each `product=aud1 aud2` entry to the corresponding project's
`config_json` (`oauth.google.native_audiences` / `oauth.apple.native_audiences`
/ the new `oauth.microsoft.native_audiences`). The plain
`GATEWAY_NATIVE_OAUTH_{GOOGLE,APPLE,MICROSOFT}_AUDIENCES` env vars are **kept**
as the **default project's** seed (a non-default project never inherits them),
and `GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS` (product → project resolution) is
**kept**. This release also adds **native Microsoft** login (mirrors the hosted
verifier: issuer derived from the token's `tid`, `email → preferred_username →
upn` coalescing, and a **verbatim** nonce — unlike Apple's hashed nonce). It is
breaking, but the `*_BY_PRODUCT` vars shipped only the prior week.

> **⚠️ Do not silently disable native login.** `GATEWAY_NATIVE_OAUTH_ENABLED`
> auto-defaults to `true` only when at least one of the **plain**
> `GATEWAY_NATIVE_OAUTH_{GOOGLE,APPLE,MICROSOFT}_AUDIENCES` env vars is set — it
> no longer considers the removed `*_BY_PRODUCT` vars. If you migrate by moving
> audiences into `config_json` **and** clearing the plain env vars, the flag
> auto-defaults to **`false`** and `NativeOAuthLogin` returns
> `FailedPrecondition`. Such deployments **must set
> `GATEWAY_NATIVE_OAUTH_ENABLED=true` explicitly.**

> **🔒 Security — Microsoft nOAuth hardening (behavior change, hosted + native).**
> Microsoft sign-in defaults to **multi-tenant**: the expected issuer is derived
> from the token's own `tid`, so **any** Azure AD tenant — including an
> attacker-controlled one — can mint a valid token bearing an arbitrary `email`.
> Combined with email-based account federation this is an
> [nOAuth](https://www.descope.com/blog/post/noauth)-class account-takeover
> vector: an attacker presents a token carrying a **victim's email** and takes
> over the victim's account.
>
> This release **closes the vector by default** — hosted (`pkg/oauth/microsoft.go`)
> and native (`pkg/oauth/native.go`) alike. A Microsoft email is now trusted as
> verified (the precondition for federation) **only** when **one** of:
>
> - the issuing tenant is **pinned** — a single-tenant `tenant_id`
>   (`GATEWAY_MICROSOFT_TENANT_ID` for the default project, or
>   `oauth.microsoft.tenant_id` per project), OR the token's `tid` matches a new
>   **tenant allow-list** (`GATEWAY_OAUTH_MICROSOFT_ALLOWED_TENANTS`,
>   comma-separated, for the default project; `oauth.microsoft.allowed_tenants`
>   per project); OR
> - the token carries **`xms_edov == true`** (Microsoft's email-domain-owner-verified
>   claim, accepted as a JSON bool or the string `"true"`).
>
> A non-standard `verified_email == true` is **not** trusted on its own (an
> attacker tenant can set it as easily as the email), though an explicit
> `verified_email == false` is still rejected. Otherwise the email is treated as
> unverified and the login is **rejected** with `ErrEmailNotVerified` (surfaced as
> `Unauthenticated`) — matching the existing Google/Apple unverified-email
> handling, so **no** silent merge into an existing account is possible. Pinning a
> tenant also now **enforces** `tid` equality during verification (previously
> `tenant_id` only chose the authorize endpoint), so a single-tenant deployment
> rejects other tenants' tokens.
>
> **Tenant identifiers must be directory GUIDs.** Azure always stamps the token's
> `tid` as a directory (tenant) GUID, and the runtime pin compares against it
> (case-insensitively), so a value that can never equal a `tid` is **rejected by
> config validation** rather than silently failing every login. Where that
> rejection surfaces depends on where the value lives:
>
> - **env** (`GATEWAY_MICROSOFT_TENANT_ID` / `GATEWAY_OAUTH_MICROSOFT_ALLOWED_TENANTS`)
>   — fails fast at **boot** (`Config.Validate`);
> - **per-project `config_json`** (`oauth.microsoft.*`) — rejected at **admin
>   write time** for new values, but a value **already stored** from before this
>   release is validated on the **per-request project-resolution path**, so it
>   fails at request time and (until re-pinned) takes down that project's whole
>   resolution — not just Microsoft. There is no boot scan, so audit stored
>   configs before upgrading. The fields:
>
> - `allowed_tenants` (env `GATEWAY_OAUTH_MICROSOFT_ALLOWED_TENANTS` /
>   `oauth.microsoft.allowed_tenants`) — every entry must be a **GUID**;
> - `tenant_id` (env `GATEWAY_MICROSOFT_TENANT_ID` / `oauth.microsoft.tenant_id`) —
>   a **GUID**, a **meta** value (`common`/`organizations`/`consumers`, meaning "no
>   pin — multi-tenant"), or empty.
>
> When both `tenant_id` and `allowed_tenants` are set they form a **union**: a
> `tid` is accepted if it equals `tenant_id` OR is a member of `allowed_tenants`.
> A verified-domain string (e.g. `contoso.onmicrosoft.com`) is invalid in either.
> (Note the pre-existing env-var prefix divergence: `GATEWAY_MICROSOFT_TENANT_ID`
> vs `GATEWAY_OAUTH_MICROSOFT_ALLOWED_TENANTS`; the former is kept as-is to avoid a
> breaking rename.)
>
> **`xms_edov` is opt-in on the Azure side.** Azure does not emit it by default —
> add it as an optional ID-token claim on the app registration (Token
> configuration → optional claim → `xms_edov`) if you want to rely on it instead
> of pinning a tenant.
>
> **Action required:**
> - _Multi-tenant deployments that relied on blindly-trusted email_ — pin your
>   tenant(s) via `tenant_id` / `allowed_tenants` (GUIDs), or enable `xms_edov`,
>   or those logins are now rejected.
> - _Single-tenant deployments pinned by a **verified domain**_ — this is a
>   **breaking change**: re-pin `tenant_id` (or `GATEWAY_MICROSOFT_TENANT_ID`) to
>   your directory **GUID** before upgrading. An env domain-form value fails fast
>   at boot; a domain-form value **already stored** in a project's `config_json`
>   fails at request-time project resolution (no boot signal) and disables that
>   whole project until corrected — so audit and re-pin stored per-project
>   Microsoft configs first. Previously a domain-form pin silently rejected every
>   Microsoft login at runtime.

### Schema migrations involved

The model change lands across three Postgres migrations
(`internal/repo/postgres/migrations/`):

- **0013** — additive: creates the control-plane tables (`projects`,
  `project_credentials`, `project_auth_domains`, `platform_admins`) and the new
  data-plane governance tables (`tenants`, `domains`, `login_policies`,
  `tenant_memberships`, `tenant_invitations`).
- **0014** — drops the legacy `organizations` / `organization_members` tables.
- **0015** — renames each kept data-plane table's leading `tenant_id` column to
  `project_id`, re-scopes its indexes, and adds a `FOREIGN KEY` to
  `projects(id)`.

v1.0 then adds one more migration:

- **0016** — enables Postgres row-level security on the data-plane tables as
  defense-in-depth, scoped to `project_id` (`0016_enable_rls_data_plane`).

## Recommended path: fresh install

For a greenfield deployment, or any deployment without legacy data you must
keep:

1. Point v1.0 at an **empty** database.
2. Apply the schema:

   ```sh
   identity migrate          # applies all pending migrations (0001..0016)
   ```

   (Or run `migrate ... up` against `internal/repo/postgres/migrations` from
   your deploy pipeline; the binary does not auto-migrate on boot by default.)
3. Set v1.0 config (drop the removed `mode` vars; the default project id and
   storage scope default to `default` / `local`).
4. Start the service.
5. **Before opening the service to public traffic, bootstrap the first platform
   admin.** `CreateFirstPlatformAdmin` is a one-time, trust-on-first-use RPC
   that stays open only while `platform_admins` is empty, so a fresh,
   internet-exposed deployment has a window in which an anonymous caller could
   win the first-admin race. Create the first admin over a private network
   first, and/or set `GATEWAY_ADMIN_API_SECRET` (which then also gates the
   bootstrap on the `X-Admin-Secret` header) or
   `GATEWAY_DISABLE_FIRST_ADMIN_BOOTSTRAP=true` (to close the RPC entirely — the
   first admin is then created by a direct `platform_admins` insert, or by
   toggling the flag off just long enough to bootstrap and back on; no
   first-party seed CLI or migration ships for this).

SQLite backends are likewise a fresh start — the SQLite schema is the v1.0
Project-keyed shape; there is no legacy data to carry forward.

## Legacy Postgres data

There is **no first-party automated data migration** from the pre-v1.0 model to
v1.0. No production deployment ran the legacy model, so no backfill is built,
shipped, or maintained.

If you genuinely have a pre-v1.0 Postgres database with rows you must keep,
migrating it is your responsibility. Work against a backup or a copy, never the
live database. The migration is not trivial: migration 0015 renames each
data-plane table's leading `tenant_id` column to `project_id` **in place** and
attaches a `project_id → projects(id)` foreign key, so before 0015 runs you
must have created a control-plane `projects` row for **every** distinct legacy
`tenant_id` present in **any** of the ~30 FK'd data-plane tables — otherwise
0015's foreign key aborts the migration. There is no supported script for this,
and you are on your own.
