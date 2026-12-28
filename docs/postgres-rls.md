# Row security in Postgres

For whoever runs the database. No project may ever read or change a row of
another, and two things see to that, each by itself:

1. **The statement.** Every statement on a table that belongs to projects says
   `project_id = $1` in its own `WHERE`.
2. **The database.** Every such table is under Postgres's row security, with
   this policy:

   ```sql
   USING (project_id = current_setting('app.current_project_id', true))
   ```

   A statement that forgot its `WHERE`, somebody's own `psql` session, or SQL
   that was injected finds the rows of the one project its connection is held
   to. The policy has no `WITH CHECK` of its own, so Postgres asks the same of
   what is written: no row can be put into another project.

## How a statement names its project twice

The project of a request is found once, from its key, its token or its host, and
travels with the request. A statement takes it from there both times:

- **In the setting.** When a connection is taken from the pool, the server sets
  `app.current_project_id` on it, each time, so none carries the project of
  whoever had it before. In a transaction that goes over several projects, such
  as a migration, the setting is made again for each, and ends with the
  transaction.
- **In its own `WHERE`.** The same project is a parameter of the statement. It is
  also the first column of the indexes, so it is what makes the statement fast.

A request that has no project is given no connection. If the setting were missing
all the same, `current_setting(…, true)` is `NULL`, `project_id = NULL` is true
of no row, and the statement finds nothing. What goes wrong here finds too little,
never too much.

## What the role may not be

> The role the server signs in to Postgres as **must not have `BYPASSRLS`** and
> **must not be a superuser**.

Such a role is above every policy, and only the `WHERE` of each statement would be
left. Look at it with:

```sql
-- Both have to be f.
SELECT rolname, rolsuper, rolbypassrls
  FROM pg_roles
 WHERE rolname = current_user;
```

The owner of a table is above its policies too, unless the table says `FORCE ROW
LEVEL SECURITY`. Every table here does, so one role may own the tables and serve
requests. You may also run the migrations as a role that owns the tables, and
serve requests as another that owns nothing.

By hand, name the project first, or you find nothing:

```sql
SELECT set_config('app.current_project_id', 'acme', false);
SELECT id, status FROM users WHERE project_id = 'acme';
```

## Tables under row security

| What they hold | Tables |
| --- | --- |
| Accounts and what they sign in with | `users`, `identifiers`, `account_languages`, `passkeys`, `totp_secrets`, `recovery_codes`, `app_passwords`, `attached_logins`, `credentials_under_tenant`, `identity_verifications` |
| Proofs and sessions | `proof_attempts`, `session_proofs`, `sessions`, `refresh_tokens`, `tenant_visits`, `passkey_challenges`, `password_reset_tokens`, `qr_login_sessions`, `native_token_redemptions`, `attested_devices`, `assurance_challenges` |
| Tenants | `tenant_rules`, `tenant_looks`, `tenant_saml_keys`, `kept_addresses`, `sign_in_connections`, `directory_tokens`, `directory_people`, `directory_group_people`, `invitation_reports`, `groups`, `group_memberships`, `user_invitations`, `admin_help_requests` |
| Children | `guardian_edges`, `guardian_invitations`, `guardian_deletion_receipts`, `parental_consents` |
| Apps | `apps`, `app_access`, `app_sessions`, `app_renewals`, `oauth_clients`, `oidc_clients`, `oidc_authorizations`, `oidc_consents`, `project_resource_servers` |
| Programs that act for a person | `programs`, `program_words`, `program_asks`, `program_grants`, `program_requests`, `program_tokens`, `program_assertions` |
| Non-human identities | `non_human_identity_keys`, `non_human_identity_retired_keys`, `non_human_identity_states`, `non_human_identity_sessions`, `non_human_identity_assertions`, `non_human_identity_authorizations`, `non_human_identity_creation_receipts`, `non_human_identity_delegation_refresh_tokens` |
| Messages | `outgoing_messages`, `message_words`, `sender_domains`, `undeliverable_addresses` |
| What happened, and who is told | `audit_events`, `event_deliveries`, `project_webhook_subscriptions`, `project_scim_tokens`, `client_requests` |
| Kept for the [older calls](https://elloloop.github.io/identity/docs/auth/signing-in#older-calls), and going with them | `older_proofs`, `oauth_identities`, `oauth_one_time_codes`, `email_login_codes`, `magic_link_tokens`, `login_challenges`, `email_verification_tokens`, `email_change_tokens`, `phone_verification_codes`, `phone_number_claims`, `recovery_email_codes`, `user_recovery_emails` |

## Tables without it

These stand above every project, or are read to find out which project a request
is for: `projects`, `project_credentials`, `project_auth_domains`,
`project_members`, `project_owner_admissions`, `platform_admin_grants`, `tenants`,
`tenant_memberships`, `tenant_member_removals`, `tenant_invitations`, `domains`,
`domain_attempts`, `native_product_claims`, `managed_help_notices` and
`upgrade_steps`. Where such a table has a `project_id`, the `WHERE` of the
statement is what holds it.

`TRUNCATE` asks for a privilege and not for rows, so no policy stops it. Do not
grant it to the role that serves requests.

## What shows it

`TestRowsAreHeldToTheirProject` in
[`internal/store/storetest`](../internal/store/storetest) goes over a migrated
database: every table that is not in the list above has row security, forced, with
a policy that compares the setting, and the role of the tests is one it binds.
`TestStatementsSeeTheirProjectOnly` in [`internal/store`](../internal/store) reads
one table as two projects over one connection, with a statement that has no
`WHERE`, and each sees its own rows.
