# Identity

Accounts, sign-in and tenants for the products you build. One container beside
one Postgres. Apps call it over HTTP with JSON, or with a client made from its
contract, and check the tokens it signs by themselves.

## Documentation

The pages are at
**[elloloop.github.io/identity](https://elloloop.github.io/identity)**. Begin with:

| To | Read |
|---|---|
| Try it on your machine | [Quick start](https://elloloop.github.io/identity/docs/quickstart) |
| Put sign-in into an app | [Signing in](https://elloloop.github.io/identity/docs/auth/signing-in), [ways in](https://elloloop.github.io/identity/docs/users/ways-in), [sessions](https://elloloop.github.io/identity/docs/concepts/sessions) |
| Sell to companies and teams | [Tenants](https://elloloop.github.io/identity/docs/concepts/multi-tenancy), [a tenant's rule](https://elloloop.github.io/identity/docs/tenants/rule), [its own sign-in](https://elloloop.github.io/identity/docs/tenants/sign-in-connections), [its members](https://elloloop.github.io/identity/docs/tenants/members) |
| Let other apps sign people in with it | [Single sign-on](https://elloloop.github.io/identity/docs/auth/single-sign-on), [app passwords](https://elloloop.github.io/identity/docs/auth/app-passwords), [a gate for tools](https://elloloop.github.io/identity/docs/deployment/gate) |
| Set a product up | [Configuration API](https://elloloop.github.io/identity/docs/operations/configuration-api), [messages](https://elloloop.github.io/identity/docs/operations/messages), [looks](https://elloloop.github.io/identity/docs/operations/looks) |
| Run it | [Docker](https://elloloop.github.io/identity/docs/installation/docker), [migrations](https://elloloop.github.io/identity/docs/installation/database-migrations), [variables](https://elloloop.github.io/identity/docs/installation/configuration), [observability](https://elloloop.github.io/identity/docs/operations/observability) |
| Look a call up | [Reference](https://elloloop.github.io/identity/docs/api-reference/proto), made from [`identity.proto`](./proto/identity/v1/identity.proto), which is in the [Buf Schema Registry](https://buf.build/elloloop/identity) too |

In this repository:

- [How it works](./docs/IDENTITY.md): the ideas, how the parts fit, and what it leaves to others
- [Upgrade guide](./docs/UPGRADE.md): read its newest entry before you change the version
- [One account, many ways in](./docs/adr/0028-one-account-many-ways-in.md), the newest of the [decisions](./docs/adr/)
- [Running it inside a Go program](./docs/embedding.md)
- [Row security in Postgres](./docs/postgres-rls.md)
- [Rotating the signing keys](./docs/key-rotation.md)
- [Threat model of non-human identities](./docs/security/non-human-identities-threat-model.md)

## What it provides

- **Many ways in.** A mailed code or link, a code to a phone, a password, a
  passkey, Google and other providers, a tenant's own sign-in, and an
  authenticator app as a second step. A project chooses which it takes. Every
  one goes through the same two calls.
- **One account with many names.** Someone's addresses, numbers, provider
  accounts and passkeys all open the same account. They add one, take one off,
  and get back in by another when one is lost.
- **Tenants with a door of their own.** A company, a school or a team says what
  somebody has to prove to enter it, takes its own sign-in and its own directory,
  and sees who has access to what. What is a person's own stays closed to it.
- **Apps.** Other apps sign people in with it by OpenID Connect. A tenant says who
  opens each app, and an app is told when somebody leaves.
- **App passwords** for the mail program or the calendar that knows only a name
  and a password.
- **Messages in a product's own words.** Mails, texts and pages carry a product's
  name, look, sender and languages, each text of its own where it wants one.
- **Non-human identities** with keys of their own, and children's accounts that a
  parent looks after.
- **For whoever runs it**: a console for a project's own people, every setting
  described by a call, an audit log, events to your own endpoints, and metrics.

Alice signs in with a code to their address:

```sh
API=https://auth.example.com/identity.v1.IdentityService

curl -s $API/StartProof -H 'Content-Type: application/json' \
  -d '{ "use": "PROOF_USE_SIGN_IN", "way": "WAY_EMAIL_CODE", "address": "alice@acme.example" }'
# -> { "proofId": "b1f4c2d8", "codeSent": { "digits": 6, ... }, ... }

curl -s $API/FinishProof -H 'Content-Type: application/json' \
  -d '{ "proofId": "b1f4c2d8", "code": "482913" }'
# -> { "signedIn": { "user": { ... }, "accessToken": "eyJ...", "refreshToken": "rt_...", ... } }
```

What it does not do: it says who somebody is, which tenant they are in and what
their role there is. What that lets them do in your product, on which document or
in which team, is your product's to decide.

## Storage

Everything is in one Postgres. The server keeps nothing on disk, so any number of
them run beside each other. Rows of one project are kept from every other twice:
by the project in each statement, and by [row security](./docs/postgres-rls.md)
in the database. The tables, with a comment on each, are in
[`internal/repo/postgres/migrations`](./internal/repo/postgres/migrations).

## Configuration

What the whole server needs comes from `GATEWAY_*` variables, all of them on
[one page](https://elloloop.github.io/identity/docs/installation/configuration).
The first ones to set:

| Variable | What it is |
|---|---|
| `GATEWAY_POSTGRES_DSN` | Where the database is |
| `GATEWAY_PROJECT_SECRETS_KEY` | 32 random bytes in base64, `openssl rand -base64 32`. It encrypts the secrets projects store. Keep it: they cannot be read without it |
| `GATEWAY_JWT_KEYS_FILE` | The [keys](https://elloloop.github.io/identity/docs/installation/jwt-keys) that sign tokens. Without it the server makes one at each start, for a trial |
| `GATEWAY_JWT_ISSUER` | What tokens name as their issuer |
| `GATEWAY_DEFAULT_PROJECT_ACCESS_MODE` | Who may sign up in the default project. `closed` until you say otherwise |
| `GATEWAY_PASSKEY_RP_ID`, `GATEWAY_PASSKEY_ORIGIN` | The domain passkeys belong to, and the page that uses them |
| `GATEWAY_SMTP_HOST` and those beside it | Who sends the mail |
| `GATEWAY_STAFF_PROJECT_ID`, `GATEWAY_ADMIN_API_SECRET` | Where your own staff's accounts are, and the secret that makes the [first platform admin](https://elloloop.github.io/identity/docs/operations/platform-admins) |

What differs from product to product is a setting of its project, changed while the
server runs: its ways in, its look, its senders, its providers. See the
[configuration API](https://elloloop.github.io/identity/docs/operations/configuration-api).

## Deployment

```sh
# The tables first, by one of them and once per version.
docker run --rm -e GATEWAY_POSTGRES_DSN -e GATEWAY_PROJECT_SECRETS_KEY \
  ghcr.io/elloloop/identity:8.0.0 migrate

docker run -d -p 80:80 -p 9090:9090 -e GATEWAY_POSTGRES_DSN -e GATEWAY_PROJECT_SECRETS_KEY \
  ghcr.io/elloloop/identity:8.0.0
```

The server listens on port 80, with its metrics on 9090. Leave 9090 inside your
network. [Docker](https://elloloop.github.io/identity/docs/installation/docker)
and [Kubernetes](https://elloloop.github.io/identity/docs/deployment/kubernetes)
have a page each with whole files to copy.

Run `identity migrate` as a step of its own, before the new version serves. A few
versions move rows and ask you to look first; the
[upgrade guide](./docs/UPGRADE.md) says which.

## Working on it

```sh
make services-up                # a Postgres for the tests
GATEWAY_TEST_POSTGRES_DSN='postgres://identity:identity@localhost:5432/identity?sslmode=disable' make test
make lint
make generate docs-gen          # after a change to the contract or to the settings
```

[AGENTS.md](./AGENTS.md) has the rules for a change, and `make help` lists the
rest. A release is a tag: pushing `v8.0.0` builds the images for amd64 and arm64
and publishes them as `ghcr.io/elloloop/identity:8.0.0` and, for the gate,
`ghcr.io/elloloop/identity-gate:8.0.0`.
