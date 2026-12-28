# Embedding identity as a library

identity ships two ways:

- as the **container** (`cmd/identity`), the default for most deployers; and
- as a **Go library** (`github.com/elloloop/identity/identityserver`), for a
  program that already runs a Go gRPC or HTTP server and wants identity mounted
  into it.

Both run the same wiring: the container is a thin shim over the library. Both
need a **Postgres** database. What keeps two requests from taking one name, and
one project from reading another's rows, is the database itself, so no other
store can be passed.

## The server

```go
import "github.com/elloloop/identity/identityserver"

opts := identityserver.OptionsFromEnv()     // every GATEWAY_* variable
opts.Logger = logger

if err := identityserver.Migrate(opts); err != nil { /* ... */ }

srv, err := identityserver.New(ctx, opts)   // no goroutines, no listeners
if err != nil { /* ... */ }

mux.Handle("/", srv.Handler())              // HTTP: Connect, gRPC and gRPC-Web
srv.RegisterGRPC(grpcServer)                // a native *grpc.Server

if err := srv.Start(ctx); err != nil { /* ... */ }
defer srv.Shutdown(ctx)
```

- **`Migrate(opts) error`** brings the schema up to this release and returns.
  Run it as a step of your deployment, before `New`. A failed migration is a
  `*identityserver.DirtyMigrationError`, which says what to give
  `identityserver.ForceMigrationVersion`; the page on
  [migrations](https://elloloop.github.io/identity/docs/installation/database-migrations#failed-migration)
  has the steps. `New` does it by itself with
  `GATEWAY_POSTGRES_AUTO_MIGRATE=true`.
- **`New(ctx, opts) (*Server, error)`** checks the configuration, opens the
  database and puts the service together. It fails on a database that is not
  migrated, and on one whose accounts were not carried over. It starts no
  goroutine and binds no listener; `ctx` is for the setup alone.
- **`Handler() http.Handler`** is everything the container serves: the calls,
  the hosted pages, `/health`, `/readyz` and `/.well-known/jwks.json`, behind
  the whole [middleware chain](https://elloloop.github.io/identity/docs/concepts/architecture#middleware-chain).
- **`RegisterGRPC(grpc.ServiceRegistrar)`** puts the same calls on a
  `*grpc.Server` of yours.
- **`Start(ctx) error`** starts what the server does by the clock: messages and
  events that wait, what has run out, and with keys in a file their renewal.
- **`Shutdown(ctx) error`** ends in this order: no new work, the calls in hand,
  the clockwork, the database. It may be called twice, and without a `Start`.

## Options

`Config` is the whole configuration, the struct the container fills from its
[variables](https://elloloop.github.io/identity/docs/installation/configuration).
Take it with `OptionsFromEnv` and change what you need, or fill it in code.
Everything else may be left out:

| Field | When it is left out |
| --- | --- |
| `Config` | needed; `Config.PostgresDSN` names the database |
| `DatabasePool` | the pool as `GATEWAY_POSTGRES_MAX_CONNS` has it. A function that changes its settings before it is opened |
| `Outside` | public addresses, the machine's certificates and names, and the providers' own addresses. See below |
| `Signer` | made from `Config.JWTSigner`: keys in a file, or in a key service |
| `EmailTransport` | made from the mail settings. One of yours is taken to deliver: an error of its `Send` is a mail that did not leave, and `email.ErrNoMailbox` a mailbox that is not there |
| `SMSSender` | made from `GATEWAY_SMS_*` |
| `TemplateMessageSender` | made from `GATEWAY_TEMPLATEMSG_*`; without a provider there are no codes by messenger |
| `OAuthRegistry` | made from the provider clients in `Config`. One of yours cannot be made again with a project's own client |
| `IDVProvider` | made from `Config.IDVProvider`, which may be none |
| `AssuranceWebVerifier` | made from `Config.AssuranceWebProvider`. Without one, a browser cannot show that it is no program |
| `DNSResolver` | `net.DefaultResolver`, for the records that show whose a domain is |
| `Logger`, `LocalLogger` | nothing is logged; `LocalLogger` is for errors of sending telemetry, and is `Logger` when left out |
| `TracerProvider`, `MeterProvider` | made from the standard `OTEL_*` variables |
| `MetricsRegistry` | `prometheus.DefaultRegisterer` |
| `Clock` | the machine's. What the server reads the time from: how old a session is, and when a record was made |
| `ByHand` | `false`. With `true` no timer runs, and `srv.Work(ctx)` does what is due by `Clock` and says how much that was |

### What the server may reach

The server calls sign-in providers, webhook listeners and a tenant's own
sign-in, and never a private address. `Outside` says what else is true of your
network. What a project or a tenant types into its settings changes none of it.

```go
opts.Outside = identityserver.Outside{
    Networks: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}, // may be called all the same
    Roots:    companyRoots,                                          // signs the certificates it trusts
}
```

`Outside.Resolver` answers names in place of the machine, and `Outside.Providers`
says where Google and the others are, for a mirror of one.

## HTTP

`Handler()` is an ordinary `http.Handler`. Mount it on your own mux beside your
routes, and serve it over HTTP/2 or h2c:

```go
mux := http.NewServeMux()
mux.Handle("/", srv.Handler())
mux.HandleFunc("/healthz", myHealth)
```

## Native gRPC

```go
grpcSrv := grpc.NewServer( /* your interceptors */ )
srv.RegisterGRPC(grpcSrv)
myservicepb.RegisterMyServiceServer(grpcSrv, myImpl)
```

Every call goes to the same handler as over HTTP.

**The server verifies the token itself.** Send it as the metadata
`authorization: Bearer <token>`, and the project's key as `x-project-key`.
What is asked of a caller before a call runs is the same on both surfaces, and
a refusal has the same code and the same details. Metadata named
`x-authenticated-…` is not read, whoever set it: an interceptor of yours vouches
for nobody. A call without a project's key is for the server's own project
(`GATEWAY_DEFAULT_PROJECT_ID`), and a token of another project is refused.

**Limits by network address are yours to set.** The HTTP chain has one in front
of every call anybody may make, such as `StartProof`, `FinishProof` and
`PasswordSignup`. It does not run here. What is counted by address mailed, by
account and by project is counted on both surfaces, and so are these, by the
network address the connection comes from:

- the calls that say something of many people: `LookupUsers`,
  `MatchTenantMemberPhones` and `GetManagedChildAuthorization`;
- `BeginReauthentication`, `VerifyReauthentication`, `RequestAdminHelp`,
  `SignUpWithTenantInvitation` and `GetProjectEmailDelivery`;
- the calls about tenants that a staff program makes with
  `x-tenant-operator-key`, one budget for all of them.

A call over its limit is `RESOURCE_EXHAUSTED`, with the seconds to wait as the
metadata `retry-after`. The network address is the connection's, or the first
hop of `x-forwarded-for` that is not trusted when the connection is from one of
`GATEWAY_TRUSTED_PROXIES`.

Two things are only on the HTTP surface. The public keys are at
`/.well-known/jwks.json`, so mount `Handler()` on a port of its own or hand them
out yourself. And with `GATEWAY_PASSKEY_RELYING_PARTIES` set, passkeys work over
HTTP alone, as a call here names no host.

## Start and stop

Open your listeners after `Start`. Before `Shutdown`, stop taking connections
and let the calls in hand end.

## Example

[`examples/embedded`](../examples/embedded) mounts identity on a `*grpc.Server`
and on an HTTP mux. It needs a Postgres database, named by
`GATEWAY_POSTGRES_DSN`:

```sh
go run ./examples/embedded
```

HTTP is on `:8080`, and native gRPC on `:8090`.
