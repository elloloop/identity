# Embedding identity as a library

identity ships two ways:

- as the **container** (`cmd/identity`), the default for most deployers; and
- as an **embeddable Go library** (`github.com/elloloop/identity/identityserver`),
  for a host that already runs a Go gRPC/HTTP server and wants identity
  mounted into it rather than running a second process.

Both run the exact same wiring. The container is a thin shim over the
library — see decision log §11 in [IDENTITY.md](./IDENTITY.md).

## API

```go
import "github.com/elloloop/identity/identityserver"

srv, err := identityserver.New(ctx, opts)   // construct; no goroutines, no listeners
if err != nil { /* ... */ }

mux.Handle("/", srv.Handler())              // mount surface 1: HTTP (Connect/gRPC/gRPC-Web)
srv.RegisterGRPC(grpcServer)                // mount surface 2: native *grpc.Server

if err := srv.Start(ctx); err != nil { /* ... */ }   // launch background workers
defer srv.Shutdown(ctx)                               // drain workers, release resources
```

- **`New(ctx, Options) (*Server, error)`** assembles the persistence,
  signer, WebAuthn, IDV and OpenTelemetry adapters that are not injected,
  validates the config, and wires the service layer. It performs
  construction-time I/O (builds the configured repo driver from
  `Config.RepoDriver` — memory, sqlite or postgres — plus AWS config load
  and OTel exporter init)
  but starts no goroutines and binds no listener. `ctx` scopes that setup;
  it is not retained.
- **`Handler() http.Handler`** is the full middleware chain (logging,
  recover, CORS, health, client-IP, rate-limit, JWKS, JWT auth, metrics)
  wrapping the Connect mux. It serves the Connect, gRPC and gRPC-Web
  protocols plus `/health`, `/readyz` and `/.well-known/jwks.json`. Mount
  it on any HTTP/2 (or h2c) server.
- **`RegisterGRPC(grpc.ServiceRegistrar)`** registers identity onto a host
  `*grpc.Server`. It delegates to the same service implementation
  `Handler` serves (see _Native gRPC_ below).
- **`Start(ctx) error`** launches the background workers: the async audit
  flusher, the expired-row sweeper, and (for the file signer) SIGHUP-driven
  key reload. Idempotent.
- **`Shutdown(ctx) error`** drains the workers and releases everything
  `New` acquired (signer watcher, repo driver, OTel exporter), in reverse
  order. Safe without a preceding `Start`, and safe to call more than once.

## Options

`Options.Config` is the full configuration — the same struct the container
loads from the environment. Build it field-by-field, or take the
environment defaults:

```go
opts, err := identityserver.OptionsFromEnv()   // reads every GATEWAY_* var
opts.Logger = myLogger                          // then tweak as needed
```

Every adapter field is optional. Left nil, `New` builds it from `Config`
exactly as the container does. Set one to inject your own:

| Field                              | nil behavior                                            |
| ---------------------------------- | ------------------------------------------------------- |
| `Signer`                           | built from `Config.JWTSigner` (file or `kms_aws`)       |
| `Repo` + `DB`                      | built from `Config.RepoDriver` (must be set together)   |
| `EmailTransport`                   | built from SMTP settings (falls back to log-only); a supplied one is taken to deliver, so its `Send` result is reported as a tenant invitation's `email_send_status` |
| `SMSSender`                        | built from `GATEWAY_SMS_*` (log-only when SMS disabled)  |
| `TemplateMessageSender`            | built from `GATEWAY_TEMPLATEMSG_*` (none, and the message channel unavailable, when no provider is named) |
| `OAuthRegistry`                    | built from the OAuth client credentials in `Config`; a supplied one cannot be rebuilt with a host's own client (ADR-0019), so such an override is unavailable |
| `IDVProvider`                      | built from `Config.IDVProvider` (may be disabled)       |
| `AssuranceWebVerifier`             | built from `Config.AssuranceWebProvider`; nil (and no configured provider) means NO web verifier, so browser clients cannot obtain an assurance token |
| `DNSResolver`                      | `net.DefaultResolver` (used by `VerifyDomain` on the postgres control plane) |
| `Logger`                           | no-op logger                                             |
| `MetricsRegistry`                  | `prometheus.DefaultRegisterer`                           |

Injecting `Repo`+`DB` is how a host that already owns a database — or a
test — mounts identity without standing up a real repo driver. The per-request,
per-project repository is resolved internally from the project scope (see
[ADR-0002](./adr/0002-project-is-the-isolation-shard.md)); there is no
per-tenant repository factory to supply.

## Mount surface 1 — HTTP

`Handler()` is an ordinary `http.Handler`. Mount it on your own mux
alongside your routes, then serve over HTTP/2 (TLS) or h2c:

```go
mux := http.NewServeMux()
mux.Handle("/", srv.Handler())
mux.HandleFunc("/healthz", myHealth)

httpSrv := &http.Server{Addr: ":8080", Handler: h2c.NewHandler(mux, &http2.Server{})}
```

This path runs the full middleware chain, including the JWT auth
middleware that verifies the bearer token and populates
`X-Authenticated-User-Id` for the handlers.

## Mount surface 2 — native gRPC

Passkey ceremonies are refused on this surface once
`GATEWAY_PASSKEY_RELYING_PARTIES` is set, because a call here carries no host.

`RegisterGRPC` registers identity on an existing `*grpc.Server`:

```go
grpcSrv := grpc.NewServer( /* your interceptors */ )
srv.RegisterGRPC(grpcSrv)
myservicepb.RegisterMyServiceServer(grpcSrv, myImpl)
```

Connect and grpc-go are different RPC stacks. The bridge
(`identityserver/grpc_bridge.go`) implements the grpc-go
`IdentityServiceServer` interface — generated by the pinned
`buf.build/grpc/go` plugin in `buf.gen.yaml` — by delegating every RPC to
the same `connect.Handler` the HTTP surface serves. No handler logic is
duplicated; both surfaces share one service-layer wiring.

**Authentication is the host's responsibility on this path.** The HTTP
middleware chain (CORS, rate-limit, JWKS, and the JWT auth middleware) is
HTTP-only and does not run over native gRPC. Identity's handlers read the
authenticated user id from the `x-authenticated-user-id` metadata key (the
bridge copies incoming gRPC metadata into the Connect request headers).
Supply a server interceptor that verifies the bearer token and sets that
metadata. Two rules it must follow, both of them load-bearing:

1. **Verify with `jwt.VerifyAccessToken`.** It refuses tokens carrying a
   `purpose` claim — the short-lived tickets identity hands to
   *unauthenticated* callers to complete an interrupted flow (a required-DOB
   submission, a managed child's passkey enrolment). Those are signed with
   the same key and the same audience as a session token; only that claim
   separates them. A verifier that ignores it turns a ticket into a full
   session for every RPC on this surface.
2. **Strip the identity metadata a client sent.** The bridge copies incoming
   metadata verbatim, and `AppendToIncomingContext` puts your value *after*
   any the client supplied — so a client-set `x-authenticated-user-id` would
   win. Delete every `x-authenticated-` key before appending your own,
   including any a later identity release starts reading.

The bridge holds every call that carries `x-authenticated-user-id` to the
project it runs in, as the HTTP chain does. Forward the token's `project`
claim as `x-authenticated-project` (it is not read from the client, so
delete any value the client sent): a token issued for a project other than
the one the call resolves to is refused `PERMISSION_DENIED`. The call
resolves to the project its `x-project-key` metadata names, else to the
default project. A caller whose account does not exist in that project is
refused `UNAUTHENTICATED`; it is never treated as a human. A token without a
`project` claim carries nothing to check, so forward the claim whenever the
token has one.

`MergeAccounts` and the recovery-email changes also read
`x-authenticated-auth-time`, the token's `auth_time` claim (epoch seconds,
the session's sign-in; a refresh keeps it, a QR hand-off or anonymous session
has none). Forward it from the verified token, after deleting any value the
client sent, **and** set `Options.GRPCTrustAuthTime`: until you do, the
bridge drops the key, so an interceptor written before it existed cannot let
a client vouch for its own recent sign-in, and every merge and
recovery-email change over native gRPC is refused
`reauthentication_required`.

Every call that limits a session by how it was opened reads
`x-authenticated-amr`, the token's `amr` claim with its values separated by
spaces (absent on most tokens): each call a recovery hold refuses (the
[recovery emails](https://elloloop.github.io/identity/docs/auth/recovery-emails#the-hold)
page lists them), `MergeAccounts`, `ApproveQrLogin` and `ListMyTenants`. The
calls a hold refuses, and `MergeAccounts`, also read
`x-authenticated-recovery-email-id`, the token's `recovery_email_id` claim
(present only beside `amr: ["recovery_email"]`): the recovery email that
opened the session, which they refuse once the account no longer holds it.
Forward both the same way, **and** set `Options.GRPCTrustAMR`, a separate
opt-in that covers both keys: until you do, the bridge replaces the `amr` with
`unvouched` and drops the id, whatever the client sent, and treats every
session as one a recovery email may have opened that cannot name its
address. In a project whose recovery emails sign in
(`recovery_emails.sign_in`) such a session makes none of the calls a hold
refuses (the account security changes, and the calls that hand out access
that outlasts the session, such as `CreateTenantInvitation`, `InviteUser` or
`DecideNonHumanIdentityAuthorization`) and approves no QR sign-in
(`FAILED_PRECONDITION`, `recovery_session`), and
`ListMyTenants` lists only its explicit memberships, hold or not, leaving out
every tenant it belongs to through its email's domain (`RefreshToken` still
selects one, since its refresh token records how the session was opened).
Elsewhere it makes none of them and approves no QR sign-in while a recovery
hold is in force on its account, which happens only once a
recovery email has signed in. `RegisterGRPC` logs `grpc_amr_not_trusted` when
you trust `auth_time` or the session id but not the `amr`. A host that
forwards `auth_time` but no `amr` must not set `GRPCTrustAMR`: an absent key
reads as a session no recovery email opened. One that forwards the `amr` but
not the id leaves every recovery session refused those calls, with
`recovery_session`.

Whether to pin the `tenant` claim depends on tenant selection. With
`GATEWAY_TENANT_SELECTION_ENABLED` off, the default, every token carries the
deployment default (`GATEWAY_DEFAULT_TENANT_ID`): pass it as the expected
tenant and keep the stricter check. With selection on, a valid token may
instead carry a tenant its subject is an active member of, chosen on
`RefreshToken`, so pass `""` as the expected tenant before clients select one.
The sample below takes the expected tenant as `tenant`.
Identity's HTTP chain also refuses a chosen tenant once it is suspended;
nothing does that on this path, and identity exports no helper for it yet.
So when a token carries a tenant other than the deployment default, check
that tenant yourself before handing the call on: accept it only while

```sql
SELECT status FROM tenants WHERE project_id = $1 AND id = $2
```

returns `claimed`, for the token's project and `tenant` claim. Cache the
answer briefly, as identity's HTTP chain does
(`GATEWAY_TENANT_STATUS_CACHE_TTL_SECONDS`, default 30), and refuse the call
when the status cannot be read. A host that skips the check leaves a
suspended tenant's tokens usable here until they expire (at most
`GATEWAY_JWT_EXPIRY_SECONDS`), so it should keep that lifetime short.

```go
// tenant is the expected tenant claim: GATEWAY_DEFAULT_TENANT_ID while tenant
// selection is off, "" once clients may choose a tenant.
func authInterceptor(kp jwt.KeyProvider, tenant, audience string, requireAud bool) grpc.UnaryServerInterceptor {
    return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
        md, _ := metadata.FromIncomingContext(ctx)
        md = md.Copy()
        // Never trust these from the wire — identity's handlers read every
        // x-authenticated-* key as the verified caller.
        for k := range md {
            if strings.HasPrefix(k, "x-authenticated-") {
                delete(md, k)
            }
        }
        if toks := md.Get("authorization"); len(toks) > 0 {
            // VerifyAccessToken rejects a purpose-bearing ticket for us.
            claims, err := jwt.VerifyAccessToken(
                strings.TrimPrefix(toks[0], "Bearer "), kp, tenant, audience, requireAud)
            if err == nil {
                md.Set("x-authenticated-user-id", claims.Sub)
                if claims.Project != "" {
                    md.Set("x-authenticated-project", claims.Project)
                }
                if claims.AuthTime > 0 {
                    md.Set("x-authenticated-auth-time", strconv.FormatInt(claims.AuthTime, 10))
                }
                if len(claims.AMR) > 0 {
                    md.Set("x-authenticated-amr", strings.Join(claims.AMR, " "))
                }
                if claims.RecoveryEmailID != "" {
                    md.Set("x-authenticated-recovery-email-id", claims.RecoveryEmailID)
                }
            }
        }
        return handler(metadata.NewIncomingContext(ctx, md), req)
    }
}
```

This interceptor owns every sign-in key, so a host that installs it sets
`opts.GRPCTrustAuthTime = true` and `opts.GRPCTrustAMR = true` before
`identityserver.New`.

**Rate limits are the host's responsibility too, with three exceptions.**
The per-IP limits on the sign-up, sign-in and other abuse-prone RPCs live in
the HTTP chain; apply your own in an interceptor. Among them are the
recovery-email and phone calls, each of which mails or texts someone or
checks a code: `RequestRecoveryEmail`, `VerifyRecoveryEmail`,
`RemoveRecoveryEmail`, `RequestPhoneVerification` and `RemovePhone`. The
bridge enforces these
itself, from the same per-IP budgets the HTTP surface uses:

- `GetManagedChildAuthorization`, using its independent
  `GATEWAY_RATE_LIMIT_MANAGED_CHILD_AUTH_PER_IP` budget. Native calls require
  `x-project-key` metadata for the project publishable key and
  `x-managed-child-key` for its private managed_child_reader credential. The
  bridge resolves that explicit project through the same resolver as HTTP; an
  invalid or unavailable key never falls back to the default project.
- `LookupUsers` and `MatchTenantMemberPhones`, a budget each, whose limit
  cannot be switched off (`GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP`).
  `MatchTenantMemberPhones` is also held to its per-credential, per-tenant
  budget (`GATEWAY_RATE_LIMIT_PHONE_MATCH_PER_TENANT`), which the service
  counts whichever surface the call arrives on.
- The tenant operations (`AdminGetTenant`, `AdminListTenants`,
  `AdminSuspendTenant`, `AdminRestoreTenant`, `AdminRecoverTenantOwnership`,
  `AdminCreateTenant`, `AdminAddTenantAdmin`, `AdminAddTenantMember`,
  `AdminRegisterTenantDomain`, `AdminVerifyTenantDomain`,
  `AdminListTenantDomains`, `AdminCreateTenantInvitation` and
  `GetLoginPolicy`) when the call presents `X-Tenant-Operator-Key`, one
  budget across them all (`GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP`). A call made
  with the admin secret alone is not counted.

A throttled call fails with `RESOURCE_EXHAUSTED` and a `retry-after` response
metadata value in seconds. The caller is the connection's peer address, or the
first untrusted `x-forwarded-for` hop when the peer is in
`GATEWAY_TRUSTED_PROXIES`.

Unauthenticated RPCs (`PasswordSignup`, `PasswordLogin`, `BeginOAuthLogin`,
…) work without any of this. JWKS verification keys are still served over
the HTTP surface at `/.well-known/jwks.json`; a native-gRPC-only host
either mounts `Handler()` on a side port for JWKS or distributes the keys
out of band.

## Lifecycle

```go
srv, _ := identityserver.New(ctx, opts)
// ... register on your servers ...
srv.Start(ctx)          // workers begin
// ... serve ...
srv.Shutdown(ctx)       // workers drain, resources released
```

Start your own listeners after `Start`, and stop accepting connections
before `Shutdown` so in-flight requests drain cleanly. Until `Start` runs,
audit writes happen synchronously on the calling goroutine, so a
never-started server is still correct, just slower.

## Example

A runnable example mounting identity onto both a host `*grpc.Server` and an
HTTP mux, backed by the in-memory repository (no external dependencies),
is in [`examples/embedded`](../examples/embedded):

```sh
go run ./examples/embedded
```

It serves the HTTP surface on `:8080` (h2c) and the native gRPC surface on
`:8090`.
