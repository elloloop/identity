# Sign-in with a provider

How to register your app with Google, Microsoft, Apple, GitHub, X or a provider of
your own, and what to give the server afterwards. The calls, with a whole example
for a browser and for a phone app, are on the page
[Sign-in with a provider](https://elloloop.github.io/identity/docs/auth/oauth).

## How it works

1. The app calls `StartProof` with `WAY_PROVIDER`, the provider and a
   `redirect_uri`: a page of its own. The answer is the provider's page to send the
   person to.
2. The person signs in there and comes back to `redirect_uri`.
3. The app hands what came back to `FinishProof`, and gets a session.

A phone app leaves `redirect_uri` out and lets the kit of Google, Apple or Microsoft
do the second step. The server keeps the half of the check that never may leave it,
and throws the provider's own tokens away once it has read them.

## Which callback to register

A provider sends people back only to an address you registered with it, letter for
letter.

| The app | What to register |
| --- | --- |
| Calls `StartProof` with a page of its own | That page, such as `https://app.example.com/signed-in`. It must also be on the project's list, below. |
| Signs in inside a phone app | No callback. The provider knows the app by its bundle id or its package name. |
| Is an older app that uses [the hosted pages](#the-hosted-pages) | `https://auth.example.com/oauth/callback/{provider}` on the server's own host, one for all the apps |

### The project's list

Each project lists the pages a sign-in may come back to, in `return_urls`:

```json
{"return_urls": {"source": "project", "allowed": ["https://app.example.com", "https://admin.example.com/auth"]}}
```

- An entry is an origin, or an origin with a path, which lets everything under that
  path. `http` is for a loopback host alone.
- `source` is `project` for that list, `host_default` for the server's own list, or
  `none`, as at first. Only the operator gives a project `host_default`, unless
  `GATEWAY_OAUTH_RETURN_URLS_OWNERS_MAY_CHOOSE_HOST_DEFAULT` lets its owners choose
  it. The host's own projects use the server's list until they say otherwise.
- The server's list is `GATEWAY_OAUTH_ALLOWED_RETURN_URLS`, with commas between
  the entries.
- One `*` may stand for one label, as in `https://*.previews.example.app`. It is
  https only, and never under a domain where anybody can have a subdomain. Whoever can
  publish a page there can receive a sign-in, so use one only where every subdomain is
  yours.
- What is not on the list is refused before anybody is sent to a provider.

## Registering with each provider

### Google

1. In the Cloud console, open **APIs & Services**, then **Credentials**, and create an
   **OAuth client ID** of the type **Web application**.
2. Add the callback under **Authorized redirect URIs**. No slash is added at the end.
3. Give the server the client:

   ```
   GATEWAY_OAUTH_GOOGLE_CLIENT_ID=...
   GATEWAY_OAUTH_GOOGLE_CLIENT_SECRET=...
   ```

A phone app has a client id of its own for each platform. Put them in
`oauth.google.native_audiences`, or in `GATEWAY_NATIVE_OAUTH_GOOGLE_AUDIENCES` for the
default project.

### Microsoft

1. In the Entra admin center, make an **app registration** and add the callback as a
   redirect URI of the type **Web**.
2. Make a client secret under **Certificates & secrets**, and give the server both:

   ```
   GATEWAY_OAUTH_MICROSOFT_CLIENT_ID=...
   GATEWAY_OAUTH_MICROSOFT_CLIENT_SECRET=...
   ```

3. Say whose word counts for an address. Any directory can put any address in its
   tokens, so the server believes only the directories you name, or a token that says
   the address was verified by the owner of its domain. Do one of these:

   - Name your directory by its id, a GUID, in `GATEWAY_MICROSOFT_TENANT_ID`, or
     several in `GATEWAY_OAUTH_MICROSOFT_ALLOWED_TENANTS`. Nobody of another
     directory signs in then.
   - Add the optional claim `xms_edov` to the ID token, under **Token
     configuration**.

   Without either, people still sign in, by their account at Microsoft alone. Their
   address proves nothing.

### Apple

1. In the developer portal, make a **Services ID**. It is the client id. Add your
   domain and the callback to it under **Sign in with Apple**.
2. Make a **key** for Sign in with Apple, and give the server all four:

   ```
   GATEWAY_OAUTH_APPLE_CLIENT_ID=...
   GATEWAY_OAUTH_APPLE_TEAM_ID=...
   GATEWAY_OAUTH_APPLE_KEY_ID=...
   GATEWAY_OAUTH_APPLE_PRIVATE_KEY="..."
   ```

Apple comes back with a `POST`, so the page at the callback must take a form. A phone
app needs no Services ID: put its bundle id in `oauth.apple.native_audiences`, or in
`GATEWAY_NATIVE_OAUTH_APPLE_AUDIENCES` for the default project.

### GitHub

1. Under **Developer settings**, make an **OAuth app** with the callback as its
   **Authorization callback URL**.
2. Give the server the client:

   ```
   GATEWAY_OAUTH_GITHUB_CLIENT_ID=...
   GATEWAY_OAUTH_GITHUB_CLIENT_SECRET=...
   ```

The server asks for `user:email` and takes an address GitHub verified: the primary
one, else the first. The public address of a profile is never used.

### X

1. In the developer portal, turn on **OAuth 2.0** for your app, as a **Web App**, with
   the callback.
2. Set the client with `AdminSetProjectOAuthProvider` and the provider `x`.
3. X gives people's addresses only to an app it approved for that. Once it approved
   yours, set `oauth.x.ask_address`. Before that X refuses the whole sign-in.

Without an address, a new account has none until the person adds one.

### Any provider with OpenID Connect

```
GATEWAY_OAUTH_OIDC_ENABLED=true
GATEWAY_OAUTH_OIDC_PROVIDER_KEY=okta
GATEWAY_OAUTH_OIDC_ISSUER=https://acme.okta.com
GATEWAY_OAUTH_OIDC_CLIENT_ID=...
GATEWAY_OAUTH_OIDC_CLIENT_SECRET=...
GATEWAY_OAUTH_OIDC_SCOPES=openid email profile
```

The server reads the provider's addresses from
`<issuer>/.well-known/openid-configuration`, or from
`GATEWAY_OAUTH_OIDC_DISCOVERY_URL`. The key is what the app names as `provider`, and
may not be the name of a provider above. At the start the server logs the providers it
has as `oauth_providers_enabled`.

## Whose client a project uses

The variables above are the clients of the server. The default project uses them. Any
other project has clients of its own, or says in `source` that it uses the server's:

| `source` | Its people sign in through |
| --- | --- |
| `project` | The client in the block. A block with a client and no `source` is the same. |
| `host_default` | The server's client. The provider's page then shows the name of that client, and the project's own callback has to be registered with it. |
| `none` | Nothing: the provider is off, in phone apps too. A project with no block has the same. |

```json
{"oauth": {"google": {"source": "host_default", "prompt": "select_account"}, "github": {"source": "none"}}}
```

Only the operator assigns `host_default`, one provider at a time. Where the server has
no client for the provider, the project has no sign-in with it.

`AdminSetProjectOAuthProvider` sets one provider, and takes the secret as it is. It is
stored encrypted, and no answer ever holds it.

### The account chooser

`GATEWAY_OAUTH_PROMPT` is what Google and Microsoft are asked to show. At first it is
`select_account`, so somebody who signed out can choose another account. Set it empty
and the provider decides. It goes with the server's own clients. A project sets its own
in `oauth.google.prompt` and `oauth.microsoft.prompt`, and one with its own client and
no `prompt` sends none.

### A client per auth host

A provider's page shows the name its client is registered under. A project with several
products, each on a host of its own, can have a client for each host:

```json
{
  "oauth": {
    "google": { "client_id": "base", "client_secret_enc": "<encrypted>" },
    "hosts": {
      "auth.widgets.example": {
        "google": { "client_id": "widgets", "client_secret_enc": "<encrypted>" },
        "apple": { "client_id": "example.widgets.web" }
      }
    }
  }
}
```

- The host is the one of the callback: of the app's `redirect_uri`, or the server's
  own for the hosted pages. Register each client with the callbacks on its host.
- Only the client is different there. Every other setting is the project's. Apple's
  is a Services ID of the same team and takes no secret.
- It turns on no provider that the project does not have. One that is set up wrongly
  makes the provider unavailable on its host, and nothing stands in for it.
- It is for the providers above and for `oidc`, and not for a provider under a key of
  its own, such as `okta`.

`AdminSetProjectOAuthHostClient` sets one, `AdminDeleteProjectOAuthHostClient` removes
it, and `AdminListProjectOAuthProviders` shows them all.

## The hosted pages

These are for older apps. A new app names a page of its own and needs none of them.

The app sends the browser to
`https://auth.example.com/oauth/start/{provider}?return_to=<page of the app>`. The
provider comes back to `https://auth.example.com/oauth/callback/{provider}`, and the
browser goes on to `return_to` with a `code`. It is good for one minute and one use, and
the app exchanges it for a session with `RedeemOAuthCode`, one of the
[older calls](https://elloloop.github.io/identity/docs/auth/signing-in#older-calls).

- Behind a proxy, the server takes its own address from `X-Forwarded-Proto` and
  `X-Forwarded-Host`. It has to be the same at the start and at the callback.
- A project that uses the server's client starts on the server's own host and says who
  it is with `project_key`, the value of its `X-Project-Key` header. A key nobody has is
  answered `401`.
- `https://auth.example.com/auth/?return_to=<page of the app>` is a ready sign-in page.
  It shows the ways in the project has, and a button for each of its providers.
- A server with no list of its own and no projects does not serve these pages at all.

### Callback errors

The callback answers a plain `400` where the sign-in was not begun in this browser or
its time is over, as there is no address it could trust. Otherwise the browser goes to
`return_to` with `error`:

| `error` | Meaning |
| --- | --- |
| `access_denied` | The person or the provider said no. |
| `server_error` | Something failed on the server. Try again. |

Whether the person may sign in is said when the code is exchanged. Treat a value you do
not know like `access_denied`.

### The code page

A command line tool on a server can use the server's own page `/auth/code` as
`return_to`. It shows the code for the person to copy. How to turn it on, what it asks
of the app and what it does not protect from are under
[The code page](https://elloloop.github.io/identity/docs/auth/oauth#hosted-code-page).

## Which account opens

An account that has this provider account opens first, whatever address the provider
names today. Else the account that has the address opens, where the provider vouches for
it. Else a new account is made. The details are on
[the page](https://elloloop.github.io/identity/docs/auth/oauth#upsert-semantics).
