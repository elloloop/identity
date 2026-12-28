# How the server is put together

Each package under `internal` that has a `Service` knows the others only as interfaces it declares, or as those of
`internal/identity`. This package makes them all and hands each what it asks for. Nothing else in the repository does.

- `host.go` makes what no area makes: the database, the clock, the keys, the ways to the world outside.
- `areas.go` calls one `make_<area>.go` for each area. An area is handed the place another one will be in, so it does not
  matter which is made first, except where `makeAreas` says so. A place is filled once. One that stays empty, or an area
  that is handed nothing for something it asks for, stops the start with every name that is missing.
- `serve_*.go` are the small types that stand between two areas whose words differ.
- `work.go` has everything the server does by the clock, in one list. A test fails when a sweep is not in it.
- `start.go` is what is done once before the first answer, and `routes.go` is the way a request takes.

## Who serves what

Tests read this table and compare it with the types and with what the makers hand over. An interface that is new needs a
row, and the row of one that is no more goes. A server is named by its package and its type; for a place it is the
service that will stand there.

| Declared in | Interface | Served by |
|---|---|---|
| `internal/account` | `Access`, `Returns` | connect.projectSettings |
| `internal/account` | `Attaching` | attach.Service |
| `internal/account` | `Ceremonies` | app.ceremonies |
| `internal/account` | `Digests` | settings.Service |
| `internal/account` | `Ending` | app.proofsGone |
| `internal/account` | `Reading` | session.Service |
| `internal/account` | `Family` | family.Service |
| `internal/account` | `Inviter` | app.inviter |
| `internal/account` | `Languages` | words.Service |
| `internal/account` | `Limiter` | app.windows |
| `internal/account` | `Moving` | member.Service |
| `internal/account` | `NonHumans` | nonhuman.Service |
| `internal/account` | `Proofs` | proof.Service |
| `internal/account` | `PublicMail` | config.Config |
| `internal/account` | `Tickets` | family.SignedTickets |
| `internal/apps/appgate` | `Identity` | appgate.Remote |
| `internal/apps/apppages` | `Settings` | connect.projectApps |
| `internal/apppassword` | `Names` | account.Service |
| `internal/apppassword` | `Reach` | session.Service |
| `internal/apppassword` | `Resources` | app.servers |
| `internal/apps` | `Groups` | store.Groups |
| `internal/apps` | `Holds` | store.Sessions |
| `internal/apps` | `Limiter` | middleware.FixedWindowLimiter |
| `internal/apps` | `Looks` | words.Service |
| `internal/apps` | `Origins` | connect.projectSettings |
| `internal/apps` | `People` | app.appPeople |
| `internal/apps` | `Places` | store.Memberships |
| `internal/apps` | `Programs` | grant.Service |
| `internal/apps` | `SAMLKeys` | app.samlKeys |
| `internal/apps` | `Seals` | service.ProjectSecretVault |
| `internal/apps` | `Services` | store.ResourceServers |
| `internal/apps` | `Settings` | connect.projectApps |
| `internal/apps` | `Signer` | the signer of the host |
| `internal/apps` | `Visitors` | session.Service |
| `internal/apps/appweb` | `Pages` | apppages.Pages |
| `internal/attach` | `MailProviders` | config.Config |
| `internal/connection` | `Attempts` | proof.Service |
| `internal/connection` | `Domains` | store.Domains |
| `internal/connection` | `Issuers` | oauth.Issuers |
| `internal/connection` | `Names` | store.Identifiers |
| `internal/connection` | `Origins`, `Returns` | connect.projectSettings |
| `internal/connection` | `Places` | member.Service |
| `internal/connection` | `Subjects` | account.Service |
| `internal/connection` | `WaysLeft` | tenant.Service |
| `internal/directory` | `Inviter` | member.Service |
| `internal/directory` | `Keeper`, `Names` | account.Service |
| `internal/directory` | `Origins`, `Owners` | connect.projectSettings |
| `internal/directory` | `Places` | store.Memberships |
| `internal/directory` | `Rules` | tenant.Service |
| `internal/directory` | `Steps` | store.UpgradeSteps |
| `internal/directory` | `Users` | store.Users |
| `internal/event` | `Domains` | message.Service |
| `internal/event` | `Hosts` | netguard.Dialer |
| `internal/event` | `Owners` | connect.projectSettings |
| `internal/event` | `Seals` | service.ProjectSecretVault |
| `internal/family` | `Approvals` | proof.Service |
| `internal/family` | `Checkers` | service.IdentityVerificationService |
| `internal/family` | `Credentials`, `Names` | account.Service |
| `internal/family` | `Domains` | tenant.Service |
| `internal/family` | `Languages` | words.Service |
| `internal/family` | `Limiter` | app.windows |
| `internal/family` | `Settings` | connect.projectSettings |
| `internal/family` | `Tickets` | family.SignedTickets |
| `internal/family` | `Users` | store.Users |
| `internal/gate` | `Addresses`, `Passwords` | account.Service |
| `internal/gate` | `Products` | service.AuthService |
| `internal/gate` | `Secrets` | app.servers |
| `internal/gate` | `Sessions` | session.Service |
| `internal/grant` | `AppLines` | apps.Service |
| `internal/grant` | `Documents` | document.Fetcher |
| `internal/grant` | `Groups` | store.Groups |
| `internal/grant` | `Holds` | store.Sessions |
| `internal/grant` | `Limiter` | middleware.FixedWindowLimiter |
| `internal/grant` | `NonHumanDoors` | store.NonHumanDoors |
| `internal/grant` | `NonHumans` | store.NonHumanAccounts |
| `internal/grant` | `Origins` | connect.projectSettings |
| `internal/grant` | `People` | app.appPeople |
| `internal/grant` | `Places` | store.Memberships |
| `internal/grant` | `Signer` | the signer of the host |
| `internal/grant` | `Visitors` | session.Service |
| `internal/identity` | `Accounts` | account.Service |
| `internal/identity` | `Ages`, `Guardians` | family.Service |
| `internal/identity` | `AppPasswords` | apppassword.Service |
| `internal/identity` | `Apps` | app.openings |
| `internal/identity` | `Attaching` | attach.Service |
| `internal/identity` | `Connections` | connection.Service |
| `internal/identity` | `Drawer`, `Languages`, `Looks` | words.Service |
| `internal/identity` | `Ending` | app.proofsGone |
| `internal/identity` | `Events` | event.Service |
| `internal/identity` | `Invitations`, `Leaving`, `Members` | member.Service |
| `internal/identity` | `NonHumans` | nonhuman.Service |
| `internal/identity` | `Offers`, `Sessions` | session.Service |
| `internal/identity` | `Projects` | settings.Service |
| `internal/identity` | `Proofs` | proof.Service |
| `internal/identity` | `Prover` | each way of ways.Service, and connection.Service |
| `internal/identity` | `Rules` | tenant.Service |
| `internal/identity` | `Teller` | message.Service |
| `internal/identity` | `Waiting` | directory.Service |
| `internal/member` | `Access` | connect.projectSettings |
| `internal/member` | `Ages`, `Children` | family.Service |
| `internal/member` | `AppLines` | store.AppLines |
| `internal/member` | `Asks` | store.ProgramAsks |
| `internal/member` | `Assurance` | app.today |
| `internal/member` | `Companies` | store.Tenants |
| `internal/member` | `Domains` | store.Domains |
| `internal/member` | `Groups` | store.Groups |
| `internal/member` | `Languages` | words.Service |
| `internal/member` | `Limiter` | app.keyed, and app.setupMails for the links that set up an account |
| `internal/member` | `Owners` | app.owners |
| `internal/member` | `Passwords`, `People` | account.Service |
| `internal/member` | `Proving` | app.proofsGone |
| `internal/member` | `Relay`, `Reports` | message.Service |
| `internal/member` | `Verifier` | app.verifier |
| `internal/member` | `Visits` | session.Service |
| `internal/merging` | `Children` | family.Service |
| `internal/merging` | `Places` | member.Service |
| `internal/merging` | `Reach`, `Visits` | session.Service |
| `internal/message` | `Digests` | account.Service |
| `internal/message` | `Domains` | settings.Service |
| `internal/message` | `Invitations` | member.Service |
| `internal/message` | `Mail` | the transport of service.NewProjectMailTransport |
| `internal/message` | `Phones` | ways.Texts |
| `internal/message` | `PublicMail` | config.Config |
| `internal/message` | `Words` | words.Service |
| `internal/message` | `Zone` | the resolver of the host |
| `internal/nonhuman` | `Limiter` | middleware.FixedWindowLimiter |
| `internal/nonhuman` | `Places` | member.Service |
| `internal/nonhuman` | `Policies` | app.nonHumanPolicies |
| `internal/nonhuman` | `Tokens` | session.Service |
| `internal/older` | `Hosted` | app.hosted |
| `internal/older` | `Kept` | settings.Carrier |
| `internal/older` | `Names` | account.Service |
| `internal/older` | `Proving` | connect.olderProving |
| `internal/older` | `Today` | app.today |
| `internal/proof` | `Access` | connect.projectSettings |
| `internal/proof` | `Codes` | ways.Service |
| `internal/proof` | `Keys` | ways.Ceremonies |
| `internal/proof` | `Names`, `Passwords` | account.Service |
| `internal/proof` | `OwnSignIns` | connection.Service |
| `internal/proof` | `People` | app.today |
| `internal/proof` | `Places` | member.Service |
| `internal/proof` | `Providers` | connect.projectSettings |
| `internal/proof` | `PublicMail` | config.Config |
| `internal/proof` | `Reach` | session.Service |
| `internal/proof` | `Relay` | message.Service |
| `internal/proof` | `SetUp` | member.Service |
| `internal/proof` | `Verifier` | app.verifier |
| `internal/session` | `Access` | connect.projectSettings |
| `internal/session` | `Cache` | app.remembered |
| `internal/session` | `Gate` | connect.ProjectGates, then family.Service |
| `internal/session` | `People` | account.Service |
| `internal/session` | `PublicMail` | config.Config |
| `internal/session` | `Signer` | the signer of the host |
| `internal/settings` | `Names` | store.Identifiers |
| `internal/settings` | `Scopes` | connect.projectScopes |
| `internal/settings` | `Seals` | service.ProjectSecretVault |
| `internal/tenant` | `AdminRoles` | app.adminRoles |
| `internal/tenant` | `Attached` | attach.Service |
| `internal/tenant` | `Names` | words.Service |
| `internal/tenant` | `Passwords` | account.Service |
| `internal/tenant` | `People` | app.companyPeople |
| `internal/tenant` | `Providers` | service.OAuthResolver |
| `internal/tenant` | `PublicMail` | config.Config |
| `internal/tenant` | `Records` | the resolver of the host |
| `internal/tenant` | `Roles` | member.Service |
| `internal/tenant` | `Visitors` | session.Service |
| `internal/ways` | `Credentials`, `Names` | account.Service |
| `internal/ways` | `Mail` | message.Service |
| `internal/ways` | `NativeTokens` | oauth.NativeVerifier |
| `internal/ways` | `Parties`, `Returns` | connect.projectSettings |
| `internal/ways` | `Providers` | service.OAuthResolver |
| `internal/ways` | `Redemptions` | store.NativeTokenRedemptions |
| `internal/ways` | `Senders` | service.ProjectSenders |
| `internal/words` | `Addresses` | account.Service |
| `internal/words` | `Limiter` | middleware.FixedWindowLimiter |
| `internal/words` | `Mail` | message.Service |
| `internal/words` | `Settings` | connect.projectSettings |
