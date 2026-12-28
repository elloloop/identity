package session

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	// opensStart is the moment these tests begin at.
	opensStart = int64(1_800_000_000_000)
	// opensSecond, opensHour and opensDay are in the milliseconds the clock counts in.
	opensSecond = int64(1000)
	opensHour   = 3600 * opensSecond
	opensDay    = 24 * opensHour
	// opensNetwork is where the calls of these tests come from, and opensOffice the only networks some companies take.
	opensNetwork = "192.0.2.7"
	opensOffice  = `{"networks":["198.51.100.0/24"]}`
	// opensRecent is how many seconds a proof of these tests is recent for.
	opensRecent = 900
)

// opensBench is the service over a real database. The clock, the other areas and the outside are fakes.
type opensBench struct {
	*Service
	db    *store.DB
	clock *atomic.Int64
}

// newOpensBench returns the service, and a context with a project of its own on which nobody is signed in.
func newOpensBench(t *testing.T, change ...func(*pgxpool.Config)) (*opensBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	b := &opensBench{db: db, clock: &atomic.Int64{}}
	b.clock.Store(opensStart)
	b.Service = New(Deps{
		DB:         db,
		Sessions:   store.NewSessions(db),
		Renewals:   store.NewRefreshTokens(db),
		Proofs:     store.NewSessionProofs(db),
		Visits:     store.NewTenantVisits(db),
		Handoffs:   store.NewQRLogins(db),
		Visitors:   store.NewVisitors(db),
		Places:     store.NewMemberships(db),
		Rules:      store.NewTenantRules(db),
		Looks:      words.New(words.Deps{Looks: store.NewTenantLooks(db)}),
		NonHumans:  store.NewNonHumanSessions(db),
		Events:     opensEvents{},
		Apps:       opensApps{},
		People:     opensPeople{users: store.NewUsers(db)},
		Access:     opensAccess{},
		PublicMail: opensPublicMail{},
		Signer:     opensSigner{},
		Cache:      opensCache{},
		Settings:   func(context.Context) (Settings, error) { return opensSettings(), nil },
		StandsOver: func(string, []string, string, []string) bool { return false },
		Now:        b.clock.Load,
		Log:        zap.NewNop(),
	})
	ctx = identity.WithProject(ctx, identity.Project{
		ID: identity.ProjectOf(ctx).ID, Ways: opensWays(), Look: identity.ProjectLook{LogoHosts: []string{"acme.example"}},
	})
	return b, identity.WithCaller(ctx, identity.Caller{Network: opensNetwork, UserAgent: "phone"})
}

// opensWays is a project that allows every way there is.
func opensWays() identity.ProjectWays {
	return identity.ProjectWays{
		Allowed: []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey,
			identity.WayAuthenticator, identity.WayProvider, identity.WayCompany,
		},
		AddressesListed:    true,
		AttachedUnusedDays: 90,
		Times: identity.Times{
			RecentSeconds: opensRecent, TenantTokenSeconds: 300, TenantAccountTokenSeconds: 60, PhoneQuietDays: 90, RecoveryHoldDays: 7,
		},
	}
}

func opensSettings() Settings {
	return Settings{
		OwnTokenSeconds: 900, RenewSeconds: 30 * 24 * 3600, TenantTokens: true,
		Issuer: "https://auth.example.com", Audience: "app", DefaultTenantID: "none",
	}
}

// opensPublicMail knows one public mail provider.
type opensPublicMail struct{}

func (opensPublicMail) IsPublicEmailDomain(address string) bool {
	return address[strings.LastIndex(address, "@")+1:] == "mail.example"
}

// opensEvents takes every line and event and keeps none, as these tests are not about them.
type opensEvents struct{ identity.Events }

func (opensEvents) Audit(context.Context, ...identity.AuditEvent) error { return nil }

func (opensEvents) Write(context.Context, ...identity.Event) error { return nil }

// opensApps has no app that anybody opened.
type opensApps struct{ identity.Apps }

func (opensApps) End(context.Context, identity.Which, string) (int, error) { return 0, nil }

func (opensApps) Recheck(context.Context, string, string, string) (int, error) { return 0, nil }

// opensPeople reads and writes the real accounts.
type opensPeople struct {
	People
	users *store.Users
}

func (p opensPeople) User(ctx context.Context, userID string) (*identity.User, error) {
	return p.users.Get(ctx, userID)
}

func (p opensPeople) Seen(ctx context.Context, userID string, signIn bool, atMs int64) error {
	return p.users.Seen(ctx, userID, signIn, atMs)
}

// opensAccess lets everybody be in the project.
type opensAccess struct{}

func (opensAccess) SignIn(context.Context, identity.Name) error { return nil }

type opensSigner struct{}

func (opensSigner) SignAccessToken(context.Context, jwt.Claims, time.Duration) (string, error) {
	return "an access token", nil
}

type opensCache struct{}

func (opensCache) Invalidate(string) {}

// opensReads counts the statements that read a table.
type opensReads struct{ sent atomic.Int64 }

func (r *opensReads) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "FROM") {
		r.sent.Add(1)
	}
	return ctx
}

func (*opensReads) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// watch has a pool count its statements here.
func (r *opensReads) watch(c *pgxpool.Config) { c.ConnConfig.Tracer = r }

// during is how many statements read a table while something is done.
func (r *opensReads) during(do func()) int64 {
	before := r.sent.Load()
	do()
	return r.sent.Load() - before
}

func (b *opensBench) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := b.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
}

// opensHuman is somebody with an address of their own, and with one at Acme, where they are a member by it.
type opensHuman struct{ id, home, work, acme, place string }

// person adds somebody whose own address is name@home.example.
func (b *opensBench) person(ctx context.Context, t *testing.T, name string) opensHuman {
	t.Helper()
	p := opensHuman{id: identity.NewID()}
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, avatar_url, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, 'https://home.example/picture.png', $4, $4)`,
		p.id, identity.ProjectOf(ctx).ID, name, opensStart-opensHour)
	p.home = b.address(ctx, t, p.id, name+"@home.example")
	b.exec(ctx, t, `UPDATE identifiers SET is_main = true WHERE id = $1`, p.home)
	return p
}

// atAcme adds Alice, who has an address of her own and is a member of Acme by alice@acme.example.
func (b *opensBench) atAcme(ctx context.Context, t *testing.T) opensHuman {
	t.Helper()
	p := b.person(ctx, t, "alice")
	p.acme = b.company(ctx, t, "Acme", "acme.example")
	p.work = b.address(ctx, t, p.id, "alice@acme.example")
	p.place = b.place(ctx, t, identity.TenantMembership{TenantID: p.acme, UserID: p.id, IdentifierID: p.work})
	return p
}

// madeByAcme adds an account that Acme made and that was set up. Its only address is alice@acme.example.
func (b *opensBench) madeByAcme(ctx context.Context, t *testing.T) opensHuman {
	t.Helper()
	p := opensHuman{id: identity.NewID(), acme: b.company(ctx, t, "Acme", "acme.example")}
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, managed_by_tenant_id, set_up_at_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'alice', $3, $4, $4, $4)`,
		p.id, identity.ProjectOf(ctx).ID, p.acme, opensStart-opensHour)
	p.work = b.address(ctx, t, p.id, "alice@acme.example")
	p.place = b.place(ctx, t, identity.TenantMembership{TenantID: p.acme, UserID: p.id, IdentifierID: p.work})
	return p
}

// address adds an address to an account that signs in with it, and returns its id.
func (b *opensBench) address(ctx context.Context, t *testing.T, userID, address string) string {
	t.Helper()
	_, domain, _ := strings.Cut(address, "@")
	return b.name(ctx, t, identity.Identifier{
		UserID: userID, Kind: identity.KindEmail, Value: address, Address: address, Domain: domain,
	})
}

// name adds a name to an account and returns its id. Where i does not say otherwise it is for signing in and was proved
// a second before these tests begin.
func (b *opensBench) name(ctx context.Context, t *testing.T, i identity.Identifier) string {
	t.Helper()
	id, before := identity.NewID(), opensStart-opensSecond
	b.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, value, source, address, domain, use, state,
			added_at_ms, proved_at_ms, last_used_at_ms, hold_started_at_ms, value_key_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11, $11, $12, $13)`,
		id, identity.ProjectOf(ctx).ID, i.UserID, i.Kind, i.Value, i.Source, i.Address, i.Domain,
		cmp.Or(i.Use, identity.ForSignIn), cmp.Or(i.State, identity.IdentifierActive), before, i.HoldStartedAtMs, i.ValueKeyVersion)
	return id
}

// company adds a company that verified a domain an hour before these tests begin, and returns its id.
func (b *opensBench) company(ctx context.Context, t *testing.T, name, domain string) string {
	t.Helper()
	tenantID := identity.NewID()
	b.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'claimed', $5, $5)`, tenantID, identity.ProjectOf(ctx).ID, name, domain, opensStart-opensHour)
	b.domain(ctx, t, tenantID, domain)
	return tenantID
}

// domain adds a verified domain to a company, and returns its id.
func (b *opensBench) domain(ctx context.Context, t *testing.T, tenantID, domain string) string {
	t.Helper()
	id := identity.NewID()
	b.exec(ctx, t, `INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'dns_txt', 'verified', $5, $5, $5)`, id, identity.ProjectOf(ctx).ID, tenantID, domain, opensStart-opensHour)
	return id
}

// place gives somebody a place in a company and returns its id. Where m does not say otherwise they are an active member.
func (b *opensBench) place(ctx context.Context, t *testing.T, m identity.TenantMembership) string {
	t.Helper()
	id := identity.NewID()
	b.exec(ctx, t, `INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, paused_reason, ends_at_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'added', $6, $7, $8, $9, $10, $10)`,
		id, identity.ProjectOf(ctx).ID, m.TenantID, m.UserID, m.IdentifierID, cmp.Or(m.Role, identity.RoleMember),
		cmp.Or(m.Status, identity.PlaceActive), m.PausedReason, m.EndsAtMs, opensStart-opensSecond)
	return id
}

// rule saves what a company asks of everybody.
func (b *opensBench) rule(ctx context.Context, t *testing.T, tenantID, asks string) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO tenant_rules (project_id, tenant_id, members, guests, version, updated_by, updated_at_ms)
		VALUES ($1, $2, $3::jsonb, $3::jsonb, 1, 'an owner', $4)
		ON CONFLICT (project_id, tenant_id) DO UPDATE SET members = EXCLUDED.members, guests = EXCLUDED.guests,
			version = tenant_rules.version + 1`,
		identity.ProjectOf(ctx).ID, tenantID, asks, opensStart)
}

// logo gives a company its mark.
func (b *opensBench) logo(ctx context.Context, t *testing.T, tenantID, url string) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO tenant_looks (project_id, tenant_id, logo_url, updated_by, updated_at_ms) VALUES ($1, $2, $3, 'an owner', $4)`,
		identity.ProjectOf(ctx).ID, tenantID, url, opensStart)
}

// signIn adds a company's own sign-in, for one of its domains or, where domainID is empty, for all of them.
func (b *opensBench) signIn(ctx context.Context, t *testing.T, tenantID, domainID, state string) identity.SignInConnection {
	t.Helper()
	connection := identity.SignInConnection{ID: identity.NewID(), TenantID: tenantID, DomainID: domainID, State: state}
	b.exec(ctx, t, `INSERT INTO sign_in_connections (id, project_id, tenant_id, name, protocol, settings, state, domain_id, version, created_by, created_at_ms)
		VALUES ($1, $2, $3, 'sign-in', 'oidc', '{}', $4, $5, 1, 'an owner', $6)`,
		connection.ID, identity.ProjectOf(ctx).ID, tenantID, state, domainID, opensStart)
	return connection
}

// passkey adds a passkey to an account, and returns the id a proof made with it names.
func (b *opensBench) passkey(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	credentialID := "credential-" + identity.NewID()
	added, err := store.NewPasskeys(b.db).Insert(ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID,
		CredentialID: credentialID, PublicKey: "key", CreatedAtMs: opensStart - opensSecond,
	})
	require.NoError(t, err)
	require.True(t, added)
	return credentialID
}

// password gives an account a password.
func (b *opensBench) password(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	b.exec(ctx, t, `UPDATE users SET password_hash = 'a digest' WHERE id = $1`, userID)
}

// authenticator adds an authenticator to an account.
func (b *opensBench) authenticator(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO totp_secrets (id, project_id, user_id, secret_encrypted, verified, created_at_ms)
		VALUES ($1, $2, $3, 'sealed', true, $4)`, identity.NewID(), identity.ProjectOf(ctx).ID, userID, opensStart-opensSecond)
}

// attachedPhone attaches a phone at a company, which allows that, and returns its id.
func (b *opensBench) attachedPhone(ctx context.Context, t *testing.T, tenantID, userID, number string) string {
	t.Helper()
	id := identity.NewID()
	b.exec(ctx, t, `INSERT INTO attached_logins (id, project_id, tenant_id, user_id, kind, value, added_at_ms, last_used_at_ms)
		VALUES ($1, $2, $3, $4, 'phone', $5, $6, $6)`, id, identity.ProjectOf(ctx).ID, tenantID, userID, number, opensStart-opensSecond)
	b.rule(ctx, t, tenantID, `{}`)
	b.exec(ctx, t, `UPDATE tenant_rules SET attached_phones_allowed = true WHERE tenant_id = $1`, tenantID)
	return id
}

// session signs somebody in with some proofs, each made now where it does not say when, and returns its sid.
func (b *opensBench) session(ctx context.Context, t *testing.T, userID string, proofs ...identity.SessionProof) string {
	t.Helper()
	sid, project := identity.NewID(), identity.ProjectOf(ctx).ID
	require.NoError(t, b.d.Sessions.Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: project, SID: sid, UserID: userID, CreatedAtMs: b.now(),
	}))
	for _, proof := range proofs {
		proof.ProjectID, proof.SID, proof.AttemptID = project, sid, identity.NewID()
		proof.ProvedAtMs = cmp.Or(proof.ProvedAtMs, b.now())
		require.NoError(t, b.d.Proofs.Insert(ctx, []identity.SessionProof{proof}))
	}
	return sid
}

// endedSession is a session with its proof that somebody signed out of.
func (b *opensBench) endedSession(ctx context.Context, t *testing.T, p opensHuman) string {
	t.Helper()
	sid := b.session(ctx, t, p.id, opensCode(p.work))
	b.exec(ctx, t, `UPDATE sessions SET revoked_at_ms = $2, ended_why = 'signed_out' WHERE sid = $1`, sid, b.now())
	return sid
}

// calls returns the context of a call that a session makes.
func (b *opensBench) calls(ctx context.Context, userID, sid string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: userID, SID: sid, Network: opensNetwork, UserAgent: "phone",
		Claims: identity.Claims{Kind: identity.ClaimPerson, Opens: identity.OpensAccount},
	})
}

// opensCode is a proof that a code to an address was typed.
func opensCode(identifierID string) identity.SessionProof {
	return identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: identifierID}
}

// opensAgo is a proof made so many seconds before these tests begin.
func opensAgo(proof identity.SessionProof, seconds int64) identity.SessionProof {
	proof.ProvedAtMs = opensStart - seconds*opensSecond
	return proof
}

// opensAlice is Alice at her own space as she is read and completed. She has an address of her own and one at each of
// Acme and Beta, which control theirs, and has proved nothing yet.
func opensAlice(change ...func(v *store.Visiting)) store.Visiting {
	address := func(id, address, domain string) identity.Identifier {
		return identity.Identifier{
			ID: id, UserID: "alice", Kind: identity.KindEmail, Value: address, Address: address, Domain: domain,
			Use: identity.ForSignIn, State: identity.IdentifierActive, ProvedAtMs: opensStart - opensHour,
		}
	}
	since := opensStart - 2*opensHour
	v := store.Visiting{
		Visitor: identity.Visitor{
			UserID: "alice", Kind: identity.ClaimPerson, Project: opensWays(), Network: opensNetwork, NowMs: opensStart,
			Identifiers: []identity.Identifier{
				address("home", "alice@home.example", "home.example"),
				address("work", "alice@acme.example", "acme.example"),
				address("beta", "alice@beta.example", "beta.example"),
			},
			ControlledBy:    map[string]string{"work": "acme", "beta": "beta"},
			ControlledSince: map[string]int64{"work": since, "beta": since},
			ControllerRules: map[string]identity.TenantRule{"acme": opensRule("acme", `{}`), "beta": opensRule("beta", `{}`)},
		},
		Account:   store.VisitedAccount{ID: "alice", Kind: identity.UserKindHuman, Status: identity.StatusActive, Name: "Alice"},
		Session:   store.SessionRow{ID: "row", ProjectID: "project", SID: "session", UserID: "alice", CreatedAtMs: opensStart - opensHour},
		DomainIDs: map[string]string{"work": "acme-domain", "beta": "beta-domain"},
	}
	for _, c := range change {
		c(&v)
	}
	return v
}

// opensRule is the saved rule of a company that asks the same of everybody.
func opensRule(tenantID, asks string) identity.TenantRule {
	return identity.TenantRule{
		TenantID: tenantID, Members: json.RawMessage(asks), Guests: json.RawMessage(asks),
		GuestsAllowed: true, GuestsElsewhere: identity.GuestsElsewhereAnywhere, Version: 1,
	}
}

// opensAtAcme puts Alice at the door of Acme, which asks this of its members. She is one by her address there.
func opensAtAcme(asks string) func(v *store.Visiting) {
	return func(v *store.Visiting) {
		v.Tenant = store.VisitedTenant{ID: "acme", Name: "Acme", Status: tenantClaimed}
		v.Membership = identity.TenantMembership{
			ID: "place", TenantID: "acme", UserID: "alice", IdentifierID: "work", Role: identity.RoleMember, Status: identity.PlaceActive,
		}
		v.Rule = opensRule("acme", asks)
	}
}

// opensProved gives the session proofs. One that does not say when was made a minute ago.
func opensProved(proofs ...identity.SessionProof) func(v *store.Visiting) {
	return func(v *store.Visiting) {
		for _, proof := range proofs {
			proof.ProvedAtMs = cmp.Or(proof.ProvedAtMs, opensStart-60*opensSecond)
			v.Proofs = append(v.Proofs, proof)
		}
	}
}

// opensOnly leaves the account these of its identifiers.
func opensOnly(ids ...string) func(v *store.Visiting) {
	return func(v *store.Visiting) {
		v.Identifiers = slices.DeleteFunc(v.Identifiers, func(i identity.Identifier) bool { return !slices.Contains(ids, i.ID) })
		maps.DeleteFunc(v.ControlledBy, func(id, _ string) bool { return !slices.Contains(ids, id) })
	}
}

// opensMarked gives the account a credential that counts as a company's way.
func opensMarked(kind, id, tenantID string) func(v *store.Visiting) {
	return func(v *store.Visiting) {
		v.Credentials = append(v.Credentials, identity.Credential{Kind: kind, ID: id})
		v.UnderTenant = append(v.UnderTenant, identity.CredentialUnderTenant{
			UserID: "alice", Kind: kind, CredentialID: id, TenantID: tenantID,
		})
	}
}

// opensAttached gives the account a phone that a company attached.
func opensAttached(id, tenantID string) func(v *store.Visiting) {
	return func(v *store.Visiting) {
		v.Attached = append(v.Attached, identity.AttachedLogin{
			ID: id, TenantID: tenantID, UserID: "alice", Kind: identity.KindPhone, Value: "+15550100123",
			AddedAtMs: opensStart - opensDay, LastUsedAtMs: opensStart - opensDay,
		})
	}
}

// opensIsOver checks that a call was refused as the session is over.
func opensIsOver(t *testing.T, err error) {
	t.Helper()
	var why *identity.Refusal
	require.ErrorAs(t, err, &why)
	require.Equal(t, refusal.SessionOver, why.Reason)
	require.Equal(t, connect.CodeUnauthenticated, why.Code)
}
