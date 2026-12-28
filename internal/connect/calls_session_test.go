package connect

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/jwt"
	jwtfile "github.com/elloloop/identity/pkg/jwt/file"
)

const (
	// sessionCallsNetwork and sessionCallsUserAgent are where the calls of these tests come from.
	sessionCallsNetwork   = "192.0.2.7"
	sessionCallsUserAgent = "phone/1"
	// sessionCallsRecent is how many seconds a proof is recent for, and sessionCallsMinute a minute as the clock counts.
	sessionCallsRecent = int64(900)
	sessionCallsMinute = int64(60_000)
	// sessionCallsTwoSteps is a rule that somebody who proved one address does not meet.
	sessionCallsTwoSteps = `{"two_steps": true}`
)

// sessionCallsKeys are the keys the tokens of these tests are signed with. They are made once, as that is slow.
var sessionCallsKeys = sync.OnceValues(func() (*jwtfile.Signer, error) {
	return jwtfile.GenerateInMemory("session-calls", 0, jwtfile.Options{})
})

// sessionCallsBench is the calls over the real service and database, with real tokens. The other areas, the outside and
// the clock are fakes. The clock begins now, as whoever verifies a token reads the real one.
type sessionCallsBench struct {
	sessionCalls
	db     *store.DB
	clock  *atomic.Int64
	keys   *jwtfile.Signer
	people *sessionCallsPeople
	set    session.Settings
}

// newSessionCalls returns the calls, and the context of a call that has no access token.
func newSessionCalls(t *testing.T) (*sessionCallsBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	keys, err := sessionCallsKeys()
	require.NoError(t, err)
	b := &sessionCallsBench{
		db: db, clock: &atomic.Int64{}, keys: keys,
		people: &sessionCallsPeople{users: store.NewUsers(db), passwords: map[string]string{}},
		set: session.Settings{
			OwnTokenSeconds: 900, RenewSeconds: 30 * 24 * 3600, QRSeconds: 75, TenantTokens: true,
			Issuer: "https://auth.example.com", Audience: "app", AppBase: "https://app.example.com",
		},
	}
	b.clock.Store(time.Now().UnixMilli())
	b.sessions = session.New(session.Deps{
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
		Events:     sessionCallsEvents{},
		Apps:       sessionCallsApps{},
		People:     b.people,
		Access:     sessionCallsAccess{},
		PublicMail: sessionCallsPublicMail{},
		Signer:     keys,
		Cache:      sessionCallsCache{},
		Settings:   func(context.Context) (session.Settings, error) { return b.set, nil },
		StandsOver: func(role string, _ []string, otherRole string, _ []string) bool {
			return role == identity.RoleOwner && otherRole != identity.RoleOwner
		},
		Now: b.clock.Load,
		Log: zap.NewNop(),
	})
	ctx = identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: identity.ProjectWays{
		Allowed:         []string{identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey},
		AddressInTokens: true,
		AddressesListed: true,
		Times: identity.Times{
			RecentSeconds: sessionCallsRecent, TenantTokenSeconds: 300, BreakGlassSeconds: 900, RecoveryHoldDays: 7,
		},
	}})
	return b, identity.WithCaller(ctx, identity.Caller{Network: sessionCallsNetwork, UserAgent: sessionCallsUserAgent})
}

// sessionCallsPeople reads the accounts of the database. Whoever is in passwords has that password.
type sessionCallsPeople struct {
	session.People
	users     *store.Users
	passwords map[string]string
}

func (p *sessionCallsPeople) User(ctx context.Context, userID string) (*identity.User, error) {
	return p.users.Get(ctx, userID)
}

func (p *sessionCallsPeople) Seen(ctx context.Context, userID string, signIn bool, atMs int64) error {
	return p.users.Seen(ctx, userID, signIn, atMs)
}

func (p *sessionCallsPeople) CheckPassword(_ context.Context, userID, password string) (bool, error) {
	theirs, has := p.passwords[userID]
	if has && password != theirs {
		return true, identity.Refuse(connect.CodeUnauthenticated, refusal.PasswordWrong, "wrong password")
	}
	return has, nil
}

// sessionCallsAccess keeps nobody out of the project.
type sessionCallsAccess struct{}

func (sessionCallsAccess) SignIn(context.Context, identity.Name) error { return nil }

type sessionCallsEvents struct{ identity.Events }

func (sessionCallsEvents) Audit(context.Context, ...identity.AuditEvent) error { return nil }

func (sessionCallsEvents) Write(context.Context, ...identity.Event) error { return nil }

type sessionCallsApps struct{ identity.Apps }

func (sessionCallsApps) End(context.Context, identity.Which, string) (int, error) { return 0, nil }

type sessionCallsPublicMail struct{}

func (sessionCallsPublicMail) IsPublicEmailDomain(string) bool { return false }

type sessionCallsCache struct{}

func (sessionCallsCache) Invalidate(string) {}

func (b *sessionCallsBench) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := b.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
}

// account adds somebody with one address, which is their main one, and returns both ids.
func (b *sessionCallsBench) account(ctx context.Context, t *testing.T, address string) (userID, addressID string) {
	t.Helper()
	userID = identity.NewID()
	name, _, _ := strings.Cut(address, "@")
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $4)`, userID, identity.ProjectOf(ctx).ID, name, b.clock.Load()-1)
	return userID, b.address(ctx, t, userID, address)
}

// address adds an address that was proved a moment ago to an account and returns its id. The first is the main one.
func (b *sessionCallsBench) address(ctx context.Context, t *testing.T, userID, address string) string {
	t.Helper()
	id := identity.NewID()
	_, domain, _ := strings.Cut(address, "@")
	b.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, state, added_at_ms, proved_at_ms, is_main)
		VALUES ($1, $2, $3, 'email', $4, $4, $5, $6, 'active', $7, $7,
			NOT EXISTS (SELECT 1 FROM identifiers WHERE project_id = $2 AND user_id = $3))`,
		id, identity.ProjectOf(ctx).ID, userID, address, domain, identity.ForSignIn, b.clock.Load()-1)
	return id
}

// company adds a company that verified a domain an hour ago, and returns its id.
func (b *sessionCallsBench) company(ctx context.Context, t *testing.T, name, domain string) string {
	t.Helper()
	project, tenantID, verified := identity.ProjectOf(ctx).ID, identity.NewID(), b.clock.Load()-60*sessionCallsMinute
	b.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'claimed', $5, $5)`, tenantID, project, name, domain, verified)
	b.exec(ctx, t, `INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'dns_txt', 'verified', $5, $5, $5)`, identity.NewID(), project, tenantID, domain, verified)
	return tenantID
}

// rule saves what a company asks of its members.
func (b *sessionCallsBench) rule(ctx context.Context, t *testing.T, tenantID, members string) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO tenant_rules (project_id, tenant_id, members, guests, version, updated_by, updated_at_ms)
		VALUES ($1, $2, $3::jsonb, $3::jsonb, 1, 'an owner', $4)`, identity.ProjectOf(ctx).ID, tenantID, members, b.clock.Load())
}

// place gives somebody a place in a company, which they belong to by one of their addresses.
func (b *sessionCallsBench) place(ctx context.Context, t *testing.T, tenantID, userID, addressID, role string) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'domain', $6, 'active', $7, $7)`,
		identity.NewID(), identity.ProjectOf(ctx).ID, tenantID, userID, addressID, role, b.clock.Load()-1)
}

// pause pauses somebody's place in a company, for one of the reasons a place is paused for.
func (b *sessionCallsBench) pause(ctx context.Context, t *testing.T, tenantID, userID, why string) {
	t.Helper()
	b.exec(ctx, t, `UPDATE tenant_memberships SET status = 'paused', paused_reason = $4
		WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`, identity.ProjectOf(ctx).ID, tenantID, userID, why)
}

// sessionCallsHuman is somebody with an address of their own and one at Acme, where they have a place.
type sessionCallsHuman struct{ id, own, work string }

// person adds somebody whose own address is name@example.com and who is at Acme by name@acme.example.
func (b *sessionCallsBench) person(ctx context.Context, t *testing.T, name, acme, role string) sessionCallsHuman {
	t.Helper()
	var p sessionCallsHuman
	p.id, p.own = b.account(ctx, t, name+"@example.com")
	p.work = b.address(ctx, t, p.id, name+"@acme.example")
	b.place(ctx, t, acme, p.id, p.work, role)
	return p
}

// alice adds Acme, which asks for nothing much, and Alice, a member of it.
func (b *sessionCallsBench) alice(ctx context.Context, t *testing.T) (acme string, alice sessionCallsHuman) {
	t.Helper()
	acme = b.company(ctx, t, "Acme", "acme.example")
	return acme, b.person(ctx, t, "alice", acme, identity.RoleMember)
}

// signIn signs somebody in now with a code to each of the addresses named.
func (b *sessionCallsBench) signIn(ctx context.Context, t *testing.T, userID string, addressIDs ...string) identity.SignedIn {
	t.Helper()
	proved := identity.NewSession{UserID: userID}
	for _, id := range addressIDs {
		proved.Proved = append(proved.Proved, identity.SessionProof{
			AttemptID: identity.NewID(), IdentifierID: id, Way: identity.WayEmailCode, ProvedAtMs: b.clock.Load(),
		})
	}
	var in identity.SignedIn
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) (err error) {
		in, err = b.sessions.Open(ctx, proved)
		return err
	}))
	return in
}

// sessionCallsAs is the context of a call that a session makes with its access token.
func sessionCallsAs(ctx context.Context, in identity.SignedIn) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: in.UserID, SID: in.SID, Network: sessionCallsNetwork, UserAgent: sessionCallsUserAgent,
		Claims: identity.Claims{Kind: identity.ClaimPerson, Opens: in.Opens},
	})
}

// renews trades a refresh token for a company, or for none, which must work.
func (b *sessionCallsBench) renews(ctx context.Context, t *testing.T, token, tenantID string) *identitypb.RefreshTokenResponse {
	t.Helper()
	resp, err := b.RefreshToken(ctx, connect.NewRequest(&identitypb.RefreshTokenRequest{RefreshToken: token, TenantId: tenantID}))
	require.NoError(t, err)
	return resp.Msg
}

// claims are what an access token says, once it was verified as another service does it.
func (b *sessionCallsBench) claims(t *testing.T, token string) *jwt.Claims {
	t.Helper()
	claims, err := jwt.VerifyRequestToken(token, b.keys, b.set.Audience, true)
	require.NoError(t, err)
	return claims
}

// live counts the sessions of an account that are not over.
func (b *sessionCallsBench) live(ctx context.Context, t *testing.T, userID string) int {
	t.Helper()
	rows, err := storetest.LiveSessions(ctx, b.db, userID)
	require.NoError(t, err)
	return len(rows)
}

// sessionCallsRefused returns the refusal a call failed with, which must be for this reason.
func sessionCallsRefused(t *testing.T, err error, reason refusal.Reason) identity.Refusal {
	t.Helper()
	var why *identity.Refusal
	require.ErrorAs(t, err, &why)
	require.Equal(t, reason, why.Reason)
	return *why
}

// sessionCallsKept returns the detail of a refused renewal that says its refresh token was kept, or nil.
func sessionCallsKept(t *testing.T, err error, reason refusal.Reason) *identitypb.TenantSelectionRefusedDetails {
	t.Helper()
	why := sessionCallsRefused(t, err, reason)
	if why.Detail == nil {
		return nil
	}
	detail, ok := why.Detail.(*identitypb.TenantSelectionRefusedDetails)
	require.True(t, ok, "another detail came: %T", why.Detail)
	assert.Empty(t, why.Missing, "the steps are in the detail alone")
	return detail
}

func TestRefreshTokenCall(t *testing.T) {
	t.Parallel()

	t.Run("every field arrives", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSessionCalls(t)
		acme := b.company(ctx, t, "Acme", "acme.example")
		b.rule(ctx, t, acme, sessionCallsTwoSteps)
		// Each case changes one field of a request that is refused for want of a second step, in the older words.
		cases := map[protoreflect.Name]struct {
			change func(*identitypb.RefreshTokenRequest)
			reason refusal.Reason
			detail identitypb.TenantSelectionRefusal
		}{
			"": {
				func(*identitypb.RefreshTokenRequest) {}, refusal.EntryMoreProof,
				identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_LOGIN_POLICY,
			},
			"refresh_token": {func(r *identitypb.RefreshTokenRequest) { r.RefreshToken = "" }, refusal.RefreshTokenMissing, 0},
			"tenant_id":     {func(r *identitypb.RefreshTokenRequest) { r.TenantId = "" }, "", 0},
			"break_glass": {
				func(r *identitypb.RefreshTokenRequest) { r.BreakGlass = true }, refusal.EntryPastRule,
				identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER,
			},
			"newer_reasons": {
				func(r *identitypb.RefreshTokenRequest) { r.NewerReasons = true }, refusal.EntryMoreProof,
				identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED,
			},
		}
		names := []protoreflect.Name{""}
		fields := (&identitypb.RefreshTokenRequest{}).ProtoReflect().Descriptor().Fields()
		for i := range fields.Len() {
			names = append(names, fields.Get(i).Name())
		}
		for i, name := range names {
			c, ok := cases[name]
			require.True(t, ok, "the field %s has no case", name)
			member := b.person(ctx, t, "member"+strconv.Itoa(i), acme, identity.RoleMember)
			req := &identitypb.RefreshTokenRequest{
				RefreshToken: b.signIn(ctx, t, member.id, member.own).RefreshToken, TenantId: acme,
			}
			c.change(req)
			_, err := b.RefreshToken(ctx, connect.NewRequest(req))
			if c.reason == "" {
				assert.NoError(t, err, name)
				continue
			}
			assert.Equal(t, c.detail, sessionCallsKept(t, err, c.reason).GetReason(), name)
		}
	})

	t.Run("the answer", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSessionCalls(t)
		acme, alice := b.alice(ctx, t)
		in := b.signIn(ctx, t, alice.id, alice.own)

		resp, err := b.RefreshToken(ctx, connect.NewRequest(&identitypb.RefreshTokenRequest{RefreshToken: in.RefreshToken, TenantId: acme}))
		require.NoError(t, err)
		callsAllSet(t, resp.Msg)
		assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
		assert.Equal(t, alice.id, resp.Msg.GetUser().GetId())
		assert.Equal(t, "alice@example.com", resp.Msg.GetUser().GetEmail())
		assert.Equal(t, identitypb.SessionOpens_SESSION_OPENS_ACCOUNT, resp.Msg.GetOpens())
		claims := b.claims(t, resp.Msg.GetAccessToken())
		assert.Equal(t, in.SID, claims.SID)
		assert.Equal(t, acme, claims.Tenant)
		b.renews(ctx, t, resp.Msg.GetRefreshToken(), "")
	})

	t.Run("a session only a company opened", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSessionCalls(t)
		acme, alice := b.alice(ctx, t)
		in := b.signIn(ctx, t, alice.id, alice.work)
		assert.Equal(t, identitypb.SessionOpens_SESSION_OPENS_TENANTS, b.renews(ctx, t, in.RefreshToken, acme).GetOpens())
	})

	t.Run("the door is closed", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSessionCalls(t)
		acme, alice := b.alice(ctx, t)
		b.rule(ctx, t, acme, `{"verified_phone": true, "phone_calling_codes": ["44"]}`)
		in := b.signIn(ctx, t, alice.id, alice.own)
		req := &identitypb.RefreshTokenRequest{RefreshToken: in.RefreshToken, TenantId: acme}

		_, err := b.RefreshToken(ctx, connect.NewRequest(req))
		callsSame(t, &identitypb.TenantSelectionRefusedDetails{
			Reason:            identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_PHONE_VERIFICATION_REQUIRED,
			PhoneCallingCodes: []string{"44"},
		}, sessionCallsKept(t, err, refusal.EntryMoreProof))

		req.NewerReasons = true
		_, err = b.RefreshToken(ctx, connect.NewRequest(req))
		callsSame(t, &identitypb.TenantSelectionRefusedDetails{
			Reason: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED,
			Steps: []*identitypb.ProofStep{{AnyOf: []*identitypb.WayOption{{
				Way: identitypb.Way_WAY_PHONE_CODE, PhoneCallingCodes: []string{"44"}, Add: true,
			}}}},
		}, sessionCallsKept(t, err, refusal.EntryMoreProof))

		b.renews(ctx, t, in.RefreshToken, "")
	})

	t.Run("no company can be picked in this project", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSessionCalls(t)
		b.set.TenantTokens = false
		acme, alice := b.alice(ctx, t)
		in := b.signIn(ctx, t, alice.id, alice.own)
		_, err := b.RefreshToken(ctx, connect.NewRequest(&identitypb.RefreshTokenRequest{RefreshToken: in.RefreshToken, TenantId: acme}))
		assert.Equal(t, identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_ENABLED,
			sessionCallsKept(t, err, refusal.TenantSelectionNotEnabled).GetReason())
		b.renews(ctx, t, in.RefreshToken, "")
	})

	t.Run("a token that was used says nothing of being kept", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSessionCalls(t)
		acme, alice := b.alice(ctx, t)
		in := b.signIn(ctx, t, alice.id, alice.own)
		b.renews(ctx, t, in.RefreshToken, acme)
		_, err := b.RefreshToken(ctx, connect.NewRequest(&identitypb.RefreshTokenRequest{RefreshToken: in.RefreshToken, TenantId: acme}))
		assert.Nil(t, sessionCallsKept(t, err, refusal.RefreshTokenReplay))
	})
}

func TestLogoutCall(t *testing.T) {
	t.Parallel()
	b, ctx := newSessionCalls(t)
	_, alice := b.alice(ctx, t)
	in, other := b.signIn(ctx, t, alice.id, alice.own), b.signIn(ctx, t, alice.id, alice.own)

	_, err := b.Logout(ctx, connect.NewRequest(&identitypb.LogoutRequest{}))
	require.NoError(t, err, "with no token there is nothing to end")
	assert.Equal(t, 2, b.live(ctx, t, alice.id))

	for range 2 {
		_, err := b.Logout(ctx, connect.NewRequest(&identitypb.LogoutRequest{RefreshToken: in.RefreshToken}))
		require.NoError(t, err)
		assert.Equal(t, 1, b.live(ctx, t, alice.id))
	}
	_, err = b.RefreshToken(ctx, connect.NewRequest(&identitypb.RefreshTokenRequest{RefreshToken: in.RefreshToken}))
	sessionCallsRefused(t, err, refusal.SessionOver)
	b.renews(ctx, t, other.RefreshToken, "")
}

func TestSignOutEverywhereCall(t *testing.T) {
	t.Parallel()
	sessionCallsEndAll(t, func(ctx context.Context, c sessionCalls, password string) (int32, error) {
		resp, err := c.SignOutEverywhere(ctx, connect.NewRequest(&identitypb.SignOutEverywhereRequest{Password: password}))
		if err != nil {
			return 0, err
		}
		return resp.Msg.GetRevokedCount(), nil
	})
}

func TestRevokeAllSessionsCall(t *testing.T) {
	t.Parallel()
	sessionCallsEndAll(t, func(ctx context.Context, c sessionCalls, password string) (int32, error) {
		resp, err := c.RevokeAllSessions(ctx, connect.NewRequest(&identitypb.RevokeAllSessionsRequest{Password: password}))
		if err != nil {
			return 0, err
		}
		return resp.Msg.GetRevokedCount(), nil
	})
}

// sessionCallsEndAll checks a call that ends every session of whoever makes it, under each of its two names.
func sessionCallsEndAll(t *testing.T, endAll func(ctx context.Context, c sessionCalls, password string) (int32, error)) {
	t.Helper()

	t.Run("with the password", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSessionCalls(t)
		_, alice := b.alice(ctx, t)
		b.people.passwords[alice.id] = "correct horse"
		in := b.signIn(ctx, t, alice.id, alice.own)
		b.signIn(ctx, t, alice.id, alice.own)

		_, err := endAll(sessionCallsAs(ctx, in), b.sessionCalls, "battery staple")
		sessionCallsRefused(t, err, refusal.PasswordWrong)
		assert.NotContains(t, err.Error(), "battery staple")
		assert.Equal(t, 2, b.live(ctx, t, alice.id))

		ended, err := endAll(sessionCallsAs(ctx, in), b.sessionCalls, "correct horse")
		require.NoError(t, err)
		assert.EqualValues(t, 2, ended)
		assert.Zero(t, b.live(ctx, t, alice.id))
	})

	t.Run("without one", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSessionCalls(t)
		_, alice := b.alice(ctx, t)
		old := b.signIn(ctx, t, alice.id, alice.own)
		b.clock.Add((sessionCallsRecent + 1) * 1000)

		_, err := endAll(sessionCallsAs(ctx, old), b.sessionCalls, "battery staple")
		why := sessionCallsRefused(t, err, refusal.SessionEndsNeedProof)
		assert.NotEmpty(t, why.Missing)
		assert.NotContains(t, err.Error(), "battery staple")
		assert.Equal(t, 1, b.live(ctx, t, alice.id))

		ended, err := endAll(sessionCallsAs(ctx, b.signIn(ctx, t, alice.id, alice.own)), b.sessionCalls, "")
		require.NoError(t, err, "a way of their own that was proved a moment ago does as well")
		assert.EqualValues(t, 2, ended)
		assert.Zero(t, b.live(ctx, t, alice.id))
	})
}

func TestRevokeSessionCall(t *testing.T) {
	t.Parallel()
	b, ctx := newSessionCalls(t)
	acme, alice := b.alice(ctx, t)
	bob := b.person(ctx, t, "bob", acme, identity.RoleMember)
	in, other := b.signIn(ctx, t, alice.id, alice.own), b.signIn(ctx, t, alice.id, alice.own)
	bobs := b.signIn(ctx, t, bob.id, bob.own)
	end := func(sid string) error {
		_, err := b.RevokeSession(sessionCallsAs(ctx, in), connect.NewRequest(&identitypb.RevokeSessionRequest{SessionId: sid}))
		return err
	}

	require.NoError(t, end(other.SID))
	assert.Equal(t, 1, b.live(ctx, t, alice.id))
	_, err := b.RefreshToken(ctx, connect.NewRequest(&identitypb.RefreshTokenRequest{RefreshToken: other.RefreshToken}))
	sessionCallsRefused(t, err, refusal.SessionOver)

	for name, sid := range map[string]string{"somebody else's": bobs.SID, "ended": other.SID, "unknown": identity.NewID()} {
		assert.Equal(t, connect.CodeNotFound, sessionCallsRefused(t, end(sid), refusal.SessionUnknown).Code, name)
	}
	assert.Equal(t, 1, b.live(ctx, t, bob.id))
}

func TestListMySessionsCall(t *testing.T) {
	t.Parallel()
	b, ctx := newSessionCalls(t)
	_, alice := b.alice(ctx, t)
	list := func(in identity.SignedIn) []*identitypb.Session {
		resp, err := b.ListMySessions(sessionCallsAs(ctx, in), connect.NewRequest(&identitypb.ListMySessionsRequest{}))
		require.NoError(t, err)
		return resp.Msg.GetSessions()
	}

	over := b.signIn(ctx, t, alice.id, alice.own)
	_, err := b.Logout(ctx, connect.NewRequest(&identitypb.LogoutRequest{RefreshToken: over.RefreshToken}))
	require.NoError(t, err)
	assert.Empty(t, list(over))

	began := b.clock.Load()
	phone := b.signIn(ctx, t, alice.id, alice.own)
	b.clock.Add(sessionCallsMinute)
	tablet := b.signIn(identity.WithCaller(ctx, identity.Caller{Network: "198.51.100.4", UserAgent: "tablet/1"}), t, alice.id, alice.own)

	both := list(phone)
	require.Len(t, both, 2)
	assert.Equal(t, []string{tablet.SID, phone.SID}, []string{both[0].GetSessionId(), both[1].GetSessionId()})
	callsAllSet(t, both[0], "current")
	callsAllSet(t, both[1])
	assert.Equal(t, "198.51.100.4", both[0].GetIpAddress())
	assert.Equal(t, "tablet/1", both[0].GetUserAgent())
	callsSame(t, msToTimestamp(began), both[1].GetCreatedAt())
	callsSame(t, msToTimestamp(began), both[1].GetLastUsedAt())

	b.clock.Add(sessionCallsMinute)
	b.renews(ctx, t, phone.RefreshToken, "")
	both = list(phone)
	require.Len(t, both, 2)
	assert.Equal(t, []string{phone.SID, tablet.SID}, []string{both[0].GetSessionId(), both[1].GetSessionId()}, "the last used first")
	callsSame(t, msToTimestamp(began), both[0].GetCreatedAt())
	callsSame(t, msToTimestamp(b.clock.Load()), both[0].GetLastUsedAt())
}

func TestListMyTenantsCall(t *testing.T) {
	t.Parallel()
	b, ctx := newSessionCalls(t)
	beta := b.company(ctx, t, "Beta", "beta.example")
	acme, alice := b.alice(ctx, t)
	b.place(ctx, t, beta, alice.id, b.address(ctx, t, alice.id, "alice@beta.example"), identity.RoleAdmin)
	b.pause(ctx, t, beta, alice.id, "address_taken_back")
	list := func(in identity.SignedIn) *identitypb.ListMyTenantsResponse {
		resp, err := b.ListMyTenants(sessionCallsAs(ctx, in), connect.NewRequest(&identitypb.ListMyTenantsRequest{}))
		require.NoError(t, err)
		return resp.Msg
	}
	ofAcme := func(name string) *identitypb.UserTenant {
		return &identitypb.UserTenant{
			TenantId: acme, Name: "Acme", Role: identity.RoleMember, Through: name + "@acme.example", Domain: "acme.example",
		}
	}
	// A session that a company opened is not told which address of the person's own would open the rest.
	aCode := []*identitypb.ProofStep{{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_EMAIL_CODE}}}}

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		dana, own := b.account(ctx, t, "dana@example.com")
		callsSame(t, &identitypb.ListMyTenantsResponse{}, list(b.signIn(ctx, t, dana, own)))
	})
	t.Run("two, of which one is paused", func(t *testing.T) {
		t.Parallel()
		callsSame(t, &identitypb.ListMyTenantsResponse{Tenants: []*identitypb.UserTenant{ofAcme("alice"), {
			TenantId: beta, Name: "Beta", Role: identity.RoleAdmin, Through: "alice@beta.example", Domain: "beta.example",
			Paused: true, PausedReason: "address_taken_back",
		}}}, list(b.signIn(ctx, t, alice.id, alice.own)))
	})
	t.Run("a session only a company opened is told of that one", func(t *testing.T) {
		t.Parallel()
		callsSame(t, &identitypb.ListMyTenantsResponse{Tenants: []*identitypb.UserTenant{ofAcme("alice")}, OwnSteps: aCode},
			list(b.signIn(ctx, t, alice.id, alice.work)))
	})
	t.Run("an account of two companies opens with a way of the other", func(t *testing.T) {
		t.Parallel()
		bob, work := b.account(ctx, t, "bob@acme.example")
		b.address(ctx, t, bob, "bob@beta.example")
		b.place(ctx, t, acme, bob, work, identity.RoleMember)
		callsSame(t, &identitypb.ListMyTenantsResponse{Tenants: []*identitypb.UserTenant{ofAcme("bob")}, OwnSteps: aCode},
			list(b.signIn(ctx, t, bob, work)))
	})
	t.Run("an account of one company has no steps of its own", func(t *testing.T) {
		t.Parallel()
		carol, work := b.account(ctx, t, "carol@acme.example")
		b.place(ctx, t, acme, carol, work, identity.RoleMember)
		callsSame(t, &identitypb.ListMyTenantsResponse{Tenants: []*identitypb.UserTenant{ofAcme("carol")}},
			list(b.signIn(ctx, t, carol, work)))
	})
}

func TestEndTenantVisitsCall(t *testing.T) {
	t.Parallel()
	b, ctx := newSessionCalls(t)
	acme, alice := b.alice(ctx, t)
	bob, olivia := b.person(ctx, t, "bob", acme, identity.RoleMember), b.person(ctx, t, "olivia", acme, identity.RoleOwner)
	enters := func(p sessionCallsHuman) identity.SignedIn {
		in := b.signIn(ctx, t, p.id, p.own)
		b.renews(ctx, t, in.RefreshToken, acme)
		return in
	}
	enters(alice)
	enters(bob)
	enters(bob)
	owner := sessionCallsAs(ctx, enters(olivia))
	ended := func(userID string) int32 {
		resp, err := b.EndTenantVisits(owner, connect.NewRequest(&identitypb.EndTenantVisitsRequest{TenantId: acme, UserId: userID}))
		require.NoError(t, err)
		return resp.Msg.GetVisitsEnded()
	}

	assert.EqualValues(t, 1, ended(alice.id))
	assert.Zero(t, ended(alice.id))
	assert.EqualValues(t, 2, ended(""), "both of Bob's, and not the owner's")
	assert.Zero(t, ended(""))
	assert.Equal(t, 1, b.live(ctx, t, alice.id), "nobody is signed out")
}

// asksQR begins a sign-in on a new device, which must work.
func (b *sessionCallsBench) asksQR(ctx context.Context, t *testing.T) *identitypb.InitiateQrLoginResponse {
	t.Helper()
	resp, err := b.InitiateQrLogin(ctx, connect.NewRequest(&identitypb.InitiateQrLoginRequest{DeviceInfo: "Tablet"}))
	require.NoError(t, err)
	return resp.Msg
}

// statusOf is how a signed-in person sees a request of a new device.
func (b *sessionCallsBench) statusOf(ctx context.Context, t *testing.T, sessionID string) *identitypb.GetQrLoginSessionResponse {
	t.Helper()
	resp, err := b.GetQrLoginSession(ctx, connect.NewRequest(&identitypb.GetQrLoginSessionRequest{SessionId: sessionID}))
	require.NoError(t, err)
	return resp.Msg
}

func TestInitiateQrLoginCall(t *testing.T) {
	t.Parallel()
	b, ctx := newSessionCalls(t)

	resp, err := b.InitiateQrLogin(ctx, connect.NewRequest(&identitypb.InitiateQrLoginRequest{DeviceInfo: "Tablet", UserAgent: "tablet/1"}))
	require.NoError(t, err)
	callsAllSet(t, resp.Msg)
	assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
	assert.Equal(t, "https://app.example.com/qr-login/"+resp.Msg.GetSessionId(), resp.Msg.GetQrUrl())
	assert.EqualValues(t, 75, resp.Msg.GetExpiresIn())
	assert.Regexp(t, regexp.MustCompile(`^\d\d$`), resp.Msg.GetNumber())
	kept, err := store.NewQRLogins(b.db).Get(ctx, resp.Msg.GetSessionId())
	require.NoError(t, err)
	require.NotNil(t, kept)
	assert.Equal(t, "Tablet", kept.NewDeviceInfo)
	assert.Equal(t, "tablet/1", kept.NewDeviceUserAgent)
	assert.NotContains(t, resp.Msg.GetQrUrl(), resp.Msg.GetPollSecret())

	kept, err = store.NewQRLogins(b.db).Get(ctx, b.asksQR(ctx, t).GetSessionId())
	require.NoError(t, err)
	require.NotNil(t, kept)
	assert.Equal(t, sessionCallsUserAgent, kept.NewDeviceUserAgent, "the agent of the call, where it names none")
}

func TestGetQrLoginSessionCall(t *testing.T) {
	t.Parallel()
	b, ctx := newSessionCalls(t)
	_, alice := b.alice(ctx, t)
	as := sessionCallsAs(ctx, b.signIn(ctx, t, alice.id, alice.own))

	shown := b.statusOf(as, t, b.asksQR(ctx, t).GetSessionId())
	callsAllSet(t, shown)
	callsSame(t, &identitypb.GetQrLoginSessionResponse{
		Status:        identitypb.QrLoginStatus_QR_LOGIN_STATUS_PENDING,
		NewDeviceInfo: "Tablet",
		NewDeviceIp:   sessionCallsNetwork,
		ExpiresAt:     msToTimestamp(b.clock.Load() + 75_000),
	}, shown)

	_, err := b.GetQrLoginSession(as, connect.NewRequest(&identitypb.GetQrLoginSessionRequest{SessionId: identity.NewID()}))
	assert.Equal(t, connect.CodeNotFound, sessionCallsRefused(t, err, refusal.QRLoginUnknown).Code)
}

func TestApproveQrLoginCall(t *testing.T) {
	t.Parallel()
	b, ctx := newSessionCalls(t)
	_, alice := b.alice(ctx, t)
	as := sessionCallsAs(ctx, b.signIn(ctx, t, alice.id, alice.own))

	asked := b.asksQR(ctx, t)
	resp, err := b.ApproveQrLogin(as, connect.NewRequest(&identitypb.ApproveQrLoginRequest{
		SessionId: asked.GetSessionId(), Approve: true, Number: asked.GetNumber(),
	}))
	require.NoError(t, err)
	assert.Equal(t, identitypb.QrLoginStatus_QR_LOGIN_STATUS_APPROVED, resp.Msg.GetStatus())

	asked = b.asksQR(ctx, t)
	resp, err = b.ApproveQrLogin(as, connect.NewRequest(&identitypb.ApproveQrLoginRequest{SessionId: asked.GetSessionId()}))
	require.NoError(t, err, "nobody types a number to turn a device away")
	assert.Equal(t, identitypb.QrLoginStatus_QR_LOGIN_STATUS_REJECTED, resp.Msg.GetStatus())

	asked = b.asksQR(ctx, t)
	wrong := "42"
	if asked.GetNumber() == wrong {
		wrong = "43"
	}
	_, err = b.ApproveQrLogin(as, connect.NewRequest(&identitypb.ApproveQrLoginRequest{
		SessionId: asked.GetSessionId(), Approve: true, Number: wrong,
	}))
	assert.Equal(t, connect.CodeInvalidArgument, sessionCallsRefused(t, err, refusal.QRLoginNumberWrong).Code)
	assert.Equal(t, identitypb.QrLoginStatus_QR_LOGIN_STATUS_REJECTED, b.statusOf(as, t, asked.GetSessionId()).GetStatus())
}

func TestPollQrLoginCall(t *testing.T) {
	t.Parallel()
	b, ctx := newSessionCalls(t)
	_, alice := b.alice(ctx, t)
	as := sessionCallsAs(ctx, b.signIn(ctx, t, alice.id, alice.own))
	asked := b.asksQR(ctx, t)
	poll := func(secret string) *identitypb.PollQrLoginResponse {
		resp, err := b.PollQrLogin(ctx, connect.NewRequest(&identitypb.PollQrLoginRequest{SessionId: asked.GetSessionId(), PollSecret: secret}))
		require.NoError(t, err)
		assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
		return resp.Msg
	}

	callsSame(t, &identitypb.PollQrLoginResponse{Status: identitypb.QrLoginStatus_QR_LOGIN_STATUS_PENDING}, poll(asked.GetPollSecret()))
	_, err := b.ApproveQrLogin(as, connect.NewRequest(&identitypb.ApproveQrLoginRequest{
		SessionId: asked.GetSessionId(), Approve: true, Number: asked.GetNumber(),
	}))
	require.NoError(t, err)
	callsSame(t, &identitypb.PollQrLoginResponse{Status: identitypb.QrLoginStatus_QR_LOGIN_STATUS_EXPIRED}, poll("another secret"))

	in := poll(asked.GetPollSecret())
	callsAllSet(t, in)
	assert.Equal(t, identitypb.QrLoginStatus_QR_LOGIN_STATUS_APPROVED, in.GetStatus())
	assert.Equal(t, alice.id, in.GetUser().GetId())
	assert.Equal(t, alice.id, b.claims(t, in.GetAccessToken()).Sub)
	assert.EqualValues(t, 900, in.GetExpiresIn())
	assert.Equal(t, identitypb.SessionOpens_SESSION_OPENS_ACCOUNT, in.GetOpens())
	assert.Equal(t, 2, b.live(ctx, t, alice.id))
	b.renews(ctx, t, in.GetRefreshToken(), "")
}

func TestUnstored(t *testing.T) {
	t.Parallel()
	answer := &identitypb.LogoutResponse{}
	resp := unstored(answer)
	assert.Same(t, answer, resp.Msg)
	assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
}
