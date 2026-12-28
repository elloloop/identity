package session

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
)

// openingRun is what the part that checks the key of a non-human identity keeps beside its session.
func openingRun(ctx context.Context, sid, identityID string, change ...func(n *store.NonHumanSession)) store.NonHumanSession {
	n := store.NonHumanSession{
		ProjectID: identity.ProjectOf(ctx).ID, SID: sid, IdentityID: identityID, KeyID: "key",
		IPAddress: "192.0.2.7", UserAgent: "reports/1.0", CreatedAtMs: openingStart, RenewedAtMs: openingStart,
	}
	for _, with := range change {
		with(&n)
	}
	return n
}

// runs begins the session of a non-human identity with the row that is kept beside it, and returns its sid.
func (b *openingBench) runs(ctx context.Context, t *testing.T, identityID string, change ...func(n *store.NonHumanSession)) string {
	t.Helper()
	var sid string
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		if sid, err = b.Begin(ctx, identityID, openingStart); err != nil {
			return err
		}
		return b.d.NonHumans.Insert(ctx, openingRun(ctx, sid, identityID, change...))
	}))
	return sid
}

// openingProgram returns the context of a call that a non-human identity makes on its session.
func openingProgram(ctx context.Context, identityID, sid string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: identityID, SID: sid, Network: "192.0.2.7", UserAgent: "reports/1.0",
		Claims: identity.Claims{Kind: identity.ClaimNonHuman, Opens: identity.OpensAccount},
	})
}

func TestBegin(t *testing.T) {
	t.Parallel()

	t.Run("the row", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		reports := b.program(ctx, t, b.alice(ctx, t).id)
		var sid string
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) (err error) {
			sid, err = b.Begin(ctx, reports, openingStart-5)
			return err
		}))

		row, err := b.d.Sessions.Get(ctx, sid)
		require.NoError(t, err)
		require.NotNil(t, row)
		assert.NotEmpty(t, row.ID)
		assert.Equal(t, store.SessionRow{
			ID: row.ID, ProjectID: identity.ProjectOf(ctx).ID, SID: sid, UserID: reports, CreatedAtMs: openingStart - 5,
		}, *row, "it began when its caller says")
		assert.Equal(t, openingKept{Sessions: 1}, b.kept(ctx, t, reports),
			"it has no proofs and no refresh token, and its caller writes the line")
	})

	t.Run("it is in the identity's list, and ends like any other", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		reports := b.program(ctx, t, b.alice(ctx, t).id)
		sid := b.runs(ctx, t, reports)
		ctx = openingProgram(ctx, reports, sid)

		listed, err := b.List(ctx)
		require.NoError(t, err)
		require.Len(t, listed, 1)
		assert.Equal(t, sid, listed[0].SID)
		assert.True(t, listed[0].Current)

		require.NoError(t, b.Session(ctx, sid, identity.End{Why: "signed_out", By: reports}))
		row, err := b.d.Sessions.Get(ctx, sid)
		require.NoError(t, err)
		require.NotNil(t, row)
		assert.Equal(t, openingStart, row.RevokedAtMs)
		assert.Equal(t, "signed_out", row.EndedWhy)
		listed, err = b.List(ctx)
		require.NoError(t, err)
		assert.Empty(t, listed)
	})

	t.Run("its caller's transaction fails", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		reports := b.program(ctx, t, b.alice(ctx, t).id)
		err := b.db.InTx(ctx, func(ctx context.Context) error {
			_, err := b.Begin(ctx, reports, openingStart)
			require.NoError(t, err)
			return errOpening
		})
		require.ErrorIs(t, err, errOpening)
		assert.Equal(t, openingKept{}, b.kept(ctx, t, reports))
	})

	t.Run("outside a transaction is a fault", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		reports := b.program(ctx, t, b.alice(ctx, t).id)
		sid, err := b.Begin(ctx, reports, openingStart)
		openingFault(t, err)
		assert.Empty(t, sid)
		assert.Equal(t, openingKept{}, b.kept(ctx, t, reports))
	})
}

func TestSignForAnIdentity(t *testing.T) {
	t.Parallel()

	t.Run("reads back with every claim", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		reports := b.program(ctx, t, b.alice(ctx, t).id)
		token, err := b.Sign(ctx, reports, "session", identity.Claims{
			Kind: identity.ClaimNonHuman, Role: identity.RoleAdmin, Tenant: "acme", TenantRole: identity.RoleAdmin,
			TenantDuties: []string{"people"}, AuthTime: openingStart / 1000,
			// None of these is its caller's to say.
			Email: "alice@home.example", EmailVerified: true, BreakGlass: true, Opens: "nothing",
			AMR: []string{"email"}, Purpose: "pick_tenant",
		}, 900)
		require.NoError(t, err)
		assert.Equal(t, jwt.Claims{
			Sub: reports, Name: "Reports", Role: "admin", Kind: "non_human", Opens: "account", AuthTime: openingStart / 1000,
			Tenant: "acme", TenantRole: "admin", TenantDuties: []string{"people"}, Project: identity.ProjectOf(ctx).ID,
			SID: "session", Issuer: "https://auth.example.com", Audience: []string{"app"},
		}, b.says(t, token, 900))
	})

	in := identity.Claims{Kind: identity.ClaimNonHuman, AuthTime: openingStart / 1000}
	for name, c := range map[string]struct {
		breaks func(b *openingBench)
		gone   bool
		claims identity.Claims
		want   error
	}{
		"for a person is a fault": {claims: identity.Claims{Kind: identity.ClaimPerson, AuthTime: openingStart / 1000}},
		"for no kind is a fault":  {claims: identity.Claims{AuthTime: openingStart / 1000}},
		"an account that is gone": {gone: true, claims: in, want: errGone},
		"in a company without a role there": {
			claims: identity.Claims{Kind: identity.ClaimNonHuman, Tenant: "acme"}, want: errNoRole,
		},
		"the key cannot be reached": {breaks: func(b *openingBench) { b.key.fault = errOpening }, claims: in, want: errOpening},
		"nobody can say how sessions are kept": {
			breaks: func(b *openingBench) {
				b.d.Settings = func(context.Context) (Settings, error) { return Settings{}, errOpening }
			}, claims: in, want: errOpening,
		},
		"the account cannot be read": {
			breaks: func(b *openingBench) { b.d.People = openingHolders{err: errOpening} }, claims: in, want: errOpening,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			reports := identity.NewID()
			if !c.gone {
				reports = b.program(ctx, t, b.alice(ctx, t).id)
			}
			if c.breaks != nil {
				c.breaks(b)
			}
			token, err := b.Sign(ctx, reports, "session", c.claims, 900)
			openingFault(t, err)
			if c.want != nil {
				require.ErrorIs(t, err, c.want)
			}
			assert.Empty(t, token)
		})
	}
}

func TestIdentityClaims(t *testing.T) {
	t.Parallel()
	says := func(change func(c *jwt.Claims)) jwt.Claims {
		c := jwt.Claims{
			Sub: "reports", Name: "Reports", AvatarURL: "https://example.com/reports.png", Kind: "non_human", Opens: "account",
			Tenant: "default", AuthTime: openingStart / 1000, Project: "project", SID: "session",
			Issuer: "https://auth.example.com", Audience: []string{"app"},
		}
		change(&c)
		return c
	}
	for name, c := range map[string]struct {
		madeBy string
		claims identity.Claims
		want   jwt.Claims
		names  []string
	}{
		"in no company": {
			want:  says(func(*jwt.Claims) {}),
			names: openingNamed("opens", "auth_time"),
		},
		"in no company, with words of one": {
			claims: identity.Claims{TenantRole: identity.RoleAdmin, TenantDuties: []string{"people"}},
			want:   says(func(*jwt.Claims) {}),
			names:  openingNamed("opens", "auth_time"),
		},
		"a member of one": {
			claims: identity.Claims{Tenant: "acme", TenantRole: identity.RoleMember, TenantDuties: []string{"people"}},
			want:   says(func(c *jwt.Claims) { c.Tenant, c.TenantRole = "acme", "member" }),
			names:  openingNamed("opens", "auth_time", "tenant_role"),
		},
		"an admin with some duties": {
			claims: identity.Claims{Tenant: "acme", TenantRole: identity.RoleAdmin, TenantDuties: []string{"people", "security"}},
			want: says(func(c *jwt.Claims) {
				c.Tenant, c.TenantRole, c.TenantDuties = "acme", "admin", []string{"people", "security"}
			}),
			names: openingNamed("opens", "auth_time", "tenant_role", "tenant_duties"),
		},
		"an admin with every duty": {
			claims: identity.Claims{
				Tenant: "acme", TenantRole: identity.RoleAdmin, TenantDuties: []string{"people", "domains", "security", "non_human"},
			},
			want:  says(func(c *jwt.Claims) { c.Tenant, c.TenantRole = "acme", "admin" }),
			names: openingNamed("opens", "auth_time", "tenant_role"),
		},
		"managed by a company": {
			madeBy: "acme",
			claims: identity.Claims{Tenant: "acme", TenantRole: identity.RoleMember},
			want:   says(func(c *jwt.Claims) { c.Managed, c.Tenant, c.TenantRole = true, "acme", "member" }),
			names:  openingNamed("opens", "auth_time", "tenant_role", "managed"),
		},
		"an admin of the project": {
			claims: identity.Claims{Role: identity.RoleAdmin},
			want:   says(func(c *jwt.Claims) { c.Role = "admin" }),
			names:  openingNamed("opens", "auth_time"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// Neither its owner nor an address it might have is ever said.
			u := &identity.User{
				ID: "reports", Name: "Reports", Email: "reports@acme.example", EmailVerified: true,
				AvatarURL: "https://example.com/reports.png", OwnerUserID: "alice", ManagedByTenantID: c.madeBy,
			}
			c.claims.Kind, c.claims.AuthTime = identity.ClaimNonHuman, openingStart/1000
			got, err := identityClaims(u, "session", c.claims, openingSettings(), "project")
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
			assert.Equal(t, c.names, slices.Sorted(maps.Keys(got.ClaimsMap(time.UnixMilli(openingStart), time.Minute))))
		})
	}

	t.Run("a company without a role there", func(t *testing.T) {
		t.Parallel()
		got, err := identityClaims(&identity.User{ID: "reports"}, "session",
			identity.Claims{Kind: identity.ClaimNonHuman, Tenant: "acme"}, openingSettings(), "project")
		require.ErrorIs(t, err, errNoRole)
		assert.Zero(t, got)
	})
}

func TestLimits(t *testing.T) {
	t.Parallel()
	const usual = 30 * openingDay
	for name, c := range map[string]struct {
		nowhere bool
		// asks is the company's own rule, and otherwise what the project asks where a company has none. Empty is none.
		asks, otherwise string
		idle, longest   int64
	}{
		"in no company":                    {nowhere: true, idle: usual},
		"in none, where companies ask":     {nowhere: true, otherwise: `{"members":{"idle_seconds":900,"again_after_seconds":3600}}`, idle: usual},
		"a company with no rule":           {idle: usual},
		"a company with both":              {asks: `{"idle_seconds":900,"again_after_seconds":3600}`, idle: 900 * openingSecond, longest: openingHour},
		"a company with an idle time":      {asks: `{"idle_seconds":900}`, idle: 900 * openingSecond},
		"a company that asks again":        {asks: `{"again_after_seconds":3600}`, idle: usual, longest: openingHour},
		"a company that asks neither":      {asks: `{"two_steps":true}`, idle: usual},
		"the project's, with an idle time": {otherwise: `{"members":{"idle_seconds":600}}`, idle: 600 * openingSecond},
		"a rule of its own goes before the project's": {
			asks: `{"again_after_seconds":3600}`, otherwise: `{"members":{"idle_seconds":600}}`, idle: usual, longest: openingHour,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			ctx = openingOtherwise(ctx, c.otherwise)
			tenantID := ""
			if !c.nowhere {
				tenantID = b.company(ctx, t, "Acme", "acme.example")
			}
			if c.asks != "" {
				b.asks(ctx, t, tenantID, c.asks)
			}
			idle, longest, err := b.Limits(ctx, tenantID)
			require.NoError(t, err)
			assert.Equal(t, c.idle, idle)
			assert.Equal(t, c.longest, longest)
		})
	}

	for name, c := range map[string]struct {
		asks, otherwise string
		breaks          func(b *openingBench)
	}{
		"a rule that does not read":               {asks: `{"address":"nowhere"}`},
		"a rule with a time below zero":           {asks: `{"idle_seconds":-1}`},
		"the project's, which does not read":      {otherwise: `{"members":"everybody"}`},
		"the project's, with a word nobody knows": {otherwise: `{"members":{"address":"nowhere"}}`},
		"nobody can say how sessions are kept": {breaks: func(b *openingBench) {
			b.d.Settings = func(context.Context) (Settings, error) { return Settings{}, errOpening }
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			ctx = openingOtherwise(ctx, c.otherwise)
			acme := b.company(ctx, t, "Acme", "acme.example")
			if c.asks != "" {
				b.asks(ctx, t, acme, c.asks)
			}
			if c.breaks != nil {
				c.breaks(b)
			}
			idle, longest, err := b.Limits(ctx, acme)
			openingFault(t, err)
			assert.Zero(t, idle)
			assert.Zero(t, longest)
		})
	}

	t.Run("the store fails", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		acme := b.company(ctx, t, "Acme", "acme.example")
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		idle, longest, err := b.Limits(ctx, acme)
		require.ErrorIs(t, err, context.Canceled)
		openingFault(t, err)
		assert.Zero(t, idle, "a company that could not be read is not one without a rule")
		assert.Zero(t, longest)
	})
}

// openingOtherwise returns the context of a project that asks this of the companies without a rule of their own.
func openingOtherwise(ctx context.Context, rule string) context.Context {
	project := identity.ProjectOf(ctx)
	if rule != "" {
		project.Ways.DefaultRule = json.RawMessage(rule)
	}
	return identity.WithProject(ctx, project)
}

func TestIdentityLine(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		expires, idle, want int64
	}{
		"idle too long comes first": {openingStart + openingDay, openingHour, openingStart + openingHour},
		"its end comes first":       {openingStart + openingHour, openingDay, openingStart + openingHour},
		"only an end":               {openingStart + openingHour, 0, openingStart + openingHour},
		"only an idle time":         {0, openingHour, openingStart + openingHour},
		"neither":                   {0, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := identityLine(store.NonHumanSession{
				ProjectID: "project", SID: "session", IdentityID: "reports", KeyID: "key", TenantID: "acme",
				IPAddress: "192.0.2.7", UserAgent: "reports/1.0",
				CreatedAtMs: openingStart - openingHour, RenewedAtMs: openingStart, ExpiresAtMs: c.expires, IdleTimeoutMs: c.idle,
			})
			assert.Equal(t, store.LiveSession{
				ID: "session", SID: "session", DeviceName: deviceName("reports/1.0"), IPAddress: "192.0.2.7", UserAgent: "reports/1.0",
				StartedAtMs: openingStart - openingHour, LastUsedAtMs: openingStart, ExpiresAtMs: c.want,
			}, got)
		})
	}

	t.Run("one that says nothing of its program", func(t *testing.T) {
		t.Parallel()
		got := identityLine(store.NonHumanSession{SID: "session"})
		assert.Equal(t, store.LiveSession{ID: "session", SID: "session", DeviceName: deviceName("")}, got)
	})
}
