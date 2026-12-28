package app

import (
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

func TestMakeNonHuman(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		h, _ := areasMade(t)
		areasMakes(t, h, &areas{}, "nonHuman", makeNonHuman)
	})

	t.Run("where they are turned off none is made", func(t *testing.T) {
		t.Parallel()
		_, a := areasMade(t, func(deps *Deps) { deps.Config.NonHumanIdentitiesEnabled = false })
		ctx := service.WithProjectScope(servedIn(t, "acme"), &service.ProjectScope{ProjectID: "acme"})
		_, err := a.nonHuman.Create(ctx, nonhuman.SurfaceOwn, nonhuman.NewIdentity{Name: "Reports", RequestID: "once"})
		peopleRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanOff)
	})

	t.Run("the limit is counted for each", func(t *testing.T) {
		t.Parallel()
		const issuer = "https://id.example.com"
		w := newAreasWorld(t, map[string]string{"acme": `{}`}, func(deps *Deps) {
			deps.Config.NonHumanIdentitiesEnabled, deps.Config.JWTIssuer = true, issuer
			deps.Config.RateLimitWindowSeconds, deps.Config.RateLimitNonHumanIdentityPerIdentity = 60, 1
		})
		w.person(t, "acme", "alice", "alice@acme.example")
		ctx := identity.WithCaller(w.in(t, "acme"), identity.Caller{Network: "192.0.2.1", UserAgent: "reports/2.1"})

		keys := map[string]*jwttest.AssertionKey{}
		for _, id := range []string{"reports", "backups"} {
			key, now := jwttest.NewEdDSAAssertionKey(t, "key-of-"+id), w.clock.Load()
			require.NoError(t, store.NewNonHumanAccounts(w.db).Insert(ctx, "acme", store.NonHumanAccount{
				ID: id, Kind: identity.UserKindNonHuman, Name: id, Role: identity.RoleMember, Status: identity.StatusActive,
				OwnerUserID: "alice", CreatedAtMs: now, UpdatedAtMs: now,
			}))
			added, err := store.NewNonHumanKeys(w.db).Insert(ctx, identity.NonHumanKey{
				ProjectID: "acme", ID: key.ID, IdentityID: id, Name: "runtime", Algorithm: "eddsa", PublicKey: key.PublicKeyDER,
				CreatedBy: "alice", FirstAddedBy: "alice", FirstAddedAtMs: now, CreatedAtMs: now,
				ExpiresAtMs: now + 24*time.Hour.Milliseconds(),
			})
			require.NoError(t, err)
			require.True(t, added)
			keys[id] = key
		}
		signsIn := func(id string) error {
			jti, err := jwt.NewNonHumanIdentityJTI()
			require.NoError(t, err)
			now := w.clock.Load() / 1000
			assertion, err := jwt.SignNonHumanIdentityAssertion(&jwt.NonHumanIdentityAssertion{
				Type: jwt.NonHumanIdentityAssertionType, KeyID: keys[id].ID, Issuer: id, Subject: id,
				Audience: jwt.NonHumanIdentityAudience(issuer, "acme"), IssuedAt: now, ExpiresAt: now + 60, JWTID: jti,
			}, keys[id].Private)
			require.NoError(t, err)
			token, err := w.nonHuman.SignIn(ctx, assertion)
			if err == nil {
				assert.NotEmpty(t, token.AccessToken)
			}
			return err
		}

		require.NoError(t, signsIn("reports"))
		peopleRefused(t, signsIn("reports"), connect.CodeResourceExhausted, refusal.RateLimited)
		require.NoError(t, signsIn("backups"), "another one has its own")
		w.clock.Add(time.Minute.Milliseconds())
		require.NoError(t, signsIn("reports"), "a minute later")
	})

	t.Run("no child in a guardian's care is made the owner of one", func(t *testing.T) {
		t.Parallel()
		w := newAreasWorld(t, map[string]string{"acme": `{}`}, func(deps *Deps) { deps.Config.NonHumanIdentitiesEnabled = true })
		w.person(t, "acme", "alice", "alice@acme.example")
		w.person(t, "acme", "chris", "chris@acme.example")
		ctx := identity.WithCaller(w.in(t, "acme"), identity.Caller{ProjectID: "acme", Credential: "server", Network: "192.0.2.1"})
		makes := func() error {
			_, err := w.nonHuman.Create(ctx, nonhuman.SurfaceOperator, nonhuman.NewIdentity{Name: "Reports", OwnerUserID: "chris"})
			return err
		}
		require.NoError(t, makes())

		_, err := store.NewGuardians(w.db).Add(ctx, "alice", "chris", 1)
		require.NoError(t, err)
		peopleRefused(t, makes(), connect.CodeInvalidArgument, refusal.NonHumanOwnerUnfit)
	})

	t.Run("a company is told that one it had is gone, and not by whom", func(t *testing.T) {
		t.Parallel()
		w := newAreasWorld(t, map[string]string{"acme": `{}`}, func(deps *Deps) { deps.Config.NonHumanIdentitiesEnabled = true })
		w.person(t, "acme", "alice", "alice@acme.example")
		w.company(t, "acme", "beta")
		ctx := identity.WithCaller(w.in(t, "acme"), identity.Caller{
			UserID: "alice", ProjectID: "acme", Network: "192.0.2.1", Claims: identity.Claims{Kind: identity.ClaimPerson, Role: identity.RoleMember},
		})
		accounts := store.NewNonHumanAccounts(w.db)
		require.NoError(t, accounts.Insert(ctx, "acme", store.NonHumanAccount{
			ID: "reports", Kind: identity.UserKindNonHuman, Name: "Reports", Role: identity.RoleMember, Status: identity.StatusActive,
			OwnerUserID: "alice", CreatedAtMs: 1, UpdatedAtMs: 1,
		}))
		_, err := w.db.Exec(ctx, `
			INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, status, created_at_ms, updated_at_ms)
			VALUES ('the place', 'acme', 'beta', 'reports', 'added', 'admin', 'active', 1, 1)`)
		require.NoError(t, err)

		require.NoError(t, w.nonHuman.Delete(ctx, nonhuman.SurfaceOwn, "reports"))

		gone, err := accounts.Get(ctx, "acme", "reports")
		require.NoError(t, err)
		assert.Nil(t, gone)
		lines, err := store.NewAuditEvents(w.db).Page(ctx, store.ProjectAuditFilter{TargetID: "reports", Type: "member_changed", Limit: 10})
		require.NoError(t, err)
		require.Len(t, lines, 1)
		assert.Equal(t, "beta", lines[0].TenantID)
		assert.NotEqual(t, "alice", lines[0].Actor)
		assert.JSONEq(t, `{
			"change": "account_closed", "role": "admin", "status": "active",
			"changes": [{"field": "duties", "was": []}, {"field": "role", "was": "admin"}]
		}`, string(lines[0].Details))
		var removals int
		require.NoError(t, w.db.QueryRow(ctx, `SELECT count(*) FROM tenant_member_removals WHERE project_id = 'acme' AND user_id = 'reports'`).Scan(&removals))
		assert.Zero(t, removals, "no company removed it")
	})
}
