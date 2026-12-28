package apps

import (
	"context"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// crossTables are the tables whose rows say who has which app and who is inside it.
var crossTables = []string{
	"oidc_clients", "apps", "app_access", "app_sessions", "app_renewals", "oidc_authorizations",
	"groups", "group_memberships", "tenant_memberships", "audit_events",
}

// crossNobodys is the random part of a code or a token that nobody was ever given.
var crossNobodys = strings.Repeat("A", renewalSecretLen)

// crossRows reads every row that a project has in those tables.
func crossRows(t *testing.T, b *ownersBench) map[string]string {
	t.Helper()
	rows := make(map[string]string, len(crossTables))
	for _, table := range crossTables {
		var all string
		require.NoError(t, b.db.QueryRow(b.ctx, `
			SELECT COALESCE(string_agg(to_jsonb(r)::text, ' ' ORDER BY to_jsonb(r)::text), '')
			FROM `+table+` AS r WHERE r.project_id = $1`, b.project()).Scan(&all), table)
		rows[table] = all
	}
	return rows
}

// crossSame says that a call about what is somebody else's is refused in the words for what nobody has.
func crossSame(t *testing.T, name string, code connect.Code, reason refusal.Reason, nobodys, theirs error) {
	t.Helper()
	want := ownersRefused(t, nobodys, code, reason)
	assert.Equal(t, want, ownersRefused(t, theirs, code, reason), name)
}

// Whatever belongs to one company, to the project itself or to another project is not there for anybody else.
func TestNothingCrossesFromOneOwnerToAnother(t *testing.T) {
	t.Parallel()

	t.Run("a company's sign-in opens the company's app and none of the project's", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		project := identity.ProjectOf(ctx)
		project.Ways.Allowed = append(slices.Clone(project.Ways.Allowed), identity.WayCompany)
		ctx = identity.WithProject(ctx, project)
		b.exec(ctx, t, `
			INSERT INTO sign_in_connections (id, project_id, tenant_id, name, protocol, settings, state, version, created_by, created_at_ms)
			VALUES ($1, $2, $3, 'Acme', 'oidc', '{}', 'on', 1, 'an owner', $4)`, "of-"+b.acme, project.ID, b.acme, insideAt-1)
		sid := b.session(ctx, t, b.alice)
		b.proves(ctx, t, sid, identity.SessionProof{
			Way: identity.WayCompany, Source: "of-" + b.acme, IdentifierID: b.place.address, TwoSteps: true,
		})
		byAcme := b.calls(ctx, b.alice, sid)

		assert.NotEmpty(t, b.agrees(byAcme, t, b.asks(ctx, t, b.app(ctx, t, b.acme))))

		app := b.app(ctx, t, "")
		row := b.asks(ctx, t, app)
		shown, err := b.Authorization(byAcme, row.ID)
		require.NoError(t, err)
		assert.False(t, shown.Opening.MayOpen)
		assert.Equal(t, door.MoreProofNeeded, shown.Opening.Door)
		_, err = b.Decide(byAcme, row.ID, row.Revision, true)
		insideRefused(t, err, connect.CodePermissionDenied, refusal.AppNotOpened)
		assert.Equal(t, row, b.stands(ctx, t, row.ID))
		assert.Zero(t, b.live(ctx, t, app))
	})

	t.Run("a stranger is told nothing of a company's app", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app, fay := b.app(ctx, t, b.acme), b.fay(ctx, t)
		row := b.asks(ctx, t, app)
		shown, err := b.Authorization(fay, row.ID)
		require.NoError(t, err)
		assert.Equal(t, Shown{
			RequestID: row.ID, Revision: row.Revision, ClientID: app.Client.ID, ExpiresAtMs: row.ExpiresAtMs,
			Opening: identity.Opening{Door: door.NotAMember},
		}, shown, "no name, no company and no scope")
		_, err = b.Decide(fay, row.ID, row.Revision, true)
		refused := insideRefused(t, err, connect.CodePermissionDenied, refusal.AppNotOpened)
		assert.NotContains(t, refused.Say, "Acme")
		assert.NotContains(t, refused.Say, app.Client.Name)
		assert.Equal(t, store.RequestPending, b.stands(ctx, t, row.ID).Status)
		assert.Zero(t, b.live(ctx, t, app))
	})

	// Two projects, and in the first two companies with a group of one name each, and an app of each owner.
	b, there := newTokensBench(t), newTokensBench(t)
	acme, beta := b.company(t, "acme"), b.company(t, "beta")
	alice, bob := b.person(t, "alice@example.com"), b.person(t, "bob@example.com")
	b.joins(t, alice, acme, identity.RoleAdmin, "alice@acme.example")
	b.joins(t, bob, beta, identity.RoleAdmin, "bob@beta.example")
	ofAcme, _ := b.ofCompany(t, acme, ownersUntold, ownersForGroup(b.group(t, acme, "crew", alice)))
	ofBeta, betasSecret := b.ofCompany(t, beta, ownersUntold)
	own, _ := b.own(t, ownersUntold)
	elsewhere, _ := there.own(t, ownersUntold)
	betasCrew, staff := b.group(t, beta, "crew", bob), b.group(t, "", "crew", alice)
	theirsElsewhere := there.group(t, there.company(t, "acme"), "crew", there.person(t, "alice@example.com"))

	inAcme, inOwn := b.inside(t, ofAcme, alice), b.inside(t, own, alice)
	access, renewal := b.renewsBy(t, ofAcme, inAcme)
	// An app session comes from one request, so the code is of another sign-in of Alice.
	code := b.codeFor(t, ofAcme, b.again(t, alice, "alice@acme.example", "tablet"))
	strangers := map[string]struct {
		at  *ownersBench
		app Registered
	}{"another company's app": {b, ofBeta}, "the project's app": {b, own}, "an app of another project": {there, elsewhere}}

	told, err := b.Check(b.ctx, own.Client.ID, inOwn.ID, insideNetwork)
	require.NoError(t, err)
	require.True(t, told.Open, "an app is told of its own")
	called, err := b.Calling(b.ctx, ofBeta.Client.ID, betasSecret)
	require.NoError(t, err)
	require.Equal(t, ofBeta.Client.ID, called.Client.ID, "Beta's app has its own right secret")
	before, beforeThere := crossRows(t, b), crossRows(t, there)

	t.Run("an app asks about somebody inside another", func(t *testing.T) {
		for name, asks := range strangers {
			for whose, session := range map[string]identity.AppSession{"Acme's": inAcme, "nobody's": {ID: identity.NewID()}} {
				standing, err := asks.at.Check(asks.at.ctx, asks.app.Client.ID, session.ID, insideNetwork)
				require.NoError(t, err)
				assert.Equal(t, Standing{}, standing, "%s asks about %s", name, whose)
			}
		}
	})

	t.Run("a line names a group or a person of another", func(t *testing.T) {
		lines := func(line identity.AppAccess) error {
			_, _, err := b.SetTenantApp(b.as(alice, "SetTenantApp"), ownersNext(ofAcme, ofAcme.Client.Revision, ownersFor(line)))
			return err
		}
		group := func(id string) identity.AppAccess {
			return identity.AppAccess{WhoKind: WhoGroup, Who: id, AppRole: "Editor"}
		}
		person := func(id string) identity.AppAccess {
			return identity.AppAccess{WhoKind: WhoHuman, Who: id, AppRole: "Editor"}
		}
		nobodys := lines(group(identity.NewID()))
		for name, line := range map[string]identity.AppAccess{
			"another company's group": group(betasCrew), "the project's group": group(staff),
			"a group of another project": group(theirsElsewhere), "somebody at another company": person(bob.id),
			"nobody": person(identity.NewID()),
		} {
			crossSame(t, name, connect.CodeInvalidArgument, refusal.AppLineInvalid, nobodys, lines(line))
		}
	})

	t.Run("an app is changed by the admin of another company", func(t *testing.T) {
		changes := func(ctx context.Context, tenantID, clientID string) error {
			_, _, err := b.SetTenantApp(ctx, TenantApp{
				TenantID: tenantID, ClientID: clientID, WasRevision: 1, Registration: ownersWiki(ownersNamed("Taken")),
			})
			return err
		}
		asBob := b.as(bob, "SetTenantApp")
		nobodys := changes(asBob, beta, clientPrefix+"aaaaaaaaaaaaaaaaaaaaaaaaaa")
		for name, app := range map[string]Registered{"Acme's": ofAcme, "the project's": own, "another project's": elsewhere} {
			crossSame(t, name, connect.CodeNotFound, refusal.AppUnknown, nobodys, changes(asBob, beta, app.Client.ID))
		}
	})

	t.Run("an app sends what another was given", func(t *testing.T) {
		back := code.request.RedirectURI
		for name, sent := range strangers {
			_, nobodys := sent.at.Redeem(sent.at.ctx, &sent.app, codePrefix+crossNobodys, back, tokensVerifier)
			_, theirs := sent.at.Redeem(sent.at.ctx, &sent.app, code.code, back, tokensVerifier)
			crossSame(t, "a code, by "+name, connect.CodeUnauthenticated, refusal.AppSessionEnded, nobodys, theirs)

			_, nobodys = sent.at.RenewTokens(sent.at.ctx, &sent.app, newRenewal(identity.NewID()), "")
			_, theirs = sent.at.RenewTokens(sent.at.ctx, &sent.app, renewal, "")
			crossSame(t, "a renewal token, by "+name, connect.CodeUnauthenticated, refusal.AppSessionEnded, nobodys, theirs)
		}
		_, nobodys := there.UserInfo(there.ctx, accessPrefix+crossNobodys)
		_, theirs := there.UserInfo(there.ctx, access)
		crossSame(t, "an access token, in another project", connect.CodeUnauthenticated, refusal.AppSessionEnded, nobodys, theirs)
	})

	assert.Equal(t, before, crossRows(t, b), "every row is as it was")
	assert.Equal(t, beforeThere, crossRows(t, there), "in the other project too")

	b.stillInside(t, inAcme, code.session)
	assert.Equal(t, alice.id, b.profile(t, access)["sub"], "what was sent by the wrong ones is good for the right one")
	b.redeems(t, code)
	_, err = b.RenewTokens(b.ctx, &ofAcme, renewal, "")
	require.NoError(t, err)
}
