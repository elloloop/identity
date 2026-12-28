package apps

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestAPlaceEndsAndItsAppSessionsWithIt(t *testing.T) {
	t.Parallel()
	b, ctx := newInsideBench(t)
	acme, beta := b.company(ctx, t, "Acme", "acme.example"), b.company(ctx, t, "Beta", "beta.example")
	alice := b.person(ctx, t, "alice")
	atAcme := b.joins(ctx, t, alice, acme, identity.RoleMember, "alice@acme.example")
	atBeta := b.joins(ctx, t, alice, beta, identity.RoleMember, "alice@beta.example")
	phone := b.session(ctx, t, alice, atBeta.address, atAcme.address)
	laptop := b.session(ctx, t, alice, atBeta.address, alice.home)

	told := b.opens(ctx, t, b.app(ctx, t, beta), alice, phone)
	untold := b.opens(ctx, t, b.app(ctx, t, beta, insideUntold), alice, laptop)
	ofAcme := b.opens(ctx, t, b.app(ctx, t, acme), alice, phone)
	ofProject := b.opens(ctx, t, b.app(ctx, t, ""), alice, laptop)
	all := []identity.AppSession{told, untold, ofAcme, ofProject}
	b.later(insideMinute)

	// ends pauses the place at Beta and ends the app sessions there, in one transaction that ends with fault.
	ends := func(fault error) error {
		return b.db.InTx(ctx, func(ctx context.Context) error {
			if err := b.pauses(ctx, atBeta); err != nil {
				return err
			}
			ended, err := b.End(ctx, identity.Which{TenantID: beta, UserID: alice.id}, EndedPaused)
			if err != nil {
				return err
			}
			assert.Equal(t, 2, ended)
			assert.False(t, b.woken(), "nothing is told before it is true")
			return fault
		})
	}

	require.ErrorIs(t, ends(errInside), errInside)
	for _, session := range all {
		assert.Empty(t, b.endedWhy(ctx, t, session))
	}
	assert.Empty(t, b.lines(ctx, t, "app_closed"))
	assert.False(t, b.woken())

	require.NoError(t, ends(nil))
	for _, session := range []identity.AppSession{told, untold} {
		assert.Equal(t, EndedPaused, b.endedWhy(ctx, t, session))
	}
	for _, session := range []identity.AppSession{ofAcme, ofProject} {
		assert.Empty(t, b.endedWhy(ctx, t, session))
	}
	assert.Equal(t, b.now(), b.kept(ctx, t, told).NextTellAtMs, "its app is to be told now")
	assert.Zero(t, b.kept(ctx, t, untold).NextTellAtMs, "its app says nowhere to be told at")
	assert.True(t, b.woken())

	lines := b.lines(ctx, t, "app_closed")
	require.Len(t, lines, 2)
	closed := make([]string, len(lines))
	for i, line := range lines {
		assert.Equal(t, beta, line.TenantID)
		assert.Equal(t, EndedPaused, insideSays(t, line)["why"])
		closed[i] = insideSays(t, line)["app_session_id"]
	}
	assert.ElementsMatch(t, []string{told.ID, untold.ID}, closed)

	_, err := b.End(ctx, identity.Which{ProjectID: identity.ProjectOf(ctx).ID}, EndedPaused)
	require.Error(t, err)
	for _, session := range []identity.AppSession{ofAcme, ofProject} {
		assert.Empty(t, b.endedWhy(ctx, t, session))
	}
}

func TestWhatChangedAboutAHumanIsAskedAgain(t *testing.T) {
	t.Parallel()
	b, ctx := newInsideBench(t)
	beta := b.company(ctx, t, "Beta", "beta.example")
	alice := b.person(ctx, t, "alice")
	place := b.joins(ctx, t, alice, beta, identity.RoleMember, "alice@beta.example")
	onCall, readers := b.group(ctx, t, beta, "On call", alice), b.group(ctx, t, beta, "Readers", alice)
	dashboards := b.app(ctx, t, beta, insideLasts(7200), insideFor(
		identity.AppAccess{WhoKind: WhoRole, Who: identity.RoleAdmin, AppRole: "Admin"},
		identity.AppAccess{WhoKind: WhoGroup, Who: onCall, AppRole: "Editor"},
		insideAll("Viewer"),
	))
	phone, laptop := b.session(ctx, t, alice, place.address), b.session(ctx, t, alice, place.address)

	// after makes a change, asks again in the same transaction, and wants this many app sessions to end by it.
	after := func(why string, want int, change func(ctx context.Context)) {
		t.Helper()
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			change(ctx)
			ended, err := b.Recheck(ctx, "", alice.id, why)
			assert.Equal(t, want, ended)
			return err
		}))
	}

	asEditor := b.opens(ctx, t, dashboards, alice, phone)
	require.Equal(t, "Editor", asEditor.AppRole)
	after(EndedAccessChanged, 1, func(ctx context.Context) { b.leaves(ctx, t, alice, onCall) })
	assert.Equal(t, EndedAccessChanged, b.endedWhy(ctx, t, asEditor))

	asViewer := b.opens(ctx, t, dashboards, alice, phone)
	require.Equal(t, "Viewer", asViewer.AppRole)
	after(EndedAccessChanged, 0, func(ctx context.Context) { b.leaves(ctx, t, alice, readers) })
	assert.Empty(t, b.endedWhy(ctx, t, asViewer))
	after(EndedAccessChanged, 1, func(ctx context.Context) { b.becomes(ctx, t, place, identity.RoleAdmin) })
	assert.Equal(t, EndedAccessChanged, b.endedWhy(ctx, t, asViewer))

	b.proves(ctx, t, phone, identity.SessionProof{Way: identity.WayPasskey, CredentialID: b.passkey(ctx, t, alice.id), TwoSteps: true})
	withTwo, withOne := b.opens(ctx, t, dashboards, alice, phone), b.opens(ctx, t, dashboards, alice, laptop)
	require.Equal(t, "Admin", withTwo.AppRole)
	after(EndedRuleChanged, 1, func(ctx context.Context) { b.rule(ctx, t, beta, `{"two_steps":true}`) })
	assert.Empty(t, b.endedWhy(ctx, t, withTwo))
	assert.Equal(t, EndedRuleChanged, b.endedWhy(ctx, t, withOne))

	payroll := b.app(ctx, t, beta, insideLasts(7200), func(app *Registered) { app.App.FreshSeconds = 300 })
	fresh := b.opens(ctx, t, payroll, alice, phone)
	b.later(insideHour)
	after(EndedAccessChanged, 0, func(context.Context) {})
	assert.Empty(t, b.endedWhy(ctx, t, fresh))
	assert.Empty(t, b.endedWhy(ctx, t, withTwo))
}

func TestAnAppSessionThatRanOut(t *testing.T) {
	t.Parallel()
	b, ctx := newInsideBench(t)
	beta := b.company(ctx, t, "Beta", "beta.example")
	alice := b.person(ctx, t, "alice")
	place := b.joins(ctx, t, alice, beta, identity.RoleMember, "alice@beta.example")
	b.exec(ctx, t, `UPDATE tenant_memberships SET ends_at_ms = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, place.id, insideAt+10*insideMinute)
	sid := b.session(ctx, t, alice, place.address, alice.home)
	b.later(insideMinute)

	byApp := b.opens(ctx, t, b.app(ctx, t, beta, insideUntold, insideLasts(300)), alice, sid)
	byPlace := b.opens(ctx, t, b.app(ctx, t, beta), alice, sid)
	b.rule(ctx, t, beta, `{"again_after_seconds":300}`)
	byRule := b.opens(ctx, t, b.app(ctx, t, beta), alice, sid)
	assert.Equal(t, insideAt+6*insideMinute, byApp.ExpiresAtMs, "five minutes from when it was opened")
	assert.Equal(t, insideAt+10*insideMinute, byPlace.ExpiresAtMs)
	assert.Equal(t, insideAt+5*insideMinute, byRule.ExpiresAtMs, "five minutes from when they signed in")

	// isOpen is what the app of a session hears when it asks about it.
	isOpen := func(session identity.AppSession) bool {
		t.Helper()
		_, is, err := b.Ask(ctx, session.ClientID, session.ID, "")
		require.NoError(t, err)
		return is
	}

	token := b.firstRenewal(ctx, t, byApp)
	b.later(4 * insideMinute)
	assert.False(t, isOpen(byRule))
	assert.True(t, isOpen(byApp))
	token = b.renews(ctx, t, byApp.ClientID, token)

	b.later(insideMinute)
	assert.False(t, isOpen(byApp))
	_, _, err := b.Renew(ctx, byApp.ClientID, token)
	insideRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
	for _, session := range []identity.AppSession{byApp, byRule} {
		assert.Empty(t, b.endedWhy(ctx, t, session), "nobody has swept yet")
	}
	assert.False(t, b.woken())

	swept, err := b.SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, swept)
	assert.Equal(t, EndedExpired, b.endedWhy(ctx, t, byApp))
	assert.Equal(t, EndedExpired, b.endedWhy(ctx, t, byRule))
	assert.Zero(t, b.kept(ctx, t, byApp).NextTellAtMs)
	assert.Equal(t, b.now(), b.kept(ctx, t, byRule).NextTellAtMs, "its app is to be told now")
	assert.True(t, b.woken())
	assert.True(t, isOpen(byPlace))
	require.NoError(t, b.d.Openings.Told(ctx, byRule.ID, b.now()))

	b.later(4 * insideMinute)
	assert.False(t, isOpen(byPlace))
	swept, err = b.SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, swept)
	assert.Equal(t, EndedExpired, b.endedWhy(ctx, t, byPlace))

	b.later(keepEndedMs + 1)
	live := b.opens(ctx, t, b.app(ctx, t, ""), alice, sid)
	dropped, err := b.SweepOld(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, dropped, "an app that was not told yet still has to be")
	b.kept(ctx, t, byPlace)

	// Whoever tells apps gives up after a day.
	require.NoError(t, b.d.Openings.Told(ctx, byPlace.ID, 0))
	dropped, err = b.SweepOld(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, dropped)
	for _, session := range []identity.AppSession{byApp, byRule, byPlace} {
		row, err := b.d.Openings.Get(ctx, session.ID, session.ClientID)
		require.NoError(t, err)
		assert.Nil(t, row)
	}
	assert.Empty(t, b.endedWhy(ctx, t, live))
}
