package apps

import (
	"context"
	"net/url"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestAMemberIsShownWhatIsMissingAndThenLetIn(t *testing.T) {
	t.Parallel()
	b, ctx := newRequestBench(t)
	acme, alice := b.company(ctx, t, "Acme", "acme.example"), b.person(ctx, t, "alice")
	atAcme := b.joins(ctx, t, alice, acme, identity.RoleMember, "alice@acme.example")
	b.rule(ctx, t, acme, `{"address":"the_one_they_belong_by"}`)
	editors := b.group(ctx, t, acme, "Editors", alice)
	dashboards := b.app(ctx, t, acme, mineNamed("Dashboards"), insideFor(
		identity.AppAccess{WhoKind: WhoGroup, Who: editors, AppRole: "Editor"}, insideAll("Viewer"),
	))
	sid := b.session(ctx, t, alice, alice.home)
	ctx = b.calls(ctx, alice, sid)

	page, err := b.Start(ctx, &dashboards, requestGood(), requestBack)
	require.NoError(t, err)
	address, query := requestGoes(t, page)
	require.Equal(t, ownersOrigin+SignInPath, address)
	id := query.Get("request_id")
	asked := b.stands(ctx, t, id)

	shown, err := b.Authorization(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "Dashboards", shown.ClientName)
	assert.Equal(t, acme, shown.TenantID)
	assert.False(t, shown.Consent)
	assert.Equal(t, door.MoreProofNeeded, shown.Opening.Door)
	assert.True(t, shown.Opening.Fits)
	assert.False(t, shown.Opening.MayOpen)
	require.Len(t, shown.Opening.Missing, 1)
	theirCode := identity.Need{Way: identity.WayEmailCode, IdentifierID: atAcme.address}
	assert.Contains(t, shown.Opening.Missing[0], theirCode)

	next, err := b.Decide(ctx, id, shown.Revision, true)
	refused := insideRefused(t, err, connect.CodePermissionDenied, refusal.AppNotOpened)
	assert.Equal(t, shown.Opening.Missing, refused.Missing)
	assert.Empty(t, next)
	assert.Equal(t, asked, b.stands(ctx, t, id))
	assert.Zero(t, b.live(ctx, t, dashboards))
	assert.Empty(t, b.lines(ctx, t, "app_refused"), "a step to go is no refusal")
	assert.Empty(t, b.lines(ctx, t, "app_opened"))

	b.later(insideMinute)
	b.proves(ctx, t, sid, identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: atAcme.address})
	shown, err = b.Authorization(ctx, id)
	require.NoError(t, err)
	assert.Empty(t, shown.Opening.Missing)
	assert.Empty(t, shown.Opening.Door)
	assert.True(t, shown.Opening.MayOpen)
	assert.Equal(t, "Editor", shown.Opening.AppRole)
	assert.Equal(t, "alice@acme.example", shown.Opening.Address)

	next, err = b.Decide(ctx, id, shown.Revision, true)
	require.NoError(t, err)
	address, query = requestGoes(t, next)
	code := query.Get("code")
	assert.Equal(t, requestBack, address)
	assert.NotEmpty(t, code)
	assert.Equal(t, url.Values{"code": {code}, "iss": {requestIssuer}, "state": {requestState}}, query)

	decided := b.stands(ctx, t, id)
	assert.Equal(t, digest(code), decided.CodeHash)
	assert.Equal(t, b.now()/1000, decided.AuthTimeSec)
	assert.Equal(t, 1, b.live(ctx, t, dashboards))
	session := b.kept(ctx, t, identity.AppSession{ID: decided.AppSessionID, ClientID: dashboards.Client.ID}).AppSession
	assert.Equal(t, alice.id, session.UserID)
	assert.Equal(t, sid, session.SID)
	assert.Equal(t, acme, session.TenantID)
	assert.Equal(t, "Editor", session.AppRole)
	assert.Equal(t, b.now()+insideHour, session.ExpiresAtMs)
	lines := b.lines(ctx, t, "app_opened")
	require.Len(t, lines, 1)
	assert.Equal(t, acme, lines[0].TenantID)
	assert.Equal(t, alice.id, lines[0].Actor)
	assert.Equal(t, dashboards.Client.ID, lines[0].Target)

	next, err = b.Decide(ctx, id, decided.Revision, true)
	insideRefused(t, err, connect.CodeNotFound, refusal.AppRequestUnknown)
	assert.Empty(t, next)
	agreed, err := b.d.Consents.Get(ctx, alice.id, dashboards.Client.ID)
	require.NoError(t, err)
	assert.Nil(t, agreed)
}

func TestAStrangerIsToldNothing(t *testing.T) {
	t.Parallel()
	b, ctx := newDecideBench(t)
	app := b.app(ctx, t, b.acme, mineNamed("Dashboards"))
	fay := b.fay(ctx, t)

	// nothing is all that a stranger reads of a request.
	nothing := func(row store.OIDCRequest) Shown {
		return Shown{
			RequestID: row.ID, Revision: 1, ClientID: app.Client.ID, ExpiresAtMs: insideAt + 10*insideMinute,
			Opening: identity.Opening{Door: door.NotAMember},
		}
	}
	reads := func(ctx context.Context, row store.OIDCRequest) Shown {
		t.Helper()
		shown, err := b.Authorization(ctx, row.ID)
		require.NoError(t, err)
		return shown
	}
	// refused are the lines about apps that did not open, in the list of the company and in the project's alone.
	refused := func() (ofAcme, ofProject []identity.AuditEvent) {
		t.Helper()
		for _, line := range b.lines(ctx, t, "app_refused") {
			if line.TenantID == "" {
				ofProject = append(ofProject, line)
				continue
			}
			require.Equal(t, b.acme, line.TenantID)
			ofAcme = append(ofAcme, line)
		}
		return ofAcme, ofProject
	}

	row := b.asks(ctx, t, app)
	assert.Equal(t, nothing(row), reads(fay, row))
	for _, approve := range []bool{true, false} {
		next, err := b.Decide(fay, row.ID, 1, approve)
		assert.Empty(t, insideRefused(t, err, connect.CodePermissionDenied, refusal.AppNotOpened).Missing)
		assert.Empty(t, next)
	}
	assert.Equal(t, nothing(row), reads(fay, row))
	assert.Equal(t, store.RequestPending, b.stands(ctx, t, row.ID).Status)
	ofAcme, ofProject := refused()
	assert.Empty(t, ofAcme, "a company that sends somebody a link does not read that they came")
	require.Len(t, ofProject, 1)
	assert.Equal(t, identity.CallerOf(fay).UserID, ofProject[0].Actor)
	assert.Equal(t, map[string]string{"reason": door.NotAMember, "tenant_id": b.acme}, insideSays(t, ofProject[0]))

	is := func(status string) {
		t.Helper()
		b.exec(ctx, t, `UPDATE tenants SET status = $3 WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, b.acme, status)
	}
	is("suspended")
	row = b.asks(ctx, t, app)
	assert.Equal(t, nothing(row), reads(ctx, row), "a company that is suspended has no people")
	is("claimed")
	ofAcme, ofProject = refused()
	assert.Empty(t, ofAcme)
	assert.Len(t, ofProject, 2)

	forOwners := b.asks(ctx, t, b.app(ctx, t, b.acme, mineNamed("Payroll"), decideOwners))
	for range 3 {
		shown := reads(ctx, forOwners)
		assert.Equal(t, "Payroll", shown.ClientName)
		assert.Equal(t, b.acme, shown.TenantID)
		assert.Empty(t, shown.Opening.Door)
		assert.Empty(t, shown.Opening.Missing, "no step would help")
		assert.False(t, shown.Opening.Fits)
	}
	ofAcme, ofProject = refused()
	require.Len(t, ofAcme, 1)
	assert.Equal(t, b.alice.id, ofAcme[0].Actor)
	assert.Equal(t, map[string]string{"reason": noLine}, insideSays(t, ofAcme[0]))
	assert.Len(t, ofProject, 2)

	require.NoError(t, b.pauses(ctx, b.place))
	shown := reads(ctx, b.asks(ctx, t, app))
	assert.Equal(t, "Dashboards", shown.ClientName)
	assert.Equal(t, door.AddressGone, shown.Opening.Door)
	ofAcme, _ = refused()
	assert.Len(t, ofAcme, 2)
}
