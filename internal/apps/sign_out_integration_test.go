package apps

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestSigningOutFromAnApp(t *testing.T) {
	t.Parallel()
	b := newTokensBench(t)
	// It is over an hour later at the end of this, and who reads a ticket looks at the clock on the wall.
	b.clock.Add(-ownersHour)
	acme, alice := b.company(t, "acme"), b.person(t, "alice@example.com")
	b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
	theirs, _ := b.ofCompany(t, acme)
	ours, _ := b.own(t)
	notes, _ := b.own(t, ownersNamed("Notes"))
	project := b.inside(t, ours, alice)

	first := b.hinted(t, theirs, alice)
	b.clock.Add(ownersMinute)
	answer, err := b.SignOut(b.ctx, SignOut{IDTokenHint: first.hint, ReturnTo: tokensBye, State: "a state"})
	require.NoError(t, err)
	assert.Equal(t, SignOutAnswer{Redirect: tokensBye + "?state=a+state"}, answer)
	b.putOut(t, EndedSignedOut, ownersEnds, first.session)
	b.stillInside(t, project)
	_, err = b.d.Visitors.Visitor(b.ctx, alice.sid, acme, "")
	require.NoError(t, err, "her session goes on, and she is in the company as before")

	// She comes in again and stays for a day. An hour later a link brings her browser with the id token of then.
	second := b.hinted(t, theirs, alice)
	_, err = b.db.Exec(b.ctx, `UPDATE app_sessions SET expires_at_ms = $2 WHERE project_id = $1 AND ended_at_ms = 0`,
		b.project(), b.now()+ownersDay)
	require.NoError(t, err)
	b.clock.Add(ownersHour)
	answer, err = b.SignOut(b.ctx, SignOut{IDTokenHint: second.hint, ReturnTo: tokensBye, State: "a state"})
	require.NoError(t, err)
	assert.Empty(t, answer.Redirect)
	require.NotNil(t, answer.Ask)
	b.stillInside(t, second.session, project)

	yes := SignOutConfirmed{
		Ticket: answer.Ask.Ticket, Browser: "the cookie of another browser", ClientID: answer.Ask.ClientID,
		ReturnTo: answer.Ask.ReturnTo, State: answer.Ask.State,
	}
	_, err = b.ConfirmSignOut(b.ctx, yes)
	ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
	b.stillInside(t, second.session, project)
	yes.Browser = answer.Ask.Browser
	for range 2 {
		next, err := b.ConfirmSignOut(b.ctx, yes)
		require.NoError(t, err)
		assert.Equal(t, tokensBye+"?state=a+state", next)
		b.putOut(t, EndedSignedOut, ownersEnds, second.session)
		b.stillInside(t, project)
	}

	again, last := b.inside(t, theirs, alice), b.hinted(t, notes, alice)
	answer, err = b.SignOut(b.ctx, SignOut{IDTokenHint: last.hint, ReturnTo: "https://elsewhere.example.com/", State: "a state"})
	require.NoError(t, err)
	assert.Equal(t, SignOutAnswer{Redirect: tokensSignedOut}, answer, "an address that nobody registered leads nowhere else")
	b.putOut(t, EndedSession, ownersEnds, project, again, last.session)
	_, err = b.d.Visitors.Visitor(b.ctx, alice.sid, "", "")
	ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
}
