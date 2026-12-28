package message

import (
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Three readers of Beta's invitations say at the same moment, at two servers, that they did not expect them.
func TestThreeReportsHoldACompany(t *testing.T) {
	t.Parallel()
	w, ctx := newReportsWorld(t)
	other := w.second()

	beta := w.beta(ctx, t)
	readers := make([]string, 10)
	for i := range readers {
		readers[i] = "reader" + strconv.Itoa(i) + "@acme.example"
		w.invite(ctx, t, beta, readers[i])
	}
	large := w.company(ctx, t, "Acme")
	w.sent(ctx, t, large, w.now(), 197)
	theirs := []string{"dana@example.com", "erin@example.com", "frank@example.com"}
	for _, address := range theirs {
		w.invite(ctx, t, large, address)
	}

	unwanted := readers[:3]
	for _, err := range reportsAtOnce(
		func() error { return w.ReportInvitation(ctx, unwanted[0]) },
		func() error { return other.ReportInvitation(ctx, unwanted[0]) },
		func() error { return w.ReportInvitation(ctx, unwanted[1]) },
		func() error { return other.ReportInvitation(ctx, unwanted[2]) },
	) {
		require.NoError(t, err)
	}
	for _, address := range theirs {
		require.NoError(t, w.ReportInvitation(ctx, address))
	}

	assert.ElementsMatch(t, []string{
		unwanted[0] + " reported", unwanted[1] + " reported", unwanted[2] + " reported",
		"dana@example.com reported", "erin@example.com reported", "frank@example.com reported",
	}, w.invited.withdrawn())
	assert.Equal(t, []string{
		"invitation_reported alice@beta.example", "invitation_reported alice@beta.example", "invitation_reported alice@beta.example",
		"invitation_reported bob@beta.example", "invitation_reported bob@beta.example", "invitation_reported bob@beta.example",
		"invitations_held alice@beta.example", "invitations_held bob@beta.example",
	}, w.waiting(ctx, t))
	assert.Equal(t, []identity.Event{
		{ProjectID: identity.ProjectOf(ctx).ID, Type: "invitations.held", TenantID: beta, Count: 3},
	}, w.events.of("invitations.held"), "three of two hundred do not hold Acme")

	for _, address := range append([]string{"grace@acme.example"}, readers[3:]...) {
		_ = reportsRefused(t, w.MayInvite(ctx, beta, address), connect.CodeFailedPrecondition, refusal.InvitationsHeld)
	}
	require.NoError(t, w.MayInvite(ctx, large, "grace@acme.example"))

	w.later(8)
	require.NoError(t, w.MayInvite(ctx, beta, "grace@acme.example"), "the hold is over")
	for _, address := range unwanted {
		_ = reportsRefused(t, w.MayInvite(ctx, beta, address), connect.CodeFailedPrecondition, refusal.InvitationUnwanted)
	}
	w.later(23)
	for _, address := range unwanted {
		require.NoError(t, w.MayInvite(ctx, beta, address), "30 days are over")
	}
}
