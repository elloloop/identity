package family

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/idv"
)

// checksTurns is a provider that answers the first who asks one thing and the second another, and neither before both
// have asked.
type checksTurns struct {
	*checksProvider
	both    sync.WaitGroup
	answers chan idv.StatusResult
}

func newChecksTurns(p *checksProvider, first, second idv.StatusResult) *checksTurns {
	turns := &checksTurns{checksProvider: p, answers: make(chan idv.StatusResult, 2)}
	turns.answers <- first
	turns.answers <- second
	turns.both.Add(2)
	return turns
}

func (p *checksTurns) GetVerification(context.Context, string) (*idv.StatusResult, error) {
	said := <-p.answers
	p.both.Done()
	p.both.Wait()
	return &said, nil
}

func TestACheckIsBegunAndDecided(t *testing.T) {
	t.Parallel()
	const minute = int64(60_000)
	w, ctx := newChecksWorld(t, func(c *pgxpool.Config) { c.MaxConns = 6 })
	alice, bob := w.person(ctx, t, "alice"), w.person(ctx, t, "bob")
	userID, projectID := identity.CallerOf(alice).UserID, identity.ProjectOf(ctx).ID
	said := func(status, reason string, atMs int64) {
		w.provider.said = idv.StatusResult{Status: status, RejectionReason: reason}
		if atMs != 0 {
			w.provider.said.CompletedAt = time.UnixMilli(atMs)
		}
	}

	begun, err := w.BeginCheck(alice)
	require.NoError(t, err)
	require.NotEmpty(t, begun.SessionToken)
	want := store.IdentityVerification{
		ProjectID: projectID, VerificationID: begun.ID, UserID: userID, Provider: "faces", ProviderSessionID: "faces-session-1",
		Status: idv.StatusPending, CreatedAtMs: checksNow, UpdatedAtMs: checksNow,
	}
	// is says that the caller is shown the check as it is in its row, and that this is want.
	is := func(id string) {
		t.Helper()
		got, err := w.CheckStatus(alice, id)
		require.NoError(t, err)
		assert.Equal(t, w.kept(alice, t, want), got)
		want.ID = got.ID
		assert.Equal(t, want, got)
	}
	is("")
	assert.Zero(t, w.rows(ctx, t, begun.SessionToken), "the token is in no row")

	w.at += minute
	said(idv.StatusInReview, "", 0)
	want.Status, want.UpdatedAtMs = idv.StatusInReview, w.at
	is(begun.ID)
	checked, _ := w.checked(alice, t)
	assert.False(t, checked, "a check that is looked at was not passed yet")

	w.at += minute
	passed := w.at - 1_000
	said(idv.StatusApproved, "", passed)
	want.Status, want.UpdatedAtMs, want.CompletedAtMs = idv.StatusApproved, w.at, passed
	is("")
	checked, since := w.checked(alice, t)
	assert.True(t, checked)
	assert.Equal(t, passed, since, "the row and the account say one time")

	w.at += minute
	said(idv.StatusRejected, "too late", w.at)
	is(begun.ID)
	assert.Len(t, w.provider.asked, 3, "nobody is asked about a check that was decided")

	second, err := w.BeginCheck(alice)
	require.NoError(t, err)
	require.NotEqual(t, begun.ID, second.ID)
	w.at += minute
	said(idv.StatusRejected, "a blurred picture", w.at)
	first := want
	want = store.IdentityVerification{
		ProjectID: projectID, VerificationID: second.ID, UserID: userID, Provider: "faces", ProviderSessionID: "faces-session-2",
		Status: idv.StatusRejected, CreatedAtMs: w.at - minute, UpdatedAtMs: w.at, CompletedAtMs: w.at, RejectionReason: "a blurred picture",
	}
	is("")
	checked, since = w.checked(alice, t)
	assert.True(t, checked, "one that is refused later takes nothing back")
	assert.Equal(t, passed, since)
	want = first
	is(begun.ID)

	for _, id := range []string{begun.ID, second.ID, ""} {
		_, err := w.CheckStatus(bob, id)
		checksRefused(t, err, connect.CodeNotFound, refusal.IdentityCheckNotFound)
	}

	// Two of Bob's devices ask at the same moment, and hear two different answers.
	for range 10 {
		waits := w.open(bob, t, func(v *store.IdentityVerification) { v.CreatedAtMs = w.at })
		_, err := w.DB.Exec(ctx, `UPDATE users SET idv_verified = false, idv_verified_at_ms = 0 WHERE project_id = $1 AND id = $2`, projectID, waits.UserID)
		require.NoError(t, err)
		w.checkers.provider = newChecksTurns(w.provider,
			idv.StatusResult{Status: idv.StatusApproved, CompletedAt: time.UnixMilli(w.at)}, idv.StatusResult{Status: idv.StatusExpired})
		got, errs := make([]store.IdentityVerification, 2), make([]error, 2)
		var wg sync.WaitGroup
		for i := range got {
			wg.Go(func() { got[i], errs[i] = w.CheckStatus(bob, waits.VerificationID) })
		}
		wg.Wait()
		require.NoError(t, errors.Join(errs...))
		kept := w.kept(bob, t, waits)
		assert.True(t, decided(kept.Status))
		assert.Equal(t, []store.IdentityVerification{kept, kept}, got, "both are told the decision that was kept")
		checked, _ := w.checked(bob, t)
		assert.Equal(t, kept.Status == idv.StatusApproved, checked, "the account agrees with the row")
	}

	for _, secret := range []string{"faces-token", "faces-session"} {
		assert.NotContains(t, w.logged(), secret)
	}
	assert.False(t, w.provider.inside)
}

func TestACheckWithoutAProvider(t *testing.T) {
	t.Parallel()
	elsewhere := func(name string) *checksProvider {
		return &checksProvider{name: name, lost: true, said: idv.StatusResult{Status: idv.StatusApproved}}
	}
	for _, tc := range []struct {
		name string
		// serves is who checks identities from now on, and err why nobody does.
		serves *checksProvider
		err    error
		down   bool
		refuse refusal.Reason
		// expired says that the open check has run out, and else it is shown as it was.
		expired bool
		begins  bool
	}{
		{name: "none", refuse: refusal.IdentityCheckUnavailable},
		{name: "a key that cannot be opened", err: errors.New("the key cannot be opened")},
		{name: "one that is down", down: true},
		{name: "another one", serves: elsewhere("passports"), expired: true, begins: true},
		{name: "another account at the same one", serves: elsewhere("faces"), expired: true, begins: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newChecksWorld(t)
			alice := w.person(ctx, t, "alice")
			begun, err := w.BeginCheck(alice)
			require.NoError(t, err)
			open := w.kept(alice, t, store.IdentityVerification{UserID: identity.CallerOf(alice).UserID, VerificationID: begun.ID})
			was := w.provider
			w.at += 60_000

			w.checkers.err = tc.err
			switch {
			case tc.down:
				was.fails = fmt.Errorf("%w: HTTP 503", idv.ErrProviderUnavailable)
			case tc.serves != nil:
				w.checkers.provider = tc.serves
			default:
				w.checkers.provider = nil
			}

			want := open
			if tc.expired {
				want.Status, want.UpdatedAtMs, want.CompletedAtMs = idv.StatusExpired, w.at, w.at
			}
			for range 2 {
				got, err := w.CheckStatus(alice, begun.ID)
				require.NoError(t, err)
				assert.Equal(t, want, got)
			}
			assert.Equal(t, want, w.kept(alice, t, want))
			checked, _ := w.checked(alice, t)
			assert.False(t, checked)

			again, err := w.BeginCheck(alice)
			switch {
			case tc.begins:
				require.NoError(t, err)
				assert.Equal(t, tc.serves.name, again.Provider)
				assert.Len(t, was.begun, 1, "the one the project has left hears nothing more")
				assert.Empty(t, was.asked)
				return
			case tc.refuse != "":
				checksRefused(t, err, connect.CodeUnavailable, tc.refuse)
			default:
				checksFault(t, err)
			}
			assert.Equal(t, 1, w.rows(ctx, t, ""), "no second row")
			if !tc.down {
				assert.Len(t, was.begun, 1, "no provider is asked in the place of the project's")
				assert.Empty(t, was.asked)
			}
		})
	}
}
