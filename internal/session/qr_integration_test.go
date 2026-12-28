package session

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// opened signs somebody in with a code to one of their addresses, as the end of a proof does. It returns the context of
// that session's calls and its refresh token.
func (b *qrBench) opened(ctx context.Context, t *testing.T, userID, identifierID string) (caller context.Context, refreshToken string) {
	t.Helper()
	var in identity.SignedIn
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) (err error) {
		in, err = b.Open(ctx, identity.NewSession{UserID: userID, Proved: []identity.SessionProof{{
			AttemptID: identity.NewID(), IdentifierID: identifierID, Way: identity.WayEmailCode, ProvedAtMs: b.now(),
		}}})
		return err
	}))
	return qrCalls(ctx, in, "phone"), in.RefreshToken
}

// qrCalls is the context of the calls of a session just opened.
func qrCalls(ctx context.Context, in identity.SignedIn, agent string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: in.UserID, SID: in.SID, Network: "192.0.2.7", UserAgent: agent,
		Claims: identity.Claims{Kind: identity.ClaimPerson, Opens: in.Opens},
	})
}

// qrProved are the ways of a session with what each was made with, in one order.
func (b *qrBench) qrProved(ctx context.Context, t *testing.T, sid string) []string {
	t.Helper()
	proofs, err := b.d.Proofs.Of(ctx, sid)
	require.NoError(t, err)
	made := make([]string, 0, len(proofs))
	for _, p := range proofs {
		made = append(made, p.Way+" "+p.IdentifierID+p.CredentialID)
	}
	slices.Sort(made)
	return made
}

func TestANewDeviceIsLetInByItsNumber(t *testing.T) {
	t.Parallel()

	t.Run("one session, as good as the approver's and not recent", func(t *testing.T) {
		t.Parallel()
		b, ctx := newQRBench(t)
		userID, identifierID := b.account(ctx, t, "alice")
		alice, _ := b.opened(ctx, t, userID, identifierID)

		started := b.start(ctx, t)
		shown, err := b.ShowQR(alice, started.SessionID)
		require.NoError(t, err)
		assert.Equal(t, "Tablet", shown.DeviceInfo)
		b.clock.Add(1000)
		status, err := b.DecideQR(alice, started.SessionID, true, started.Number)
		require.NoError(t, err)
		assert.Equal(t, qrApproved, status)
		b.clock.Add(1000)
		polled, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
		require.NoError(t, err)
		require.NotNil(t, polled.SignedIn)

		tablet := qrCalls(ctx, *polled.SignedIn, "tablet/1")
		phoneSID, tabletSID := identity.CallerOf(alice).SID, polled.SignedIn.SID
		assert.Equal(t, b.qrProved(ctx, t, phoneSID), b.qrProved(ctx, t, tabletSID))
		listed, err := b.List(tablet)
		require.NoError(t, err)
		current := map[string]bool{}
		for _, l := range listed {
			current[l.SID] = l.Current
		}
		assert.Equal(t, map[string]bool{phoneSID: false, tabletSID: true}, current)

		missing, err := b.Own(tablet, tabletSID, false)
		require.NoError(t, err)
		assert.Empty(t, missing)
		missing, err = b.Own(tablet, tabletSID, true)
		require.NoError(t, err)
		assert.NotEmpty(t, missing, "a change to the ways in asks for a proof made on this device")
		missing, err = b.Own(alice, phoneSID, true)
		require.NoError(t, err)
		assert.Empty(t, missing)

		// It has a life of its own.
		require.NoError(t, b.Revoke(alice, phoneSID))
		missing, err = b.Own(tablet, tabletSID, false)
		require.NoError(t, err)
		assert.Empty(t, missing)
	})

	t.Run("a wrong number ends it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newQRBench(t)
		alice := b.person(ctx, t, "alice")
		started := b.start(ctx, t)
		_, err := b.DecideQR(alice, started.SessionID, true, qrOtherNumber(started.Number))
		assert.Equal(t, refusal.QRLoginNumberWrong, reasonOf(err))
		b.clock.Add(1)
		_, err = b.DecideQR(alice, started.SessionID, true, started.Number)
		assert.Equal(t, refusal.QRLoginNotPending, reasonOf(err))
		polled, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
		require.NoError(t, err)
		assert.Equal(t, QRPolled{Status: qrRejected}, polled)
		assert.Equal(t, 1, b.sessionsOf(ctx, t, identity.CallerOf(alice).UserID))
	})

	t.Run("two approve and two collect at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newQRBench(t)
		approvers := []context.Context{b.person(ctx, t, "alice"), b.person(ctx, t, "bob")}
		for range 50 {
			started := b.start(ctx, t)
			var statuses [2]string
			var refused, failed [2]error
			var polled [2]QRPolled
			decide := func(n int) func() {
				return func() {
					statuses[n], refused[n] = b.DecideQR(approvers[n], started.SessionID, true, started.Number)
				}
			}
			poll := func(n int) func() {
				return func() { polled[n], failed[n] = b.PollQR(ctx, started.SessionID, started.PollSecret) }
			}

			qrAtOnce(decide(0), decide(1))
			require.ElementsMatch(t, []string{qrApproved, ""}, statuses[:], "%v", refused)
			won := slices.Index(statuses[:], qrApproved)
			require.NoError(t, refused[won])
			require.Equal(t, refusal.QRLoginNotPending, reasonOf(refused[1-won]))

			qrAtOnce(poll(0), poll(1))
			require.NoError(t, errors.Join(failed[:]...))
			require.ElementsMatch(t, []string{qrApproved, qrConsumed}, []string{polled[0].Status, polled[1].Status})
			first := slices.IndexFunc(polled[:], func(p QRPolled) bool { return p.Status == qrApproved })
			require.NotNil(t, polled[first].SignedIn)
			require.Nil(t, polled[1-first].SignedIn)
			require.Equal(t, identity.CallerOf(approvers[won]).UserID, polled[first].SignedIn.UserID)
		}
		opened := 0
		for _, approver := range approvers {
			opened += b.sessionsOf(ctx, t, identity.CallerOf(approver).UserID) - 1
		}
		assert.Equal(t, 50, opened)
	})

	t.Run("two devices of one account collect at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newQRBench(t)
		alice := b.person(ctx, t, "alice")
		for range 50 {
			tablet, laptop := b.approved(ctx, t, alice), b.approved(ctx, t, alice)
			var failed [2]error
			var polled [2]QRPolled
			qrAtOnce(
				func() { polled[0], failed[0] = b.PollQR(ctx, tablet.SessionID, tablet.PollSecret) },
				func() { polled[1], failed[1] = b.PollQR(ctx, laptop.SessionID, laptop.PollSecret) },
			)
			require.NoError(t, errors.Join(failed[:]...))
			require.NotNil(t, polled[0].SignedIn)
			require.NotNil(t, polled[1].SignedIn)
			require.NotEqual(t, polled[0].SignedIn.SID, polled[1].SignedIn.SID)
		}
		assert.Equal(t, 101, b.sessionsOf(ctx, t, identity.CallerOf(alice).UserID))
	})

	t.Run("the approver signs out before it is collected", func(t *testing.T) {
		t.Parallel()
		b, ctx := newQRBench(t)
		userID, identifierID := b.account(ctx, t, "alice")
		alice, refreshToken := b.opened(ctx, t, userID, identifierID)
		started := b.approved(ctx, t, alice)
		require.NoError(t, b.SignOut(alice, refreshToken))
		for range 2 {
			polled, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
			require.NoError(t, err)
			assert.Equal(t, QRPolled{Status: qrExpired}, polled)
		}
		assert.Zero(t, b.sessionsOf(ctx, t, userID))
	})

	t.Run("the approver is suspended before it is collected", func(t *testing.T) {
		t.Parallel()
		b, ctx := newQRBench(t)
		alice := b.person(ctx, t, "alice")
		userID := identity.CallerOf(alice).UserID
		started := b.approved(ctx, t, alice)
		b.exec(ctx, t, `UPDATE users SET status = 'suspended' WHERE id = $1`, userID)
		polled, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
		assert.Equal(t, refusal.AccountNotActive, reasonOf(err))
		assert.Empty(t, polled)
		assert.Equal(t, 1, b.sessionsOf(ctx, t, userID), "only the one there was")
	})

	t.Run("an approver whose account was just got back", func(t *testing.T) {
		t.Parallel()
		b, ctx := newQRBench(t)
		userID, _ := b.account(ctx, t, "alice")
		recovery := b.address(ctx, t, userID, "alice.recovery@example.com", identity.ForRecovery)
		held := b.session(ctx, t, userID, recovery)
		started := b.start(ctx, t)
		_, err := b.DecideQR(held, started.SessionID, true, started.Number)
		assert.Equal(t, refusal.QRLoginInHold, reasonOf(err))
		status, err := b.DecideQR(held, started.SessionID, false, "")
		require.NoError(t, err)
		assert.Equal(t, qrRejected, status)
	})

	t.Run("the signer fails once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newQRBench(t)
		alice := b.person(ctx, t, "alice")
		userID := identity.CallerOf(alice).UserID
		started := b.approved(ctx, t, alice)
		b.signer.failures.Store(1)
		_, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
		require.Error(t, err)
		assert.Equal(t, 1, b.sessionsOf(ctx, t, userID))
		assert.Zero(t, b.lastSignIn(ctx, t, userID))

		polled, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
		require.NoError(t, err)
		assert.Equal(t, qrApproved, polled.Status)
		require.NotNil(t, polled.SignedIn)
		assert.Equal(t, 2, b.sessionsOf(ctx, t, userID))
	})
}

func TestAQRCodeAloneOpensNothing(t *testing.T) {
	t.Parallel()

	t.Run("the code tells whoever has only that nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newQRBench(t)
		alice, mallory := b.person(ctx, t, "alice"), b.person(ctx, t, "mallory")
		waiting, approved := b.start(ctx, t), b.approved(ctx, t, alice)
		unknown := identity.NewID()
		for _, sessionID := range []string{waiting.SessionID, approved.SessionID, unknown} {
			for _, secret := range []string{"", waiting.Number, sessionID, digestOf(waiting.PollSecret), digestOf(approved.PollSecret)} {
				polled, err := b.PollQR(ctx, sessionID, secret)
				require.NoError(t, err)
				assert.Equal(t, QRPolled{Status: qrExpired}, polled)
			}
		}

		// Somebody signed in who scans it reads what the device says of itself, and never who approved it or the number.
		shown, err := b.ShowQR(mallory, approved.SessionID)
		require.NoError(t, err)
		assert.Equal(t, QRShown{
			Status: qrApproved, DeviceInfo: "Tablet", DeviceIP: "198.51.100.4", ExpiresAtMs: qrStart + qrWaits*1000,
		}, shown)

		// And none of it was in the way of the device itself.
		polled, err := b.PollQR(ctx, approved.SessionID, approved.PollSecret)
		require.NoError(t, err)
		assert.Equal(t, qrApproved, polled.Status)
	})

	t.Run("a person led to approve a stranger's device", func(t *testing.T) {
		t.Parallel()
		b, ctx := newQRBench(t)
		alice := b.person(ctx, t, "alice")
		stranger := b.start(ctx, t)
		_, err := b.DecideQR(alice, stranger.SessionID, true, "")
		assert.Equal(t, refusal.QRLoginNumberWrong, reasonOf(err), "there is no number on the screen in front of them")
		for n := range 90 {
			_, err := b.DecideQR(alice, stranger.SessionID, true, strconv.Itoa(n+10))
			assert.Equal(t, refusal.QRLoginNotPending, reasonOf(err), "one guess ended it")
		}
		polled, err := b.PollQR(ctx, stranger.SessionID, stranger.PollSecret)
		require.NoError(t, err)
		assert.Equal(t, QRPolled{Status: qrRejected}, polled)
	})

	t.Run("the session opens no more than the approver's", func(t *testing.T) {
		t.Parallel()
		b, ctx := newQRBench(t)
		userID, _ := b.account(ctx, t, "alice")
		acme, work := b.company(ctx, t, userID, "Acme", "alice@acme.example")
		beta, _ := b.company(ctx, t, userID, "Beta", "alice@beta.example")
		started := b.approved(ctx, t, b.session(ctx, t, userID, work))
		polled, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
		require.NoError(t, err)
		require.NotNil(t, polled.SignedIn)
		assert.Equal(t, identity.OpensTenants, polled.SignedIn.Opens)

		tablet, sid := qrCalls(ctx, *polled.SignedIn, "tablet/1"), polled.SignedIn.SID
		_, err = b.Enter(tablet, sid, acme)
		require.NoError(t, err)
		missing, err := b.asks(tablet, sid, "")
		require.NoError(t, err)
		assert.NotEmpty(t, missing, "the own space")
		_, err = b.Enter(tablet, sid, beta)
		assert.Equal(t, refusal.TenantNotMember, reasonOf(err), "it does not even learn that there is a place at another company")
		proofs, err := b.d.Proofs.Of(ctx, sid)
		require.NoError(t, err)
		require.NotEmpty(t, proofs)
		for _, p := range proofs {
			assert.False(t, door.Recent(p, qrRecent, b.now()), "nothing in it is recent")
		}
	})

	t.Run("the secret and the number are told once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newQRBench(t)
		userID, identifierID := b.account(ctx, t, "alice")
		alice, refreshToken := b.opened(ctx, t, userID, identifierID)
		started := b.start(ctx, t)
		assert.Equal(t, "https://app.example.com/qr-login/"+started.SessionID, started.URL)

		var said []any
		say := func(answer any, err error) {
			said = append(said, answer)
			if err != nil {
				said = append(said, err.Error())
			}
		}
		say(b.PollQR(ctx, started.SessionID, "wrong"))
		say(b.ShowQR(alice, started.SessionID))
		say(b.DecideQR(alice, identity.NewID(), true, started.Number))
		say(b.DecideQR(alice, started.SessionID, true, started.Number))
		say(b.DecideQR(alice, started.SessionID, true, started.Number))
		say(b.ShowQR(alice, started.SessionID))
		say(b.PollQR(ctx, started.SessionID, started.PollSecret))
		say(b.PollQR(ctx, started.SessionID, started.PollSecret))
		require.NoError(t, b.SignOut(alice, refreshToken))

		logged := b.logs.All()
		require.NotEmpty(t, logged)
		for _, line := range logged {
			said = append(said, line.Message, line.ContextMap())
		}
		b.events.mu.Lock()
		defer b.events.mu.Unlock()
		require.NotEmpty(t, b.events.lines)
		for _, line := range b.events.lines {
			said = append(said, line)
		}
		all, err := json.Marshal(said)
		require.NoError(t, err)
		assert.NotContains(t, string(all), started.PollSecret)
		assert.NotContains(t, string(all), digestOf(started.PollSecret))
		assert.NotContains(t, string(all), `"`+started.Number+`"`)
	})
}

// asks says what a session still needs at a company, or at the person's own space where tenantID is empty.
func (b *qrBench) asks(ctx context.Context, sid, tenantID string) (identity.Missing, error) {
	if tenantID == "" {
		return b.Own(ctx, sid, false)
	}
	_, err := b.Enter(ctx, sid, tenantID)
	var shut *NotEntered
	if !errors.As(err, &shut) {
		return nil, err
	}
	return shut.Missing, nil
}
