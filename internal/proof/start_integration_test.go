package proof

import (
	"context"
	"crypto/sha256"
	"slices"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/genproto/googleapis/rpc/errdetails"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// beginMail is a relay: it takes the mail of the codes, and refuses as many as it is told to.
type beginMail struct {
	mu      sync.Mutex
	refuses int
	to      []string
}

func (m *beginMail) take(_ context.Context, _ identity.ProofAttempt, st identity.Start) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refuses > 0 {
		m.refuses--
		return identity.Refuse(connect.CodeUnavailable, refusal.ProofMailNotSetUp, "The mail could not be sent. Try again.")
	}
	m.to = append(m.to, st.Address)
	return nil
}

func beginRows(ctx context.Context, t *testing.T, s *Service) int {
	t.Helper()
	var n int
	require.NoError(t, s.DB.QueryRow(ctx, `SELECT count(*) FROM proof_attempts WHERE project_id = $1`, identity.ProjectOf(ctx).ID).Scan(&n))
	return n
}

// beginWhole is a whole row as text, as somebody who reads the table sees it.
func beginWhole(ctx context.Context, t *testing.T, s *Service, id string) string {
	t.Helper()
	var row string
	require.NoError(t, s.DB.QueryRow(ctx, `SELECT to_jsonb(a)::text FROM proof_attempts AS a WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id).Scan(&row))
	return row
}

func TestABegunProofTellsNothing(t *testing.T) {
	t.Parallel()
	const held, nobody, locked, keptOut, noSignUp = "held@" + startOther, "nobody@" + startOther, "locked@" + startOther,
		"kept-out@" + startOther, "no-sign-up@" + startOther
	addresses := []string{held, nobody, locked, keptOut, noSignUp}

	for name, tt := range map[string]struct {
		signUp bool
		mailed []string
	}{
		"sign-up is on":  {signUp: true, mailed: []string{held, nobody, locked}},
		"sign-up is off": {mailed: []string{held, locked}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := startService(t)
			mail := &beginMail{}
			w.onAsk = mail.take
			for address, u := range map[string]identity.User{
				held:    {ID: "held", Status: identity.StatusActive},
				locked:  {ID: "locked", Status: identity.StatusActive, LockedUntil: startNow + 3_600_000},
				keptOut: {ID: "kept-out", Status: identity.StatusActive},
			} {
				w.users[u.ID] = u
				w.holders[address] = identity.Identifier{
					ID: "of-" + u.ID, UserID: u.ID, Kind: identity.KindEmail, Value: address, State: identity.IdentifierActive,
				}
			}
			w.keptOut[keptOut] = true
			w.noSignUp[noSignUp] = true
			w.noSignUp[nobody] = !tt.signUp

			var ways []identity.Option
			var answer *identity.Asked
			for _, address := range addresses {
				options, err := s.FindWays(ctx, address, "")
				require.NoError(t, err)
				if ways == nil {
					ways = options
				}
				assert.NotEmpty(t, options)
				assert.Equal(t, ways, options, address)

				asked, err := s.StartProof(ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: address})
				require.NoError(t, err)
				a := asked.Attempt
				require.NotNil(t, asked.Sent)
				assert.Equal(t, address, asked.Sent.Shown)
				assert.Len(t, a.SecretSHA256, sha256.Size)

				row := beginWhole(ctx, t, s, a.ID)
				assert.NotContains(t, row, startCode, "no row holds the code itself: %s", address)

				_, err = s.FinishProof(ctx, Finish{ProofID: a.ID, Answer: identity.Answer{Code: "000000"}})
				no := startRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
				assert.Equal(t, refused(refusal.ProofAnswerWrong).Error(), no.Say)
				assert.Equal(t, int32(1), startRow(ctx, t, s, a.ID).WrongAnswers, address)

				asked.Sent.Shown = ""
				asked.Attempt = identity.ProofAttempt{Use: a.Use, Way: a.Way, Kind: a.Kind, CreatedAtMs: a.CreatedAtMs, ExpiresAtMs: a.ExpiresAtMs}
				if answer == nil {
					answer = &asked
				}
				assert.Equal(t, *answer, asked, address)
			}
			assert.Equal(t, len(addresses), beginRows(ctx, t, s), "one row for each")
			assert.Equal(t, tt.mailed, mail.to)
		})
	}
}

func TestAFailedSendHoldsNobodyBack(t *testing.T) {
	t.Parallel()

	t.Run("the relay refuses once", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := startService(t)
		mail := &beginMail{refuses: 1}
		w.onAsk = mail.take
		st := identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: "alice@" + startOther}

		_, err := s.StartProof(ctx, st)
		startRefused(t, err, connect.CodeUnavailable, refusal.ProofMailNotSetUp)
		assert.Zero(t, beginRows(ctx, t, s))

		_, err = s.StartProof(ctx, st)
		require.NoError(t, err, "at once, with no time gone by")
		assert.Equal(t, []string{st.Address}, mail.to)
		assert.Equal(t, 1, beginRows(ctx, t, s))

		_, err = s.StartProof(ctx, st)
		no := startRefused(t, err, connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
		again, ok := no.Detail.(*errdetails.RetryInfo)
		require.True(t, ok)
		assert.Equal(t, w.limits.EmailAgainMs, again.GetRetryDelay().AsDuration().Milliseconds(), "the one that went counts")
		assert.Equal(t, 1, beginRows(ctx, t, s))
	})

	t.Run("mail to the address came back", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := startService(t)
		mail := &beginMail{}
		w.onAsk = mail.take
		st := identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: "alice@" + startOther}
		until := startNow + 3_600_000
		w.bounced[st.Address] = until

		_, err := s.StartProof(ctx, st)
		no := startRefused(t, err, connect.CodeFailedPrecondition, refusal.ProofAddressUnreachable)
		detail, ok := no.Detail.(*identitypb.AddressUnreachableDetails)
		require.True(t, ok)
		assert.Equal(t, until, detail.GetTryAgainAt().AsTime().UnixMilli())
		assert.Empty(t, mail.to)
		assert.Zero(t, beginRows(ctx, t, s))

		w.nowMs.Store(until)
		_, err = s.StartProof(ctx, st)
		require.NoError(t, err)
		assert.Equal(t, []string{st.Address}, mail.to)
	})

	t.Run("nothing of it reaches the log", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := startService(t)
		mail := &beginMail{refuses: 1}
		w.onAsk = mail.take
		for range 2 {
			// The first is refused by the relay, and the second goes.
			_, _ = s.StartProof(ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: "alice@" + startOther})
		}
		entries := w.logs.All()
		require.NotEmpty(t, entries)
		assert.False(t, slices.ContainsFunc(entries, func(e observer.LoggedEntry) bool {
			for _, value := range e.ContextMap() {
				if text, ok := value.(string); ok && (strings.Contains(text, "alice") || strings.Contains(text, startCode)) {
					return true
				}
			}
			return strings.Contains(e.Message, "alice")
		}))
	})
}
