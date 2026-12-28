package proof

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/jwt"
)

// finishLines takes the events and the lines of the audit list that the accounts and the sessions write.
type finishLines struct{ identity.Events }

func (finishLines) Write(context.Context, ...identity.Event) error { return nil }

func (finishLines) Audit(context.Context, ...identity.AuditEvent) error { return nil }

type finishTeller struct{ identity.Teller }

func (finishTeller) Tell(context.Context, string, identity.Told) error { return nil }

// finishProvedLater is finishAccess for the accounts, which also ask whether an address has to be proved first.
type finishProvedLater struct{ finishAccess }

func (finishProvedLater) ProvedFirst(context.Context) (bool, error) { return false, nil }

// finishDigests is of a project that keeps every address whole, so nobody may ask it for a digest.
type finishDigests struct{}

func (finishDigests) Digests(context.Context, string) (forms []string, newest int32, err error) {
	return nil, 0, errors.New("the project keeps every address whole")
}

func (finishDigests) EndingKey(context.Context) (int32, error) { return 0, nil }

func (finishDigests) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }

type finishSigner struct{}

func (finishSigner) SignAccessToken(context.Context, jwt.Claims, time.Duration) (string, error) {
	return "access-" + identity.NewID(), nil
}

// Use lets an attached login be used by the account it opens.
func (f finishAttached) Use(_ context.Context, id, userID string) (identity.AttachedLogin, error) {
	for _, login := range f.w.attached {
		if login.ID == id && login.UserID == userID {
			return login, nil
		}
	}
	return identity.AttachedLogin{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedOpensNoMore, "It opens nothing.")
}

// finishWhole is finishService with the real accounts and the real sessions in it. change is what a test does to the
// connections to the database.
func finishWhole(t *testing.T, change ...func(*pgxpool.Config)) (*Service, *finishWorld, *session.Service, context.Context) {
	t.Helper()
	s, w, ctx := finishService(t, change...)
	db, access := w.db, finishAccess{w: w}
	accounts := account.New(account.Deps{
		DB: db, Users: w.users, Identifiers: w.ids, Marks: store.NewCredentialsUnderTenant(db),
		Passkeys: store.NewPasskeys(db), Authenticators: store.NewTotpSecrets(db), RecoveryCodes: store.NewRecoveryCodes(db),
		Resets: store.NewPasswordResetTokens(db), Visitors: store.NewVisitors(db), Renewals: store.NewRefreshTokens(db),
		Proved: store.NewSessionProofs(db), Lines: store.NewAuditEvents(db), Places: store.NewMemberships(db),
		Companies: store.NewTenants(db), Domains: store.NewDomains(db),
		Events: finishLines{}, Teller: finishTeller{}, Rules: finishRules{w: w}, Waiting: finishWaiting{w: w},
		Invitations: finishInvitations{w: w}, PublicMail: startPublicMail{}, Access: finishProvedLater{finishAccess: access},
		Digests: finishDigests{},
		Policies: func(context.Context) (account.Policy, error) {
			return account.Policy{PasswordMinLength: 8, RecoveryAddresses: true}, nil
		},
		Now: w.nowMs.Load, Log: zap.NewNop(),
	})
	sessions := session.New(session.Deps{
		DB: db, Sessions: store.NewSessions(db), Renewals: store.NewRefreshTokens(db), Proofs: store.NewSessionProofs(db),
		Visits: store.NewTenantVisits(db), Handoffs: store.NewQRLogins(db), Visitors: store.NewVisitors(db),
		Places: store.NewMemberships(db), Rules: store.NewTenantRules(db), Looks: words.New(words.Deps{Looks: store.NewTenantLooks(db)}),
		NonHumans: store.NewNonHumanSessions(db),
		Attached:  finishAttached{w: w}, Events: finishLines{}, Teller: finishTeller{}, People: accounts, Access: access,
		PublicMail: startPublicMail{}, Signer: finishSigner{},
		Settings: func(context.Context) (session.Settings, error) {
			return session.Settings{
				OwnTokenSeconds: 1200, RenewSeconds: 30 * 24 * 3600,
				Issuer: "https://auth.example.com", Audience: "app", DefaultTenantID: "default",
			}, nil
		},
		StandsOver: func(string, []string, string, []string) bool { return false },
		Now:        w.nowMs.Load, Log: zap.NewNop(),
	})
	s.Accounts, s.Names, s.Passwords = accounts, accounts, accounts
	s.Sessions, s.Reach, s.Offers = sessions, sessions, sessions
	return s, w, sessions, finishIn(ctx, func(p *identity.ProjectWays) {
		p.AttachedUnusedDays = 90
		p.Times.PhoneQuietDays, p.Times.RecoveryHoldDays = 90, 7
		p.Times.TenantTokenSeconds, p.Times.TenantAccountTokenSeconds, p.Times.BreakGlassSeconds = 300, 60, 600
	})
}

// finishOpens finishes a proof that has to open a session.
func finishOpens(ctx context.Context, t *testing.T, s *Service, f Finish) identity.SignedIn {
	t.Helper()
	r, err := s.FinishProof(ctx, f)
	require.NoError(t, err)
	require.NotNil(t, r.SignedIn)
	require.NotNil(t, r.User)
	assert.Equal(t, r.SignedIn.UserID, r.User.ID)
	assert.NotEmpty(t, r.SignedIn.AccessToken)
	assert.NotEmpty(t, r.SignedIn.RefreshToken)
	return *r.SignedIn
}

// The tables counted counts the rows of.
const (
	finishInSessions = `SELECT count(*) FROM sessions WHERE project_id = $1`
	finishInRenewals = `SELECT count(*) FROM refresh_tokens WHERE project_id = $1`
	finishInProofs   = `SELECT count(*) FROM session_proofs WHERE project_id = $1`
)

// counted counts rows of ctx's project.
func (w *finishWorld) counted(ctx context.Context, t *testing.T, sql string) int {
	t.Helper()
	var n int
	require.NoError(t, w.db.QueryRow(ctx, sql, identity.ProjectOf(ctx).ID).Scan(&n))
	return n
}

func TestAnAnswerOpensOneAccountOnce(t *testing.T) {
	t.Parallel()

	t.Run("the same answer again", func(t *testing.T) {
		t.Parallel()
		s, w, sessions, ctx := finishWhole(t)
		id := w.begins(ctx, t, finishByCode(finishNew))
		var in [3]identity.SignedIn
		send := func(i int) error {
			r, err := s.FinishProof(ctx, finishCode(id))
			if err != nil {
				return err
			}
			if r.SignedIn == nil {
				return errors.New("no session was opened")
			}
			in[i] = *r.SignedIn
			return nil
		}
		errs := olderTwice(send)
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		require.NoError(t, send(2))

		assert.True(t, in[0].NewAccount || in[1].NewAccount)
		for _, again := range in[1:] {
			assert.Equal(t, in[0].UserID, again.UserID)
			assert.Equal(t, in[0].SID, again.SID)
		}
		assert.NotEqual(t, in[0].RefreshToken, in[1].RefreshToken)
		assert.NotEqual(t, in[0].RefreshToken, in[2].RefreshToken)
		assert.NotEqual(t, in[1].RefreshToken, in[2].RefreshToken)
		assert.Equal(t, 1, w.people(ctx, t))
		assert.Equal(t, 1, w.counted(ctx, t, finishInSessions))
		assert.Equal(t, 1, w.counted(ctx, t, finishInProofs))
		assert.Equal(t, len(in), w.counted(ctx, t, finishInRenewals), "each answer has a refresh token of its own")

		// The app got one of the answers and goes on with it. The others were for nobody.
		renewed, err := sessions.Renew(ctx, session.Renewal{Token: in[1].RefreshToken})
		require.NoError(t, err)
		_, err = sessions.Renew(ctx, session.Renewal{Token: in[0].RefreshToken})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
		_, err = sessions.Renew(ctx, session.Renewal{Token: renewed.RefreshToken})
		require.NoError(t, err, "a refresh token that was never used ends nothing")

		later := finishOpens(ctx, t, s, finishCode(w.begins(ctx, t, finishByCode(finishNew))))
		assert.Equal(t, in[0].UserID, later.UserID)
		assert.NotEqual(t, in[0].SID, later.SID)
		assert.False(t, later.NewAccount)
		assert.Equal(t, 1, w.people(ctx, t))
		assert.Equal(t, 2, w.counted(ctx, t, finishInSessions))

		w.nowMs.Add(61_000)
		_, err = s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
		assert.Equal(t, 2, w.counted(ctx, t, finishInSessions))
	})

	t.Run("the same answer again, where it counts once", func(t *testing.T) {
		t.Parallel()
		s, w, _, ctx := finishWhole(t)
		answer := finishCode(w.begins(ctx, t, finishByCode(finishNew)))
		answer.Once = true
		send := func(int) error {
			_, err := s.FinishProof(ctx, answer)
			return err
		}
		errs := olderTwice(send)
		require.NoError(t, errs[0])
		olderRefused(t, errs[1], connect.CodeUnauthenticated, refusal.ProofUsed)
		olderRefused(t, send(2), connect.CodeUnauthenticated, refusal.ProofUsed)
		assert.Equal(t, 1, w.people(ctx, t))
		assert.Equal(t, 1, w.counted(ctx, t, finishInSessions))
		assert.Equal(t, 1, w.counted(ctx, t, finishInRenewals))
	})

	t.Run("two proofs of one new address at once", func(t *testing.T) {
		t.Parallel()
		s, w, _, ctx := finishWhole(t)
		ids := [2]string{w.begins(ctx, t, finishByCode(finishNew)), w.begins(ctx, t, finishByCode(finishNew))}
		var in [2]identity.SignedIn
		errs := olderTwice(func(i int) error {
			r, err := s.FinishProof(ctx, finishCode(ids[i]))
			if err != nil {
				return err
			}
			if r.SignedIn == nil {
				return errors.New("no session was opened")
			}
			in[i] = *r.SignedIn
			return nil
		})
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		assert.Equal(t, in[0].UserID, in[1].UserID)
		assert.NotEqual(t, in[0].SID, in[1].SID)
		assert.NotEqual(t, in[0].NewAccount, in[1].NewAccount, "one made the account and the other found it")
		assert.Equal(t, 1, w.people(ctx, t))
		assert.Equal(t, 2, w.counted(ctx, t, finishInSessions))
	})
}

func TestEveryOutcome(t *testing.T) {
	t.Parallel()

	t.Run("signed in", func(t *testing.T) {
		t.Parallel()
		s, w, _, ctx := finishWhole(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		in := finishOpens(ctx, t, s, finishCode(w.begins(ctx, t, finishByCode(finishAlice))))
		assert.Equal(t, alice, in.UserID)
		assert.False(t, in.NewAccount)
		assert.Equal(t, identity.OpensAccount, in.Opens)
	})

	t.Run("one more step", func(t *testing.T) {
		t.Parallel()
		s, w, _, ctx := finishWhole(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.exec(ctx, t, `
			INSERT INTO totp_secrets (id, project_id, user_id, secret_encrypted, verified, created_at_ms)
			VALUES ($1, $2, $3, 'sealed', true, $4)`,
			identity.NewID(), identity.ProjectOf(ctx).ID, alice, w.nowMs.Load())
		w.right[identity.WayAuthenticator+" 123456"] = identity.Proven{UserID: alice}

		id := w.begins(ctx, t, finishByCode(finishAlice))
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		assert.Nil(t, r.SignedIn)
		require.NotNil(t, r.Next)
		assert.Equal(t, id, r.Next.ProofID)
		require.Len(t, r.Next.AnyOf, 1)
		assert.Equal(t, identity.WayAuthenticator, r.Next.AnyOf[0].Way)
		assert.Zero(t, w.counted(ctx, t, finishInSessions))

		second := w.begins(ctx, t, finishAfter(id, identity.WayAuthenticator, alice))
		in := finishOpens(ctx, t, s, Finish{ProofID: second, Answer: identity.Answer{Code: "123456"}})
		assert.Equal(t, alice, in.UserID)
		assert.Equal(t, 1, w.counted(ctx, t, finishInSessions))
		assert.Equal(t, 2, w.counted(ctx, t, finishInProofs))
	})

	t.Run("proved for a session and for one call", func(t *testing.T) {
		t.Parallel()
		s, w, _, ctx := finishWhole(t)
		alice := w.person(ctx, t, olderAddress(finishAlice), finishNumber(finishPhone))
		in := finishOpens(ctx, t, s, finishCode(w.begins(ctx, t, finishByCode(finishAlice))))
		ctx = finishAs(ctx, alice, in.SID)

		id := w.begins(ctx, t, finishFor(identity.ProofSession, alice, in.SID, finishByPhone(finishPhone)))
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Proved)
		assert.NotEmpty(t, r.Proved.Token.AccessToken)
		assert.Zero(t, r.Proved.UseBeforeMs)
		assert.Equal(t, 1, w.counted(ctx, t, finishInSessions))
		assert.Equal(t, 2, w.counted(ctx, t, finishInProofs))

		id = w.begins(ctx, t, finishFor(identity.ProofOneCall, alice, in.SID, finishByCode(finishNew)))
		r, err = s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Proved)
		assert.Equal(t, id, r.ProofID)
		assert.Empty(t, r.Proved.Token)
		assert.Equal(t, w.nowMs.Load()+900_000, r.Proved.UseBeforeMs)
		assert.Equal(t, 2, w.counted(ctx, t, finishInProofs), "a proof for one call is not the session's")
		assert.Equal(t, 1, w.people(ctx, t))
	})

	t.Run("nobody has it, then a new account", func(t *testing.T) {
		t.Parallel()
		s, w, _, ctx := finishWhole(t)
		w.invited[finishNew] = true
		id := w.begins(ctx, t, finishByCode(finishNew))
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Unheld)
		assert.Equal(t, id, r.Unheld.ProofID)
		assert.True(t, r.Unheld.Invited)
		assert.Zero(t, w.people(ctx, t))

		in := finishOpens(ctx, t, s, Finish{ProofID: id, MakeAccount: true})
		assert.True(t, in.NewAccount)
		assert.Equal(t, 1, w.people(ctx, t))
		assert.Equal(t, 1, w.counted(ctx, t, finishInSessions))
	})

	t.Run("two accounts, then the one that was picked", func(t *testing.T) {
		t.Parallel()
		s, w, _, ctx := finishWhole(t)
		project, now, company := identity.ProjectOf(ctx).ID, w.nowMs.Load(), identity.NewID()
		w.exec(ctx, t, `
			INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
			VALUES ($1, $2, 'Acme', 'acme.example', 'claimed', $3, $3)`, company, project, now)
		w.exec(ctx, t, `
			INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
			VALUES ($1, $2, $3, 'acme.example', 'dns_txt', 'verified', $4, $4, $4)`, identity.NewID(), project, company, now)
		w.shown[company] = identity.ShownTenant{Name: "Acme"}

		own := w.person(ctx, t, finishNumber(finishPhone))
		work := w.person(ctx, t)
		address := w.give(ctx, t, work, olderAddress(finishAlice))
		w.exec(ctx, t, `UPDATE users SET managed_by_tenant_id = $2, set_up_at_ms = $3 WHERE id = $1`, work, company, now)
		w.exec(ctx, t, `
			INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
			VALUES ($1, $2, $3, $4, $5, 'domain', 'member', 'active', $6, $6)`,
			identity.NewID(), project, company, work, address, now)
		login := w.attach(ctx, company, work, finishNumber(finishPhone))
		login.AddedAtMs, login.LastUsedAtMs = now, now
		added, err := store.NewAttachedLogins(w.db).Insert(ctx, login)
		require.NoError(t, err)
		require.True(t, added)

		id := w.begins(ctx, t, finishByPhone(finishPhone))
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Pick)
		assert.Equal(t, id, r.Pick.ProofID)
		require.Len(t, r.Pick.Accounts, 2)
		assert.Equal(t, own, r.Pick.Accounts[0].UserID)
		assert.Empty(t, r.Pick.Accounts[0].TenantID)
		assert.Equal(t, work, r.Pick.Accounts[1].UserID)
		assert.Equal(t, company, r.Pick.Accounts[1].TenantID)
		assert.Equal(t, "Acme", r.Pick.Accounts[1].TenantName)
		assert.Zero(t, w.counted(ctx, t, finishInSessions))

		in := finishOpens(ctx, t, s, Finish{ProofID: id, PickUserID: work})
		assert.Equal(t, work, in.UserID)
		_, err = s.FinishProof(ctx, Finish{ProofID: id, PickUserID: own})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
		assert.Equal(t, 1, w.counted(ctx, t, finishInSessions))
	})
}

func TestACrashAfterEveryWriteLeavesAllOrNothing(t *testing.T) {
	t.Parallel()

	t.Run("at each statement in turn", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		s, w, _, ctx := finishWhole(t, cut.Into)
		w.invitations["invitation-1"] = finishTenant
		for n := 1; ; n++ {
			require.Less(t, n, 500, "an answer needs no end of statements")
			address := fmt.Sprintf("new%d@example.com", n)
			w.invited[address] = true
			f := finishCode(w.begins(ctx, t, finishWith("invitation-1", finishByCode(address))))
			f.MakeAccount = true
			people, sessions := w.people(ctx, t), w.counted(ctx, t, finishInSessions)
			renewals := w.counted(ctx, t, finishInRenewals)

			passed, lost := 0, ""
			cut.When(func(sql string) storetest.Fate {
				if passed++; passed != n {
					return storetest.Answered
				}
				lost = sql
				return storetest.Lost
			})
			r, err := s.FinishProof(ctx, f)
			cut.When(nil)
			if lost == "" {
				require.NoError(t, err)
				require.NotNil(t, r.SignedIn)
				require.Greater(t, n, 10, "an account, a session and a place take more statements than that")
				return
			}

			require.Errorf(t, err, "without %q", lost)
			require.Equalf(t, people, w.people(ctx, t), "without %q", lost)
			require.Equalf(t, sessions, w.counted(ctx, t, finishInSessions), "without %q", lost)
			require.Equalf(t, renewals, w.counted(ctx, t, finishInRenewals), "without %q", lost)
			require.Emptyf(t, w.did(), "without %q", lost)
			a := w.attempt(ctx, t, f.ProofID)
			require.Zerof(t, a.ProvedAtMs, "without %q", lost)
			require.Zerof(t, a.UsedAtMs, "without %q", lost)
			require.Zerof(t, a.WrongAnswers, "without %q", lost)

			in := finishOpens(ctx, t, s, f)
			require.Truef(t, in.NewAccount, "without %q", lost)
			require.Equalf(t, []string{"accepted invitation-1 with " + address}, w.did(), "without %q", lost)
			require.Equalf(t, people+1, w.people(ctx, t), "without %q", lost)
			require.Equalf(t, sessions+1, w.counted(ctx, t, finishInSessions), "without %q", lost)
		}
	})

	t.Run("when nobody knows whether it was kept", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		s, w, _, ctx := finishWhole(t, cut.Into)
		id := w.begins(ctx, t, finishByCode(finishNew))
		opened, over := false, false
		cut.When(func(sql string) storetest.Fate {
			opened = opened || strings.Contains(sql, "INSERT INTO sessions ")
			if !opened || over || sql != "commit" {
				return storetest.Answered
			}
			over = true
			return storetest.Unanswered
		})
		_, err := s.FinishProof(ctx, finishCode(id))
		cut.When(nil)
		require.Error(t, err)
		require.True(t, over)

		used := w.attempt(ctx, t, id)
		require.NotEmpty(t, used.SID)
		in := finishOpens(ctx, t, s, finishCode(id))
		assert.Equal(t, used.SID, in.SID)
		assert.Equal(t, 1, w.people(ctx, t))
		assert.Equal(t, 1, w.counted(ctx, t, finishInSessions))
	})
}
