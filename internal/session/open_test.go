package session

import (
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestOpen(t *testing.T) {
	t.Parallel()

	t.Run("the rows, the line and the answer", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice, project := b.alice(ctx, t), identity.ProjectOf(ctx).ID
		proof := identity.SessionProof{
			AttemptID: "attempt", IdentifierID: alice.home, Way: identity.WayEmailCode, ProvedAtMs: openingStart - 5*openingSecond,
		}

		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: []identity.SessionProof{proof}, NewAccount: true})
		assert.Equal(t, alice.id, in.UserID)
		assert.Equal(t, identity.OpensAccount, in.Opens)
		assert.Empty(t, in.TenantID)
		assert.EqualValues(t, 1200, in.ExpiresIn)
		assert.True(t, in.NewAccount)
		assert.Equal(t, openingKept{Sessions: 1, Proofs: 1, Tokens: 1, In: 1}, b.kept(ctx, t, alice.id))

		row, err := b.d.Sessions.Get(ctx, in.SID)
		require.NoError(t, err)
		require.NotNil(t, row)
		assert.NotEmpty(t, row.ID)
		assert.Equal(t, store.SessionRow{
			ID: row.ID, ProjectID: project, SID: in.SID, UserID: alice.id, CreatedAtMs: openingStart,
		}, *row)

		proofs, err := b.d.Proofs.Of(ctx, in.SID)
		require.NoError(t, err)
		proof.ProjectID, proof.SID = project, in.SID
		assert.Equal(t, []identity.SessionProof{proof}, proofs)

		token, err := b.d.Renewals.ByHash(ctx, digestOf(in.RefreshToken))
		require.NoError(t, err)
		require.NotNil(t, token)
		assert.Equal(t, in.SID, token.SID)
		assert.Equal(t, alice.id, token.UserID)

		lines := b.lines(ctx, t, "login_success", alice.id)
		require.Len(t, lines, 1)
		assert.Equal(t, alice.id, lines[0].Actor)
		assert.True(t, lines[0].Success)
		assert.Empty(t, lines[0].TenantID)
		assert.Equal(t, "192.0.2.7", lines[0].IPAddress)
		assert.JSONEq(t, `{"sid":"`+in.SID+`","ways":["email"]}`, string(lines[0].Details))

		assert.Equal(t, openingStart, b.user(ctx, t, alice.id).LastLoginAtMs)
		assert.Empty(t, b.teller.messages(), "nobody is told of a sign-in like any other")
	})

	t.Run("two proofs of one attempt", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice, account := b.alice(ctx, t), identity.NewID()
		b.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, source, value, state, added_at_ms, proved_at_ms)
			VALUES ($1, $2, $3, 'provider', 'google', 'subject', 'active', $4, $4)`,
			account, identity.ProjectOf(ctx).ID, alice.id, openingStart-1)

		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: []identity.SessionProof{
			{AttemptID: "attempt", IdentifierID: account, Way: identity.WayProvider, Source: "google"},
			{AttemptID: "attempt", IdentifierID: alice.home, Way: identity.WayProvider, Source: "google"},
		}})
		assert.Equal(t, openingKept{Sessions: 1, Proofs: 2, Tokens: 1, In: 1}, b.kept(ctx, t, alice.id))
		assert.Equal(t, []string{"federated"}, b.says(t, in.AccessToken, 1200).AMR)
	})

	t.Run("for a company whose door opens", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)

		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.work), TenantID: alice.acme})
		assert.Equal(t, alice.acme, in.TenantID)
		assert.EqualValues(t, 300, in.ExpiresIn)
		claims := b.says(t, in.AccessToken, 300)
		assert.Equal(t, alice.acme, claims.Tenant)
		assert.Equal(t, identity.RoleMember, claims.TenantRole)

		visit, err := storetest.Visit(ctx, b.db, in.SID, alice.acme)
		require.NoError(t, err)
		require.NotNil(t, visit)
		assert.Equal(t, identity.TenantVisit{
			ProjectID: identity.ProjectOf(ctx).ID, SID: in.SID, TenantID: alice.acme, MembershipID: alice.place,
			EnteredAtMs: openingStart, LastUsedAtMs: openingStart,
		}, *visit)
		entered := b.lines(ctx, t, "entered", alice.id)
		require.Len(t, entered, 1)
		assert.Equal(t, alice.acme, entered[0].TenantID, "its admins read that somebody came in")
		signedIn := b.lines(ctx, t, "login_success", alice.id)
		require.Len(t, signedIn, 1)
		assert.Empty(t, signedIn[0].TenantID, "and not that they signed in, which is their own")
	})

	t.Run("for a company whose door asks for more", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		b.asks(ctx, t, alice.acme, `{"two_steps":true}`)

		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home), TenantID: alice.acme})
		assert.Empty(t, in.TenantID, "it is opened, and not for the company")
		assert.Equal(t, identity.OpensAccount, in.Opens)
		assert.Equal(t, "default", b.says(t, in.AccessToken, 1200).Tenant)
		require.Len(t, in.Places, 1)
		passkey := identity.Need{Way: identity.WayPasskey, Add: true}
		authenticator := identity.Need{Way: identity.WayAuthenticator, Add: true}
		assert.Equal(t, door.MoreProofNeeded, in.Places[0].Door)
		assert.Equal(t, identity.Missing{{passkey, authenticator}}, in.Places[0].Missing)
		assert.Equal(t, []identity.Step{{{Need: passkey}, {Need: authenticator}}}, in.Places[0].Steps)

		visit, err := storetest.Visit(ctx, b.db, in.SID, alice.acme)
		require.NoError(t, err)
		assert.Nil(t, visit)
		assert.Empty(t, b.lines(ctx, t, "entered", alice.id))
		assert.Equal(t, openingKept{Sessions: 1, Proofs: 1, Tokens: 1, In: 1}, b.kept(ctx, t, alice.id))
	})

	t.Run("an account that waits to be closed stays", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		b.exec(ctx, t, `UPDATE users SET status = 'pending_deletion', deletion_scheduled_at_ms = $2 WHERE id = $1`,
			alice.id, openingStart+openingDay)

		b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
		u := b.user(ctx, t, alice.id)
		assert.Equal(t, identity.StatusActive, u.Status)
		assert.Zero(t, u.DeletionScheduledAtMs)
	})

	t.Run("that gets an account back", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		recovery := b.address(ctx, t, alice.id, "alice@other.example", identity.ForRecovery)

		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(recovery), Recovers: true})
		assert.Equal(t, []string{"recovery_email", "credential_enrollment"}, b.says(t, in.AccessToken, in.ExpiresIn).AMR)
		assert.Equal(t, map[string]identity.Told{"recovery_used of " + in.SID: {
			ProjectID: identity.ProjectOf(ctx).ID, EventID: in.SID, UserID: alice.id,
			Fields: map[string]string{
				"device": deviceName("phone"),
				"until":  strconv.FormatInt(openingStart-openingHour+7*openingDay, 10),
			},
		}}, b.teller.messages())
		assert.Len(t, b.lines(ctx, t, "recovery_email_sign_in", alice.id), 1)
	})

	for name, c := range map[string]struct {
		outside bool
		proofs  bool
	}{
		"outside a transaction is a fault": {outside: true, proofs: true},
		"without proofs is a fault":        {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			alice := b.alice(ctx, t)
			n := identity.NewSession{UserID: alice.id}
			if c.proofs {
				n.Proved = openingCode(alice.home)
			}
			open := b.tries
			if c.outside {
				open = b.Open
			}
			in, err := open(ctx, n)
			openingFault(t, err)
			assert.Empty(t, in)
			assert.Equal(t, openingKept{}, b.kept(ctx, t, alice.id), "it is no sign-in that was refused")
		})
	}
}

func TestOpenRefuses(t *testing.T) {
	t.Parallel()
	// is makes Alice's own account so.
	is := func(so string, args ...any) func(context.Context, *testing.T, *openingBench) string {
		return func(ctx context.Context, t *testing.T, b *openingBench) string {
			t.Helper()
			alice := b.alice(ctx, t)
			b.exec(ctx, t, `UPDATE users SET `+so+` WHERE id = $1`, append([]any{alice.id}, args...)...)
			return alice.id
		}
	}
	// made is an account that Acme made, with one more change.
	made := func(change func(p openingHuman) (sql, id string)) func(context.Context, *testing.T, *openingBench) string {
		return func(ctx context.Context, t *testing.T, b *openingBench) string {
			t.Helper()
			p := b.madeByAcme(ctx, t)
			sql, id := change(p)
			b.exec(ctx, t, sql, id)
			return p.id
		}
	}
	const precondition = connect.CodeFailedPrecondition
	for name, c := range map[string]struct {
		account func(ctx context.Context, t *testing.T, b *openingBench) string
		code    connect.Code
		reason  refusal.Reason
	}{
		"closed": {
			func(context.Context, *testing.T, *openingBench) string { return identity.NewID() }, precondition, refusal.AccountNotActive,
		},
		"suspended":           {is(`status = 'suspended'`), precondition, refusal.AccountNotActive},
		"waiting for consent": {is(`status = 'pending_parental_consent'`), precondition, refusal.ParentalConsentRequired},
		"merged":              {is(`merged_into_user_id = 'another'`), precondition, refusal.AccountNotActive},
		"a non-human identity": {
			func(ctx context.Context, t *testing.T, b *openingBench) string {
				t.Helper()
				return b.program(ctx, t, b.alice(ctx, t).id)
			}, connect.CodePermissionDenied, refusal.NonHumanIdentitySignIn,
		},
		"made by a company that switched it off": {made(func(p openingHuman) (sql, id string) {
			return `UPDATE tenant_memberships SET status = 'suspended' WHERE id = $1`, p.place
		}), precondition, refusal.AccountNotActive},
		"made by a company that is suspended": {made(func(p openingHuman) (sql, id string) {
			return `UPDATE tenants SET status = 'suspended' WHERE id = $1`, p.acme
		}), precondition, refusal.AccountNotActive},
		"made and not set up": {made(func(p openingHuman) (sql, id string) {
			return `UPDATE users SET set_up_at_ms = 0 WHERE id = $1`, p.id
		}), precondition, refusal.AccountNotActive},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			userID := c.account(ctx, t, b)

			in, err := b.tries(ctx, identity.NewSession{UserID: userID, Proved: openingCode("an address"), TenantID: "acme"})
			openingRefused(t, err, c.code, c.reason)
			assert.Equal(t, identity.Whom{UserID: userID, TenantID: "acme"}, enteringAbout(t, err), "for the log, as nobody is signed in yet")
			assert.Empty(t, in)
			b.leftOnlyTheLine(ctx, t, userID, c.reason)
		})
	}

	t.Run("a phone that a company took off since it was proved", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		in, err := b.tries(ctx, identity.NewSession{UserID: alice.id, Proved: []identity.SessionProof{
			{AttemptID: "attempt", IdentifierID: "desk", Way: identity.WayPhoneCode},
		}})
		openingRefused(t, err, precondition, refusal.AttachedOpensNoMore)
		assert.Empty(t, in)
		b.leftOnlyTheLine(ctx, t, alice.id, refusal.AttachedOpensNoMore)
	})

	t.Run("each gate", func(t *testing.T) {
		t.Parallel()
		opens := openingGate(func(*identity.User, identity.NewSession) error { return nil })
		asks := openingGate(func(*identity.User, identity.NewSession) error {
			return identity.Refuse(connect.CodePermissionDenied, refusal.IdentityVerificationRequired, "show who you are first")
		})
		for name, gates := range map[string][]Gate{"the first": {asks, opens}, "the last": {opens, opens, asks}} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newOpeningBench(t)
				b.d.Gates = gates
				alice := b.alice(ctx, t)
				_, err := b.tries(ctx, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
				openingRefused(t, err, connect.CodePermissionDenied, refusal.IdentityVerificationRequired)
				b.leftOnlyTheLine(ctx, t, alice.id, refusal.IdentityVerificationRequired)
			})
		}
	})

	t.Run("each time it is tried", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		userID := is(`status = 'suspended'`)(ctx, t, b)
		for range 3 {
			_, err := b.tries(ctx, identity.NewSession{UserID: userID, Proved: openingCode("an address")})
			openingRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
		}
		assert.Equal(t, openingKept{NotIn: 3}, b.kept(ctx, t, userID))
	})

	t.Run("and the list cannot be written", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		userID := is(`status = 'suspended'`)(ctx, t, b)
		b.events.fault = errOpening
		_, err := b.tries(ctx, identity.NewSession{UserID: userID, Proved: openingCode("an address")})
		openingRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
		assert.Equal(t, 1, b.logs.FilterMessage("refused_sign_in_not_audited").Len())
	})
}

// leftOnlyTheLine checks that a refused sign-in left one line on the audit list and nothing else.
func (b *openingBench) leftOnlyTheLine(ctx context.Context, t *testing.T, userID string, reason refusal.Reason) {
	t.Helper()
	assert.Equal(t, openingKept{NotIn: 1}, b.kept(ctx, t, userID))
	lines := b.lines(ctx, t, "login_failure", userID)
	require.Len(t, lines, 1)
	assert.Equal(t, userID, lines[0].Actor)
	assert.False(t, lines[0].Success)
	assert.Equal(t, "192.0.2.7", lines[0].IPAddress)
	assert.Equal(t, "phone", lines[0].UserAgent)
	assert.JSONEq(t, `{"reason":"`+string(reason)+`"}`, string(lines[0].Details))
	u, err := b.d.People.User(ctx, userID)
	require.NoError(t, err)
	if u != nil {
		assert.Zero(t, u.LastLoginAtMs, "it was no sign-in")
	}
}

func TestOpenRollsBack(t *testing.T) {
	t.Parallel()

	t.Run("the caller's transaction fails after it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		var in identity.SignedIn
		err := b.db.InTx(ctx, func(ctx context.Context) error {
			var err error
			in, err = b.Open(ctx, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home), Recovers: true})
			require.NoError(t, err)
			return errOpening
		})
		require.ErrorIs(t, err, errOpening)
		assert.Equal(t, openingKept{}, b.kept(ctx, t, alice.id))
		assert.Empty(t, b.teller.messages())
		assert.Zero(t, b.user(ctx, t, alice.id).LastLoginAtMs)
		openingRefused(t, b.Used(ctx, in.SID, ""), connect.CodeUnauthenticated, refusal.SessionOver)
	})

	for name, breaks := range map[string]func(b *openingBench){
		"its token cannot be signed":  func(b *openingBench) { b.key.fault = errOpening },
		"its line cannot be written":  func(b *openingBench) { b.events.fault = errOpening },
		"its message cannot be saved": func(b *openingBench) { b.teller.fault = errOpening },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			alice := b.alice(ctx, t)
			breaks(b)
			in, err := b.tries(ctx, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home), Recovers: true})
			require.ErrorIs(t, err, errOpening)
			openingFault(t, err)
			assert.Empty(t, in)
			assert.Equal(t, openingKept{}, b.kept(ctx, t, alice.id))
		})
	}
}

func TestMayBe(t *testing.T) {
	t.Parallel()
	const standing = identity.PlaceActive
	for name, c := range map[string]struct {
		account store.VisitedAccount
		want    refusal.Reason
	}{
		"active":                    {store.VisitedAccount{Status: "active"}, ""},
		"from before there was one": {store.VisitedAccount{}, ""},
		"waiting to be closed":      {store.VisitedAccount{Status: "pending_deletion"}, ""},
		"invited":                   {store.VisitedAccount{Status: "invited"}, refusal.AccountNotActive},
		"deactivated":               {store.VisitedAccount{Status: "deactivated"}, refusal.AccountNotActive},
		"suspended":                 {store.VisitedAccount{Status: "suspended"}, refusal.AccountNotActive},
		"waiting for consent":       {store.VisitedAccount{Status: "pending_parental_consent"}, refusal.ParentalConsentRequired},
		"a word nobody knows":       {store.VisitedAccount{Status: "asleep"}, refusal.AccountNotActive},
		"merged":                    {store.VisitedAccount{Status: "active", MergedIntoUserID: "bob"}, refusal.AccountNotActive},
		"a company's, active":       {store.VisitedAccount{ManagedByTenantID: "acme", ManagedByStanding: standing, SetUpAtMs: 1}, ""},
		"a company's, paused":       {store.VisitedAccount{ManagedByTenantID: "acme", ManagedByStanding: identity.PlacePaused, SetUpAtMs: 1}, refusal.AccountNotActive},
		"a company's, suspended":    {store.VisitedAccount{ManagedByTenantID: "acme", ManagedByStanding: identity.PlaceSuspended, SetUpAtMs: 1}, refusal.AccountNotActive},
		"a company's, not set up":   {store.VisitedAccount{ManagedByTenantID: "acme", ManagedByStanding: standing}, refusal.AccountNotActive},
		"a company's, invited and not set up": {
			store.VisitedAccount{Status: "invited", ManagedByTenantID: "acme", ManagedByStanding: standing}, refusal.AccountNotActive,
		},
		"of a company out of action": {store.VisitedAccount{ManagedByTenantID: "acme", SetUpAtMs: 1}, refusal.AccountNotActive},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := mayBe(c.account)
			if c.want == "" {
				require.NoError(t, err)
				return
			}
			openingRefused(t, err, connect.CodeFailedPrecondition, c.want)
		})
	}

	t.Run("no person", func(t *testing.T) {
		t.Parallel()
		err := mayBe(store.VisitedAccount{Kind: identity.UserKindNonHuman, Status: "suspended"})
		openingRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanIdentitySignIn)
	})
}

func TestSpends(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		account store.VisitedAccount
		want    string
	}{
		"active":               {store.VisitedAccount{Status: "active"}, ""},
		"waiting to be closed": {store.VisitedAccount{Status: "pending_deletion"}, ""},
		"invited":              {store.VisitedAccount{Status: "invited"}, "account_suspended"},
		"deactivated":          {store.VisitedAccount{Status: "deactivated"}, "account_suspended"},
		"suspended":            {store.VisitedAccount{Status: "suspended"}, "account_suspended"},
		"waiting for consent":  {store.VisitedAccount{Status: "pending_parental_consent"}, "account_suspended"},
		"merged":               {store.VisitedAccount{Status: "active", MergedIntoUserID: "bob"}, "account_merged"},
		"merged and put away":  {store.VisitedAccount{Status: "deactivated", MergedIntoUserID: "bob"}, "account_merged"},
		"a company's, active": {
			store.VisitedAccount{ManagedByTenantID: "acme", ManagedByStanding: identity.PlaceActive, SetUpAtMs: 1}, "",
		},
		"a company's, switched off": {
			store.VisitedAccount{ManagedByTenantID: "acme", ManagedByStanding: identity.PlaceSuspended, SetUpAtMs: 1}, "account_suspended",
		},
		"no person": {store.VisitedAccount{Kind: identity.UserKindNonHuman, Status: "active"}, "account_suspended"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			why, ok := spends(c.account)
			assert.Equal(t, c.want, why)
			assert.Equal(t, c.want != "", ok)
			if ok {
				assert.Contains(t, identity.EndReasons, why)
				assert.Error(t, mayBe(c.account), "one that ends sessions lets nobody sign in")
			}
		})
	}
}

// An account that does not stand is asked what a new one is, and refused in the same words.
func TestPretendAsksWhatOpenAsks(t *testing.T) {
	t.Parallel()
	owes := identity.Refuse(connect.CodePermissionDenied, refusal.IdentityVerificationRequired, "Show who you are first.")
	u := &identity.User{ID: identity.NewID(), Name: "Alice Example", Kind: identity.UserKindHuman, Status: identity.StatusActive}
	var saw []identity.NewSession
	s := New(Deps{
		Settings: func(context.Context) (Settings, error) { return Settings{}, nil },
		Gates: []Gate{openingGate(func(who *identity.User, n identity.NewSession) error {
			assert.Same(t, u, who)
			saw = append(saw, n)
			return owes
		})},
	})
	require.ErrorIs(t, s.Enters(t.Context(), u), owes)
	in, err := s.Pretend(t.Context(), u)
	require.ErrorIs(t, err, owes)
	assert.Empty(t, in)
	asked := identity.NewSession{UserID: u.ID, NewAccount: true}
	assert.Equal(t, []identity.NewSession{asked, asked}, saw)
}

func TestPass(t *testing.T) {
	t.Parallel()
	alice := &identity.User{ID: "alice", Name: "Alice Example"}
	asked := func(set Settings, u *identity.User, gates ...Gate) *Service {
		return New(Deps{
			People:   openingHolders{users: map[string]*identity.User{"alice": u}},
			Settings: func(context.Context) (Settings, error) { return set, nil },
			Gates:    gates,
		})
	}
	answers := func(err error) Gate {
		return openingGate(func(*identity.User, identity.NewSession) error { return err })
	}
	proved := identity.NewSession{UserID: "alice", Proved: openingCode("home"), TenantID: "acme"}

	t.Run("all pass, and each sees what was proved", func(t *testing.T) {
		t.Parallel()
		var saw []identity.NewSession
		look := openingGate(func(u *identity.User, n identity.NewSession) error {
			assert.Equal(t, alice, u)
			saw = append(saw, n)
			return nil
		})
		require.NoError(t, asked(openingSettings(), alice, look, look).pass(t.Context(), openingVisitor(), proved))
		assert.Equal(t, []identity.NewSession{proved, proved}, saw)
	})

	t.Run("the first of two refusals is the answer", func(t *testing.T) {
		t.Parallel()
		first := identity.Refuse(connect.CodePermissionDenied, refusal.IdentityVerificationRequired, "show who you are first")
		second := identity.Refuse(connect.CodePermissionDenied, refusal.ProductAgeRestricted, "not at your age")
		err := asked(openingSettings(), alice, answers(nil), answers(first), answers(second)).pass(t.Context(), openingVisitor(), proved)
		assert.Same(t, first, err)
	})

	t.Run("a gate that cannot say is a fault", func(t *testing.T) {
		t.Parallel()
		err := asked(openingSettings(), alice, answers(errOpening)).pass(t.Context(), openingVisitor(), proved)
		require.ErrorIs(t, err, errOpening)
		openingFault(t, err)
	})

	t.Run("an account that is gone", func(t *testing.T) {
		t.Parallel()
		err := asked(openingSettings(), nil).pass(t.Context(), openingVisitor(), proved)
		openingRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
	})

	t.Run("a proved address", func(t *testing.T) {
		t.Parallel()
		set := openingSettings()
		set.ProvedAddress = true
		in := func(state string) func(v *store.Visiting) {
			return func(v *store.Visiting) { v.Identifiers[0].State = state }
		}
		for name, c := range map[string]struct {
			set  Settings
			at   store.Visiting
			want refusal.Reason
		}{
			"one is there":              {set, openingVisitor(), ""},
			"not proved yet":            {set, openingVisitor(in(identity.IdentifierUnproved)), refusal.EmailNotVerified},
			"under dispute":             {set, openingVisitor(in(identity.IdentifierSuspended)), refusal.EmailNotVerified},
			"taken back":                {set, openingVisitor(in(identity.IdentifierTakenBack)), ""},
			"none is left":              {set, openingVisitor(func(v *store.Visiting) { v.Identifiers = nil }), ""},
			"an account without a name": {set, openingVisitor(func(v *store.Visiting) { v.Identifiers, v.Account.IsAnonymous = nil, true }), ""},
			"where none is asked":       {openingSettings(), openingVisitor(in(identity.IdentifierUnproved)), ""},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				err := asked(c.set, alice).pass(t.Context(), c.at, proved)
				if c.want == "" {
					require.NoError(t, err)
					return
				}
				openingRefused(t, err, connect.CodeFailedPrecondition, c.want)
			})
		}
	})
}

// openingPhones keeps which numbers were used, and when.
type openingPhones struct {
	People
	used  map[string]int64
	fault error
}

func (p *openingPhones) PhoneUsed(_ context.Context, identifierID string, atMs int64) error {
	if p.fault != nil {
		return p.fault
	}
	p.used[identifierID] = atMs
	return nil
}

func TestNotePhones(t *testing.T) {
	t.Parallel()
	// phoned is Alice who proved her own number, used some days ago for the last time, and nothing else.
	phoned := func(daysAgo int64) func(v *store.Visiting) {
		return func(v *store.Visiting) {
			v.Identifiers = append(v.Identifiers, identity.Identifier{
				ID: "phone", UserID: "alice", Kind: identity.KindPhone, Value: "+15550100", Use: identity.ForSignIn,
				State: identity.IdentifierActive, LastUsedAtMs: openingStart - daysAgo*openingDay,
			})
			v.Proofs = []identity.SessionProof{openingProof(identity.WayPhoneCode, "phone", 60)}
		}
	}
	for name, c := range map[string]struct {
		at     store.Visiting
		proved []identity.SessionProof
		want   map[string]int64
	}{
		"an own phone, with the own space open": {
			openingVisitor(phoned(1)),
			[]identity.SessionProof{openingProof(identity.WayPhoneCode, "phone", 60)},
			map[string]int64{"phone": openingStart},
		},
		"an own phone that went quiet, with the own space closed": {
			openingVisitor(phoned(91)), []identity.SessionProof{openingProof(identity.WayPhoneCode, "phone", 60)}, map[string]int64{},
		},
		"an attached phone": {
			openingVisitor(phoned(1)), []identity.SessionProof{openingProof(identity.WayPhoneCode, "desk", 60)}, map[string]int64{},
		},
		"an address":         {openingVisitor(), []identity.SessionProof{openingProof(identity.WayEmailCode, "home", 60)}, map[string]int64{}},
		"a passkey":          {openingVisitor(), []identity.SessionProof{openingProof(identity.WayPasskey, "", 60)}, map[string]int64{}},
		"one that was there": {openingVisitor(phoned(1)), nil, map[string]int64{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			phones := &openingPhones{used: map[string]int64{}}
			require.NoError(t, New(Deps{People: phones}).notePhones(t.Context(), c.at, c.proved))
			assert.Equal(t, c.want, phones.used)
		})
	}

	t.Run("that cannot be written is a fault", func(t *testing.T) {
		t.Parallel()
		s := New(Deps{People: &openingPhones{fault: errOpening}})
		err := s.notePhones(t.Context(), openingVisitor(phoned(1)), []identity.SessionProof{openingProof(identity.WayPhoneCode, "phone", 0)})
		require.ErrorIs(t, err, errOpening)
		openingFault(t, err)
	})
}

func TestUseAttached(t *testing.T) {
	t.Parallel()
	by := func(way string, ids ...string) []identity.SessionProof {
		proved := make([]identity.SessionProof, len(ids))
		for i, id := range ids {
			proved[i] = openingProof(way, id, 0)
		}
		return proved
	}
	for name, c := range map[string]struct {
		proved []identity.SessionProof
		used   []string
		want   refusal.Reason
	}{
		"nothing":                          {},
		"an address of her own":            {proved: by(identity.WayEmailCode, "home")},
		"her password, by a name she had":  {proved: by(identity.WayPassword, "taken back")},
		"a passkey":                        {proved: by(identity.WayPasskey, "")},
		"a phone a company attached":       {proved: by(identity.WayPhoneCode, "desk"), used: []string{"alice with desk"}},
		"two, always in one order":         {proved: by(identity.WayPhoneCode, "spare", "desk"), used: []string{"alice with desk", "alice with spare"}},
		"one that two proofs name":         {proved: by(identity.WayPhoneCode, "desk", "desk"), used: []string{"alice with desk"}},
		"one that was taken off":           {proved: by(identity.WayPhoneCode, "gone"), want: refusal.AttachedOpensNoMore},
		"one that opens somebody else's":   {proved: by(identity.WayPhoneCode, "bob's"), want: refusal.AttachedOpensNoMore},
		"an address that was taken off":    {proved: by(identity.WayEmailCode, "gone"), want: refusal.AttachedOpensNoMore},
		"an account elsewhere, taken off":  {proved: by(identity.WayProvider, "gone"), want: refusal.AttachedOpensNoMore},
		"a company's sign-in, not of hers": {proved: by(identity.WayCompany, "gone"), want: refusal.AttachedOpensNoMore},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			attached := &openingUses{opens: map[string]string{"desk": "alice", "spare": "alice", "bob's": "bob"}}
			err := New(Deps{Attached: attached}).useAttached(t.Context(), openingVisitor(), c.proved)
			assert.Equal(t, c.used, attached.used)
			if c.want == "" {
				require.NoError(t, err)
				return
			}
			openingRefused(t, err, connect.CodeFailedPrecondition, c.want)
		})
	}

	t.Run("that cannot be written is a fault", func(t *testing.T) {
		t.Parallel()
		err := New(Deps{Attached: &openingUses{fault: errOpening}}).useAttached(t.Context(), openingVisitor(), by(identity.WayPhoneCode, "desk"))
		require.ErrorIs(t, err, errOpening)
		openingFault(t, err)
	})
}

func TestGotBack(t *testing.T) {
	t.Parallel()
	const hold = 7 * openingDay
	startedAt := func(ctx context.Context, t *testing.T, b *openingBench, id string) (ms int64) {
		t.Helper()
		require.NoError(t, b.db.QueryRow(ctx, `SELECT hold_started_at_ms FROM identifiers WHERE id = $1`, id).Scan(&ms))
		return ms
	}

	for name, c := range map[string]struct {
		started, runsFrom int64
	}{
		"the first time":                     {0, openingStart},
		"once more, while the hold runs":     {openingStart - openingHour, openingStart - openingHour},
		"again, after an earlier hold ended": {openingStart - hold, openingStart},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			alice := b.alice(ctx, t)
			recovery := b.address(ctx, t, alice.id, "alice@other.example", identity.ForRecovery)
			b.exec(ctx, t, `UPDATE identifiers SET hold_started_at_ms = $2 WHERE id = $1`, recovery, c.started)

			in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(recovery), Recovers: true})
			assert.Equal(t, c.runsFrom, startedAt(ctx, t, b, recovery))
			assert.Equal(t, strconv.FormatInt(c.runsFrom+hold, 10), b.teller.messages()["recovery_used of "+in.SID].Fields["until"])
			lines := b.lines(ctx, t, "login_success", alice.id)
			require.Len(t, lines, 1)
			assert.Contains(t, string(lines[0].Details), "credential_enrollment", "the line says that the session is in hold")
		})
	}

	t.Run("a sign-in of another kind begins no hold", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
		assert.Zero(t, startedAt(ctx, t, b, alice.home))
	})

	t.Run("a hold that cannot be begun is a fault", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		recovery := b.address(ctx, t, alice.id, "alice@other.example", identity.ForRecovery)
		b.d.People = openingNoHold{b.d.People}
		_, err := b.tries(ctx, identity.NewSession{UserID: alice.id, Proved: openingCode(recovery), Recovers: true})
		require.ErrorIs(t, err, errOpening)
		assert.Empty(t, b.teller.messages())
	})
}

// openingNoHold is people whose holds cannot be begun.
type openingNoHold struct{ People }

func (openingNoHold) Recovered(context.Context, string) (int64, error) { return 0, errOpening }

func TestTellRecovered(t *testing.T) {
	t.Parallel()

	t.Run("one message for the session, and the line", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			err := b.tellRecovered(ctx, "a session", alice.id, openingStart+openingDay)
			assert.Empty(t, b.teller.messages(), "nothing is sent before the transaction is through")
			return err
		}))
		assert.Equal(t, map[string]identity.Told{"recovery_used of a session": {
			ProjectID: identity.ProjectOf(ctx).ID, EventID: "a session", UserID: alice.id,
			Fields: map[string]string{"device": deviceName("phone"), "until": strconv.FormatInt(openingStart+openingDay, 10)},
		}}, b.teller.messages())
		lines := b.lines(ctx, t, "recovery_email_sign_in", alice.id)
		require.Len(t, lines, 1)
		assert.True(t, lines[0].Success)
		assert.Equal(t, alice.id, lines[0].Actor)
		assert.JSONEq(t, `{"sid":"a session"}`, string(lines[0].Details))
	})

	t.Run("sent twice for one session is one message", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		for range 2 {
			require.NoError(t, b.tellRecovered(ctx, "a session", alice.id, openingStart+openingDay))
		}
		assert.Len(t, b.teller.messages(), 1)
		require.NoError(t, b.tellRecovered(ctx, "another session", alice.id, openingStart+openingDay))
		assert.Len(t, b.teller.messages(), 2)
	})

	t.Run("a transaction that fails sends nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		err := b.db.InTx(ctx, func(ctx context.Context) error {
			require.NoError(t, b.tellRecovered(ctx, "a session", alice.id, openingStart+openingDay))
			return errOpening
		})
		require.ErrorIs(t, err, errOpening)
		assert.Empty(t, b.teller.messages())
		assert.Empty(t, b.lines(ctx, t, "recovery_email_sign_in", alice.id))
	})
}

func TestSignedIn(t *testing.T) {
	t.Parallel()
	acme := func(p openingHuman, change ...func(place *identity.Place)) []identity.Place {
		place := identity.Place{TenantID: p.acme, Name: "Acme", Domain: "acme.example", Role: identity.RoleMember}
		for _, c := range change {
			c(&place)
		}
		return []identity.Place{place}
	}
	// answered checks the tokens of an answer and returns the rest of it.
	answered := func(ctx context.Context, t *testing.T, b *openingBench, in identity.SignedIn) identity.SignedIn {
		t.Helper()
		assert.Equal(t, in.SID, b.says(t, in.AccessToken, in.ExpiresIn).SID)
		row, err := b.d.Renewals.ByHash(ctx, digestOf(in.RefreshToken))
		require.NoError(t, err)
		require.NotNil(t, row)
		assert.Equal(t, in.SID, row.SID)
		in.SID, in.AccessToken, in.RefreshToken = "", "", ""
		return in
	}

	t.Run("the own space", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home), NewAccount: true})
		assert.Equal(t, identity.SignedIn{
			UserID: alice.id, ExpiresIn: 1200, Opens: identity.OpensAccount, NewAccount: true, Places: acme(alice),
			OwnWays: 1, MarkedWays: 1,
		}, answered(ctx, t, b, in))
	})

	t.Run("companies only", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		in := answered(ctx, t, b, b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.work)}))
		require.Len(t, in.OwnSteps, 1, "it says how the own space opens")
		assert.NotContains(t, fmt.Sprint(in.OwnSteps), "home.example", "and not by which address")
		in.OwnSteps = nil
		assert.Equal(t, identity.SignedIn{
			UserID: alice.id, ExpiresIn: 300, Opens: identity.OpensTenants, Places: acme(alice),
			Own: identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: alice.home}}}, OwnWays: 1, MarkedWays: 1,
		}, in)
	})

	t.Run("companies only, and another company of theirs", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		b.member(ctx, t, b.company(ctx, t, "Beta", "beta.example"), alice.id, b.address(ctx, t, alice.id, "alice@beta.example", identity.ForSignIn))
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.work)})
		require.Len(t, in.Places, 1, "a way of one company tells nothing of the other")
		assert.Equal(t, "Acme", in.Places[0].Name)
	})

	t.Run("into a company", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home), TenantID: alice.acme})
		assert.Equal(t, alice.acme, b.says(t, in.AccessToken, 300).Tenant)
		assert.Equal(t, identity.SignedIn{
			UserID: alice.id, ExpiresIn: 300, Opens: identity.OpensAccount, Places: acme(alice), TenantID: alice.acme,
			OwnWays: 1, MarkedWays: 1,
		}, answered(ctx, t, b, in))
	})

	t.Run("into a company, where the server gives out no tokens for companies", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		b.set.TenantTokens = false
		alice := b.aliceAtAcme(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home), TenantID: alice.acme})
		assert.Empty(t, in.TenantID)
		assert.Empty(t, b.says(t, in.AccessToken, in.ExpiresIn).TenantRole, "the token is for no company")
		assert.Len(t, in.Places, 1, "and she still sees where she belongs")
	})

	t.Run("a company that asks for more", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		b.passkey(ctx, t, alice.id)
		b.asks(ctx, t, alice.acme, `{"two_steps":true}`)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home), TenantID: alice.acme})
		passkey := identity.Need{Way: identity.WayPasskey}
		assert.Equal(t, identity.SignedIn{
			UserID: alice.id, ExpiresIn: 1200, Opens: identity.OpensAccount, OwnWays: 2, MarkedWays: 1,
			Places: acme(alice, func(place *identity.Place) {
				place.Door = door.MoreProofNeeded
				place.Missing, place.Steps = identity.Missing{{passkey}}, []identity.Step{{{Need: passkey}}}
			}),
		}, answered(ctx, t, b, in))
	})

	t.Run("a company they have no place in reads as if none was named", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		beta := b.company(ctx, t, "Beta", "beta.example")
		named := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home), TenantID: beta})
		none := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
		says, saysNone := b.says(t, named.AccessToken, 1200), b.says(t, none.AccessToken, 1200)
		says.SID, saysNone.SID = "", ""
		assert.Equal(t, saysNone, says)
		assert.Equal(t, answered(ctx, t, b, none), answered(ctx, t, b, named))
	})

	t.Run("an account that is all one company's", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.madeByAcme(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.work)})
		assert.Equal(t, identity.SignedIn{
			UserID: alice.id, ExpiresIn: 60, Opens: identity.OpensAccount, Places: acme(alice), MarkedWays: 1,
			HeldByTenantID: alice.acme,
		}, answered(ctx, t, b, in))
	})

	t.Run("a session that is not there is a fault", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		err := b.db.InTx(ctx, func(ctx context.Context) error {
			_, err := b.signedIn(ctx, "no session", "", false)
			return err
		})
		openingFault(t, err)
	})
}

func TestSummary(t *testing.T) {
	t.Parallel()
	acme := []identity.Place{{TenantID: "acme", Role: identity.RoleMember}}
	onlyWork := func(v *store.Visiting) { v.Identifiers = v.Identifiers[1:] }
	atWork := openingProved(openingProof(identity.WayEmailCode, "work", 30))
	for name, c := range map[string]struct {
		who  []func(v *store.Visiting)
		want identity.SignedIn
	}{
		"own space open": {nil, identity.SignedIn{Opens: "account", Places: acme, OwnWays: 1, MarkedWays: 1}},
		"own space closed": {[]func(v *store.Visiting){atWork}, identity.SignedIn{
			Opens: "tenants", Places: acme, OwnWays: 1, MarkedWays: 1,
			Own: identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: "home"}}},
		}},
		"held by one company": {[]func(v *store.Visiting){onlyWork, atWork}, identity.SignedIn{
			Opens: "account", Places: acme, MarkedWays: 1, HeldByTenantID: "acme", NeedsAddress: true,
		}},
		"own ways and marked ones": {[]func(v *store.Visiting){func(v *store.Visiting) {
			v.Credentials = []identity.Credential{{Kind: door.HeldPassword}, {Kind: door.HeldPasskey, ID: "key"}}
			v.UnderTenant = []identity.CredentialUnderTenant{{UserID: "alice", Kind: door.HeldPasskey, CredentialID: "key", TenantID: "acme"}}
		}}, identity.SignedIn{Opens: "account", Places: acme, OwnWays: 2, MarkedWays: 2}},
		"needs an address": {[]func(v *store.Visiting){onlyWork, openingHas(door.HeldPassword)}, identity.SignedIn{
			Opens: "tenants", Places: acme, OwnWays: 1, MarkedWays: 1, NeedsAddress: true,
			Own: identity.Missing{{{Way: identity.WayPassword}}},
		}},
		"an account a company made does not": {[]func(v *store.Visiting){onlyWork, atWork, func(v *store.Visiting) {
			v.Account.ManagedByTenantID, v.Account.ManagedByStanding, v.Account.SetUpAtMs = "acme", identity.PlaceActive, 1
		}}, identity.SignedIn{Opens: "account", Places: acme, MarkedWays: 1, HeldByTenantID: "acme"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			who := append([]func(v *store.Visiting){openingAtAcme}, c.who...)
			all := []store.Visiting{openingVisitor(append(slices.Clone(who), openingAtNoDoor)...), openingVisitor(who...)}
			c.want.UserID, c.want.SID = "alice", "session"
			assert.Equal(t, c.want, summary(all, false))
		})
	}

	t.Run("no company", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, identity.SignedIn{UserID: "alice", SID: "session", Opens: "account", OwnWays: 1},
			summary([]store.Visiting{openingVisitor()}, false))
	})
}

func TestNeedsAddress(t *testing.T) {
	t.Parallel()
	onlyWork := func(v *store.Visiting) { v.Identifiers = v.Identifiers[1:] }
	account := func(change func(a *store.VisitedAccount)) func(v *store.Visiting) {
		return func(v *store.Visiting) { change(&v.Account) }
	}
	for name, c := range map[string]struct {
		who  []func(v *store.Visiting)
		want bool
	}{
		"an address of their own":                 {nil, false},
		"one of their own and a company's":        {[]func(v *store.Visiting){openingAtAcme}, false},
		"a company's alone":                       {[]func(v *store.Visiting){openingAtAcme, onlyWork}, true},
		"a company's, and a password":             {[]func(v *store.Visiting){openingAtAcme, onlyWork, openingHas(door.HeldPassword)}, true},
		"a company's, and one for recovery alone": {[]func(v *store.Visiting){openingAtAcme, onlyWork, openingInHold}, true},
		"one of their own under dispute": {[]func(v *store.Visiting){openingAtAcme, func(v *store.Visiting) {
			v.Identifiers[0].State = identity.IdentifierSuspended
		}}, true},
		"a passkey and no address": {[]func(v *store.Visiting){openingHas(door.HeldPasskey), func(v *store.Visiting) {
			v.Identifiers = nil
		}}, false},
		"nothing at all": {[]func(v *store.Visiting){func(v *store.Visiting) { v.Identifiers = nil }}, true},
		"an account a company made": {[]func(v *store.Visiting){openingAtAcme, onlyWork, account(func(a *store.VisitedAccount) {
			a.ManagedByTenantID = "acme"
		})}, false},
		"a child's": {[]func(v *store.Visiting){openingAtAcme, onlyWork, account(func(a *store.VisitedAccount) {
			a.HasGuardian = true
		})}, false},
		"one without a name": {[]func(v *store.Visiting){account(func(a *store.VisitedAccount) {
			a.IsAnonymous = true
		}), func(v *store.Visiting) { v.Identifiers = nil }}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, needsAddress(openingVisitor(c.who...), false))
		})
	}

	t.Run("where the project wants everybody to have one", func(t *testing.T) {
		t.Parallel()
		none := func(v *store.Visiting) { v.Identifiers = nil }
		made := account(func(a *store.VisitedAccount) { a.ManagedByTenantID = "acme" })
		assert.True(t, needsAddress(openingVisitor(openingHas(door.HeldPasskey), none), true), "a passkey and no address")
		assert.False(t, needsAddress(openingVisitor(), true), "an address of their own")
		number := func(v *store.Visiting) {
			v.Identifiers = []identity.Identifier{{
				ID: "phone", UserID: "alice", Kind: identity.KindPhone, Value: "+15550100", Use: identity.ForSignIn,
				State: identity.IdentifierActive, ProvedAtMs: 1,
			}}
		}
		assert.False(t, needsAddress(openingVisitor(number), true), "a number of their own")
		assert.False(t, needsAddress(openingVisitor(openingHas(door.HeldPasskey), none, made), true), "an account a company made")
	})
}

func TestRenewal(t *testing.T) {
	t.Parallel()
	s := New(Deps{Now: func() int64 { return openingStart }})
	from := func(t *testing.T, agent string) context.Context {
		t.Helper()
		ctx := identity.WithProject(t.Context(), identity.Project{ID: "project"})
		return identity.WithCaller(ctx, identity.Caller{Network: "192.0.2.7", UserAgent: agent})
	}

	t.Run("the row has the digest and never the token", func(t *testing.T) {
		t.Parallel()
		token, row, err := s.renewal(from(t, "phone"), openingSettings(), "session", "alice", openingStart-openingDay)
		require.NoError(t, err)
		random, err := base64.RawURLEncoding.DecodeString(token)
		require.NoError(t, err)
		assert.Len(t, random, 32)
		assert.NotEmpty(t, row.ID)
		assert.Equal(t, store.RefreshTokenRow{
			ID: row.ID, ProjectID: "project", TokenHash: digestOf(token), UserID: "alice", DeviceName: deviceName("phone"),
			IPAddress: "192.0.2.7", UserAgent: "phone", ExpiresAtMs: openingStart + 30*openingDay, CreatedAtMs: openingStart,
			LastUsedAtMs: openingStart, SessionStartedAtMs: openingStart - openingDay, SID: "session", IssuedFor: new(string),
		}, row)
		assert.NotContains(t, fmt.Sprintf("%+v", row), token)
	})

	t.Run("two are different", func(t *testing.T) {
		t.Parallel()
		first, one, err := s.renewal(from(t, "phone"), openingSettings(), "session", "alice", openingStart)
		require.NoError(t, err)
		second, other, err := s.renewal(from(t, "phone"), openingSettings(), "session", "alice", openingStart)
		require.NoError(t, err)
		assert.NotEqual(t, first, second)
		assert.NotEqual(t, one.ID, other.ID)
		assert.NotEqual(t, one.TokenHash, other.TokenHash)
	})

	t.Run("a long agent is cut", func(t *testing.T) {
		t.Parallel()
		_, row, err := s.renewal(from(t, strings.Repeat("a", 5000)), openingSettings(), "session", "alice", openingStart)
		require.NoError(t, err)
		assert.Equal(t, strings.Repeat("a", 512), row.UserAgent)
	})

	t.Run("the lifetime is the project's", func(t *testing.T) {
		t.Parallel()
		set := openingSettings()
		set.RenewSeconds = 90
		_, row, err := s.renewal(from(t, "phone"), set, "session", "alice", openingStart)
		require.NoError(t, err)
		assert.Equal(t, openingStart+90*openingSecond, row.ExpiresAtMs)
	})
}
