package session

import (
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestAdd(t *testing.T) {
	t.Parallel()

	t.Run("a second step opens the company", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		b.authenticator(ctx, t, alice.id)
		b.asks(ctx, t, alice.acme, `{"two_steps":true}`)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home), TenantID: alice.acme})
		require.Empty(t, in.TenantID)

		b.clock.Store(openingStart + 60*openingSecond)
		token, err := b.Add(ctx, in.SID, []identity.SessionProof{{AttemptID: "attempt", Way: identity.WayAuthenticator}}, alice.acme)
		require.NoError(t, err)
		assert.Equal(t, alice.acme, token.TenantID)
		assert.Equal(t, identity.OpensAccount, token.Opens)
		assert.EqualValues(t, 300, token.ExpiresIn)
		claims := b.says(t, token.AccessToken, 300)
		assert.Equal(t, in.SID, claims.SID, "it is the same session")
		assert.Equal(t, alice.acme, claims.Tenant)
		assert.Equal(t, []string{"otp", "email", "mfa"}, claims.AMR)
		assert.Equal(t, openingStart/1000+60, claims.AuthTime)

		assert.Equal(t, openingKept{Sessions: 1, Proofs: 2, Tokens: 1, In: 1}, b.kept(ctx, t, alice.id))
		assert.Len(t, b.lines(ctx, t, "entered", alice.id), 1)
	})

	t.Run("it opens the own space", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.work)})
		require.Equal(t, identity.OpensTenants, in.Opens)

		token, err := b.Add(ctx, in.SID, openingCode(alice.home), "")
		require.NoError(t, err)
		assert.Equal(t, identity.OpensAccount, token.Opens)
		assert.Empty(t, token.TenantID)
		assert.Empty(t, b.says(t, token.AccessToken, 1200).Purpose, "it is no longer a ticket to pick a company with")
	})

	t.Run("it opens nothing yet", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		b.asks(ctx, t, alice.acme, `{"two_steps":true}`)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})

		token, err := b.Add(ctx, in.SID, openingCode(alice.work), alice.acme)
		require.NoError(t, err)
		assert.Empty(t, token.TenantID, "the token is the one for no company")
		assert.Equal(t, "default", b.says(t, token.AccessToken, 1200).Tenant)
		assert.Empty(t, b.lines(ctx, t, "entered", alice.id))
		assert.Equal(t, 2, b.kept(ctx, t, alice.id).Proofs, "and what was proved is kept")
	})

	t.Run("the same proof twice", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
		proved := openingCode(alice.work)
		for range 2 {
			token, err := b.Add(ctx, in.SID, proved, alice.acme)
			require.NoError(t, err)
			assert.Equal(t, alice.acme, token.TenantID)
		}
		assert.Equal(t, 2, b.kept(ctx, t, alice.id).Proofs)
		assert.Len(t, b.lines(ctx, t, "entered", alice.id), 1, "they came in once")
	})

	t.Run("for no company", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
		token, err := b.Add(ctx, in.SID, openingCode(alice.work), "")
		require.NoError(t, err)
		assert.Empty(t, token.TenantID, "nobody is brought into a company they did not ask for")
		visit, err := storetest.Visit(ctx, b.db, in.SID, alice.acme)
		require.NoError(t, err)
		assert.Nil(t, visit)
	})

	t.Run("a passkey added to a session that a company's code opened opens the own space", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.work), TenantID: alice.acme})
		require.Equal(t, identity.OpensTenants, in.Opens)

		passkey := identity.SessionProof{AttemptID: "attempt", Way: identity.WayPasskey, CredentialID: b.passkey(ctx, t, alice.id), TwoSteps: true}
		token, err := b.Add(ctx, in.SID, []identity.SessionProof{passkey}, "")
		require.NoError(t, err)
		assert.Equal(t, identity.OpensAccount, token.Opens)
	})

	t.Run("a phone is noted as used", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		phone := b.phone(ctx, t, alice.id, "+15550100", openingStart-openingDay)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
		_, err := b.Add(ctx, in.SID, []identity.SessionProof{{AttemptID: "attempt", IdentifierID: phone, Way: identity.WayPhoneCode}}, "")
		require.NoError(t, err)
		var usedAtMs int64
		require.NoError(t, b.db.QueryRow(ctx, `SELECT last_used_at_ms FROM identifiers WHERE id = $1`, phone).Scan(&usedAtMs))
		assert.Equal(t, openingStart, usedAtMs)
	})

	t.Run("an ended session", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
		require.NoError(t, b.Session(ctx, in.SID, identity.End{Why: "signed_out", By: alice.id}))
		before := b.kept(ctx, t, alice.id)
		for name, sid := range map[string]string{"ended": in.SID, "never there": "no session"} {
			token, err := b.Add(ctx, sid, openingCode(alice.home), "")
			openingRefused(t, err, connect.CodeUnauthenticated, refusal.SessionOver)
			assert.Empty(t, token, name)
		}
		assert.Equal(t, before, b.kept(ctx, t, alice.id))
	})

	for name, so := range map[string]string{
		"an account that was suspended meanwhile": `status = 'suspended'`,
		"an account that was merged meanwhile":    `merged_into_user_id = 'another'`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			alice := b.aliceAtAcme(ctx, t)
			in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
			b.exec(ctx, t, `UPDATE users SET `+so+` WHERE id = $1`, alice.id)

			token, err := b.Add(ctx, in.SID, openingCode(alice.work), alice.acme)

			openingRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
			assert.Equal(t, identity.Whom{UserID: alice.id, SID: in.SID}, enteringAbout(t, err))
			assert.Empty(t, token)
			assert.Equal(t, 1, b.kept(ctx, t, alice.id).Proofs, "what was proved for it is not kept")
			assert.Len(t, b.lines(ctx, t, auditRefused, alice.id), 1, "the line stays though the rest is undone")
		})
	}

	t.Run("a proof of another account", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		bob := identity.NewID()
		b.exec(ctx, t, `INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms)
			VALUES ($1, $2, 'Bob Example', $3, $3)`, bob, identity.ProjectOf(ctx).ID, openingStart-1)
		bobs := b.address(ctx, t, bob, "bob@home.example", identity.ForSignIn)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})

		token, err := b.Add(ctx, in.SID, openingCode(bobs), "")
		openingRefused(t, err, connect.CodeFailedPrecondition, refusal.AttachedOpensNoMore)
		assert.Empty(t, token)
		assert.Equal(t, 1, b.kept(ctx, t, alice.id).Proofs, "and it is not kept")
	})

	t.Run("a phone a company attached", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t, openingMost)
		alice := b.aliceAtAcme(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
		proved := []identity.SessionProof{{AttemptID: "attempt", IdentifierID: "desk", Way: identity.WayPhoneCode}}

		_, err := b.Add(ctx, in.SID, proved, "")
		openingRefused(t, err, connect.CodeFailedPrecondition, refusal.AttachedOpensNoMore)
		assert.Equal(t, 1, b.kept(ctx, t, alice.id).Proofs, "one that was taken off since adds nothing")

		// Another connection can lock a row only while this call does not hold it.
		held := func(table, column, id string) bool {
			_, err := b.db.Exec(ctx, `SELECT 1 FROM `+table+` WHERE `+column+` = $1 FOR UPDATE NOWAIT`, id)
			return err != nil
		}
		var account, session bool
		b.attached.opens["desk"] = alice.id
		b.attached.asked = func() { account, session = held("users", "id", alice.id), held("sessions", "sid", in.SID) }
		_, err = b.Add(ctx, in.SID, proved, "")
		require.NoError(t, err)
		assert.Equal(t, 2, b.kept(ctx, t, alice.id).Proofs)
		assert.True(t, account, "nobody takes the account away meanwhile")
		assert.False(t, session, "whoever takes the phone off holds it and waits for the session, so the session comes after it")
	})

	t.Run("its token cannot be signed", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
		b.key.fault = errOpening
		token, err := b.Add(ctx, in.SID, openingCode(alice.work), alice.acme)
		require.ErrorIs(t, err, errOpening)
		openingFault(t, err)
		assert.Empty(t, token)
		assert.Equal(t, 1, b.kept(ctx, t, alice.id).Proofs, "whoever tries again finds nothing half done")
		assert.Empty(t, b.lines(ctx, t, "entered", alice.id))
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
		proved := openingCode(alice.work)
		tokens, errs := make([]identity.Token, 2), make([]error, 2)
		adds := func(n int) func() {
			return func() { tokens[n], errs[n] = b.Add(ctx, in.SID, proved, alice.acme) }
		}
		openingAtOnce(adds(0), adds(1))
		for n := range tokens {
			require.NoError(t, errs[n])
			assert.Equal(t, alice.acme, tokens[n].TenantID)
		}
		assert.Equal(t, 2, b.kept(ctx, t, alice.id).Proofs)
		assert.Len(t, b.lines(ctx, t, "entered", alice.id), 1)
	})

	t.Run("and the end of the account at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t, openingMost)
		alice := b.aliceAtAcme(ctx, t)
		for round := range openingRounds {
			b.exec(ctx, t, `UPDATE users SET status = 'active' WHERE id = $1`, alice.id)
			in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
			var added, suspended error
			openingAtOnce(
				func() { _, added = b.Add(ctx, in.SID, openingCode(alice.work), alice.acme) },
				func() { suspended = b.suspends(ctx, alice.id) },
			)

			require.NoError(t, suspended, "round %d", round)
			if added != nil {
				require.Contains(t, []refusal.Reason{refusal.SessionOver, refusal.AccountNotActive}, reasonOf(added), "round %d", round)
			}
			live, err := storetest.LiveSessions(ctx, b.db, alice.id)
			require.NoError(t, err)
			require.Empty(t, live, "round %d", round)
		}
	})
}

func TestAgain(t *testing.T) {
	t.Parallel()

	t.Run("the same session with another token", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.aliceAtAcme(ctx, t)
		first := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home), NewAccount: true})
		b.clock.Store(openingStart + 60*openingSecond)
		second, err := b.Again(ctx, first.SID)
		require.NoError(t, err)

		assert.NotEqual(t, first.RefreshToken, second.RefreshToken)
		says, saysAgain := b.says(t, first.AccessToken, 1200), b.says(t, second.AccessToken, 1200)
		assert.Equal(t, says, saysAgain)
		row, err := b.d.Renewals.ByHash(ctx, digestOf(second.RefreshToken))
		require.NoError(t, err)
		require.NotNil(t, row)
		assert.Equal(t, openingStart, row.SessionStartedAtMs, "it is no younger for being asked twice")
		first.AccessToken, first.RefreshToken, first.NewAccount = "", "", false
		second.AccessToken, second.RefreshToken = "", ""
		assert.Equal(t, first, second)
		assert.Equal(t, openingKept{Sessions: 1, Proofs: 1, Tokens: 2, In: 1}, b.kept(ctx, t, alice.id))
	})

	for name, usesSecond := range map[string]bool{
		"the first is used: the second is over": false,
		"the second is used: the first is over": true,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			alice := b.alice(ctx, t)
			in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
			again, err := b.Again(ctx, in.SID)
			require.NoError(t, err)
			used, other := in.RefreshToken, again.RefreshToken
			if usesSecond {
				used, other = other, used
			}

			renewed, err := b.Renew(ctx, Renewal{Token: used})
			require.NoError(t, err)
			_, err = b.Renew(ctx, Renewal{Token: other})
			openingRefused(t, err, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
			_, err = b.Renew(ctx, Renewal{Token: renewed.RefreshToken})
			require.NoError(t, err, "and the session goes on with the one that was used")
		})
	}

	for name, why := range map[string]string{
		"an ended session": "signed_out",
		"a session that was closed by an admin meanwhile": "by_staff",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOpeningBench(t)
			alice := b.alice(ctx, t)
			in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
			require.NoError(t, b.Session(ctx, in.SID, identity.End{Why: why, By: "somebody"}))
			before := b.kept(ctx, t, alice.id)
			again, err := b.Again(ctx, in.SID)
			openingRefused(t, err, connect.CodeUnauthenticated, refusal.SessionOver)
			assert.Empty(t, again)
			assert.Equal(t, before, b.kept(ctx, t, alice.id))
		})
	}

	t.Run("an account that was suspended meanwhile", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice := b.alice(ctx, t)
		in := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
		b.exec(ctx, t, `UPDATE users SET status = 'suspended' WHERE id = $1`, alice.id)
		again, err := b.Again(ctx, in.SID)
		openingRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
		assert.Empty(t, again)
	})
}

func TestWould(t *testing.T) {
	t.Parallel()
	b, ctx := newOpeningBench(t)
	alice := b.aliceAtAcme(ctx, t)
	beta := b.company(ctx, t, "Beta", "beta.example")
	home := identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: alice.home}}}

	t.Run("opens the own space", func(t *testing.T) {
		own, company, heldBy, err := b.Would(ctx, alice.id, openingCode(alice.home), alice.acme)
		require.NoError(t, err)
		assert.Empty(t, own)
		assert.Empty(t, company)
		assert.Empty(t, heldBy)
	})

	t.Run("opens the company", func(t *testing.T) {
		own, company, heldBy, err := b.Would(ctx, alice.id, openingCode(alice.work), alice.acme)
		require.NoError(t, err)
		assert.Equal(t, home, own)
		assert.Empty(t, company)
		assert.Empty(t, heldBy)
	})

	t.Run("nothing proved", func(t *testing.T) {
		own, company, _, err := b.Would(ctx, alice.id, nil, alice.acme)
		require.NoError(t, err)
		assert.Equal(t, home, own)
		assert.NotEmpty(t, company)
		assert.False(t, door.IsNever(company))
	})

	t.Run("no company asked", func(t *testing.T) {
		own, company, _, err := b.Would(ctx, alice.id, openingCode(alice.work), "")
		require.NoError(t, err)
		assert.Equal(t, home, own)
		assert.Nil(t, company)
	})

	t.Run("no place there", func(t *testing.T) {
		for _, tenantID := range []string{beta, "no company"} {
			own, company, _, err := b.Would(ctx, alice.id, openingCode(alice.home), tenantID)
			require.NoError(t, err)
			assert.Empty(t, own)
			assert.Equal(t, door.Never(), company, "it reads the same whether the company is there or not")
		}
	})

	t.Run("a second step missing", func(t *testing.T) {
		b.asks(ctx, t, alice.acme, `{"two_steps":true}`)
		own, company, _, err := b.Would(ctx, alice.id, openingCode(alice.home), alice.acme)
		require.NoError(t, err)
		assert.Empty(t, own)
		assert.Equal(t, identity.Missing{{
			{Way: identity.WayPasskey, Add: true}, {Way: identity.WayAuthenticator, Add: true},
		}}, company)
	})

	t.Run("an account one company holds", func(t *testing.T) {
		b, ctx := newOpeningBench(t)
		alice := b.madeByAcme(ctx, t)
		own, company, heldBy, err := b.Would(ctx, alice.id, openingCode(alice.work), alice.acme)
		require.NoError(t, err)
		assert.Empty(t, own)
		assert.Empty(t, company)
		assert.Equal(t, alice.acme, heldBy)
	})

	t.Run("an account that is gone is a fault", func(t *testing.T) {
		_, _, _, err := b.Would(ctx, "nobody", openingCode(alice.home), "")
		require.ErrorIs(t, err, errGone)
	})

	assert.Equal(t, openingKept{}, b.kept(ctx, t, alice.id), "nothing was written")
	assert.Empty(t, b.lines(ctx, t, "entered", alice.id))
}

func TestPretend(t *testing.T) {
	t.Parallel()
	b, ctx := newOpeningBench(t)
	proved := []identity.SessionProof{{AttemptID: "attempt", Way: identity.WayPassword}}
	in := b.opens(ctx, t, identity.NewSession{UserID: b.newAccount(ctx, t), Proved: proved, NewAccount: true})
	nobody := identity.NewID()
	pretended, err := b.Pretend(ctx, &identity.User{ID: nobody, Kind: identity.UserKindHuman, Status: identity.StatusActive})
	require.NoError(t, err)

	assert.Equal(t, nobody, pretended.UserID)
	assert.NotEmpty(t, pretended.SID)
	assert.Equal(t, openingNames(t, in.AccessToken), openingNames(t, pretended.AccessToken))
	says, saysPretended := b.says(t, in.AccessToken, in.ExpiresIn), b.says(t, pretended.AccessToken, pretended.ExpiresIn)
	assert.Equal(t, nobody, saysPretended.Sub)
	assert.Equal(t, pretended.SID, saysPretended.SID)
	says.Sub, says.SID, saysPretended.Sub, saysPretended.SID = "", "", "", ""
	assert.Equal(t, says, saysPretended)

	_, err = b.Renew(ctx, Renewal{Token: pretended.RefreshToken})
	openingRefused(t, err, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	assert.Equal(t, openingKept{}, b.kept(ctx, t, nobody), "nothing was written")

	in.UserID, in.SID, in.AccessToken, in.RefreshToken = "", "", "", ""
	pretended.UserID, pretended.SID, pretended.AccessToken, pretended.RefreshToken = "", "", "", ""
	assert.Equal(t, in, pretended)
}

func TestProofRows(t *testing.T) {
	t.Parallel()
	const now = openingStart
	proof := func(attemptID, identifierID, way string, atMs int64) identity.SessionProof {
		return identity.SessionProof{AttemptID: attemptID, IdentifierID: identifierID, Way: way, ProvedAtMs: atMs}
	}
	kept := func(attemptID, identifierID, way string, atMs int64) identity.SessionProof {
		p := proof(attemptID, identifierID, way, atMs)
		p.ProjectID, p.SID = "project", "session"
		return p
	}
	asTwoSteps := func(p identity.SessionProof) identity.SessionProof {
		p.TwoSteps = true
		return p
	}
	for name, c := range map[string]struct{ proved, want []identity.SessionProof }{
		"nothing": {nil, []identity.SessionProof{}},
		"filled in": {
			[]identity.SessionProof{proof("", "", identity.WayPassword, 0)},
			[]identity.SessionProof{kept("session", "", identity.WayPassword, now)},
		},
		"as it was proved": {
			[]identity.SessionProof{proof("attempt", "home", identity.WayEmailCode, now-openingHour)},
			[]identity.SessionProof{kept("attempt", "home", identity.WayEmailCode, now-openingHour)},
		},
		"a proof from the future": {
			[]identity.SessionProof{proof("attempt", "home", identity.WayEmailCode, now+openingSecond)},
			[]identity.SessionProof{kept("attempt", "home", identity.WayEmailCode, now)},
		},
		"a provider's account and the address it speaks for are two": {
			[]identity.SessionProof{proof("attempt", "account", identity.WayProvider, now), proof("attempt", "home", identity.WayProvider, now)},
			[]identity.SessionProof{kept("attempt", "account", identity.WayProvider, now), kept("attempt", "home", identity.WayProvider, now)},
		},
		"two attempts at one address are two": {
			[]identity.SessionProof{proof("one", "home", identity.WayEmailCode, now), proof("other", "home", identity.WayEmailCode, now)},
			[]identity.SessionProof{kept("one", "home", identity.WayEmailCode, now), kept("other", "home", identity.WayEmailCode, now)},
		},
		"the same twice is one": {
			[]identity.SessionProof{proof("attempt", "home", identity.WayEmailCode, now-1), proof("attempt", "home", identity.WayEmailCode, now)},
			[]identity.SessionProof{kept("attempt", "home", identity.WayEmailCode, now-1)},
		},
		"the same twice, of which one is two steps": {
			[]identity.SessionProof{proof("attempt", "work", identity.WayCompany, now), asTwoSteps(proof("attempt", "work", identity.WayCompany, now))},
			[]identity.SessionProof{asTwoSteps(kept("attempt", "work", identity.WayCompany, now))},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			given := slices.Clone(c.proved)
			assert.Equal(t, c.want, proofRows("project", "session", c.proved, now))
			assert.Equal(t, given, c.proved, "the slice given is not changed")
		})
	}
}
