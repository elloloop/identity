package proof

import (
	"context"
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// newcomerHuman is somebody as a company's own sign-in names them.
func newcomerHuman(subject string) identity.Name {
	return identity.Name{Kind: identity.KindCompany, Value: subject, Source: "connection-1"}
}

// newcomerService is a company whose sign-in has had one provider for three days, and alice, who came in by it a day ago.
// It now names somebody new with her address.
func newcomerService(t *testing.T) (*Service, *finishWorld, context.Context, string) {
	t.Helper()
	s, w, ctx := finishService(t)
	w.controllers[finishDomain] = finishCompany(finishTenant, finishDomain, olderNow-4*olderDay)
	w.connections[finishTenant] = []identity.SignInConnection{{ID: "connection-1", State: connectionOn}}
	w.since["connection-1"] = olderNow - 3*olderDay
	w.right[identity.WayCompany+" code-1"] = identity.Proven{
		Source: "connection-1", Names: []identity.Name{newcomerHuman("somebody-new"), olderAddress(finishAlice)},
	}
	alice := w.person(ctx, t, olderAddress(finishAlice), newcomerHuman("alice"))
	w.places[finishPlace(finishTenant, alice)] = identity.TenantMembership{TenantID: finishTenant, UserID: alice}
	return s, w, ctx, alice
}

func TestSomebodyNewComesWithAnAddress(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		set   func(ctx context.Context, w *finishWorld, alice string)
		opens bool
	}{
		"whose holder came in by the same sign-in": {},
		"whose holder was named by it and never came in since": {
			set: func(ctx context.Context, w *finishWorld, alice string) {
				_, err := w.db.Exec(ctx, `UPDATE identifiers SET last_used_at_ms = 0, proved_at_ms = $2 WHERE user_id = $1`,
					alice, olderNow-3*olderDay)
				require.NoError(t, err)
			},
		},
		"after the company moved to another provider": {
			set:   func(_ context.Context, w *finishWorld, _ string) { w.since["connection-1"] = olderNow - finishHour },
			opens: true,
		},
		"after such a move, and the holder's place ended": {
			set: func(_ context.Context, w *finishWorld, alice string) {
				w.since["connection-1"] = olderNow - finishHour
				w.out[finishPlace(finishTenant, alice)] = true
			},
		},
		"after such a move, and the holder's place ran out": {
			set: func(_ context.Context, w *finishWorld, alice string) {
				w.since["connection-1"] = olderNow - finishHour
				w.places[finishPlace(finishTenant, alice)] = identity.TenantMembership{EndsAtMs: olderNow}
			},
		},
		"after such a move, and the holder's place was ended": {
			set: func(_ context.Context, w *finishWorld, alice string) {
				w.since["connection-1"] = olderNow - finishHour
				w.places[finishPlace(finishTenant, alice)] = identity.TenantMembership{PausedReason: identity.PausedEnded}
			},
		},
		"after such a move, and the holder's place ends one day": {
			set: func(_ context.Context, w *finishWorld, alice string) {
				w.since["connection-1"] = olderNow - finishHour
				w.places[finishPlace(finishTenant, alice)] = identity.TenantMembership{EndsAtMs: olderNow + olderDay}
			},
			opens: true,
		},
		"after such a move, and the holder never had a place": {
			set: func(_ context.Context, w *finishWorld, alice string) {
				w.since["connection-1"] = olderNow - finishHour
				delete(w.places, finishPlace(finishTenant, alice))
			},
			opens: true,
		},
		"after such a move, and no company has the domain any more": {
			set: func(_ context.Context, w *finishWorld, _ string) {
				w.since["connection-1"] = olderNow - finishHour
				delete(w.controllers, finishDomain)
			},
		},
		"whose holder came in by another sign-in of the company": {
			set: func(ctx context.Context, w *finishWorld, alice string) {
				_, err := w.db.Exec(ctx, `UPDATE identifiers SET source = 'connection-2' WHERE user_id = $1 AND source <> ''`, alice)
				require.NoError(t, err)
			},
			opens: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx, alice := newcomerService(t)
			if tt.set != nil {
				tt.set(ctx, w, alice)
			}
			before := w.names(ctx, t, alice)
			id := w.begins(ctx, t, finishByCompany())
			if tt.opens {
				in, _ := finishSignedIn(ctx, t, s, w, finishRedirect(id))
				assert.Equal(t, alice, in.UserID)
				assert.Len(t, w.names(ctx, t, alice), len(before)+1)
				assert.Contains(t, w.names(ctx, t, alice), "company somebody-new active")
				assert.Empty(t, w.refusals(t))
				return
			}
			r, err := s.FinishProof(ctx, finishRedirect(id))
			require.NoError(t, err)
			require.NotNil(t, r.Unheld)
			assert.True(t, r.Unheld.HeldFromBefore, "another way of the account opens it")
			assert.Zero(t, w.sessions())
			assert.Equal(t, before, w.names(ctx, t, alice))
			assert.Equal(t, []refusal.Reason{refusal.MoreProofNeeded}, w.refusals(t))
		})
	}
}

func TestACompanySeesThatSomebodyNewCame(t *testing.T) {
	t.Parallel()
	s, w, ctx, alice := newcomerService(t)
	id := w.begins(ctx, t, finishByCompany())
	_, err := s.FinishProof(ctx, finishRedirect(id))
	require.NoError(t, err)
	require.Len(t, w.audited, 1)
	line := w.audited[0]
	assert.Equal(t, identity.AuditEvent{
		TenantID: finishTenant, EventType: auditRefused, Target: alice, Details: line.Details,
	}, line)
	var details refusedDetails
	require.NoError(t, json.Unmarshal(line.Details, &details))
	assert.Equal(t, refusedDetails{Way: identity.WayCompany, ProofID: id, Reason: refusal.MoreProofNeeded}, details,
		"no address and nobody's id at the provider")
}

// newcomerShown finishes a company's sign-in that opens nothing, and returns its id.
func newcomerShown(ctx context.Context, t *testing.T, s *Service, w *finishWorld) string {
	t.Helper()
	id := w.begins(ctx, t, finishByCompany())
	r, err := s.FinishProof(ctx, finishRedirect(id))
	require.NoError(t, err)
	require.NotNil(t, r.Unheld)
	return id
}

func TestTheHolderShowsThatTheyAreTheOne(t *testing.T) {
	t.Parallel()

	t.Run("by their password, and is asked no more", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice := newcomerService(t)
		w.password(ctx, t, alice, false)
		first := newcomerShown(ctx, t, s, w)
		in, opened := finishSignedIn(ctx, t, s, w, finishPassword(w.begins(ctx, t, finishAsksFor(first, alice))))
		assert.Equal(t, alice, in.UserID)
		assert.Equal(t, []string{identity.WayCompany, identity.WayCompany, identity.WayPassword}, olderWaysOf(opened.Proved),
			"one line for the person the company named and one for the address")
		assert.Contains(t, w.names(ctx, t, alice), "company somebody-new active")

		again, _ := finishSignedIn(ctx, t, s, w, finishRedirect(w.begins(ctx, t, finishByCompany())))
		assert.Equal(t, alice, again.UserID)
	})

	t.Run("by a number of theirs", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice := newcomerService(t)
		w.give(ctx, t, alice, finishNumber(finishPhone))
		first := newcomerShown(ctx, t, s, w)
		second := finishByPhone(finishPhone)
		second.AfterAttemptID, second.UserID = first, alice
		in, opened := finishSignedIn(ctx, t, s, w, finishCode(w.begins(ctx, t, second)))
		assert.Equal(t, alice, in.UserID)
		assert.Equal(t, []string{identity.WayCompany, identity.WayCompany, identity.WayPhoneCode}, olderWaysOf(opened.Proved))
		assert.Contains(t, w.names(ctx, t, alice), "company somebody-new active")
	})

	t.Run("a code to the same address shows only who reads its mail", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice := newcomerService(t)
		before := w.names(ctx, t, alice)
		first := newcomerShown(ctx, t, s, w)
		second := finishByCode(finishAlice)
		second.AfterAttemptID, second.UserID = first, alice
		in, opened := finishSignedIn(ctx, t, s, w, finishCode(w.begins(ctx, t, second)))
		assert.Equal(t, alice, in.UserID)
		assert.Equal(t, []string{identity.WayEmailCode}, olderWaysOf(opened.Proved), "the company's sign-in shows nothing of this account")
		assert.Equal(t, before, w.names(ctx, t, alice))
	})

	t.Run("and an invitation the company's sign-in was begun with still asks for a way of the account", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice := newcomerService(t)
		w.password(ctx, t, alice, false)
		w.own[alice] = identity.Missing{{{Way: identity.WayPassword}}}
		w.invitations["invitation-1"] = finishOther
		first := w.begins(ctx, t, finishWith("invitation-1", finishByCompany()))
		_, err := s.FinishProof(ctx, finishRedirect(first))
		require.NoError(t, err)
		second := finishByCode(finishAlice)
		second.AfterAttemptID, second.UserID = first, alice
		id := w.begins(ctx, t, second)
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		assert.Equal(t, &Next{ProofID: id, AnyOf: finishStep(identity.WayPassword)}, r.Next)
		assert.Zero(t, w.sessions())
		assert.Empty(t, w.did(), "whoever reads the mail alone takes no invitation")
	})
}

// A step counts for an account by what it names there: a password by the account, a number by the row that is the
// account's own and signs in.
func TestShownBeside(t *testing.T) {
	t.Parallel()
	company := finishShown(finishByCompany(), identity.Proven{
		Source: "connection-1", Names: []identity.Name{newcomerHuman("somebody-new"), olderAddress(finishAlice)},
	})
	password := finishShown(finishByPassword(finishAlice), identity.Proven{UserID: "alice"})
	phone, bobs := finishShownCode(finishByPhone(finishPhone)), finishShown(finishByPassword(finishBob), identity.Proven{UserID: "bob"})
	row := func(n identity.Name, change func(*identity.Identifier)) identity.Identifier {
		r := identity.Identifier{
			Kind: n.Kind, Value: n.Value, Source: n.Source, Address: n.Address, Domain: n.Domain,
			State: identity.IdentifierActive, Use: identity.ForSignIn,
		}
		if change != nil {
			change(&r)
		}
		return r
	}
	address, number := row(olderAddress(finishAlice), nil), row(finishNumber(finishPhone), nil)
	for name, tt := range map[string]struct {
		chain []step
		held  []identity.Identifier
		want  bool
	}{
		"alone":              {chain: []step{company}, held: []identity.Identifier{address, number}},
		"the password":       {chain: []step{company, password}, held: []identity.Identifier{address}, want: true},
		"another's password": {chain: []step{company, bobs}, held: []identity.Identifier{address}},
		"a number":           {chain: []step{company, phone}, held: []identity.Identifier{address, number}, want: true},
		"a number nobody holds": {
			chain: []step{company, phone}, held: []identity.Identifier{address},
		},
		"a number that was never proved": {
			chain: []step{company, phone},
			held: []identity.Identifier{address, row(finishNumber(finishPhone), func(r *identity.Identifier) {
				r.State = identity.IdentifierUnproved
			})},
		},
		"a number that only gets the account back": {
			chain: []step{company, phone},
			held: []identity.Identifier{address, row(finishNumber(finishPhone), func(r *identity.Identifier) {
				r.Use = identity.ForRecovery
			})},
		},
		"a code to the same address": {
			chain: []step{company, finishShownCode(finishByCode(finishAlice))}, held: []identity.Identifier{address},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, shownBeside(tt.chain, 0, tt.held, "alice"))
		})
	}
	assert.True(t, shownBeside([]step{password, company}, 1, []identity.Identifier{address}, "alice"), "the order does not matter")
}

func TestSomebodyNewShowsNothingOfTheHolder(t *testing.T) {
	t.Parallel()

	t.Run("to a call that takes two proofs", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice := newcomerService(t)
		first := newcomerShown(ctx, t, s, w)
		bob := w.person(ctx, t)
		ctx = finishAs(ctx, bob, w.sits(bob))
		rows, err := s.Rows(ctx, first, alice)
		require.NoError(t, err)
		assert.Empty(t, rows)

		w.since["connection-1"] = olderNow - finishHour
		rows, err = s.Rows(ctx, first, alice)
		require.NoError(t, err)
		assert.Len(t, rows, 1, "it does as soon as it is the same person")
	})

	t.Run("in a session of the holder's", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice := newcomerService(t)
		sid := w.sits(alice)
		id := w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByCompany()))
		_, err := s.FinishProof(finishAs(ctx, alice, sid), finishRedirect(id))
		require.Error(t, err)
		assert.Empty(t, w.proofs(sid))
	})

	t.Run("to whoever joins the account to theirs", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice := newcomerService(t)
		held, err := w.ids.Of(ctx, alice)
		require.NoError(t, err)
		row := rowOf(held, olderAddress(finishAlice))
		require.NotNil(t, row)
		w.own[alice] = identity.Missing{{{Way: identity.WayCompany, IdentifierID: row.ID}}}
		chain := []step{finishShown(finishByCompany(), w.right[identity.WayCompany+" code-1"])}
		missing, err := s.toMerge(ctx, chain, alice)
		require.NoError(t, err)
		assert.Equal(t, w.own[alice], missing)

		w.since["connection-1"] = olderNow - finishHour
		missing, err = s.toMerge(ctx, chain, alice)
		require.NoError(t, err)
		assert.Empty(t, missing)
	})
}

// Two people whom a company's new provider names with one address cannot both be who had it.
func TestTwoNewPeopleAtOnce(t *testing.T) {
	t.Parallel()
	s, w, _, ctx := finishWhole(t)
	w.controllers[finishDomain] = finishCompany(finishTenant, finishDomain, olderNow-4*olderDay)
	w.connections[finishTenant] = []identity.SignInConnection{{ID: "connection-1", State: connectionOn}}
	w.since["connection-1"] = olderNow - finishHour
	alice := w.person(ctx, t, olderAddress(finishAlice), newcomerHuman("alice"))
	for _, subject := range []string{"one", "two"} {
		w.right[identity.WayCompany+" "+subject] = identity.Proven{
			Source: "connection-1", Names: []identity.Name{newcomerHuman(subject), olderAddress(finishAlice)},
		}
	}
	ids := []string{w.begins(ctx, t, finishByCompany()), w.begins(ctx, t, finishByCompany())}
	var results [2]Result
	errs := olderTwice(func(i int) error {
		var err error
		results[i], err = s.FinishProof(ctx, Finish{
			ProofID: ids[i], Answer: identity.Answer{Redirect: &identity.Redirect{Code: []string{"one", "two"}[i], State: "state-1"}},
		})
		return err
	})
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	opened := 0
	for _, r := range results {
		if r.SignedIn != nil {
			opened++
			assert.Equal(t, alice, r.SignedIn.UserID)
		} else {
			assert.NotNil(t, r.Unheld)
		}
	}
	assert.Equal(t, 1, opened)
	assert.Len(t, w.names(ctx, t, alice), 3, "the address, who had it before, and one of the two")
}

// What a company's sign-in proved waits here for something else, such as a second step.
func TestACompanysAnswerEndsWithItsSignIn(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		set    func(w *finishWorld)
		reason refusal.Reason
	}{
		"nothing changed": {},
		"turned off": {
			set:    func(w *finishWorld) { w.connections[finishTenant][0].State = "off" },
			reason: refusal.ConnectionChanged,
		},
		"another one in its place": {
			set:    func(w *finishWorld) { w.connections[finishTenant][0].ID = "connection-2" },
			reason: refusal.ConnectionChanged,
		},
		"another provider since": {
			set:    func(w *finishWorld) { w.since["connection-1"] = w.nowMs.Load() },
			reason: refusal.ConnectionChanged,
		},
		"the domain went to another company": {
			set:    func(w *finishWorld) { w.controllers[finishDomain] = finishCompany(finishOther, finishDomain, olderNow) },
			reason: refusal.ConnectionChanged,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx, alice := newcomerService(t)
			w.password(ctx, t, alice, false)
			first := newcomerShown(ctx, t, s, w)
			second := w.begins(ctx, t, finishAsksFor(first, alice))
			w.nowMs.Add(1)
			if tt.set != nil {
				tt.set(w)
			}
			if tt.reason == "" {
				finishSignedIn(ctx, t, s, w, finishPassword(second))
				return
			}
			_, err := s.FinishProof(ctx, finishPassword(second))
			olderRefused(t, err, connect.CodeAborted, tt.reason)
			assert.Zero(t, w.sessions())
			assert.Equal(t, w.nowMs.Load(), w.attempt(ctx, t, first).ExpiresAtMs, "the proof is over")
		})
	}
}
