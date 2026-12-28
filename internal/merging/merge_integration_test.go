package merging

import (
	"context"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	otp "github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/pkg/secretcrypto"
	"github.com/elloloop/identity/pkg/totp"
)

func TestTwoAccountsBecomeOne(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	project := identity.ProjectOf(ctx).ID
	first, second, carol := b.person(ctx, t, "first"), b.person(ctx, t, "second"), b.person(ctx, t, "carol")
	acme, beta := b.company(ctx, t, "acme", "acme.example"), b.company(ctx, t, "beta")

	home := b.knows(ctx, t, first, mergeEmail("alice@home.example"), mergeMain)
	atBeta := b.place(ctx, t, beta, first, identity.RoleMember, mergeBy(home.ID))
	b.appPassword(ctx, t, first, home.ID, "at home")

	work := b.knows(ctx, t, second, mergeEmail("alice@acme.example"), mergeMain)
	b.passwordIs(ctx, t, second)
	b.passkey(ctx, t, second)
	b.passkey(ctx, t, second)
	b.appPassword(ctx, t, second, work.ID, "at work")
	atAcme := b.place(ctx, t, acme, second, identity.RoleAdmin, mergeBy(work.ID), mergeDuties(identity.DutyPeople, identity.DutyDomains))
	robot := b.robot(ctx, t, "runner", second, "")
	key := b.key(ctx, t, robot, second)
	b.exec(ctx, t, `INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, invited_by, expires_at_ms, created_at_ms)
		VALUES ($1, $2, $3, 'a digest', 'dave@acme.example', $4, $5, 1)`, identity.NewID(), project, acme, second, b.clock.Load()+mergeDay)
	b.exec(ctx, t, `INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms) VALUES ($1, $2, $3, 1)`,
		project, second, carol)

	hers := b.signedIn(ctx, t, first)
	mine := []string{identity.CallerOf(hers).SID, b.session(ctx, t, first)}
	theirs := []string{b.session(ctx, t, second), b.session(ctx, t, second)}
	b.visits(ctx, t, theirs[0], atAcme)

	got, err := b.MergeAccounts(hers, b.proof(hers, t, mergeByCode(mergeEmail(work.Value)), mergeByPassword(second)), false)
	require.NoError(t, err)
	assert.Equal(t, first, got.ID)

	assert.Equal(t, mergeSorted(home.Value, work.Value), b.names(ctx, t, first))
	assert.Equal(t, []bool{true, false}, []bool{b.name(ctx, t, first, home.ID).IsMain, b.name(ctx, t, first, work.ID).IsMain})
	atAcme.UserID, atAcme.UpdatedAtMs = first, b.clock.Load()
	assert.Equal(t, &atAcme, b.placeIn(ctx, t, acme, first), "the same place, with its id, its role and its duties")
	assert.Equal(t, &atBeta, b.placeIn(ctx, t, beta, first))
	for secret, address := range map[string]string{"at home": home.ID, "at work": work.ID} {
		opens := b.opensMail(ctx, t, first, secret)
		require.NotNil(t, opens, secret)
		assert.Equal(t, address, opens.IdentifierID, secret)
	}
	assert.Equal(t, 1, b.count(ctx, t, "tenant_invitations", "invited_by = $2 AND status = 'pending'", first))
	assert.Equal(t, first, b.robotIs(ctx, t, robot).OwnerUserID)
	assert.Equal(t, 1, b.count(ctx, t, "guardian_edges", "guardian_user_id = $2 AND child_user_id = $3", first, carol))

	assert.Zero(t, b.count(ctx, t, "passkeys", "user_id IN ($2, $3)", first, second))
	assert.Empty(t, b.account(ctx, t, first).PasswordHash, "the password of the other did not become hers")
	assert.Empty(t, b.account(ctx, t, second).PasswordHash)
	assert.Equal(t, "owner_changed", b.keyIs(ctx, t, key).RevocationReason)
	assert.Equal(t, []string{"account_merged", "account_merged"}, b.why(ctx, t, theirs...))
	assert.Equal(t, []string{mergeOpen, mergeOpen}, b.why(ctx, t, mine...))

	assert.Equal(t, []identity.Event{{Type: "user.merged", UserID: second, MergedIntoUserID: first}}, b.events.of("user.merged"))
	assert.ElementsMatch(t, []string{"accounts_merged " + first, "non_human_key_changed " + first}, b.teller.said)
	assert.Equal(t, 1, b.count(ctx, t, "audit_events", "tenant_id = $2", acme))
	assert.Equal(t, first, b.lines(ctx, t, "member_changed")[acme].Target)
	assert.Zero(t, b.count(ctx, t, "audit_events", "tenant_id = $2", beta), "nothing changed there")
}

// mergeTwice is Bob with two accounts, both of which have a place at Acme.
type mergeTwice struct {
	*mergeBench
	acme, bob, second string
	mine, theirs      identity.TenantMembership
	// proofID is a proof of the second account, made in Bob's first.
	proofID string
}

// newMergeTwice returns Bob, and the context of a call from the first account. The two places are active and a member's
// unless mine and theirs change that.
func newMergeTwice(t *testing.T, mine, theirs func(*identity.TenantMembership)) (*mergeTwice, context.Context) {
	t.Helper()
	b, ctx := newMergeBench(t)
	w := &mergeTwice{
		mergeBench: b, acme: b.company(ctx, t, "acme"), bob: b.person(ctx, t, "bob"), second: b.person(ctx, t, "second"),
	}
	at := b.knows(ctx, t, w.bob, mergeEmail("bob@example.com"), mergeMain)
	other := b.knows(ctx, t, w.second, mergeEmail("bob@home.example"), mergeMain)
	w.mine = b.place(ctx, t, w.acme, w.bob, identity.RoleMember, mergeBy(at.ID), mine)
	w.theirs = b.place(ctx, t, w.acme, w.second, identity.RoleMember, mergeBy(other.ID), theirs)
	ctx = b.signedIn(ctx, t, w.bob)
	w.proofID = b.proof(ctx, t, mergeByCode(mergeEmail(other.Value)))
	return w, ctx
}

// merges makes one account of the two, and returns the one place that is left of theirs.
func (w *mergeTwice) merges(ctx context.Context, t *testing.T) identity.TenantMembership {
	t.Helper()
	_, err := w.MergeAccounts(ctx, w.proofID, false)
	require.NoError(t, err)
	assert.Equal(t, 1, w.count(ctx, t, "tenant_memberships", "tenant_id = $2 AND user_id IN ($3, $4)", w.acme, w.bob, w.second))
	place := w.placeIn(ctx, t, w.acme, w.bob)
	require.NotNil(t, place)
	return *place
}

func TestAMergeOfTwoPlacesAtOneCompany(t *testing.T) {
	t.Parallel()
	asItIs := func(*identity.TenantMembership) {}
	owner := func(p *identity.TenantMembership) { p.Role = identity.RoleOwner }

	t.Run("a member and an admin", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMergeTwice(t, asItIs, func(p *identity.TenantMembership) {
			p.Role, p.Duties = identity.RoleAdmin, []string{identity.DutyPeople}
		})
		want := w.mine
		want.Role, want.Duties, want.UpdatedAtMs = identity.RoleAdmin, []string{identity.DutyPeople}, w.clock.Load()
		assert.Equal(t, want, w.merges(ctx, t))
	})

	t.Run("a member and an admin whose place is over", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMergeTwice(t, asItIs, func(p *identity.TenantMembership) {
			p.Role, p.Status, p.PausedReason, p.EndsAtMs = identity.RoleAdmin, identity.PlacePaused, identity.PausedEnded, 1
		})
		want := w.mine
		want.UpdatedAtMs = w.clock.Load()
		assert.Equal(t, want, w.merges(ctx, t))
	})

	t.Run("an active one and a suspended one", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMergeTwice(t, asItIs, mergeIs(identity.PlaceSuspended))
		sid := identity.CallerOf(ctx).SID
		w.visits(ctx, t, sid, w.mine)
		assert.Equal(t, identity.PlaceSuspended, w.merges(ctx, t).Status)
		assert.False(t, w.isIn(ctx, t, sid, w.acme))
		assert.Equal(t, []string{mergeOpen}, w.why(ctx, t, sid), "only Acme is shut")
		assert.Equal(t, []identity.Event{{Type: "member.suspended", TenantID: w.acme, UserID: w.bob}}, w.events.of("member.suspended"))
	})

	by := func(who string) func(*identity.TenantMembership) {
		return func(p *identity.TenantMembership) { p.Status, p.SuspendedBy = identity.PlaceSuspended, who }
	}
	for name, c := range map[string]struct {
		mine, theirs func(*identity.TenantMembership)
		want         string
	}{
		"an active one and one the directory suspended":    {asItIs, by(identity.SuspendedByDirectory), identity.SuspendedByDirectory},
		"one the directory suspended and an active one":    {by(identity.SuspendedByDirectory), asItIs, identity.SuspendedByDirectory},
		"an active one and one an admin suspended":         {asItIs, by(identity.SuspendedByPerson), identity.SuspendedByPerson},
		"one the directory suspended and one an admin did": {by(identity.SuspendedByDirectory), by(identity.SuspendedByPerson), identity.SuspendedByPerson},
		"one an admin suspended and one the directory did": {by(identity.SuspendedByPerson), by(identity.SuspendedByDirectory), identity.SuspendedByPerson},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newMergeTwice(t, c.mine, c.theirs)
			place := w.merges(ctx, t)
			assert.Equal(t, identity.PlaceSuspended, place.Status)
			assert.Equal(t, c.want, place.SuspendedBy, "a directory lets in again only whom it shut out itself")
		})
	}

	t.Run("one that waits and that of a guest who was told that it ends", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMergeTwice(t, mergeIs(identity.PlacePending), func(p *identity.TenantMembership) {
			p.Role, p.EndsAtMs, p.EndCountsFromMs, p.EndsToldAtMs = identity.RoleGuest, 9000000000000, 7, 8
		})
		place := w.merges(ctx, t)
		assert.Equal(t, identity.PlaceActive, place.Status)
		assert.Equal(t, []int64{9000000000000, 7, 8}, []int64{place.EndsAtMs, place.EndCountsFromMs, place.EndsToldAtMs},
			"nobody is told twice")
	})

	t.Run("a suspended one and that of the only owner", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMergeTwice(t, mergeIs(identity.PlaceSuspended), owner)
		before := w.tables(ctx, t)
		_, err := w.MergeAccounts(ctx, w.proofID, false)
		mergeRefused(t, err, connect.CodeFailedPrecondition, refusal.MergeLastOwner)
		assert.Equal(t, before, w.tables(ctx, t))
		assert.Empty(t, w.events.written)
	})

	for name, listed := range map[string]func(w *mergeTwice) []string{
		"only the one that goes is on the list past the rule": func(w *mergeTwice) []string { return []string{w.second} },
		"both are on it": func(w *mergeTwice) []string { return []string{w.bob, w.second} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newMergeTwice(t, owner, owner)
			w.past(ctx, t, w.acme, listed(w)...)
			assert.Equal(t, identity.RoleOwner, w.merges(ctx, t).Role)
			assert.Equal(t, []string{w.bob}, w.mayPass(ctx, t, w.acme))
		})
	}
}

// The secrets of two authenticators, and what the server of the tests keeps them with.
const (
	mergeHers, mergeHis = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	mergeSealing        = "0123456789abcdef0123456789abcdef"
	mergePepper         = "the pepper of the tests, 32 bytes or more"
)

// mergeSecond is Ada and Alan, one person, with what really checks the second step of an account.
type mergeSecond struct {
	*mergeBench
	ada, alan, acme string
	ctx             context.Context
	home, work      identity.Identifier
	checks          map[string]identity.Prover
}

func newMergeSecond(t *testing.T) *mergeSecond {
	t.Helper()
	b, ctx := newMergeBench(t)
	w := &mergeSecond{mergeBench: b, ada: b.person(ctx, t, "ada"), alan: b.person(ctx, t, "alan"), acme: b.company(ctx, t, "acme")}
	w.home = b.knows(ctx, t, w.ada, mergeEmail("ada@example.com"), mergeMain)
	w.work = b.knows(ctx, t, w.alan, mergeEmail("ada@home.example"), mergeMain)
	w.ctx = b.signedIn(ctx, t, w.ada)
	accounts := account.New(account.Deps{
		DB: b.db, Authenticators: b.d.Totp, RecoveryCodes: b.d.RecoveryCodes, SecretKey: mergeSealing, Pepper: mergePepper,
		Now: b.clock.Load, Log: zap.NewNop(),
	})
	w.checks = map[string]identity.Prover{}
	for _, prover := range ways.New(ways.Deps{
		DB: b.db, Credentials: accounts, SecretKey: []byte(mergeSealing), Pepper: []byte(mergePepper), Now: b.clock.Load,
	}).Provers() {
		w.checks[prover.Way()] = prover
	}
	return w
}

// sets gives an account an authenticator that shows codes, with these recovery codes, as a company's way.
func (w *mergeSecond) sets(t *testing.T, userID, secret string, codes ...string) {
	t.Helper()
	sealed, err := secretcrypto.Encrypt(secret, []byte(mergeSealing))
	require.NoError(t, err)
	row := store.TotpSecret{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(w.ctx).ID, UserID: userID, SecretEncrypted: sealed, CreatedAtMs: 1,
	}
	require.NoError(t, w.d.Totp.Begin(w.ctx, row))
	done, err := w.d.Totp.Finish(w.ctx, userID, row.ID, 1)
	require.NoError(t, err)
	require.True(t, done)
	digests := make([]string, len(codes))
	for i, code := range codes {
		digests[i] = totp.HashRecoveryCode(code, []byte(mergePepper))
	}
	require.NoError(t, w.d.RecoveryCodes.Replace(w.ctx, userID, digests, 1))
	require.NoError(t, w.d.Users.SetTwoSteps(w.ctx, userID, true, 1))
	w.counts(w.ctx, t, userID, w.acme, door.HeldAuthenticator, door.HeldRecoveryCodes)
}

// shows is the code that the authenticator of a secret shows now.
func (w *mergeSecond) shows(t *testing.T, secret string) string {
	t.Helper()
	code, err := otp.GenerateCode(secret, time.UnixMilli(w.clock.Load()))
	require.NoError(t, err)
	return code
}

// takes types a code as the second step of an account, and says whether it was taken.
func (w *mergeSecond) takes(t *testing.T, userID, way, typed string) bool {
	t.Helper()
	refused := func(err error) bool {
		if err == nil {
			return false
		}
		var is *identity.Refusal
		require.ErrorAs(t, err, &is)
		require.Contains(t, []refusal.Reason{refusal.CodeWrong, refusal.WayNotSetUp}, is.Reason)
		return true
	}
	asked, err := w.checks[way].Ask(w.ctx, identity.ProofAttempt{ID: "an attempt", Way: way, UserID: userID}, identity.Start{UserID: userID})
	if refused(err) {
		return false
	}
	proven, err := w.checks[way].Check(w.ctx, asked.Attempt, identity.Answer{Code: typed})
	if refused(err) {
		return false
	}
	require.Equal(t, userID, proven.UserID)
	return !refused(w.db.InTx(w.ctx, proven.Spend))
}

// merges merges Alan's account into Ada's, proved by a code to its address and what follows.
func (w *mergeSecond) merges(t *testing.T, then ...identity.Proven) {
	t.Helper()
	proofID := w.proof(w.ctx, t, append([]identity.Proven{mergeByCode(mergeEmail(w.work.Value))}, then...)...)
	_, err := w.MergeAccounts(w.ctx, proofID, false)
	require.NoError(t, err)
	assert.Zero(t, w.steps(w.ctx, t, w.alan), "nothing of it is left with the account that went")

	before := w.tables(w.ctx, t)
	_, err = w.MergeAccounts(w.ctx, proofID, false)
	require.NoError(t, err)
	assert.Equal(t, before, w.tables(w.ctx, t), "sent twice")
}

func TestAMergeKeepsTheSecondStep(t *testing.T) {
	t.Parallel()
	const app, paper = identity.WayAuthenticator, identity.WayRecoveryCode

	t.Run("the other account has an authenticator", func(t *testing.T) {
		t.Parallel()
		w := newMergeSecond(t)
		w.sets(t, w.alan, mergeHis, "ONE", "TWO")
		require.NoError(t, w.d.Users.SetChecked(w.ctx, w.alan, 1))
		seen := w.shows(t, mergeHis)
		require.True(t, w.takes(t, w.alan, app, seen))
		require.True(t, w.takes(t, w.alan, paper, "ONE"))
		had := w.steps(w.ctx, t, w.alan)

		w.merges(t, identity.Proven{Way: app, UserID: w.alan})
		assert.Equal(t, had, w.steps(w.ctx, t, w.ada), "it moved with its codes and its marks")
		assert.Equal(t, w.clock.Load(), w.account(w.ctx, t, w.ada).UpdatedAt.UnixMilli())
		assert.False(t, w.takes(t, w.ada, app, seen), "a code that was used before the merge")
		assert.False(t, w.takes(t, w.ada, paper, "ONE"), "one that was used before the merge")
		w.clock.Add(30_000)
		assert.False(t, w.takes(t, w.alan, app, w.shows(t, mergeHis)), "the account that went")
		assert.True(t, w.takes(t, w.ada, app, w.shows(t, mergeHis)))
		assert.True(t, w.takes(t, w.ada, paper, "TWO"))

		signedIn := []identity.SessionProof{
			{Way: identity.WayEmailCode, IdentifierID: w.home.ID, ProvedAtMs: w.clock.Load()}, {Way: app, ProvedAtMs: w.clock.Load()},
		}
		missing, _, heldBy, err := w.d.Reach.Would(w.ctx, w.ada, signedIn, "")
		require.NoError(t, err)
		assert.Empty(t, missing, "with it the joined account is open")
		assert.Empty(t, heldBy)
	})

	t.Run("each has one", func(t *testing.T) {
		t.Parallel()
		w := newMergeSecond(t)
		w.sets(t, w.ada, mergeHers, "HERS")
		w.sets(t, w.alan, mergeHis, "HIS")
		had := w.steps(w.ctx, t, w.ada)

		w.merges(t, identity.Proven{Way: app, UserID: w.alan})
		assert.Equal(t, had, w.steps(w.ctx, t, w.ada), "the survivor's alone")
		assert.False(t, w.takes(t, w.ada, app, w.shows(t, mergeHis)))
		assert.False(t, w.takes(t, w.ada, paper, "HIS"))
		assert.True(t, w.takes(t, w.ada, app, w.shows(t, mergeHers)))
		assert.True(t, w.takes(t, w.ada, paper, "HERS"))
	})

	t.Run("the other account began one", func(t *testing.T) {
		t.Parallel()
		w := newMergeSecond(t)
		w.begins(w.ctx, t, w.alan)
		w.merges(t)
		assert.Zero(t, w.steps(w.ctx, t, w.ada), "nobody showed that an app holds it, so nobody is asked for it")
		assert.Zero(t, w.count(w.ctx, t, "totp_secrets", "true"))
	})
}

// mergeAsked is a merge that is about to be asked for with a good proof, in a project whose events somebody listens to.
type mergeAsked struct {
	*mergeBench
	of      mergeFull
	proofID string
}

// newMergeAsked makes all that in a project of its own, and returns the context of the call.
func newMergeAsked(t *testing.T, db *store.DB) (*mergeAsked, context.Context) {
	t.Helper()
	b, ctx := newMergeBenchOn(storetest.Project(t, db), t, db)
	added, err := store.NewWebhookSubscriptions(db).Insert(ctx, store.WebhookSubscription{
		ID: identity.NewID(), URL: "https://example.com/events", SecretEnc: "sealed", CreatedAtMs: 1, SecretSetAtMs: 1,
	}, 1)
	require.NoError(t, err)
	require.True(t, added)
	m := &mergeAsked{mergeBench: b, of: b.full(ctx, t)}
	ctx = b.signedIn(ctx, t, m.of.ada)
	m.proofID = b.proof(ctx, t, m.of.opening()...)
	return m, ctx
}

// isDone checks that the two accounts are one, by one merge, and that the same request sent again is answered and does
// nothing more.
func (m *mergeAsked) isDone(ctx context.Context, t *testing.T, what string) {
	t.Helper()
	assert.Equal(t, m.of.ada, m.account(ctx, t, m.of.alan).MergedIntoUserID, what)
	assert.Equal(t, 1, m.count(ctx, t, "event_deliveries", "payload->>'type' = 'user.merged'"), what)
	assert.Equal(t, 1, m.count(ctx, t, "audit_events", "event_type = 'account_merged'"), what)
	before := m.tables(ctx, t)
	again, err := m.MergeAccounts(ctx, m.proofID, true)
	require.NoError(t, err, what)
	assert.Equal(t, m.of.ada, again.ID, what)
	assert.Equal(t, before, m.tables(ctx, t), what)
}

func TestAMergeCutOffAnywhere(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	db, _ := storetest.New(t, cut.Into)

	m, ctx := newMergeAsked(t, db)
	before := m.tables(ctx, t)
	for at := 1; ; at++ {
		sent, lost, committed := 0, "", false
		cut.When(func(sql string) storetest.Fate {
			sent++
			if sent == at {
				lost = sql
				return storetest.Lost
			}
			committed = committed || sql == "commit"
			return storetest.Answered
		})
		_, err := m.MergeAccounts(ctx, m.proofID, true)
		cut.When(nil)
		what := strconv.Itoa(at) + ": " + lost
		if lost == "" { // The merge has fewer statements than that, so none was cut.
			require.NoError(t, err)
			m.isDone(ctx, t, "not cut")
			break
		}
		if committed {
			// It was cut after the merge, while the answer was made, or where the look at the proof before it was undone.
			m.isDone(ctx, t, what)
			m, ctx = newMergeAsked(t, db)
			before = m.tables(ctx, t)
			continue
		}
		// The next round sends the same request again.
		require.Error(t, err, what)
		assert.Equal(t, before, m.tables(ctx, t), what)
		assert.True(t, m.usable(ctx, t, m.proofID), what)
		assert.Empty(t, m.events.written, what)
	}

	// Here the merge was kept, and nobody was told so.
	m, ctx = newMergeAsked(t, db)
	cut.When(func(sql string) storetest.Fate {
		if sql == "commit" {
			return storetest.Unanswered
		}
		return storetest.Answered
	})
	_, err := m.MergeAccounts(ctx, m.proofID, true)
	cut.When(nil)
	require.Error(t, err)
	m.isDone(ctx, t, "the answer to the commit was lost")
}
