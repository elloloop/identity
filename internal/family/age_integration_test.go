package family

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/agegate"
)

// ageJudges are the calls that say what somebody's age makes of them. Each answers for a date of birth in a market.
var ageJudges = map[string]func(ctx context.Context, t *testing.T, b *ageBench, born *int64, market string) agegate.AgeBand{
	"Age": func(ctx context.Context, t *testing.T, b *ageBench, born *int64, market string) agegate.AgeBand {
		t.Helper()
		child, err := b.Age(ctx, born, market)
		require.NoError(t, err)
		return ageJudged(child)
	},
	"Enter": func(ctx context.Context, t *testing.T, b *ageBench, born *int64, market string) agegate.AgeBand {
		t.Helper()
		// Only the product of this call asks for a lowest age.
		product := b.settings.rules
		product.ProductMinimum = string(agegate.BandTeen)
		s := *b.Service
		s.Settings = &ageSettings{rules: product}
		err := s.Enter(ctx, &identity.User{ID: "user-1", Status: identity.StatusActive, Market: market, DateOfBirthMs: born}, identity.NewSession{})
		if err != nil {
			ageRefused(t, err, connect.CodePermissionDenied, refusal.ProductAgeRestricted)
		}
		return ageJudged(err != nil)
	},
	"Fill": func(ctx context.Context, t *testing.T, b *ageBench, born *int64, market string) agegate.AgeBand {
		t.Helper()
		u := identity.User{Market: market, DateOfBirthMs: born}
		require.NoError(t, b.Fill(ctx, &u))
		assert.True(t, u.IsMinor, "a child and a teenager are both minors")
		return agegate.AgeBand(u.AgeBand)
	},
	"KeepsLess": func(ctx context.Context, t *testing.T, b *ageBench, born *int64, market string) agegate.AgeBand {
		t.Helper()
		less, err := b.KeepsLess(ctx, &identity.User{Market: market, DateOfBirthMs: born})
		require.NoError(t, err)
		return ageJudged(less)
	},
	"SubmitDateOfBirth": func(ctx context.Context, t *testing.T, b *ageBench, born *int64, market string) agegate.AgeBand {
		t.Helper()
		id := b.person(ctx, t, ageHuman{market: market})
		got, err := b.SubmitDateOfBirth(ctx, b.asked(ctx, t, id), born)
		require.NoError(t, err)
		waits := got.User.Status == identity.StatusPendingParentalConsent
		assert.Equal(t, waits, got.Session.AccessToken == "", "a child has no session, and anybody else has one")
		assert.Equal(t, string(ageJudged(waits)), got.User.AgeBand)
		return ageJudged(waits)
	},
	"Regate": func(ctx context.Context, t *testing.T, b *ageBench, born *int64, market string) agegate.AgeBand {
		t.Helper()
		id := b.person(ctx, t, ageHuman{market: market, born: born})
		require.NoError(t, b.regate(ctx, id))
		return ageJudged(b.account(ctx, t, id).Status == identity.StatusPendingParentalConsent)
	},
}

// ageJudged is what a call says of somebody who is a child or a teenager.
func ageJudged(child bool) agegate.AgeBand {
	if child {
		return agegate.BandChild
	}
	return agegate.BandTeen
}

func TestAnAgeIsJudgedAlikeEverywhere(t *testing.T) {
	t.Parallel()
	rules := ageAsks()
	rules.KeepLess = true
	b, ctx := newAgeOffice(t, rules)
	// They are 14 when the test begins, and 16 on 10 March 2028.
	born := ageOn(2012, time.March, 10)
	alike := func(at time.Time, bands map[string]agegate.AgeBand) {
		t.Helper()
		b.clock.Store(at.UnixMilli())
		for market, want := range bands {
			for call, judge := range ageJudges {
				assert.Equal(t, want, judge(ctx, t, b, born, market), "%s, market %q, at %s", call, market, at)
			}
		}
	}
	const child, teen = agegate.BandChild, agegate.BandTeen
	alike(ageNoon, map[string]agegate.AgeBand{"DE": child, "US": teen, "FR": teen, "": teen})

	birthday := time.Date(2028, time.March, 10, 0, 0, 0, 0, time.UTC)
	alike(birthday.Add(-time.Millisecond), map[string]agegate.AgeBand{"DE": child, "US": teen, "FR": teen})
	alike(birthday, map[string]agegate.AgeBand{"DE": teen, "US": teen, "FR": teen})

	// The day they turned 13 is the one that counted in the other market, and in one the project does not know.
	birthday = time.Date(2025, time.March, 10, 0, 0, 0, 0, time.UTC)
	alike(birthday.Add(-time.Millisecond), map[string]agegate.AgeBand{"DE": child, "US": child, "FR": child})
	alike(birthday, map[string]agegate.AgeBand{"DE": child, "US": teen, "FR": teen})
}

func TestASignInGoesOnAfterADateOfBirth(t *testing.T) {
	t.Parallel()
	b, ctx := newAgeOffice(t, AgeRules{Bands: true, Markets: ageMarkets(), DefaultMarket: "US"})
	open := func(n identity.NewSession) (in identity.SignedIn, err error) {
		err = b.DB.InTx(ctx, func(ctx context.Context) (err error) {
			in, err = b.Sessions.Open(ctx, n)
			return err
		})
		return in, err
	}
	alice, kim := b.person(ctx, t, ageHuman{market: "US"}), b.person(ctx, t, ageHuman{market: "DE"})
	first, err := open(ageSignIn(alice))
	require.NoError(t, err, "nothing is asked for yet")
	kims, err := open(ageSignIn(kim))
	require.NoError(t, err)

	b.settings.rules = ageAsks()
	b.clock.Add(ageMinute)
	u := b.account(ctx, t, alice)
	renewal := ageTicket(t, b.Enter(ctx, &u, identity.NewSession{UserID: alice, Proved: ageProofs()}))
	assert.Equal(t, []string{first.SID}, b.live(ctx, t, alice), "asking leaves the session as it is")
	_, err = open(ageSignIn(alice))
	signIn := ageTicket(t, err)
	assert.Len(t, b.live(ctx, t, alice), 1, "no session before the date")

	// Alice gives an adult's date some minutes later. What she had proved is as old as it was.
	b.clock.Add(3 * ageMinute)
	got, err := b.SubmitDateOfBirth(ctx, signIn, ageBorn(40, 0))
	require.NoError(t, err)
	assert.Equal(t, "ADULT", got.User.AgeBand)
	assert.NotEmpty(t, got.Session.AccessToken)
	assert.ElementsMatch(t, []string{first.SID, got.Session.SID}, b.live(ctx, t, alice))
	proofs, err := b.proofs.Of(ctx, got.Session.SID)
	require.NoError(t, err)
	want := ageProofs()
	for i := range want {
		want[i].ProjectID, want[i].SID = identity.ProjectOf(ctx).ID, got.Session.SID
	}
	assert.Equal(t, want, proofs)
	u = b.account(ctx, t, alice)
	require.NoError(t, b.Enter(ctx, &u, ageSignIn(alice)), "and from now on she is asked nothing")

	// Kim gives a child's date.
	_, err = open(ageSignIn(kim))
	ticket := ageTicket(t, err)
	child, err := b.SubmitDateOfBirth(ctx, ticket, ageBorn(14, 0))
	require.NoError(t, err)
	assert.Equal(t, identity.StatusPendingParentalConsent, child.User.Status)
	assert.Equal(t, identity.SignedIn{}, child.Session)
	assert.Equal(t, ageBorn(14, 0), b.account(ctx, t, kim).DateOfBirthMs)
	why, by := b.ended(ctx, t, kims.SID)
	assert.Equal(t, "account_suspended", why)
	assert.Equal(t, kim, by)
	assert.Empty(t, b.live(ctx, t, kim))
	u = b.account(ctx, t, kim)
	ageRefused(t, b.Enter(ctx, &u, ageSignIn(kim)), connect.CodeFailedPrecondition, refusal.ParentalConsentRequired)

	// Neither ticket serves again, with the same date or with another.
	for name, sent := range map[string]string{"Kim's": ticket, "Alice's": signIn, "the one of her renewal": renewal} {
		for _, date := range []*int64{ageBorn(14, 0), ageBorn(40, 0)} {
			_, err = b.SubmitDateOfBirth(ctx, sent, date)
			ageRefused(t, err, connect.CodeFailedPrecondition, refusal.DateOfBirthAlreadySet)
		}
		assert.Len(t, b.live(ctx, t, alice), 2, name)
		assert.Empty(t, b.live(ctx, t, kim), name)
	}

	// Alice has another account that was asked too. She sets a new password there before she gives the date.
	second := b.person(ctx, t, ageHuman{market: "US"})
	before := b.asked(ctx, t, second)
	require.NoError(t, b.users.SetPassword(ctx, second, "hash", false, b.clock.Load()))
	_, err = b.SubmitDateOfBirth(ctx, before, ageBorn(40, 0))
	ageRefused(t, err, connect.CodeUnauthenticated, refusal.DateOfBirthTicketInvalid)
	assert.Nil(t, b.account(ctx, t, second).DateOfBirthMs)
	again, err := b.SubmitDateOfBirth(ctx, b.asked(ctx, t, second), ageBorn(40, 0))
	require.NoError(t, err, "a sign-in after the new password goes on")
	assert.NotEmpty(t, again.Session.AccessToken)
}

func TestANewMarketNeverOpensAnything(t *testing.T) {
	t.Parallel()
	const active, waits, leaves = identity.StatusActive, identity.StatusPendingParentalConsent, identity.StatusPendingDeletion
	b, ctx := newAgeOffice(t, ageAsks())
	ctx = identity.WithCaller(ctx, identity.Caller{Credential: "support"})
	type person struct {
		id, sid, status string
		consented       bool
	}
	// Everybody is 14: a child in DE and none in US.
	var all []person
	for _, status := range []string{active, identity.StatusDeactivated, waits, leaves} {
		for _, consented := range []bool{false, true} {
			id := b.person(ctx, t, ageHuman{status: status, market: "FR", born: ageBorn(14, 0)})
			if consented {
				b.consent(ctx, t, id, 0)
			}
			all = append(all, person{id: id, sid: b.signedIn(ctx, t, id), status: status, consented: consented})
		}
	}
	move := func(id, market string) {
		t.Helper()
		require.NoError(t, b.DB.InTx(ctx, func(ctx context.Context) error {
			if _, err := b.users.Change(ctx, id, store.UserChange{Market: &market}, b.clock.Add(1)); err != nil {
				return err
			}
			return b.Regate(ctx, id)
		}))
	}
	wasChild := false
	for _, market := range []string{"US", "DE", "US"} {
		wasChild = wasChild || market == "DE"
		for _, one := range all {
			move(one.id, market)
			after := b.account(ctx, t, one.id)
			status, why, by := one.status, "", ""
			if wasChild && one.status == active && !one.consented {
				status, why, by = waits, "account_suspended", "credential:support"
			}
			assert.Equal(t, market, after.Market)
			assert.Equal(t, status, after.Status, "%s, consent %v, in %s", one.status, one.consented, market)
			gotWhy, gotBy := b.ended(ctx, t, one.sid)
			assert.Equal(t, []string{why, by}, []string{gotWhy, gotBy}, "%s, consent %v, in %s", one.status, one.consented, market)

			b.clock.Add(1)
			require.NoError(t, b.regate(ctx, one.id))
			assert.Equal(t, after, b.account(ctx, t, one.id), "a second run changes nothing")
		}
	}
	assert.Len(t, b.lines(ctx, t, "session_ended"), 1, "one account began to wait, once")
}
