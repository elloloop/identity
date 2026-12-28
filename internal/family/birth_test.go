package family

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestSubmitDateOfBirth(t *testing.T) {
	t.Parallel()
	for name, born := range map[string]struct {
		date *int64
		band string
	}{"an adult": {ageBorn(40, 0), "ADULT"}, "a teenager": {ageBorn(14, 0), "TEEN"}} {
		t.Run(name+" is signed in with what they had proved", func(t *testing.T) {
			t.Parallel()
			b, ctx := newAgeOffice(t, ageAsks())
			id := b.person(ctx, t, ageHuman{market: "US"})
			ticket := b.asked(ctx, t, id)
			b.clock.Add(3 * ageMinute)

			got, err := b.SubmitDateOfBirth(ctx, ticket, born.date)
			require.NoError(t, err)
			assert.Equal(t, born.date, got.User.DateOfBirthMs)
			assert.Equal(t, born.band, got.User.AgeBand)
			assert.Equal(t, identity.StatusActive, got.User.Status)
			assert.Equal(t, id, got.Session.UserID)
			assert.NotEmpty(t, got.Session.AccessToken)
			assert.True(t, got.Session.NewAccount)

			assert.Equal(t, []identity.NewSession{ageSignIn(id)}, b.opening.all())
			assert.Equal(t, []string{got.Session.SID}, b.live(ctx, t, id))
			proofs, err := b.proofs.Of(ctx, got.Session.SID)
			require.NoError(t, err)
			require.Len(t, proofs, 2)
			for i, proof := range ageProofs() {
				assert.Equal(t, proof.ProvedAtMs, proofs[i].ProvedAtMs, "the time they proved it, and not the time of the date")
				assert.Equal(t, proof.Way, proofs[i].Way)
			}
			kept := b.account(ctx, t, id)
			assert.Equal(t, born.date, kept.DateOfBirthMs)
			assert.Equal(t, b.clock.Load(), kept.UpdatedAt.UnixMilli())
			assert.Empty(t, b.lines(ctx, t, "login_success"), "the session area writes the line of a session")
			lines := b.logs.FilterMessage("date_of_birth_kept").All()
			require.Len(t, lines, 1)
			assert.Equal(t, map[string]any{"user_id": id, "age_band": born.band, "status": "active"}, lines[0].ContextMap())
		})
	}

	t.Run("a child waits and has no token", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		id := b.person(ctx, t, ageHuman{market: "DE"})
		got, err := b.SubmitDateOfBirth(ctx, b.asked(ctx, t, id), ageBorn(14, 0))
		require.NoError(t, err, "the date was taken: that is no refusal")
		assert.Equal(t, identity.StatusPendingParentalConsent, got.User.Status)
		assert.Equal(t, "CHILD", got.User.AgeBand)
		assert.True(t, got.User.IsMinor)
		assert.Equal(t, identity.SignedIn{}, got.Session)
		assert.Empty(t, b.opening.all())
		assert.Empty(t, b.live(ctx, t, id))
		assert.Equal(t, identity.StatusPendingParentalConsent, b.account(ctx, t, id).Status)
		lines := b.logs.FilterMessage("date_of_birth_kept").All()
		require.Len(t, lines, 1)
		assert.Equal(t, map[string]any{"user_id": id, "age_band": "CHILD", "status": "pending_parental_consent"}, lines[0].ContextMap())
	})

	t.Run("a date that cannot be leaves the ticket as it was", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		id := b.person(ctx, t, ageHuman{})
		ticket := b.asked(ctx, t, id)
		for name, date := range map[string]*int64{"none": nil, "to come": ageBorn(-1, 0), "too long ago": ageBorn(151, 0)} {
			got, err := b.SubmitDateOfBirth(ctx, ticket, date)
			ageRefused(t, err, connect.CodeInvalidArgument, refusal.DateOfBirthInvalid)
			assert.Equal(t, Born{}, got, name)
		}
		assert.Nil(t, b.account(ctx, t, id).DateOfBirthMs)
		got, err := b.SubmitDateOfBirth(ctx, ticket, ageBorn(40, 0))
		require.NoError(t, err)
		assert.NotEmpty(t, got.Session.AccessToken)
	})

	t.Run("the first moment of 1970 is a date", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		id := b.person(ctx, t, ageHuman{})
		ticket := b.asked(ctx, t, id)
		_, err := b.SubmitDateOfBirth(ctx, ticket, new(int64(0)))
		require.NoError(t, err)
		assert.Equal(t, new(int64(0)), b.account(ctx, t, id).DateOfBirthMs)
		_, err = b.SubmitDateOfBirth(ctx, ticket, ageBorn(40, 0))
		ageRefused(t, err, connect.CodeFailedPrecondition, refusal.DateOfBirthAlreadySet)
	})

	t.Run("one who waited to be deleted waits no longer", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		id := b.person(ctx, t, ageHuman{status: identity.StatusPendingDeletion})
		got, err := b.SubmitDateOfBirth(ctx, b.asked(ctx, t, id), ageBorn(40, 0))
		require.NoError(t, err)
		assert.Equal(t, identity.StatusActive, got.User.Status, "the answer shows the account as signing in left it")
		assert.Equal(t, "ADULT", got.User.AgeBand)
	})
}

func TestSubmitDateOfBirthRefusesATicket(t *testing.T) {
	t.Parallel()
	b, ctx := newAgeOffice(t, ageAsks())
	id := b.person(ctx, t, ageHuman{})
	changedAt := b.account(ctx, t, id).UpdatedAt.UnixMilli()
	carried, err := json.Marshal(interrupted{Proved: ageProofs(), ChangedAt: changedAt})
	require.NoError(t, err)
	unproved, err := json.Marshal(interrupted{ChangedAt: changedAt})
	require.NoError(t, err)
	mint := func(ctx context.Context, purpose, userID, carried string, lasts time.Duration) string {
		ticket, err := b.Tickets.Mint(ctx, purpose, userID, json.RawMessage(carried), lasts)
		require.NoError(t, err)
		return ticket
	}
	elsewhere := identity.WithProject(ctx, identity.Project{ID: "another"})
	for name, ticket := range map[string]string{
		"empty":                       "",
		"for something else":          mint(ctx, ticketEnrolment, id, string(carried), time.Hour),
		"of another project":          mint(elsewhere, ticketDateOfBirth, id, string(carried), time.Hour),
		"too old":                     mint(ctx, ticketDateOfBirth, id, string(carried), -time.Minute),
		"for an account that is gone": mint(ctx, ticketDateOfBirth, "nobody", string(carried), time.Hour),
		"carries nothing":             mint(ctx, ticketDateOfBirth, id, `{}`, time.Hour),
		"carries nothing proved":      mint(ctx, ticketDateOfBirth, id, string(unproved), time.Hour),
		"carries something else":      mint(ctx, ticketDateOfBirth, id, `[1]`, time.Hour),
		"from before a change":        mint(ctx, ticketDateOfBirth, id, `{"proved":[{"Way":"password"}],"changed_at":1}`, time.Hour),
	} {
		got, err := b.SubmitDateOfBirth(ctx, ticket, ageBorn(40, 0))
		ageRefused(t, err, connect.CodeUnauthenticated, refusal.DateOfBirthTicketInvalid)
		assert.Equal(t, Born{}, got, name)
	}
	assert.Nil(t, b.account(ctx, t, id).DateOfBirthMs)
	assert.Empty(t, b.opening.all())
	assert.Empty(t, b.lines(ctx, t, ""))
}

func TestSubmitDateOfBirthStops(t *testing.T) {
	t.Parallel()
	t.Run("ages are not told apart any more", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		id := b.person(ctx, t, ageHuman{})
		ticket := b.asked(ctx, t, id)
		b.settings.rules = AgeRules{DateOfBirthRequired: true}
		_, err := b.SubmitDateOfBirth(ctx, ticket, ageBorn(40, 0))
		ageRefused(t, err, connect.CodeUnavailable, refusal.AgeRulesOff)
		assert.Nil(t, b.account(ctx, t, id).DateOfBirthMs)
		assert.Len(t, b.logs.FilterMessage("age_rules_off").All(), 1)
	})

	t.Run("a new password between the date and the session", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks(), ageMost)
		id := b.person(ctx, t, ageHuman{})
		ticket := b.asked(ctx, t, id)
		b.users.between = func() {
			assert.NoError(t, b.users.SetPassword(ctx, id, "hash", false, b.clock.Add(1)))
		}
		got, err := b.SubmitDateOfBirth(ctx, ticket, ageBorn(40, 0))
		ageRefused(t, err, connect.CodeUnauthenticated, refusal.DateOfBirthTicketInvalid)
		assert.Equal(t, Born{}, got)
		assert.Equal(t, ageBorn(40, 0), b.account(ctx, t, id).DateOfBirthMs, "the date stays")
		assert.Empty(t, b.live(ctx, t, id))
	})

	for name, c := range map[string]struct {
		breaks func(*ageBench)
		kept   bool
	}{
		"the settings":    {breaks: func(b *ageBench) { b.settings.fault = errAge }},
		"the account":     {breaks: func(b *ageBench) { b.users.broken = "Lock" }},
		"keeping it":      {breaks: func(b *ageBench) { b.users.broken = "SetDateOfBirth" }},
		"the new session": {breaks: func(b *ageBench) { b.opening.fault = errAge }, kept: true},
		"reading the account of the session": {breaks: func(b *ageBench) {
			b.users.between = func() { b.users.broken = "Lock" }
		}, kept: true},
	} {
		t.Run("a fault in "+name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newAgeOffice(t, ageAsks())
			id := b.person(ctx, t, ageHuman{})
			ticket := b.asked(ctx, t, id)
			c.breaks(b)
			got, err := b.SubmitDateOfBirth(ctx, ticket, ageBorn(40, 0))
			require.ErrorIs(t, err, errAge)
			ageFault(t, err)
			assert.Equal(t, Born{}, got)
			assert.Equal(t, c.kept, b.account(ctx, t, id).DateOfBirthMs != nil)
			assert.Empty(t, b.live(ctx, t, id), "no session without its answer")
		})
	}
}

func TestSubmitDateOfBirthOnce(t *testing.T) {
	t.Parallel()
	t.Run("the same ticket twice", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		id := b.person(ctx, t, ageHuman{})
		ticket := b.asked(ctx, t, id)
		_, err := b.SubmitDateOfBirth(ctx, ticket, ageBorn(40, 0))
		require.NoError(t, err)
		for _, date := range []*int64{ageBorn(40, 0), ageBorn(8, 0)} {
			got, err := b.SubmitDateOfBirth(ctx, ticket, date)
			ageRefused(t, err, connect.CodeFailedPrecondition, refusal.DateOfBirthAlreadySet)
			assert.Equal(t, Born{}, got)
		}
		assert.Equal(t, ageBorn(40, 0), b.account(ctx, t, id).DateOfBirthMs)
		assert.Len(t, b.live(ctx, t, id), 1)
	})

	t.Run("an adult's date and a child's at the same moment", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks(), ageMost)
		for range 10 {
			id := b.person(ctx, t, ageHuman{})
			before := b.signedIn(ctx, t, id)
			ticket := b.asked(ctx, t, id)
			var adult, child Born
			var adultErr, childErr error
			ageAtOnce(
				func() { adult, adultErr = b.SubmitDateOfBirth(ctx, ticket, ageBorn(40, 0)) },
				func() { child, childErr = b.SubmitDateOfBirth(ctx, ticket, ageBorn(8, 0)) },
			)
			kept := b.account(ctx, t, id)
			if adultErr == nil {
				ageRefused(t, childErr, connect.CodeFailedPrecondition, refusal.DateOfBirthAlreadySet)
				assert.Equal(t, ageBorn(40, 0), kept.DateOfBirthMs)
				assert.Equal(t, identity.StatusActive, kept.Status)
				assert.ElementsMatch(t, []string{before, adult.Session.SID}, b.live(ctx, t, id))
				continue
			}
			ageRefused(t, adultErr, connect.CodeFailedPrecondition, refusal.DateOfBirthAlreadySet)
			require.NoError(t, childErr)
			assert.Equal(t, ageBorn(8, 0), kept.DateOfBirthMs)
			assert.Equal(t, identity.StatusPendingParentalConsent, kept.Status)
			assert.Empty(t, child.Session.AccessToken)
			assert.Empty(t, b.live(ctx, t, id), "no session is open on an account that waits")
		}
	})

	t.Run("a product they are too young for", func(t *testing.T) {
		t.Parallel()
		rules := ageAsks()
		rules.ProductMinimum = "ADULT"
		b, ctx := newAgeOffice(t, rules)
		id := b.person(ctx, t, ageHuman{})
		ticket := b.asked(ctx, t, id)
		got, err := b.SubmitDateOfBirth(ctx, ticket, ageBorn(17, 0))
		ageRefused(t, err, connect.CodePermissionDenied, refusal.ProductAgeRestricted)
		assert.Equal(t, Born{}, got)
		assert.Equal(t, ageBorn(17, 0), b.account(ctx, t, id).DateOfBirthMs, "the date stays")

		_, err = b.SubmitDateOfBirth(ctx, ticket, ageBorn(18, 0))
		ageRefused(t, err, connect.CodeFailedPrecondition, refusal.DateOfBirthAlreadySet)
		assert.Equal(t, ageBorn(17, 0), b.account(ctx, t, id).DateOfBirthMs, "nobody tries one date after another")
		assert.Empty(t, b.live(ctx, t, id))
	})
}

func TestKeepDateOfBirth(t *testing.T) {
	t.Parallel()
	const active, waits, leaves = identity.StatusActive, identity.StatusPendingParentalConsent, identity.StatusPendingDeletion
	for name, c := range map[string]struct {
		years                int
		market, status, want string
		band                 string
	}{
		"a child in DE":                        {years: 8, market: "DE", want: waits, band: "CHILD"},
		"a child in US":                        {years: 8, market: "US", want: waits, band: "CHILD"},
		"14 in DE":                             {years: 14, market: "DE", want: waits, band: "CHILD"},
		"14 in US":                             {years: 14, market: "US", want: active, band: "TEEN"},
		"17 in DE":                             {years: 17, market: "DE", want: active, band: "TEEN"},
		"17 in US":                             {years: 17, market: "US", want: active, band: "TEEN"},
		"an adult in DE":                       {years: 18, market: "DE", want: active, band: "ADULT"},
		"an adult in US":                       {years: 18, market: "US", want: active, band: "ADULT"},
		"an adult who waits to be deleted":     {years: 40, market: "DE", status: leaves, want: leaves, band: "ADULT"},
		"a child of an account to be deleted":  {years: 8, market: "DE", status: leaves, want: waits, band: "CHILD"},
		"14 in a market the project has never": {years: 14, market: "FR", want: active, band: "TEEN"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newAgeOffice(t, ageAsks())
			id, other := b.person(ctx, t, ageHuman{market: c.market, status: c.status}), b.person(ctx, t, ageHuman{})
			first, second, theirs := b.signedIn(ctx, t, id), b.signedIn(ctx, t, id), b.signedIn(ctx, t, other)
			got, err := b.keep(ctx, t, id, ageBorn(c.years, 0))
			require.NoError(t, err)
			assert.Equal(t, c.want, got.Status)
			assert.Equal(t, c.band, got.AgeBand)
			after := b.account(ctx, t, id)
			require.NoError(t, b.Fill(ctx, &after))
			assert.Equal(t, after, got, "it returns the account as it is then")
			assert.Equal(t, ageBorn(c.years, 0), after.DateOfBirthMs)

			assert.Equal(t, []string{theirs}, b.live(ctx, t, other))
			signIns, told := b.lines(ctx, t, "login_success"), b.events.news.took()
			if c.want != waits {
				assert.Empty(t, told)
				assert.ElementsMatch(t, []string{first, second}, b.live(ctx, t, id))
				assert.Empty(t, signIns)
				return
			}
			for _, sid := range []string{first, second} {
				why, by := b.ended(ctx, t, sid)
				assert.Equal(t, "account_suspended", why)
				assert.Equal(t, id, by)
			}
			assert.Equal(t, []string{"user.deactivated " + id}, told)
			require.Len(t, signIns, 1)
			assert.Equal(t, id, signIns[0].Actor)
			assert.Equal(t, id, signIns[0].Target)
			assert.True(t, signIns[0].Success)
			assert.JSONEq(t, `{"method":"dob_completion","pending_parental_consent":true,"age_band":"CHILD"}`, string(signIns[0].Details))
		})
	}

	t.Run("a date is there", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		id := b.person(ctx, t, ageHuman{born: ageBorn(40, 0)})
		before := b.account(ctx, t, id)
		_, err := b.keep(ctx, t, id, ageBorn(8, 0))
		ageRefused(t, err, connect.CodeFailedPrecondition, refusal.DateOfBirthAlreadySet)
		assert.Equal(t, before, b.account(ctx, t, id))
	})
	t.Run("the account is gone", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		err := b.DB.InTx(ctx, func(ctx context.Context) error {
			_, err := b.keepDateOfBirth(ctx, ageAsks(), "nobody", interrupted{}, *ageBorn(40, 0))
			return err
		})
		ageRefused(t, err, connect.CodeUnauthenticated, refusal.DateOfBirthTicketInvalid)
	})
	t.Run("no line of the audit list or the log has the date", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		date := ageOn(2019, time.March, 4)
		id := b.person(ctx, t, ageHuman{})
		b.signedIn(ctx, t, id)
		_, err := b.SubmitDateOfBirth(ctx, b.asked(ctx, t, id), date)
		require.NoError(t, err)
		lines := b.lines(ctx, t, "")
		require.NotEmpty(t, lines)
		said, err := json.Marshal(lines)
		require.NoError(t, err)
		var all strings.Builder
		all.Write(said)
		for _, line := range b.logs.All() {
			fields, err := json.Marshal(line.ContextMap())
			require.NoError(t, err)
			all.WriteString(line.Message)
			all.Write(fields)
		}
		assert.NotContains(t, all.String(), strconv.FormatInt(*date, 10))
		assert.NotContains(t, all.String(), "2019-03-04")
	})
	t.Run("a fault keeps nothing", func(t *testing.T) {
		t.Parallel()
		for what, breaks := range map[string]func(*ageBench){
			"the account":     func(b *ageBench) { b.users.broken = "Lock" },
			"the date":        func(b *ageBench) { b.users.broken = "SetDateOfBirth" },
			"ending sessions": func(b *ageBench) { b.ending.fault = errAge },
			"the listeners":   func(b *ageBench) { b.events.news.fails = errAge },
		} {
			b, ctx := newAgeOffice(t, ageAsks())
			id := b.person(ctx, t, ageHuman{})
			sid := b.signedIn(ctx, t, id)
			before := b.account(ctx, t, id)
			breaks(b)
			_, err := b.keep(ctx, t, id, ageBorn(8, 0))
			require.ErrorIs(t, err, errAge, what)
			ageFault(t, err)
			assert.Equal(t, before, b.account(ctx, t, id), what)
			assert.Equal(t, []string{sid}, b.live(ctx, t, id), what)
		}
	})
	t.Run("without its audit line nothing is kept", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		id := b.person(ctx, t, ageHuman{})
		b.events.fault = errAge
		_, err := b.keep(ctx, t, id, ageBorn(8, 0))
		require.ErrorIs(t, err, errAge)
		assert.Nil(t, b.account(ctx, t, id).DateOfBirthMs)
	})
}

func TestStillStands(t *testing.T) {
	t.Parallel()
	at := ageNoon.UnixMilli()
	for name, c := range map[string]struct {
		user   identity.User
		code   connect.Code
		reason refusal.Reason
	}{
		"unchanged":           {user: identity.User{Status: identity.StatusActive, UpdatedAt: ageNoon}},
		"waits to be deleted": {user: identity.User{Status: identity.StatusPendingDeletion, UpdatedAt: ageNoon}},
		"in another place's time": {user: identity.User{
			Status: identity.StatusActive, UpdatedAt: ageNoon.In(time.FixedZone("", 60*60)),
		}},
		"a new password since": {
			user: identity.User{Status: identity.StatusActive, UpdatedAt: ageNoon.Add(time.Millisecond)},
			code: connect.CodeUnauthenticated, reason: refusal.DateOfBirthTicketInvalid,
		},
		"waits for a consent": {
			user: identity.User{Status: identity.StatusPendingParentalConsent, UpdatedAt: ageNoon},
			code: connect.CodeFailedPrecondition, reason: refusal.ParentalConsentRequired,
		},
		"waits for a consent since": {
			user: identity.User{Status: identity.StatusPendingParentalConsent, UpdatedAt: ageNoon.Add(time.Minute)},
			code: connect.CodeFailedPrecondition, reason: refusal.ParentalConsentRequired,
		},
		"deactivated": {
			user: identity.User{Status: identity.StatusDeactivated, UpdatedAt: ageNoon},
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive,
		},
		"suspended": {
			user: identity.User{Status: "suspended", UpdatedAt: ageNoon},
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive,
		},
		"invited": {
			user: identity.User{Status: identity.StatusInvited, UpdatedAt: ageNoon},
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive,
		},
		"merged into another": {
			user: identity.User{Status: identity.StatusActive, MergedIntoUserID: "another", UpdatedAt: ageNoon},
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := stillStands(c.user, interrupted{ChangedAt: at})
			if c.reason == "" {
				require.NoError(t, err)
				return
			}
			ageRefused(t, err, c.code, c.reason)
		})
	}
}
