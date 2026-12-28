package family

import (
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestServiceMarket(t *testing.T) {
	t.Parallel()
	b, ctx := newAgeBench(t, ageAsks())
	got, err := b.Market(ctx, " de ")
	require.NoError(t, err)
	assert.Equal(t, "DE", got)

	got, err = b.Market(ctx, "FR")
	ageRefused(t, err, connect.CodeInvalidArgument, refusal.MarketUnknown)
	assert.Empty(t, got)

	b.settings.fault = errAge
	got, err = b.Market(ctx, "DE")
	require.ErrorIs(t, err, errAge)
	ageFault(t, err)
	assert.Empty(t, got)
}

func TestAge(t *testing.T) {
	t.Parallel()
	optional := ageAsks()
	optional.DateOfBirthRequired = false
	for name, c := range map[string]struct {
		rules  AgeRules
		born   *int64
		market string
		child  bool
		reason refusal.Reason
	}{
		"none asked, none given":                       {rules: optional},
		"none asked, none given, ages not told apart":  {rules: AgeRules{}},
		"asked for and missing":                        {rules: ageAsks(), reason: refusal.DateOfBirthInvalid},
		"a child":                                      {rules: ageAsks(), born: ageBorn(8, 0), child: true},
		"a teenager":                                   {rules: ageAsks(), born: ageBorn(17, 0)},
		"an adult":                                     {rules: ageAsks(), born: ageBorn(40, 0)},
		"a child where none is asked":                  {rules: optional, born: ageBorn(8, 0), child: true},
		"a child in this market":                       {rules: ageAsks(), born: ageBorn(14, 0), market: "de", child: true},
		"and no child in that one":                     {rules: ageAsks(), born: ageBorn(14, 0), market: "US"},
		"a date to come where none is asked":           {rules: optional, born: ageBorn(-1, 0), reason: refusal.DateOfBirthInvalid},
		"a date to come where ages are not told apart": {rules: AgeRules{}, born: ageBorn(-1, 0), reason: refusal.DateOfBirthInvalid},
		"a child where ages are not told apart":        {rules: AgeRules{}, born: ageBorn(8, 0)},
		"150 years ago and a day":                      {rules: ageAsks(), born: ageBorn(150, 1), reason: refusal.DateOfBirthInvalid},
		"the first moment of 1970":                     {rules: ageAsks(), born: new(int64(0))},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newAgeBench(t, c.rules)
			child, err := b.Age(ctx, c.born, c.market)
			if c.reason != "" {
				ageRefused(t, err, connect.CodeInvalidArgument, c.reason)
				assert.False(t, child)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.child, child)
		})
	}

	t.Run("asked for while ages are not told apart", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, AgeRules{DateOfBirthRequired: true})
		_, err := b.Age(ctx, ageBorn(40, 0), "")
		ageRefused(t, err, connect.CodeUnavailable, refusal.AgeRulesOff)
		lines := b.logs.All()
		require.Len(t, lines, 1)
		assert.Equal(t, "age_rules_off", lines[0].Message)
		assert.Equal(t, zapcore.WarnLevel, lines[0].Level)
		assert.Equal(t, map[string]any{"project_id": "project"}, lines[0].ContextMap())
	})
	t.Run("the settings cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, ageAsks())
		b.settings.fault = errAge
		child, err := b.Age(ctx, ageBorn(8, 0), "")
		require.ErrorIs(t, err, errAge)
		ageFault(t, err)
		assert.False(t, child)
	})
	t.Run("the lines make no sense", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, AgeRules{Bands: true})
		child, err := b.Age(ctx, ageBorn(8, 0), "")
		ageFault(t, err)
		assert.False(t, child)
	})
}

func TestEnter(t *testing.T) {
	t.Parallel()
	const child, teen, adult = "CHILD", "TEEN", "ADULT"
	all := ageAsks()
	all.CheckRequired, all.ProductMinimum = true, adult
	user := func(change func(*identity.User)) *identity.User {
		u := &identity.User{ID: "user-1", Status: identity.StatusActive, Kind: identity.UserKindHuman, UpdatedAt: ageNoon}
		change(u)
		return u
	}
	born := func(years int) func(*identity.User) {
		return func(u *identity.User) { u.DateOfBirthMs = ageBorn(years, 0) }
	}
	for name, c := range map[string]struct {
		rules  AgeRules
		user   *identity.User
		code   connect.Code
		reason refusal.Reason
		band   string
	}{
		"nothing is asked": {rules: AgeRules{}, user: user(func(*identity.User) {})},
		"an adult who has everything": {rules: all, user: user(func(u *identity.User) {
			u.DateOfBirthMs, u.IDVVerified = ageBorn(40, 0), true
		})},
		"no date of birth": {
			rules: AgeRules{Bands: true, DateOfBirthRequired: true, Markets: ageMarkets()}, user: user(func(*identity.User) {}),
			code: connect.CodeFailedPrecondition, reason: refusal.DOBRequired,
		},
		"a date that was kept long ago and is none": {
			rules: ageAsks(), user: user(func(u *identity.User) { u.DateOfBirthMs = ageBorn(-1, 0) }),
			code: connect.CodeInvalidArgument, reason: refusal.DateOfBirthInvalid,
		},
		"such a date where none is asked": {rules: AgeRules{Bands: true, Markets: ageMarkets()}, user: user(born(-1))},
		"no identity check": {
			rules: AgeRules{CheckRequired: true}, user: user(func(*identity.User) {}),
			code: connect.CodeFailedPrecondition, reason: refusal.IdentityVerificationRequired,
		},
		"an identity check": {rules: AgeRules{CheckRequired: true}, user: user(func(u *identity.User) { u.IDVVerified = true })},
		"the check comes before the date": {
			rules: AgeRules{Bands: true, DateOfBirthRequired: true, CheckRequired: true, Markets: ageMarkets()}, user: user(func(*identity.User) {}),
			code: connect.CodeFailedPrecondition, reason: refusal.IdentityVerificationRequired,
		},
		"too young for the product": {
			rules: AgeRules{Bands: true, ProductMinimum: adult, Markets: ageMarkets()}, user: user(born(17)),
			code: connect.CodePermissionDenied, reason: refusal.ProductAgeRestricted, band: teen,
		},
		"old enough for the product": {rules: AgeRules{Bands: true, ProductMinimum: teen, Markets: ageMarkets()}, user: user(born(17))},
		"an unknown age is no hindrance to them": {
			rules: AgeRules{Bands: true, ProductMinimum: adult, Markets: ageMarkets()}, user: user(func(*identity.User) {}),
		},
		"a child without a consent is told of that alone": {
			rules: all, user: user(func(u *identity.User) {
				u.Status, u.DateOfBirthMs = identity.StatusPendingParentalConsent, ageBorn(8, 0)
			}),
			code: connect.CodeFailedPrecondition, reason: refusal.ParentalConsentRequired, band: child,
		},
		"so is one whose date is not known": {
			rules: all, user: user(func(u *identity.User) { u.Status = identity.StatusPendingParentalConsent }),
			code: connect.CodeFailedPrecondition, reason: refusal.ParentalConsentRequired,
		},
		"and one where nothing is asked any more": {
			rules: AgeRules{}, user: user(func(u *identity.User) { u.Status = identity.StatusPendingParentalConsent }),
			code: connect.CodeFailedPrecondition, reason: refusal.ParentalConsentRequired,
		},
		"a child with a consent":             {rules: ageAsks(), user: user(born(8))},
		"another status is not its business": {rules: AgeRules{}, user: user(func(u *identity.User) { u.Status = identity.StatusDeactivated })},
		"one that waits to be deleted enters": {rules: ageAsks(), user: user(func(u *identity.User) {
			u.Status, u.DateOfBirthMs = identity.StatusPendingDeletion, ageBorn(40, 0)
		})},
		"anonymous has no date and no check": {
			rules: AgeRules{Bands: true, DateOfBirthRequired: true, CheckRequired: true, Markets: ageMarkets()},
			user:  user(func(u *identity.User) { u.IsAnonymous = true }),
		},
		"anonymous does not pass a product's lowest age": {
			rules: AgeRules{Bands: true, ProductMinimum: child, Markets: ageMarkets()}, user: user(func(u *identity.User) { u.IsAnonymous = true }),
			code: connect.CodePermissionDenied, reason: refusal.ProductAgeRestricted,
		},
		"a date is asked for while ages are not told apart": {
			rules: AgeRules{DateOfBirthRequired: true}, user: user(born(40)),
			code: connect.CodeUnavailable, reason: refusal.AgeRulesOff,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newAgeBench(t, c.rules)
			before := *c.user
			err := b.Enter(ctx, c.user, ageSignIn(c.user.ID))
			assert.Equal(t, before, *c.user, "asking changes nothing")
			held := b.logs.FilterMessage("session_held_back").All()
			if c.reason == "" {
				require.NoError(t, err)
				assert.Empty(t, b.logs.All())
				return
			}
			ageRefused(t, err, c.code, c.reason)
			require.Len(t, held, 1)
			assert.Equal(t, zapcore.InfoLevel, held[0].Level)
			assert.Equal(t, map[string]any{"reason": string(c.reason), "user_id": "user-1", "age_band": c.band}, held[0].ContextMap())
		})
	}

	t.Run("a non-human identity is asked nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, all)
		b.settings.fault = errAge
		require.NoError(t, b.Enter(ctx, user(func(u *identity.User) { u.Kind = identity.UserKindNonHuman }), identity.NewSession{}))
		assert.Zero(t, b.settings.reads.Load())
	})
	t.Run("the settings cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, AgeRules{})
		b.settings.fault = errAge
		err := b.Enter(ctx, user(born(40)), ageSignIn("user-1"))
		require.ErrorIs(t, err, errAge)
		ageFault(t, err)
		assert.Empty(t, b.logs.All())
	})
	t.Run("the lines make no sense", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, AgeRules{Bands: true})
		ageFault(t, b.Enter(ctx, user(born(40)), ageSignIn("user-1")))
	})
}

func TestEnterWhileWaitingToBeDeleted(t *testing.T) {
	t.Parallel()
	const leaves = identity.StatusPendingDeletion
	for name, c := range map[string]struct {
		rules                   AgeRules
		person                  ageHuman
		consented, taken, alone bool
		held                    bool
	}{
		"a child with a consent":                  {rules: ageAsks(), person: ageHuman{status: leaves, born: ageBorn(8, 0)}, consented: true},
		"a child without one":                     {rules: ageAsks(), person: ageHuman{status: leaves, born: ageBorn(8, 0)}, held: true},
		"a child whose consent was taken back":    {rules: ageAsks(), person: ageHuman{status: leaves, born: ageBorn(8, 0)}, taken: true, held: true},
		"a child whose guardian's account closed": {rules: ageAsks(), person: ageHuman{status: leaves, born: ageBorn(8, 0)}, consented: true, alone: true, held: true},
		"a child in this market":                  {rules: ageAsks(), person: ageHuman{status: leaves, market: "DE", born: ageBorn(14, 0)}, held: true},
		"and none in that one":                    {rules: ageAsks(), person: ageHuman{status: leaves, market: "US", born: ageBorn(14, 0)}},
		"where ages are not told apart":           {rules: AgeRules{}, person: ageHuman{status: leaves, born: ageBorn(8, 0)}},
		"a child who does not wait to be deleted": {rules: ageAsks(), person: ageHuman{born: ageBorn(8, 0)}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newAgeOffice(t, c.rules)
			id := b.person(ctx, t, c.person)
			if c.consented {
				guardian := b.consent(ctx, t, id, 0)
				if c.alone {
					b.closed(ctx, t, guardian)
				}
			}
			if c.taken {
				b.consent(ctx, t, id, b.clock.Load()-ageMinute)
			}
			u := b.account(ctx, t, id)
			err := b.Enter(ctx, &u, ageSignIn(id))
			if !c.held {
				require.NoError(t, err)
				return
			}
			ageRefused(t, err, connect.CodeFailedPrecondition, refusal.ParentalConsentRequired)
			assert.Equal(t, u, b.account(ctx, t, id), "it goes on waiting to be deleted")
		})
	}

	t.Run("a status is compared in any case", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		u := b.account(ctx, t, b.person(ctx, t, ageHuman{status: leaves, born: ageBorn(8, 0)}))
		u.Status = "Pending_Deletion"
		ageRefused(t, b.Enter(ctx, &u, ageSignIn(u.ID)), connect.CodeFailedPrecondition, refusal.ParentalConsentRequired)
	})
}

func TestAskDateOfBirth(t *testing.T) {
	t.Parallel()
	alice := &identity.User{
		ID: "user-1", Email: "alice@acme.example", Name: "Alice", PhoneNumber: "+1 555 0100", Status: identity.StatusActive, UpdatedAt: ageNoon,
	}
	t.Run("the ticket brings back what was proved", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, ageAsks())
		n := identity.NewSession{UserID: alice.ID, Proved: ageProofs(), TenantID: "acme", NewAccount: true, Recovers: true}
		err := b.askDateOfBirth(ctx, alice, n)
		require.ErrorContains(t, err, "dob_required")
		var why *identity.Refusal
		require.ErrorAs(t, err, &why)
		assert.Regexp(t, "^dob_required: ", why.Say, "apps look for the word it begins with")

		userID, carried, err := b.stopped(ctx, ageTicket(t, err))
		require.NoError(t, err)
		assert.Equal(t, alice.ID, userID)
		assert.Equal(t, interrupted{
			Proved: ageProofs(), TenantID: "acme", NewAccount: true, Recovers: true, ChangedAt: ageNoon.UnixMilli(),
		}, carried)
	})
	t.Run("it says nothing of the person", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, ageAsks())
		ageTicket(t, b.askDateOfBirth(ctx, alice, ageSignIn(alice.ID)))
		require.Len(t, b.key.signed, 1)
		claims, err := json.Marshal(b.key.signed[0])
		require.NoError(t, err)
		for _, theirs := range []string{alice.Email, alice.Name, alice.PhoneNumber} {
			assert.NotContains(t, string(claims), theirs)
		}
		var kept map[string]any
		require.NoError(t, json.Unmarshal(b.key.signed[0].Carried, &kept))
		names := make([]string, 0, len(kept))
		for name := range kept {
			names = append(names, name)
		}
		assert.ElementsMatch(t, []string{"proved", "tenant_id", "new_account", "recovers", "changed_at"}, names)
	})
	t.Run("nothing was proved", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, ageAsks())
		assert.Empty(t, ageTicket(t, b.askDateOfBirth(ctx, alice, identity.NewSession{})), "there is no sign-in to go on with")
		assert.Empty(t, b.key.signed)
	})
	t.Run("the key cannot be reached", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, ageAsks())
		b.key.fault = errAge
		err := b.askDateOfBirth(ctx, alice, ageSignIn(alice.ID))
		require.ErrorIs(t, err, errAge)
		ageFault(t, err)
	})
}

func TestFill(t *testing.T) {
	t.Parallel()
	person := func(market string, born *int64) *identity.User {
		return &identity.User{Market: market, DateOfBirthMs: born}
	}
	t.Run("everybody in the list, each by their own market", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, ageAsks())
		child, teen, adult, unknown := person("US", ageBorn(8, 0)), person("US", ageBorn(17, 0)), person("US", ageBorn(18, 0)), person("US", nil)
		here, there := person("DE", ageBorn(14, 0)), person("US", ageBorn(14, 0))
		require.NoError(t, b.Fill(ctx, child, nil, teen, adult, unknown, here, there))
		for _, c := range []struct {
			u     *identity.User
			band  string
			minor bool
		}{{child, "CHILD", true}, {teen, "TEEN", true}, {adult, "ADULT", false}, {unknown, "", false}, {here, "CHILD", true}, {there, "TEEN", true}} {
			assert.Equal(t, c.band, c.u.AgeBand)
			assert.Equal(t, c.minor, c.u.IsMinor)
		}
		assert.EqualValues(t, 1, b.settings.reads.Load(), "a list asks once")
	})
	t.Run("ages are not told apart", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, AgeRules{Markets: ageMarkets()})
		child := person("US", ageBorn(8, 0))
		child.AgeBand, child.IsMinor = "CHILD", true
		require.NoError(t, b.Fill(ctx, child))
		assert.Empty(t, child.AgeBand)
		assert.False(t, child.IsMinor)
	})
	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, ageAsks())
		b.settings.fault = errAge
		require.NoError(t, b.Fill(ctx))
		require.NoError(t, b.Fill(ctx, nil, nil))
		assert.Zero(t, b.settings.reads.Load())
	})
	t.Run("a fault", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, AgeRules{Bands: true})
		ageFault(t, b.Fill(ctx, person("US", ageBorn(8, 0))))
		b.settings.fault = errAge
		require.ErrorIs(t, b.Fill(ctx, person("US", nil)), errAge)
	})
}

func TestKeepsLess(t *testing.T) {
	t.Parallel()
	less, off := ageAsks(), ageAsks()
	less.KeepLess = true
	off.KeepLess, off.Bands = true, false
	for name, c := range map[string]struct {
		rules  AgeRules
		born   *int64
		market string
		want   bool
	}{
		"a child":                          {less, ageBorn(8, 0), "US", true},
		"a child in this market":           {less, ageBorn(14, 0), "DE", true},
		"a teenager":                       {less, ageBorn(14, 0), "US", false},
		"an adult":                         {less, ageBorn(40, 0), "US", false},
		"no date":                          {less, nil, "US", false},
		"a child the project keeps all of": {ageAsks(), ageBorn(8, 0), "US", false},
		"ages not told apart":              {off, ageBorn(8, 0), "US", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newAgeBench(t, c.rules)
			got, err := b.KeepsLess(ctx, &identity.User{Market: c.market, DateOfBirthMs: c.born})
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("a fault", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeBench(t, AgeRules{Bands: true, KeepLess: true})
		_, err := b.KeepsLess(ctx, &identity.User{DateOfBirthMs: ageBorn(8, 0)})
		ageFault(t, err)
		b.settings.fault = errAge
		_, err = b.KeepsLess(ctx, &identity.User{})
		require.ErrorIs(t, err, errAge)
	})
}

func TestRegate(t *testing.T) {
	t.Parallel()
	const active, waits = identity.StatusActive, identity.StatusPendingParentalConsent
	const off, leaves = identity.StatusDeactivated, identity.StatusPendingDeletion
	for name, c := range map[string]struct {
		person                  ageHuman
		consented, taken, alone bool
		want                    string
	}{
		"becomes a child":                         {person: ageHuman{market: "DE", born: ageBorn(14, 0)}, want: waits},
		"becomes a child, a consent taken back":   {person: ageHuman{market: "DE", born: ageBorn(14, 0)}, taken: true, want: waits},
		"a child with a consent":                  {person: ageHuman{market: "DE", born: ageBorn(8, 0)}, consented: true, want: active},
		"a child whose guardian's account closed": {person: ageHuman{market: "DE", born: ageBorn(8, 0)}, consented: true, alone: true, want: waits},
		"no child in the new market":              {person: ageHuman{market: "US", born: ageBorn(14, 0)}, want: active},
		"an unknown market has the default":       {person: ageHuman{market: "FR", born: ageBorn(14, 0)}, want: active},
		"waits already":                           {person: ageHuman{status: waits, market: "DE", born: ageBorn(14, 0)}, want: waits},
		"the new market would free them":          {person: ageHuman{status: waits, market: "US", born: ageBorn(14, 0)}, want: waits},
		"deactivated stays so":                    {person: ageHuman{status: off, market: "DE", born: ageBorn(8, 0)}, want: off},
		"waits to be deleted":                     {person: ageHuman{status: leaves, market: "DE", born: ageBorn(8, 0)}, want: leaves},
		"no date of birth":                        {person: ageHuman{market: "DE"}, want: active},
		"merged into another":                     {person: ageHuman{market: "DE", born: ageBorn(8, 0), merged: "another"}, want: active},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newAgeOffice(t, ageAsks())
			ctx = identity.WithCaller(ctx, identity.Caller{UserID: "admin"})
			id := b.person(ctx, t, c.person)
			sid := b.signedIn(ctx, t, id)
			if c.consented {
				guardian := b.consent(ctx, t, id, 0)
				if c.alone {
					b.closed(ctx, t, guardian)
				}
			}
			if c.taken {
				b.consent(ctx, t, id, b.clock.Load()-ageMinute)
			}
			before := b.account(ctx, t, id)

			require.NoError(t, b.regate(ctx, id))
			after, why, by := b.account(ctx, t, id), "", ""
			assert.Equal(t, c.want, after.Status)
			line := b.logs.FilterMessage("market_changed_to_wait").All()
			if c.want == before.Status {
				assert.Equal(t, before, after, "nothing of the account changed")
				assert.Empty(t, line)
			} else {
				why, by = "account_suspended", "admin"
				require.Len(t, line, 1)
				assert.Equal(t, map[string]any{"user_id": id}, line[0].ContextMap())
			}
			gotWhy, gotBy := b.ended(ctx, t, sid)
			assert.Equal(t, []string{why, by}, []string{gotWhy, gotBy}, "why their session ended, and who ended it")
		})
	}

	t.Run("no such account", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		require.NoError(t, b.regate(ctx, "nobody"))
	})
	t.Run("work nobody asked for", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAgeOffice(t, ageAsks())
		id := b.person(ctx, t, ageHuman{market: "DE", born: ageBorn(14, 0)})
		sid := b.signedIn(ctx, t, id)
		require.NoError(t, b.regate(ctx, id))
		_, by := b.ended(ctx, t, sid)
		assert.Equal(t, "system", by)
	})
	t.Run("a fault leaves the account and its sessions", func(t *testing.T) {
		t.Parallel()
		for what, breaks := range map[string]func(*ageBench){
			"the account":     func(b *ageBench) { b.users.broken = "Lock" },
			"the settings":    func(b *ageBench) { b.settings.fault = errAge },
			"the status":      func(b *ageBench) { b.users.broken = "SetStatus" },
			"ending sessions": func(b *ageBench) { b.ending.fault = errAge },
		} {
			b, ctx := newAgeOffice(t, ageAsks())
			id := b.person(ctx, t, ageHuman{market: "DE", born: ageBorn(14, 0)})
			sid := b.signedIn(ctx, t, id)
			breaks(b)
			err := b.regate(ctx, id)
			require.ErrorIs(t, err, errAge, what)
			ageFault(t, err)
			assert.Equal(t, active, b.account(ctx, t, id).Status, what)
			assert.Equal(t, []string{sid}, b.live(ctx, t, id), what)
			assert.Empty(t, b.logs.FilterMessage("market_changed_to_wait").All(), what)
		}
	})
}
