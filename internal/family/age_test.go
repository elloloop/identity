package family

import (
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/agegate"
)

func TestThresholds(t *testing.T) {
	t.Parallel()
	de, us, otherwise := Thresholds{ChildMaxAge: 15, AdultAge: 18}, Thresholds{ChildMaxAge: 12, AdultAge: 18}, Thresholds{ChildMaxAge: 9, AdultAge: 21}
	two := map[string]Thresholds{"DE": de, "US": us}
	for name, c := range map[string]struct {
		rules  AgeRules
		market string
		want   Thresholds
	}{
		"a project without markets":      {AgeRules{Otherwise: otherwise, DefaultMarket: "US"}, "US", otherwise},
		"its own market":                 {AgeRules{Markets: two, DefaultMarket: "US", Otherwise: otherwise}, "DE", de},
		"typed small, with spaces":       {AgeRules{Markets: two, DefaultMarket: "US"}, "  de ", de},
		"an unknown one has the default": {AgeRules{Markets: two, DefaultMarket: "US", Otherwise: otherwise}, "FR", us},
		"none has the default":           {AgeRules{Markets: two, DefaultMarket: "DE", Otherwise: otherwise}, "", de},
		"unknown and no default has the highest of each": {
			AgeRules{Markets: map[string]Thresholds{"DE": de, "JP": {ChildMaxAge: 12, AdultAge: 20}}, Otherwise: otherwise},
			"FR",
			Thresholds{ChildMaxAge: 15, AdultAge: 20},
		},
		"none and no default has the highest of each": {
			AgeRules{Markets: map[string]Thresholds{"DE": de, "JP": {ChildMaxAge: 12, AdultAge: 20}}},
			"",
			Thresholds{ChildMaxAge: 15, AdultAge: 20},
		},
		"a default that is no market of theirs has the highest of each": {
			AgeRules{Markets: two, DefaultMarket: "FR", Otherwise: otherwise}, "FR", de,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, c.rules.thresholds(c.market))
		})
	}
}

func TestBand(t *testing.T) {
	t.Parallel()
	rules := AgeRules{Bands: true, Otherwise: Thresholds{ChildMaxAge: 12, AdultAge: 18}}
	day := func(year int, month time.Month, day int) time.Time {
		return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	}
	const moment = time.Millisecond
	for name, c := range map[string]struct {
		born *int64
		now  time.Time
		want agegate.AgeBand
	}{
		"no date":                                   {nil, ageNoon, agegate.BandUnknown},
		"born today":                                {ageOn(2027, time.January, 15), ageNoon, agegate.BandChild},
		"the last moment of a child":                {ageOn(2014, time.March, 10), day(2027, time.March, 10).Add(-moment), agegate.BandChild},
		"the birthday that ends it":                 {ageOn(2014, time.March, 10), day(2027, time.March, 10), agegate.BandTeen},
		"the last moment of a teenager":             {ageOn(2009, time.March, 10), day(2027, time.March, 10).Add(-moment), agegate.BandTeen},
		"the birthday that makes an adult":          {ageOn(2009, time.March, 10), day(2027, time.March, 10), agegate.BandAdult},
		"born 29 February, on 28 February":          {ageOn(2012, time.February, 29), day(2025, time.March, 1).Add(-moment), agegate.BandChild},
		"born 29 February, on 1 March":              {ageOn(2012, time.February, 29), day(2025, time.March, 1), agegate.BandTeen},
		"before 1970":                               {ageOn(1950, time.June, 1), ageNoon, agegate.BandAdult},
		"the first moment of 1970":                  {new(int64(0)), ageNoon, agegate.BandAdult},
		"the first moment of 1970, to a child then": {new(int64(0)), day(1980, time.January, 1), agegate.BandChild},
		"a date to come":                            {new(ageNoon.Add(moment).UnixMilli()), ageNoon, agegate.BandUnknown},
		"a date too long ago":                       {ageOn(1876, time.January, 1), ageNoon, agegate.BandUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := rules.band(c.born, "", c.now.UnixMilli())
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("ages are not told apart", func(t *testing.T) {
		t.Parallel()
		got, err := AgeRules{Otherwise: rules.Otherwise}.band(ageBorn(5, 0), "", ageNoon.UnixMilli())
		require.NoError(t, err)
		assert.Equal(t, agegate.BandUnknown, got)
	})
	for name, lines := range map[string]Thresholds{
		"no lines at all":            {},
		"an adult before a teenager": {ChildMaxAge: 18, AdultAge: 18},
		"below nought":               {ChildMaxAge: -1, AdultAge: 18},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := AgeRules{Bands: true, Otherwise: lines}.band(ageBorn(30, 0), "", ageNoon.UnixMilli())
			ageFault(t, err)
		})
	}
}

func TestMarket(t *testing.T) {
	t.Parallel()
	with, without := AgeRules{Markets: ageMarkets(), DefaultMarket: "US"}, AgeRules{}
	for name, c := range map[string]struct {
		rules       AgeRules
		typed, want string
	}{
		"empty":                                {with, "", ""},
		"nothing but spaces":                   {with, "  ", ""},
		"known":                                {with, "DE", "DE"},
		"known, in small letters":              {with, " de ", "DE"},
		"anything, where the project has none": {without, "fr", "FR"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := c.rules.market(c.typed)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("unknown", func(t *testing.T) {
		t.Parallel()
		got, err := with.market("FR")
		ageRefused(t, err, connect.CodeInvalidArgument, refusal.MarketUnknown)
		assert.Empty(t, got)
	})
}

func TestRecordedMarket(t *testing.T) {
	t.Parallel()
	with := AgeRules{Markets: ageMarkets(), DefaultMarket: "US"}
	for name, c := range map[string]struct {
		rules        AgeRules
		market, want string
	}{
		"its own":        {with, "de", "DE"},
		"an unknown one": {with, "FR", "US"},
		"none":           {with, "", "US"},
		"an unknown one in a project of no default": {AgeRules{Markets: ageMarkets()}, "FR", ""},
		"a project without markets":                 {AgeRules{DefaultMarket: "US"}, "DE", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, c.rules.recordedMarket(c.market))
		})
	}
}

func TestCheckDateOfBirth(t *testing.T) {
	t.Parallel()
	now := ageNoon.UnixMilli()
	oldest := ageNoon.AddDate(-agegate.MaxRecordedAgeYears, 0, 0)
	for name, c := range map[string]struct {
		born *int64
		ok   bool
	}{
		"none":                     {nil, false},
		"now":                      {&now, true},
		"a moment from now":        {new(now + 1), false},
		"150 years ago to the day": {new(oldest.UnixMilli()), true},
		"a moment longer ago":      {new(oldest.UnixMilli() - 1), false},
		"a day longer ago":         {new(oldest.AddDate(0, 0, -1).UnixMilli()), false},
		"the first moment of 1970": {new(int64(0)), true},
		"before 1970":              {ageOn(1950, time.June, 1), true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := checkDateOfBirth(c.born, now)
			if c.ok {
				require.NoError(t, err)
				return
			}
			ageRefused(t, err, connect.CodeInvalidArgument, refusal.DateOfBirthInvalid)
		})
	}
}

func TestAdmits(t *testing.T) {
	t.Parallel()
	const child, teen, adult, unknown = agegate.BandChild, agegate.BandTeen, agegate.BandAdult, agegate.BandUnknown
	for minimum, admitted := range map[string]map[agegate.AgeBand]bool{
		"":         {child: true, teen: true, adult: true, unknown: true},
		"CHILD":    {child: true, teen: true, adult: true, unknown: true},
		"TEEN":     {child: false, teen: true, adult: true, unknown: true},
		"ADULT":    {child: false, teen: false, adult: true, unknown: true},
		"adult":    {child: false, teen: false, adult: true, unknown: true},
		"TODDLERS": {child: true, teen: true, adult: true, unknown: true},
	} {
		for band, want := range admitted {
			t.Run("minimum "+minimum+", band "+string(band), func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, want, AgeRules{ProductMinimum: minimum}.admits(band, false))
			})
		}
	}

	t.Run("anonymous", func(t *testing.T) {
		t.Parallel()
		for minimum, want := range map[string]bool{"": true, "CHILD": false, "TEEN": false, "ADULT": false, "TODDLERS": true} {
			assert.Equal(t, want, AgeRules{ProductMinimum: minimum}.admits(unknown, true), "a minimum of %q", minimum)
		}
	})
}

func TestGuardianMayAct(t *testing.T) {
	t.Parallel()
	loose := AgeRules{Bands: true, Markets: ageMarkets(), DefaultMarket: "US"}
	strict := loose
	strict.GuardianKnownAdult = true
	adult := func(change func(*identity.User)) *identity.User {
		u := &identity.User{ID: "guardian", Status: identity.StatusActive, DateOfBirthMs: ageBorn(40, 0)}
		change(u)
		return u
	}
	for name, u := range map[string]*identity.User{
		"nobody":              nil,
		"anonymous":           adult(func(u *identity.User) { u.IsAnonymous = true }),
		"not a person":        adult(func(u *identity.User) { u.Kind = identity.UserKindNonHuman }),
		"merged into another": adult(func(u *identity.User) { u.MergedIntoUserID = "another" }),
		"deactivated":         adult(func(u *identity.User) { u.Status = identity.StatusDeactivated }),
		"invited":             adult(func(u *identity.User) { u.Status = identity.StatusInvited }),
		"waits to be deleted": adult(func(u *identity.User) { u.Status = identity.StatusPendingDeletion }),
		"waits for a consent": adult(func(u *identity.User) { u.Status = identity.StatusPendingParentalConsent }),
		"a child without one": adult(func(u *identity.User) {
			u.Status, u.DateOfBirthMs = identity.StatusPendingParentalConsent, ageBorn(8, 0)
		}),
		"a status nobody writes": adult(func(u *identity.User) { u.Status = "elsewhere" }),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, rules := range []AgeRules{{}, loose, strict} {
				ageRefused(t, rules.guardianMayAct(u, ageNoon.UnixMilli()), connect.CodeFailedPrecondition, refusal.AccountNotActive)
			}
		})
	}

	for name, c := range map[string]struct {
		rules AgeRules
		born  *int64
		ok    bool
	}{
		"an adult":                          {loose, ageBorn(40, 0), true},
		"an adult, who has to be known":     {strict, ageBorn(40, 0), true},
		"18 today":                          {strict, ageBorn(18, 0), true},
		"18 tomorrow":                       {loose, ageBorn(18, -1), false},
		"unknown":                           {loose, nil, true},
		"unknown, who has to be known":      {strict, nil, false},
		"a child with a consent of theirs":  {loose, ageBorn(8, 0), false},
		"ages not told apart":               {AgeRules{}, ageBorn(8, 0), true},
		"ages not told apart, adults known": {AgeRules{GuardianKnownAdult: true}, ageBorn(40, 0), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := c.rules.guardianMayAct(adult(func(u *identity.User) { u.DateOfBirthMs = c.born }), ageNoon.UnixMilli())
			if c.ok {
				require.NoError(t, err)
				return
			}
			ageRefused(t, err, connect.CodePermissionDenied, refusal.GuardianNotAdult)
		})
	}

	t.Run("the lines make no sense", func(t *testing.T) {
		t.Parallel()
		ageFault(t, AgeRules{Bands: true}.guardianMayAct(adult(func(*identity.User) {}), ageNoon.UnixMilli()))
	})
}

func TestStanding(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		rules  AgeRules
		born   *int64
		market string
		want   string
	}{
		"a child":                      {ageAsks(), ageBorn(8, 0), "", identity.StatusPendingParentalConsent},
		"a child in one market":        {ageAsks(), ageBorn(14, 0), "DE", identity.StatusPendingParentalConsent},
		"a teenager in the other":      {ageAsks(), ageBorn(14, 0), "US", identity.StatusActive},
		"an adult":                     {ageAsks(), ageBorn(40, 0), "DE", identity.StatusActive},
		"unknown":                      {ageAsks(), nil, "DE", identity.StatusActive},
		"a child, ages not told apart": {AgeRules{Markets: ageMarkets()}, ageBorn(8, 0), "DE", identity.StatusActive},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := c.rules.standing(c.born, c.market, ageNoon.UnixMilli())
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("the lines make no sense", func(t *testing.T) {
		t.Parallel()
		got, err := AgeRules{Bands: true}.standing(ageBorn(8, 0), "", ageNoon.UnixMilli())
		ageFault(t, err)
		assert.Empty(t, got, "a fault gives nobody a status")
	})
}
