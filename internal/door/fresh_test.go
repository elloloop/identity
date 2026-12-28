package door

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

func TestFreshSince(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name  string
		rule  identity.DoorRule
		visit identity.TenantVisit
		want  int64
	}{
		{"no limits", identity.DoorRule{}, identity.TenantVisit{
			EnteredAtMs: holdingNow - holdingDay, LastUsedAtMs: holdingNow - holdingDay,
		}, 0},
		{"an age limit", identity.DoorRule{AgainAfterSeconds: 3600}, identity.TenantVisit{}, holdingNow - holdingHour},
		{"idle and past it", identity.DoorRule{IdleSeconds: 600}, identity.TenantVisit{
			EnteredAtMs: holdingNow - holdingHour, LastUsedAtMs: holdingNow - 11*holdingMinute,
		}, holdingNow - 11*holdingMinute},
		{"idle and within it", identity.DoorRule{IdleSeconds: 600}, identity.TenantVisit{
			EnteredAtMs: holdingNow - holdingHour, LastUsedAtMs: holdingNow - 9*holdingMinute,
		}, 0},
		{"never entered", identity.DoorRule{IdleSeconds: 600}, identity.TenantVisit{}, 0},
		{"ended by an admin", identity.DoorRule{IdleSeconds: 600}, identity.TenantVisit{
			LastUsedAtMs: holdingNow - holdingHour, EndedAtMs: holdingNow - 20*holdingMinute,
		}, holdingNow - 20*holdingMinute},
		{"ended and an age limit, the end is later", identity.DoorRule{AgainAfterSeconds: 3600}, identity.TenantVisit{
			EndedAtMs: holdingNow - holdingMinute,
		}, holdingNow - holdingMinute},
		{"ended and an age limit, the limit is later", identity.DoorRule{AgainAfterSeconds: 3600}, identity.TenantVisit{
			EndedAtMs: holdingNow - holdingDay,
		}, holdingNow - holdingHour},
		{"ended and in again since", identity.DoorRule{}, identity.TenantVisit{
			EnteredAtMs: holdingNow - holdingMinute, LastUsedAtMs: holdingNow, EndedAtMs: holdingNow - holdingHour,
		}, holdingNow - holdingHour},
		{"came in past the rule and never by it", identity.DoorRule{IdleSeconds: 600}, identity.TenantVisit{
			GlassBrokenAtMs: holdingNow - holdingHour, LastUsedAtMs: holdingNow - holdingHour,
		}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			v.Visit = c.visit
			assert.Equal(t, c.want, freshSince(v, c.rule))
		})
	}
}

func TestRanIdle(t *testing.T) {
	t.Parallel()

	inside := func(unusedMs int64) identity.TenantVisit {
		return identity.TenantVisit{EnteredAtMs: holdingNow - holdingDay, LastUsedAtMs: holdingNow - unusedMs}
	}
	for _, c := range []struct {
		name  string
		visit identity.TenantVisit
		idle  int64
		want  bool
	}{
		{"within", inside(holdingMinute), 600, false},
		{"at the last millisecond", inside(10 * holdingMinute), 600, false},
		{"one past it", inside(10*holdingMinute + 1), 600, true},
		{"no limit", inside(holdingDay), 0, false},
		{"never entered", identity.TenantVisit{}, 600, false},
		{"ended", identity.TenantVisit{
			LastUsedAtMs: holdingNow - holdingDay, EndedAtMs: holdingNow - holdingHour,
		}, 600, false},
		{"past the rule alone", identity.TenantVisit{
			GlassBrokenAtMs: holdingNow - holdingDay, LastUsedAtMs: holdingNow - holdingDay,
		}, 600, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, ranIdle(c.visit, c.idle, holdingNow))
		})
	}
}

func TestInside(t *testing.T) {
	t.Parallel()

	entered := func(unusedMs int64) identity.TenantVisit {
		return identity.TenantVisit{EnteredAtMs: holdingNow - holdingHour, LastUsedAtMs: holdingNow - unusedMs}
	}
	const tenMinutes = `{"idle_seconds":600}`
	for _, c := range []struct {
		name    string
		role    string
		members string
		visit   identity.TenantVisit
		want    bool
	}{
		{"entered", identity.RoleMember, tenMinutes, entered(holdingMinute), true},
		{"entered where nothing runs idle", identity.RoleMember, `{}`, entered(holdingHour), true},
		{"ended", identity.RoleMember, tenMinutes, identity.TenantVisit{
			LastUsedAtMs: holdingNow - holdingMinute, EndedAtMs: holdingNow - holdingMinute,
		}, false},
		{"ended and in again", identity.RoleMember, tenMinutes, identity.TenantVisit{
			EnteredAtMs: holdingNow - holdingMinute, LastUsedAtMs: holdingNow, EndedAtMs: holdingNow - holdingHour,
		}, true},
		{"at the last millisecond", identity.RoleMember, tenMinutes, entered(10 * holdingMinute), true},
		{"idle", identity.RoleMember, tenMinutes, entered(10*holdingMinute + 1), false},
		{"no visit", identity.RoleMember, tenMinutes, identity.TenantVisit{}, false},
		{"past the rule alone", identity.RoleOwner, tenMinutes, identity.TenantVisit{
			GlassBrokenAtMs: holdingNow - holdingMinute, LastUsedAtMs: holdingNow,
		}, false},
		{"a rule that does not read", identity.RoleMember, `{"idle_seconds":"ten"}`, entered(holdingMinute), false},
		{"a guest by the idle time for guests", identity.RoleGuest, `{}`, entered(6 * holdingMinute), false},
		{"a guest within it", identity.RoleGuest, `{"idle_seconds":60}`, entered(4 * holdingMinute), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			v.Membership.Role = c.role
			v.Rule.Members = json.RawMessage(c.members)
			v.Rule.Guests = json.RawMessage(`{"idle_seconds":300}`)
			v.Visit = c.visit
			assert.Equal(t, c.want, Inside(v))
		})
	}
}

func TestRecent(t *testing.T) {
	t.Parallel()

	const fifteenMinutes = 900
	assert.True(t, Recent(holdingProof(identity.WayPassword, "", 0), fifteenMinutes, holdingNow), "now")
	assert.True(t, Recent(holdingProof(identity.WayPassword, "", 15*holdingMinute), fifteenMinutes, holdingNow),
		"at the limit")
	assert.False(t, Recent(holdingProof(identity.WayPassword, "", 15*holdingMinute+1), fifteenMinutes, holdingNow),
		"one millisecond past it")
	assert.False(t, Recent(holdingProof(identity.WayEarlier, "", 0), fifteenMinutes, holdingNow), "earlier and new")
}

func TestQuiet(t *testing.T) {
	t.Parallel()

	usedAgo := func(ms int64) identity.Identifier {
		phone := holdingPhone("phone", "+15550100")
		phone.LastUsedAtMs = holdingNow - ms
		return phone
	}
	neverUsed := holdingPhone("phone", "+15550100")
	neverUsed.LastUsedAtMs = 0
	provedNow := usedAgo(91 * holdingDay)
	provedNow.ProvedAtMs = holdingNow
	address := holdingEmail("home", "alice@example.com")
	address.LastUsedAtMs = holdingNow - 900*holdingDay

	for _, c := range []struct {
		name string
		i    identity.Identifier
		days int
		want bool
	}{
		{"used yesterday", usedAgo(holdingDay), 90, false},
		{"90 days to the millisecond", usedAgo(90 * holdingDay), 90, false},
		{"90 days and a millisecond", usedAgo(90*holdingDay + 1), 90, true},
		{"91 days", usedAgo(91 * holdingDay), 90, true},
		{"never used", neverUsed, 90, true},
		{"proved now and unused for 91 days", provedNow, 90, true},
		{"an address", address, 90, false},
		{"no limit", usedAgo(900 * holdingDay), 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, Quiet(c.i, c.days, holdingNow))
		})
	}
}

func TestUntil(t *testing.T) {
	t.Parallel()

	passkey := func(agoMs int64) func(v *identity.Visitor) {
		return func(v *identity.Visitor) {
			holdingHas(v, HeldPasskey, "key")
			holdingProves(v, holdingProof(identity.WayPasskey, "key", agoMs))
		}
	}
	password := func(agoMs int64) func(v *identity.Visitor) {
		return func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingProves(v, holdingProof(identity.WayPassword, "", agoMs))
		}
	}
	const againAfterAnHour = `{"again_after_seconds":3600}`

	for _, c := range []struct {
		name    string
		members string
		change  func(v *identity.Visitor)
		want    int64
	}{
		{"no limits", `{}`, passkey(10 * holdingMinute), 0},
		{
			"asked again after an hour, proved ten minutes ago",
			againAfterAnHour, passkey(10 * holdingMinute), holdingNow + 50*holdingMinute,
		},
		{
			"two steps of different age, the older one ends it",
			`{"two_steps":true,"again_after_seconds":3600}`,
			func(v *identity.Visitor) {
				holdingHas(v, HeldAuthenticator, "")
				holdingProves(v, holdingProof(identity.WayAuthenticator, "", 40*holdingMinute))
				password(10 * holdingMinute)(v)
			},
			holdingNow + 20*holdingMinute,
		},
		{
			"a newer proof that does for the older one as well",
			againAfterAnHour,
			func(v *identity.Visitor) {
				password(40 * holdingMinute)(v)
				passkey(10 * holdingMinute)(v)
			},
			holdingNow + 50*holdingMinute,
		},
		{
			"a place that ends sooner",
			againAfterAnHour,
			func(v *identity.Visitor) {
				passkey(10 * holdingMinute)(v)
				v.Membership.EndsAtMs = holdingNow + 5*holdingMinute
			},
			holdingNow + 5*holdingMinute,
		},
		{
			"a place that ends later",
			againAfterAnHour,
			func(v *identity.Visitor) {
				passkey(10 * holdingMinute)(v)
				v.Membership.EndsAtMs = holdingNow + holdingDay
			},
			holdingNow + 50*holdingMinute,
		},
		{
			"a place that ends, and no other limit",
			`{}`,
			func(v *identity.Visitor) {
				passkey(10 * holdingMinute)(v)
				v.Membership.EndsAtMs = holdingNow + holdingDay
			},
			holdingNow + holdingDay,
		},
		{
			"an attached phone that goes unused",
			`{}`,
			func(v *identity.Visitor) {
				v.Rule.AttachedPhonesAllowed = true
				phone := holdingAttached("phone", "acme", identity.KindPhone)
				phone.LastUsedAtMs = holdingNow - 89*holdingDay
				v.Attached = []identity.AttachedLogin{phone}
				holdingProves(v, holdingProof(identity.WayPhoneCode, "phone", 89*holdingDay))
			},
			holdingNow + holdingDay,
		},
		{
			"how long it may go unused is not in it",
			`{"idle_seconds":600,"again_after_seconds":3600}`,
			func(v *identity.Visitor) {
				passkey(10 * holdingMinute)(v)
				v.Visit = identity.TenantVisit{EnteredAtMs: holdingNow - 9*holdingMinute, LastUsedAtMs: holdingNow}
			},
			holdingNow + 50*holdingMinute,
		},
		{"shut already", againAfterAnHour, passkey(2 * holdingHour), 0},
		{
			"shut, and the place ends tomorrow",
			`{}`,
			func(v *identity.Visitor) { v.Membership.EndsAtMs = holdingNow + holdingDay },
			0,
		},
		{"a rule that does not read", `{"ways":7}`, passkey(10 * holdingMinute), 0},
		{
			"the own space",
			againAfterAnHour,
			func(v *identity.Visitor) {
				passkey(10 * holdingMinute)(v)
				v.Membership, v.Rule = identity.TenantMembership{}, identity.TenantRule{}
			},
			0,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			visitor := func() identity.Visitor {
				v := holdingAlice()
				v.Rule.Members = json.RawMessage(c.members)
				c.change(&v)
				return v
			}
			v := visitor()
			assert.Equal(t, c.want, Until(v))
			assert.Equal(t, visitor(), v, "the visitor given is not changed")
			if c.want == 0 {
				return
			}
			at := func(moment int64) identity.Missing {
				then := v
				then.NowMs, then.Visit.LastUsedAtMs = moment, moment
				return Door{}.Company(then)
			}
			assert.Empty(t, at(c.want-1), "a millisecond before it the door is open")
			assert.NotEmpty(t, at(c.want), "at that moment it asks again")
		})
	}
}
