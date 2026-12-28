package identity

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// asksLess are the rows of older calls that ask less than the call they run as: which field, and why it is right. All
// of them were like that before the newer calls came. An older app has no page that asks for something recent, so one
// that has not moved could not go on.
var asksLess = map[string]map[string]string{
	"ConfirmEmailChange":  {"Ask": "whoever asked for the link gave the password of the account then"},
	"LinkIdentity":        {"Ask": "whoever calls has just signed in at the provider, and everything the account reads is told of it"},
	"RemovePhone":         {"Ask": "it takes a way in off and adds none, and not the last one"},
	"UnlinkIdentity":      {"Ask": "it takes a way in off and adds none, and not the last one"},
	"VerifyPhoneCode":     {"Ask": "it takes the code that was just sent to the number, and everything the account reads is told of it"},
	"VerifyRecoveryEmail": {"Ask": "nobody has a code without RequestRecoveryEmail, which asks for something recent itself"},
}

// asksField is how one field of a Rule is compared: whether the row of an older call asks no less by it than the newer
// one's. The first of each of its pairs asks less than the second.
type asksField struct {
	noLess func(older, newer Rule) bool
	pairs  [][2]Rule
}

// asksFields has every field of a Rule that says who may call.
var asksFields = map[string]asksField{
	"Ask": {
		noLess: func(older, newer Rule) bool {
			own := []Ask{AskNothing, AskSession, AskOwnSpace, AskOwnSpaceRecent}
			is, least := slices.Index(own, older.Ask), slices.Index(own, newer.Ask)
			if is < 0 || least < 0 {
				return older.Ask == newer.Ask
			}
			return is >= least
		},
		pairs: [][2]Rule{
			{{Ask: AskNothing}, {Ask: AskSession}},
			{{Ask: AskSession}, {Ask: AskOwnSpace}},
			{{Ask: AskOwnSpace}, {Ask: AskOwnSpaceRecent}},
		},
	},
	"Role":        asksRole(func(r *Rule) *string { return &r.Role }),
	"ProjectRole": asksRole(func(r *Rule) *string { return &r.ProjectRole }),
	"Duty":        asksWord(func(r *Rule) *string { return &r.Duty }),
	"Guardian":    asksWord(func(r *Rule) *string { return &r.Guardian }),
	"OwnerSets":   asksWord(func(r *Rule) *string { return &r.OwnerSets }),
	"StaffSets":   asksWord(func(r *Rule) *string { return &r.StaffSets }),
	"AdminSets":   asksWord(func(r *Rule) *string { return &r.AdminSets }),
	"HumanSets": {
		noLess: func(older, newer Rule) bool {
			return !slices.ContainsFunc(newer.HumanSets, func(field string) bool { return !slices.Contains(older.HumanSets, field) })
		},
		pairs: [][2]Rule{{{HumanSets: []string{"note"}}, {HumanSets: []string{"note", "use"}}}},
	},
	"Recent": asksIfSet(func(r *Rule) *bool { return &r.Recent }),
	"Over":   asksIfSet(func(r *Rule) *bool { return &r.Over }),
	"Other":  asksIfSet(func(r *Rule) *bool { return &r.Other }),
	"Grants": asksIfSet(func(r *Rule) *bool { return &r.Grants }),
	"Reach":  asksIfSet(func(r *Rule) *bool { return &r.Reach }),
	"Owns":   asksIfSet(func(r *Rule) *bool { return &r.Owns }),
	"Human": {
		// A row that asks for something recent in the caller's own space refuses a non-human identity without saying so.
		noLess: func(older, newer Rule) bool { return asksAHuman(older) || !asksAHuman(newer) },
		pairs:  [][2]Rule{{{}, {Human: true}}, {{Ask: AskOwnSpace}, {Ask: AskOwnSpaceRecent}}},
	},
	"NoChild":  asksIfSet(func(r *Rule) *bool { return &r.NoChild }),
	"NonHuman": asksUnlessSet(func(r *Rule) *bool { return &r.NonHuman }),
	"Self":     asksUnlessSet(func(r *Rule) *bool { return &r.Self }),
	"Staff":    asksUnlessSet(func(r *Rule) *bool { return &r.Staff }),
	"Glass":    asksUnlessSet(func(r *Rule) *bool { return &r.Glass }),
	"Latent":   asksUnlessSet(func(r *Rule) *bool { return &r.Latent }),
	"Held":     asksUnlessSet(func(r *Rule) *bool { return &r.Held }),
	"Credential": {
		noLess: func(older, newer Rule) bool { return older.Credential == "" || older.Credential == newer.Credential },
		pairs:  [][2]Rule{{{Credential: "mail_host"}, {}}, {{Credential: "mail_host"}, {Credential: "tenant_operator"}}},
	},
	"Ticket": {
		noLess: func(older, newer Rule) bool { return older.Ticket == "" || older.Ticket == newer.Ticket },
		pairs:  [][2]Rule{{{Ticket: "enrolment"}, {}}},
	},
}

func asksAHuman(r Rule) bool { return r.Human || r.Ask == AskOwnSpaceRecent }

// asksRole is a field that names the least role.
func asksRole(of func(*Rule) *string) asksField {
	roles := []string{"", RoleAdmin, RoleOwner}
	var admin, owner Rule
	*of(&admin), *of(&owner) = RoleAdmin, RoleOwner
	return asksField{
		noLess: func(older, newer Rule) bool {
			return slices.Index(roles, *of(&older)) >= slices.Index(roles, *of(&newer))
		},
		pairs: [][2]Rule{{{}, admin}, {admin, owner}},
	}
}

// asksWord is a field that asks for what it names.
func asksWord(of func(*Rule) *string) asksField {
	var one, another Rule
	*of(&one), *of(&another) = "one", "another"
	return asksField{
		noLess: func(older, newer Rule) bool { return *of(&newer) == "" || *of(&older) == *of(&newer) },
		pairs:  [][2]Rule{{{}, one}, {another, one}},
	}
}

// asksIfSet is a field that refuses somebody, and asksUnlessSet one that lets somebody through.
func asksIfSet(of func(*Rule) *bool) asksField {
	var set Rule
	*of(&set) = true
	return asksField{
		noLess: func(older, newer Rule) bool { return *of(&older) || !*of(&newer) },
		pairs:  [][2]Rule{{{}, set}},
	}
}

func asksUnlessSet(of func(*Rule) *bool) asksField {
	var set Rule
	*of(&set) = true
	return asksField{
		noLess: func(older, newer Rule) bool { return !*of(&older) || *of(&newer) },
		pairs:  [][2]Rule{{set, {}}},
	}
}

// Nobody does by an older call what the newer one refuses them, but where asksLess says why.
func TestNoOlderCallAsksLess(t *testing.T) {
	t.Parallel()
	older := 0
	for call, rule := range Asks {
		if rule.Goes == "" {
			assert.Empty(t, rule.As, "%s stays, and runs as itself", call)
			continue
		}
		older++
		newer, there := Asks[rule.As]
		require.True(t, there, "%s runs as %q, which is no call", call, rule.As)
		require.Empty(t, newer.Goes, "%s runs as %s, which goes too", call, rule.As)
		for field, asks := range asksFields {
			why, known := asksLess[call][field]
			switch less := !asks.noLess(rule, newer); {
			case less && !known:
				assert.Fail(t, "an older call asks less", "%s asks less than %s by %s, and nobody says why", call, rule.As, field)
			case !less && known:
				assert.Fail(t, "a reason for nothing", "%s asks no less than %s by %s, so it needs no reason", call, rule.As, field)
			default:
				assert.Equal(t, known, why != "", "%s, %s", call, field)
			}
		}
	}
	assert.Positive(t, older)
	for call, fields := range asksLess {
		require.NotEmpty(t, Asks[call].Goes, "%s is no older call", call)
		for field := range fields {
			assert.Contains(t, asksFields, field, call)
		}
	}
}

// Every field of a row is compared, each in the direction in which it asks more.
func TestEveryFieldOfARuleIsCompared(t *testing.T) {
	t.Parallel()
	var fields []string
	for _, field := range reflect.VisibleFields(reflect.TypeFor[Rule]()) {
		if field.Name != "Goes" && field.Name != "As" { // They say how long a call stays, and ask nothing.
			fields = append(fields, field.Name)
		}
	}
	for field, asks := range asksFields {
		assert.Contains(t, fields, field)
		for _, pair := range asks.pairs {
			less, more := pair[0], pair[1]
			assert.False(t, asks.noLess(less, more), "%s: %+v asks less than %+v", field, less, more)
			assert.True(t, asks.noLess(less, less), "%s: %+v asks as much as itself", field, less)
		}
	}
	for _, field := range fields {
		require.Contains(t, asksFields, field, "nobody compares what an older and a newer call ask by %s", field)
		assert.NotEmpty(t, asksFields[field].pairs, field)
	}
}

// A child in a guardian's care has no non-human identity: whoever has its key acts without the guardian. So each call by
// which somebody gets one, keeps it or manages it refuses the child. The two that are left hand nothing over: one shows
// what somebody offers, and the other turns it away.
func TestAChildHasNoNonHumanIdentity(t *testing.T) {
	t.Parallel()
	var open []string
	for call, rule := range Asks {
		ofPeople := rule.Ask == AskOwnSpace || rule.Ask == AskOwnSpaceRecent || rule.Ask == AskTenant ||
			rule.Ask == AskItsOwner || rule.Ask == AskSession
		if ofPeople && strings.Contains(call, "NonHumanIdentit") && !rule.NoChild {
			open = append(open, call)
		}
	}
	assert.ElementsMatch(t, []string{"DeclineNonHumanIdentityTransfer", "ListIncomingNonHumanIdentityTransfers"}, open)
}
