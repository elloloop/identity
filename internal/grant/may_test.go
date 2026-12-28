package grant

import (
	"encoding/json"
	"math"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// The moment every question of these tests is asked at, and what they count in.
const (
	questionNow    = int64(1_800_000_000_000)
	questionMinute = int64(60_000)
	questionDay    = 24 * 60 * questionMinute
	questionFrom   = "192.0.2.7"
	questionAt     = "https://notes.example/mcp"
)

// questionWith changes one thing about a question.
type questionWith func(q *query)

// questionOf is a question that is answered with Open: a program known by its address wants to read and write Alice's
// notes at Acme. She is a member, signed in a minute ago with her own password, and nobody said a word on the program.
// Each change adds to that.
func questionOf(changes ...questionWith) query {
	q := query{
		Program: known{
			ClientID: "https://agent.example/client.json", KnownBy: identity.ProgramByAddress, Name: "Agent",
			Host: "agent.example", ShowsCodes: true,
		},
		Service: service{
			ID: "notes", Resource: questionAt, Name: "Notes", Places: identity.PlacesBoth, NonHuman: true,
			Scopes: []identity.ServiceScope{
				{Scope: "notes.read", Labels: map[string]string{"en": "Read your notes"}, ByDefault: true},
				{Scope: "notes.write", Labels: map[string]string{"en": "Change your notes"}, Changes: true},
			},
		},
		Account:  identity.User{ID: "alice", Kind: identity.UserKindHuman, Name: "Alice Example", Status: identity.StatusActive},
		TenantID: "acme", Live: true, Groups: []string{"writers"},
		Visitor: identity.Visitor{
			UserID: "alice", Kind: identity.ClaimPerson,
			Membership: identity.TenantMembership{
				ID: "place", TenantID: "acme", UserID: "alice", Role: identity.RoleMember, Status: identity.PlaceActive,
			},
			Rule: identity.TenantRule{TenantID: "acme"},
			Project: identity.ProjectWays{
				Allowed: []string{
					identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayAuthenticator,
				},
				OwnAddresses: "any",
				Programs: identity.ProgramSettings{
					On:    true,
					Codes: true, TokensByHand: true, TokenSeconds: 300, UnusedDays: 90, ByHandDays: 365, MostGrants: 100,
					KnownBy: []string{identity.ProgramByAddress, identity.ProgramByRegistration, identity.ProgramByApp},
				},
				Times: identity.Times{RecentSeconds: 900, PhoneQuietDays: 90, RecoveryHoldDays: 7},
			},
			GroupIDs:    []string{"writers"},
			Credentials: []identity.Credential{{Kind: door.HeldPassword}},
			Proofs: []identity.SessionProof{
				{SID: "session", Way: identity.WayPassword, ProvedAtMs: questionNow - questionMinute},
			},
			Network: questionFrom, NowMs: questionNow,
		},
		Scopes: []string{"notes.read", "notes.write"},
		NowMs:  questionNow,
	}
	for _, change := range changes {
		change(&q)
	}
	return q
}

// questionProject changes what the project says of programs.
func questionProject(change func(settings *identity.ProgramSettings)) questionWith {
	return func(q *query) { change(&q.Visitor.Project.Programs) }
}

// questionPlace changes Alice's place in the company.
func questionPlace(change func(place *identity.TenantMembership)) questionWith {
	return func(q *query) { change(&q.Visitor.Membership) }
}

// questionAccount changes Alice's account.
func questionAccount(change func(account *identity.User)) questionWith {
	return func(q *query) { change(&q.Account) }
}

// questionRule has the company's rule for programs say one thing more.
func questionRule(field string, value any) questionWith {
	return func(q *query) { q.Visitor.Rule.Programs = questionMerged(q.Visitor.Rule.Programs, field, value) }
}

// questionDoor has the company's door ask one thing more of its members and its guests.
func questionDoor(field string, value any) questionWith {
	return func(q *query) {
		q.Visitor.Rule.Members = questionMerged(q.Visitor.Rule.Members, field, value)
		q.Visitor.Rule.Guests = questionMerged(q.Visitor.Rule.Guests, field, value)
	}
}

// questionMerged is a rule with one field more. It panics on a rule that is no JSON, which is a mistake of the test.
func questionMerged(raw json.RawMessage, field string, value any) json.RawMessage {
	fields := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &fields); err != nil {
			panic(err)
		}
	}
	fields[field] = value
	merged, err := json.Marshal(fields)
	if err != nil {
		panic(err)
	}
	return merged
}

// questionAtHome asks about Alice's own space in place of the company.
func questionAtHome(q *query) {
	q.TenantID, q.Live, q.ByCompany = "", true, identity.ProgramWord{}
	q.Visitor.Membership = identity.TenantMembership{}
}

// questionRegistered makes the program one that registered itself.
func questionRegistered(q *query) {
	q.Program = known{ClientID: "reg_1", KnownBy: identity.ProgramByRegistration, Name: "Agent", ShowsCodes: true}
}

// questionApp makes the program an app, of a company or, with no tenantID, of the project. It may ask for everything the
// service has, and one of its lines lets Alice in.
func questionApp(tenantID string) questionWith {
	return func(q *query) {
		q.Program = known{
			ClientID: "boards", KnownBy: identity.ProgramByApp, Name: "Boards", TenantID: tenantID,
			ActsAt: []identity.ProgramReach{{Resource: questionAt}},
		}
		q.AppFits = true
	}
}

// questionByHand makes the question about a token that Alice makes by hand, which is no program.
func questionByHand(q *query) { q.Program, q.ByHand = known{}, true }

// questionByCode has the program show a code.
func questionByCode(q *query) { q.ByCode = true }

// questionActs has the program act as a non-human identity of Alice's that works, and changes one thing about it.
func questionActs(change func(a *actor)) questionWith {
	return func(q *query) {
		one := actor{ID: "helper", Name: "Helper", Works: true, Role: identity.RoleMember}
		if q.Actor != nil {
			one = *q.Actor
		}
		change(&one)
		q.Actor = &one
	}
}

// questionInHold has the session come in by an address that only gets the account back, a minute ago.
func questionInHold(q *query) {
	q.Visitor.Identifiers = []identity.Identifier{{
		ID: "spare", UserID: "alice", Kind: identity.KindEmail, Value: "alice@example.com", Address: "alice@example.com",
		Domain: "example.com", Use: identity.ForRecovery, State: identity.IdentifierActive,
		ProvedAtMs: questionNow - questionMinute, LastUsedAtMs: questionNow - questionMinute,
	}}
	q.Visitor.Proofs = []identity.SessionProof{{
		SID: "session", Way: identity.WayEmailCode, IdentifierID: "spare", ProvedAtMs: questionNow - questionMinute,
	}}
}

// questionReason is a reason with what alone brings it about.
type questionReason struct {
	why    string
	change questionWith
}

// questionReasons are the reasons may gives for a no, in the order it asks. Each can stand beside any other, so that
// two of them at once say which one goes first.
func questionReasons() []questionReason {
	return []questionReason{
		{whyOff, questionProject(func(s *identity.ProgramSettings) { s.On = false })},
		{whyKnownBy, questionProject(func(s *identity.ProgramSettings) { s.KnownBy = nil })},
		{whyStaff, func(q *query) { q.ByStaff.Word = identity.ProgramRefused }},
		{whyNoHuman, questionAccount(func(a *identity.User) { a.Kind = identity.UserKindNonHuman })},
		{whyAccount, questionAccount(func(a *identity.User) { a.Status = "suspended" })},
		{whyChild, func(q *query) { q.Visitor.ManagedChild = true }},
		{whyNoName, questionAccount(func(a *identity.User) { a.Name = "" })},
		{whyHold, questionInHold},
		{whyNoScopes, func(q *query) { q.Service.Scopes = nil }},
		{whyPlaces, func(q *query) { q.Service.Places = identity.PlacesOwnSpace }},
		{whyCompany, func(q *query) { q.Live = false }},
		{whyNotAMember, questionPlace(func(p *identity.TenantMembership) { p.Status = identity.PlaceSuspended })},
		{whyPastRule, func(q *query) { q.PastRule = true }},
		{whyOtherOwner, func(q *query) { q.Program.TenantID, q.AppFits = "beta", true }},
		{whyNoLine, func(q *query) { q.Program.TenantID, q.AppFits = "acme", false }},
		{whyRuleBroken, questionRule("allowed", "some")},
		{whyRefused, func(q *query) { q.ByCompany.Word = identity.ProgramRefused }},
		{whyNobody, questionRule("allowed", identity.ProgramsNobody)},
		{whyGuest, questionPlace(func(p *identity.TenantMembership) { p.Role = identity.RoleGuest })},
		{whyGroup, questionRule("group_ids", []string{"painters"})},
		{whyByCode, questionByCode},
		{whyNotKnown, func(q *query) {
			q.Program.KnownBy = identity.ProgramByRegistration
			questionRule("allowed", identity.ProgramsKnown)(q)
		}},
		{whyActor, questionActs(func(a *actor) { a.Works = false })},
		{whyNetwork, questionActs(func(a *actor) { a.Networks = [][]string{{"198.51.100.0/24"}} })},
		{whyActorAway, questionActs(func(a *actor) { a.OwnerAway = true })},
		{whyScopes, func(q *query) { q.Scopes = []string{"notes.gone"} }},
		{whyDoor, questionDoor("ways", []string{identity.WayCompany})},
	}
}

func TestMay(t *testing.T) {
	t.Parallel()

	t.Run("open", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, verdict{State: Open, Scopes: []string{"notes.read", "notes.write"}}, may(door.New(), questionOf()))
	})
	t.Run("each reason alone", func(t *testing.T) {
		t.Parallel()
		for _, reason := range questionReasons() {
			assert.Equal(t, verdict{State: Refused, Why: reason.why}, may(door.New(), questionOf(reason.change)), reason.why)
		}
	})
	t.Run("of two reasons the first", func(t *testing.T) {
		t.Parallel()
		reasons := questionReasons()
		for n, first := range reasons {
			for _, second := range reasons[n+1:] {
				// The first is put in last, so that where both say something of one field it is the first that holds.
				got := may(door.New(), questionOf(second.change, first.change))
				assert.Equal(t, verdict{State: Refused, Why: first.why}, got, "%s and %s", first.why, second.why)
			}
		}
	})
	t.Run("what the list above leaves out", func(t *testing.T) {
		t.Parallel()
		for says, c := range map[string]struct {
			q   query
			why string
		}{
			"a token by hand where the project lets none": {
				questionOf(questionByHand, questionProject(func(s *identity.ProgramSettings) { s.TokensByHand = false })), whyByHand,
			},
			"a token by hand where the company lets none": {
				questionOf(questionByHand, questionRule("tokens_by_hand_allowed", false)), whyByHand,
			},
			"a code where the project lets none": {
				questionOf(
					questionByCode, questionRule("codes_allowed", true),
					questionProject(func(s *identity.ProgramSettings) { s.Codes = false }),
				), whyByCode,
			},
			"one that registered itself, where only listed ones are taken": {
				questionOf(questionRegistered, questionRule("allowed", identity.ProgramsListed)), whyNotListed,
			},
			"a network the door does not take": {
				questionOf(questionDoor("networks", []string{"198.51.100.0/24"})), whyNetwork,
			},
			"a person nobody read": {questionOf(func(q *query) { q.Account = identity.User{} }), whyAccount},
		} {
			assert.Equal(t, verdict{State: Refused, Why: c.why}, may(door.New(), c.q), says)
		}
	})
	t.Run("every reason of may is tried", func(t *testing.T) {
		t.Parallel()
		tried := []string{whyByHand, whyNotListed}
		for _, reason := range questionReasons() {
			tried = append(tried, reason.why)
		}
		assert.ElementsMatch(t, []string{
			whyOff, whyKnownBy, whyByCode, whyByHand, whyStaff, whyAccount, whyNoHuman, whyChild, whyNoName, whyHold, whyPlaces,
			whyNoScopes, whyCompany, whyNotAMember, whyPastRule, whyOtherOwner, whyNoLine, whyRefused, whyNobody, whyNotKnown,
			whyNotListed, whyGuest, whyGroup, whyActor, whyActorAway, whyScopes, whyNetwork, whyDoor, whyRuleBroken,
		}, tried)
	})
}

func TestMayWithARuleNobodyCanRead(t *testing.T) {
	t.Parallel()
	for says, change := range map[string]questionWith{
		"the rule for programs is cut short":     func(q *query) { q.Visitor.Rule.Programs = json.RawMessage(`{"allowed":`) },
		"it has a field nobody knows":            questionRule("allowd", identity.ProgramsAny),
		"it allows by a word nobody knows":       questionRule("allowed", "some"),
		"its longest time is below zero":         questionRule("longest_seconds", -1),
		"the project's rule for new ones is cut": func(q *query) { q.Visitor.Project.DefaultRule = json.RawMessage(`{"programs":`) },
		"the rule of the door is cut short":      func(q *query) { q.Visitor.Rule.Members = json.RawMessage(`{"ways":`) },
		"the door has a field nobody knows":      questionDoor("two_stps", true),
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, verdict{State: Refused, Why: whyRuleBroken}, may(door.New(), questionOf(change)))
		})
	}
}

func TestMayAsksAnAdmin(t *testing.T) {
	t.Parallel()
	listed := questionRule("allowed", identity.ProgramsListed)
	asks := verdict{State: AskAdmin, Scopes: []string{"notes.read", "notes.write"}, Why: whyNotListed}

	assert.Equal(t, asks, may(door.New(), questionOf(listed)), "with the scopes that would be left")
	assert.Equal(t, asks, may(door.New(), questionOf(listed, questionDoor("two_steps", true))),
		"a proof is not asked for before an admin has said yes")
	assert.Equal(t,
		verdict{State: AskAdmin, Scopes: []string{"notes.read"}, LongestSeconds: 3600, Why: whyNotListed},
		may(door.New(), questionOf(listed, questionRule("changes_allowed", false), questionRule("longest_seconds", 3600))),
		"only with those the rule would leave it, and for as long as it would")
	assert.Equal(t, verdict{State: Refused, Why: whyScopes},
		may(door.New(), questionOf(listed, func(q *query) { q.Scopes = nil })), "never for nothing at all")
	assert.Equal(t, verdict{State: Refused, Why: whyActor},
		may(door.New(), questionOf(listed, questionActs(func(a *actor) { a.Works = false }))),
		"never for an identity that it may not act as")
	assert.Equal(t, verdict{State: Open, Scopes: []string{"notes.read", "notes.write"}},
		may(door.New(), questionOf(listed, func(q *query) { q.ByCompany.Word = identity.ProgramAllowed })))
}

func TestMayAsksForProof(t *testing.T) {
	t.Parallel()
	q := questionOf(questionDoor("two_steps", true), questionRule("longest_seconds", 3600))
	missing := door.New().Company(q.Visitor)
	require.NotEmpty(t, missing)
	assert.Equal(t, verdict{
		State: MoreProof, Missing: missing, Scopes: []string{"notes.read", "notes.write"}, LongestSeconds: 3600, Why: whyProof,
	}, may(door.New(), q))

	q.Scopes = []string{"notes.gone"}
	assert.Equal(t, verdict{State: Refused, Why: whyScopes}, may(door.New(), q), "none is asked for where no scope is left")
}

func TestMayInTheOwnSpace(t *testing.T) {
	t.Parallel()
	open := verdict{State: Open, Scopes: []string{"notes.read", "notes.write"}}
	for says, changes := range map[string][]questionWith{
		"no rule at all": nil,
		"a company's rule for programs is not asked": {
			questionRule("allowed", identity.ProgramsNobody), questionRule("changes_allowed", false),
			questionRule("longest_seconds", 60), questionRule("non_human_allowed", false),
		},
		"nor its door":                {questionDoor("two_steps", true), questionDoor("networks", []string{"198.51.100.0/24"})},
		"nor one that does not parse": {func(q *query) { q.Visitor.Rule.Programs = json.RawMessage(`{`) }},
		"nor the project's for companies": {
			func(q *query) { q.Visitor.Project.DefaultRule = json.RawMessage(`{"programs":{"allowed":"nobody"}}`) },
		},
		"a program that shows a code, as the project lets them": {questionByCode},
		"a service for own spaces alone":                        {func(q *query) { q.Service.Places = identity.PlacesOwnSpace }},
		"an app of the project":                                 {questionApp("")},
		"as an identity of the person's":                        {questionActs(func(*actor) {})},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, open, may(door.New(), questionOf(append(changes, questionAtHome)...)))
		})
	}

	unproved := questionOf(questionAtHome, func(q *query) { q.Visitor.Proofs = nil })
	got := may(door.New(), unproved)
	assert.Equal(t, MoreProof, got.State)
	assert.Equal(t, door.New().OwnSpace(unproved.Visitor), got.Missing)

	nothing := questionOf(questionAtHome, func(q *query) { q.Visitor.Proofs, q.Visitor.Credentials = nil, nil })
	assert.Equal(t, verdict{State: Refused, Why: whyDoor}, may(door.New(), nothing), "an account with no way at all")
}

// A grant that is there is asked about with the moment of the yes at the door, and with now for all that ends.
func TestMayOfAGrantThatIsThere(t *testing.T) {
	t.Parallel()
	yearLater := func(q *query) { q.NowMs = questionNow + 365*questionDay }
	eightHours := questionDoor("again_after_seconds", 8*60*60)

	assert.Equal(t, Open, may(door.New(), questionOf(eightHours, yearLater)).State, "no limit on how old a sign-in is ends it")
	assert.Equal(t, verdict{State: Refused, Why: whyNotAMember},
		may(door.New(), questionOf(yearLater, questionPlace(func(p *identity.TenantMembership) {
			p.EndsAtMs = questionNow + questionDay
		}))), "a place that has ended since does")
	assert.Equal(t, MoreProof, may(door.New(), questionOf(yearLater, questionDoor("two_steps", true))).State,
		"and so does a rule that asks for more than was proved then, until it is proved")
}

// What the service does not have is never given, whoever asks for it, and gone from what is there already.
func TestMayGivesNoScopeTheServiceHasNot(t *testing.T) {
	t.Parallel()
	named := func(q *query) { q.Scopes = []string{"notes.gone", "notes.read"} }
	reach := func(q *query) {
		q.Program.ActsAt = []identity.ProgramReach{{Resource: questionAt, Scopes: []string{"notes.gone", "notes.read"}}}
	}
	word := func(q *query) {
		q.ByCompany = identity.ProgramWord{
			Word: identity.ProgramAllowed, Reach: json.RawMessage(`[{"resource":"` + questionAt + `","scopes":["notes.gone"]}]`),
		}
	}
	assert.Equal(t, []string{"notes.read"}, may(door.New(), questionOf(named)).Scopes)
	assert.Equal(t, []string{"notes.read"}, may(door.New(), questionOf(questionApp(""), named, reach)).Scopes)
	assert.Equal(t, verdict{State: Refused, Why: whyScopes}, may(door.New(), questionOf(named, word)))
}

func TestProgramLet(t *testing.T) {
	t.Parallel()
	project := questionProject
	without := func(way string) questionWith {
		return project(func(s *identity.ProgramSettings) {
			var others []string
			for _, one := range s.KnownBy {
				if one != way {
					others = append(others, one)
				}
			}
			s.KnownBy = others
		})
	}
	off := project(func(s *identity.ProgramSettings) { s.On = false })
	noneByHand := project(func(s *identity.ProgramSettings) { s.TokensByHand = false })
	noCodes := project(func(s *identity.ProgramSettings) { s.Codes = false })
	vouched := func(q *query) { q.ByStaff.Word = identity.ProgramVouched }
	refused := func(q *query) { q.ByStaff.Word = identity.ProgramRefused }

	for says, c := range map[string]struct {
		changes []questionWith
		want    string
	}{
		"known by its address":                    {nil, ""},
		"registered itself":                       {[]questionWith{questionRegistered}, ""},
		"an app":                                  {[]questionWith{questionApp("")}, ""},
		"off beats all":                           {[]questionWith{off, noneByHand, noCodes, without(identity.ProgramByAddress), refused, questionByCode}, whyOff},
		"address left out of the list":            {[]questionWith{without(identity.ProgramByAddress)}, whyKnownBy},
		"registration left out":                   {[]questionWith{questionRegistered, without(identity.ProgramByRegistration)}, whyKnownBy},
		"app left out":                            {[]questionWith{questionApp(""), without(identity.ProgramByApp)}, whyKnownBy},
		"another way left out is nothing to it":   {[]questionWith{without(identity.ProgramByRegistration), without(identity.ProgramByApp)}, ""},
		"an empty list takes none":                {[]questionWith{project(func(s *identity.ProgramSettings) { s.KnownBy = nil })}, whyKnownBy},
		"a program known in no way":               {[]questionWith{func(q *query) { q.Program.KnownBy = "" }}, whyKnownBy},
		"a token by hand":                         {[]questionWith{questionByHand}, ""},
		"a token by hand, with the switch off":    {[]questionWith{questionByHand, noneByHand}, whyByHand},
		"a token by hand is not known in any way": {[]questionWith{questionByHand, project(func(s *identity.ProgramSettings) { s.KnownBy = nil })}, ""},
		"that switch is nothing to a program":     {[]questionWith{noneByHand}, ""},
		"a code":                                  {[]questionWith{questionByCode}, ""},
		"a code, with the switch off":             {[]questionWith{questionByCode, noCodes}, whyByCode},
		"a code of a program that shows none": {
			[]questionWith{questionByCode, func(q *query) { q.Program.ShowsCodes = false }}, whyByCode,
		},
		"that switch is nothing to a browser":     {[]questionWith{noCodes}, ""},
		"the staff refused it":                    {[]questionWith{refused}, whyStaff},
		"the staff vouch for it":                  {[]questionWith{vouched}, ""},
		"vouched, but not known in a way taken":   {[]questionWith{vouched, without(identity.ProgramByAddress)}, whyKnownBy},
		"vouched, but with a code and the switch": {[]questionWith{vouched, questionByCode, noCodes}, whyByCode},
		"vouched, but off":                        {[]questionWith{vouched, off}, whyOff},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, programLet(questionOf(c.changes...)))
		})
	}
}

func TestHumanLet(t *testing.T) {
	t.Parallel()
	account := questionAccount
	for says, c := range map[string]struct {
		change questionWith
		want   string
	}{
		"an active person": {func(*query) {}, ""},
		"no account":       {account(func(a *identity.User) { *a = identity.User{} }), whyAccount},
		"a non-human identity": {
			account(func(a *identity.User) { a.Kind = identity.UserKindNonHuman }), whyNoHuman,
		},
		"a kind nobody knows":            {account(func(a *identity.User) { a.Kind = "" }), whyNoHuman},
		"suspended":                      {account(func(a *identity.User) { a.Status = "suspended" }), whyAccount},
		"deactivated":                    {account(func(a *identity.User) { a.Status = identity.StatusDeactivated }), whyAccount},
		"merged into another":            {account(func(a *identity.User) { a.MergedIntoUserID = "bob" }), whyAccount},
		"about to be deleted":            {account(func(a *identity.User) { a.Status = identity.StatusPendingDeletion }), whyAccount},
		"with a day it is to be deleted": {account(func(a *identity.User) { a.DeletionScheduledAtMs = questionNow + 1 }), whyAccount},
		"a child in a guardian's care":   {func(q *query) { q.Visitor.ManagedChild = true }, whyChild},
		"no name":                        {account(func(a *identity.User) { a.Name = "" }), whyNoName},
		"a name of nothing but spaces":   {account(func(a *identity.User) { a.Name = " \t" }), whyNoName},
		"an anonymous account":           {account(func(a *identity.User) { a.IsAnonymous = true }), whyNoName},
		"in a recovery that is held":     {questionInHold, whyHold},
		"after that hold": {
			func(q *query) {
				questionInHold(q)
				q.Visitor.NowMs = questionNow + 8*questionDay
			}, "",
		},
		"in a hold, with a way of their own beside it": {
			func(q *query) {
				own := q.Visitor.Proofs
				questionInHold(q)
				q.Visitor.Proofs = append(q.Visitor.Proofs, own...)
			}, "",
		},
		"locked for wrong passwords": {
			account(func(a *identity.User) { a.FailedLoginCount, a.LockedUntil = 9, questionNow+questionDay }), "",
		},
		"suspended after the yes": {
			func(q *query) {
				q.NowMs = questionNow + questionDay
				q.Account.Status = "suspended"
			}, whyAccount,
		},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, humanLet(questionOf(c.change)))
		})
	}
}

func TestPlaceLet(t *testing.T) {
	t.Parallel()
	of := func(changes ...questionWith) []questionWith { return changes }
	places := func(word string) questionWith { return func(q *query) { q.Service.Places = word } }
	place := questionPlace
	noLine := func(q *query) { q.AppFits = false }

	for says, c := range map[string]struct {
		changes []questionWith
		want    string
	}{
		"both, in a company":                       {nil, ""},
		"both, in the own space":                   {of(questionAtHome), ""},
		"for own spaces, in a company":             {of(places(identity.PlacesOwnSpace)), whyPlaces},
		"for own spaces, in one":                   {of(places(identity.PlacesOwnSpace), questionAtHome), ""},
		"for companies, in one":                    {of(places(identity.PlacesTenants)), ""},
		"for companies, in the own space":          {of(places(identity.PlacesTenants), questionAtHome), whyPlaces},
		"for places nobody knows":                  {of(places("everywhere")), whyPlaces},
		"for places nobody knows, in an own space": {of(places(""), questionAtHome), whyPlaces},
		"a service with no scopes":                 {of(func(q *query) { q.Service.Scopes = nil }), whyNoScopes},
		"a company that is suspended":              {of(func(q *query) { q.Live = false }), whyCompany},
		"no place":                                 {of(place(func(p *identity.TenantMembership) { *p = identity.TenantMembership{} })), whyNotAMember},
		"a place in another company":               {of(place(func(p *identity.TenantMembership) { p.TenantID = "beta" })), whyNotAMember},
		"a place that waits":                       {of(place(func(p *identity.TenantMembership) { p.Status = identity.PlacePending })), whyNotAMember},
		"a place that was removed":                 {of(place(func(p *identity.TenantMembership) { p.Status = identity.PlaceInactive })), whyNotAMember},
		"a place that is suspended":                {of(place(func(p *identity.TenantMembership) { p.Status = identity.PlaceSuspended })), whyNotAMember},
		"a place that is paused":                   {of(place(func(p *identity.TenantMembership) { p.Status = identity.PlacePaused })), whyNotAMember},
		"a place that ended a moment ago":          {of(place(func(p *identity.TenantMembership) { p.EndsAtMs = questionNow - 1 })), whyNotAMember},
		"a place that ends now":                    {of(place(func(p *identity.TenantMembership) { p.EndsAtMs = questionNow })), whyNotAMember},
		"a place that ends in a moment":            {of(place(func(p *identity.TenantMembership) { p.EndsAtMs = questionNow + 1 })), ""},
		"a place that ended after the yes": {
			of(place(func(p *identity.TenantMembership) { p.EndsAtMs = questionNow + 1 }), func(q *query) { q.NowMs += questionDay }),
			whyNotAMember,
		},
		"break glass":                         {of(func(q *query) { q.PastRule = true }), whyPastRule},
		"a company's app in it":               {of(questionApp("acme")), ""},
		"a company's app in another company":  {of(questionApp("beta")), whyOtherOwner},
		"a company's app in the own space":    {of(questionApp("acme"), questionAtHome), whyOtherOwner},
		"a company's app with no line":        {of(questionApp("acme"), noLine), whyNoLine},
		"the project's app":                   {of(questionApp("")), ""},
		"the project's app in the own space":  {of(questionApp(""), questionAtHome), ""},
		"the project's app is asked no lines": {of(questionApp(""), noLine), ""},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, placeLet(questionOf(c.changes...)))
		})
	}
}

// questionSaid is an answer of ruleLets.
type questionSaid struct {
	state State
	why   string
}

func TestRuleLets(t *testing.T) {
	t.Parallel()
	open, asks := questionSaid{Open, ""}, questionSaid{AskAdmin, whyNotListed}
	notKnown, notListed := questionSaid{Refused, whyNotKnown}, questionSaid{Refused, whyNotListed}
	nobody, refused := questionSaid{Refused, whyNobody}, questionSaid{Refused, whyRefused}

	programs := map[string]questionWith{
		"address": func(*query) {}, "registration": questionRegistered, "app": questionApp(""), "by hand": questionByHand,
	}
	for allowed, wants := range map[string]map[string]questionSaid{
		identity.ProgramsAny:    {"address": open, "registration": open, "app": open, "by hand": open},
		identity.ProgramsKnown:  {"address": open, "registration": notKnown, "app": open, "by hand": open},
		identity.ProgramsListed: {"address": asks, "registration": notListed, "app": asks, "by hand": open},
		identity.ProgramsNobody: {"address": nobody, "registration": nobody, "app": nobody, "by hand": nobody},
		"some": {
			"address": {Refused, whyRuleBroken}, "registration": {Refused, whyRuleBroken}, "app": {Refused, whyRuleBroken}, "by hand": open,
		},
	} {
		rule := identity.ProgramRule{Allowed: allowed, TokensByHandAllowed: true}
		for program, want := range wants {
			t.Run(allowed+", "+program, func(t *testing.T) {
				t.Parallel()
				state, why := ruleLets(rule, questionOf(programs[program]))
				assert.Equal(t, want, questionSaid{state, why}, "with no word")

				state, why = ruleLets(rule, questionOf(programs[program], func(q *query) { q.ByCompany.Word = identity.ProgramRefused }))
				assert.Equal(t, refused, questionSaid{state, why}, "refused by name")

				byName := open
				if allowed == identity.ProgramsNobody {
					byName = nobody
				}
				state, why = ruleLets(rule, questionOf(programs[program], func(q *query) { q.ByCompany.Word = identity.ProgramAllowed }))
				assert.Equal(t, byName, questionSaid{state, why}, "allowed by name")
			})
		}
	}
}

func TestRuleLetsWhomAndHow(t *testing.T) {
	t.Parallel()
	guest := questionPlace(func(p *identity.TenantMembership) { p.Role = identity.RoleGuest })
	allowed := func(q *query) { q.ByCompany.Word = identity.ProgramAllowed }
	in := func(groups ...string) questionWith { return func(q *query) { q.Groups = groups } }

	for says, c := range map[string]struct {
		rule    identity.ProgramRule
		changes []questionWith
		want    questionSaid
	}{
		"a guest":                        {identity.ProgramRule{}, []questionWith{guest}, questionSaid{Refused, whyGuest}},
		"a guest, with a word":           {identity.ProgramRule{}, []questionWith{guest, allowed}, questionSaid{Refused, whyGuest}},
		"a guest where guests may":       {identity.ProgramRule{GuestsAllowed: true}, []questionWith{guest}, questionSaid{Open, ""}},
		"an admin where guests may not":  {identity.ProgramRule{}, []questionWith{questionPlace(func(p *identity.TenantMembership) { p.Role = identity.RoleAdmin })}, questionSaid{Open, ""}},
		"in the group":                   {identity.ProgramRule{GroupIDs: []string{"writers"}}, nil, questionSaid{Open, ""}},
		"in one of two groups":           {identity.ProgramRule{GroupIDs: []string{"painters", "writers"}}, []questionWith{in("singers", "writers")}, questionSaid{Open, ""}},
		"in none of the groups":          {identity.ProgramRule{GroupIDs: []string{"painters"}}, nil, questionSaid{Refused, whyGroup}},
		"in none of them, with a word":   {identity.ProgramRule{GroupIDs: []string{"painters"}}, []questionWith{allowed}, questionSaid{Refused, whyGroup}},
		"in no group at all":             {identity.ProgramRule{GroupIDs: []string{"painters"}}, []questionWith{in()}, questionSaid{Refused, whyGroup}},
		"the groups are all gone":        {identity.ProgramRule{GroupIDs: []string{"gone", "gone too"}}, nil, questionSaid{Refused, whyGroup}},
		"an owner is asked like anybody": {identity.ProgramRule{GroupIDs: []string{"painters"}}, []questionWith{questionPlace(func(p *identity.TenantMembership) { p.Role = identity.RoleOwner })}, questionSaid{Refused, whyGroup}},
		"a code":                         {identity.ProgramRule{}, []questionWith{questionByCode}, questionSaid{Refused, whyByCode}},
		"a code, with a word":            {identity.ProgramRule{}, []questionWith{questionByCode, allowed}, questionSaid{Refused, whyByCode}},
		"a code where the rule takes it": {identity.ProgramRule{CodesAllowed: true}, []questionWith{questionByCode}, questionSaid{Open, ""}},
		"by hand":                        {identity.ProgramRule{}, []questionWith{questionByHand}, questionSaid{Refused, whyByHand}},
		"by hand where the rule lets it": {identity.ProgramRule{TokensByHandAllowed: true}, []questionWith{questionByHand}, questionSaid{Open, ""}},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			c.rule.Allowed = identity.ProgramsAny
			state, why := ruleLets(c.rule, questionOf(c.changes...))
			assert.Equal(t, c.want, questionSaid{state, why})
		})
	}
}

func TestActorLets(t *testing.T) {
	t.Parallel()
	lets := identity.ProgramRule{NonHumanAllowed: true}
	here, elsewhere := []string{"192.0.2.0/24"}, []string{"198.51.100.0/24"}
	networks := func(lists ...[]string) questionWith {
		return questionActs(func(a *actor) { a.Networks = lists })
	}
	works := questionActs(func(*actor) {})
	noService := func(q *query) { q.Service.NonHuman = false }

	for says, c := range map[string]struct {
		rule    identity.ProgramRule
		changes []questionWith
		want    string
	}{
		"works":                              {lets, []questionWith{works}, ""},
		"the service lets none":              {lets, []questionWith{works, noService}, whyActor},
		"the rule lets none":                 {identity.ProgramRule{}, []questionWith{works}, whyActor},
		"it stopped":                         {lets, []questionWith{questionActs(func(a *actor) { a.Works = false })}, whyActor},
		"its own networks, and it is in one": {lets, []questionWith{networks(here)}, ""},
		"its own networks, and it is in none": {
			lets, []questionWith{networks(elsewhere)}, whyNetwork,
		},
		"the company's networks for such, and it is in none": {lets, []questionWith{networks(nil, elsewhere)}, whyNetwork},
		"both, and it is in both":                            {lets, []questionWith{networks(here, []string{questionFrom})}, ""},
		"both, and it is in its own alone":                   {lets, []questionWith{networks(here, elsewhere)}, whyNetwork},
		"both, and it is in the company's alone":             {lets, []questionWith{networks(elsewhere, here)}, whyNetwork},
		"lists that name nothing":                            {lets, []questionWith{networks(nil, []string{})}, ""},
		"no address to ask about": {
			lets, []questionWith{networks(here), func(q *query) { q.Visitor.Network = "" }}, whyNetwork,
		},
		"a rule that lets programs call from anywhere is not about identities": {
			identity.ProgramRule{NonHumanAllowed: true, AnyNetwork: true}, []questionWith{networks(elsewhere)}, whyNetwork,
		},
		"its owner was away too long":      {lets, []questionWith{questionActs(func(a *actor) { a.OwnerAway = true })}, whyActorAway},
		"in the own space":                 {identity.ProgramRule{}, []questionWith{works, questionAtHome}, ""},
		"in the own space, the service no": {identity.ProgramRule{}, []questionWith{works, questionAtHome, noService}, whyActor},
		"in the own space, stopped": {
			identity.ProgramRule{}, []questionWith{questionActs(func(a *actor) { a.Works = false }), questionAtHome}, whyActor,
		},
		"in the own space, its networks": {identity.ProgramRule{}, []questionWith{networks(elsewhere), questionAtHome}, whyNetwork},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, actorLets(c.rule, questionOf(c.changes...)))
		})
	}
}

func TestDoorAsks(t *testing.T) {
	t.Parallel()
	d := door.New()
	twoSteps := questionDoor("two_steps", true)
	from := func(network string) questionWith { return func(q *query) { q.Visitor.Network = network } }
	ours := questionDoor("networks", []string{"192.0.2.0/24"})
	two := d.Company(questionOf(twoSteps).Visitor)
	require.NotEmpty(t, two)
	require.False(t, door.IsNever(two))

	for says, c := range map[string]struct {
		anyNetwork bool
		changes    []questionWith
		want       identity.Missing
	}{
		"no proof that is not there":                 {false, nil, nil},
		"a proof the company asks for":               {false, []questionWith{twoSteps}, two},
		"from a network of its own":                  {false, []questionWith{ours}, nil},
		"from another":                               {false, []questionWith{ours, from("198.51.100.4")}, door.Never()},
		"from nowhere anybody can say":               {false, []questionWith{ours, from("")}, door.Never()},
		"it names no networks":                       {false, []questionWith{from("198.51.100.4")}, nil},
		"any network":                                {true, []questionWith{ours, from("198.51.100.4")}, nil},
		"any network, from nowhere anybody can say":  {true, []questionWith{ours, from("")}, nil},
		"any network, with a proof missing all same": {true, []questionWith{ours, twoSteps, from("198.51.100.4")}, two},
		"fresh at the yes and old now": {
			false, []questionWith{questionDoor("again_after_seconds", 3600), func(q *query) { q.NowMs += 30 * questionDay }}, nil,
		},
		"the own space asks no company":    {false, []questionWith{twoSteps, ours, from("198.51.100.4"), questionAtHome}, nil},
		"the own space with nothing shown": {false, []questionWith{questionAtHome, func(q *query) { q.Visitor.Proofs = nil }}, identity.Missing{{{Way: identity.WayPassword}}}},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			got := doorAsks(d, identity.ProgramRule{AnyNetwork: c.anyNetwork}, questionOf(c.changes...))
			if len(c.want) == 0 {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, c.want, got)
		})
	}
}

func TestWhyShut(t *testing.T) {
	t.Parallel()
	elsewhere := questionDoor("networks", []string{"198.51.100.0/24"})
	nobody := questionDoor("ways", []string{identity.WayCompany})

	assert.Equal(t, whyDoor, whyShut(identity.ProgramRule{}, questionOf(nobody)))
	assert.Equal(t, whyNetwork, whyShut(identity.ProgramRule{}, questionOf(elsewhere)))
	assert.Equal(t, whyDoor, whyShut(identity.ProgramRule{AnyNetwork: true}, questionOf(elsewhere, nobody)),
		"the network is not why where programs may call from any")
	assert.Equal(t, whyRuleBroken, whyShut(identity.ProgramRule{}, questionOf(questionDoor("nonsense", 1))),
		"a fault of ours is told apart, as a grant may not end by it")
	assert.Equal(t, whyDoor, whyShut(identity.ProgramRule{}, questionOf(elsewhere, questionAtHome)))
}

func TestLongest(t *testing.T) {
	t.Parallel()
	const day = int64(24 * 60 * 60)
	for says, c := range map[string]struct {
		projectDays, byHandDays int
		company                 int64
		byHand                  bool
		want                    int64
	}{
		"none of them":                       {0, 365, 0, false, 0},
		"the project's, in days":             {30, 365, 0, false, 30 * day},
		"the company's, in seconds":          {0, 365, 3600, false, 3600},
		"the project's is the shorter":       {1, 365, 2 * day, false, day},
		"the company's is the shorter":       {30, 365, day, false, day},
		"the same":                           {1, 365, day, false, day},
		"by hand, none but its own":          {0, 365, 0, true, 365 * day},
		"by hand, the project's is shorter":  {7, 365, 0, true, 7 * day},
		"by hand, the company's is shorter":  {7, 365, 60, true, 60},
		"by hand, its own is shorter":        {30, 2, 9 * day, true, 2 * day},
		"by hand is never without an end":    {0, 0, 0, true, day},
		"its own limit is for no program":    {0, 2, 0, false, 0},
		"longer than a small number can say": {100_000, 365, 0, false, 100_000 * day},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			got := longest(
				identity.ProgramSettings{LongestDays: c.projectDays, ByHandDays: c.byHandDays},
				identity.ProgramRule{LongestSeconds: c.company}, c.byHand,
			)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestEndsAt(t *testing.T) {
	t.Parallel()
	const hour = int64(3600)
	for says, c := range map[string]struct{ chosen, longest, want int64 }{
		"none chosen, and no longest":          {0, 0, 0},
		"none chosen, with a longest":          {0, hour, questionNow + hour*1000},
		"chosen before the longest":            {questionNow + 1000, hour, questionNow + 1000},
		"chosen at the longest":                {questionNow + hour*1000, hour, questionNow + hour*1000},
		"chosen after the longest":             {questionNow + hour*1000 + 1, hour, questionNow + hour*1000},
		"chosen, and no longest":               {questionNow + 1, 0, questionNow + 1},
		"none chosen, and longer than numbers": {0, math.MaxInt64, 0},
		"chosen, and longer than numbers":      {questionNow + 1, math.MaxInt64 / 1000, questionNow + 1},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			got, err := endsAt(c.chosen, c.longest, questionNow)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
	for says, chosen := range map[string]int64{"now": questionNow, "a moment ago": questionNow - 1, "below zero": -1} {
		for _, longest := range []int64{0, hour} {
			_, err := endsAt(chosen, longest, questionNow)
			require.Error(t, err, says)
			benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramEndInvalid)
		}
	}
}
