package grant

import (
	"fmt"
	"math"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
)

// The programs and the people of the table.
const (
	questionByItsAddress  = "known by its address"
	questionByItself      = "registered itself"
	questionProjectsApp   = "an app of the project"
	questionCompanysApp   = "an app of Acme"
	questionHandMade      = "a token by hand"
	questionMember        = "a member"
	questionAdmin         = "an admin"
	questionGuest         = "a guest"
	questionGuestLetIn    = "a guest where guests may"
	questionInTheGroup    = "a member in the group"
	questionNotInTheGroup = "a member not in the group"
)

// questionRow is one line of the table: who asks, what the project and the company say, for whom and where.
type questionRow struct {
	program   string
	allowed   string
	byCompany string
	byStaff   string
	person    string
	atHome    bool
	twoSteps  bool
}

// questionRows are all the lines there are of these programs, words and people.
func questionRows(programs, byStaff, people []string) []questionRow {
	var rows []questionRow
	for _, program := range programs {
		for _, allowed := range []string{identity.ProgramsAny, identity.ProgramsKnown, identity.ProgramsListed, identity.ProgramsNobody} {
			for _, byCompany := range []string{"", identity.ProgramAllowed, identity.ProgramRefused} {
				for _, staff := range byStaff {
					for _, person := range people {
						for _, atHome := range []bool{false, true} {
							for _, twoSteps := range []bool{false, true} {
								rows = append(rows, questionRow{program, allowed, byCompany, staff, person, atHome, twoSteps})
							}
						}
					}
				}
			}
		}
	}
	return rows
}

// asked is the line as a question.
func (r questionRow) asked() query {
	q := questionOf(questionRule("allowed", r.allowed), func(q *query) {
		q.ByCompany.Word, q.ByStaff.Word = r.byCompany, r.byStaff
		q.Scopes = append(q.Scopes, "notes.gone")
	})
	switch r.program {
	case questionByItself:
		questionRegistered(&q)
	case questionProjectsApp:
		questionApp("")(&q)
	case questionCompanysApp:
		questionApp("acme")(&q)
	case questionHandMade:
		questionByHand(&q)
	}
	switch r.person {
	case questionAdmin:
		q.Visitor.Membership.Role = identity.RoleAdmin
	case questionGuest:
		q.Visitor.Membership.Role = identity.RoleGuest
	case questionGuestLetIn:
		q.Visitor.Membership.Role = identity.RoleGuest
		questionRule("guests_allowed", true)(&q)
	case questionInTheGroup:
		questionRule("group_ids", []string{"writers"})(&q)
	case questionNotInTheGroup:
		questionRule("group_ids", []string{"painters"})(&q)
	}
	if r.twoSteps {
		questionDoor("two_steps", true)(&q)
	}
	if r.atHome {
		questionAtHome(&q)
	}
	return q
}

// answer is what the line must come to, said a second time and in the words people are told the rules in.
func (r questionRow) answer() State {
	// The staff of the project have the last word, in every place.
	if r.byStaff == identity.ProgramRefused {
		return Refused
	}
	// In somebody's own space no company has a word. Its apps have no business there.
	if r.atHome {
		if r.program == questionCompanysApp {
			return Refused
		}
		return Open
	}
	// A company may refuse a program, or all of them, and keep them from its guests and from who is in no group.
	if r.byCompany == identity.ProgramRefused || r.allowed == identity.ProgramsNobody ||
		r.person == questionGuest || r.person == questionNotInTheGroup {
		return Refused
	}
	// A program that proved who it is comes in where known ones do. An admin may let in any other by its name.
	proved := r.program != questionByItself && r.program != questionHandMade
	comesIn := r.allowed == identity.ProgramsAny || r.byCompany == identity.ProgramAllowed ||
		r.program == questionHandMade || (proved && r.allowed == identity.ProgramsKnown)
	switch {
	case !comesIn && proved:
		return AskAdmin
	case !comesIn:
		return Refused
	case r.twoSteps:
		return MoreProof
	default:
		return Open
	}
}

func TestEveryRuleAgainstEveryProgram(t *testing.T) {
	t.Parallel()
	rows := questionRows(
		[]string{questionByItsAddress, questionByItself, questionProjectsApp, questionCompanysApp, questionHandMade},
		[]string{"", identity.ProgramVouched, identity.ProgramRefused},
		[]string{questionMember, questionAdmin, questionGuest, questionGuestLetIn, questionInTheGroup, questionNotInTheGroup},
	)
	seen := map[State]int{}
	for _, row := range rows {
		says := fmt.Sprintf("%+v", row)
		q := row.asked()
		got := may(door.New(), q)
		seen[got.State]++
		require.Equal(t, row.answer(), got.State, "%s: %s", says, got.Why)

		if got.State == Refused {
			assert.Equal(t, verdict{Why: got.Why}, got, "a no says nothing but why: %s", says)
			assert.NotEmpty(t, got.Why, says)
			continue
		}
		assert.Equal(t, []string{"notes.read", "notes.write"}, got.Scopes, "what was asked for and the service has: %s", says)
		assert.NotEqual(t, identity.ProgramRefused, q.ByStaff.Word, says)
		assert.NotEqual(t, identity.ProgramRefused, q.ByCompany.Word, says)
		if got.State == MoreProof {
			assert.NotEmpty(t, got.Missing, says)
			assert.False(t, door.IsNever(got.Missing), "every step has a way that meets it: %s", says)
			continue
		}
		assert.Empty(t, got.Missing, says)
	}
	for _, state := range []State{Refused, AskAdmin, MoreProof, Open} {
		assert.NotZero(t, seen[state], "the table has a line that comes to %d", state)
	}
	assert.Zero(t, seen[AskedAdmin], "only the page knows who has asked")
}

// questionStricter are the things a company and a project may say to let programs do less, each alone.
func questionStricter() map[string]questionWith {
	project := questionProject
	stricter := map[string]questionWith{
		"a level less": func(q *query) {
			rule, err := door.Programs(q.Visitor.Rule, q.Visitor.Project)
			if err != nil {
				panic(err)
			}
			next := map[string]string{
				identity.ProgramsAny: identity.ProgramsKnown, identity.ProgramsKnown: identity.ProgramsListed,
				identity.ProgramsListed: identity.ProgramsNobody, identity.ProgramsNobody: identity.ProgramsNobody,
			}
			questionRule("allowed", next[rule.Allowed])(q)
		},
		"only reading":           questionRule("changes_allowed", false),
		"an hour at most":        questionRule("longest_seconds", 3600),
		"no codes":               questionRule("codes_allowed", false),
		"no tokens by hand":      questionRule("tokens_by_hand_allowed", false),
		"only for one group":     questionRule("group_ids", []string{"painters"}),
		"not for guests":         questionRule("guests_allowed", false),
		"not as a non-human":     questionRule("non_human_allowed", false),
		"only from its networks": questionRule("any_network", false),
		"two steps at its door":  questionDoor("two_steps", true),
		"a word that refuses":    func(q *query) { q.ByCompany = identity.ProgramWord{Word: identity.ProgramRefused} },
		"no word that allows": func(q *query) {
			if q.ByCompany.Word == identity.ProgramAllowed {
				q.ByCompany = identity.ProgramWord{}
			}
		},
		"the project: none":          project(func(s *identity.ProgramSettings) { s.On = false }),
		"the project: no codes":      project(func(s *identity.ProgramSettings) { s.Codes = false }),
		"the project: none by hand":  project(func(s *identity.ProgramSettings) { s.TokensByHand = false }),
		"the project: a day at most": project(func(s *identity.ProgramSettings) { s.LongestDays = 1 }),
		"the project: a day by hand": project(func(s *identity.ProgramSettings) { s.ByHandDays = 1 }),
		"the project: a word":        func(q *query) { q.ByStaff.Word = identity.ProgramRefused },
	}
	for _, way := range []string{identity.ProgramByAddress, identity.ProgramByRegistration, identity.ProgramByApp} {
		stricter["the project: none by "+way] = project(func(s *identity.ProgramSettings) {
			s.KnownBy = slices.DeleteFunc(slices.Clone(s.KnownBy), func(one string) bool { return one == way })
		})
	}
	return stricter
}

// questionLoosest has a company and a project let programs do all there is, so that every stricter word has something to
// take away: its rule names networks and lets programs call from any other all the same.
func questionLoosest(q *query) {
	questionRule("codes_allowed", true)(q)
	questionRule("guests_allowed", true)(q)
	questionRule("any_network", true)(q)
	questionDoor("networks", []string{"198.51.100.0/24"})(q)
}

// questionLasts is how long a verdict lasts, with a number for as long as anybody likes.
func questionLasts(v verdict) int64 {
	if v.LongestSeconds == 0 {
		return math.MaxInt64
	}
	return v.LongestSeconds
}

func TestAStricterRuleNeverOpensMore(t *testing.T) {
	t.Parallel()
	near := map[State]int{Refused: 0, AskAdmin: 1, MoreProof: 2, Open: 3}
	rows := questionRows(
		[]string{questionByItsAddress, questionByItself, questionProjectsApp, questionCompanysApp, questionHandMade},
		[]string{""}, []string{questionMember, questionGuest},
	)
	for says, stricter := range questionStricter() {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			bites := 0
			for _, row := range rows {
				for _, how := range []struct{ byCode, asActor bool }{{false, false}, {true, false}, {false, true}} {
					line := fmt.Sprintf("%+v %+v", row, how)
					loose := row.asked()
					questionLoosest(&loose)
					loose.ByCode = how.byCode && loose.Program.ShowsCodes
					if how.asActor {
						questionActs(func(*actor) {})(&loose)
					}
					strict := loose
					stricter(&strict)

					before, after := may(door.New(), loose), may(door.New(), strict)
					require.LessOrEqual(t, near[after.State], near[before.State], "nearer to a yes: %s", line)
					if after.State == Refused {
						bites += near[before.State]
						continue
					}
					assert.Subset(t, before.Scopes, after.Scopes, "more scopes: %s", line)
					assert.LessOrEqual(t, questionLasts(after), questionLasts(before), "a longer time: %s", line)
					if after.State != before.State || len(after.Scopes) < len(before.Scopes) || questionLasts(after) < questionLasts(before) {
						bites++
					}
				}
			}
			assert.Positive(t, bites, "it takes something away somewhere, or this proves nothing")
		})
	}
}
