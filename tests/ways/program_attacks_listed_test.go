//go:build e2e

package ways

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// programAttacks names each attack on programs in one sentence, and the tests that play it.
var programAttacks = map[string][]string{
	"A link puts a stranger's program into somebody's account": {"TestALinkGivesAnAccountToAStranger"},
	"A code is taken from the address an answer came back to":  {"TestAStolenCodeOfAProgramIsWorthNothing"},
	"A token is shown where it was not made for":               {"TestATokenIsShownWhereItIsNotFor"},
	"A grant outlives what it hung on":                         {"TestAGrantOutlivesWhatItHungOn"},
	"A refresh token is copied":                                {"TestARefreshTokenIsCopied"},
	"Codes on screens are guessed, or asked for without end":   {"TestCodesOnAScreenAreGuessed"},
	"Somebody is talked into typing a stranger's code":         {"TestACodeIsSentByMail"},
	"A program's address leads the server inside":              {"TestAProgramsAddressLeadsInside"},
	"Programs are registered without end":                      {"TestRegistrationsFlood"},
	"A program is dressed up as something else":                {"TestThePageOfAProgramIsDressedUp"},
	"A request is opened by somebody it is not for":            {"TestALinkOfOneHumanIsOpenedByAnother"},
	"An admin lets themself in by a group":                     {"TestAGroupOpensMoreThanItsAdminMay"},
	"One request is answered twice at once":                    {"TestTwoAnswersToOneRequest"},
	"One code is traded twice at once":                         {"TestACodeIsTradedTwiceAtOnce"},
	"Two processes renew one program at once":                  {"TestTwoProcessesRenewAtOnce"},
	"A program renews while something ends it":                 {"TestAProgramIsEndedWhileItRenews"},
	"A connection is lost around what a call writes":           {"TestAnAnswerAboutAProgramIsLost"},
	"Two programs take the last place":                         {"TestTheLastProgramThatFits"},
	"A grant is swept while it is used":                        {"TestAProgramIsSweptWhileItIsUsed"},
}

// TestEveryAttackOnProgramsHasItsTest fails when a test of an attack is deleted or renamed, and when one is added
// that no sentence names.
func TestEveryAttackOnProgramsHasItsTest(t *testing.T) {
	t.Parallel()
	var there []string
	for _, file := range []string{"attack_programs_test.go", "races_programs_test.go"} {
		read, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, decl := range read.Decls {
			if f, ok := decl.(*ast.FuncDecl); ok && f.Recv == nil && strings.HasPrefix(f.Name.Name, "Test") {
				there = append(there, f.Name.Name)
			}
		}
	}
	var named []string
	for attack, tests := range programAttacks {
		assert.NotEmpty(t, tests, attack)
		named = append(named, tests...)
	}
	assert.ElementsMatch(t, there, slices.Compact(slices.Sorted(slices.Values(named))))
}
