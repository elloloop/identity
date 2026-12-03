package ui

import (
	"regexp"
	"strings"
	"testing"

	"github.com/elloloop/identity/internal/config"
)

// The page is told each policy value's range, with the operator's bounds in it,
// and builds its fields from that: it copies no bound the server owns.
func TestConsolePolicyRangesAreTheServersOwn(t *testing.T) {
	cfg := &config.Config{ProjectPolicyBoundsJSON: `{"` + config.PolicyPasswordMinLength + `":{"min":12},"` + config.PolicyRefreshTokenSeconds + `":{"max":86400}}`}
	cfg.PasswordMinLength = 12
	cfg.RefreshExpirySeconds = 3600
	if err := cfg.ValidateProjectPolicyBounds(); err != nil {
		t.Fatal(err)
	}
	ranges := ConsolePolicyRanges(cfg)
	for _, v := range config.PolicyValues() {
		lo, hi := v.Range(cfg)
		if got := ranges[v.Path]; got != (ConsolePolicyRange{Min: lo, Max: hi, Default: v.Default}) {
			t.Errorf("%s: range %+v, want %d to %d with default %d", v.Path, got, lo, hi, v.Default)
		}
	}
	if got := ranges[config.PolicyPasswordMinLength].Min; got != 12 {
		t.Errorf("shortest password the page offers = %d, want the operator's 12", got)
	}
	if got := ranges[config.PolicyRefreshTokenSeconds].Max; got != 86400 {
		t.Errorf("longest refresh token the page offers = %d, want the operator's 86400", got)
	}

	script := servedConsole(t).script
	for _, v := range config.PolicyValues() {
		if v.Kind == config.PolicySwitch {
			continue
		}
		_, key, _ := strings.Cut(v.Path, ".")
		copied := regexp.MustCompile(`key: '` + key + `', kind: KIND\.number,[^\n]*\bmin: \d`)
		if copied.MatchString(script) {
			t.Errorf("the page copies the bounds of %s instead of reading them from the server", v.Path)
		}
		if !strings.Contains(script, "...policyRange('"+v.Path+"')") {
			t.Errorf("the page builds no field for %s from the server's range", v.Path)
		}
	}
}

// A number field that has no help of its own still reads cleanly: the page
// must not write the word "undefined" into the text it builds from the help.
func TestConsoleNumberHelpDoesNotNeedAHelpText(t *testing.T) {
	script := servedConsole(t).script
	if strings.Contains(script, "field.help + ' Leave it empty for the default") {
		t.Error("the number field's help is built from field.help unconditionally, so a field with none reads \"undefined ...\"")
	}
}
