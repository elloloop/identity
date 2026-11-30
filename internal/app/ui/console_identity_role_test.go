package ui

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// identityRoleFunction captures the page's identityRole function, which ends
// at the first closing brace indented as the function is.
var identityRoleFunction = regexp.MustCompile(`(?s)  function identityRole\(item\) \{.*?\n  \}\n`)

// An identity's role is shown as it is held, and as "admin (inactive)" where
// the identity acts with another: an admin role is held but not in use while
// the project does not allow admin roles. The page's own function runs here,
// not a copy of it.
func TestConsoleShowsAnAdminRoleNotInUseAsInactive(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed: the page's script cannot run")
	}
	function := identityRoleFunction.FindString(servedConsole(t).script)
	if function == "" {
		t.Fatal("the page has no identityRole function")
	}
	if !strings.Contains(servedConsole(t).script, "identityRole(item)") {
		t.Fatal("the page never shows an identity's role through identityRole")
	}
	cases := []struct {
		name string
		item string
		want string
	}{
		{"a member", `{role: 'member', effectiveRole: 'member'}`, "member"},
		{"an admin that acts as one", `{role: 'admin', effectiveRole: 'admin'}`, "admin"},
		{"an admin that acts as a member", `{role: 'admin', effectiveRole: 'member'}`, "admin (inactive)"},
		{"no role held", `{}`, "member"},
		{"no effective role told", `{role: 'admin'}`, "admin"},
	}
	for _, tc := range cases {
		//nolint:gosec // G204: node, found on PATH, runs the console's own function on this table's fixed inputs.
		out, err := exec.Command(node, "-e", function+"\nprocess.stdout.write(identityRole("+tc.item+"));").CombinedOutput()
		if err != nil {
			t.Fatalf("%s: node: %v\n%s", tc.name, err, out)
		}
		if got := string(out); got != tc.want {
			t.Errorf("%s: shown as %q, want %q", tc.name, got, tc.want)
		}
	}
}
