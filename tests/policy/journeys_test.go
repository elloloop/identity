package policy

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	journeyParts = regexp.MustCompile(`(?s)\n  journeys:\n.*?\n        part: \[([^\]]*)\]\n`)
	journeyFunc  = regexp.MustCompile(`(?m)^func (Test\w+)\(t \*testing\.T\)`)
)

// TestEachJourneyRunsInOnePart asks scripts/run-journeys.sh what it runs for each part that ci.yml names, and finds
// every journey in exactly one of them.
func TestEachJourneyRunsInOnePart(t *testing.T) {
	named := journeyParts.FindStringSubmatch(disclosureWorkflow(t, "ci.yml"))
	if named == nil {
		t.Fatal("ci.yml has no parts in its job journeys")
	}
	parts := map[string]journeyPick{}
	for part := range strings.SplitSeq(named[1], ",") {
		part = strings.Trim(strings.TrimSpace(part), "'")
		parts[part] = journeysOf(t, part)
	}

	// The parts of the two journeys that are split further, by one name of each kind.
	const stops, twice = "TestTheServiceStopsBetweenTwoWrites/", "TestEveryChangingCallIsSentTwice/"
	journeys := []string{
		stops + "a_member_is_removed", stops + "an_account_is_closed", stops + "two_accounts_are_merged",
		twice + "every_call_has_a_request_here", twice + "AcceptTenantInvitation", twice + "BlockNonHuman", twice + "QuitTenant",
		twice + "RemoveTenantMember", twice + "SetDomainJoin", twice + "TransferTenantOwnership", twice + "UpdateMe", twice + "VerifyEmail",
	}
	for i := range 8 {
		journeys = append(journeys, fmt.Sprintf("%sthe_work_a_server_does_by_itself,_%d_of_8", stops, i+1))
	}
	for _, name := range journeyNames(t) {
		if name+"/" != stops && name+"/" != twice {
			journeys = append(journeys, name)
		}
	}
	for _, journey := range journeys {
		var in []string
		for _, part := range slices.Sorted(maps.Keys(parts)) {
			if parts[part].runs(journey) {
				in = append(in, part)
			}
		}
		if len(in) != 1 {
			t.Errorf("%s runs in %d parts, not in one: %v", journey, len(in), in)
		}
	}
}

// journeyPick is what a part tells go test to run and to skip.
type journeyPick struct{ run, skip string }

// journeysOf asks the script for one part.
func journeysOf(t *testing.T, part string) (pick journeyPick) {
	t.Helper()
	cmd := exec.Command("bash", "scripts/run-journeys.sh", "--print", part) // #nosec G204 -- the parts are the ones this test names
	cmd.Dir = repoRoot(t)
	cmd.Stderr = os.Stderr
	said, err := cmd.Output()
	if err != nil {
		t.Fatalf("run-journeys.sh --print %s: %v", part, err)
	}
	words := strings.Split(strings.TrimRight(string(said), "\n"), "\n")
	for i := 0; i+1 < len(words); i += 2 {
		switch words[i] {
		case "-run":
			pick.run = words[i+1]
		case "-skip":
			pick.skip = words[i+1]
		default:
			t.Fatalf("part %s says %q to go test, which this test does not know", part, words[i])
		}
	}
	return pick
}

// runs says whether go test runs a test by that name: each pattern has one part for each level of the name, and a
// space stands for the underscore that go test writes in its place.
func (p journeyPick) runs(name string) bool {
	levels := strings.Split(name, "/")
	fits := func(pattern string) bool {
		for i, one := range strings.Split(strings.ReplaceAll(pattern, " ", "_"), "/") {
			if i >= len(levels) || !regexp.MustCompile(one).MatchString(levels[i]) {
				return false
			}
		}
		return true
	}
	return p.run != "" && fits(p.run) && (p.skip == "" || !fits(p.skip))
}

// journeyNames returns the tests of tests/ways, without those that measure it under load.
func journeyNames(t *testing.T) (names []string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(repoRoot(t), "tests", "ways", "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		text := readFile(t, file)
		if strings.HasPrefix(text, "//go:build load\n") {
			continue
		}
		for _, found := range journeyFunc.FindAllStringSubmatch(text, -1) {
			names = append(names, found[1])
		}
	}
	if len(names) < 100 {
		t.Fatalf("tests/ways has %d journeys by this count", len(names))
	}
	return names
}
