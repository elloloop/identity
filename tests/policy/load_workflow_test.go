package policy

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	loadUses   = regexp.MustCompile(`(?m)^\s*(?:- )?uses:\s*(\S+)`)
	loadPinned = regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40}$`)
)

// The load says little on a machine that others share, so nobody's change waits for it: somebody starts it by hand. It
// may read the repository and nothing else, and runs only actions that cannot change under it.
func TestLoadWorkflowIsByHand(t *testing.T) {
	wf := disclosureWorkflow(t, "ways-load.yml")

	if got, want := workflowTriggers(wf), map[string]string{"workflow_dispatch": ""}; !maps.Equal(got, want) {
		t.Errorf("ways-load.yml triggers = %v, want exactly %v", got, want)
	}
	if !strings.Contains(wf, "\npermissions:\n  contents: read\n\n") || strings.Count(wf, "permissions:") != 1 {
		t.Error("ways-load.yml must hold contents: read, once for the whole workflow, and nothing more")
	}
	if strings.Contains(wf, "secrets.") {
		t.Error("ways-load.yml must read no secret")
	}

	actions := loadUses.FindAllStringSubmatch(wf, -1)
	if len(actions) == 0 {
		t.Fatal("ways-load.yml uses no action, not even the one that checks the repository out")
	}
	for _, action := range actions {
		if !loadPinned.MatchString(action[1]) {
			t.Errorf("ways-load.yml: %s is not pinned to a commit", action[1])
		}
	}
	if got, want := workflowEnvPin(t, wf, "GO_VERSION"), workflowEnvPin(t, disclosureWorkflow(t, "ci.yml"), "GO_VERSION"); got != want {
		t.Errorf("ways-load.yml GO_VERSION = %q, CI GO_VERSION = %q", got, want)
	}

	runs := runBlocks(wf)
	if !slices.ContainsFunc(runs, func(run string) bool {
		return strings.Contains(run, "go test -tags=load ") && strings.Contains(run, " ./tests/ways/...")
	}) {
		t.Error("ways-load.yml must run the journeys under load")
	}
	if !slices.ContainsFunc(runs, func(run string) bool { return strings.Contains(run, `>> "$GITHUB_STEP_SUMMARY"`) }) {
		t.Error("ways-load.yml must write the times into the summary")
	}
	for _, run := range runs {
		if strings.Contains(run, "${{") {
			t.Errorf("ways-load.yml: a script holds an expression:\n%s", run)
		}
	}
}
