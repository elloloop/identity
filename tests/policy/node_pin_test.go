package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

var (
	exactVersion   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	nodeVersionSet = regexp.MustCompile(`node-version: [^$]`)
	bufSetUp       = regexp.MustCompile(`uses: bufbuild/buf-setup-action@.*\n\s+with:\n\s+version: '([^']*)'`)
	bufSetUpUsed   = regexp.MustCompile(`uses: bufbuild/buf-setup-action@`)
)

// Node and pnpm are toolchains, so each is pinned to a patch release (AGENTS.md
// §10), once per workflow. ci.yml builds the documentation site to test it and
// docs.yml to publish it, so the two agree.
func TestWorkflowNodeAndPnpmArePinnedExactly(t *testing.T) {
	root := repoRoot(t)
	ci := readFile(t, filepath.Join(root, ".github", "workflows", "ci.yml"))
	docs := readFile(t, filepath.Join(root, ".github", "workflows", "docs.yml"))

	for _, tool := range []string{"NODE_VERSION", "PNPM_VERSION"} {
		inCI, inDocs := workflowEnvPin(t, ci, tool), workflowEnvPin(t, docs, tool)
		if !exactVersion.MatchString(inCI) {
			t.Errorf("ci.yml must pin %s to an exact x.y.z, not %q", tool, inCI)
		}
		if inCI != inDocs {
			t.Errorf("%s: ci.yml %s, docs.yml %s; want one version", tool, inCI, inDocs)
		}
	}
	for name, wf := range map[string]string{"ci.yml": ci, "docs.yml": docs} {
		if nodeVersionSet.MatchString(wf) {
			t.Errorf("%s sets node-version other than from NODE_VERSION", name)
		}
	}
}

// What buf generates and what it refuses depend on its release, so every
// workflow sets up the same one.
func TestWorkflowsSetUpOneBuf(t *testing.T) {
	folder := filepath.Join(repoRoot(t), ".github", "workflows")
	files, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	usedBy := map[string]string{}
	for _, file := range files {
		wf := readFile(t, filepath.Join(folder, file.Name()))
		pins := bufSetUp.FindAllStringSubmatch(wf, -1)
		if len(pins) != len(bufSetUpUsed.FindAllString(wf, -1)) {
			t.Errorf("%s sets up buf without a version", file.Name())
		}
		for _, pin := range pins {
			if !exactVersion.MatchString(pin[1]) {
				t.Errorf("%s must pin buf to an exact x.y.z, not %q", file.Name(), pin[1])
			}
			usedBy[pin[1]] = file.Name()
		}
	}
	if len(usedBy) != 1 {
		t.Errorf("the workflows set up buf in these versions, want one: %v", usedBy)
	}
}
