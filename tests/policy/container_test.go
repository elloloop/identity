package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestContainerBuildUsesCIGoPatchVersion(t *testing.T) {
	root := repoRoot(t)
	dockerfile := readFile(t, filepath.Join(root, "Dockerfile"))
	ciGoVersion := workflowEnvPin(t, readFile(t, filepath.Join(root, ".github", "workflows", "ci.yml")), "GO_VERSION")
	releaseGoVersion := workflowEnvPin(t, readFile(t, filepath.Join(root, ".github", "workflows", "release.yml")), "GO_VERSION")

	if releaseGoVersion != ciGoVersion {
		t.Fatalf("release GO_VERSION = %q, CI GO_VERSION = %q", releaseGoVersion, ciGoVersion)
	}

	builder := regexp.MustCompile(`(?m)^FROM --platform=\$BUILDPLATFORM golang:([0-9]+\.[0-9]+\.[0-9]+)-alpine[0-9]+\.[0-9]+ AS builder$`).
		FindStringSubmatch(dockerfile)
	if len(builder) != 2 {
		t.Fatalf("Dockerfile builder base must pin golang:<major>.<minor>.<patch>-alpine<major>.<minor>")
	}
	if builder[1] != ciGoVersion {
		t.Fatalf("Dockerfile builder Go version = %q, CI GO_VERSION = %q", builder[1], ciGoVersion)
	}
	if strings.Contains(dockerfile, "GOTOOLCHAIN=auto") {
		t.Fatal("Dockerfile must not auto-download a different Go toolchain")
	}
}

func TestContainerRuntimeHasNoDistributionPackageLayer(t *testing.T) {
	dockerfile := readFile(t, filepath.Join(repoRoot(t), "Dockerfile"))

	if !regexp.MustCompile(`(?m)^FROM scratch AS server$`).MatchString(dockerfile) {
		t.Fatal("runtime stage must be scratch")
	}
	if !strings.Contains(dockerfile, "COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt") {
		t.Fatal("scratch runtime must include CA roots")
	}
	if !regexp.MustCompile(`(?m)^USER 65532:65532$`).MatchString(dockerfile) {
		t.Fatal("runtime image must run as the nonroot uid/gid")
	}
}

// containerStages returns the stages of a Dockerfile in their order: each one's FROM line, and what it does, a line that
// goes on counted as one.
func containerStages(dockerfile string) (from []string, does map[string][]string) {
	does = map[string][]string{}
	for _, line := range strings.Split(strings.ReplaceAll(dockerfile, "\\\n", " "), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "FROM "):
			from = append(from, line)
		case len(from) > 0:
			does[from[len(from)-1]] = append(does[from[len(from)-1]], line)
		}
	}
	return from, does
}

// The gate stands in front of other people's tools, so its image holds one program and nothing to run beside it. The
// server's stays what a build makes that names no target.
func TestGateImageHasOnlyTheGate(t *testing.T) {
	from, does := containerStages(readFile(t, filepath.Join(repoRoot(t), "Dockerfile")))

	const gate, server = "FROM scratch AS gate", "FROM scratch AS server"
	if got, want := does[gate], []string{
		"COPY --from=gate-builder /bin/identity-gate /bin/identity-gate",
		"COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt",
		"USER 65532:65532",
		`ENTRYPOINT ["/bin/identity-gate"]`,
	}; !slices.Equal(got, want) {
		t.Errorf("the gate's image = %q, want exactly %q", got, want)
	}
	if !slices.Contains(does[server], "USER 65532:65532") {
		t.Error("the gate and the server must run as the same number")
	}
	if last := from[len(from)-1]; last != server {
		t.Errorf("the last stage = %q, want %q", last, server)
	}
	for _, line := range does[server] {
		if strings.Contains(line, "gate") {
			t.Errorf("the server's image holds something of the gate: %q", line)
		}
	}
}

// Every image the Dockerfile makes is built with every change, and a release publishes, signs and scans it. One that is
// only built is one that nobody can pull, and one that is only published goes out without having been started once.
func TestEveryImageIsBuiltAndPublished(t *testing.T) {
	from, _ := containerStages(readFile(t, filepath.Join(repoRoot(t), "Dockerfile")))
	var images []string
	for _, stage := range from {
		if image, made := strings.CutPrefix(stage, "FROM scratch AS "); made {
			images = append(images, image)
		}
	}
	if len(images) == 0 {
		t.Fatal("the Dockerfile makes no image from scratch")
	}

	check := workflowJobs(t, disclosureWorkflow(t, "ci.yml"))["docker"]
	release := workflowJobs(t, disclosureWorkflow(t, "release.yml"))
	built := regexp.MustCompile(`(?m)^        target: \[([^\]]+)\]$`).FindStringSubmatch(release["build-arch"])
	if len(built) != 2 {
		t.Fatal("release.yml build-arch names no images")
	}
	for _, image := range images {
		if !strings.Contains(check, "          target: "+image+"\n") {
			t.Errorf("ci.yml docker does not build the image %s", image)
		}
		if !slices.Contains(strings.Split(built[1], ", "), image) {
			t.Errorf("release.yml build-arch leaves out the image %s", image)
		}
		for _, job := range []string{"build-and-push", "scan-image"} {
			if !strings.Contains(release[job], "          - target: "+image+"\n") {
				t.Errorf("release.yml %s leaves out the image %s", job, image)
			}
		}
		if !strings.Contains(release["build-and-push"], "      "+image+": ${{ steps.merge.outputs."+image+" }}\n") {
			t.Errorf("release.yml build-and-push does not say the digest of %s, which the scan and the notes read", image)
		}
	}
}

// workflowEnvPin returns the value a workflow's env pins name to.
func workflowEnvPin(t *testing.T, workflow, name string) string {
	t.Helper()

	matches := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(name) + `:\s*'([^']+)'$`).FindStringSubmatch(workflow)
	if len(matches) != 2 {
		t.Fatalf("workflow %s not found", name)
	}
	return matches[1]
}

func repoRoot(t *testing.T) string {
	t.Helper()

	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("repository root not found")
		}
		dir = parent
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()

	//nolint:gosec // Tests read fixed repository files under the discovered go.mod root.
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
