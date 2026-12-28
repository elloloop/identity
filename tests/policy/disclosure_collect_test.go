package policy

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Exit statuses of scripts/disclosure-collect.sh.
const (
	collectOK      = 0
	collectFailed  = 2
	collectOutside = 10
	collectTooBig  = 11
)

// fakeGH answers `gh api <path>` from fixtures, one file per API path, and
// logs every path it is asked for. A fixture may hold several JSON documents,
// one per page: `--jq` runs over each, as gh's --paginate does. A path with no
// fixture fails, as an API error would, and so does the first call to a path
// whose fixture has a ".fail-once" twin.
const fakeGH = `#!/usr/bin/env bash
set -euo pipefail
[ "$1" = api ] || { echo "fake gh: unexpected: $*" >&2; exit 64; }
shift
path= filter=
while [ $# -gt 0 ]; do
  case "$1" in
    --paginate) shift ;;
    --jq) filter="$2"; shift 2 ;;
    *) path="$1"; shift ;;
  esac
done
echo "$path" >> "$FAKE_GH_DIR/calls"
fixture="$FAKE_GH_DIR/fixtures/$(printf '%s' "$path" | sed -e 's#/#__#g' -e 's#?#@@#g')"
if [ -e "$fixture.fail-once" ]; then rm "$fixture.fail-once"; echo "fake gh: HTTP 502 for $path" >&2; exit 1; fi
[ -e "$fixture" ] || { echo "fake gh: HTTP 404 for $path" >&2; exit 1; }
jq -r "$filter" "$fixture"
`

var fixtureName = strings.NewReplacer("/", "__", "?", "@@")

type collectRun struct {
	out, stderr string
	code        int
	calls       []string
}

// runCollect runs disclosure-collect.sh for kind against event (written to
// the event file unless it is nil), with gh answering from fixtures (API
// path -> body), and returns its stdout, stderr, exit status and the API
// paths it read. There is no commit to fetch: see runCollectFrom.
func runCollect(t *testing.T, kind string, event *string, fixtures map[string]string) collectRun {
	t.Helper()
	return runCollectFrom(t, t.TempDir(), kind, event, fixtures)
}

// runCollectFrom is runCollect with the commits of a server (served.server).
func runCollectFrom(t *testing.T, server, kind string, event *string, fixtures map[string]string) collectRun {
	t.Helper()
	if _, err := exec.LookPath("jq"); err != nil {
		t.Fatal("jq is required: the collect script and the fake gh both use it")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{bin, filepath.Join(dir, "fixtures")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(bin, "gh"), fakeGH, 0o700)
	if event != nil {
		writeFile(t, filepath.Join(dir, "event.json"), *event, 0o600)
	}
	for path, body := range fixtures {
		writeFile(t, filepath.Join(dir, "fixtures", fixtureName.Replace(path)), body, 0o600)
	}

	//nolint:gosec // The command is the repository-owned collect script.
	cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts", "disclosure-collect.sh"), kind)
	cmd.Env = append(withoutEnv(os.Environ(),
		"PATH", "GH_REPO", "GITHUB_EVENT_PATH", "GITHUB_SERVER_URL", "RUNNER_TEMP", "FAKE_GH_DIR"),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"GH_REPO=acme/widgets",
		"GITHUB_EVENT_PATH="+filepath.Join(dir, "event.json"),
		"GITHUB_SERVER_URL=file://"+server,
		"RUNNER_TEMP="+dir,
		"FAKE_GH_DIR="+dir,
	)
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut

	run := collectRun{}
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		run.code = exitErr.ExitCode()
	default:
		t.Fatalf("run disclosure-collect.sh: %v", err)
	}
	run.out, run.stderr = out.String(), errOut.String()
	if calls, err := os.ReadFile(filepath.Join(dir, "calls")); err == nil {
		run.calls = strings.Fields(string(calls))
	}
	return run
}

// expect fails the test unless the run exited with code, showing what the
// script said on stderr.
func (r collectRun) expect(t *testing.T, code int) {
	t.Helper()
	if r.code != code {
		t.Fatalf("exit = %d, want %d; stderr:\n%s", r.code, code, r.stderr)
	}
}

func writeFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

// served is the repository acme/widgets as a server serves it: any commit by
// its id, whether a branch leads to it or not.
type served struct {
	t           *testing.T
	server, dir string
}

func serve(t *testing.T) served {
	t.Helper()
	s := served{t: t, server: t.TempDir()}
	s.dir = filepath.Join(s.server, "acme", "widgets")
	if err := os.MkdirAll(s.dir, 0o750); err != nil {
		t.Fatal(err)
	}
	s.git("", "init", "--quiet", "--bare")
	s.git("", "config", "uploadpack.allowAnySHA1InWant", "true")
	return s
}

// git runs git in the repository with stdin, and returns what it printed.
func (s served) git(stdin string, args ...string) string {
	s.t.Helper()
	cmd := exec.Command("git", args...) //nolint:gosec // G204: git, with arguments this file writes itself
	cmd.Dir = s.dir
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = append(withoutEnv(os.Environ(), "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"),
		"GIT_AUTHOR_NAME=Alice", "GIT_AUTHOR_EMAIL=alice@example.test",
		"GIT_COMMITTER_NAME=Alice", "GIT_COMMITTER_EMAIL=alice@example.test")
	out, err := cmd.CombinedOutput()
	if err != nil {
		s.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// removed, as the content of a file, takes the file away.
const removed = "\x00removed"

// commit makes a commit of the files (path -> content) changed since its first
// parent, and returns its id.
func (s served) commit(message string, files map[string]string, parents ...string) string {
	s.t.Helper()
	if len(parents) == 0 {
		s.git("", "read-tree", "--empty")
	} else {
		s.git("", "read-tree", parents[0])
	}
	var index strings.Builder
	blobs := map[string]string{}
	for path, content := range files {
		if content == removed {
			fmt.Fprintf(&index, "0 %040d\t%s\x00", 0, path)
			continue
		}
		if blobs[content] == "" {
			blobs[content] = s.git(content, "hash-object", "-w", "--stdin")
		}
		fmt.Fprintf(&index, "100644 %s\t%s\x00", blobs[content], path)
	}
	s.git(index.String(), "update-index", "-z", "--index-info")
	args := []string{"commit-tree", s.git("", "write-tree")}
	for _, parent := range parents {
		args = append(args, "-p", parent)
	}
	return s.git(message, args...)
}

// listed is a commit as the API lists it.
func listed(message, sha string, parents ...string) string {
	of := make([]string, len(parents))
	for i, parent := range parents {
		of[i] = `{"sha": "` + parent + `"}`
	}
	return `{"sha": "` + sha + `", "commit": {"message": "` + message + `"}, "parents": [` + strings.Join(of, ",") + `]}`
}

const permissionPath = "repos/acme/widgets/collaborators/alice/permission"

// fixtures returns the given API answers plus alice's permission.
func fixtures(permission string, more map[string]string) map[string]string {
	all := map[string]string{permissionPath: `{"permission": "` + permission + `"}`}
	maps.Copy(all, more)
	return all
}

const prEvent = `{"action": "synchronize", "pull_request": {"number": 7, "title": "Title line", "body": "Body line",
  "head": {"ref": "topic/branch"}, "commits": 3, "user": {"login": "alice"}}}`

// servedPR is a PR of three commits. The first adds a line the second removes,
// a line that itself starts with "++", and a binary file; the second deletes a
// file; the third merges the base branch in.
func servedPR(t *testing.T) (string, map[string]string) {
	t.Helper()
	s := serve(t)
	p0 := s.commit("before", map[string]string{"old.bin": "gone\x00\n", "kept.go": "kept\n"})
	c1 := s.commit("first message", map[string]string{
		"main.go":             "added in c1\n++doubled plus\ntail\n",
		"assets/big file.bin": "raw\x00content",
	}, p0)
	c2 := s.commit("second message", map[string]string{
		"main.go": "++doubled plus\n@@ replaced\ntail\n",
		"old.bin": removed,
	}, c1)
	m9 := s.commit("landed before", map[string]string{"landed.go": "landed already\n"}, p0)
	c3 := s.commit("Merge main", map[string]string{"landed.go": "landed already\n"}, c2, m9)
	return s.server, fixtures("admin", map[string]string{
		"repos/acme/widgets/pulls/7/commits": "[" + listed("first message", c1, p0) + "]\n[" +
			listed("second message", c2, c1) + "," + listed("Merge main", c3, c2, m9) + "]",
	})
}

func TestDisclosureCollectPullRequest(t *testing.T) {
	server, answers := servedPR(t)
	run := runCollectFrom(t, server, "pr", ptr(prEvent), answers)
	run.expect(t, collectOK)
	want := strings.Join([]string{
		"Title line", "Body line", "topic/branch",
		"first message", "second message", "Merge main",
		// Commit c1: the files it changed, then its added lines (one of them
		// starts with "++") and the whole binary file, NULs dropped.
		"assets/big file.bin", "main.go",
		"rawcontent",
		"added in c1", "++doubled plus", "tail",
		// Commit c2: "added in c1" is gone from the net diff, but was read
		// from c1 above. A removed file is only named, and lines that were
		// removed or stayed are not added lines.
		"main.go", "old.bin",
		"@@ replaced",
		// Commit c3, a merge: its message only.
	}, "\n") + "\n"
	if run.out != want {
		t.Fatalf("collected:\n%s\nwant:\n%s", run.out, want)
	}
}

// A commit is read whole however many files it changes, and however long they
// are: the commits API lists 3000 at most, and no lines of a large one.
func TestDisclosureCollectReadsACommitOfAnySize(t *testing.T) {
	const many = 3100
	files := make(map[string]string, many+1)
	for i := range many {
		files[fmt.Sprintf("f%04d", i)] = "a line of each\n"
	}
	files["long.txt"] = strings.Repeat("a line of a long file\n", 30_000) + "the last line of it\n"
	s := serve(t)
	p0 := s.commit("before", nil)
	c1 := s.commit("a large change", files, p0)
	event := strings.Replace(prEvent, `"commits": 3`, `"commits": 1`, 1)
	run := runCollectFrom(t, s.server, "pr", &event, fixtures("admin", map[string]string{
		"repos/acme/widgets/pulls/7/commits": "[" + listed("a large change", c1, p0) + "]",
	}))
	run.expect(t, collectOK)
	for text, want := range map[string]int{
		"\nf3099\n": 1, "\na line of each": many, "\na line of a long file": 30_000, "\nthe last line of it\n": 1,
	} {
		if got := strings.Count(run.out, text); got != want {
			t.Errorf("read %q %d times, want %d", text, got, want)
		}
	}
}

// Every run reports the Disclosure check on the head anew, so an edit of
// only the title or description reads every commit too: a run that read
// less would replace a failing result with a passing one.
func TestDisclosureCollectEveryEditReadsEveryCommit(t *testing.T) {
	server, answers := servedPR(t)
	full := runCollectFrom(t, server, "pr", ptr(prEvent), answers)
	full.expect(t, collectOK)
	for name, changes := range map[string]string{
		"title only": `{"title": {"from": "old"}}`,
		"body only":  `{"body": {"from": "old"}}`,
		"both":       `{"title": {"from": "old"}, "body": {"from": "old"}}`,
		"base":       `{"base": {"ref": {"from": "old"}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			event := strings.Replace(prEvent, `"action": "synchronize"`, `"action": "edited", "changes": `+changes, 1)
			run := runCollectFrom(t, server, "pr", &event, answers)
			run.expect(t, collectOK)
			if run.out != full.out || !slices.Equal(run.calls, full.calls) {
				t.Fatalf("an edit read less than a push:\ncollected:\n%s\ncalls %q, want %q", run.out, run.calls, full.calls)
			}
		})
	}
}

// The merge queue squashes, so a merge group holds one squash commit per
// queued PR: its message and its files are what lands on main.
func TestDisclosureCollectMergeGroup(t *testing.T) {
	event := `{"merge_group": {"base_sha": "b0", "head_sha": "h1", "head_ref": "gh-readonly-queue/main/pr-7-h1"}}`
	s := serve(t)
	b0 := s.commit("before", map[string]string{"x.go": "old\n"})
	m1 := s.commit("queued message (#7)", map[string]string{"x.go": "new line\n"}, b0)
	m2 := s.commit("second queued (#8)", nil, m1)
	run := runCollectFrom(t, s.server, "merge-group", &event, map[string]string{
		"repos/acme/widgets/compare/b0...h1": `{"total_commits": 2, "commits": [` + listed("queued message (#7)", m1, b0) + `]}
{"total_commits": 2, "commits": [` + listed("second queued (#8)", m2, m1) + `]}`,
	})
	run.expect(t, collectOK)
	if want := "queued message (#7)\nsecond queued (#8)\nx.go\nnew line\n"; run.out != want {
		t.Fatalf("collected %q, want %q", run.out, want)
	}
}

func TestDisclosureCollectTextEvents(t *testing.T) {
	for name, tc := range map[string]struct{ kind, event, want string }{
		"issue":   {"issue", `{"issue": {"title": "T", "body": "B", "user": {"login": "alice"}}}`, "T\nB\n"},
		"comment": {"comment", `{"comment": {"body": "C", "user": {"login": "alice"}}}`, "C\n"},
		// An issue opened with no description is its title alone.
		"issue without body": {"issue", `{"issue": {"title": "T", "body": null, "user": {"login": "alice"}}}`, "T\n\n"},
	} {
		t.Run(name, func(t *testing.T) {
			run := runCollect(t, tc.kind, ptr(tc.event), fixtures("write", nil))
			run.expect(t, collectOK)
			if run.out != tc.want {
				t.Fatalf("collected %q, want %q", run.out, tc.want)
			}
		})
	}
}

// authorEvents holds, per kind, an event whose item alice wrote (with the
// given author_association) and bob sent.
var authorEvents = map[string]string{
	"pr": `{"pull_request": {"number": 7, "title": "T", "head": {"ref": "b"}, "commits": 0,
		"user": {"login": "alice"}, "author_association": %q}, "sender": {"login": "bob"}}`,
	"issue":   `{"issue": {"title": "T", "body": "B", "user": {"login": "alice"}, "author_association": %q}, "sender": {"login": "bob"}}`,
	"comment": `{"comment": {"body": "C", "user": {"login": "alice"}, "author_association": %q}, "sender": {"login": "bob"}}`,
}

const senderPermissionPath = "repos/acme/widgets/collaborators/bob/permission"

// Whether a text is checked turns on its author's write access to the
// repository, read from the permission API: an event's author_association
// shows org membership only when it is public, so a maintainer whose
// membership is private arrives as CONTRIBUTOR, and a MEMBER may hold only
// read. The event's sender never counts, so another human's push, retitle
// or reopen neither exposes an outsider's text to the match nor exempts a
// writer's.
func TestDisclosureCollectChecksWhatWritersWrote(t *testing.T) {
	for kind, event := range authorEvents {
		for name, tc := range map[string]struct {
			association, author, sender string
			want                        int
		}{
			"private member, admin":         {"CONTRIBUTOR", "admin", "none", collectOK},
			"maintainer":                    {"NONE", "maintain", "none", collectOK},
			"writer, outsider sends":        {"CONTRIBUTOR", "write", "none", collectOK},
			"member with read only":         {"MEMBER", "read", "none", collectOutside},
			"collaborator with triage":      {"COLLABORATOR", "triage", "none", collectOutside},
			"outsider":                      {"NONE", "none", "none", collectOutside},
			"outsider, writer sends":        {"NONE", "none", "admin", collectOutside},
			"first-timer, maintainer sends": {"FIRST_TIME_CONTRIBUTOR", "read", "maintain", collectOutside},
		} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				t.Parallel()
				run := runCollect(t, kind, ptr(fmt.Sprintf(event, tc.association)), map[string]string{
					permissionPath:                       `{"permission": "` + tc.author + `"}`,
					senderPermissionPath:                 `{"permission": "` + tc.sender + `"}`,
					"repos/acme/widgets/pulls/7/commits": `[]`,
				})
				run.expect(t, tc.want)
				if tc.want == collectOutside && run.out != "" {
					t.Fatalf("collected %q from an item whose author has no write access", run.out)
				}
				if slices.Contains(run.calls, senderPermissionPath) {
					t.Fatalf("looked up the sender's permission: %q", run.calls)
				}
			})
		}
	}
}

// An app's bot account is checked like a writer, with no lookup: the
// permission API reports none for it, yet only an installed app can post
// as one.
func TestDisclosureCollectChecksBotAccounts(t *testing.T) {
	event := `{"issue": {"title": "T", "body": "B", "user": {"login": "acme-app[bot]", "type": "Bot"}}}`
	run := runCollect(t, "issue", &event, nil)
	run.expect(t, collectOK)
	if run.out != "T\nB\n" || len(run.calls) != 0 {
		t.Fatalf("collected %q with calls %q", run.out, run.calls)
	}
}

// A permission the API does not answer plainly fails the check: nothing is
// printed, so nothing is matched, and nothing else is read.
func TestDisclosureCollectFailsWhenAPermissionIsUnknown(t *testing.T) {
	for name, answer := range map[string]*string{
		"lookup fails (404, 5xx, rate limit)": nil,
		"empty object":                        ptr(`{}`),
		"empty permission":                    ptr(`{"permission": ""}`),
		"unknown permission":                  ptr(`{"permission": "superuser"}`),
	} {
		for kind, event := range authorEvents {
			t.Run(name+"/"+kind, func(t *testing.T) {
				t.Parallel()
				fx := map[string]string{"repos/acme/widgets/pulls/7/commits": `[]`}
				if answer != nil {
					fx[permissionPath] = *answer
				}
				run := runCollect(t, kind, ptr(fmt.Sprintf(event, "NONE")), fx)
				run.expect(t, collectFailed)
				if run.out != "" {
					t.Fatalf("printed %q for an author whose access is unknown", run.out)
				}
				for _, call := range run.calls {
					if call != permissionPath {
						t.Fatalf("read %s after the lookup failed", call)
					}
				}
			})
		}
	}
	// One failed lookup is retried before the check fails.
	t.Run("lookup fails once", func(t *testing.T) {
		run := runCollect(t, "issue", ptr(fmt.Sprintf(authorEvents["issue"], "NONE")),
			fixtures("admin", map[string]string{permissionPath + ".fail-once": ""}))
		run.expect(t, collectOK)
		if !slices.Equal(run.calls, []string{permissionPath, permissionPath}) {
			t.Fatalf("calls = %q, want the lookup and one retry", run.calls)
		}
	})
}

// Past what the API lists, part of the PR would go unread: fail rather
// than pass it.
func TestDisclosureCollectRefusesWhatTheAPICannotList(t *testing.T) {
	// n merge commits: a full list of n commits with no files to read.
	mergeCommits := func(n int) string {
		listed := make([]string, n)
		for i := range listed {
			listed[i] = fmt.Sprintf(`{"sha": "c%d", "commit": {"message": "m"}, "parents": [{"sha": "a"}, {"sha": "b"}]}`, i)
		}
		return "[" + strings.Join(listed, ",") + "]"
	}
	for name, tc := range map[string]struct{ commits, listed, want int }{
		"no commits":         {0, 0, collectOK},
		"at the cap":         {250, 250, collectOK},
		"one over the cap":   {251, 251, collectTooBig},
		"far past the cap":   {1000, 250, collectTooBig},
		"a list cut short":   {3, 2, collectTooBig},
		"a list one too few": {250, 249, collectTooBig},
	} {
		t.Run("PR commits/"+name, func(t *testing.T) {
			event := strings.Replace(prEvent, `"commits": 3`, `"commits": `+strconv.Itoa(tc.commits), 1)
			run := runCollect(t, "pr", &event, fixtures("admin", map[string]string{
				"repos/acme/widgets/pulls/7/commits": mergeCommits(tc.listed),
			}))
			run.expect(t, tc.want)
			// Past the cap, nothing is read beyond the author's permission.
			if tc.commits > 250 && !slices.Equal(run.calls, []string{permissionPath}) {
				t.Fatalf("read %q past the cap", run.calls)
			}
		})
	}
	t.Run("merge group commits", func(t *testing.T) {
		event := `{"merge_group": {"base_sha": "b0", "head_sha": "h1"}}`
		run := runCollect(t, "merge-group", &event, map[string]string{
			"repos/acme/widgets/compare/b0...h1": `{"total_commits": 300, "commits": [{"sha": "m1", "commit": {"message": "m"}, "parents": [{"sha": "b0"}]}]}`,
		})
		run.expect(t, collectTooBig)
	})
}

// A read that fails fails the check: it never passes for clean or for an
// outside author.
func TestDisclosureCollectFailsClosedOnAFailedRead(t *testing.T) {
	oneCommit := strings.Replace(prEvent, `"commits": 3`, `"commits": 1`, 1)
	s := serve(t)
	for name, tc := range map[string]struct {
		kind    string
		event   *string
		answers map[string]string
	}{
		"no event file (issue)":   {"issue", nil, nil},
		"no event file (comment)": {"comment", nil, nil},
		"no event file (pr)":      {"pr", nil, nil},
		"event not JSON":          {"issue", ptr("{"), nil},
		"no author":               {"issue", ptr(`{"issue": {"title": "T"}}`), nil},
		"commit list fails":       {"pr", ptr(prEvent), fixtures("admin", nil)},
		"a commit the server does not have": {"pr", ptr(oneCommit), fixtures("admin", map[string]string{
			"repos/acme/widgets/pulls/7/commits": "[" + listed("m", strings.Repeat("c1", 20), "p") + "]",
		})},
		"compare fails": {"merge-group", ptr(`{"merge_group": {"base_sha": "b0", "head_sha": "h1"}}`), nil},
		"unknown kind":  {"wiki", ptr(`{}`), nil},
		// No workflow sends review events any more: the kind is refused
		// even from a writer.
		"a review kind": {"review", ptr(`{"review": {"body": "R", "user": {"login": "alice"}}}`), fixtures("admin", nil)},
	} {
		t.Run(name, func(t *testing.T) {
			runCollectFrom(t, s.server, tc.kind, tc.event, tc.answers).expect(t, collectFailed)
		})
	}
}

// Without its event or repository the script fails with the documented
// status rather than the shell's own.
func TestDisclosureCollectNeedsItsEnvironment(t *testing.T) {
	for _, unset := range []string{"GITHUB_EVENT_PATH", "GH_REPO"} {
		t.Run(unset, func(t *testing.T) {
			//nolint:gosec // The command is the repository-owned collect script.
			cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts", "disclosure-collect.sh"), "issue")
			cmd.Env = append(withoutEnv(os.Environ(), "GITHUB_EVENT_PATH", "GH_REPO"),
				"GITHUB_EVENT_PATH=/nonexistent/event.json", "GH_REPO=acme/widgets")
			cmd.Env = withoutEnv(cmd.Env, unset)
			var exitErr *exec.ExitError
			if err := cmd.Run(); !errors.As(err, &exitErr) || exitErr.ExitCode() != collectFailed {
				t.Fatalf("with %s unset: %v, want exit %d", unset, err, collectFailed)
			}
		})
	}
}
