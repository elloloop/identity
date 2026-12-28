//go:build smoke

// Package smoke — executable getting-started examples guard.
//
// This file makes the docs-site getting-started examples self-verifying so they
// cannot silently rot. The authoritative source for env vars and their loader
// types is internal/config/config.go; the examples live in two Astro pages:
//
//	docs-site/src/pages/docs/quickstart.astro
//	docs-site/src/pages/docs/installation/docker.astro
//
// It does two things:
//
//  1. TestDocsExamplesEnvVarsAreReal — extracts every <Code> block from those
//     two pages, pulls out each `-e GATEWAY_...=value` (docker run) and
//     `GATEWAY_...: value` (docker-compose) pair, and asserts:
//     - every GATEWAY_* token used in an example is a real config key
//     declared in config.go (no typos, no removed vars), and
//     - each documented value is shape-valid for that key's loader type:
//     envInt → integer, envBool → boolean (true/false/1/0/yes/no),
//     envFloat → float, envStr → any non-empty string.
//     The shape rules are derived FROM config.go's loader (not hardcoded), so
//     they track the implementation automatically.
//
//  2. TestDocsQuickstartMinimalBoots — starts the real cmd/identity binary with
//     the settings of the quick start page's docker-compose.yml, on a database
//     of the test and random ports, asserts /readyz serves 200, then SIGTERMs
//     it. This proves the page's example starts and serves.
//
//  3. TestDocsQuickstartWalkthroughExecutes — makes the calls the page shows,
//     in its order, as a reader who copies them would.
//
// Why this lives in tests/smoke (package smoke, `smoke` build tag): the boot
// leg needs the compiled-binary harness already implemented here (repoRoot,
// freePort, captureBuf, waitReady, cfgEnv, cfgStart, cfgBuildBinary). Adding it
// here reuses that harness instead of duplicating it. The default-run docs
// drift guard (tests/docs/drift_test.go) already enforces token existence
// across ALL prose; this file adds value-shape validation and a real boot of
// the example config.
package smoke

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// gettingStartedDocs are the two pages whose getting-started examples this
// guard keeps honest. Paths are relative to the repo root.
var gettingStartedDocs = []string{
	filepath.Join("docs-site", "src", "pages", "docs", "quickstart.astro"),
	filepath.Join("docs-site", "src", "pages", "docs", "installation", "docker.astro"),
}

// docCodeRe matches an Astro <Code code={`...`} ... /> element, capturing the
// template-literal body (group 1) and the trailing attributes up to /> (group
// 2). The body is delimited by backticks; \x60 is a backtick.
var docCodeRe = regexp.MustCompile("(?s)<Code\\s+code=\\{\x60(.*?)\x60\\}\\s*([^>]*?)/>")

var docTitleRe = regexp.MustCompile(`title="([^"]*)"`)

// dockerEnvRe matches a `docker run` env flag, e.g. `-e GATEWAY_CONNECT_PORT=9002`.
var dockerEnvRe = regexp.MustCompile(`-e\s+(GATEWAY_[A-Z0-9_]+)=(\S+)`)

// composeEnvRe matches a docker-compose environment entry, e.g.
// `GATEWAY_POSTGRES_AUTO_MIGRATE: "true"`.
var composeEnvRe = regexp.MustCompile(`(?m)^\s*(GATEWAY_[A-Z0-9_]+):\s*(.+?)\s*$`)

var (
	qsCurlSplitRe  = regexp.MustCompile(`(?m)\bcurl\b`)
	qsRPCProcRe    = regexp.MustCompile(`(/identity\.v1\.IdentityService/[A-Za-z0-9_]+)`)
	qsDataSingleRe = regexp.MustCompile(`(?s)-d\s+'([^']*)'`)
	qsHeaderRe     = regexp.MustCompile(`-H\s+(?:'([^']*)'|"([^"]*)")`)
	// qsSpliceRe is a variable put into a quoted body: the quote ends, the variable stands, the quote goes on.
	qsSpliceRe = regexp.MustCompile(`'"(\$[A-Z_]+)"'`)
	qsVarRe    = regexp.MustCompile(`\$([A-Z_]+)`)
	// qsIntoRe is the variable that keeps what a command answers, and qsPickRe what of the answer it keeps.
	qsIntoRe = regexp.MustCompile(`([A-Z_]+)=\$\($`)
	qsPickRe = regexp.MustCompile(`jq -r \.([A-Za-z.]+)`)
)

// gatewayTokenInExampleRe finds any GATEWAY_ token used in an example body.
var gatewayTokenInExampleRe = regexp.MustCompile(`GATEWAY_[A-Z0-9_]+`)

// cfgKindRe extracts the loader type for each env key from config.go, e.g.
// `envBool("GATEWAY_AUTH_ALLOW_LOCAL"` → kind "Bool" for that key.
var cfgKindRe = regexp.MustCompile(`env(Int|Bool|Float|Str)\("(GATEWAY_[A-Z0-9_]+)"`)

// cfgKeyRe extracts every GATEWAY_ token literal from config.go (the broad
// existence registry, which also covers keys read by non-env* helpers such as
// GATEWAY_REVOCATION_MODE).
var cfgKeyRe = regexp.MustCompile(`GATEWAY_[A-Z0-9_]+`)

// docExample is one extracted <Code> block.
type docExample struct {
	file     string            // repo-relative source path
	title    string            // title="" attribute, "" if none
	body     string            // code between the backticks
	envPairs map[string]string // GATEWAY_* → documented value, cleaned
}

// readConfigRegistry reads config.go and returns (knownKeys, kinds) where
// knownKeys is every GATEWAY_ token declared and kinds maps a key to its loader
// type ("Int"|"Bool"|"Float"|"Str") for keys loaded via an env* helper.
func readConfigRegistry(t *testing.T, root string) (known map[string]bool, kinds map[string]string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "internal", "config", "config.go"))
	if err != nil {
		t.Fatalf("reading config.go: %v", err)
	}
	src := string(b)

	known = map[string]bool{}
	for _, k := range cfgKeyRe.FindAllString(src, -1) {
		known[k] = true
	}
	if len(known) == 0 {
		t.Fatal("found zero GATEWAY_ keys in config.go; registry extraction is broken")
	}

	kinds = map[string]string{}
	for _, m := range cfgKindRe.FindAllStringSubmatch(src, -1) {
		kinds[m[2]] = m[1]
	}
	if len(kinds) == 0 {
		t.Fatal("found zero typed env* loaders in config.go; shape registry extraction is broken")
	}
	return known, kinds
}

// cleanDocValue normalises an extracted value: trims a trailing line
// continuation, surrounding whitespace, and one layer of matching quotes.
func cleanDocValue(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimSuffix(v, "\\")
	v = strings.TrimSpace(v)
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
	}
	return v
}

// extractEnvPairs pulls GATEWAY_* key/value pairs from a code block, handling
// both `docker run -e KEY=VALUE` and docker-compose `KEY: VALUE` forms.
func extractEnvPairs(body string) map[string]string {
	pairs := map[string]string{}
	for _, m := range dockerEnvRe.FindAllStringSubmatch(body, -1) {
		pairs[m[1]] = cleanDocValue(m[2])
	}
	for _, m := range composeEnvRe.FindAllStringSubmatch(body, -1) {
		pairs[m[1]] = cleanDocValue(m[2])
	}
	return pairs
}

// collectGettingStartedExamples reads the two getting-started pages and returns
// every <Code> block found, with its env pairs pre-extracted.
func collectGettingStartedExamples(t *testing.T, root string) []docExample {
	t.Helper()
	var out []docExample
	for _, rel := range gettingStartedDocs {
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("reading getting-started doc %q: %v", rel, err)
		}
		text := string(b)
		matches := docCodeRe.FindAllStringSubmatch(text, -1)
		if len(matches) == 0 {
			t.Fatalf("no <Code> blocks extracted from %q; the extractor is misconfigured", rel)
		}
		for _, m := range matches {
			body, attrs := m[1], m[2]
			ex := docExample{file: rel, body: body, envPairs: extractEnvPairs(body)}
			if tm := docTitleRe.FindStringSubmatch(attrs); tm != nil {
				ex.title = tm[1]
			}
			out = append(out, ex)
		}
	}
	if len(out) == 0 {
		t.Fatal("collected zero example blocks; extraction is misconfigured")
	}
	return out
}

// shapeValid reports whether val is shape-valid for the given loader kind.
func shapeValid(kind, val string) (bool, string) {
	switch kind {
	case "Int":
		if _, err := strconv.Atoi(val); err != nil {
			return false, "expected an integer"
		}
	case "Float":
		if _, err := strconv.ParseFloat(val, 64); err != nil {
			return false, "expected a float"
		}
	case "Bool":
		switch strings.ToLower(val) {
		case "true", "1", "yes", "false", "0", "no":
		default:
			return false, "expected a boolean (true/false/1/0/yes/no)"
		}
	case "Str":
		if val == "" {
			return false, "expected a non-empty string"
		}
	}
	return true, ""
}

// TestDocsExamplesEnvVarsAreReal asserts every GATEWAY_* used in a
// getting-started example exists in config.go and that every documented value
// is shape-valid for that key's loader type. All violations are reported at
// once so a single run surfaces the full delta.
func TestDocsExamplesEnvVarsAreReal(t *testing.T) {
	root := repoRoot(t)
	known, kinds := readConfigRegistry(t, root)
	examples := collectGettingStartedExamples(t, root)

	var violations []string
	totalTokens, totalPairs := 0, 0

	for _, ex := range examples {
		where := ex.file
		if ex.title != "" {
			where += " [" + ex.title + "]"
		}

		// Existence: every GATEWAY_ token mentioned in the example body must be
		// a real config key.
		seen := map[string]bool{}
		for _, tok := range gatewayTokenInExampleRe.FindAllString(ex.body, -1) {
			if seen[tok] {
				continue
			}
			seen[tok] = true
			totalTokens++
			if !known[tok] {
				violations = append(violations,
					where+": references "+tok+" which is not a GATEWAY_ key in internal/config/config.go")
			}
		}

		// Shape: each documented value must parse for its loader type. Keys
		// without a typed env* loader (none expected in these examples) are
		// skipped rather than guessed.
		for key, val := range ex.envPairs {
			totalPairs++
			kind, ok := kinds[key]
			if !ok {
				continue
			}
			if valid, reason := shapeValid(kind, val); !valid {
				violations = append(violations,
					where+": "+key+"="+strconv.Quote(val)+" is not shape-valid ("+reason+" for env"+kind+")")
			}
		}
	}

	if totalTokens == 0 {
		t.Fatal("found zero GATEWAY_ tokens across all examples; extraction is broken")
	}
	if totalPairs == 0 {
		t.Fatal("found zero GATEWAY_ key=value pairs across all examples; pair extraction is broken")
	}

	if len(violations) > 0 {
		sort.Strings(violations)
		t.Errorf("docs example drift: %d issue(s) in getting-started examples:\n  - %s",
			len(violations), strings.Join(violations, "\n  - "))
	}
}

// quickstartComposeTitle is the title of the quick start page's example of a server.
const quickstartComposeTitle = "docker-compose.yml"

// quickstartSettings are the settings the page's docker-compose.yml gives the server, without the address of its
// database: a test has its own, which cfgEnv names.
func quickstartSettings(t *testing.T, root string) map[string]string {
	t.Helper()
	for _, ex := range collectGettingStartedExamples(t, root) {
		if ex.title != quickstartComposeTitle || filepath.Base(ex.file) != "quickstart.astro" {
			continue
		}
		if ex.envPairs["GATEWAY_POSTGRES_DSN"] == "" {
			t.Fatalf("the %s of the quick start names no GATEWAY_POSTGRES_DSN", quickstartComposeTitle)
		}
		delete(ex.envPairs, "GATEWAY_POSTGRES_DSN")
		return ex.envPairs
	}
	t.Fatalf("the quick start has no example titled %q", quickstartComposeTitle)
	return nil
}

// quickstartStart does what the page says to start the server: bring the database to this release, start it, and wait
// until it says it is ready. It returns the server's address and a function that stops it and checks how it ended.
func quickstartStart(t *testing.T, settings map[string]string) (baseURL string, out *captureBuf, stop func()) {
	t.Helper()
	env, port := cfgEnv(t, settings)

	migrate := exec.Command(cfgBuildBinary(t), "migrate")
	migrate.Env = env
	if said, err := migrate.CombinedOutput(); err != nil {
		t.Fatalf("identity migrate failed: %v\n%s", err, said)
	}

	out, exited, waitErr, cmd := cfgStart(t, env)
	baseURL = "http://127.0.0.1:" + strconv.Itoa(port)
	if err := waitReady(t, baseURL+"/readyz", cmd.Process, exited, 20*time.Second); err != nil {
		t.Fatalf("the quick start's server did not get ready: %v\n--- captured output ---\n%s", err, out.String())
	}

	return baseURL, out, func() {
		t.Helper()
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("sending SIGTERM: %v", err)
		}
		select {
		case <-exited:
			var ee *exec.ExitError
			if errors.As(*waitErr, &ee) && ee.ExitCode() != 0 {
				t.Fatalf("non-zero exit after SIGTERM: %v\n--- captured output ---\n%s", *waitErr, out.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("process did not exit within 5s of SIGTERM\n--- captured output ---\n%s", out.String())
		}
		if captured := out.String(); strings.Contains(captured, "panic:") || strings.Contains(captured, "fatal error:") {
			t.Fatalf("binary printed panic/fatal during the quick start\n--- captured output ---\n%s", captured)
		}
	}
}

// TestDocsQuickstartMinimalBoots starts the real binary with the settings of the quick start's docker-compose.yml. The
// values come straight from the page (only the database and the listener ports are the test's), so an example that
// stops starting fails this test.
func TestDocsQuickstartMinimalBoots(t *testing.T) {
	_, _, stop := quickstartStart(t, quickstartSettings(t, repoRoot(t)))
	stop()
}

// TestTheRepositorysComposeFileBoots starts the real binary with the settings the repository's own docker-compose.yml
// gives the server, and with no others but the database and the ports, which are the test's.
func TestTheRepositorysComposeFileBoots(t *testing.T) {
	file, err := os.ReadFile(filepath.Join(repoRoot(t), quickstartComposeTitle))
	if err != nil {
		t.Fatalf("reading the compose file: %v", err)
	}
	settings := extractEnvPairs(string(file))
	if settings["GATEWAY_POSTGRES_DSN"] == "" {
		t.Fatalf("%s names no GATEWAY_POSTGRES_DSN", quickstartComposeTitle)
	}
	delete(settings, "GATEWAY_POSTGRES_DSN")

	env, port := cfgEnv(t, settings)
	cfgExpectBootClean(t, env, port, nil, func(t *testing.T, baseURL string) {
		if len(cfgFetchJWKS(t, baseURL)) == 0 {
			t.Fatal("the server gives no key to check its tokens with")
		}
	})
}

// quickstartCall is one curl command of the page.
type quickstartCall struct {
	procedure string
	headers   []string
	body      string
	// into is the variable the command keeps a part of the answer in, and pick the path of that part.
	into, pick string
}

// quickstartCalls are the calls of the page, in the order it shows them.
func quickstartCalls(t *testing.T, root string) (calls []quickstartCall) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "docs-site", "src", "pages", "docs", "quickstart.astro"))
	if err != nil {
		t.Fatalf("read quickstart.astro: %v", err)
	}
	for _, m := range docCodeRe.FindAllStringSubmatch(string(b), -1) {
		body := qsSpliceRe.ReplaceAllString(unescapeDocCode(m[1]), "$1")
		locs := qsCurlSplitRe.FindAllStringIndex(body, -1)
		for i, loc := range locs {
			end := len(body)
			if i+1 < len(locs) {
				end = locs[i+1][0]
			}
			cmd := body[loc[0]:end]
			pm := qsRPCProcRe.FindStringSubmatch(cmd)
			if pm == nil {
				continue // The command that waits for the server, which waitReady does here.
			}
			dm := qsDataSingleRe.FindStringSubmatch(cmd)
			if dm == nil {
				t.Fatalf("the page calls %s with no body in single quotes", pm[1])
			}
			call := quickstartCall{procedure: pm[1], body: dm[1]}
			for _, h := range qsHeaderRe.FindAllStringSubmatch(cmd, -1) {
				call.headers = append(call.headers, h[1]+h[2])
			}
			if im := qsIntoRe.FindStringSubmatch(body[:loc[0]]); im != nil {
				picked := qsPickRe.FindStringSubmatch(cmd)
				if picked == nil {
					t.Fatalf("the page keeps the answer of %s in %s and picks nothing from it", pm[1], im[1])
				}
				call.into, call.pick = im[1], picked[1]
			}
			calls = append(calls, call)
		}
	}
	return calls
}

func unescapeDocCode(s string) string {
	s = strings.ReplaceAll(s, `\\`, `\`)
	s = strings.ReplaceAll(s, "\\`", "`")
	return strings.ReplaceAll(s, `\$`, `$`)
}

// quickstartFill puts into a line what the variables hold, as the shell would.
func quickstartFill(t *testing.T, line string, held map[string]string) string {
	t.Helper()
	return qsVarRe.ReplaceAllStringFunc(line, func(name string) string {
		value, ok := held[name[1:]]
		if !ok {
			t.Fatalf("the page uses %s before a command filled it", name)
		}
		return value
	})
}

// quickstartPick is the string at a dotted path of an answer.
func quickstartPick(t *testing.T, answer []byte, path string) string {
	t.Helper()
	var at any
	if err := json.Unmarshal(answer, &at); err != nil {
		t.Fatalf("the answer is no JSON: %s (%v)", answer, err)
	}
	for _, name := range strings.Split(path, ".") {
		object, ok := at.(map[string]any)
		if !ok {
			t.Fatalf("the answer has nothing at .%s: %s", path, answer)
		}
		at = object[name]
	}
	value, ok := at.(string)
	if !ok || value == "" {
		t.Fatalf("the answer has nothing at .%s: %s", path, answer)
	}
	return value
}

// TestDocsQuickstartWalkthroughExecutes starts cmd/identity as the quick start says and makes the calls it shows: the
// first platform admin, a sign-up, a sign-in by password in two calls, and a call with the access token. Then it reads
// the public keys and the metrics.
func TestDocsQuickstartWalkthroughExecutes(t *testing.T) {
	root := repoRoot(t)
	calls := quickstartCalls(t, root)
	const service = "/identity.v1.IdentityService/"
	var shown []string
	for _, c := range calls {
		shown = append(shown, strings.TrimPrefix(c.procedure, service))
	}
	want := "CreateFirstPlatformAdmin PasswordSignup StartProof FinishProof GetCurrentUser"
	if got := strings.Join(shown, " "); got != want {
		t.Fatalf("the quick start makes the calls %q, want %q", got, want)
	}

	settings := quickstartSettings(t, root)
	metricsPort := freePort(t)
	settings["GATEWAY_METRICS_PORT"] = strconv.Itoa(metricsPort)
	baseURL, out, stop := quickstartStart(t, settings)
	metricsURL := "http://127.0.0.1:" + strconv.Itoa(metricsPort)

	held := map[string]string{}
	client := &http.Client{Timeout: 5 * time.Second}
	for i, c := range calls {
		req, err := http.NewRequest(http.MethodPost, baseURL+c.procedure,
			bytes.NewBufferString(quickstartFill(t, c.body, held)))
		if err != nil {
			t.Fatalf("call %d NewRequest: %v", i, err)
		}
		for _, header := range c.headers {
			name, value, ok := strings.Cut(quickstartFill(t, header, held), ": ")
			if !ok {
				t.Fatalf("call %d %s has the header %q", i, c.procedure, header)
			}
			req.Header.Set(name, value)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("call %d %s: %v", i, c.procedure, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("call %d %s status = %d, want 200 (body=%s)\n--- server ---\n%s",
				i, c.procedure, resp.StatusCode, body, out.String())
		}
		if c.into != "" {
			held[c.into] = quickstartPick(t, body, c.pick)
		}
		switch strings.TrimPrefix(c.procedure, service) {
		case "CreateFirstPlatformAdmin":
			quickstartPick(t, body, "adminId")
			quickstartPick(t, body, "generatedPassword")
		case "PasswordSignup":
			quickstartPick(t, body, "accessToken")
			if email := quickstartPick(t, body, "user.email"); email != "alice@acme.example" {
				t.Fatalf("PasswordSignup made an account of %q", email)
			}
		case "GetCurrentUser":
			if email := quickstartPick(t, body, "user.email"); email != "alice@acme.example" {
				t.Fatalf("GetCurrentUser returned %q", email)
			}
		}
	}

	// Verify documented JWKS and metrics endpoints.
	resp, err := http.Get(baseURL + "/.well-known/jwks.json")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /.well-known/jwks.json failed: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()

	resp, err = http.Get(metricsURL + "/metrics")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics failed: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()

	stop()
}
