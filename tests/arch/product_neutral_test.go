// This test enforces the product-neutrality invariant:
//
//	elloloop/identity is a generic, product-agnostic identity server. No
//	consumer-specific value — a deployment's product names, project slugs,
//	domains, or operators' email addresses — may be hardcoded anywhere in
//	source, tests, or docs. Those values are injected at deploy time via
//	GATEWAY_* env and belong only to the consumer's own deployment config.
//
// Why this matters: consumer values accreted into tests and comments over
// several PRs (a real operator allowlist shipped in a test fixture; a
// specific product slug became the server-wide default product). Each one
// leaks deployment information in a public repo and misleads every reader
// into treating one consumer's deployment as the server's own shape. This
// test makes neutrality an enforced invariant rather than a convention.
//
// The guard is name-based, not email-shape-based: the gmail-canonicalization
// feature legitimately references public mailbox domains in both code and
// tests, so banning non-example addresses wholesale would false-positive on
// the feature itself. It bans the specific consumer identifiers instead —
// generic words (e.g. a bare "hold") are deliberately NOT banned for the
// same reason. New consumer deployments add their identifiers here BEFORE
// their values can accrete, not after a cleanup.
//
// It is a plain `go test` (no build tag) so it runs in the default
// `go test ./...` set and in the dedicated arch CI job.
package arch_test

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// consumerIdentifierRe matches the consumer-specific identifiers that must
// never appear in this repo, case-insensitively. Generic English words are
// intentionally absent — precision beats recall here, because a false
// positive trains people to disable the guard.
var consumerIdentifierRe = regexp.MustCompile(
	`(?i)tinykite|nesta|arun88m|sowjanya|cursive\.ai|admin-gloss|account-portal`)

// neutralExemptFiles are files that legitimately contain the banned
// patterns as data rather than as consumer values.
var neutralExemptFiles = map[string]string{
	"tests/arch/product_neutral_test.go": "the guard itself carries the patterns as data",
}

func TestProductNeutralRepo(t *testing.T) {
	var violations []string
	forEachAuthoredFile(t, repoRoot(t), func(rel, text string) {
		if _, ok := neutralExemptFiles[rel]; ok {
			return
		}
		violations = append(violations, scanNeutral(rel, text)...)
	})

	if len(violations) > 0 {
		sort.Strings(violations)
		t.Errorf("product neutrality: %d consumer identifier(s) found — "+
			"consumer names, slugs, domains, and addresses belong in the deployment's "+
			"env config, not in this repo:\n  - %s",
			len(violations), strings.Join(violations, "\n  - "))
	}
}

// scanNeutral returns a violation string (file:line: match) for every line
// of text containing a banned consumer identifier.
func scanNeutral(rel, text string) []string {
	var out []string
	for i, line := range strings.Split(text, "\n") {
		if m := consumerIdentifierRe.FindString(line); m != "" {
			out = append(out, rel+":"+strconv.Itoa(i+1)+": consumer identifier "+strconv.Quote(m))
		}
	}
	return out
}
