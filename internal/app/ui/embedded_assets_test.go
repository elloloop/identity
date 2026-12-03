package ui

import (
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// conflictMarker matches a line a merge leaves behind: git's own markers and
// the diff3 base marker. A marker ends in a space or the end of the line, so
// an underline of equals signs in a comment is not mistaken for one.
var conflictMarker = regexp.MustCompile(`^(<<<<<<<|\|\|\|\|\|\|\||=======|>>>>>>>)( |$)`)

// uiAssetExtensions are the kinds of file the package serves as pages and
// their scripts and styles. A new kind has to be named here, so it is checked
// too.
var uiAssetExtensions = map[string]bool{".html": true, ".js": true, ".css": true}

// Go source embeds only files under its own directory, so every non-Go file
// in this package is an embedded asset or about to be one.
//
// A conflict marker in an asset is not caught by the compiler or by any test
// that reads the page as text, and it breaks the page's one script: the browser
// stops at the first syntax error and the console shows nothing.
func TestEmbeddedAssetsHaveNoConflictMarkers(t *testing.T) {
	checked := 0
	err := fs.WalkDir(os.DirFS("."), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || strings.HasSuffix(path, ".go") {
			return err
		}
		if !uiAssetExtensions[filepath.Ext(path)] {
			t.Errorf("%s is neither Go nor a page, script or style: name its kind in uiAssetExtensions", path)
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		checked++
		for number, line := range strings.Split(string(content), "\n") {
			if conflictMarker.MatchString(strings.TrimSuffix(line, "\r")) {
				t.Errorf("%s:%d is a conflict marker: %q", path, number+1, line)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the package's assets: %v", err)
	}
	if checked == 0 {
		t.Fatal("no asset was checked: the walk found nothing")
	}
}

func TestConflictMarkerPattern(t *testing.T) {
	for line, want := range map[string]bool{
		"<<<<<<< HEAD":        true,
		"||||||| 4601715b":    true,
		"=======":             true,
		">>>>>>> feature":     true,
		"  =======":           false,
		"==== a heading ====": false,
		"const a = '<<<<<<<'": false,
		"<<<<<<<<":            false,
	} {
		if got := conflictMarker.MatchString(line); got != want {
			t.Errorf("%q: matches = %t, want %t", line, got, want)
		}
	}
}

// The console's script is one block the browser parses whole, so a syntax
// error anywhere in it leaves the page dead. Node parses it the way the
// browser does. The check is skipped where Node is absent, except in CI,
// whose runner image ships it: there a missing Node is a failure, not a pass.
func TestConsoleScriptParses(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("CI has no node to check the console script with: %v", err)
		}
		t.Skipf("node is not installed: %v", err)
	}
	script := parseConsole(t, serveConsole(t, ConsoleOptions{}, http.MethodGet, ConsolePath).Body.String()).script
	if strings.TrimSpace(script) == "" {
		t.Fatal("the console page has no script to check")
	}
	file := filepath.Join(t.TempDir(), "console.js")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatalf("write the script: %v", err)
	}
	if out, err := exec.Command(node, "--check", file).CombinedOutput(); err != nil { //nolint:gosec // the path is a file this test just wrote
		t.Fatalf("the console script does not parse: %v\n%s", err, out)
	}
}
