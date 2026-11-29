package arch_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// authoredExts are the authored text formats the wording guards scan. Binary
// and image formats are skipped by omission; the architecture board is text
// (an SVG and an Excalidraw scene), so both are listed.
var authoredExts = map[string]bool{
	".go": true, ".md": true, ".yaml": true, ".yml": true, ".json": true,
	".proto": true, ".toml": true, ".ts": true, ".tsx": true, ".js": true,
	".mjs": true, ".sh": true, ".sql": true, ".py": true, ".astro": true,
	".html": true, ".txt": true, ".svg": true, ".excalidraw": true,
}

// authoredSkipDirs are directory names skipped anywhere in the walk:
// VCS metadata, dependency trees, and build output are not authored content.
var authoredSkipDirs = map[string]bool{
	".git": true, "node_modules": true, "dist": true, ".astro": true, "testdata": true,
}

// authoredSkipPrefixes are repo-relative path prefixes excluded for a
// specific reason. Paths are slash-separated.
var authoredSkipPrefixes = map[string]string{
	"docs-site/public/scalar/":  "vendored minified bundles — third-party bytes, not authored content",
	"docs-site/public/openapi/": "git-ignored docs build output, generated from gen/openapi, which is scanned",
	"docs-site/public/proto/":   "git-ignored docs build output, generated from proto/, which is scanned",
	".antigravitycli/":          "tool session state — transient, not authored content",
}

// authoredSkipFiles are individual file names skipped anywhere: lockfiles
// record third-party dependency data, not authored content.
var authoredSkipFiles = map[string]bool{
	"go.sum": true, "pnpm-lock.yaml": true, "package-lock.json": true, "yarn.lock": true,
}

// forEachAuthoredFile calls visit with the slash-separated repo-relative path
// and the contents of every authored text file under root. A wording guard
// that scans the repository walks it through here, so that every guard agrees
// on what authored content is.
func forEachAuthoredFile(t *testing.T, root string, visit func(rel, text string)) {
	t.Helper()
	visited := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if authoredSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		for prefix := range authoredSkipPrefixes {
			if strings.HasPrefix(rel, prefix) {
				return nil
			}
		}
		// Untracked local scratch files (*.local.md) are git-excluded by
		// convention and must never be committed; they are out of scope.
		if strings.HasSuffix(rel, ".local.md") || authoredSkipFiles[filepath.Base(path)] || !authoredExts[filepath.Ext(path)] {
			return nil
		}
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			return nil // transient file vanished mid-walk (tool state dirs)
		}
		if err != nil {
			return err
		}
		visited++
		visit(rel, string(data))
		return nil
	})
	if err != nil {
		t.Fatalf("walking repo: %v", err)
	}
	if visited == 0 {
		t.Fatal("scanned zero files; the walker is misconfigured")
	}
}
