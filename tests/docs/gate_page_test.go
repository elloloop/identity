package docs_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apps/appgate"
)

// gatePage is the page on the gate, and gateFiles where its example keeps the files.
const (
	gatePage  = "docs-site/src/pages/docs/deployment/gate.astro"
	gateFiles = "/etc/identity-gate/"
)

// TestGatePageSaysEveryField keeps the page to the settings the gate reads: whoever writes the file has only the page.
func TestGatePageSaysEveryField(t *testing.T) {
	t.Parallel()
	page := mustReadPage(t, gatePage)

	t.Run("each field, and nothing that is none", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "The settings")
		require.NotEmpty(t, section)
		var says []string
		for _, row := range tableRowRe.FindAllStringSubmatch(section, -1) {
			cell := tableCellRe.FindStringSubmatch(row[1])
			if cell == nil {
				continue
			}
			name := firstCellCodeRe.FindStringSubmatch(cell[1])
			require.NotNil(t, name, "a row that names no field: %s", cell[1])
			says = append(says, name[1])
		}
		assert.ElementsMatch(t, gateFields(reflect.TypeFor[appgate.Config](), ""), says)
	})

	t.Run("the gate takes the example", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		example := gateExample(t, page)
		var settings appgate.Config
		require.NoError(t, json.Unmarshal([]byte(example), &settings))
		files := map[string]string{settings.KeyFile: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
		for _, tool := range settings.Tools {
			files[tool.SecretFile] = "secret-of-" + tool.Name
		}
		for path, text := range files {
			require.Equal(t, gateFiles, filepath.ToSlash(filepath.Dir(path))+"/", "the example keeps its files in one place")
			require.NoError(t, os.WriteFile(filepath.Join(dir, filepath.Base(path)), []byte(text), 0o600))
		}
		file := filepath.Join(dir, "gate.json")
		require.NoError(t, os.WriteFile(file, []byte(strings.ReplaceAll(example, gateFiles, filepath.ToSlash(dir)+"/")), 0o600))
		_, _, err := appgate.ReadConfig(file)
		require.NoError(t, err)
	})

	t.Run("what else its reader needs", func(t *testing.T) {
		t.Parallel()
		holds(t, gatePage, says{
			Calls: []string{"CreateProjectOIDCClient", "SetTenantApp", "CheckAppAccess"},
			Sections: []string{
				"Reachable through the proxy alone", "Register the tool", "The settings", "Run it", "Tell the proxy", "nginx", "Caddy", "Traefik",
				"What happens to people", "What the gate answers",
			},
			Words: []string{
				"APP_KIND_GATE", "--target gate", "/.gate/wiki/back", "/.gate/wiki/sign-out", "/check/wiki", "/healthz",
				"X-Forwarded-Method", "X-Forwarded-Uri", "proxy_tells_no_network",
			},
		})
	})
}

// gateFields are the names of a type's settings as the file has them. A field inside another has the names of both.
func gateFields(settings reflect.Type, above string) []string {
	var names []string
	for i := range settings.NumField() {
		field := settings.Field(i)
		if !field.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		name = above + name
		names = append(names, name)
		inside := field.Type
		if inside.Kind() == reflect.Slice {
			inside = inside.Elem()
		}
		if inside.Kind() == reflect.Struct {
			names = append(names, gateFields(inside, name+".")...)
		}
	}
	return names
}

// gateExample is the page's example of the settings.
func gateExample(t *testing.T, page docFile) string {
	t.Helper()
	for _, block := range extractCodeBlocks(page.text, true) {
		if strings.HasPrefix(block, "{") && strings.Contains(block, `"key_file"`) {
			return block
		}
	}
	require.FailNow(t, "the page has no example of the settings")
	return ""
}
