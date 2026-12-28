package arch_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tokenVerifiers is every place that verifies one of this server's tokens, with the kind it takes. A new one is added
// here by whoever has seen that it takes that kind and no other: pkg/jwt holds each function to its kind.
var tokenVerifiers = map[string][]string{
	"internal/app/app.go":             {"VerifyAccessToken"},
	"internal/apps/sign_out.go":       {"VerifyIDTokenHint", "VerifyOIDCLogoutTicket"},
	"internal/family/tickets.go":      {"VerifyPurposeToken"},
	"internal/grant/token.go":         {"VerifyProgramToken"},
	"internal/middleware/verified.go": {"VerifyRequestToken"},
}

func TestAPurposeTokenOpensNothingElse(t *testing.T) {
	t.Parallel()
	verifiers := []string{
		"VerifyAccessToken", "VerifyRequestToken", "VerifyPurposeToken", "VerifyIDTokenHint", "VerifyProgramToken",
		"VerifyOIDCLogoutTicket",
	}
	found := map[string][]string{}
	for _, root := range []string{"internal", "identityserver", "cmd"} {
		require.NoError(t, filepath.WalkDir(filepath.Join("../..", root), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			name := strings.TrimPrefix(filepath.ToSlash(path), "../../")
			ast.Inspect(file, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if to, ok := call.Fun.(*ast.SelectorExpr); ok && slices.Contains(verifiers, to.Sel.Name) &&
						!slices.Contains(found[name], to.Sel.Name) {
						found[name] = append(found[name], to.Sel.Name)
					}
				}
				return true
			})
			return nil
		}))
	}
	for _, names := range found {
		slices.Sort(names)
	}
	assert.Equal(t, tokenVerifiers, found)
}
