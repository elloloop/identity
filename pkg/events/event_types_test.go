package events

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// declaredEventTypes are the constants of type EventType in events.go, as its source has them, in their order.
func declaredEventTypes(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "events.go", nil, 0)
	require.NoError(t, err)
	var declared []string
	for _, decl := range file.Decls {
		group, ok := decl.(*ast.GenDecl)
		if !ok || group.Tok != token.CONST {
			continue
		}
		for _, spec := range group.Specs {
			named, ok := spec.(*ast.ValueSpec)
			require.True(t, ok)
			if kind, ok := named.Type.(*ast.Ident); !ok || kind.Name != "EventType" {
				continue
			}
			for _, value := range named.Values {
				literal, ok := value.(*ast.BasicLit)
				require.True(t, ok)
				name, err := strconv.Unquote(literal.Value)
				require.NoError(t, err)
				declared = append(declared, name)
			}
		}
	}
	return declared
}

func TestEventTypes(t *testing.T) {
	t.Parallel()
	declared := declaredEventTypes(t)
	require.NotEmpty(t, declared)

	names := EventTypes()
	assert.Equal(t, declared, names, "every constant, in the order they are declared")
	for _, name := range names {
		assert.True(t, EventType(name).Valid(), name)
	}

	names[0] = "changed by who asked"
	assert.Equal(t, declared, EventTypes(), "a caller changes its own list alone")
}
