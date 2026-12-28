package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"testing"
)

// Every declared event type is known to Log, which otherwise warns on each
// write of it as an unknown type.
func TestEveryDeclaredEventTypeIsValid(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "logger.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	declared := 0
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs := spec.(*ast.ValueSpec)
			if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "EventType" {
				continue
			}
			for i, name := range vs.Names {
				lit := vs.Values[i].(*ast.BasicLit)
				value, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				declared++
				if _, ok := validEventTypes[EventType(value)]; !ok {
					t.Errorf("%s (%q) is missing from validEventTypes", name.Name, value)
				}
			}
		}
	}
	if declared != len(validEventTypes) {
		t.Errorf("declared %d event types, validEventTypes holds %d", declared, len(validEventTypes))
	}
}

func TestEventTypeValid(t *testing.T) {
	t.Parallel()
	for eventType := range validEventTypes {
		if !eventType.Valid() {
			t.Errorf("%q is known and not valid", eventType)
		}
	}
	for _, unknown := range []EventType{"", "nobody.knows.this", "LOGIN"} {
		if unknown.Valid() {
			t.Errorf("%q is unknown and valid", unknown)
		}
	}
}

func TestEventTypes(t *testing.T) {
	t.Parallel()
	names := EventTypes()
	if len(names) != len(validEventTypes) {
		t.Errorf("EventTypes names %d event types, the log knows %d", len(names), len(validEventTypes))
	}
	for _, name := range names {
		if !EventType(name).Valid() {
			t.Errorf("%q is named and not valid", name)
		}
	}
	if !slices.IsSorted(names) {
		t.Errorf("the names are not sorted: %v", names)
	}
	if again := slices.Compact(slices.Clone(names)); len(again) != len(names) {
		t.Errorf("a name is there twice: %v", names)
	}
	first := names[0]
	names[0] = "changed by who asked"
	if got := EventTypes()[0]; got != first {
		t.Errorf("a caller changed the list of everybody: %q, want %q", got, first)
	}
}
