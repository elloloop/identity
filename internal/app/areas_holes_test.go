package app

import (
	"maps"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// areasSearch looks through whatever a server is made of for a part that nobody gave. A maker looks at what it hands
// over itself, and no further: not into what stands between two areas, nor into what a store or a handler holds.
type areasSearch struct {
	seen  map[areasSpot]bool
	holes map[string]bool
}

type areasSpot struct {
	at uintptr
	of reflect.Type
}

// areasHoles names every part that is nil anywhere below roots, as package.Type.field.
func areasHoles(roots map[string]any) []string {
	s := &areasSearch{seen: map[areasSpot]bool{}, holes: map[string]bool{}}
	for name, root := range roots {
		s.in(reflect.ValueOf(root), name)
	}
	return slices.Sorted(maps.Keys(s.holes))
}

func (s *areasSearch) in(v reflect.Value, name string) {
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer, reflect.Func:
		if v.IsNil() {
			s.holes[name] = true
			return
		}
	case reflect.Invalid:
		s.holes[name] = true
		return
	default:
	}
	switch v.Kind() {
	case reflect.Interface:
		s.in(v.Elem(), name)
	case reflect.Pointer:
		if spot := (areasSpot{v.Pointer(), v.Type()}); !s.seen[spot] {
			s.seen[spot] = true
			s.in(v.Elem(), name)
		}
	case reflect.Slice, reflect.Array:
		if areasMayHold(v.Type().Elem()) {
			for i := range v.Len() {
				s.in(v.Index(i), name)
			}
		}
	case reflect.Map:
		if areasMayHold(v.Type().Elem()) {
			for _, key := range v.MapKeys() {
				s.in(v.MapIndex(key), name)
			}
		}
	case reflect.Struct:
		if !areasOurs(v.Type()) {
			return
		}
		within := name // A struct with no name of its own, such as a place, is called by where it stands.
		if v.Type().Name() != "" {
			within = path.Base(v.Type().PkgPath()) + "." + v.Type().Name()
		}
		for i := range v.NumField() {
			s.in(v.Field(i), within+"."+v.Type().Field(i).Name)
		}
	default:
	}
}

// areasMayHold says whether a list of a type can have a part of a server in it.
func areasMayHold(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Interface, reflect.Pointer, reflect.Func, reflect.Struct:
		return true
	default:
		return false
	}
}

// areasOurs says whether the fields of a struct are looked at: those of the packages this server is written in. What a
// library keeps for itself is its own, and so is what the services of today do: the makers of today test those.
func areasOurs(t reflect.Type) bool {
	at := t.PkgPath()
	switch {
	case t.Name() == "" && at == "":
		return true // A place of areas, or another struct without a name.
	case !strings.HasPrefix(at, areasModule):
		return false
	case strings.HasPrefix(at, areasModule+"gen/"), at == areasModule+"internal/service":
		return false
	default:
		return true
	}
}

// Every part of the server that asks another one for something finds somebody there, however deep it stands.
func TestNothingIsLeftOut(t *testing.T) {
	t.Parallel()

	const (
		ofTheTest  = "what this test hands over answers nobody"
		noConsole  = "this host has no console"
		noSessions = "a session of this host lasts as long as its token, so there is nothing to remember"
	)
	// The holes any host is meant to have, each with the reason.
	always := map[string]string{
		"app.checkedProjects.ControlPlaneProjectStore.ControlPlaneProjectStore": ofTheTest,
		"app.hostFinder.ProjectResolver":                                        ofTheTest,
		"app.outboundSenders.templates":                                         "neither host sends messages by template",
		"config.Config.removedEnvVarErr":                                        "neither host sets a variable that was removed",
		"gate.slot.many":                                                        "a thing is named once, or several times",
		"gate.slot.one":                                                         "a thing is named once, or several times",
	}

	for name, one := range map[string]struct {
		change func(*Deps)
		meant  map[string]string // The holes this host has besides.
	}{
		"a host that says no more than it must": {func(*Deps) {}, map[string]string{
			"app.host.cache":                  noSessions,
			"app.remembered.cache":            noSessions,
			"app.kept.console":                noConsole,
			"connect.IdentityHandler.console": noConsole,
			"connect.programCalls.owners":     noConsole,
			"connect.projectSettings.console": noConsole,
			"connect.settingsCalls.console":   noConsole,
		}},
		"a host that switched everything on": {areasEverything, map[string]string{
			"middleware.SessionCache.source.Repository": ofTheTest,
			"oauth.NativeVerifier.appleJWKS":            ofTheTest,
			"oauth.NativeVerifier.googleJWKS":           ofTheTest,
			"oauth.NativeVerifier.microsoftJWKS":        ofTheTest,
			"oauth.NativeVerifier.now":                  ofTheTest,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, a := areasMade(t, one.change)
			handler, err := handlerOf(h, a)
			require.NoError(t, err)
			edge, err := edgeOf(h, a)
			require.NoError(t, err)
			found := areasHoles(map[string]any{"areas": a, "host": h, "handler": handler, "edge": edge})
			meant := slices.Sorted(maps.Keys(always))
			meant = slices.AppendSeq(meant, maps.Keys(one.meant))
			slices.Sort(meant)
			assert.Equal(t, meant, found, "a part that nobody gave, or a reason for one that is there")
		})
	}

	t.Run("a hole is found wherever it is", func(t *testing.T) {
		t.Parallel()
		_, a := areasMade(t, areasEverything)
		require.NotEmpty(t, a.older.Service)
		before := areasHoles(map[string]any{"areas": a})
		a.older.Service = nil
		assert.Equal(t, []string{"app.areas.older.Service"}, slices.DeleteFunc(areasHoles(map[string]any{"areas": a}),
			func(hole string) bool { return slices.Contains(before, hole) }))
		assert.Equal(t, []string{"app.verifier.a"}, areasHoles(map[string]any{"parts": []any{verifier{}}}))
	})
}

// Whoever takes something away from a person ends all that hangs on it, and has it asked again: nobody is handed a part
// of what ends it.
func TestEveryEndingEndsAll(t *testing.T) {
	t.Parallel()
	_, a := areasMade(t, areasEverything)
	var endings, openings int
	for place, area := range areasStanding(a) {
		for name, field := range areasFields(area) {
			if field.Kind() != reflect.Interface {
				continue
			}
			if _, unproves := field.Type().MethodByName("Unproved"); unproves {
				endings++
				assert.True(t, field.Equal(reflect.ValueOf(a.ending())), "%s.%s is not what ends all", place, name)
			}
			if field.Type() == reflect.TypeFor[identity.Apps]() {
				openings++
				assert.True(t, field.Equal(reflect.ValueOf(a.opened())), "%s.%s is not all that was opened", place, name)
			}
		}
	}
	assert.GreaterOrEqual(t, endings, 8)
	assert.GreaterOrEqual(t, openings, 6)
}
