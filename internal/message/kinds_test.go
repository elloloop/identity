package message

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"math"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

func TestKindOf(t *testing.T) {
	t.Parallel()
	for name, want := range identity.Kinds {
		got, err := kindOf(name)
		require.NoError(t, err, name)
		assert.Equal(t, want, got, name)
	}
	for _, name := range []string{"", "newsletter", "Invitation"} {
		_, err := kindOf(name)
		assert.ErrorContains(t, err, strconv.Quote(name))
	}
}

func TestWaitAfter(t *testing.T) {
	t.Parallel()
	for tries, want := range map[int32]time.Duration{
		math.MinInt32: time.Minute,
		0:             time.Minute,
		1:             time.Minute,
		2:             2 * time.Minute,
		6:             32 * time.Minute,
		7:             time.Hour,
		1000:          time.Hour,
		math.MaxInt32: time.Hour,
	} {
		assert.Equal(t, want, waitAfter(tries), "after try %d", tries)
	}
}

func TestGoes(t *testing.T) {
	t.Parallel()
	const now = int64(1_700_000_000_000)
	bounced := func(untilMs int64) *identity.Undeliverable {
		return &identity.Undeliverable{Reason: Bounced, UntilMs: untilMs, UpdatedAtMs: now - 1000}
	}
	unwanted := &identity.Undeliverable{Reason: Complained, UpdatedAtMs: now}

	const code, invitation, wayAdded, staffActed, placeEnded = "sign_in_code", "invitation", "way_added", "staff_acted", "place_ended"
	all := []string{code, invitation, wayAdded, staffActed, placeEnded}
	for name, c := range map[string]struct {
		bad        *identity.Undeliverable
		lastSignIn int64
		held       []string // the kinds that do not go
		until      int64
	}{
		"nothing known":                                {},
		"came back, and that is not over":              {bad: bounced(now + 1), held: []string{code, invitation, placeEnded}, until: now + 1},
		"came back, and that is over at this moment":   {bad: bounced(now)},
		"came back long ago":                           {bad: bounced(now - 1)},
		"unwanted":                                     {bad: unwanted, held: []string{placeEnded}},
		"unwanted, and signed in before that":          {bad: unwanted, lastSignIn: now - 1, held: []string{placeEnded}},
		"unwanted, and signed in at that very instant": {bad: unwanted, lastSignIn: now, held: []string{placeEnded}},
		"unwanted, and signed in since":                {bad: unwanted, lastSignIn: now + 1},
	} {
		for _, kind := range all {
			t.Run(name+"/"+kind, func(t *testing.T) {
				t.Parallel()
				held := slices.Contains(c.held, kind)
				ok, until := goes(identity.Kinds[kind], c.bad, c.lastSignIn, now)
				assert.Equal(t, !held, ok)
				if held {
					assert.Equal(t, c.until, until)
				} else {
					assert.Zero(t, until)
				}
			})
		}
	}

	t.Run("a mail somebody asked for that has no code waits too", func(t *testing.T) {
		t.Parallel()
		ok, until := goes(identity.Kinds["existing_account"], bounced(now+1), 0, now)
		assert.False(t, ok)
		assert.Equal(t, now+1, until)
	})
}

func TestNewsFields(t *testing.T) {
	t.Parallel()
	const at = int64(1_700_000_000_000)
	const browser = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
	alice := store.Recipient{UserID: "alice", Name: "Alice", Address: "alice@acme.example"}
	bob := store.Recipient{UserID: "bob", Address: "bob@acme.example"}
	byAlice := identity.Caller{UserID: "alice", UserAgent: browser}
	byBob := identity.Caller{UserID: "bob", UserAgent: browser}

	for name, c := range map[string]struct {
		kind   string
		about  identity.Told
		to     store.Recipient
		tenant string
		caller identity.Caller
		want   map[string]string
	}{
		"somebody with a name, who added a passkey": {
			kind: "way_added", about: identity.Told{UserID: "alice", Fields: map[string]string{"what": "passkey"}}, to: alice, caller: byAlice,
			want: map[string]string{"what": "passkey", "name": "Alice", "asked_at": "1700000000000", "asked_from": browser},
		},
		"somebody without a name": {
			kind: "way_added", about: identity.Told{UserID: "bob", Fields: map[string]string{"what": "passkey"}}, to: bob, caller: byBob,
			want: map[string]string{"what": "passkey", "asked_at": "1700000000000", "asked_from": browser},
		},
		"a place an admin ended": {
			kind: "place_ended", about: identity.Told{UserID: "alice", TenantID: "acme"}, to: alice, tenant: "Acme", caller: byBob,
			want: map[string]string{"tenant": "Acme", "name": "Alice", "asked_at": "1700000000000"},
		},
		"the tenant the caller named wins": {
			kind: "place_ended", about: identity.Told{UserID: "alice", Fields: map[string]string{"tenant": "Acme until today"}}, to: alice, tenant: "Beta",
			want: map[string]string{"tenant": "Acme until today", "name": "Alice", "asked_at": "1700000000000"},
		},
		"an admin has their own name and not that of whoever left": {
			kind: "member_left", about: identity.Told{UserID: "alice", Fields: map[string]string{"who": "alice@acme.example", "name": "Alice"}}, to: bob, tenant: "Acme", caller: byAlice,
			want: map[string]string{"tenant": "Acme", "who": "alice@acme.example", "asked_at": "1700000000000"},
		},
		"somebody who did it and has neither an address nor a name": {
			kind: "break_glass_used", about: identity.Told{UserID: "alice", Fields: map[string]string{"who": ""}}, to: bob, tenant: "Acme", caller: byAlice,
			want: map[string]string{"tenant": "Acme", "asked_at": "1700000000000"},
		},
		"a merged account is called by the address that reads it": {
			kind: "accounts_merged", about: identity.Told{UserID: "alice"}, to: alice,
			want: map[string]string{"account": "alice@acme.example", "name": "Alice", "asked_at": "1700000000000"},
		},
		"a merged account is never called by another address": {
			kind: "accounts_merged", about: identity.Told{UserID: "alice", Fields: map[string]string{"account": "alice@mail.example"}}, to: alice,
			want: map[string]string{"account": "alice@acme.example", "name": "Alice", "asked_at": "1700000000000"},
		},
		"the account that asked for help stays as it was given": {
			kind: "help_asked", about: identity.Told{UserID: "alice", Fields: map[string]string{"account": "alice"}}, to: bob, tenant: "Acme",
			want: map[string]string{"tenant": "Acme", "account": "alice", "asked_at": "1700000000000"},
		},
		"a browser the caller put in is taken out": {
			kind: "place_ended", about: identity.Told{UserID: "alice", Fields: map[string]string{"asked_from": browser}}, to: alice, tenant: "Acme", caller: byBob,
			want: map[string]string{"tenant": "Acme", "name": "Alice", "asked_at": "1700000000000"},
		},
		"a time the caller gave stays": {
			kind: "way_added", about: identity.Told{UserID: "alice", Fields: map[string]string{"what": "phone", "asked_at": "1600000000000"}}, to: alice,
			want: map[string]string{"what": "phone", "name": "Alice", "asked_at": "1600000000000"},
		},
		"nobody asked and nobody is known": {
			kind: "directory_waits", to: store.Recipient{Address: "admin@acme.example"}, tenant: "Acme",
			want: map[string]string{"tenant": "Acme", "asked_at": "1700000000000"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before := maps.Clone(c.about.Fields)
			assert.Equal(t, c.want, newsFields(identity.Kinds[c.kind], c.about, c.to, c.tenant, c.caller, at))
			assert.Equal(t, before, c.about.Fields, "the caller's own map is as it was")
		})
	}

	t.Run("two people of one event do not see each other's name", func(t *testing.T) {
		t.Parallel()
		about := identity.Told{TenantID: "acme", Fields: map[string]string{"what": "role_changed"}}
		kind := identity.Kinds["staff_acted"]
		first := newsFields(kind, about, alice, "Acme", identity.Caller{}, at)
		second := newsFields(kind, about, bob, "Acme", identity.Caller{}, at)
		assert.Equal(t, "Alice", first["name"])
		assert.NotContains(t, second, "name")
	})
	t.Run("a browser is one line", func(t *testing.T) {
		t.Parallel()
		tabbed := identity.Caller{UserID: "alice", UserAgent: "Browser\t1.0\xff\x00 (Beta\u0085)"}
		got := newsFields(identity.Kinds["way_added"], identity.Told{UserID: "alice"}, alice, "", tabbed, at)
		assert.Equal(t, "Browser 1.0 (Beta )", got["asked_from"])
	})
	t.Run("a browser is cut", func(t *testing.T) {
		t.Parallel()
		long := identity.Caller{UserID: "alice", UserAgent: strings.Repeat("a", userAgentBytes+1)}
		got := newsFields(identity.Kinds["way_added"], identity.Told{UserID: "alice"}, alice, "", long, at)
		assert.Len(t, got["asked_from"], userAgentBytes)
	})
}

func TestCut(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		text string
		most int
		want string
	}{
		"fits":                                {text: "Alice", most: 6, want: "Alice"},
		"exactly as long":                     {text: "Alice", most: 5, want: "Alice"},
		"longer":                              {text: "Alice", most: 4, want: "Alic"},
		"a letter of two bytes at the end":    {text: "aé", most: 2, want: "a"},
		"a face of four bytes at the end":     {text: "ab😀c", most: 5, want: "ab"},
		"a face that fits":                    {text: "ab😀c", most: 6, want: "ab😀"},
		"bytes that are no text":              {text: "a\xff\xfeb", most: 10, want: "ab"},
		"bytes that are no text do not count": {text: "\xff\xfe\xffabc", most: 3, want: "abc"},
		"a zero byte":                         {text: "a\x00b", most: 10, want: "ab"},
		"nothing may stay":                    {text: "é", most: 0, want: ""},
		"empty":                               {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, cut(c.text, c.most))
		})
	}
}

// tellingTree is what two tests read of the source of internal/, without its tests.
type tellingTree struct {
	places    *token.FileSet
	calls     []tellingCall
	texts     map[string]string   // the constant texts of each package, by its folder and their name, as "event.memberLeft"
	variables map[string]ast.Expr // the values of its variables, by the same
}

// tellingCall is one call in the source.
type tellingCall struct {
	file string        // under internal/, as "event/messages.go"
	in   *ast.FuncDecl // the function it is in, and nil for one outside any
	name string        // of the function or method that is called
	args []ast.Expr
	at   token.Pos
}

var tellingSource = sync.OnceValues(func() (*tellingTree, error) {
	code := newTellingTree()
	err := filepath.WalkDir("..", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return err
		}
		return code.read(name, nil)
	})
	return code, err
})

func newTellingTree() *tellingTree {
	return &tellingTree{places: token.NewFileSet(), texts: map[string]string{}, variables: map[string]ast.Expr{}}
}

// read adds a file. A nil source is read from the disk.
func (c *tellingTree) read(name string, source any) error {
	parsed, err := parser.ParseFile(c.places, name, source, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	file := strings.TrimPrefix(filepath.ToSlash(name), "../")
	for _, declared := range parsed.Decls {
		in, _ := declared.(*ast.FuncDecl)
		ast.Inspect(declared, func(n ast.Node) bool {
			if call, is := n.(*ast.CallExpr); is {
				switch f := call.Fun.(type) {
				case *ast.Ident:
					c.calls = append(c.calls, tellingCall{file, in, f.Name, call.Args, call.Pos()})
				case *ast.SelectorExpr:
					c.calls = append(c.calls, tellingCall{file, in, f.Sel.Name, call.Args, call.Pos()})
				}
			}
			return true
		})
		if group, is := declared.(*ast.GenDecl); is {
			c.name(path.Dir(file), group)
		}
	}
	return nil
}

// name keeps the constants and the variables of one declaration.
func (c *tellingTree) name(dir string, group *ast.GenDecl) {
	for _, spec := range group.Specs {
		values, is := spec.(*ast.ValueSpec)
		if !is {
			continue
		}
		for i, value := range values.Values {
			name := dir + "." + values.Names[i].Name
			if group.Tok == token.VAR {
				c.variables[name] = value
			} else if literal, is := value.(*ast.BasicLit); is {
				if text, is := c.text(dir, literal); is {
					c.texts[name] = text
				}
			}
		}
	}
}

// text is the text a value always is, by the source: one between quotes, or the name of a constant of its package.
func (c *tellingTree) text(dir string, value ast.Expr) (string, bool) {
	switch v := value.(type) {
	case *ast.BasicLit:
		text, err := strconv.Unquote(v.Value)
		return text, v.Kind == token.STRING && err == nil
	case *ast.Ident:
		text, is := c.texts[dir+"."+v.Name]
		return text, is
	default:
		return "", false
	}
}

// tellingTables are the functions that find a kind in a table: the variables that are the table, and the fields there
// that hold a kind.
var tellingTables = map[string]struct{ variables, fields []string }{
	"event.tell":    {[]string{"tells", "tellsToo", "leaves"}, []string{"kind"}},        // the messages that go with an event
	"ways.sendCode": {[]string{"byMail", "byText"}, []string{"signIn", "add", "merge"}}, // the message a code goes out in
}

// table are the kinds in the table a function finds its kind in.
func (c *tellingTree) table(dir, function string) ([]string, error) {
	var (
		kinds []string
		err   error
	)
	for _, variable := range tellingTables[dir+"."+function].variables {
		value, is := c.variables[dir+"."+variable]
		if !is {
			return nil, fmt.Errorf("%s has no variable %s", dir, variable)
		}
		ast.Inspect(value, func(n ast.Node) bool {
			field, is := n.(*ast.KeyValueExpr)
			if !is {
				return true
			}
			name, is := field.Key.(*ast.Ident)
			if !is || !slices.Contains(tellingTables[dir+"."+function].fields, name.Name) {
				return true
			}
			kind, is := c.text(dir, field.Value)
			if !is {
				err = fmt.Errorf("%s: a kind in the table is not a constant text", c.places.Position(field.Pos()))
			}
			kinds = append(kinds, kind)
			return true
		})
	}
	return kinds, err
}

// kinds are the kinds that a value in a call may be: a constant text, or what is in the table of the function around
// the call. Where it is a parameter of that function, they are what its callers in the package give it. through are the
// functions that were followed already.
func (c *tellingTree) kinds(call tellingCall, value ast.Expr, through ...*ast.FuncDecl) ([]string, error) {
	var (
		dir      = path.Dir(call.file)
		function string
		at       = -1 // which parameter it is
	)
	if call.in != nil {
		function = call.in.Name.Name
		if name, is := value.(*ast.Ident); is {
			at = slices.Index(tellingParameters(call.in), name.Name)
		}
	}
	if at < 0 {
		if text, is := c.text(dir, value); is {
			return []string{text}, nil
		}
	}
	if _, is := tellingTables[dir+"."+function]; is {
		return c.table(dir, function)
	}

	var kinds []string
	if at >= 0 {
		through = append(through, call.in)
		for _, caller := range c.calls {
			if path.Dir(caller.file) != dir || caller.name != function || len(caller.args) <= at || slices.Contains(through, caller.in) {
				continue
			}
			given, err := c.kinds(caller, caller.args[at], through...)
			if err != nil {
				return nil, err
			}
			kinds = append(kinds, given...)
		}
	}
	if len(kinds) == 0 {
		return nil, fmt.Errorf("%s: %s is given a kind that is not a constant text", c.places.Position(call.at), call.name)
	}
	return kinds, nil
}

func tellingParameters(f *ast.FuncDecl) []string {
	var names []string
	for _, field := range f.Type.Params.List {
		for _, name := range field.Names {
			names = append(names, name.Name)
		}
	}
	return names
}

// sent are the kinds that the source sends, and every one it asks for that it cannot say.
func (c *tellingTree) sent() (kinds []string, unknown []error) {
	// The methods of identity.Teller that take a kind, and how many values each takes. The kind is the second.
	takes := map[string]int{"Tell": 3, "TellDomain": 4, "Now": 4, "Ready": 2}
	for _, call := range c.calls {
		if n, is := takes[call.name]; !is || len(call.args) != n {
			continue
		}
		given, err := c.kinds(call, call.args[1])
		if err != nil {
			unknown = append(unknown, err)
			continue
		}
		for _, kind := range given {
			if _, listed := identity.Kinds[kind]; !listed {
				unknown = append(unknown, fmt.Errorf("%s: %q is not in identity.Kinds", c.places.Position(call.at), kind))
			}
		}
		if call.name != "Ready" {
			kinds = append(kinds, given...)
		}
	}
	return kinds, unknown
}

func TestKindsAreFixed(t *testing.T) {
	t.Parallel()
	t.Run("in the source", func(t *testing.T) {
		t.Parallel()
		code, err := tellingSource()
		require.NoError(t, err)
		sent, unknown := code.sent()
		assert.Empty(t, unknown)
		for kind := range identity.Kinds {
			assert.Contains(t, sent, kind, "nothing sends it")
		}
	})
	t.Run("in the list", func(t *testing.T) {
		t.Parallel()
		reaches := []identity.GoesTo{
			identity.ToTyped, identity.ToOwn, identity.ToAll, identity.ToThat, identity.ToPlace, identity.ToHumanOrAdmins, identity.ToAdmins,
		}
		always := []identity.GoesTo{identity.ToTyped, identity.ToOwn, identity.ToAll}
		for name, kind := range identity.Kinds {
			assert.Contains(t, []string{byMail, byText}, kind.Channel, name)
			assert.Contains(t, reaches, kind.GoesTo, name)
			if kind.Channel == byText {
				assert.Equal(t, identity.ToTyped, kind.GoesTo, "%s: a phone gets nothing but what is asked for there", name)
			}
			if slices.Contains(kind.Required, "code") || slices.Contains(kind.Required, "link") || slices.Contains(always, kind.GoesTo) {
				assert.False(t, kind.MayStop, "%s: no project may stop it", name)
			}
		}
	})

	// What the first of these finds is only as good as how it reads.
	for name, c := range map[string]struct {
		source  string
		want    []string
		unknown string
	}{
		"a text":                    {source: `func f() { s.Tell(ctx, "way_added", about) }`, want: []string{"way_added"}},
		"the name of a text":        {source: `const added = "way_added"; func f() { s.Now(ctx, added, about, nil) }`, want: []string{"way_added"}},
		"it only asks":              {source: `func f() { s.Ready(ctx, "invitation") }`},
		"another method":            {source: `func f() { time.Now(); probe.Ready(ctx); apps.Tell(ctx) }`},
		"a kind that is not listed": {source: `func f() { s.Tell(ctx, "newsletter", about) }`, want: []string{"newsletter"}, unknown: "newsletter"},
		"a variable":                {source: `func f() { kind := "way_added"; s.Tell(ctx, kind, about) }`, unknown: "constant"},
		"a field":                   {source: `func f() { s.Tell(ctx, row.kind, about) }`, unknown: "constant"},
		"an answer":                 {source: `func f() { s.Tell(ctx, pick(), about) }`, unknown: "constant"},
		"outside a function":        {source: `var kind = pick(); var told = s.Tell(ctx, kind, about)`, unknown: "constant"},
		"a parameter that two callers fill": {
			source: `
				func (s *Service) tell(ctx context.Context, name, kind string) { s.teller.Tell(ctx, kind, about) }
				func (s *Service) add(ctx context.Context) { s.tell(ctx, "one", "way_added") }
				func (s *Service) drop(ctx context.Context) { s.tell(ctx, "one", "way_removed") }`,
			want: []string{"way_added", "way_removed"},
		},
		"a parameter that one of them fills with a variable": {
			source: `
				func (s *Service) tell(ctx context.Context, kind string) { s.teller.Tell(ctx, kind, about) }
				func (s *Service) add(ctx context.Context) { s.tell(ctx, "way_added") }
				func (s *Service) drop(ctx context.Context) { s.tell(ctx, row.kind) }`,
			unknown: "constant",
		},
		"a parameter that goes through two functions": {
			source: `
				func tell(kind string) { teller.Tell(ctx, kind, about) }
				func soon(kind string) { tell(kind); soon(kind) }
				func add() { soon("way_added") }`,
			want: []string{"way_added"},
		},
		"a parameter that nobody fills": {source: `func tell(kind string) { teller.Tell(ctx, kind, about) }`, unknown: "constant"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code := newTellingTree()
			require.NoError(t, code.read("one/one.go", "package one\n"+c.source))
			sent, unknown := code.sent()
			assert.Equal(t, c.want, sent)
			if c.unknown == "" {
				assert.Empty(t, unknown)
				return
			}
			require.Len(t, unknown, 1)
			assert.ErrorContains(t, unknown[0], c.unknown)
		})
	}
}

func TestOnlyMessageSends(t *testing.T) {
	t.Parallel()
	carriers := []string{
		"message/now.go", "message/send.go", "message/texts.go",
		"observability/clients.go",          // the trace around each
		"service/project_email_delivery.go", // the relay of the project a message is of
		"ways/texts.go",                     // the carriers of its texts
	}

	code, err := tellingSource()
	require.NoError(t, err)
	// A relay and a carrier are asked with Send(ctx, message), and a project's phones with one of the other two.
	takes := map[string]int{"Send": 2, "Text": 4, "App": 4}
	sends := map[string]bool{}
	for _, call := range code.calls {
		if n, is := takes[call.name]; is && len(call.args) == n {
			sends[call.file] = true
		}
	}
	for file := range sends {
		assert.Contains(t, carriers, file, "it sends by itself, and is to tell people by identity.Teller")
	}
	for _, file := range carriers {
		assert.Contains(t, sends, file, "it sends no more, so it is to go from the list here")
	}
}
