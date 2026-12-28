package apps

import (
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// endsModule is what the path of a package of this module begins with, and endsRoot where the module lies from here.
const (
	endsModule = "github.com/elloloop/identity/"
	endsRoot   = "../.."
)

// endsGives are the functions that write one of the tables an app session hangs on and end nothing, each with why
// nothing is taken away by it.
var endsGives = map[string]string{
	"account.Service.bringBack: users": "It gives an account back. Its sessions ended when it went out of use.",
	"account.Service.callOff: users":   "It gives an account back that waited to be deleted.",
	"account.Service.changeLocked: users": "A name, a picture, a limit or a market opens no app. The role in the " +
		"project does, and setRole asks the apps again.",
	"account.Service.deleteLocked: users": "close ended the places and the sessions before. The other caller " +
		"deletes only accounts nobody was in yet.",
	"account.Service.issue: users": "Nobody signs in with the address that the project issues, and no app opens by " +
		"it.",
	"account.Service.NextSetup: users": "It counts the set-up links of an account, so that older ones end. No " +
		"session hangs on them.",
	"account.Service.SetUp: users": "It opens an account that nobody was in yet.",
	"account.Service.StartAgain: users": "Its one caller, the reset by a company, ended every session of the " +
		"account just before.",
	"account.Service.Wrong: users": "Wrong passwords shut the next sign-in for a while. Who is in stays in, or a " +
		"stranger who guesses would put them out.",
	"apps.Service.newSecretFor: oidc_clients": "A new secret shuts the app's own calls with the old one. Who is " +
		"inside was let in by the app's lines, which stay.",
	"apps.Service.saveApp: app_access": "change puts everybody out in the same transaction. The others make a new " +
		"app, where nobody is inside.",
	"apps.Service.saveApp: apps": "change puts everybody out in the same transaction. The others make a new app, " +
		"where nobody is inside.",
	"apps.Service.word: apps": "It writes when an app was last told, and since when that fails.",
	"family.Service.moveHeld: users": "The two that switch an account off, Deactivate and shutUncovered, end its " +
		"sessions themselves. The others open it.",
	"gate.Service.settleFirst: users": "It makes the first admin of the platform, in the transaction that makes the " +
		"account.",
	"member.Service.GuestsEnd: tenant_memberships": "It writes a day to come. The door is shut from that day, and " +
		"SweepEnded ends the place and what it opened.",
	"member.Service.rewrite: tenant_memberships": "Its callers that take a place or a role away end what it opened, " +
		"or ask the apps again. The others write an address or an end to come, or give a place back.",
	"nonhuman.Service.Reactivate: users": "It gives an identity back that was switched off.",
	"nonhuman.Service.SetRole: users":    "A non-human identity is let into no app.",
	"session.Service.Joined: session_proofs": "It has the proofs of one name count as those of the name it became one " +
		"with, and takes none away.",
	"session.Service.SweepOld: sessions":       "It deletes rows of sessions that ended.",
	"tenant.Service.ChangeGroup: groups":       "It writes the name of a group. Who may open an app hangs on its id.",
	"tenant.Service.changeTenantGroup: groups": "It writes the name of a group. Who may open an app hangs on its id.",
	"tenant.Service.claimLatent: tenants":      "It gives a company its first owner.",
	"tenant.Service.Leaves: tenant_rules": "It is told that a place ended or changed its role, and its callers end " +
		"the place or ask the apps again.",
	"tenant.Service.RemoveTenantGroup: groups": "It is refused while an app, a program or the company's rule names " +
		"the group.",
	"tenant.Service.turn: tenants": "Suspend ends what was opened there in the same transaction, and Restore gives.",
}

// An app session stays open for hours, and whoever lets somebody in is asked only when it begins. So whatever takes
// from somebody what their app was opened by has to end the app session, in the transaction that takes it.
func TestEveryWriterEndsWhatHungOnIt(t *testing.T) {
	t.Parallel()
	source := endsReading()
	var services []string
	for _, root := range []string{"internal", "cmd"} {
		services = append(services, endsPackages(t, root)...)
	}
	services = slices.DeleteFunc(services, func(path string) bool { return path == endsModule+"internal/store" })
	found := source.writers(t, endsModule+"internal/store", services)
	require.Greater(t, len(found), 40, "the source is not read as it should be")

	used := map[string]bool{}
	for _, writer := range found {
		if writer.ends {
			continue
		}
		_, gives := endsGives[writer.String()]
		assert.True(t, gives, "%s writes that table by %s, and what was opened by it stays open. Call Recheck or End of the "+
			"apps, or one of identity.Ending, in the same transaction. Where it takes nothing from anybody, put it into "+
			"endsGives with why.", writer, strings.Join(writer.by, " and "))
		used[writer.String()] = true
	}
	for writer, why := range endsGives {
		assert.True(t, used[writer], "%s is in endsGives, but it ends what it has to or writes that table no more", writer)
		assert.NotEmpty(t, why, writer)
	}
}

// What the test above finds in a package where it is known what is wrong.
func TestAWriterThatEndsNothingIsFound(t *testing.T) {
	t.Parallel()
	const made = endsModule + "internal/apps/testdata/ends/"
	var forgets, ends []string
	for _, writer := range endsReading().writers(t, made+"store", []string{made + "groups"}) {
		if writer.ends {
			ends = append(ends, writer.String())
		} else {
			forgets = append(forgets, writer.String())
		}
	}
	assert.Equal(t, []string{"groups.Service.Forgets: group_memberships", "groups.Service.Lists: users"}, forgets)
	assert.Equal(t, []string{"groups.Service.takes: group_memberships"}, ends)
}

// endsWriter is a function outside the store that writes a table an app session hangs on.
type endsWriter struct {
	name, table string
	// by are the functions of the store it writes it with.
	by []string
	// ends says that an app session ends by it, or by all that call it in its package.
	ends bool
}

func (w endsWriter) String() string { return w.name + ": " + w.table }

// writers are the functions of some packages that write with the package storing a table an app session hangs on, in
// the order of their names.
func (s *endsSource) writers(t *testing.T, storing string, packages []string) []endsWriter {
	t.Helper()
	kept := s.load(t, storing).tables()
	require.NotEmpty(t, kept)
	enders := s.enders(t)
	var found []endsWriter
	for _, path := range packages {
		found = append(found, s.load(t, path).writers(kept, enders)...)
	}
	slices.SortFunc(found, func(a, b endsWriter) int { return strings.Compare(a.String(), b.String()) })
	return found
}

// enders are the functions that end what somebody's session or place opened.
func (s *endsSource) enders(t *testing.T) []*types.Func {
	t.Helper()
	var found []*types.Func
	for _, of := range []struct {
		path, name string
		methods    []string
	}{
		{"internal/apps", "Service", []string{"End", "Recheck", "shut"}},
		{"internal/identity", "Ending", []string{"Session", "Sessions", "Unproved"}},
	} {
		named := s.load(t, endsModule+of.path).types.Scope().Lookup(of.name)
		require.NotNil(t, named, of.name)
		for _, method := range of.methods {
			object, _, _ := types.LookupFieldOrMethod(named.Type(), true, named.Pkg(), method)
			function, ok := object.(*types.Func)
			require.True(t, ok, method)
			found = append(found, function)
		}
	}
	return found
}

// endsSource reads packages of this module from their source. What they import from outside is not read, so a type
// from there is of no kind, and any two of those count as the same.
type endsSource struct {
	files *token.FileSet
	read  map[string]*endsPackage
}

// endsPackage is a package that was read. uses are the functions and constants that each of its functions names.
type endsPackage struct {
	types *types.Package
	info  *types.Info
	order []*types.Func
	body  map[*types.Func]*ast.FuncDecl
	uses  map[*types.Func][]types.Object
}

func endsReading() *endsSource {
	return &endsSource{files: token.NewFileSet(), read: map[string]*endsPackage{}}
}

// endsPackages are the paths of the packages in a folder of this module.
func endsPackages(t *testing.T, root string) []string {
	t.Helper()
	var found []string
	require.NoError(t, filepath.WalkDir(filepath.Join(endsRoot, root), func(at string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case !entry.IsDir():
			return nil
		case entry.Name() == "testdata":
			return filepath.SkipDir
		}
		names, err := endsFiles(at)
		if err != nil || len(names) == 0 {
			return err
		}
		inside, err := filepath.Rel(endsRoot, at)
		if err != nil {
			return err
		}
		found = append(found, endsModule+filepath.ToSlash(inside))
		return nil
	}))
	return found
}

// endsFiles are the files a build takes from a folder.
func endsFiles(folder string) ([]string, error) {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		built, err := build.Default.MatchFile(folder, entry.Name())
		if err != nil {
			return nil, err
		}
		if built {
			names = append(names, filepath.Join(folder, entry.Name()))
		}
	}
	return names, nil
}

func (s *endsSource) load(t *testing.T, path string) *endsPackage {
	t.Helper()
	_, err := s.Import(path)
	require.NoError(t, err)
	return s.read[path]
}

// Import returns a package of this module, for those that import it.
func (s *endsSource) Import(path string) (*types.Package, error) {
	if p, read := s.read[path]; read {
		return p.types, nil
	}
	inside, ours := strings.CutPrefix(path, endsModule)
	if !ours || strings.HasPrefix(inside, "gen/") {
		return nil, errors.New("what is not of this module is not read")
	}
	names, err := endsFiles(filepath.Join(endsRoot, filepath.FromSlash(inside)))
	if err != nil {
		return nil, err
	}
	parsed := make([]*ast.File, len(names))
	for i, name := range names {
		if parsed[i], err = parser.ParseFile(s.files, name, nil, parser.SkipObjectResolution); err != nil {
			return nil, err
		}
	}
	p := &endsPackage{
		info: &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}},
		body: map[*types.Func]*ast.FuncDecl{}, uses: map[*types.Func][]types.Object{},
	}
	// There is always an error, as not every import is read. What it finds out about the rest stands.
	reading := types.Config{Importer: s, Error: func(error) {}}
	p.types, _ = reading.Check(path, s.files, parsed, p.info)
	for _, file := range parsed {
		for _, one := range file.Decls {
			if declared, ok := one.(*ast.FuncDecl); ok && declared.Body != nil {
				p.keep(declared)
			}
		}
	}
	s.read[path] = p
	return p.types, nil
}

// keep reads what one function names. A function without a name of its own belongs to the one it stands in.
func (p *endsPackage) keep(declared *ast.FuncDecl) {
	function, ok := p.info.Defs[declared.Name].(*types.Func)
	if !ok {
		return
	}
	p.order, p.body[function] = append(p.order, function), declared
	ast.Inspect(declared.Body, func(node ast.Node) bool {
		name, ok := node.(*ast.Ident)
		if !ok {
			return true
		}
		switch object := p.info.Uses[name].(type) {
		case *types.Func:
			p.uses[function] = append(p.uses[function], object.Origin())
		case *types.Const:
			p.uses[function] = append(p.uses[function], object)
		}
		return true
	})
}

// closed returns what every function of a package has of its own and by the functions of the package it names, however
// far down.
func (p *endsPackage) closed(own func(*types.Func) map[string]bool) map[*types.Func]map[string]bool {
	has := make(map[*types.Func]map[string]bool, len(p.order))
	for _, function := range p.order {
		has[function] = own(function)
	}
	for grew := true; grew; {
		grew = false
		for _, function := range p.order {
			before := len(has[function])
			for _, used := range p.uses[function] {
				if below, ok := used.(*types.Func); ok {
					maps.Copy(has[function], has[below])
				}
			}
			grew = grew || len(has[function]) > before
		}
	}
	return has
}

var (
	// endsStatement finds a statement that changes or deletes rows, with its table and, of a change, what it sets.
	endsStatement = regexp.MustCompile(`\b(?:UPDATE|DELETE\s+FROM)\s+(\w+)\b(?:\s+(?:AS\s+)?\w+)??(?:\s+SET\b([^;]*?)(?:\sWHERE\b|\sFROM\b|$))?`)
	// endsOver finds a table that is written over where the row is there already.
	endsOver = regexp.MustCompile(`(?s)(?:INSERT\s+INTO\s+|^|…)(\w+)\b.*\bDO\s+UPDATE\b`)
	// endsState finds the columns of an account and of a company that say what it may.
	endsState = regexp.MustCompile(`\b(?:role|status)\s*=|…`)

	// endsTables are the tables an app session hangs on. Of the last two only their state matters.
	endsTables = map[string]bool{
		"sessions": true, "session_proofs": true, "tenant_memberships": true, "tenant_rules": true, "groups": true,
		"group_memberships": true, "oidc_clients": true, "apps": true, "app_access": true, "users": true, "tenants": true,
	}
)

// endsWritten are the tables an app session hangs on that a text of SQL changes or deletes from. What stands between
// two pieces of it that the source does not say is a "…".
func endsWritten(sql string) map[string]bool {
	written := map[string]bool{}
	for _, statement := range endsStatement.FindAllStringSubmatch(sql, -1) {
		table, sets := statement[1], statement[2]
		if !endsTables[table] || (table == "users" || table == "tenants") && sets != "" && !endsState.MatchString(sets) {
			continue
		}
		written[table] = true
	}
	for _, over := range endsOver.FindAllStringSubmatch(sql, -1) {
		if endsTables[over[1]] {
			written[over[1]] = true
		}
	}
	return written
}

// tables are the tables an app session hangs on that each function of a package changes or deletes from.
func (p *endsPackage) tables() map[*types.Func]map[string]bool {
	return p.closed(func(function *types.Func) map[string]bool { return endsWritten(p.sql(function)) })
}

// sql is every text in a function, in order, with a "…" between two of them. A constant stands where it is named.
func (p *endsPackage) sql(function *types.Func) string {
	var texts []string
	ast.Inspect(p.body[function].Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.BasicLit:
			if node.Kind == token.STRING {
				texts = append(texts, constant.StringVal(constant.MakeFromLiteral(node.Value, node.Kind, 0)))
			}
		case *ast.Ident:
			if named, ok := p.info.Uses[node].(*types.Const); ok && named.Val().Kind() == constant.String {
				texts = append(texts, constant.StringVal(named.Val()))
			}
		}
		return true
	})
	return strings.Join(texts, "…")
}

// writers are the functions of a package that name one of the store's that writes, once for each table.
func (p *endsPackage) writers(kept map[*types.Func]map[string]bool, enders []*types.Func) []endsWriter {
	ending := p.closed(func(function *types.Func) map[string]bool {
		for _, used := range p.uses[function] {
			if slices.ContainsFunc(enders, func(ender *types.Func) bool { return endsSame(used, ender) }) {
				return map[string]bool{"ends": true}
			}
		}
		return map[string]bool{}
	})
	var found []endsWriter
	for _, function := range p.order {
		by := map[string][]string{}
		for _, used := range p.uses[function] {
			for writer, tables := range kept {
				if !endsStored(used, writer) {
					continue
				}
				for table := range tables {
					by[table] = append(by[table], endsName(writer))
				}
			}
		}
		for table, writers := range by {
			slices.Sort(writers)
			found = append(found, endsWriter{
				name: endsName(function), table: table, by: slices.Compact(writers),
				ends: p.ends(function, ending, map[*types.Func]bool{}),
			})
		}
	}
	return found
}

// ends says whether a function ends app sessions, or leaves it to those that call it, who all do. Who calls one with a
// name for other packages is not known here, so that one has to end them itself.
func (p *endsPackage) ends(function *types.Func, ending map[*types.Func]map[string]bool, asked map[*types.Func]bool) bool {
	if len(ending[function]) > 0 {
		return true
	}
	if function.Exported() || asked[function] {
		return false
	}
	asked[function] = true
	called := false
	for _, caller := range p.order {
		if caller == function || !slices.Contains(p.uses[caller], types.Object(function)) {
			continue
		}
		if called = p.ends(caller, ending, asked); !called {
			return false
		}
	}
	return called
}

// endsStored says whether a name means a function of the store: that one itself, or the method of an interface that
// its type stands for.
func endsStored(used types.Object, writer *types.Func) bool {
	if used == types.Object(writer) {
		return true
	}
	if !endsSame(used, writer) {
		return false
	}
	asked, ok := endsReceiver(used.(*types.Func)).Underlying().(*types.Interface)
	return ok && types.Implements(types.NewPointer(endsReceiver(writer)), asked)
}

// endsSame says whether a name means a method like another one, by what it is called, what it takes and what it returns.
func endsSame(used types.Object, method *types.Func) bool {
	function, ok := used.(*types.Func)
	return ok && function.Name() == method.Name() && endsReceiver(function) != nil && endsReceiver(method) != nil &&
		types.Identical(function.Signature(), method.Signature())
}

// endsReceiver is the type a method belongs to, or nil for a function that is no method.
func endsReceiver(function *types.Func) types.Type {
	receiver := function.Signature().Recv()
	if receiver == nil {
		return nil
	}
	if pointer, ok := types.Unalias(receiver.Type()).(*types.Pointer); ok {
		return pointer.Elem()
	}
	return receiver.Type()
}

// endsName is a function as somebody looks for it: its package, its type and its name.
func endsName(function *types.Func) string {
	name := path.Base(function.Pkg().Path()) + "."
	if named, ok := endsReceiver(function).(*types.Named); ok {
		name += named.Obj().Name() + "."
	}
	return name + function.Name()
}

func TestWhatAStatementWrites(t *testing.T) {
	t.Parallel()
	for sql, tables := range map[string][]string{
		`UPDATE sessions s SET ended_why = $3 FROM held WHERE s.sid = held.sid`:                       {"sessions"},
		`DELETE FROM groups WHERE id = $1`:                                                            {"groups"},
		`WITH gone AS (DELETE FROM app_access WHERE who = $1) UPDATE apps SET kind = $2 WHERE id = 1`: {"app_access", "apps"},
		`UPDATE users AS u SET status = 'suspended' WHERE id = $1`:                                    {"users"},
		`UPDATE users SET … , updated_at_ms = $3 WHERE id = $1`:                                       {"users"},
		`UPDATE users SET name = $2 WHERE id = $1 AND role = 'admin'`:                                 {},
		`UPDATE tenants SET name = $2 WHERE status = 'active'`:                                        {},
		`UPDATE tenants SET status = $2`:                                                              {"tenants"},
		`DELETE FROM users WHERE id = $1`:                                                             {"users"},
		`SELECT id FROM sessions FOR UPDATE`:                                                          {},
		`INSERT INTO app_access (who) VALUES ($1)`:                                                    {},
		`INSERT INTO app_access (who) VALUES ($1) ON CONFLICT (id) DO UPDATE SET who = $1`:            {"app_access"},
		"apps…\nON CONFLICT (project_id, client_id) DO UPDATE SET kind = EXCLUDED.kind":               {"apps"},
	} {
		assert.Equal(t, tables, append([]string{}, slices.Sorted(maps.Keys(endsWritten(sql)))...), fmt.Sprintf("%q", sql))
	}
}
