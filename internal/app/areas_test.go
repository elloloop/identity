package app

import (
	"context"
	"errors"
	"go/ast"
	"maps"
	"net"
	"net/netip"
	"os"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"

	"github.com/elloloop/identity/internal/config"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/passkeys"
	"github.com/elloloop/identity/pkg/sms"
)

// areasModule is what the path of every package of this repository begins with.
const areasModule = "github.com/elloloop/identity/"

// areasGiven is what a host brings to a server whose areas are made, and no more. Its stores answer nobody: a maker that
// asks one stops the test.
func areasGiven(t *testing.T) Deps {
	t.Helper()
	deps := hostGiven(t)
	cfg := deps.Config
	cfg.DefaultProjectID, cfg.DeveloperProjectID, cfg.StaffProjectID = "main-project", "console-project", "staff-project"
	keys, err := passkeys.NewWebAuthnService(passkeys.Config{
		RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin,
	})
	require.NoError(t, err)
	deps.Passkeys = keys
	deps.MeterProvider = metricnoop.NewMeterProvider() // The one of the process would count two servers as one.
	deps.Clock = func() time.Time { return hostTime }
	deps.DNSResolver = areasOutside{asked: &atomic.Int64{}} // The one of Go is one for the process, too.
	deps.Repo = struct{ service.Repository }{}
	deps.ControlPlaneStore = struct {
		service.ControlPlaneProjectStore
	}{}
	deps.TenantStore = struct{ service.TenantStore }{}
	deps.ProjectMemberStore = struct{ service.ProjectMemberStore }{}
	deps.ProjectScopes = struct{ service.ProjectScopeReader }{}
	deps.ActiveProjects = struct{ service.ActiveProjectStore }{}
	deps.UpgradeSteps = struct{ service.UpgradeStepStore }{}
	deps.NativeProducts = struct{ service.NativeProductStore }{}
	return deps
}

// areasEverything switches on whatever a host may, so that nothing an area can be handed is left out.
func areasEverything(deps *Deps) {
	deps.Config.ConsoleEnabled, deps.Config.SCIMEnabled, deps.Config.NonHumanIdentitiesEnabled = true, true, true
	deps.Config.WebhooksEnabled = true
	deps.Config.RevocationMode = config.RevocationModeSession
	deps.Config.NativeOAuthEnabled, deps.NativeOAuthVerifier = true, &oauth.NativeVerifier{}
}

// areasNoDatabase is a database that nobody reaches. It counts whoever tries.
func areasNoDatabase(t *testing.T) (*store.DB, *atomic.Int64) {
	t.Helper()
	tried := &atomic.Int64{}
	cfg, err := pgxpool.ParseConfig("postgres://nobody@192.0.2.1/none?sslmode=disable")
	require.NoError(t, err)
	cfg.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		tried.Add(1)
		return nil, errors.New("this database is not to be asked")
	}
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return store.New(pool), tried
}

// areasUpTo makes the areas of a server over a database, up to and with the one of a name, or every one for "".
func areasUpTo(t *testing.T, deps Deps, db *store.DB, last string) (*host, *areas) {
	t.Helper()
	h, err := hostOf(deps, db)
	require.NoError(t, err)
	a := &areas{}
	for _, m := range makersOf(t.Context(), deps) {
		require.NoError(t, m.make(h, a), m.name)
		if m.name == last {
			return h, a
		}
	}
	require.Empty(t, last, "no maker has this name")
	return h, a
}

// areasMade makes every area of a server that has no database, from areasGiven changed by change.
func areasMade(t *testing.T, change ...func(*Deps)) (*host, *areas) {
	t.Helper()
	deps := areasGiven(t)
	for _, c := range change {
		c(&deps)
	}
	db, _ := areasNoDatabase(t)
	h, err := hostOf(deps, db)
	require.NoError(t, err)
	a, err := makeAreas(t.Context(), deps, h)
	require.NoError(t, err)
	return h, a
}

// areasMakes says that a maker fills the place of its name and no other, and only once.
func areasMakes(t *testing.T, h *host, a *areas, name string, makes func(*host, *areas) error) {
	t.Helper()
	before := a.missing()
	require.Contains(t, before, name)
	require.NoError(t, makes(h, a))
	assert.Equal(t, slices.DeleteFunc(before, func(place string) bool { return place == name }), a.missing())
	assert.EqualError(t, makes(h, a), name+" is made twice")
}

// areasStanding returns the Service in each place by the name of the place.
func areasStanding(a *areas) map[string]reflect.Value {
	standing := map[string]reflect.Value{}
	places := reflect.ValueOf(a).Elem()
	for i := range places.NumField() {
		standing[places.Type().Field(i).Name] = places.Field(i).Field(0).Elem()
	}
	return standing
}

// areasFields lists by name what a Service holds. What it keeps in its Deps counts as held by itself.
func areasFields(area reflect.Value) map[string]reflect.Value {
	fields := map[string]reflect.Value{}
	for i := range area.NumField() {
		if field := area.Field(i); field.Type().Name() == "Deps" {
			maps.Copy(fields, areasFields(field))
		} else {
			fields[area.Type().Field(i).Name] = field
		}
	}
	return fields
}

// areasNeed is a part an area is handed: the interface the area knows it by, and what stands there.
type areasNeed struct{ declared, by string }

// areasNeeds lists by field the parts a Service was handed that this repository declares an interface for.
func areasNeeds(area reflect.Value) map[string]areasNeed {
	needs := map[string]areasNeed{}
	for name, field := range areasFields(area) {
		asked, parts := field.Type(), []reflect.Value{field}
		if asked.Kind() == reflect.Slice {
			asked, parts = asked.Elem(), nil
			for i := range field.Len() {
				parts = append(parts, field.Index(i))
			}
		}
		if asked.Kind() != reflect.Interface || !strings.HasPrefix(asked.PkgPath(), areasModule+"internal/") {
			continue
		}
		if !ast.IsExported(asked.Name()) { // What a service makes for itself is nobody's to hand it.
			continue
		}
		var by []string
		for _, part := range parts {
			if part.IsNil() {
				by = append(by, "nobody")
				continue
			}
			by = append(by, areasName(part.Elem().Type()))
		}
		needs[name] = areasNeed{
			declared: strings.TrimPrefix(asked.PkgPath(), areasModule) + "." + asked.Name(),
			by:       strings.Join(by, ", "),
		}
	}
	return needs
}

// areasName is how README.md calls a type: its package and its name. A place is called by the Service in it.
func areasName(t reflect.Type) string {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	places := reflect.TypeFor[areas]()
	for i := range places.NumField() {
		if place := places.Field(i).Type; place == t {
			t = place.Field(0).Type.Elem()
			break
		}
	}
	return path.Base(t.PkgPath()) + "." + t.Name()
}

// areasNames calls each of several parts as README.md does.
func areasNames[P any](parts []P) string {
	names := make([]string, 0, len(parts))
	for _, part := range parts {
		names = append(names, areasName(reflect.TypeOf(part)))
	}
	return strings.Join(names, ", ")
}

// areasRow is one row of the table in README.md: a package, its interfaces, and who serves them.
var areasRow = regexp.MustCompile("(?m)^\\| `(internal/[^`]+)` \\| (`[^|]+`) \\| ([^|]+) \\|$")

// areasTable reads who serves each interface as README.md says it.
func areasTable(t *testing.T) map[string]string {
	t.Helper()
	text, err := os.ReadFile("README.md")
	require.NoError(t, err)
	table := map[string]string{}
	for _, row := range areasRow.FindAllStringSubmatch(string(text), -1) {
		for _, name := range strings.Split(row[2], ", ") {
			table[row[1]+"."+strings.Trim(name, "`")] = row[3]
		}
	}
	require.Greater(t, len(table), 100, "the table was not read")
	return table
}

// areasHeld lists by its address whatever the areas of a server hold that two servers could share.
func areasHeld(a *areas) map[uintptr]string {
	held := map[uintptr]string{}
	for place, area := range areasStanding(a) {
		for name, field := range areasFields(area) {
			areasHold(held, field, place+"."+name)
		}
	}
	// Which rule each call has is written once for the process, and nobody changes it.
	delete(held, reflect.ValueOf(identity.Asks).Pointer())
	return held
}

func areasHold(held map[uintptr]string, v reflect.Value, name string) {
	switch v.Kind() {
	case reflect.Interface:
		if !v.IsNil() {
			areasHold(held, v.Elem(), name)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			areasHold(held, v.Field(i), name+"."+v.Type().Field(i).Name)
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Interface {
			for i := range v.Len() {
				areasHold(held, v.Index(i), name)
			}
		}
	case reflect.Pointer:
		if !v.IsNil() && v.Type().Elem().Size() > 0 { // Everything without a size has one address.
			held[v.Pointer()] = name
		}
	case reflect.Map, reflect.Chan:
		if !v.IsNil() {
			held[v.Pointer()] = name
		}
	default: // Texts and numbers are copies, and a func has no address that is its own.
	}
}

// areasOutside is everything outside the server. It answers nobody, and counts whoever asks.
type areasOutside struct{ asked *atomic.Int64 }

var errAreasOutside = errors.New("nobody outside is to be asked")

func (o areasOutside) LookupTXT(context.Context, string) ([]string, error) {
	o.asked.Add(1)
	return nil, errAreasOutside
}

func (o areasOutside) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	o.asked.Add(1)
	return nil, errAreasOutside
}

// areasPost carries mail nowhere.
type areasPost struct{ areasOutside }

func (p areasPost) Send(context.Context, email.Message) error {
	p.asked.Add(1)
	return errAreasOutside
}

// areasPhones carries texts nowhere.
type areasPhones struct{ areasOutside }

func (p areasPhones) Send(context.Context, sms.Message) error {
	p.asked.Add(1)
	return errAreasOutside
}

func TestMakeAreas(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*Deps){
		"a host that says no more than it must": func(*Deps) {},
		"a host that switched everything on":    areasEverything,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, a := areasMade(t, change)
			assert.Empty(t, a.missing())
			for place, area := range areasStanding(a) {
				clock := area.FieldByName("now")
				require.True(t, clock.IsValid(), "%s reads no clock", place)
				assert.Equal(t, reflect.ValueOf(h.now).Pointer(), clock.Pointer(), "%s reads another clock", place)
			}
		})
	}

	t.Run("one that cannot be made is named", func(t *testing.T) {
		t.Parallel()
		deps := areasGiven(t)
		deps.ActiveProjects = nil
		db, _ := areasNoDatabase(t)
		h, err := hostOf(deps, db)
		require.NoError(t, err)
		a, err := makeAreas(t.Context(), deps, h)
		require.EqualError(t, err, "making kept: the services that go on were not given: ActiveProjects")
		assert.Nil(t, a)
	})

	t.Run("nothing is made after one that failed", func(t *testing.T) {
		t.Parallel()
		broken := errors.New("a file of words does not hold")
		var made []string
		err := (&areas{}).fill(nil, []maker{
			{"settings", func(*host, *areas) error { made = append(made, "settings"); return nil }},
			{"words", func(*host, *areas) error { return broken }},
			{"session", func(*host, *areas) error { made = append(made, "session"); return nil }},
		})
		require.EqualError(t, err, "making words: a file of words does not hold")
		require.ErrorIs(t, err, broken)
		assert.Equal(t, []string{"settings"}, made)
	})

	t.Run("each need is served by whom README.md says", func(t *testing.T) {
		t.Parallel()
		h, a := areasMade(t, areasEverything)
		table := areasTable(t)
		company := areasName(reflect.TypeOf(a.connection.Service))
		// Some rows say it in words, as the type is not chosen here or there are several.
		words := map[string]string{
			"the signer of the host":                                             areasName(reflect.TypeOf(h.signer)),
			"the resolver of the host":                                           areasName(reflect.TypeOf(h.records)),
			"the transport of service.NewProjectMailTransport":                   areasName(reflect.TypeOf(h.senders.mailer)),
			"each way of ways.Service, and connection.Service":                   areasNames(a.ways.Provers()) + ", " + company,
			"connect.ProjectGates, then family.Service":                          areasNames(identityconnect.ProjectGates()) + ", family.Service",
			"app.keyed, and app.setupMails for the links that set up an account": "app.keyed",
		}
		for place, area := range areasStanding(a) {
			needs := areasNeeds(area)
			assert.NotEmpty(t, needs, "%s needs nobody", place)
			for field, need := range needs {
				row, there := table[need.declared]
				if !assert.True(t, there, "README.md has no row for %s, which %s.%s is", need.declared, place, field) {
					continue
				}
				if said, inWords := words[row]; inWords {
					row = said
				}
				if place+"."+field == "member.Resets" { // The one the row above names by what it is for.
					row = "app.setupMails"
				}
				assert.Equal(t, row, need.by, "%s.%s is a %s", place, field, need.declared)
			}
		}
	})

	t.Run("two servers in one process share nothing", func(t *testing.T) {
		t.Parallel()
		_, one := areasMade(t, areasEverything)
		_, other := areasMade(t, areasEverything)
		held, too := areasHeld(one), areasHeld(other)
		require.Greater(t, len(held), 100, "what they hold was not found")
		for at, name := range held {
			assert.NotContains(t, too, at, "both have the same %s, which the other one calls %s", name, too[at])
		}
	})
}

// Areas need each other in rings. A maker that asked one of them something would find an empty place, and one that asked
// a table would stop a server that starts before its schema is there.
func TestNoAreaIsCalledWhileTheyAreMade(t *testing.T) {
	t.Parallel()
	db, tried := areasNoDatabase(t)
	outside, projects := areasOutside{asked: &atomic.Int64{}}, 0
	deps := areasGiven(t)
	areasEverything(&deps)
	deps.ProjectResolver = hostFinder{asked: &projects}
	deps.DNSResolver, deps.Outside.Resolver = outside, outside
	deps.EmailTransport, deps.SMSSender = areasPost{outside}, areasPhones{outside}

	h, err := hostOf(deps, db)
	require.NoError(t, err)
	a, err := makeAreas(t.Context(), deps, h)
	require.NoError(t, err)
	require.Empty(t, a.missing())
	assert.Zero(t, tried.Load(), "statements")
	assert.Zero(t, outside.asked.Load(), "calls to the outside")
	assert.Zero(t, projects, "projects")

	t.Run("a call would have been counted", func(t *testing.T) {
		require.Error(t, db.Ping(t.Context()))
		assert.NotZero(t, tried.Load())
		_, err := h.records.LookupTXT(t.Context(), "example.com")
		require.ErrorIs(t, err, errAreasOutside)
		assert.Equal(t, int64(1), outside.asked.Load())
		_, err = h.projects.ResolveByID(t.Context(), "acme-project")
		require.NoError(t, err)
		assert.Equal(t, 1, projects)
	})
}

// The mail that proves an address an account has already is the older calls' to begin, as they are who ask for it. So
// the area of proofs asks those of its own server for it, which stand in their place last of all.
func TestProofsAskTheOlderCalls(t *testing.T) {
	t.Parallel()
	_, a := areasMade(t)
	asked, ok := peopleNeeds[proof.Deps](t, a.proof.Service).Verifier.(verifier)
	require.True(t, ok)
	assert.Same(t, a, asked.a)
}

// areasGreeter is what the areas of TestPut know each other by.
type areasGreeter interface{ Greet() string }

type areasPartNeeds struct {
	Name  string
	Other areasGreeter
	Now   func() int64
}

// areasPart is a small area. It needs another one, as they do.
type areasPart struct{ areasPartNeeds }

func (p *areasPart) Greet() string { return p.Name }

func areasPartOf(needs areasPartNeeds) *areasPart { return &areasPart{needs} }

func TestPut(t *testing.T) {
	t.Parallel()
	now := hostTime.UnixMilli

	t.Run("a ring of two", func(t *testing.T) {
		t.Parallel()
		var places struct{ first, second struct{ *areasPart } }
		require.NoError(t, put("first", &places.first.areasPart, areasPartOf,
			areasPartNeeds{Name: "Alice", Other: &places.second, Now: now}))
		require.NotNil(t, places.first.areasPart)
		require.Nil(t, places.second.areasPart)

		require.NoError(t, put("second", &places.second.areasPart, areasPartOf,
			areasPartNeeds{Name: "Bob", Other: &places.first, Now: now}))
		assert.Equal(t, "Bob", places.first.Other.Greet(), "it was handed out before anybody stood there")
		assert.Equal(t, "Alice", places.second.Other.Greet())
	})

	t.Run("made twice", func(t *testing.T) {
		t.Parallel()
		var place *areasPart
		needs := areasPartNeeds{Name: "Alice", Other: &areasPart{}, Now: now}
		require.NoError(t, put("first", &place, areasPartOf, needs))
		stands := place
		require.EqualError(t, put("first", &place, areasPartOf, needs), "first is made twice")
		assert.Same(t, stands, place)
	})

	for name, tc := range map[string]struct {
		needs areasPartNeeds
		newOf func(areasPartNeeds) *areasPart
		says  string
	}{
		"a need is missing":  {areasPartNeeds{Now: now}, areasPartOf, "nothing serves first: Other"},
		"no clock":           {areasPartNeeds{Other: &areasPart{}}, areasPartOf, "nothing serves first: Now"},
		"neither":            {areasPartNeeds{}, areasPartOf, "nothing serves first: Other, Now"},
		"nothing comes back": {areasPartNeeds{Other: &areasPart{}, Now: now}, func(areasPartNeeds) *areasPart { return nil }, "first was not made"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var place *areasPart
			require.EqualError(t, put("first", &place, tc.newOf, tc.needs), tc.says)
			assert.Nil(t, place)
		})
	}
}

func TestWhole(t *testing.T) {
	t.Parallel()
	type parts struct{ One, Two areasGreeter }
	type mixed struct {
		Name  string
		Other areasGreeter
	}
	type counted struct{ Asked metric.Int64Counter }
	type needs struct {
		Place  areasGreeter
		Table  *areasPart
		Policy func(context.Context) error
		Asks   map[string]identity.Rule
		Wake   chan string
		Gates  []areasGreeter
		Meters parts
		Counts counted
		Host   mixed
		Secret []byte
		Issuer string
		Most   int
		On     bool
		Now    func() int64
	}
	there := &areasPart{}
	all := func() needs {
		return needs{
			Place: there, Table: there, Policy: func(context.Context) error { return nil }, Asks: map[string]identity.Rule{},
			Wake: make(chan string), Gates: []areasGreeter{there}, Meters: parts{there, there},
			Counts: counted{metricnoop.Int64Counter{}}, Secret: []byte(hostSecretKey), Issuer: "https://id.example.com",
			Most: 1, On: true, Now: hostTime.UnixMilli,
		}
	}

	for name, tc := range map[string]struct {
		change func(*needs)
		says   string
	}{
		"all there":                 {func(*needs) {}, ""},
		"an interface that is nil":  {func(n *needs) { n.Place = nil }, "nothing serves mail: Place"},
		"a nil pointer in one":      {func(n *needs) { n.Place = (*areasPart)(nil) }, "nothing serves mail: Place"},
		"a place nobody is in yet":  {func(n *needs) { n.Place = &struct{ *areasPart }{} }, ""},
		"a pointer":                 {func(n *needs) { n.Table = nil }, "nothing serves mail: Table"},
		"a func":                    {func(n *needs) { n.Policy = nil }, "nothing serves mail: Policy"},
		"a map":                     {func(n *needs) { n.Asks = nil }, "nothing serves mail: Asks"},
		"a channel":                 {func(n *needs) { n.Wake = nil }, "nothing serves mail: Wake"},
		"no list of parts":          {func(n *needs) { n.Gates = nil }, "nothing serves mail: Gates"},
		"an empty list of parts":    {func(n *needs) { n.Gates = []areasGreeter{} }, "nothing serves mail: Gates"},
		"a gap in a list of parts":  {func(n *needs) { n.Gates = append(n.Gates, nil) }, "nothing serves mail: Gates"},
		"a gap in a struct of them": {func(n *needs) { n.Meters.Two = nil }, "nothing serves mail: Meters"},
		"nothing that counts":       {func(n *needs) { n.Counts = counted{} }, "nothing serves mail: Counts"},
		"what the host left empty": {
			func(n *needs) { n.Secret, n.Issuer, n.Most, n.On, n.Host = nil, "", 0, false, mixed{} }, "",
		},
		"no clock": {func(n *needs) { n.Now = nil }, "nothing serves mail: Now"},
		"several": {
			func(n *needs) { n.Now, n.Place, n.Gates, n.Secret = nil, nil, nil, nil }, "nothing serves mail: Place, Gates, Now",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			handed := all()
			tc.change(&handed)
			err := whole("mail", handed)
			if tc.says == "" {
				require.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tc.says)
		})
	}

	for name, tc := range map[string]struct {
		needs any
		says  string
	}{
		"an area that has no clock to fill":    {struct{ Place areasGreeter }{there}, "nothing serves mail: Now"},
		"an area with a clock of another form": {struct{ Now func() time.Time }{func() time.Time { return hostTime }}, "nothing serves mail: Now"},
		"no struct":                            {"everything", "mail does not say what it needs"},
		"a pointer to one":                     {new(needs), "mail does not say what it needs"},
		"nothing":                              {nil, "mail does not say what it needs"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.EqualError(t, whole("mail", tc.needs), tc.says)
		})
	}
}

func TestMissing(t *testing.T) {
	t.Parallel()

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		_, a := areasMade(t)
		assert.Empty(t, a.missing())
	})

	t.Run("one", func(t *testing.T) {
		t.Parallel()
		_, a := areasMade(t)
		a.words.Service = nil
		assert.Equal(t, []string{"words"}, a.missing())
		require.EqualError(t, a.fill(nil, nil), "nothing makes words")
	})

	t.Run("several, in the order of the places", func(t *testing.T) {
		t.Parallel()
		_, a := areasMade(t)
		a.proof.Service, a.words.Service = nil, nil
		require.EqualError(t, a.fill(nil, nil), "nothing makes words, proof")
	})

	// A place that somebody adds to areas and forgets in makersOf would answer nobody.
	t.Run("all, and each has its maker", func(t *testing.T) {
		t.Parallel()
		var made []string
		for _, m := range makersOf(t.Context(), Deps{}) {
			made = append(made, m.name)
		}
		made = slices.DeleteFunc(made, func(name string) bool { return name == "kept" }) // It fills h.kept.
		assert.ElementsMatch(t, made, (&areas{}).missing())
	})
}
