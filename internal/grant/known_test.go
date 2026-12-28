package grant

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// knownStatements counts the statements that go to the database.
type knownStatements struct{ n atomic.Int64 }

func (s *knownStatements) into(config *pgxpool.Config) { config.ConnConfig.Tracer = s }

func (s *knownStatements) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	s.n.Add(1)
	return ctx
}

func (*knownStatements) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// of returns how many statements do sends.
func (s *knownStatements) of(do func()) int64 {
	before := s.n.Load()
	do()
	return s.n.Load() - before
}

// knownApp adds an app of the project, as change leaves it, and returns its client id. Its answers go to benchHere.
func knownApp(
	ctx context.Context, t *testing.T, b *bench, name string, change func(client *store.OIDCClient, app *identity.App),
) string {
	t.Helper()
	projectID, id, now := identity.ProjectOf(ctx).ID, identity.NewID(), b.now()
	client := store.OIDCClient{
		ProjectID: projectID, ID: id, Name: name, Type: store.ClientPublic, RedirectURIs: []string{benchHere},
		PostLogoutRedirectURIs: []string{}, Scopes: []string{openID}, RequirePKCE: true,
		AccessTokenSeconds: 300, IDTokenSeconds: 300, Revision: 1, CreatedAtMs: now, UpdatedAtMs: now,
	}
	app := identity.App{
		ProjectID: projectID, ClientID: id, Kind: "oidc", SessionSeconds: 3600, ActsAt: b.everywhere(ctx, t), UpdatedAtMs: now,
	}
	change(&client, &app)
	require.NoError(t, store.NewOIDCClients(b.db).Insert(ctx, client))
	written, err := store.NewApps(b.db).Put(ctx, app)
	require.NoError(t, err)
	require.True(t, written)
	return id
}

// knownOther returns ctx for another project of the same database, with the settings of the bench's own.
func knownOther(ctx context.Context, t *testing.T, b *bench) context.Context {
	t.Helper()
	other, err := b.d.Projects.With(ctx, identity.ProjectOf(storetest.Project(t, b.db)).ID)
	require.NoError(t, err)
	return other
}

// knownHosts are hosts that answer, though with something that is no document of a program.
type knownHosts struct {
	*benchHosts
	broken atomic.Bool
}

func (h *knownHosts) Document(ctx context.Context, address document.Address) (document.Document, int64, error) {
	if h.broken.Load() {
		h.asked.Add(1)
		return document.Document{}, 0, document.ErrDocument
	}
	return h.benchHosts.Document(ctx, address)
}

// knownGone is a host whose caller goes away while it is asked.
type knownGone struct {
	Documents
	leave context.CancelFunc
}

func (h knownGone) Document(ctx context.Context, _ document.Address) (document.Document, int64, error) {
	h.leave()
	return document.Document{}, 0, ctx.Err()
}

func TestProgram(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	b.serves(ctx, t, "tasks", "tasks:read")
	byAddress := b.known(ctx, t, "address", identity.ProgramByAddress)
	registered := b.known(ctx, t, "registered", identity.ProgramByRegistration)
	app := b.known(ctx, t, "app", identity.ProgramByApp)
	other := knownOther(ctx, t, b)

	t.Run("each way of being known", func(t *testing.T) {
		for clientID, way := range map[string]string{
			byAddress: identity.ProgramByAddress, registered: identity.ProgramByRegistration, app: identity.ProgramByApp,
		} {
			p, err := b.program(ctx, clientID)
			require.NoError(t, err)
			require.NotNil(t, p, way)
			assert.Equal(t, clientID, p.ClientID)
			assert.Equal(t, way, p.KnownBy)
			assert.Contains(t, p.RedirectURIs, benchHere)
		}
		assert.Zero(t, b.hosts.asked.Load(), "a program that is known already is asked for nowhere")
	})
	t.Run("another project's", func(t *testing.T) {
		for _, clientID := range []string{byAddress, registered, app} {
			p, err := b.program(other, clientID)
			require.NoError(t, err)
			assert.Nil(t, p, clientID)
		}
	})
	t.Run("the empty id is the zero value and not none", func(t *testing.T) {
		p, err := b.program(ctx, "")
		require.NoError(t, err)
		require.NotNil(t, p)
		assert.Equal(t, known{}, *p)
	})

	for name, c := range map[string]struct {
		clientID string
		why      string
	}{
		"an app that is turned off": {knownApp(ctx, t, b, "off", func(client *store.OIDCClient, _ *identity.App) {
			client.Disabled = true
		}), whyAppOff},
		"an app that acts nowhere": {knownApp(ctx, t, b, "nowhere", func(_ *store.OIDCClient, app *identity.App) {
			app.ActsAt = json.RawMessage(`[]`)
		}), whyActsNowhere},
		"an app there is none of":           {identity.NewID(), whyNoProgram},
		"an address nobody came by":         {"https://nobody.example.com/program.json", whyNoProgram},
		"a registration there is none of":   {identity.RegisteredProgramPrefix + identity.NewID(), whyNoProgram},
		"an id no table can hold":           {"app\x00", whyNoProgram},
		"an id that is no text":             {"app\xff", whyNoProgram},
		"an id that is longer than any are": {strings.Repeat("a", mostIDRunes+1), whyNoProgram},
	} {
		t.Run(name, func(t *testing.T) {
			p, why, err := b.programOrWhy(ctx, c.clientID)
			require.NoError(t, err)
			assert.Nil(t, p)
			assert.Equal(t, c.why, why)
		})
	}
	t.Run("what cannot be read is an error and not none", func(t *testing.T) {
		broken := knownApp(ctx, t, b, "broken", func(_ *store.OIDCClient, app *identity.App) {
			app.ActsAt = json.RawMessage(`{"resource": 1}`)
		})
		_, err := b.program(ctx, broken)
		require.Error(t, err)
	})
}

func TestPrograms(t *testing.T) {
	t.Parallel()
	statements := &knownStatements{}
	b, ctx := newBench(t, statements.into)
	b.serves(ctx, t, "tasks", "tasks:read")
	byAddress := b.known(ctx, t, "address", identity.ProgramByAddress)
	registered := b.known(ctx, t, "registered", identity.ProgramByRegistration)
	app := b.known(ctx, t, "app", identity.ProgramByApp)
	off := knownApp(ctx, t, b, "off", func(client *store.OIDCClient, _ *identity.App) { client.Disabled = true })
	nowhere := knownApp(ctx, t, b, "nowhere", func(_ *store.OIDCClient, app *identity.App) { app.ActsAt = json.RawMessage(`[]`) })

	t.Run("a mix of the three", func(t *testing.T) {
		found, err := b.programs(ctx, []string{app, "", byAddress, off, registered, nowhere, identity.NewID(), "app\x00"})
		require.NoError(t, err)
		require.Len(t, found, 3)
		for _, clientID := range []string{byAddress, registered, app} {
			one, err := b.program(ctx, clientID)
			require.NoError(t, err)
			assert.Equal(t, *one, found[clientID], "one of several is read as one alone")
		}
	})
	t.Run("none asked reads nothing", func(t *testing.T) {
		for _, none := range [][]string{nil, {}, {""}} {
			assert.Zero(t, statements.of(func() {
				found, err := b.programs(ctx, none)
				require.NoError(t, err)
				assert.Empty(t, found)
			}))
		}
	})
	t.Run("two statements for apps, however many", func(t *testing.T) {
		apps := []string{app}
		one := statements.of(func() {
			_, err := b.programs(ctx, apps)
			require.NoError(t, err)
		})
		for _, name := range []string{"second", "third", "fourth", "fifth"} {
			apps = append(apps, b.known(ctx, t, name, identity.ProgramByApp))
		}
		many := statements.of(func() {
			found, err := b.programs(ctx, apps)
			require.NoError(t, err)
			assert.Len(t, found, len(apps))
		})
		assert.Equal(t, one, many)
	})
}

func TestHoldProgram(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	b.serves(ctx, t, "tasks", "tasks:read")

	t.Run("an app that is turned off waits for whoever holds it, and is then off", func(t *testing.T) {
		app := b.known(ctx, t, "app", identity.ProgramByApp)
		held, turnedOff := make(chan struct{}), make(chan error, 1)
		go func() {
			<-held
			_, err := b.db.Exec(ctx, `UPDATE oidc_clients SET disabled = true WHERE project_id = $1 AND id = $2`,
				identity.ProjectOf(ctx).ID, app)
			turnedOff <- err
		}()
		require.NoError(t, b.db.InTx(ctx, func(tx context.Context) error {
			p, err := b.holdProgram(tx, app)
			if err != nil {
				return err
			}
			assert.NotNil(t, p)
			close(held)
			knownWaits(ctx, t, b, "UPDATE oidc_clients")
			select {
			case err := <-turnedOff:
				assert.Fail(t, "nobody waited for whoever holds the app", "%v", err)
			default:
			}
			return nil
		}))
		require.NoError(t, <-turnedOff)
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			p, err := b.holdProgram(ctx, app)
			assert.Nil(t, p)
			return err
		}))
	})
	t.Run("a program, and none", func(t *testing.T) {
		program := b.known(ctx, t, "program", identity.ProgramByAddress)
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			p, err := b.holdProgram(ctx, program)
			if err != nil {
				return err
			}
			if assert.NotNil(t, p) {
				assert.Equal(t, program, p.ClientID)
			}
			none, err := b.holdProgram(ctx, "https://nobody.example.com/program.json")
			assert.Nil(t, none)
			return err
		}))
	})
	t.Run("outside a transaction nothing is held", func(t *testing.T) {
		_, err := b.holdProgram(ctx, b.known(ctx, t, "outside", identity.ProgramByAddress))
		require.Error(t, err)
	})
}

// knownWaits returns once a statement that begins like this waits for a row that somebody holds. ctx is of no
// transaction, as one sees who waits only as it was when it first looked.
func knownWaits(ctx context.Context, t *testing.T, b *bench, statement string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for {
		var waits bool
		err := b.db.InTx(ctx, func(ctx context.Context) error {
			// What a session does is shown to the role that signed in, and not to one that was taken on after.
			if _, err := b.db.Exec(ctx, "SET LOCAL ROLE NONE"); err != nil {
				return err
			}
			return b.db.QueryRow(ctx, `
				SELECT EXISTS (SELECT 1 FROM pg_stat_activity
					WHERE datname = current_database() AND wait_event_type = 'Lock' AND ltrim(query, E' \t\n') LIKE $1 || '%')`,
				statement).Scan(&waits)
		})
		require.NoError(t, err, "nobody waits")
		if waits {
			return
		}
	}
}

func TestOfProgram(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		row  identity.Program
		want known
	}{
		"known by its address": {
			identity.Program{
				ProjectID: "project", ClientID: "https://code.example.com/program.json", KnownBy: identity.ProgramByAddress,
				Name: "Code", Host: "code.example.com", RedirectURIs: []string{benchHere}, AuthMethod: AuthKeys,
				Keys: json.RawMessage(`[{}]`), KeysURL: "https://code.example.com/keys.json", ShowsCodes: true,
				ReadAtMs: 1, GoodUntilMs: 2, SilentSinceMs: 3, FirstSeenAtMs: 4, FirstSeenFrom: benchNetwork, LastUsedAtMs: 5,
			},
			known{
				ClientID: "https://code.example.com/program.json", KnownBy: identity.ProgramByAddress, Name: "Code",
				Host: "code.example.com", RedirectURIs: []string{benchHere}, AuthMethod: AuthKeys,
				Keys: json.RawMessage(`[{}]`), KeysURL: "https://code.example.com/keys.json", ShowsCodes: true,
			},
		},
		"registered itself": {
			identity.Program{
				ProjectID: "project", ClientID: "reg_1", KnownBy: identity.ProgramByRegistration, Name: "Notes",
				RedirectURIs: []string{benchHere}, AuthMethod: AuthNone, ReadAtMs: 1, FirstSeenAtMs: 1,
			},
			known{
				ClientID: "reg_1", KnownBy: identity.ProgramByRegistration, Name: "Notes", RedirectURIs: []string{benchHere},
				AuthMethod: AuthNone,
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, ofProgram(c.row))
		})
	}
}

func TestOfApp(t *testing.T) {
	t.Parallel()
	const mark = "https://marks.example.com/acme.png"
	client := store.OIDCClient{ID: "app", Name: "Reports", Type: store.ClientPublic, RedirectURIs: []string{benchHere}}
	app := identity.App{
		ClientID: "app", LogoURL: mark,
		ActsAt: json.RawMessage(`[{"resource": "https://tasks.example.com", "scopes": ["tasks:read"]}]`),
	}
	want := known{
		ClientID: "app", KnownBy: identity.ProgramByApp, Name: "Reports", LogoURL: mark, RedirectURIs: []string{benchHere},
		ActsAt:     []identity.ProgramReach{{Resource: "https://tasks.example.com", Scopes: []string{"tasks:read"}}},
		AuthMethod: AuthNone,
	}
	marks := []string{"marks.example.com"}

	t.Run("a public one", func(t *testing.T) {
		t.Parallel()
		p, err := ofApp(client, app, marks)
		require.NoError(t, err)
		assert.Equal(t, want, p)
	})
	t.Run("a confidential one", func(t *testing.T) {
		t.Parallel()
		client, want := client, want
		client.Type, client.SecretHash = store.ClientConfidential, "digest"
		want.AuthMethod, want.SecretHash = AuthSecret, "digest"
		p, err := ofApp(client, app, marks)
		require.NoError(t, err)
		assert.Equal(t, want, p)
	})
	t.Run("a company's", func(t *testing.T) {
		t.Parallel()
		app, want := app, want
		app.TenantID, want.TenantID = "acme", "acme"
		p, err := ofApp(client, app, marks)
		require.NoError(t, err)
		assert.Equal(t, want, p)
	})
	t.Run("a mark on a host that was taken off the list", func(t *testing.T) {
		t.Parallel()
		want := want
		want.LogoURL = ""
		p, err := ofApp(client, app, []string{"other.example.com"})
		require.NoError(t, err)
		assert.Equal(t, want, p)
	})
	t.Run("acts at what cannot be read", func(t *testing.T) {
		t.Parallel()
		app := app
		app.ActsAt = json.RawMessage(`{"resource"`)
		_, err := ofApp(client, app, marks)
		require.Error(t, err)
	})
}

func TestMarkOf(t *testing.T) {
	t.Parallel()
	hosts := []string{"marks.example.com"}
	for name, c := range map[string]struct {
		address string
		hosts   []string
		shown   bool
	}{
		"on a host of the list":     {"https://marks.example.com/acme.png", hosts, true},
		"written in capitals":       {"https://Marks.Example.com/acme.png", hosts, true},
		"on another host":           {"https://other.example.com/acme.png", hosts, false},
		"on a name below the host":  {"https://a.marks.example.com/acme.png", hosts, false},
		"on another port":           {"https://marks.example.com:8443/acme.png", hosts, false},
		"with http":                 {"http://marks.example.com/acme.png", hosts, false},
		"with no list":              {"https://marks.example.com/acme.png", nil, false},
		"none":                      {"", hosts, false},
		"none, with an empty entry": {"", []string{""}, false},
		"no address":                {"https://marks.example.com\x7f/", hosts, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := ""
			if c.shown {
				want = c.address
			}
			assert.Equal(t, want, markOf(c.address, c.hosts))
		})
	}
}

func TestMeet(t *testing.T) {
	t.Parallel()
	const clientID = "https://code.example.com/program.json"
	begin := func(t *testing.T) (*bench, context.Context, *knownHosts) {
		t.Helper()
		b, ctx := newBench(t)
		hosts := &knownHosts{benchHosts: b.hosts}
		b.d.Documents = hosts
		hosts.documents[clientID] = document.Document{
			Name: "Code", Host: "code.example.com", RedirectURIs: []string{benchHere}, AuthMethod: AuthNone,
		}
		return b, ctx, hosts
	}
	meets := func(ctx context.Context, t *testing.T, b *bench, name string) {
		t.Helper()
		p, err := b.meet(ctx, clientID, benchNetwork)
		require.NoError(t, err)
		require.NotNil(t, p)
		require.Equal(t, name, p.Name)
	}
	const hour = 60 * benchMinute

	t.Run("the first time, within its time and after it", func(t *testing.T) {
		t.Parallel()
		b, ctx, hosts := begin(t)
		meets(ctx, t, b, "Code")
		row, err := b.d.Programs.Get(ctx, clientID)
		require.NoError(t, err)
		require.NotNil(t, row)
		assert.Equal(t, benchAt+benchGood, row.GoodUntilMs)
		assert.Equal(t, benchNetwork, row.FirstSeenFrom)
		assert.Equal(t, "code.example.com", row.Host)

		renamed := hosts.documents[clientID]
		renamed.Name = "Code two"
		hosts.documents[clientID] = renamed
		b.clock.Add(benchGood - 1)
		meets(ctx, t, b, "Code")
		assert.Equal(t, int64(1), hosts.asked.Load(), "within its time the host is asked once")
		b.clock.Add(1)
		meets(ctx, t, b, "Code two")
		assert.Equal(t, int64(2), hosts.asked.Load())

		row, err = b.d.Programs.Get(ctx, clientID)
		require.NoError(t, err)
		assert.Equal(t, benchAt, row.FirstSeenAtMs, "it is the program that came first")
	})
	t.Run("the host is silent for an hour, and for a day and an hour", func(t *testing.T) {
		t.Parallel()
		b, ctx, hosts := begin(t)
		meets(ctx, t, b, "Code")
		hosts.silent.Store(true)
		b.clock.Add(benchGood)
		meets(ctx, t, b, "Code")
		asked := hosts.asked.Load()
		meets(ctx, t, b, "Code")
		assert.Equal(t, asked, hosts.asked.Load(), "a silent host is not asked every time")
		b.clock.Add(hour)
		meets(ctx, t, b, "Code")
		assert.Greater(t, hosts.asked.Load(), asked, "it is asked again")
		b.clock.Add(24 * hour)
		_, err := b.meet(ctx, clientID, benchNetwork)
		benchRefused(t, err, connect.CodeUnavailable, refusal.ProgramSilent)
		hosts.silent.Store(false)
		meets(ctx, t, b, "Code")
	})
	t.Run("the host is silent from the beginning", func(t *testing.T) {
		t.Parallel()
		b, ctx, hosts := begin(t)
		hosts.silent.Store(true)
		_, err := b.meet(ctx, clientID, benchNetwork)
		benchRefused(t, err, connect.CodeUnavailable, refusal.ProgramSilent)
		row, err := b.d.Programs.Get(ctx, clientID)
		require.NoError(t, err)
		assert.Nil(t, row, "nothing is written down of a program that nobody saw")
	})
	t.Run("a document that is no program's any more, and a host that is silent after it", func(t *testing.T) {
		t.Parallel()
		b, ctx, hosts := begin(t)
		meets(ctx, t, b, "Code")
		b.clock.Add(benchGood)
		hosts.broken.Store(true)
		_, err := b.meet(ctx, clientID, benchNetwork)
		refused := benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramDocumentInvalid)
		assert.NotContains(t, refused.Say, clientID)
		hosts.broken.Store(false)
		hosts.silent.Store(true)
		_, err = b.meet(ctx, clientID, benchNetwork)
		benchRefused(t, err, connect.CodeUnavailable, refusal.ProgramSilent)
		hosts.silent.Store(false)
		meets(ctx, t, b, "Code")
	})
	t.Run("an address that is none asks nobody", func(t *testing.T) {
		t.Parallel()
		b, ctx, hosts := begin(t)
		for _, address := range []string{"https://code.example.com", "https://code.example.com/a#b", "https://127.0.0.1/program.json"} {
			_, err := b.meet(ctx, address, benchNetwork)
			benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramAddressInvalid)
		}
		assert.Zero(t, hosts.asked.Load())
	})
	t.Run("a program that is known in another way asks nobody", func(t *testing.T) {
		t.Parallel()
		b, ctx, hosts := begin(t)
		p, err := b.meet(ctx, b.known(ctx, t, "notes", identity.ProgramByRegistration), benchNetwork)
		require.NoError(t, err)
		require.NotNil(t, p)
		none, err := b.meet(ctx, identity.NewID(), benchNetwork)
		require.NoError(t, err)
		assert.Nil(t, none)
		assert.Zero(t, hosts.asked.Load())
	})
	t.Run("a caller who goes away says nothing of the program", func(t *testing.T) {
		t.Parallel()
		b, ctx, hosts := begin(t)
		meets(ctx, t, b, "Code")
		b.clock.Add(benchGood)
		gone, leave := context.WithCancel(ctx)
		b.d.Documents = knownGone{Documents: hosts, leave: leave}
		_, err := b.meet(gone, clientID, benchNetwork)
		require.ErrorIs(t, err, context.Canceled)
		row, err := b.d.Programs.Get(ctx, clientID)
		require.NoError(t, err)
		assert.Equal(t, benchAt+benchGood, row.GoodUntilMs)
	})
	t.Run("two at the same moment write one row", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := begin(t)
		for _, err := range together(t, 2, func(int) error {
			p, err := b.meet(ctx, clientID, benchNetwork)
			if err == nil && p == nil {
				err = errors.New("there was no program")
			}
			return err
		}) {
			require.NoError(t, err)
		}
		assert.Equal(t, "1", b.text(ctx, t, `SELECT count(*)::text FROM programs WHERE project_id = $1`, identity.ProjectOf(ctx).ID))
	})
}

func TestPutOutOfTime(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	at, _ := b.serves(ctx, t, "tasks", "tasks:read")
	clientID := b.known(ctx, t, "code", identity.ProgramByAddress)
	alice := b.person(ctx, t, "alice")
	b.acts(b.signedIn(ctx, t, alice, ""), t, clientID, at.Resource)
	lives := b.alive(ctx, t, alice)
	require.NotEmpty(t, lives)

	row, err := b.d.Programs.Get(ctx, clientID)
	require.NoError(t, err)
	b.clock.Add(1)
	require.NoError(t, b.putOutOfTime(ctx, *row))
	assert.Equal(t, lives, b.alive(ctx, t, alice), "what people said yes to goes on")

	after, err := b.d.Programs.Get(ctx, clientID)
	require.NoError(t, err)
	assert.Zero(t, after.GoodUntilMs)
	assert.Equal(t, row.Name, after.Name, "the lists still name it")

	asked := b.hosts.asked.Load()
	p, err := b.meet(ctx, clientID, benchNetwork)
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.Equal(t, asked+1, b.hosts.asked.Load(), "the next request asks the host")
}

func TestShown(t *testing.T) {
	t.Parallel()
	byAddress := known{ClientID: "https://code.example.com/program.json", KnownBy: identity.ProgramByAddress, Name: "Code", Host: "code.example.com"}
	registered := known{ClientID: "reg_1", KnownBy: identity.ProgramByRegistration, Name: "Notes"}
	app := known{
		ClientID: "app", KnownBy: identity.ProgramByApp, Name: "Reports", LogoURL: "https://marks.example.com/reports.png", TenantID: "acme",
	}
	vouched := identity.ProgramWord{Word: identity.ProgramVouched, Name: "Code by Acme", LogoURL: "https://marks.example.com/code.png"}

	for name, c := range map[string]struct {
		p    known
		said identity.ProgramWord
		want ShownProgram
	}{
		"known by its address": {byAddress, identity.ProgramWord{}, ShownProgram{
			ClientID: byAddress.ClientID, Name: "Code", KnownBy: identity.ProgramByAddress, Host: "code.example.com",
		}},
		"registered itself": {registered, identity.ProgramWord{}, ShownProgram{
			ClientID: "reg_1", Name: "Notes", KnownBy: identity.ProgramByRegistration,
		}},
		"an app": {app, identity.ProgramWord{}, ShownProgram{
			ClientID: "app", Name: "Reports", KnownBy: identity.ProgramByApp, LogoURL: "https://marks.example.com/reports.png", TenantID: "acme",
		}},
		"vouched for with a name": {byAddress, vouched, ShownProgram{
			ClientID: byAddress.ClientID, Name: "Code by Acme", KnownBy: identity.ProgramByAddress, Host: "code.example.com",
			Vouched: true, LogoURL: "https://marks.example.com/code.png",
		}},
		"vouched for with no name": {byAddress, identity.ProgramWord{Word: identity.ProgramVouched}, ShownProgram{
			ClientID: byAddress.ClientID, Name: "Code", KnownBy: identity.ProgramByAddress, Host: "code.example.com", Vouched: true,
		}},
		"refused by the staff, whose name it does not get": {
			byAddress,
			identity.ProgramWord{Word: identity.ProgramRefused, Name: "Code by Acme", LogoURL: vouched.LogoURL},
			ShownProgram{ClientID: byAddress.ClientID, Name: "Code", KnownBy: identity.ProgramByAddress, Host: "code.example.com"},
		},
		"with no name": {known{ClientID: "reg_2", KnownBy: identity.ProgramByRegistration}, identity.ProgramWord{}, ShownProgram{
			ClientID: "reg_2", Name: "reg_2", KnownBy: identity.ProgramByRegistration,
		}},
		"gone": {known{ClientID: "reg_3"}, identity.ProgramWord{}, ShownProgram{ClientID: "reg_3", Name: "reg_3"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, shown(c.p, c.said))
		})
	}
	t.Run("a document names a mark, and nobody shows it", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"client_id": "https://code.example.com/program.json", "client_name": "Code",
			"logo_uri": "https://code.example.com/mark.png", "redirect_uris": ["http://127.0.0.1/callback"]}`)
		address, err := document.ReadAddress(byAddress.ClientID)
		require.NoError(t, err)
		says, err := document.Read(raw, address)
		require.NoError(t, err)
		p := ofProgram(identity.Program{ClientID: byAddress.ClientID, KnownBy: identity.ProgramByAddress, Name: says.Name, Host: says.Host})
		assert.Empty(t, shown(p, identity.ProgramWord{}).LogoURL)
	})
}
