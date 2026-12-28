package store_test

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	programHour = int64(3_600_000)
	programPage = "https://agent.example.com/agent"
)

// programKnownAt is a program with an address at a host, read at programNow for the first time.
func programKnownAt(ctx context.Context, host string, change ...func(*identity.Program)) identity.Program {
	row := identity.Program{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: "https://" + host + "/agent", KnownBy: identity.ProgramByAddress,
		Name: "The agent", Host: host, RedirectURIs: []string{"https://" + host + "/back"}, AuthMethod: "none",
		ReadAtMs: programNow, GoodUntilMs: programNow + programHour, FirstSeenAtMs: programNow, FirstSeenFrom: "203.0.113.7",
	}
	for _, change := range change {
		change(&row)
	}
	return row
}

// programKnownItself is a program that registered itself at programNow.
func programKnownItself(ctx context.Context, name string, change ...func(*identity.Program)) identity.Program {
	row := identity.Program{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: identity.RegisteredProgramPrefix + name,
		KnownBy: identity.ProgramByRegistration, Name: name, RedirectURIs: []string{"http://127.0.0.1/back"}, AuthMethod: "none",
		ReadAtMs: programNow, FirstSeenAtMs: programNow, FirstSeenFrom: "203.0.113.7",
	}
	for _, change := range change {
		change(&row)
	}
	return row
}

func programKnownAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.Program) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "programs", rows...))
}

func programKnownRead(ctx context.Context, t *testing.T, db *store.DB, clientID string) *identity.Program {
	t.Helper()
	row, err := store.NewPrograms(db).Get(ctx, clientID)
	require.NoError(t, err)
	return row
}

// programKnownTogether makes a call in two transactions that are open at the same moment, and wants the second not to
// wait for the first.
func programKnownTogether(ctx context.Context, t *testing.T, db *store.DB, call func(ctx context.Context) error) {
	t.Helper()
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if err := call(inside); err != nil {
			return err
		}
		return db.InTx(ctx, func(ctx context.Context) error {
			if _, err := db.Exec(ctx, `SET LOCAL lock_timeout = '5s'`); err != nil {
				return err
			}
			return call(ctx)
		})
	}))
}

// programKnownGone is a context that is over, in which no statement can be run.
func programKnownGone(ctx context.Context) context.Context {
	gone, cancel := context.WithCancel(ctx)
	cancel()
	return gone
}

func TestProgramsByID(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	programs := store.NewPrograms(db)
	there := programKnownAt(ctx, "agent.example.com", func(p *identity.Program) {
		p.AuthMethod, p.Keys = "private_key_jwt", json.RawMessage(`{"keys": []}`)
		p.KeysURL, p.ShowsCodes = "https://agent.example.com/keys", true
		p.SilentSinceMs, p.LastUsedAtMs = programNow+1, programNow+2
	})
	programKnownAdd(ctx, t, db, there)

	for _, tc := range []struct {
		name  string
		read  func(ctx context.Context, clientID string) (*identity.Program, error)
		locks bool
	}{
		{"Get", programs.Get, false}, {"Hold", programs.Hold, true}, {"Lock", programs.Lock, true},
	} {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			row, err := tc.read(ctx, there.ClientID)
			require.NoError(t, err, tc.name)
			assert.Equal(t, &there, row, "%s reads every column back", tc.name)
			row, err = tc.read(ctx, "https://agent.example.com/Agent")
			assert.Nil(t, row, "%s: one that is not there", tc.name)
			return err
		}))
		require.NoError(t, db.InTx(other, func(ctx context.Context) error {
			row, err := tc.read(ctx, there.ClientID)
			assert.Nil(t, row, "%s: another project's", tc.name)
			return err
		}))
		_, err := tc.read(ctx, there.ClientID)
		if tc.locks {
			require.ErrorIs(t, err, store.ErrNoTransaction, tc.name)
		} else {
			require.NoError(t, err, tc.name)
		}
	}

	hold := func(ctx context.Context) error {
		_, err := programs.Hold(ctx, there.ClientID)
		return err
	}
	lock := func(ctx context.Context) error {
		_, err := programs.Lock(ctx, there.ClientID)
		return err
	}
	programKnownTogether(ctx, t, db, hold)
	sessionTurns(ctx, t, db, hold, lock)
	sessionTurns(ctx, t, db, lock, hold)
}

func TestProgramsSome(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	programs := store.NewPrograms(db)
	agent, itself := programKnownAt(ctx, "agent.example.com"), programKnownItself(ctx, "tool")
	programKnownAdd(ctx, t, db, agent, itself, programKnownItself(ctx, "not asked for"))
	programKnownAdd(other, t, db, programKnownAt(other, "theirs.example.com"))

	some, err := programs.Some(ctx, []string{itself.ClientID, "https://theirs.example.com/agent", agent.ClientID})
	require.NoError(t, err)
	assert.Equal(t, map[string]identity.Program{agent.ClientID: agent, itself.ClientID: itself}, some)

	some, err = programs.Some(programKnownGone(ctx), nil)
	require.NoError(t, err, "none asked for reads nothing")
	assert.Empty(t, some)
	_, err = programs.Some(programKnownGone(ctx), []string{agent.ClientID})
	require.Error(t, err)
}

func TestProgramsPut(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	programs := store.NewPrograms(db)
	put := func(row identity.Program) {
		t.Helper()
		require.NoError(t, programs.Put(ctx, row))
	}

	first := programKnownAt(ctx, "agent.example.com")
	put(first)
	assert.Equal(t, &first, programKnownRead(ctx, t, db, programPage), "a new one")
	assert.Nil(t, programKnownRead(other, t, db, programPage))

	require.NoError(t, programs.Used(ctx, programPage, programNow+5, 0))
	_, err := programs.Silent(ctx, programPage, programNow+6, 1, programHour)
	require.NoError(t, err)
	changed := programKnownAt(ctx, "agent.example.com", func(p *identity.Program) {
		p.Name, p.Host, p.RedirectURIs = "The new agent", "new.example.com", []string{"https://new.example.com/back"}
		p.AuthMethod, p.Keys = "private_key_jwt", json.RawMessage(`{"keys": [{"kid": "one"}]}`)
		p.KeysURL, p.ShowsCodes = "https://new.example.com/keys", true
		p.ReadAtMs, p.GoodUntilMs = programNow+10, programNow+20
		p.FirstSeenAtMs, p.FirstSeenFrom, p.LastUsedAtMs, p.SilentSinceMs = programNow+10, "203.0.113.8", 1, 1
	})
	put(changed)
	want := changed
	want.FirstSeenAtMs, want.FirstSeenFrom, want.LastUsedAtMs, want.SilentSinceMs = programNow, "203.0.113.7", programNow+5, 0
	assert.Equal(t, &want, programKnownRead(ctx, t, db, programPage),
		"what it says is another, when it was first seen and last used is not, and its host answers")

	put(first)
	assert.Equal(t, &want, programKnownRead(ctx, t, db, programPage), "an older reading changes nothing")

	changed.Keys, changed.KeysURL, changed.AuthMethod = nil, "", "none"
	put(changed)
	want.Keys, want.KeysURL, want.AuthMethod = nil, "", "none"
	assert.Equal(t, &want, programKnownRead(ctx, t, db, programPage), "keys that were taken back are gone")

	itself := programKnownItself(ctx, "tool")
	programKnownAdd(ctx, t, db, itself)
	require.Error(t, programs.Put(ctx, programKnownAt(ctx, "agent.example.com", func(p *identity.Program) {
		p.ClientID, p.ReadAtMs = itself.ClientID, programNow+1
	})))
	assert.Equal(t, &itself, programKnownRead(ctx, t, db, itself.ClientID), "one that registered itself gets no address")

	for i := range 10 {
		host := strconv.Itoa(i) + ".example.com"
		reading := func(name string, atMs int64) func(ctx context.Context) error {
			return func(ctx context.Context) error {
				return programs.Put(ctx, programKnownAt(ctx, host, func(p *identity.Program) { p.Name, p.ReadAtMs = name, atMs }))
			}
		}
		sessionAtOnce(ctx, t, db, reading("older", programNow), reading("later", programNow+1), reading("oldest", programNow-1))
		row := programKnownRead(ctx, t, db, "https://"+host+"/agent")
		require.NotNil(t, row)
		assert.Equal(t, "later", row.Name, "of those at the same moment the later reading stays")
		assert.Equal(t, programNow+1, row.ReadAtMs)
	}
}

func TestProgramsSilent(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	programs := store.NewPrograms(db)
	const again, most = 5 * 60_000, 24 * programHour
	programKnownAdd(ctx, t, db, programKnownAt(ctx, "agent.example.com"))

	silent := func(name string, atMs, want, since int64) {
		t.Helper()
		until, err := programs.Silent(ctx, programPage, atMs, again, most)
		require.NoError(t, err, name)
		assert.Equal(t, want, until, name)
		row := programKnownRead(ctx, t, db, programPage)
		assert.Equal(t, want, row.GoodUntilMs, name)
		assert.Equal(t, since, row.SilentSinceMs, name)
	}
	silent("the first time", programNow, programNow+again, programNow)
	silent("a later one", programNow+programHour, programNow+programHour+again, programNow)
	silent("shortly before the end", programNow+most-1, programNow+most, programNow)
	silent("after it, when it lies in the past", programNow+most+9, programNow+most, programNow)

	require.NoError(t, programs.Put(ctx, programKnownAt(ctx, "agent.example.com", func(p *identity.Program) {
		p.ReadAtMs, p.GoodUntilMs = programNow+2*most, programNow+3*most
	})))
	silent("after an answer it begins again", programNow+3*most, programNow+3*most+again, programNow+3*most)

	out := programKnownAt(ctx, "agent.example.com", func(p *identity.Program) { p.ReadAtMs, p.GoodUntilMs = programNow+4*most, 0 })
	require.NoError(t, programs.Put(ctx, out))
	silent("one whose copy was put out of its time stays out", programNow+4*most, 0, 0)

	for name, call := range map[string]func() (int64, error){
		"one that is not there": func() (int64, error) {
			return programs.Silent(ctx, "https://nobody.example.com/", programNow, again, most)
		},
		"another project's": func() (int64, error) { return programs.Silent(other, programPage, programNow, again, most) },
	} {
		until, err := call()
		require.NoError(t, err, name)
		assert.Zero(t, until, name)
	}
}

func TestProgramsInsertWithin(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t, sessionConns)
	programs := store.NewPrograms(db)
	limits := store.RegistrationLimits{FromNetwork: 2, SinceMs: programNow - programHour, Unused: 4}
	elsewhere := func(p *identity.Program) { p.FirstSeenFrom = "203.0.113.8" }
	hourAgo := func(p *identity.Program) { p.FirstSeenAtMs = programNow - programHour }
	used := func(p *identity.Program) { p.LastUsedAtMs = programNow }
	same := func(*identity.Program) {}

	for _, tc := range []struct {
		name  string
		there []func(*identity.Program)
		in    bool
	}{
		{"none", nil, true},
		{"one fewer from its network", []func(*identity.Program){same}, true},
		{"as many from its network", []func(*identity.Program){same, same}, false},
		{"one from its network an hour ago", []func(*identity.Program){same, hourAgo}, true},
		{"one from its network that was used", []func(*identity.Program){same, used}, true},
		{"one fewer than the project keeps", []func(*identity.Program){elsewhere, elsewhere, elsewhere}, true},
		{"as many as the project keeps", []func(*identity.Program){elsewhere, elsewhere, elsewhere, elsewhere}, false},
		{"as many as the project keeps, some an hour ago", []func(*identity.Program){hourAgo, hourAgo, hourAgo, hourAgo}, false},
		{"as many, and one was used", []func(*identity.Program){elsewhere, elsewhere, elsewhere, used}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, other := storetest.Project(t, db), storetest.Project(t, db)
			for i := range limits.Unused {
				programKnownAdd(other, t, db, programKnownItself(other, strconv.Itoa(i)))
				programKnownAdd(ctx, t, db, programKnownAt(ctx, strconv.Itoa(i)+".example.com")) // One with an address counts for nothing.
			}
			for i, change := range tc.there {
				programKnownAdd(ctx, t, db, programKnownItself(ctx, strconv.Itoa(i), change))
			}
			want := programKnownItself(ctx, "new", func(p *identity.Program) { p.ShowsCodes = true })
			written, err := programs.InsertWithin(ctx, want, limits)
			require.NoError(t, err)
			assert.Equal(t, tc.in, written)
			got := programKnownRead(ctx, t, db, want.ClientID)
			if !tc.in {
				assert.Nil(t, got, "what is refused leaves no row")
				return
			}
			assert.Equal(t, &want, got)
		})
	}

	t.Run("twenty at the same moment for the last place", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		for i := range limits.Unused - 1 {
			programKnownAdd(ctx, t, db, programKnownItself(ctx, strconv.Itoa(i), elsewhere))
		}
		written := make([]bool, 20)
		calls := make([]func(ctx context.Context) error, len(written))
		for i := range calls {
			calls[i] = func(ctx context.Context) (err error) {
				row := programKnownItself(ctx, "new "+strconv.Itoa(i), func(p *identity.Program) { p.FirstSeenFrom = strconv.Itoa(i) })
				written[i], err = programs.InsertWithin(ctx, row, limits)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, calls...)
		assert.Equal(t, 1, programTrue(written))
		assert.Len(t, programRows(ctx, t, db, "programs"), limits.Unused)
	})

	t.Run("an id that is there", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		there := programKnownItself(ctx, "tool", used)
		programKnownAdd(ctx, t, db, there)
		written, err := programs.InsertWithin(ctx, programKnownItself(ctx, "tool"), limits)
		usersRefused(t, err, "programs_pkey")
		assert.False(t, written)
		assert.Equal(t, &there, programKnownRead(ctx, t, db, there.ClientID))
	})
}

func TestProgramsUsed(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	programs := store.NewPrograms(db)
	const every = 60_000
	programKnownAdd(ctx, t, db, programKnownAt(ctx, "agent.example.com"), programKnownItself(ctx, "tool"))
	programKnownAdd(other, t, db, programKnownAt(other, "agent.example.com"))

	for _, tc := range []struct {
		name     string
		at, want int64
	}{
		{"the first", programNow, programNow},
		{"within the time", programNow + every - 1, programNow},
		{"after it", programNow + every, programNow + every},
		{"one that comes late", programNow, programNow + every},
	} {
		require.NoError(t, programs.Used(ctx, programPage, tc.at, every), tc.name)
		assert.Equal(t, tc.want, programKnownRead(ctx, t, db, programPage).LastUsedAtMs, tc.name)
	}
	require.NoError(t, programs.Used(ctx, "app", programNow, every), "one that is not there")
	require.NoError(t, db.InTx(ctx, func(held context.Context) error {
		if _, err := programs.Hold(held, programPage); err != nil {
			return err
		}
		within, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return programs.Used(within, programPage, programNow+5*every, every)
	}), "it waits for nobody who holds the program")
	assert.Equal(t, programNow+every, programKnownRead(ctx, t, db, programPage).LastUsedAtMs)
	assert.Zero(t, programKnownRead(ctx, t, db, "reg_tool").LastUsedAtMs, "another program")
	assert.Zero(t, programKnownRead(other, t, db, programPage).LastUsedAtMs, "the same one in another project")
}

func TestProgramsPage(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	programs := store.NewPrograms(db)
	programKnownAdd(ctx, t, db,
		programKnownAt(ctx, "mail.example.com", func(p *identity.Program) { p.Name, p.Host = "Writer of Letters", "letters.example.com" }),
		programKnownAt(ctx, "notes.example.com", func(p *identity.Program) { p.Name = "Notes" }),
		programKnownItself(ctx, "one", func(p *identity.Program) { p.Name = "100% done" }))
	registrationApps(ctx, t, db, "", "app-acts", "app-idle")
	adminExec(ctx, t, db, `UPDATE apps SET acts_at = '[{"resource": "https://mail.example.com"}]' WHERE project_id = $1 AND client_id = 'app-acts'`)
	programWordsAdd(ctx, t, db,
		programWord(ctx, "", "https://notes.example.com/agent", identity.ProgramVouched, func(w *identity.ProgramWord) { w.Name = "The Notebook" }),
		programWord(ctx, "", "https://refused.example.com/agent", identity.ProgramRefused),
		programWord(ctx, "acme", "https://company.example.com/agent", identity.ProgramRefused))

	const (
		mail, notes = "https://mail.example.com/agent", "https://notes.example.com/agent"
		refused     = "https://refused.example.com/agent"
	)
	for _, tc := range []struct {
		name, search, after string
		limit               int
		want                []string
	}{
		{"all: one that is only refused and was never met is there, and an app that acts for nobody is not", "", "", 10, []string{"app-acts", mail, notes, refused, "reg_one"}},
		{"the first page", "", "", 3, []string{"app-acts", mail, notes}},
		{"the second", "", notes, 3, []string{refused, "reg_one"}},
		{"after the last", "", "reg_one", 3, []string{}},
		{"by its name", "of LETT", "", 10, []string{mail}},
		{"by the name of an app", "the app", "", 10, []string{"app-acts"}},
		{"by the staff's name", "notebook", "", 10, []string{notes}},
		{"by its host", "Letters.Example", "", 10, []string{mail}},
		{"by its client id", "https://RE", "", 10, []string{refused}},
		{"by the client id of an app", "app-", "", 10, []string{"app-acts"}},
		{"found, on the second page", "example", mail, 1, []string{notes}},
		{"a percent sign is itself", "%", "", 10, []string{"reg_one"}},
		{"an underscore is itself", "_", "", 10, []string{"reg_one"}},
		{"a backslash is itself", `\`, "", 10, []string{}},
		{"nothing like it", "nobody", "", 10, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ids, err := programs.Page(ctx, tc.search, tc.after, tc.limit)
			require.NoError(t, err)
			assert.Equal(t, tc.want, ids)
			ids, err = programs.Page(other, tc.search, tc.after, tc.limit)
			require.NoError(t, err)
			assert.Empty(t, ids, "another project's")
		})
	}
}

func TestProgramsDropUnused(t *testing.T) {
	t.Parallel()
	const never, idle = programNow - 24*programHour, programNow - 90*24*programHour
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 1)
	programs := store.NewPrograms(db)
	seen := func(atMs, usedAtMs int64) func(*identity.Program) {
		return func(p *identity.Program) { p.FirstSeenAtMs, p.LastUsedAtMs = atMs, usedAtMs }
	}
	left := func(ctx context.Context) []string {
		t.Helper()
		ids, err := store.All[string](ctx, db, `SELECT client_id FROM programs WHERE project_id = $1 ORDER BY client_id`, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		return ids
	}
	const over = never - 1
	grant := func(change ...func(*identity.ProgramGrant)) func(name string) {
		return func(name string) {
			programGrantAdd(ctx, t, db, name, 1, append(change, func(g *identity.ProgramGrant) { g.ClientID = "reg_" + name })...)
		}
	}
	request := func(expiresAtMs int64) func(name string) {
		return func(name string) {
			programRequestAdd(ctx, t, db, name, func(r *identity.ProgramRequest) { r.ClientID, r.ExpiresAtMs = "reg_"+name, expiresAtMs })
		}
	}
	word := func(tenantID string) func(name string) {
		return func(name string) {
			programWordsAdd(ctx, t, db, programWord(ctx, tenantID, "reg_"+name, identity.ProgramRefused))
		}
	}

	var kept []string
	gone := 0
	for _, tc := range []struct {
		name  string
		seen  func(*identity.Program)
		with  func(name string)
		stays bool
	}{
		{"a never used", seen(over, 0), nil, false},
		{"b never used, before its time", seen(never, 0), nil, true},
		{"c used long ago", seen(1, idle-1), nil, false},
		{"d used long ago, before its time", seen(1, idle), nil, true},
		{"e acts for somebody", seen(1, 1), grant(), true},
		{"f acted for somebody", seen(1, 1), grant(programEnded(programNow)), false},
		{"g can be answered", seen(over, 0), request(programNow + 1), true},
		{"h can be answered no more", seen(over, 0), request(programNow), false},
		{"i the staff said something", seen(over, 0), word(""), true},
		{"j a company said something", seen(over, 0), word("acme"), true},
		{"k somebody asked for it", seen(over, 0), func(name string) {
			programAsksAdd(ctx, t, db, programAsk(ctx, "acme", "reg_"+name, 1, 1))
		}, true},
	} {
		programKnownAdd(ctx, t, db, programKnownItself(ctx, tc.name, tc.seen))
		if tc.with != nil {
			tc.with(tc.name)
		}
		if tc.stays {
			kept = append(kept, "reg_"+tc.name)
		} else {
			gone++
		}
	}
	programKnownAdd(other, t, db, programKnownItself(other, "theirs", seen(1, 0)))

	dropped, err := programs.DropUnused(ctx, never, idle, programNow, 100)
	require.NoError(t, err)
	assert.Equal(t, gone, dropped)
	assert.Equal(t, kept, left(ctx))
	assert.Equal(t, []string{"reg_theirs"}, left(other))

	programKnownAdd(other, t, db,
		programKnownItself(other, "used first", seen(1, 2)), programKnownItself(other, "seen later", seen(2, 0)),
		programKnownItself(other, "used later", seen(1, 3)), programKnownItself(other, "held", seen(3, 0)))
	require.NoError(t, db.InTx(other, func(inside context.Context) error {
		if _, err := programs.Hold(inside, "reg_held"); err != nil {
			return err
		}
		for _, want := range [][]string{
			{"reg_held", "reg_used first", "reg_used later"}, {"reg_held"}, {"reg_held"},
		} {
			if _, err := programs.DropUnused(other, never, idle, programNow, 2); err != nil {
				return err
			}
			assert.Equal(t, want, left(other), "the longest unused go first, two at a time, and one that is held is passed over")
		}
		return nil
	}))
	dropped, err = programs.DropUnused(other, never, idle, programNow, 2)
	require.NoError(t, err)
	assert.Equal(t, 1, dropped)
	assert.Empty(t, left(other))
}
