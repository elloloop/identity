package store_test

import (
	"context"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// programKnownIn gives a project the program at one address, with a name and words of its own, one that registered itself
// long ago, a signed word that was used, and a service with the resource that every project's has.
func programKnownIn(ctx context.Context, t *testing.T, db *store.DB) {
	t.Helper()
	project := identity.ProjectOf(ctx).ID
	programKnownAdd(ctx, t, db,
		programKnownAt(ctx, "agent.example.com", func(p *identity.Program) { p.Name = "The agent of " + project }),
		programKnownItself(ctx, project, func(p *identity.Program) { p.FirstSeenAtMs = 1 }))
	note := func(w *identity.ProgramWord) { w.Note = "The word of " + project }
	programWordsAdd(ctx, t, db,
		programWord(ctx, "", programPage, identity.ProgramVouched, note), programWord(ctx, "acme", programPage, identity.ProgramAllowed, note),
		programWord(ctx, "acme", project, identity.ProgramRefused, note))
	require.NoError(t, store.Insert(ctx, db, "program_assertions", programAssertion(ctx, programPage, "used", 10)))
	programServicesAdd(ctx, t, db, programService(ctx, "mail", func(r *identity.ResourceServer) { r.Name = "The mail of " + project }))
}

// programKnownMine is nothing where projects are the one of ctx, once for each row it has, and else what was found.
func programKnownMine(ctx context.Context, rows int, projects ...string) any {
	if slices.Equal(projects, slices.Repeat([]string{identity.ProjectOf(ctx).ID}, rows)) {
		return nil
	}
	return append([]string{"not its own rows"}, projects...)
}

// programKnownFound wants the row that was read of a program to be that of the project of ctx.
func programKnownFound(ctx context.Context) func(row *identity.Program, err error) (any, error) {
	return func(row *identity.Program, err error) (any, error) {
		if err != nil || row == nil {
			return "no row", err
		}
		return programKnownMine(ctx, 1, row.ProjectID), nil
	}
}

// programServiceFound wants the row that was read of a service to be that of the project of ctx.
func programServiceFound(ctx context.Context) func(row *identity.ResourceServer, err error) (any, error) {
	return func(row *identity.ResourceServer, err error) (any, error) {
		if err != nil || row == nil {
			return "no row", err
		}
		return programKnownMine(ctx, 1, row.ProjectID), nil
	}
}

// programWordsFound wants the words that were read to be as many as the project of ctx has, and all its own.
func programWordsFound(ctx context.Context, rows int) func(said map[string]identity.ProgramWord, err error) (any, error) {
	return func(said map[string]identity.ProgramWord, err error) (any, error) {
		projects := make([]string, 0, len(said))
		for _, word := range said {
			projects = append(projects, word.ProjectID)
		}
		return programKnownMine(ctx, rows, projects...), err
	}
}

// programKnownDone wants a method to have changed the row of the project of ctx.
func programKnownDone(done bool, err error) (any, error) { return !done, err }

// programKnownOnly wants a page to have these programs and no others.
func programKnownOnly(want ...string) func(ids []string, err error) (any, error) {
	return func(ids []string, err error) (any, error) {
		if slices.Equal(want, ids) {
			return nil, err
		}
		return ids, err
	}
}

// programKnownTheirs says what was wrong where a row that names another project was written.
func programKnownTheirs(ctx context.Context, db *store.DB, write func(ctx context.Context) error) any {
	if db.InTx(ctx, write) == nil {
		return "a row of the other project was written"
	}
	return nil
}

var programKnownCalls = map[string]programCall{
	"Programs.Get": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		return programKnownFound(ctx)(store.NewPrograms(db).Get(ctx, programPage))
	}},
	"Programs.Hold": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		return programKnownFound(ctx)(store.NewPrograms(db).Hold(ctx, programPage))
	}},
	"Programs.Lock": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		return programKnownFound(ctx)(store.NewPrograms(db).Lock(ctx, programPage))
	}},
	"Programs.Some": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		some, err := store.NewPrograms(db).Some(ctx, []string{programPage, "reg_" + identity.ProjectOf(theirs).ID})
		row, there := some[programPage]
		if len(some) != 1 || !there {
			return some, err
		}
		return programKnownMine(ctx, 1, row.ProjectID), err
	}},
	"Programs.Put": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		programs := store.NewPrograms(db)
		if wrong := programKnownTheirs(ctx, db, func(ctx context.Context) error {
			return programs.Put(ctx, programKnownAt(theirs, "agent.example.com"))
		}); wrong != nil {
			return wrong, nil
		}
		if err := programs.Put(ctx, programKnownAt(ctx, "agent.example.com", func(p *identity.Program) { p.Name = "Another" })); err != nil {
			return nil, err
		}
		row, err := programs.Get(ctx, programPage)
		return programKnownDone(row != nil && row.Name == "Another", err)
	}},
	"Programs.Silent": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		until, err := store.NewPrograms(db).Silent(ctx, programPage, programNow, 5, programHour)
		return programKnownDone(until == programNow+5, err)
	}},
	"Programs.InsertWithin": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		programs := store.NewPrograms(db)
		// Each project has one that registered itself, so there is one place left for whoever counts its own alone.
		limits := store.RegistrationLimits{FromNetwork: 2, Unused: 2}
		if wrong := programKnownTheirs(ctx, db, func(ctx context.Context) error {
			_, err := programs.InsertWithin(ctx, programKnownItself(theirs, "new"), limits)
			return err
		}); wrong != nil {
			return wrong, nil
		}
		return programKnownDone(programs.InsertWithin(ctx, programKnownItself(ctx, "new"), limits))
	}},
	"Programs.Used": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		programs := store.NewPrograms(db)
		if err := programs.Used(ctx, programPage, programNow, 0); err != nil {
			return nil, err
		}
		row, err := programs.Get(ctx, programPage)
		return programKnownDone(row != nil && row.LastUsedAtMs == programNow, err)
	}},
	"Programs.Page": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		return programKnownOnly(programPage, "reg_"+identity.ProjectOf(ctx).ID)(store.NewPrograms(db).Page(ctx, "", "", 100))
	}},
	"Programs.DropUnused": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		n, err := store.NewPrograms(db).DropUnused(ctx, programNow+1, programNow+1, programNow, 100)
		return n - 1, err
	}},

	"ProgramWords.Of": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		return programWordsFound(ctx, 2)(store.NewProgramWords(db).Of(ctx, programPage, "acme"))
	}},
	"ProgramWords.Some": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return programWordsFound(ctx, 1)(store.NewProgramWords(db).Some(ctx, "acme", []string{programPage, identity.ProjectOf(theirs).ID}))
	}},
	"ProgramWords.Put": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		words := store.NewProgramWords(db)
		if wrong := programKnownTheirs(ctx, db, func(ctx context.Context) error {
			_, err := words.Put(ctx, programWord(theirs, "beta", programPage, identity.ProgramRefused), 0)
			return err
		}); wrong != nil {
			return wrong, nil
		}
		return programKnownDone(words.Put(ctx, programWord(ctx, "acme", programPage, identity.ProgramRefused), 1))
	}},
	"ProgramWords.Delete": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		return programKnownDone(store.NewProgramWords(db).Delete(ctx, "acme", programPage, 1))
	}},
	"ProgramWords.Page": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		return programKnownOnly(programPage, identity.ProjectOf(ctx).ID)(store.NewProgramWords(db).Page(ctx, "acme", false, "", 100))
	}},

	"ProgramAssertions.Use": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		used := programAssertion(theirs, programPage, "used", programNow)
		used.ProjectID = identity.ProjectOf(ctx).ID
		return programKnownDone(store.NewProgramAssertions(db).Use(ctx, used)) // It was used there, and is new here.
	}},
	"ProgramAssertions.DropOld": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		n, err := store.NewProgramAssertions(db).DropOld(ctx, programNow, 100)
		return n - 1, err
	}},

	"ResourceServers.Get": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		return programServiceFound(ctx)(store.NewResourceServers(db).Get(ctx, "mail"))
	}},
	"ResourceServers.At": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		return programServiceFound(ctx)(store.NewResourceServers(db).At(ctx, programMail))
	}},
	"ResourceServers.Hold": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		return programServiceFound(ctx)(store.NewResourceServers(db).Hold(ctx, programMail))
	}},
	"ResourceServers.All": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		rows, err := store.NewResourceServers(db).All(ctx)
		projects := make([]string, 0, len(rows))
		for _, row := range rows {
			projects = append(projects, row.ProjectID)
		}
		return programKnownMine(ctx, 1, projects...), err
	}},
	"ResourceServers.Insert": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		services := store.NewResourceServers(db)
		if wrong := programKnownTheirs(ctx, db, func(ctx context.Context) error {
			_, _, err := services.Insert(ctx, programService(theirs, "new"), 2)
			return err
		}); wrong != nil {
			return wrong, nil
		}
		written, _, err := services.Insert(ctx, programService(ctx, "new"), 2)
		return programKnownDone(written, err)
	}},
	"ResourceServers.Settings": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return programKnownDone(store.NewResourceServers(db).Settings(ctx, programService(theirs, "mail"), 1))
	}},
	"ResourceServers.Secret": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		return programKnownDone(store.NewResourceServers(db).Secret(ctx, "mail", programDigest(ctx, "new"), programNow))
	}},
	"ResourceServers.Delete": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		return programServiceFound(ctx)(store.NewResourceServers(db).Delete(ctx, "mail"))
	}},
}

func TestKnownProgramsStayInTheirProject(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t, sessionConns)
	programStay(t, db,
		[]any{store.NewPrograms(db), store.NewProgramWords(db), store.NewProgramAssertions(db), store.NewResourceServers(db)},
		[]string{"programs", "program_words", "program_assertions", "project_resource_servers"},
		programKnownIn, programKnownCalls)
}

func TestAWordAndAYesAtOnce(t *testing.T) {
	t.Parallel()
	const rounds = 50
	db, _ := storetest.New(t, sessionConns)
	programs, words, services := store.NewPrograms(db), store.NewProgramWords(db), store.NewResourceServers(db)
	grants, requests := store.NewProgramGrants(db), store.NewProgramRequests(db)

	// yes lets the program act for somebody, unless the staff refused it. no refuses it, and ends what is live.
	yes := func(ctx context.Context) error {
		if _, err := programs.Hold(ctx, programPage); err != nil {
			return err
		}
		said, err := words.Of(ctx, programPage)
		if err != nil || said[""].Word == identity.ProgramRefused {
			return err
		}
		return grants.Insert(ctx, identity.ProgramGrant{
			ID: programID(ctx, "grant"), ProjectID: identity.ProjectOf(ctx).ID, UserID: storetest.AccountID(ctx, 1), ClientID: programPage,
			Resource: programMail, Scopes: []string{"read"}, Proofs: []byte(`[]`), MadeAtMs: programNow,
		})
	}
	no := func(ctx context.Context) error {
		if _, err := programs.Lock(ctx, programPage); err != nil {
			return err
		}
		if _, err := words.Put(ctx, programWord(ctx, "", programPage, identity.ProgramRefused), 0); err != nil {
			return err
		}
		_, err := grants.End(ctx, store.ProgramGrantsOf{ClientID: programPage}, "program_refused", "alice", programNow+1)
		return err
	}
	// ask writes a request for a service, unless there is none. remove deletes the service, and ends what was asked for it.
	ask := func(ctx context.Context) error {
		if row, err := services.Hold(ctx, programMail); err != nil || row == nil {
			return err
		}
		_, err := requests.InsertWithin(ctx, programRequest(ctx, "request"), 1)
		return err
	}
	remove := func(ctx context.Context) error {
		if _, err := services.Delete(ctx, "mail"); err != nil {
			return err
		}
		_, err := requests.End(ctx, store.ProgramGrantsOf{Resource: programMail}, programNow+1)
		return err
	}

	for _, tc := range []struct {
		name          string
		first, second func(ctx context.Context) error
		over          func(ctx context.Context, t *testing.T, rows int)
	}{
		{"a yes and a refusal", yes, no, func(ctx context.Context, t *testing.T, rows int) {
			t.Helper()
			said, err := words.Of(ctx, programPage)
			require.NoError(t, err)
			assert.Equal(t, identity.ProgramRefused, said[""].Word)
			live, err := grants.Live(ctx, "", 10)
			require.NoError(t, err)
			assert.Empty(t, live, "no grant is live beside a refusal")
			if rows >= 0 {
				assert.Len(t, programLeft(ctx, t, db, "program_grants"), rows)
			}
		}},
		{"a request and the end of its service", ask, remove, func(ctx context.Context, t *testing.T, rows int) {
			t.Helper()
			assert.Nil(t, programServiceRead(ctx, t, db, "mail"))
			if row := programRequestRead(ctx, t, db, "request"); row != nil {
				assert.Equal(t, row.AskedAtMs, row.ExpiresAtMs, "no request can be answered beside a service that is gone")
			}
			if rows >= 0 {
				assert.Len(t, programLeft(ctx, t, db, "program_requests"), rows)
			}
		}},
	} {
		// These run one after another: each needs up to three connections at once, and the pool has six.
		begin := func(t *testing.T) context.Context {
			t.Helper()
			ctx := storetest.Project(t, db)
			storetest.Accounts(ctx, t, db, 1)
			programKnownAdd(ctx, t, db, programKnownAt(ctx, "agent.example.com"))
			programServicesAdd(ctx, t, db, programService(ctx, "mail"))
			return ctx
		}
		t.Run(tc.name+", one way round", func(t *testing.T) {
			ctx := begin(t)
			sessionTurns(ctx, t, db, tc.first, tc.second)
			tc.over(ctx, t, 1)
		})
		t.Run(tc.name+", the other way round", func(t *testing.T) {
			ctx := begin(t)
			sessionTurns(ctx, t, db, tc.second, tc.first)
			tc.over(ctx, t, 0)
		})
		t.Run(tc.name+", at the same moment", func(t *testing.T) {
			for range rounds {
				ctx := begin(t)
				sessionAtOnce(ctx, t, db, tc.first, tc.second)
				tc.over(ctx, t, -1) // Whichever was first.
			}
		})
	}
}

func TestTheSixtyFourthService(t *testing.T) {
	t.Parallel()
	const most = 64
	db, ctx := storetest.New(t, sessionConns)
	services := store.NewResourceServers(db)
	rows := make([]identity.ResourceServer, 0, most-1)
	for i := range most - 1 {
		rows = append(rows, programService(ctx, "service-"+strconv.Itoa(i)))
	}
	programServicesAdd(ctx, t, db, rows...)

	insert := func(n int, row func(ctx context.Context, i int) identity.ResourceServer) (written, taken []bool, calls []func(ctx context.Context) error) {
		written, taken = make([]bool, n), make([]bool, n)
		for i := range n {
			calls = append(calls, func(ctx context.Context) (err error) {
				written[i], taken[i], err = services.Insert(ctx, row(ctx, i), most)
				return err
			})
		}
		return written, taken, calls
	}

	written, taken, calls := insert(10, func(ctx context.Context, i int) identity.ResourceServer {
		return programService(ctx, "new-"+strconv.Itoa(i))
	})
	sessionAtOnce(ctx, t, db, calls...)
	assert.Equal(t, 1, programTrue(written), "one has the last place")
	assert.Zero(t, programTrue(taken), "and the others are told that there is none, and nothing else")
	assert.Len(t, programRows(ctx, t, db, "project_resource_servers"), most)

	other := storetest.Project(t, db)
	written, taken, calls = insert(2, func(ctx context.Context, i int) identity.ResourceServer {
		return programService(ctx, "mail-"+strconv.Itoa(i), func(r *identity.ResourceServer) { r.Resource = programMail })
	})
	sessionAtOnce(other, t, db, calls...)
	assert.Equal(t, 1, programTrue(written))
	assert.Equal(t, 1, programTrue(taken), "the other is told that the resource is there")
	assert.NotEqual(t, written, taken)
	assert.Len(t, programRows(other, t, db, "project_resource_servers"), 1)
}
