package store_test

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// programCall calls one method in the context of one project, with the ids and the digests of another, and with the words
// that both have rows for. It returns what it got beside the rows of its own project, which has to be nothing. refused
// is a method that says so with an error.
type programCall struct {
	refused bool
	call    func(ctx, theirs context.Context, db *store.DB) (beside any, err error)
}

// programBeside are the rows that are not of the project of ctx.
func programBeside[T any](ctx context.Context, rows []T, project func(T) string) []T {
	return slices.DeleteFunc(slices.Clone(rows), func(row T) bool { return project(row) == identity.ProjectOf(ctx).ID })
}

func programGrantProject(g identity.ProgramGrant) string { return g.ProjectID }

func programAskProject(a identity.ProgramAsk) string { return a.ProjectID }

// programStay runs each of calls between two projects of its own that seed filled alike, and wants the rows of the
// second to be what they were, byte by byte. Every method of stores has a call, so a new one that has none fails here.
func programStay(t *testing.T, db *store.DB, stores []any, tables []string, seed func(ctx context.Context, t *testing.T, db *store.DB), calls map[string]programCall) {
	t.Helper()
	var methods []string
	for _, s := range stores {
		of := reflect.TypeOf(s)
		for i := range of.NumMethod() {
			methods = append(methods, of.Elem().Name()+"."+of.Method(i).Name)
		}
	}
	assert.ElementsMatch(t, methods, slices.Collect(maps.Keys(calls)), "every method of these stores is called from another project here")

	rows := func(ctx context.Context, t *testing.T) map[string][]string {
		t.Helper()
		all := make(map[string][]string, len(tables))
		for _, table := range tables {
			all[table] = programRows(ctx, t, db, table)
			require.NotEmpty(t, all[table], table)
		}
		return all
	}
	for name, c := range calls {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, theirs := storetest.Project(t, db), storetest.Project(t, db)
			seed(ctx, t, db)
			seed(theirs, t, db)
			before := rows(theirs, t)

			var beside any
			err := db.InTx(ctx, func(ctx context.Context) (err error) {
				beside, err = c.call(ctx, theirs, db)
				return err
			})
			if c.refused {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Empty(t, beside, "it gets nothing of the other project")
			assert.Equal(t, before, rows(theirs, t), "and changes nothing there")
		})
	}
}

// programRowsAdd gives a project a live grant with two tokens and one that ended with one, a request that nobody
// opened, one that was answered and one that ran out, and a question. Each project it is called for has the same words in them.
func programRowsAdd(ctx context.Context, t *testing.T, db *store.DB) {
	t.Helper()
	storetest.Accounts(ctx, t, db, 1)
	programGrantAdd(ctx, t, db, "live", 1, func(g *identity.ProgramGrant) {
		g.TenantID, g.ActsAsUserID, g.ClientRequestID = "acme", "helper", "request"
		g.Proofs = json.RawMessage(`[{"way": "email_link", "identifier_id": "mail"}]`)
	})
	programGrantAdd(ctx, t, db, "ended", 1, programEnded(10))
	programTokenAdd(ctx, t, db, "live", "live")
	programTokenAdd(ctx, t, db, "next", "live", programFor(programDigest(ctx, "live")))
	programTokenAdd(ctx, t, db, "used", "ended", programUsed(10))
	programRequestAdd(ctx, t, db, "open", programShows(ctx, "open"))
	programRequestAdd(ctx, t, db, "said", programSaid(ctx, "said", 1), func(r *identity.ProgramRequest) {
		r.TenantID, r.ActsAsUserID = "acme", "helper"
	})
	programRequestAdd(ctx, t, db, "old", func(r *identity.ProgramRequest) { r.ExpiresAtMs = 10 })
	programAsksAdd(ctx, t, db, programAsk(ctx, "acme", "agent", 1, programNow))
}

// programBoth are the grants of one project by their ids and their account, and by the words two projects share.
func programBoth(theirs context.Context) []store.ProgramGrantsOf {
	return []store.ProgramGrantsOf{
		{ID: programID(theirs, "live")},
		{ID: programID(theirs, "said")},
		{UserID: storetest.AccountID(theirs, 1)},
		{UserID: "helper"},
		{TenantID: "acme"},
		{ClientID: "agent"},
		{Resource: programMail},
	}
}

var programRowCalls = map[string]programCall{
	"ProgramGrants.Insert": {refused: true, call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return nil, store.NewProgramGrants(db).Insert(ctx, identity.ProgramGrant{
			ID: programID(theirs, "new"), ProjectID: identity.ProjectOf(theirs).ID, UserID: storetest.AccountID(theirs, 1),
			ClientID: "agent", Resource: programMail, Scopes: []string{"read"}, Proofs: json.RawMessage(`[]`), MadeAtMs: programNow,
		})
	}},
	"ProgramGrants.Get": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramGrants(db).Get(ctx, programID(theirs, "live"))
	}},
	"ProgramGrants.OfRequest": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramGrants(db).OfRequest(ctx, storetest.AccountID(theirs, 1), "request")
	}},
	"ProgramGrants.Lock": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return programEach(ctx, programBoth(theirs), func(of store.ProgramGrantsOf) ([]identity.ProgramGrant, error) {
			return store.NewProgramGrants(db).Lock(ctx, of)
		})
	}},
	"ProgramGrants.End": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return programEach(ctx, programBoth(theirs), func(of store.ProgramGrantsOf) ([]identity.ProgramGrant, error) {
			return store.NewProgramGrants(db).End(ctx, of, "unused", "sweep", programNow)
		})
	}},
	"ProgramGrants.ProvedWith": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		rows, err := store.NewProgramGrants(db).ProvedWith(ctx, []string{"mail"})
		return programBeside(ctx, rows, programGrantProject), err
	}},
	"ProgramGrants.SetProofs": {refused: true, call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return nil, store.NewProgramGrants(db).SetProofs(ctx, programID(theirs, "live"), json.RawMessage(`[]`))
	}},
	"ProgramGrants.Used": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return nil, store.NewProgramGrants(db).Used(ctx, programID(theirs, "live"), programNow, 0)
	}},
	"ProgramGrants.Adding": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return nil, store.NewProgramGrants(db).Adding(ctx, storetest.AccountID(theirs, 1))
	}},
	"ProgramGrants.CountOf": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramGrants(db).CountOf(ctx, storetest.AccountID(theirs, 1))
	}},
	"ProgramGrants.Page": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return programEach(ctx, append(programBoth(theirs), store.ProgramGrantsOf{}), func(of store.ProgramGrantsOf) ([]identity.ProgramGrant, error) {
			return store.NewProgramGrants(db).Page(ctx, of, []string{"", "acme"}, 0, "", 100)
		})
	}},
	"ProgramGrants.Live": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		rows, err := store.NewProgramGrants(db).Live(ctx, "", 100)
		return programBeside(ctx, rows, programGrantProject), err
	}},
	"ProgramGrants.Counts": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		grants := store.NewProgramGrants(db)
		all, err := grants.Counts(ctx, "", []string{"agent"})
		if err != nil {
			return nil, err
		}
		company, err := grants.Counts(ctx, "acme", []string{"agent"})
		return all["agent"].People + company["agent"].People - 2, err
	}},
	"ProgramGrants.DropEnded": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		n, err := store.NewProgramGrants(db).DropEnded(ctx, programNow, 100)
		return n - 1, err
	}},

	"ProgramTokens.Insert": {refused: true, call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return nil, store.NewProgramTokens(db).Insert(ctx, identity.ProgramToken{
			SHA256: programDigest(theirs, "new"), ProjectID: identity.ProjectOf(theirs).ID, GrantID: programID(theirs, "live"),
			Kind: identity.ProgramRefresh, MadeAtMs: programNow,
		})
	}},
	"ProgramTokens.Get": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramTokens(db).Get(ctx, programDigest(theirs, "live"))
	}},
	"ProgramTokens.Use": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramTokens(db).Use(ctx, programDigest(theirs, "live"), programNow)
	}},
	"ProgramTokens.AnswerLost": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramTokens(db).AnswerLost(ctx, identity.ProgramToken{GrantID: programID(theirs, "live"), SHA256: programDigest(theirs, "live")})
	}},
	"ProgramTokens.Retire": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramTokens(db).Retire(ctx, identity.ProgramToken{GrantID: programID(theirs, "live"), SHA256: programDigest(theirs, "live")}, programNow)
	}},
	"ProgramTokens.DropUsed": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		n, err := store.NewProgramTokens(db).DropUsed(ctx, programNow, 100)
		return n - 1, err
	}},

	"ProgramRequests.InsertWithin": {refused: true, call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramRequests(db).InsertWithin(ctx, programRequest(theirs, "new"), 100)
	}},
	"ProgramRequests.Get": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramRequests(db).Get(ctx, programID(theirs, "said"))
	}},
	"ProgramRequests.ByShown": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramRequests(db).ByShown(ctx, programDigest(theirs, "open shown"))
	}},
	"ProgramRequests.ByPoll": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramRequests(db).ByPoll(ctx, programDigest(theirs, "open poll"))
	}},
	"ProgramRequests.ByTrade": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramRequests(db).ByTrade(ctx, programDigest(theirs, "said"))
	}},
	"ProgramRequests.Lock": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramRequests(db).Lock(ctx, programID(theirs, "said"))
	}},
	"ProgramRequests.Take": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramRequests(db).Take(ctx, programID(theirs, "open"), storetest.AccountID(ctx, 1))
	}},
	"ProgramRequests.Answer": {refused: true, call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramRequests(db).Answer(ctx, programRequest(theirs, "open", programSaid(theirs, "new", 1)))
	}},
	"ProgramRequests.Traded": {refused: true, call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return nil, store.NewProgramRequests(db).Traded(ctx, programID(theirs, "said"), "grant", programNow)
	}},
	"ProgramRequests.Polled": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		seconds, tooSoon, err := store.NewProgramRequests(db).Polled(ctx, programDigest(theirs, "open poll"), programNow)
		if tooSoon {
			seconds++
		}
		return seconds, err
	}},
	"ProgramRequests.End": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		ended := 0
		for _, of := range programBoth(theirs) {
			n, err := store.NewProgramRequests(db).End(ctx, of, programNow)
			if err != nil {
				return nil, err
			}
			ended += n
		}
		return ended - 2, nil
	}},
	"ProgramRequests.DropOld": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		n, err := store.NewProgramRequests(db).DropOld(ctx, programNow, 100)
		return n - 1, err
	}},

	"ProgramAsks.Add": {refused: true, call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramAsks(db).Add(ctx, programAsk(theirs, "beta", "agent", 1, programNow))
	}},
	"ProgramAsks.Asked": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return store.NewProgramAsks(db).Asked(ctx, storetest.AccountID(theirs, 1), "agent")
	}},
	"ProgramAsks.Newest": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		rows, counts, err := store.NewProgramAsks(db).Newest(ctx, "acme", []string{"agent"}, 100)
		if counts["agent"] != 1 {
			return counts, err
		}
		return programBeside(ctx, rows, programAskProject), err
	}},
	"ProgramAsks.Answer": {call: func(ctx, _ context.Context, db *store.DB) (any, error) {
		rows, err := store.NewProgramAsks(db).Answer(ctx, "", "agent")
		return programBeside(ctx, rows, programAskProject), err
	}},
	"ProgramAsks.TakeBack": {call: func(ctx, theirs context.Context, db *store.DB) (any, error) {
		return nil, store.NewProgramAsks(db).TakeBack(ctx, storetest.AccountID(theirs, 1), "")
	}},
}

// programEach are the grants of other projects that a method returns for any of these.
func programEach(ctx context.Context, named []store.ProgramGrantsOf, call func(of store.ProgramGrantsOf) ([]identity.ProgramGrant, error)) ([]identity.ProgramGrant, error) {
	var beside []identity.ProgramGrant
	for _, of := range named {
		rows, err := call(of)
		if err != nil {
			return nil, err
		}
		beside = append(beside, programBeside(ctx, rows, programGrantProject)...)
	}
	return beside, nil
}

func TestProgramRowsStayInTheirProject(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t, sessionConns)
	programStay(t, db,
		[]any{store.NewProgramGrants(db), store.NewProgramTokens(db), store.NewProgramRequests(db), store.NewProgramAsks(db)},
		[]string{"program_grants", "program_tokens", "program_requests", "program_asks"},
		programRowsAdd, programRowCalls)
}

func TestLiveAndEndedAtOnce(t *testing.T) {
	t.Parallel()
	const rounds, grantsEach = 500, 100
	db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 4 })
	storetest.Accounts(ctx, t, db, 1)
	grants, project := store.NewProgramGrants(db), identity.ProjectOf(ctx).ID
	ids := make([]string, 0, grantsEach)
	for n := range grantsEach {
		// The order in which each index has them is not that of the ids.
		ids = append(ids, programGrantAdd(ctx, t, db, strconv.Itoa(n*37%grantsEach), 1, func(g *identity.ProgramGrant) {
			g.MadeAtMs, g.EndsAtMs = programNow+int64(n), programNow+int64(grantsEach-n)
		}).ID)
	}

	end := func(of store.ProgramGrantsOf, why string) func(ctx context.Context) ([]identity.ProgramGrant, error) {
		return func(ctx context.Context) ([]identity.ProgramGrant, error) {
			return grants.End(ctx, of, why, "somebody", programNow+1)
		}
	}
	calls := []func(ctx context.Context) ([]identity.ProgramGrant, error){
		end(store.ProgramGrantsOf{UserID: storetest.AccountID(ctx, 1)}, "signed_out"),
		end(store.ProgramGrantsOf{ClientID: "agent"}, "program_refused"),
		end(store.ProgramGrantsOf{Resource: programMail}, "service_removed"),
		func(ctx context.Context) ([]identity.ProgramGrant, error) { // The sweep, which ends each whose time is over.
			var over []identity.ProgramGrant
			for _, id := range slices.Backward(ids) {
				ended, err := grants.End(ctx, store.ProgramGrantsOf{ID: id}, "expired", "", programNow+1)
				if err != nil {
					return nil, err
				}
				over = append(over, ended...)
			}
			return over, nil
		},
	}

	for round := range rounds {
		_, err := db.Exec(ctx, `UPDATE program_grants SET ended_at_ms = 0, ended_why = '', ended_by = '' WHERE project_id = $1`, project)
		require.NoError(t, err)

		limited, cancel := context.WithTimeout(ctx, 5*time.Second)
		ended, errs := make([][]identity.ProgramGrant, len(calls)), make([]error, len(calls))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i, call := range calls {
			wg.Go(func() {
				<-start
				ended[i], errs[i] = call(limited)
			})
		}
		close(start)
		wg.Wait()
		cancel()
		for _, err := range errs {
			require.NoError(t, err, "round %d", round)
		}

		all := slices.Concat(ended...)
		slices.SortFunc(all, func(a, b identity.ProgramGrant) int { return cmp.Compare(a.ID, b.ID) })
		kept, err := store.All[identity.ProgramGrant](ctx, db, `
			SELECT `+store.Columns[identity.ProgramGrant]()+` FROM program_grants WHERE project_id = $1 ORDER BY id COLLATE "C"`, project)
		require.NoError(t, err)
		require.Len(t, kept, grantsEach)
		require.Equal(t, kept, all, "round %d: each is ended once, and has the reason of the one that ended it", round)
	}
}

func TestThePlansUseTheirIndexes(t *testing.T) {
	t.Parallel()
	const people, each = 1_000, 20
	var statements programStatements
	db, ctx := storetest.New(t, sessionConns, statements.of)
	storetest.Accounts(ctx, t, db, people)
	account := storetest.AccountID(ctx, 1)
	person := account[:len(account)-1]
	// One grant in ten ended, one token in ten was traded, and one request in two hundred can still be answered.
	adminExec(ctx, t, db, `
		INSERT INTO program_grants (id, project_id, user_id, tenant_id, client_id, resource, scopes, proofs, made_at_ms, client_request_id, ended_at_ms, ended_why)
		SELECT concat($1::text, '/', n), $1, concat($2::text, n % $3::bigint + 1), CASE WHEN n % 3 = 0 THEN '' ELSE concat('tenant ', n % 200) END,
			concat('agent ', n % 2000), concat('https://', n % 500, '.example.com'), ARRAY['read'], '[]', n, concat('request ', n),
			CASE WHEN n % 10 = 0 THEN n ELSE 0 END, CASE WHEN n % 10 = 0 THEN 'unused' ELSE '' END
		FROM generate_series(1, $3::bigint * $4::bigint) AS n`, person, people, each)
	adminExec(ctx, t, db, `
		INSERT INTO program_tokens (sha256, project_id, grant_id, kind, made_at_ms, used_at_ms)
		SELECT sha256(concat($1::text, '/token ', n)::bytea), $1, concat($1::text, '/', n), 'refresh', n, CASE WHEN n % 10 = 1 THEN n ELSE 0 END
		FROM generate_series(1, $2::bigint) AS n`, people*each)
	adminExec(ctx, t, db, `
		INSERT INTO program_requests (id, project_id, client_id, resource, scopes, shown_sha256, poll_sha256, poll_seconds, asked_from,
			asked_at_ms, expires_at_ms, user_id, answer, given, proofs, trade_sha256)
		SELECT concat($1::text, '/', n), $1, concat('agent ', n % 2000), concat('https://', n % 500, '.example.com'), ARRAY['read'],
			sha256(concat($1::text, '/', n, ' shown')::bytea), sha256(concat($1::text, '/', n, ' poll')::bytea), 5, concat('203.0.113.', n % 250),
			n, CASE WHEN n % 200 = 0 THEN $3::bigint ELSE n END, concat($2::text, n % 1000 + 1), 'yes', ARRAY['read'], '[]',
			sha256(concat($1::text, '/', n, ' trade')::bytea)
		FROM generate_series(1, $4::bigint) AS n`, person, programNow+600_000, people*each)
	adminExec(ctx, t, db, `
		INSERT INTO program_asks (project_id, tenant_id, client_id, user_id, asked_at_ms)
		SELECT $1::text, concat('tenant ', n % 200), concat('agent ', n % 2000), concat($2::text, n % 1000 + 1), n
		FROM generate_series(1, $3::bigint) AS n ON CONFLICT DO NOTHING`, person, people*each)
	_, err := db.Exec(ctx, `ANALYZE program_grants, program_tokens, program_requests, program_asks`)
	require.NoError(t, err)

	grants, tokens := store.NewProgramGrants(db), store.NewProgramTokens(db)
	requests, asks := store.NewProgramRequests(db), store.NewProgramAsks(db)
	own, id := store.ProgramGrantsOf{UserID: account}, programID(ctx, "7")
	clients := []string{"agent 1", "agent 2", "agent 3"}
	statements.take()
	for _, tc := range []struct {
		name string
		run  func(ctx context.Context) error
	}{
		{"a renewal", func(ctx context.Context) error {
			if _, err := tokens.Get(ctx, programDigest(ctx, "token 7")); err != nil {
				return err
			}
			if _, err := grants.Lock(ctx, store.ProgramGrantsOf{ID: id}); err != nil {
				return err
			}
			if _, err := tokens.Use(ctx, programDigest(ctx, "token 7"), programNow); err != nil {
				return err
			}
			next := identity.ProgramToken{
				SHA256: programDigest(ctx, "token new"), ProjectID: identity.ProjectOf(ctx).ID, GrantID: id,
				Kind: identity.ProgramRefresh, MadeAtMs: programNow,
			}
			if err := tokens.Insert(ctx, next); err != nil {
				return err
			}
			return grants.Used(ctx, id, programNow, 60_000)
		}},
		{"a question of a service", func(ctx context.Context) error {
			if _, err := tokens.Get(ctx, programDigest(ctx, "token 8")); err != nil {
				return err
			}
			_, err := grants.Get(ctx, id)
			return err
		}},
		{"what a person has", func(ctx context.Context) error {
			if _, err := grants.CountOf(ctx, account); err != nil {
				return err
			}
			if _, err := grants.OfRequest(ctx, account, "request 7"); err != nil {
				return err
			}
			if _, err := asks.Asked(ctx, account, "agent 1"); err != nil {
				return err
			}
			for _, tenantIDs := range [][]string{nil, {""}, {"", "tenant 1"}} {
				if _, err := grants.Page(ctx, own, tenantIDs, 0, "", 50); err != nil {
					return err
				}
			}
			return nil
		}},
		{"the list of a company", func(ctx context.Context) error {
			if _, err := grants.Page(ctx, store.ProgramGrantsOf{}, []string{"tenant 1"}, 0, "", 50); err != nil {
				return err
			}
			if _, err := grants.Counts(ctx, "tenant 1", clients); err != nil {
				return err
			}
			_, _, err := asks.Newest(ctx, "tenant 1", clients, 20)
			return err
		}},
		{"the list of a project", func(ctx context.Context) error {
			for _, of := range []store.ProgramGrantsOf{{ClientID: "agent 1"}, {Resource: "https://1.example.com"}, {TenantID: "tenant 1"}} {
				if _, err := grants.Page(ctx, of, nil, 0, "", 50); err != nil {
					return err
				}
			}
			_, err := grants.Counts(ctx, "", clients)
			return err
		}},
		{"a request until it is traded", func(ctx context.Context) error {
			if _, err := requests.InsertWithin(ctx, programRequest(ctx, "new"), 1000); err != nil {
				return err
			}
			for name, by := range map[string]func(context.Context, []byte) (*identity.ProgramRequest, error){
				"7 shown": requests.ByShown, "7 poll": requests.ByPoll, "7 trade": requests.ByTrade,
			} {
				if _, err := by(ctx, programDigest(ctx, name)); err != nil {
					return err
				}
			}
			if _, _, err := requests.Polled(ctx, programDigest(ctx, "7 poll"), programNow); err != nil {
				return err
			}
			if _, err := requests.Take(ctx, programID(ctx, "new"), account); err != nil {
				return err
			}
			if _, err := requests.Lock(ctx, programID(ctx, "new")); err != nil {
				return err
			}
			return requests.Traded(ctx, programID(ctx, "200"), id, programNow)
		}},
		{"the end of somebody", func(ctx context.Context) error {
			if _, err := requests.End(ctx, own, programNow); err != nil {
				return err
			}
			_, err := grants.End(ctx, own, "signed_out", "", programNow)
			return err
		}},
		{"a sweep", func(ctx context.Context) error {
			const atOnce = 1000
			if _, err := grants.Live(ctx, "", atOnce); err != nil {
				return err
			}
			for _, drop := range []func(ctx context.Context, beforeMs int64, limit int) (int, error){
				grants.DropEnded, tokens.DropUsed, requests.DropOld,
			} {
				if _, err := drop(ctx, programNow, atOnce); err != nil {
					return err
				}
			}
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, db.InTx(ctx, tc.run))
			plans := statements.plans(ctx, t, db)
			require.NotEmpty(t, plans)
			for _, plan := range plans {
				assert.NotRegexp(t, programReadWhole, plan)
			}
		})
	}
}

// programReadWhole is a plan that reads one of the four tables from its first row to its last.
var programReadWhole = regexp.MustCompile(`Seq Scan on program_(grants|tokens|requests|asks)\b`)
