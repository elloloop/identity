package store_test

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// programRequest is what the program "agent" asks for: to read mail, with an address its answer goes to.
func programRequest(ctx context.Context, name string, change ...func(*identity.ProgramRequest)) identity.ProgramRequest {
	row := identity.ProgramRequest{
		ID: programID(ctx, name), ProjectID: identity.ProjectOf(ctx).ID, ClientID: "agent", Resource: programMail,
		Scopes: []string{"read", "write"}, RedirectURI: "http://127.0.0.1:7000/", State: "state", Challenge: "challenge",
		AskedFrom: "203.0.113.7", AskedAtMs: programNow, ExpiresAtMs: programNow + 600_000, Given: []string{}, Revision: 1,
	}
	for _, change := range change {
		change(&row)
	}
	return row
}

// programShows makes it a request that shows a code, and has the digests of that one and of the one it asks again with.
func programShows(ctx context.Context, name string) func(*identity.ProgramRequest) {
	return func(r *identity.ProgramRequest) {
		r.RedirectURI, r.State, r.Challenge, r.PollSeconds = "", "", "", 5
		r.ShownSHA256, r.PollSHA256 = programDigest(ctx, name+" shown"), programDigest(ctx, name+" poll")
	}
}

// programSaid is a request that the nth account answered with a yes. The code to trade has the digest of its name.
func programSaid(ctx context.Context, name string, n int) func(*identity.ProgramRequest) {
	return func(r *identity.ProgramRequest) {
		r.UserID, r.Answer, r.Given = storetest.AccountID(ctx, n), identity.ProgramAnswerYes, []string{"read"}
		r.Proofs, r.TradeSHA256 = json.RawMessage(`[]`), programDigest(ctx, name)
	}
}

func programRequestAdd(ctx context.Context, t *testing.T, db *store.DB, name string, change ...func(*identity.ProgramRequest)) identity.ProgramRequest {
	t.Helper()
	row := programRequest(ctx, name, change...)
	require.NoError(t, store.Insert(ctx, db, "program_requests", row), name)
	return row
}

func programRequestRead(ctx context.Context, t *testing.T, db *store.DB, name string) *identity.ProgramRequest {
	t.Helper()
	row, err := store.NewProgramRequests(db).Get(ctx, programID(ctx, name))
	require.NoError(t, err)
	return row
}

// programTrue is how many of several calls said yes.
func programTrue(said []bool) int {
	n := 0
	for _, yes := range said {
		if yes {
			n++
		}
	}
	return n
}

func TestProgramRequestsInsertWithin(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t, sessionConns)
	requests := store.NewProgramRequests(db)
	const most = 3
	from := func(address string) func(*identity.ProgramRequest) {
		return func(r *identity.ProgramRequest) { r.AskedFrom = address }
	}
	ranOut := func(r *identity.ProgramRequest) { r.ExpiresAtMs = programNow }

	for _, tc := range []struct {
		name   string
		change func(ctx context.Context, name string) func(*identity.ProgramRequest) // of the one more there is than most-1
		in     bool
	}{
		{"at the most", func(context.Context, string) func(*identity.ProgramRequest) { return from("203.0.113.7") }, false},
		{"one was answered", func(ctx context.Context, name string) func(*identity.ProgramRequest) {
			return programSaid(ctx, name, 1)
		}, true},
		{"one was refused", func(context.Context, string) func(*identity.ProgramRequest) {
			return func(r *identity.ProgramRequest) { r.UserID, r.Answer = "alice", identity.ProgramAnswerNo }
		}, true},
		{"one ran out", func(context.Context, string) func(*identity.ProgramRequest) { return ranOut }, true},
		{"one from another network", func(context.Context, string) func(*identity.ProgramRequest) { return from("203.0.113.8") }, true},
		{"one from no network", func(context.Context, string) func(*identity.ProgramRequest) { return from("") }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, other := storetest.Project(t, db), storetest.Project(t, db)
			for i := range most {
				programRequestAdd(other, t, db, strconv.Itoa(i))
			}
			for i := range most - 1 {
				written, err := requests.InsertWithin(ctx, programRequest(ctx, strconv.Itoa(i)), most)
				require.NoError(t, err)
				require.True(t, written, "under the most, whatever another project has")
			}
			programRequestAdd(ctx, t, db, "more", tc.change(ctx, "more"))

			want := programRequest(ctx, "new")
			written, err := requests.InsertWithin(ctx, want, most)
			require.NoError(t, err)
			assert.Equal(t, tc.in, written)
			got := programRequestRead(ctx, t, db, "new")
			if !tc.in {
				assert.Nil(t, got)
				return
			}
			assert.Equal(t, &want, got, "every column is read back")
		})
	}

	t.Run("twenty at the same moment for the last place", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		for i := range most - 1 {
			programRequestAdd(ctx, t, db, strconv.Itoa(i))
		}
		written := make([]bool, 20)
		calls := make([]func(ctx context.Context) error, len(written))
		for i := range calls {
			calls[i] = func(ctx context.Context) (err error) {
				written[i], err = requests.InsertWithin(ctx, programRequest(ctx, "new "+strconv.Itoa(i)), most)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, calls...)
		assert.Equal(t, 1, programTrue(written))
		assert.Len(t, programLeft(ctx, t, db, "program_requests"), most)
	})

	t.Run("a code that another one has", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		programRequestAdd(ctx, t, db, "first", programShows(ctx, "first"))
		second := programRequest(ctx, "second", programShows(ctx, "second"))
		again := second
		again.ShownSHA256 = programDigest(ctx, "first shown")
		written, err := requests.InsertWithin(ctx, again, most)
		usersRefused(t, err, "program_requests_shown")
		assert.True(t, store.Violates(err, "program_requests_shown"))
		assert.False(t, written)

		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			_, err := requests.InsertWithin(ctx, again, most)
			require.Error(t, err)
			written, err := requests.InsertWithin(ctx, second, most)
			assert.True(t, written, "in one transaction it is asked with another code")
			return err
		}))
		assert.Equal(t, &second, programRequestRead(ctx, t, db, "second"))
	})
}

func TestProgramRequestsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	requests := store.NewProgramRequests(db)
	for _, want := range []identity.ProgramRequest{
		programRequestAdd(ctx, t, db, "shows a code", programShows(ctx, "shows")),
		programRequestAdd(ctx, t, db, "traded", programSaid(ctx, "traded", 1), func(r *identity.ProgramRequest) {
			r.TenantID, r.ActsAsUserID, r.EndsAtMs, r.Proofs = "acme", "helper", programNow+9, json.RawMessage(`[{"way": "password"}]`)
			r.AnsweredFrom, r.AnsweredAtMs, r.TradedAtMs, r.GrantID, r.Revision = "203.0.113.9", programNow+3, programNow+4, "grant", 3
		}),
	} {
		got, err := requests.Get(ctx, want.ID)
		require.NoError(t, err)
		assert.Equal(t, &want, got, "every column is read back")

		got, err = requests.Get(other, want.ID)
		require.NoError(t, err)
		assert.Nil(t, got, "another project's")
	}
	got, err := requests.Get(ctx, programID(ctx, "none"))
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestProgramRequestsBy(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	requests := store.NewProgramRequests(db)
	want := programRequestAdd(ctx, t, db, "one", programShows(ctx, "one"), programSaid(ctx, "one trade", 1))
	programRequestAdd(ctx, t, db, "plain")

	for _, tc := range []struct {
		name string
		by   func(ctx context.Context, sha256 []byte) (*identity.ProgramRequest, error)
		of   []byte
	}{
		{"the code it shows", requests.ByShown, want.ShownSHA256},
		{"the code it asks again with", requests.ByPoll, want.PollSHA256},
		{"the code it trades", requests.ByTrade, want.TradeSHA256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, sha256 := range [][]byte{want.ShownSHA256, want.PollSHA256, want.TradeSHA256, programDigest(ctx, "none")} {
				got, err := tc.by(ctx, sha256)
				require.NoError(t, err)
				if slices.Equal(sha256, tc.of) {
					assert.Equal(t, &want, got)
				} else {
					assert.Nil(t, got, "the digest of another code finds none")
				}
			}
			got, err := tc.by(other, tc.of)
			require.NoError(t, err)
			assert.Nil(t, got, "another project's")
			for _, none := range [][]byte{nil, {}} {
				_, err = tc.by(ctx, none)
				require.ErrorIs(t, err, store.ErrNoCodeDigest)
			}
		})
	}
}

func TestProgramRequestsLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	requests := store.NewProgramRequests(db)
	want := programRequestAdd(ctx, t, db, "one")
	lock := func(ctx context.Context, id string) (row *identity.ProgramRequest) {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) (err error) {
			row, err = requests.Lock(ctx, id)
			return err
		}))
		return row
	}

	assert.Equal(t, &want, lock(ctx, want.ID))
	assert.Nil(t, lock(ctx, programID(ctx, "none")))
	assert.Nil(t, lock(other, want.ID), "another project's")
	_, err := requests.Lock(ctx, want.ID)
	require.ErrorIs(t, err, store.ErrNoTransaction)

	var read *identity.ProgramRequest
	sessionTurns(ctx, t, db, func(ctx context.Context) error {
		if _, err := requests.Lock(ctx, want.ID); err != nil {
			return err
		}
		return requests.Traded(ctx, want.ID, "grant", programNow+7)
	}, func(ctx context.Context) (err error) {
		read, err = requests.Lock(ctx, want.ID)
		return err
	})
	want.TradedAtMs, want.GrantID = programNow+7, "grant"
	assert.Equal(t, &want, read, "the second waits, and reads what the first left")
}

func TestProgramRequestsTake(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	requests := store.NewProgramRequests(db)

	want := programRequestAdd(ctx, t, db, "one")
	want.UserID, want.Revision = "alice", 2
	for _, tc := range []struct{ name, userID string }{
		{"the first who reads it", "alice"}, {"the same again", "alice"}, {"another", "bob"},
	} {
		got, err := requests.Take(ctx, want.ID, tc.userID)
		require.NoError(t, err, tc.name)
		assert.Equal(t, &want, got, tc.name)
		assert.Equal(t, &want, programRequestRead(ctx, t, db, "one"), tc.name)
	}

	late := programRequestAdd(ctx, t, db, "ran out", func(r *identity.ProgramRequest) { r.ExpiresAtMs = 1 })
	late.UserID, late.Revision = "alice", 2
	got, err := requests.Take(ctx, late.ID, "alice")
	require.NoError(t, err)
	assert.Equal(t, &late, got, "one that ran out is read, so that the page can say so")

	got, err = requests.Take(ctx, programID(ctx, "none"), "alice")
	require.NoError(t, err)
	assert.Nil(t, got)

	raced := programRequestAdd(ctx, t, db, "raced")
	got, err = requests.Take(other, raced.ID, "alice")
	require.NoError(t, err)
	assert.Nil(t, got, "another project's")
	_, err = requests.Take(ctx, raced.ID, "")
	require.ErrorIs(t, err, store.ErrNobodyTakes)
	assert.Equal(t, &raced, programRequestRead(ctx, t, db, "raced"))

	var read [2]*identity.ProgramRequest
	take := func(i int, userID string) func(ctx context.Context) error {
		return func(ctx context.Context) (err error) {
			read[i], err = requests.Take(ctx, raced.ID, userID)
			return err
		}
	}
	sessionAtOnce(ctx, t, db, take(0, "alice"), take(1, "bob"))
	assert.Equal(t, read[0], read[1], "of two at the same moment one has it, and both are told who")
	assert.Equal(t, int64(2), read[0].Revision)
	assert.Contains(t, []string{"alice", "bob"}, read[0].UserID)
}

func TestProgramRequestsAnswer(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	requests := store.NewProgramRequests(db)
	want := programRequestAdd(ctx, t, db, "one", programShows(ctx, "one"))

	for _, tc := range []struct {
		name   string
		answer func(*identity.ProgramRequest)
	}{
		{"a yes", func(r *identity.ProgramRequest) {
			r.UserID, r.Answer, r.TenantID, r.ActsAsUserID = "alice", identity.ProgramAnswerYes, "acme", "helper"
			r.Given, r.EndsAtMs, r.Proofs = []string{"read"}, programNow+9000, json.RawMessage(`[{"way": "password"}]`)
			r.AnsweredFrom, r.AnsweredAtMs, r.TradeSHA256 = "203.0.113.9", programNow+3, programDigest(ctx, "trade")
			r.ExpiresAtMs = programNow + 60_000
		}},
		{"a yes again, with another code", func(r *identity.ProgramRequest) {
			r.TradeSHA256, r.AnsweredAtMs, r.ExpiresAtMs = programDigest(ctx, "another trade"), programNow+4, programNow+60_001
		}},
		{"a no", func(r *identity.ProgramRequest) {
			r.Answer, r.TenantID, r.ActsAsUserID = identity.ProgramAnswerNo, "", ""
			r.Given, r.EndsAtMs, r.Proofs, r.TradeSHA256 = nil, 0, nil, nil
		}},
	} {
		tc.answer(&want)
		row := want
		// What was asked is not the answer's to change.
		row.ProjectID, row.ClientID, row.Resource, row.Scopes, row.AskedFrom = "beta", "tool", programFiles, []string{"all"}, ""
		row.ShownSHA256, row.PollSHA256, row.PollSeconds, row.Revision = nil, nil, 60, 9
		revision, err := requests.Answer(ctx, row)
		require.NoError(t, err, tc.name)
		want.Revision++
		if want.Given == nil {
			want.Given = []string{}
		}
		assert.Equal(t, want.Revision, revision, tc.name)
		assert.Equal(t, &want, programRequestRead(ctx, t, db, "one"), tc.name)
	}

	without := want
	without.Answer, without.Given, without.Proofs = identity.ProgramAnswerYes, []string{"read"}, nil
	_, err := requests.Answer(ctx, without)
	var refused *pgconn.PgError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, "23514", refused.Code, "the table takes no yes without its proofs")

	_, err = requests.Answer(other, want)
	require.ErrorIs(t, err, store.ErrNoRequest, "another project's")
	_, err = requests.Answer(ctx, programRequest(ctx, "none"))
	require.ErrorIs(t, err, store.ErrNoRequest)
	assert.Equal(t, &want, programRequestRead(ctx, t, db, "one"))
}

func TestProgramRequestsTraded(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	requests := store.NewProgramRequests(db)
	want := programRequestAdd(ctx, t, db, "one", programSaid(ctx, "one", 1))

	require.ErrorIs(t, requests.Traded(other, want.ID, "grant", programNow+3), store.ErrNotToTrade, "another project's")
	require.NoError(t, requests.Traded(ctx, want.ID, "grant", programNow+3))
	want.TradedAtMs, want.GrantID = programNow+3, "grant"
	require.ErrorIs(t, requests.Traded(ctx, want.ID, "another grant", programNow+4), store.ErrNotToTrade)
	got, err := requests.ByTrade(ctx, want.TradeSHA256)
	require.NoError(t, err)
	assert.Equal(t, &want, got, "a second time changes nothing, and the code is known when it comes again")
	require.ErrorIs(t, requests.Traded(ctx, programID(ctx, "none"), "grant", programNow+3), store.ErrNotToTrade)
}

func TestProgramRequestsPolled(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	requests := store.NewProgramRequests(db)
	want := programRequestAdd(ctx, t, db, "one", programShows(ctx, "one"))

	nowMs := programNow
	for _, tc := range []struct {
		name    string
		afterMs int64
		seconds int32
		tooSoon bool
	}{
		{"the first", 0, 5, false},
		{"one in time", 5_000, 5, false},
		{"one too soon", 4_999, 10, true},
		{"one that kept the shorter wait", 5_000, 15, true},
		{"one that keeps the longer wait", 15_000, 15, false},
	} {
		nowMs += tc.afterMs
		seconds, tooSoon, err := requests.Polled(ctx, want.PollSHA256, nowMs)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.seconds, seconds, tc.name)
		assert.Equal(t, tc.tooSoon, tooSoon, tc.name)
		want.PolledAtMs, want.PollSeconds = nowMs, tc.seconds
		assert.Equal(t, &want, programRequestRead(ctx, t, db, "one"), tc.name)
	}
	for range 15 {
		seconds, tooSoon, err := requests.Polled(ctx, want.PollSHA256, nowMs)
		require.NoError(t, err)
		assert.True(t, tooSoon)
		assert.LessOrEqual(t, seconds, int32(60))
		want.PollSeconds = seconds
	}
	assert.Equal(t, int32(60), want.PollSeconds, "nobody waits longer than a minute")

	for _, tc := range []struct {
		name string
		ctx  context.Context
		of   []byte
	}{
		{"a code that is not there", ctx, programDigest(ctx, "none")},
		{"the code it shows", ctx, want.ShownSHA256},
		{"another project's", other, want.PollSHA256},
	} {
		seconds, tooSoon, err := requests.Polled(tc.ctx, tc.of, nowMs)
		require.NoError(t, err, tc.name)
		assert.Zero(t, seconds, tc.name)
		assert.False(t, tooSoon, tc.name)
	}
	_, _, err := requests.Polled(ctx, nil, nowMs)
	require.ErrorIs(t, err, store.ErrNoCodeDigest)

	raced := programRequestAdd(ctx, t, db, "raced", programShows(ctx, "raced"))
	var soon [2]bool
	poll := func(i int) func(ctx context.Context) error {
		return func(ctx context.Context) (err error) {
			_, soon[i], err = requests.Polled(ctx, raced.PollSHA256, programNow)
			return err
		}
	}
	sessionAtOnce(ctx, t, db, poll(0), poll(1))
	assert.NotEqual(t, soon[0], soon[1], "of two at the same moment one is too soon")
	assert.Equal(t, int32(10), programRequestRead(ctx, t, db, "raced").PollSeconds)
}

func TestProgramRequestsEnd(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	requests := store.NewProgramRequests(db)
	// Alice took the first one and has not answered it. The others but the last were answered.
	add := func(ctx context.Context, t *testing.T) map[string]identity.ProgramRequest {
		t.Helper()
		return map[string]identity.ProgramRequest{
			"a taken": programRequestAdd(ctx, t, db, "a taken", func(r *identity.ProgramRequest) { r.UserID = storetest.AccountID(ctx, 1) }),
			"b hers": programRequestAdd(ctx, t, db, "b hers", programSaid(ctx, "b", 1), func(r *identity.ProgramRequest) {
				r.TenantID, r.ClientID = "acme", "tool"
			}),
			"c as her": programRequestAdd(ctx, t, db, "c as her", programSaid(ctx, "c", 2), func(r *identity.ProgramRequest) {
				r.TenantID, r.ActsAsUserID, r.Resource = "beta", storetest.AccountID(ctx, 1), programFiles
			}),
			"d traded": programRequestAdd(ctx, t, db, "d traded", programSaid(ctx, "d", 1), func(r *identity.ProgramRequest) {
				r.TenantID, r.TradedAtMs, r.GrantID = "acme", programNow+1, "grant"
			}),
			"e unopened": programRequestAdd(ctx, t, db, "e unopened"),
			"f ran out":  programRequestAdd(ctx, t, db, "f ran out", programSaid(ctx, "f", 1), func(r *identity.ProgramRequest) { r.ExpiresAtMs = programNow + 5 }),
		}
	}
	for _, tc := range []struct {
		name string
		of   func(ctx context.Context) store.ProgramGrantsOf
		dead []string
	}{
		{"by its id", func(ctx context.Context) store.ProgramGrantsOf {
			return store.ProgramGrantsOf{ID: programID(ctx, "e unopened")}
		}, []string{"e unopened"}},
		{"one that was traded stays", func(ctx context.Context) store.ProgramGrantsOf {
			return store.ProgramGrantsOf{ID: programID(ctx, "d traded")}
		}, nil},
		{"by a company", func(context.Context) store.ProgramGrantsOf { return store.ProgramGrantsOf{TenantID: "acme"} }, []string{"b hers"}},
		{"by a person, and none that nobody opened", func(ctx context.Context) store.ProgramGrantsOf {
			return store.ProgramGrantsOf{UserID: storetest.AccountID(ctx, 1)}
		}, []string{"a taken", "b hers", "c as her"}},
		{"by a program, those that were answered", func(context.Context) store.ProgramGrantsOf {
			return store.ProgramGrantsOf{ClientID: "agent"}
		}, []string{"c as her"}},
		{"by a program and a person", func(ctx context.Context) store.ProgramGrantsOf {
			return store.ProgramGrantsOf{ClientID: "agent", UserID: storetest.AccountID(ctx, 1)}
		}, []string{"a taken", "c as her"}},
		{"by a service, answered or not", func(context.Context) store.ProgramGrantsOf {
			return store.ProgramGrantsOf{Resource: programMail}
		}, []string{"a taken", "b hers", "e unopened"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, other := storetest.Project(t, db), storetest.Project(t, db)
			rows := add(ctx, t)
			add(other, t)
			theirs := programRows(other, t, db, "program_requests")

			ended, err := requests.End(ctx, tc.of(ctx), programNow+7)
			require.NoError(t, err)
			assert.Equal(t, len(tc.dead), ended)
			for name, row := range rows {
				if slices.Contains(tc.dead, name) {
					row.ExpiresAtMs = row.AskedAtMs // Also for a server whose clock is behind.
				}
				assert.Equal(t, &row, programRequestRead(ctx, t, db, name), name)
			}
			ended, err = requests.End(ctx, tc.of(ctx), programNow+7)
			require.NoError(t, err)
			assert.Zero(t, ended, "a second time ends none")
			assert.Equal(t, theirs, programRows(other, t, db, "program_requests"))
		})
	}

	t.Run("none named", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		add(ctx, t)
		before := programRows(ctx, t, db, "program_requests")
		ended, err := requests.End(ctx, store.ProgramGrantsOf{}, programNow+7)
		require.ErrorIs(t, err, store.ErrNoGrantNamed)
		assert.Zero(t, ended)
		assert.Equal(t, before, programRows(ctx, t, db, "program_requests"))
	})
}

func TestProgramRequestsDropOld(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	requests := store.NewProgramRequests(db)
	for name, atMs := range map[string]int64{"a": 30, "b": 10, "c": 20, "d": 40} {
		programRequestAdd(ctx, t, db, name, func(r *identity.ProgramRequest) { r.ExpiresAtMs = atMs })
	}
	programRequestAdd(other, t, db, "b", func(r *identity.ProgramRequest) { r.ExpiresAtMs = 10 })
	left := func(ctx context.Context) []string { return programLeft(ctx, t, db, "program_requests") }

	n, err := requests.DropOld(ctx, 10, 5)
	require.NoError(t, err)
	assert.Zero(t, n, "one that ran out at that time is not older than it")

	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if _, err := requests.Lock(inside, programID(ctx, "b")); err != nil {
			return err
		}
		n, err := requests.DropOld(ctx, 40, 1)
		assert.Equal(t, 1, n)
		assert.Equal(t, []string{"a", "b", "d"}, left(ctx), "the oldest goes first, but for one that is held")
		return err
	}))

	n, err = requests.DropOld(ctx, 40, 5)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, []string{"d"}, left(ctx))
	assert.Equal(t, []string{"b"}, left(other), "another project's stays")
}
