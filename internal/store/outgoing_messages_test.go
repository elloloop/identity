package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// outgoing is a message of the project of ctx that waits since the time 1000, changed by change. Its id begins with the
// project's, as an id is taken by one message in the whole database.
func outgoing(ctx context.Context, name string, change ...func(*identity.Outgoing)) identity.Outgoing {
	m := identity.Outgoing{
		ID: outgoingID(ctx, name), ProjectID: identity.ProjectOf(ctx).ID, Kind: "way_added", Channel: "mail",
		UserID: "alice", ToAddress: "alice@acme.example", ToDigest: []byte("digest of alice"), ToDomain: "acme.example",
		Language: "en", Fields: json.RawMessage(`{}`), CreatedAtMs: 1000, NextTryAtMs: 1000,
	}
	for _, c := range change {
		c(&m)
	}
	return m
}

func outgoingID(ctx context.Context, name string) string {
	return identity.ProjectOf(ctx).ID + "/" + name
}

// outgoingSent makes a message one that the relay took at atMs.
func outgoingSent(atMs int64) func(*identity.Outgoing) {
	return func(m *identity.Outgoing) {
		m.SentAtMs, m.ToAddress, m.SentFrom, m.Tries = atMs, "", "hello@acme.example", 1
	}
}

func outgoingDue(atMs int64) func(*identity.Outgoing) {
	return func(m *identity.Outgoing) { m.NextTryAtMs = atMs }
}

func outgoingWritten(atMs int64) func(*identity.Outgoing) {
	return func(m *identity.Outgoing) { m.CreatedAtMs = atMs }
}

// outgoingOf makes a message one that a company's people sent.
func outgoingOf(tenantID, kind string) func(*identity.Outgoing) {
	return func(m *identity.Outgoing) { m.TenantID, m.Kind = tenantID, kind }
}

func outgoingPut(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.Outgoing) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "outgoing_messages", rows...))
}

// outgoingRows returns what the project of ctx has in the table, by id.
func outgoingRows(ctx context.Context, t *testing.T, db *store.DB) []identity.Outgoing {
	t.Helper()
	rows, err := store.All[identity.Outgoing](ctx, db, `
		SELECT `+store.Columns[identity.Outgoing]()+` FROM outgoing_messages WHERE project_id = $1 ORDER BY id`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

// outgoingRow returns a message that has to be there.
func outgoingRow(ctx context.Context, t *testing.T, db *store.DB, name string) identity.Outgoing {
	t.Helper()
	for _, row := range outgoingRows(ctx, t, db) {
		if row.ID == outgoingID(ctx, name) {
			return row
		}
	}
	require.Fail(t, "the message "+name+" is not there")
	return identity.Outgoing{}
}

func outgoingIDs(rows []identity.Outgoing) []string {
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	slices.Sort(ids)
	return ids
}

func TestOutgoingMessagesAdd(t *testing.T) {
	t.Parallel()

	t.Run("every column is kept", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		m := identity.Outgoing{
			ID: outgoingID(ctx, "whole"), ProjectID: identity.ProjectOf(ctx).ID, Kind: "place_ended", Channel: "mail",
			EventID: "event", UserID: "alice", TenantID: "acme", ToAddress: "alice@acme.example", ToDigest: []byte{0, 1, 255},
			ToDomain: "acme.example", Language: "pt-BR", Fields: json.RawMessage(`{"tenant":"Acme"}`), SentFrom: "hello@acme.example",
			CreatedAtMs: 1000, NextTryAtMs: 2000, Tries: 3, SentAtMs: 4000, Outcome: "bounced",
		}
		added, err := store.NewOutgoingMessages(db).Add(ctx, m)
		require.NoError(t, err)
		assert.True(t, added)
		got := outgoingRow(ctx, t, db, "whole")
		assert.JSONEq(t, string(m.Fields), string(got.Fields))
		got.Fields = m.Fields
		assert.Equal(t, m, got)
	})

	told := func(m *identity.Outgoing) { m.EventID = "event" }
	for _, tc := range []struct {
		name   string
		change []func(*identity.Outgoing)
		added  bool
	}{
		{"the same event, kind and address", []func(*identity.Outgoing){told}, false},
		{"another event", []func(*identity.Outgoing){func(m *identity.Outgoing) { m.EventID = "event 2" }}, true},
		{"another kind", []func(*identity.Outgoing){told, func(m *identity.Outgoing) { m.Kind = "way_removed" }}, true},
		{"another address", []func(*identity.Outgoing){told, func(m *identity.Outgoing) { m.ToDigest = []byte("digest of al") }}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			outgoingPut(ctx, t, db, outgoing(ctx, "first", told))
			added, err := store.NewOutgoingMessages(db).Add(ctx, outgoing(ctx, "second", tc.change...))
			require.NoError(t, err)
			assert.Equal(t, tc.added, added)
			want := []string{outgoingID(ctx, "first")}
			if tc.added {
				want = append(want, outgoingID(ctx, "second"))
			}
			assert.Equal(t, want, outgoingIDs(outgoingRows(ctx, t, db)))
		})
	}

	t.Run("the same news of one event that went already", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		outgoingPut(ctx, t, db, outgoing(ctx, "first", told, outgoingSent(2000)))
		added, err := store.NewOutgoingMessages(db).Add(ctx, outgoing(ctx, "second", told))
		require.NoError(t, err)
		assert.False(t, added)
	})

	t.Run("the same event in another project", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		other := storetest.Project(t, db)
		outgoingPut(other, t, db, outgoing(other, "first", told))
		added, err := store.NewOutgoingMessages(db).Add(ctx, outgoing(ctx, "first", told))
		require.NoError(t, err)
		assert.True(t, added)
	})

	t.Run("two without an event are two", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		for _, name := range []string{"first", "second"} {
			added, err := store.NewOutgoingMessages(db).Add(ctx, outgoing(ctx, name))
			require.NoError(t, err)
			assert.True(t, added)
		}
		assert.Len(t, outgoingRows(ctx, t, db), 2)
	})

	t.Run("undone with its transaction", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		undo := errors.New("undo")
		require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
			added, err := store.NewOutgoingMessages(db).Add(ctx, outgoing(ctx, "first", told))
			assert.True(t, added)
			return errors.Join(err, undo)
		}), undo)
		assert.Empty(t, outgoingRows(ctx, t, db))
	})

	t.Run("two at the same moment add one", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		added, errs := make([]bool, 2), make([]error, 2)
		outgoingAtOnce(func(n int) {
			added[n], errs[n] = store.NewOutgoingMessages(db).Add(ctx, outgoing(ctx, strconv.Itoa(n), told))
		})
		require.NoError(t, errors.Join(errs...))
		assert.ElementsMatch(t, []bool{true, false}, added)
		assert.Len(t, outgoingRows(ctx, t, db), 1)
	})
}

// outgoingAtOnce runs do for 0 and 1 at the same moment, and returns when both are done.
func outgoingAtOnce(do func(n int)) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for n := range 2 {
		wg.Go(func() {
			<-start
			do(n)
		})
	}
	close(start)
	wg.Wait()
}

func TestOutgoingMessagesClaim(t *testing.T) {
	t.Parallel()

	t.Run("what is due and nothing else", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
		got, err := messages.Claim(ctx, project, 5000, 9000, 10)
		require.NoError(t, err)
		assert.Empty(t, got, "there is nothing")

		other := storetest.Project(t, db)
		outgoingPut(ctx, t, db, outgoing(ctx, "due", outgoingDue(5000)), outgoing(ctx, "later", outgoingDue(5001)),
			outgoing(ctx, "sent", outgoingDue(4000), outgoingSent(4500)))
		outgoingPut(other, t, db, outgoing(other, "due", outgoingDue(5000)))

		got, err = messages.Claim(ctx, project, 5000, 9000, 10)
		require.NoError(t, err)
		want := outgoing(ctx, "due", outgoingDue(9000), func(m *identity.Outgoing) { m.Tries = 1 })
		assert.Equal(t, []identity.Outgoing{want}, got)
		assert.Equal(t, want, outgoingRow(ctx, t, db, "due"))
		assert.Zero(t, outgoingRow(ctx, t, db, "later").Tries)
		assert.Zero(t, outgoingRow(other, t, db, "due").Tries, "another project's is not touched")
	})

	t.Run("again only once the lease is over", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
		outgoingPut(ctx, t, db, outgoing(ctx, "due", outgoingDue(5000)))
		for _, step := range []struct {
			nowMs int64
			tries []int32
		}{{5000, []int32{1}}, {8999, []int32{}}, {9000, []int32{2}}} {
			got, err := messages.Claim(ctx, project, step.nowMs, step.nowMs+4000, 10)
			require.NoError(t, err)
			tries := []int32{}
			for _, m := range got {
				tries = append(tries, m.Tries)
			}
			assert.Equal(t, step.tries, tries, "at %d", step.nowMs)
		}
	})

	t.Run("no more than the limit, the longest due first", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
		outgoingPut(ctx, t, db, outgoing(ctx, "a", outgoingDue(3000)), outgoing(ctx, "b", outgoingDue(1000)),
			outgoing(ctx, "c", outgoingDue(2000)))
		got, err := messages.Claim(ctx, project, 5000, 9000, 2)
		require.NoError(t, err)
		assert.Equal(t, []string{outgoingID(ctx, "b"), outgoingID(ctx, "c")}, outgoingIDs(got))
	})

	t.Run("two at once share them out", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
		var all []string
		for n := range 10 {
			name := strconv.Itoa(n)
			all = append(all, outgoingID(ctx, name))
			outgoingPut(ctx, t, db, outgoing(ctx, name))
		}
		got, errs := make([][]identity.Outgoing, 2), make([]error, 2)
		outgoingAtOnce(func(n int) {
			for {
				some, err := messages.Claim(ctx, project, 5000, 9000, 3)
				if err != nil || len(some) == 0 {
					errs[n] = err
					return
				}
				got[n] = append(got[n], some...)
			}
		})
		require.NoError(t, errors.Join(errs...))
		assert.Equal(t, all, outgoingIDs(slices.Concat(got...)), "each once, and all of them")
	})

	t.Run("it waits for nobody who holds one", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
		outgoingPut(ctx, t, db, outgoing(ctx, "held"), outgoing(ctx, "free", outgoingDue(2000)))
		require.NoError(t, db.InTx(ctx, func(held context.Context) error {
			first, err := messages.Claim(held, project, 5000, 9000, 1)
			require.NoError(t, err)
			assert.Equal(t, []string{outgoingID(ctx, "held")}, outgoingIDs(first))
			second, err := messages.Claim(ctx, project, 5000, 9000, 1)
			require.NoError(t, err)
			assert.Equal(t, []string{outgoingID(ctx, "free")}, outgoingIDs(second), "on another connection, meanwhile")
			return nil
		}))
	})
}

func TestOutgoingMessagesSent(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
	names := func(m *identity.Outgoing) { m.Fields = json.RawMessage(`{"who": "bob@acme.example"}`) }
	outgoingPut(ctx, t, db, outgoing(ctx, "one", names), outgoing(ctx, "two", names))
	outgoingPut(other, t, db, outgoing(other, "one", names))

	require.NoError(t, messages.Sent(ctx, project, outgoingID(ctx, "one"), 5000, "hello@acme.example", "de"))
	want := outgoing(ctx, "one", func(m *identity.Outgoing) {
		m.SentAtMs, m.SentFrom, m.Language, m.ToAddress = 5000, "hello@acme.example", "de", ""
	})
	assert.Equal(t, want, outgoingRow(ctx, t, db, "one"), "the address and whom it named are gone, and its digest and domain stay")

	require.NoError(t, messages.Sent(ctx, project, outgoingID(ctx, "one"), 6000, "other@acme.example", "fr"))
	assert.Equal(t, want, outgoingRow(ctx, t, db, "one"), "said twice it keeps the first time")

	require.NoError(t, messages.Sent(ctx, project, "nobody's", 6000, "hello@acme.example", "de"))
	require.NoError(t, messages.Sent(ctx, project, outgoingID(other, "one"), 6000, "hello@acme.example", "de"))
	assert.Equal(t, outgoing(ctx, "two", names), outgoingRow(ctx, t, db, "two"))
	assert.Equal(t, outgoing(other, "one", names), outgoingRow(other, t, db, "one"), "another project's waits on")
}

func TestOutgoingMessagesLater(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
	outgoingPut(ctx, t, db, outgoing(ctx, "waits"), outgoing(ctx, "sent", outgoingSent(2000)))

	require.NoError(t, messages.Later(ctx, project, outgoingID(ctx, "waits"), 7000))
	got, err := messages.Claim(ctx, project, 6999, 9000, 10)
	require.NoError(t, err)
	assert.Empty(t, got, "not before its time")
	got, err = messages.Claim(ctx, project, 7000, 9000, 10)
	require.NoError(t, err)
	assert.Equal(t, []string{outgoingID(ctx, "waits")}, outgoingIDs(got))

	require.NoError(t, messages.Later(ctx, project, outgoingID(ctx, "sent"), 7000))
	assert.Equal(t, outgoing(ctx, "sent", outgoingSent(2000)), outgoingRow(ctx, t, db, "sent"), "what was sent stays sent")
}

func TestOutgoingMessagesDrop(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
	outgoingPut(ctx, t, db, outgoing(ctx, "waits"), outgoing(ctx, "sent", outgoingSent(2000)))
	outgoingPut(other, t, db, outgoing(other, "waits"))

	for _, id := range []string{outgoingID(ctx, "waits"), outgoingID(ctx, "sent"), "nobody's", outgoingID(other, "waits")} {
		require.NoError(t, messages.Drop(ctx, project, id))
	}
	assert.Equal(t, []string{outgoingID(ctx, "sent")}, outgoingIDs(outgoingRows(ctx, t, db)), "a bounce may still name it")
	assert.Len(t, outgoingRows(other, t, db), 1, "another project's stays")
}

func TestOutgoingMessagesReport(t *testing.T) {
	t.Parallel()

	t.Run("once, and only of what was sent here", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		other := storetest.Project(t, db)
		messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
		outgoingPut(ctx, t, db, outgoing(ctx, "sent", outgoingSent(2000)), outgoing(ctx, "waits"))
		outgoingPut(other, t, db, outgoing(other, "sent", outgoingSent(2000)))

		got, err := messages.Report(ctx, project, outgoingID(ctx, "sent"), "bounced")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, outgoing(ctx, "sent", outgoingSent(2000), func(m *identity.Outgoing) { m.Outcome = "bounced" }), *got)

		for _, again := range []struct{ name, id, outcome string }{
			{"the same again", outgoingID(ctx, "sent"), "bounced"},
			{"complained after it bounced", outgoingID(ctx, "sent"), "complained"},
			{"nobody's", "nobody's", "bounced"},
			{"another project's", outgoingID(other, "sent"), "bounced"},
			{"one that still waits", outgoingID(ctx, "waits"), "bounced"},
		} {
			got, err := messages.Report(ctx, project, again.id, again.outcome)
			require.NoError(t, err, again.name)
			assert.Nil(t, got, again.name)
		}
		assert.Equal(t, "bounced", outgoingRow(ctx, t, db, "sent").Outcome)
		assert.Empty(t, outgoingRow(other, t, db, "sent").Outcome)
	})

	t.Run("of two at the same moment one gets it", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
		outgoingPut(ctx, t, db, outgoing(ctx, "sent", outgoingSent(2000)))
		got, errs := make([]*identity.Outgoing, 2), make([]error, 2)
		outgoingAtOnce(func(n int) { got[n], errs[n] = messages.Report(ctx, project, outgoingID(ctx, "sent"), "bounced") })
		require.NoError(t, errors.Join(errs...))
		assert.NotEqual(t, got[0] == nil, got[1] == nil, "one of them has it")
	})
}

func TestOutgoingMessagesCountSent(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
	count := func(sinceMs int64) int {
		n, err := messages.CountSent(ctx, project, "acme", "invitation", sinceMs)
		require.NoError(t, err)
		return n
	}
	assert.Zero(t, count(0))

	invited := outgoingOf("acme", "invitation")
	outgoingPut(ctx, t, db,
		outgoing(ctx, "before", invited, outgoingSent(4999)),
		outgoing(ctx, "then", invited, outgoingSent(5000)),
		outgoing(ctx, "after", invited, outgoingSent(5001)),
		outgoing(ctx, "waits", invited),
		outgoing(ctx, "another kind", outgoingOf("acme", "place_ended"), outgoingSent(6000)),
		outgoing(ctx, "another company", outgoingOf("beta", "invitation"), outgoingSent(6000)))
	outgoingPut(other, t, db, outgoing(other, "elsewhere", invited, outgoingSent(6000)))
	assert.Equal(t, 2, count(5000))
	assert.Equal(t, 3, count(0), "one that waits was not sent, however far back it is asked")
}

func TestOutgoingMessagesOldestWaiting(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
	oldest := func() int64 {
		at, err := messages.OldestWaiting(ctx, project)
		require.NoError(t, err)
		return at
	}
	outgoingPut(ctx, t, db, outgoing(ctx, "sent", outgoingWritten(1000), outgoingSent(2000)))
	outgoingPut(other, t, db, outgoing(other, "waits", outgoingWritten(500)))
	assert.Zero(t, oldest(), "nothing of this project waits")

	outgoingPut(ctx, t, db, outgoing(ctx, "younger", outgoingWritten(4000)), outgoing(ctx, "older", outgoingWritten(3000)))
	assert.EqualValues(t, 3000, oldest())
}

func TestOutgoingMessagesDeleteSent(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
	outgoingPut(ctx, t, db,
		outgoing(ctx, "1", outgoingSent(2000)), outgoing(ctx, "2", outgoingSent(3000)), outgoing(ctx, "3", outgoingSent(4000)),
		outgoing(ctx, "then", outgoingSent(5000)), outgoing(ctx, "waits", outgoingWritten(1)))
	outgoingPut(other, t, db, outgoing(other, "1", outgoingSent(2000)))

	n, err := messages.DeleteSent(ctx, project, 5000, 2)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, []string{outgoingID(ctx, "3"), outgoingID(ctx, "then"), outgoingID(ctx, "waits")},
		outgoingIDs(outgoingRows(ctx, t, db)), "no more than the limit, and the oldest first")

	n, err = messages.DeleteSent(ctx, project, 5000, 2)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	n, err = messages.DeleteSent(ctx, project, 5000, 2)
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Equal(t, []string{outgoingID(ctx, "then"), outgoingID(ctx, "waits")}, outgoingIDs(outgoingRows(ctx, t, db)))
	assert.Len(t, outgoingRows(other, t, db), 1, "another project's stays")
}

func TestOutgoingMessagesDeleteWaiting(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	messages, project := store.NewOutgoingMessages(db), identity.ProjectOf(ctx).ID
	outgoingPut(ctx, t, db,
		outgoing(ctx, "old", outgoingWritten(4999)), outgoing(ctx, "then", outgoingWritten(5000)),
		outgoing(ctx, "sent", outgoingWritten(1000), outgoingSent(2000)))
	outgoingPut(other, t, db, outgoing(other, "old", outgoingWritten(1000)))

	got, err := messages.DeleteWaiting(ctx, project, 5000)
	require.NoError(t, err)
	assert.Equal(t, []identity.Outgoing{outgoing(ctx, "old", outgoingWritten(4999))}, got)
	assert.Equal(t, []string{outgoingID(ctx, "sent"), outgoingID(ctx, "then")}, outgoingIDs(outgoingRows(ctx, t, db)))
	assert.Len(t, outgoingRows(other, t, db), 1, "another project's stays")

	require.NoError(t, messages.Sent(ctx, project, outgoingID(ctx, "old"), 6000, "hello@acme.example", "en"),
		"the server that was sending it finds no row")
	assert.Len(t, outgoingRows(ctx, t, db), 2)
}
