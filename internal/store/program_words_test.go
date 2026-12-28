package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// programWord is the first word that a company, or the staff with an empty tenantID, said of a program.
func programWord(ctx context.Context, tenantID, clientID, word string, change ...func(*identity.ProgramWord)) identity.ProgramWord {
	row := identity.ProgramWord{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, ClientID: clientID, Word: word, Reach: json.RawMessage(`[]`),
		Note: "We looked at it", Revision: 1, SetBy: "alice", SetAtMs: programNow,
	}
	for _, change := range change {
		change(&row)
	}
	return row
}

func programWordsAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.ProgramWord) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "program_words", rows...))
}

// programWordRead returns what a company or the staff say of a program, or nil.
func programWordRead(ctx context.Context, t *testing.T, db *store.DB, tenantID, clientID string) *identity.ProgramWord {
	t.Helper()
	said, err := store.NewProgramWords(db).Some(ctx, tenantID, []string{clientID})
	require.NoError(t, err)
	if word, there := said[clientID]; there {
		return &word
	}
	return nil
}

func TestProgramWordsOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	words := store.NewProgramWords(db)
	staff := programWord(ctx, "", "agent", identity.ProgramVouched, func(w *identity.ProgramWord) {
		w.Name, w.LogoURL = "The agent", "https://example.com/logo.png"
	})
	acme := programWord(ctx, "acme", "agent", identity.ProgramAllowed, func(w *identity.ProgramWord) {
		w.Reach = json.RawMessage(`[{"scopes": ["read"], "resource": "https://mail.example.com"}]`)
	})
	beta := programWord(ctx, "beta", "agent", identity.ProgramRefused)
	tool := programWord(ctx, "acme", "tool", identity.ProgramRefused)
	programWordsAdd(ctx, t, db, staff, acme, beta, tool)

	for _, tc := range []struct {
		name, clientID string
		tenantIDs      []string
		want           map[string]identity.ProgramWord
	}{
		{"the staff's alone", "agent", nil, map[string]identity.ProgramWord{"": staff}},
		{"one company's beside it", "agent", []string{"acme"}, map[string]identity.ProgramWord{"": staff, "acme": acme}},
		{"those of two", "agent", []string{"beta", "acme"}, map[string]identity.ProgramWord{"": staff, "acme": acme, "beta": beta}},
		{"one company's alone", "tool", []string{"acme"}, map[string]identity.ProgramWord{"acme": tool}},
		{"a company's that was not asked for", "tool", []string{"beta"}, map[string]identity.ProgramWord{}},
		{"none", "nobody", []string{"acme"}, map[string]identity.ProgramWord{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			said, err := words.Of(ctx, tc.clientID, tc.tenantIDs...)
			require.NoError(t, err)
			assert.Equal(t, tc.want, said)
			said, err = words.Of(other, tc.clientID, tc.tenantIDs...)
			require.NoError(t, err)
			assert.Empty(t, said, "another project's")
		})
	}
}

func TestProgramWordsSome(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	words := store.NewProgramWords(db)
	staff := programWord(ctx, "", "agent", identity.ProgramRefused)
	agent, tool := programWord(ctx, "acme", "agent", identity.ProgramAllowed), programWord(ctx, "acme", "tool", identity.ProgramRefused)
	programWordsAdd(ctx, t, db, staff, agent, tool,
		programWord(ctx, "acme", "not asked for", identity.ProgramRefused), programWord(ctx, "beta", "other", identity.ProgramRefused))

	asked := []string{"tool", "agent", "other"}
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		tenantID string
		want     map[string]identity.ProgramWord
	}{
		{"two of three", ctx, "acme", map[string]identity.ProgramWord{"agent": agent, "tool": tool}},
		{"the staff's, which are no company's", ctx, "", map[string]identity.ProgramWord{"agent": staff}},
		{"another project's", other, "acme", map[string]identity.ProgramWord{}},
	} {
		said, err := words.Some(tc.ctx, tc.tenantID, asked)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, said, tc.name)
	}
	said, err := words.Some(programKnownGone(ctx), "acme", nil)
	require.NoError(t, err, "none asked for reads nothing")
	assert.Empty(t, said)
}

func TestProgramWordsPut(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	words := store.NewProgramWords(db)
	staff := programWord(ctx, "", "agent", identity.ProgramVouched)
	beta := programWord(ctx, "beta", "agent", identity.ProgramRefused)
	programWordsAdd(ctx, t, db, staff, beta)
	put := func(name string, row identity.ProgramWord, was int64, want bool) {
		t.Helper()
		written, err := words.Put(ctx, row, was)
		require.NoError(t, err, name)
		assert.Equal(t, want, written, name)
	}

	first := programWord(ctx, "acme", "agent", identity.ProgramRefused, func(w *identity.ProgramWord) { w.Reach, w.Revision = nil, 7 })
	put("a change of what was never said", first, 1, false)
	assert.Nil(t, programWordRead(ctx, t, db, "acme", "agent"))
	put("the first", first, 0, true)
	want := first
	want.Reach, want.Revision = json.RawMessage(`[]`), 1
	assert.Equal(t, &want, programWordRead(ctx, t, db, "acme", "agent"), "it has the first revision, and an empty reach")

	second := programWord(ctx, "acme", "agent", identity.ProgramAllowed, func(w *identity.ProgramWord) {
		w.Reach, w.Note = json.RawMessage(`[{"resource": "https://mail.example.com"}]`), "For the weekly report"
		w.SetBy, w.SetAtMs = "bob", programNow+1
	})
	put("0 where there is one", second, 0, false)
	assert.Equal(t, &want, programWordRead(ctx, t, db, "acme", "agent"))
	put("a change", second, 1, true)
	second.Revision = 2
	assert.Equal(t, &second, programWordRead(ctx, t, db, "acme", "agent"))
	put("an old revision", first, 1, false)
	assert.Equal(t, &second, programWordRead(ctx, t, db, "acme", "agent"))

	named := programWord(ctx, "", "agent", identity.ProgramVouched, func(w *identity.ProgramWord) {
		w.Name, w.LogoURL = "The agent", "https://example.com/logo.png"
	})
	put("the staff's", named, 1, true)
	named.Revision = 2
	assert.Equal(t, &named, programWordRead(ctx, t, db, "", "agent"))
	assert.Equal(t, &beta, programWordRead(ctx, t, db, "beta", "agent"), "what another company says stays")

	for _, was := range []int64{0, 1} {
		written := make([]bool, 2)
		say := func(i int, word string) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				written[i], err = words.Put(ctx, programWord(ctx, "acme", "tool", word), was)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, say(0, identity.ProgramAllowed), say(1, identity.ProgramRefused))
		assert.Equal(t, 1, programTrue(written), "of two at the same moment one is written, over revision %d", was)
		said := programWordRead(ctx, t, db, "acme", "tool")
		require.NotNil(t, said)
		assert.Equal(t, was+1, said.Revision)
		assert.Equal(t, written[0], said.Word == identity.ProgramAllowed, "and it is the one that was told so")
	}
}

func TestProgramWordsDelete(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	words := store.NewProgramWords(db)
	third := func(w *identity.ProgramWord) { w.Revision = 3 }
	programWordsAdd(ctx, t, db,
		programWord(ctx, "acme", "agent", identity.ProgramRefused, third), programWord(ctx, "acme", "tool", identity.ProgramRefused, third),
		programWord(ctx, "beta", "agent", identity.ProgramRefused, third), programWord(ctx, "", "agent", identity.ProgramRefused, third))

	for _, tc := range []struct {
		name, clientID string
		ctx            context.Context
		was            int64
		want           bool
	}{
		{"an old revision", "agent", ctx, 2, false},
		{"none", "nobody", ctx, 3, false},
		{"another project's", "agent", other, 3, false},
		{"there", "agent", ctx, 3, true},
		{"twice", "agent", ctx, 3, false},
	} {
		gone, err := words.Delete(tc.ctx, "acme", tc.clientID, tc.was)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, gone, tc.name)
	}
	assert.Nil(t, programWordRead(ctx, t, db, "acme", "agent"))
	assert.NotNil(t, programWordRead(ctx, t, db, "acme", "tool"), "what it says of another stays")
	assert.NotNil(t, programWordRead(ctx, t, db, "beta", "agent"), "and what another company says")
	assert.NotNil(t, programWordRead(ctx, t, db, "", "agent"), "and what the staff say")
}

func TestProgramWordsPage(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	words := store.NewProgramWords(db)
	grant := func(name, tenantID, clientID string, change ...func(*identity.ProgramGrant)) {
		programGrantAdd(ctx, t, db, name, 1, append(change, func(g *identity.ProgramGrant) { g.TenantID, g.ClientID = tenantID, clientID })...)
	}
	programWordsAdd(ctx, t, db,
		programWord(ctx, "acme", "said", identity.ProgramRefused), programWord(ctx, "acme", "every", identity.ProgramAllowed),
		programWord(ctx, "beta", "of beta", identity.ProgramRefused), programWord(ctx, "", "of the staff", identity.ProgramRefused))
	programAsksAdd(ctx, t, db,
		programAsk(ctx, "acme", "asked", 1, 1), programAsk(ctx, "acme", "asked", 2, 1), programAsk(ctx, "acme", "every", 1, 1),
		programAsk(ctx, "beta", "asked of beta", 1, 1))
	grant("a", "acme", "acting")
	grant("b", "acme", "acting")
	grant("c", "acme", "every")
	grant("d", "acme", "acted", programEnded(programNow))
	grant("e", "beta", "acting in beta")
	grant("f", "", "acting in her own space")
	grant("g", "acme", "", func(g *identity.ProgramGrant) { g.Name, g.EndsAtMs = "A token by hand", programNow })

	for _, tc := range []struct {
		name    string
		waiting bool
		after   string
		limit   int
		want    []string
	}{
		{"each of the three, and one that is in all of them once", false, "", 10, []string{"acting", "asked", "every", "said"}},
		{"the first page", false, "", 2, []string{"acting", "asked"}},
		{"the second", false, "asked", 2, []string{"every", "said"}},
		{"after the last", false, "said", 2, []string{}},
		{"those that wait", true, "", 10, []string{"asked", "every"}},
		{"the first that waits", true, "", 1, []string{"asked"}},
		{"those that wait after it", true, "asked", 10, []string{"every"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ids, err := words.Page(ctx, "acme", tc.waiting, tc.after, tc.limit)
			require.NoError(t, err)
			assert.Equal(t, tc.want, ids)
			ids, err = words.Page(other, "acme", tc.waiting, tc.after, tc.limit)
			require.NoError(t, err)
			assert.Empty(t, ids, "another project's")
			_, err = words.Page(ctx, "", tc.waiting, tc.after, tc.limit)
			require.ErrorIs(t, err, store.ErrNoCompanySaid)
		})
	}
}
