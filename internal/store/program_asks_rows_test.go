package store_test

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// programAsk is the nth account asking a company for a program.
func programAsk(ctx context.Context, tenantID, clientID string, n int, atMs int64) identity.ProgramAsk {
	return identity.ProgramAsk{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, ClientID: clientID, UserID: storetest.AccountID(ctx, n),
		Note: "For the weekly report", AskedAtMs: atMs,
	}
}

func programAsksAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.ProgramAsk) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "program_asks", rows...))
}

func TestProgramAsksAdd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 1)
	asks := store.NewProgramAsks(db)
	first := programAsk(ctx, "acme", "agent", 1, programNow)
	again := first
	again.Note, again.AskedAtMs = "Once more", programNow+9
	elsewhere := programAsk(ctx, "beta", "agent", 1, programNow+1)

	for _, tc := range []struct {
		name  string
		row   identity.ProgramAsk
		first bool
	}{
		{"the first", first, true}, {"the second with another note", again, false}, {"in another company", elsewhere, true},
	} {
		added, err := asks.Add(ctx, tc.row)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.first, added, tc.name)
	}
	rows, _, err := asks.Newest(ctx, "acme", []string{"agent"}, 5)
	require.NoError(t, err)
	assert.Equal(t, []identity.ProgramAsk{first}, rows, "the first note stays, and when it was asked")

	added := make([]bool, 2)
	add := func(i int) func(ctx context.Context) error {
		return func(ctx context.Context) (err error) {
			added[i], err = asks.Add(ctx, programAsk(ctx, "acme", "tool", 1, programNow))
			return err
		}
	}
	sessionAtOnce(ctx, t, db, add(0), add(1))
	assert.Equal(t, 1, programTrue(added), "of two at the same moment one is the first")

	nobody := first
	nobody.UserID = storetest.AccountID(ctx, 2)
	_, err = asks.Add(ctx, nobody)
	usersRefused(t, err, "program_asks_user_id_fkey")
}

func TestProgramAsksAsked(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	programAsksAdd(ctx, t, db,
		programAsk(ctx, "beta", "agent", 1, 1), programAsk(ctx, "acme", "agent", 1, 2),
		programAsk(ctx, "gamma", "tool", 1, 3), programAsk(ctx, "delta", "agent", 2, 4))
	asks, alice := store.NewProgramAsks(db), storetest.AccountID(ctx, 1)

	for _, tc := range []struct {
		name             string
		ctx              context.Context
		userID, clientID string
		want             []string
	}{
		{"two companies", ctx, alice, "agent", []string{"acme", "beta"}},
		{"another program", ctx, alice, "tool", []string{"gamma"}},
		{"another person", ctx, storetest.AccountID(ctx, 2), "agent", []string{"delta"}},
		{"one that nobody asked for", ctx, alice, "unknown", []string{}},
		{"another project", other, alice, "agent", []string{}},
	} {
		asked, err := asks.Asked(tc.ctx, tc.userID, tc.clientID)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, asked, tc.name)
	}
}

func TestProgramAsksNewest(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 4)
	a1, a2 := programAsk(ctx, "acme", "agent", 1, 10), programAsk(ctx, "acme", "agent", 2, 30)
	a3, t4 := programAsk(ctx, "acme", "agent", 3, 20), programAsk(ctx, "acme", "tool", 4, 5)
	programAsksAdd(ctx, t, db, a1, a2, a3, t4, programAsk(ctx, "beta", "agent", 4, 40), programAsk(ctx, "acme", "unasked", 1, 50))
	asks, asked := store.NewProgramAsks(db), []string{"tool", "never seen", "agent"}

	for _, tc := range []struct {
		name      string
		ctx       context.Context
		tenantID  string
		clientIDs []string
		each      int
		want      []identity.ProgramAsk
		counts    map[string]int
	}{
		{"at most two of each", ctx, "acme", asked, 2, []identity.ProgramAsk{a2, a3, t4}, map[string]int{"agent": 3, "tool": 1}},
		{"all there are", ctx, "acme", asked, 20, []identity.ProgramAsk{a2, a3, a1, t4}, map[string]int{"agent": 3, "tool": 1}},
		{"another company's", ctx, "beta", []string{"tool"}, 2, []identity.ProgramAsk{}, map[string]int{}},
		{"no programs", ctx, "acme", nil, 2, nil, map[string]int{}},
		{"another project", other, "acme", asked, 2, []identity.ProgramAsk{}, map[string]int{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, counts, err := asks.Newest(tc.ctx, tc.tenantID, tc.clientIDs, tc.each)
			require.NoError(t, err)
			assert.Equal(t, tc.want, rows)
			assert.Equal(t, tc.counts, counts)
		})
	}
}

func TestProgramAsksAnswer(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 20)
	storetest.Accounts(other, t, db, 1)
	acme1, acme2 := programAsk(ctx, "acme", "agent", 1, 2), programAsk(ctx, "acme", "agent", 2, 1)
	beta1, gamma2 := programAsk(ctx, "beta", "agent", 1, 3), programAsk(ctx, "gamma", "agent", 2, 4)
	tool := programAsk(ctx, "acme", "tool", 1, 5)
	theirs := programAsk(other, "acme", "agent", 1, 6)
	programAsksAdd(ctx, t, db, gamma2, acme2, beta1, tool, acme1)
	programAsksAdd(other, t, db, theirs)
	asks := store.NewProgramAsks(db)

	_, err := asks.Answer(ctx, "acme", "")
	require.ErrorIs(t, err, store.ErrNoProgramSaid)
	for _, tc := range []struct {
		name, tenantID string
		want           []identity.ProgramAsk
	}{
		{"one company", "acme", []identity.ProgramAsk{acme1, acme2}},
		{"a second time", "acme", []identity.ProgramAsk{}},
		{"all companies", "", []identity.ProgramAsk{beta1, gamma2}},
		{"all of them a second time", "", []identity.ProgramAsk{}},
	} {
		answered, err := asks.Answer(ctx, tc.tenantID, "agent")
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, answered, tc.name)
	}
	assert.Equal(t, []string{"acme tool " + tool.UserID}, programAsksLeft(ctx, t, db), "another program's stay")
	assert.Equal(t, []string{"acme agent " + theirs.UserID}, programAsksLeft(other, t, db), "and another project's")

	want := make([]string, 0, 20)
	for n := range 20 {
		row := programAsk(ctx, "acme", "raced", n+1, programNow)
		programAsksAdd(ctx, t, db, row)
		want = append(want, row.UserID)
	}
	answered := make([][]identity.ProgramAsk, 2)
	answer := func(i int, tenantID string) func(ctx context.Context) error {
		return func(ctx context.Context) (err error) {
			answered[i], err = asks.Answer(ctx, tenantID, "raced")
			return err
		}
	}
	sessionAtOnce(ctx, t, db, answer(0, "acme"), answer(1, ""))
	told := make([]string, 0, 20)
	for _, row := range slices.Concat(answered...) {
		told = append(told, row.UserID)
	}
	assert.ElementsMatch(t, want, told, "two at the same moment give each person once")
}
