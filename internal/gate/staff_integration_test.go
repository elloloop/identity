package gate

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// staffKeeps returns the columns of the database that hold text, as "table.column", in rows that say secret. It asks
// every table there is, so one that comes later is asked too.
func (w staffWorld) staffKeeps(ctx context.Context, t *testing.T, secret string) []string {
	t.Helper()
	rows, err := w.db.Query(ctx, `
		SELECT c.table_name, c.column_name FROM information_schema.columns c
		JOIN information_schema.tables t USING (table_schema, table_name)
		WHERE c.table_schema = current_schema() AND t.table_type = 'BASE TABLE'
			AND c.data_type IN ('text', 'character varying', 'json', 'jsonb', 'bytea', 'ARRAY')
		ORDER BY 1, 2`)
	require.NoError(t, err)
	type column struct{ Table, Name string }
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[column])
	require.NoError(t, err)
	require.NotEmpty(t, found)

	var keep []string
	for _, c := range found {
		table, name := pgx.Identifier{c.Table}.Sanitize(), pgx.Identifier{c.Name}.Sanitize()
		var says bool
		// A column of bytes is written as hexadecimal, so what is looked for is written so too.
		require.NoError(t, w.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+table+`
			WHERE position($1::text IN `+name+`::text) > 0 OR position(encode(convert_to($1::text, 'UTF8'), 'hex') IN `+name+`::text) > 0)`,
			secret).Scan(&says))
		if says {
			keep = append(keep, c.Table+"."+c.Name)
		}
	}
	return keep
}

func TestTheFirstPlatformAdminIsMadeOnce(t *testing.T) {
	t.Parallel()
	const servers = 20
	db, ctx := storetest.New(t)
	w := newStaffWorld(ctx, t, db)

	made, errs := make([]FirstAdmin, servers), make([]error, servers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range servers {
		wg.Go(func() {
			<-start
			made[i], errs[i] = w.MakeFirstAdmin(staffAsks(ctx, ""), "person"+strconv.Itoa(i)+"@acme.example", "")
		})
	}
	close(start)
	wg.Wait()

	var first FirstAdmin
	refused := 0
	for i, err := range errs {
		if err == nil {
			first = made[i]
			continue
		}
		staffRefused(t, err, connect.CodeFailedPrecondition, refusal.FirstAdminExists)
		assert.Zero(t, made[i])
		refused++
	}
	require.Equal(t, servers-1, refused)
	assert.Equal(t, []string{first.UserID}, w.adminIDs(ctx, t))
	assert.Equal(t, 1, w.count(ctx, t, "users"), "whoever was refused left no account")
	assert.Equal(t, 1, w.count(ctx, t, "identifiers"))
	assert.True(t, w.signsIn(ctx, t, first.UserID, first.Password), "the password that was shown opens it")

	require.NotEmpty(t, first.Password)
	assert.Empty(t, w.staffKeeps(ctx, t, first.Password), "the password is kept nowhere")
	assert.Contains(t, w.staffKeeps(ctx, t, first.Email), "identifiers.address", "what is kept is found")
	for _, line := range w.logs.All() {
		assert.NotContains(t, line.Message, first.Password)
		for name, value := range line.ContextMap() {
			if text, ok := value.(string); ok {
				assert.False(t, strings.Contains(text, first.Password), "the log says the password in "+name)
			}
		}
	}

	w.exec(ctx, t, `DELETE FROM platform_admin_grants WHERE project_id = $1 AND user_id = $2`, first.UserID)
	next, err := w.MakeFirstAdmin(staffAsks(ctx, ""), "alice@acme.example", "")
	require.NoError(t, err, "a role that was taken away by hand is given by the server's secret again")
	assert.Equal(t, []string{next.UserID}, w.adminIDs(ctx, t))
}

func TestTheLastHumanKeepsTheRole(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := newStaffWorld(ctx, t, db)
	alice, bob := w.staffAccount(ctx, t, "alice@acme.example"), w.staffAccount(ctx, t, "bob@acme.example")
	machine := w.addMachine(ctx, t, "key", w.staffAccount(ctx, t, "carol@acme.example"))
	w.grant(ctx, t, alice, bob, machine)

	for range 50 {
		staffTakeFromEachOther(ctx, t, w, alice, bob)
		left := w.adminIDs(ctx, t)
		require.Len(t, left, 2, "one person and the non-human identity")
		require.Contains(t, left, machine)
		w.grant(ctx, t, alice, bob)
	}

	had, err := w.RevokePlatformAdmin(staffAsks(ctx, alice), bob)
	require.NoError(t, err)
	require.True(t, had)
	_, err = w.RevokePlatformAdmin(staffAsks(ctx, alice), alice)
	staffRefused(t, err, connect.CodeFailedPrecondition, refusal.PlatformAdminLast)

	w.grant(ctx, t, bob)
	require.ElementsMatch(t, []string{alice, bob, machine}, w.adminIDs(ctx, t))
	w.exec(ctx, t, `DELETE FROM users WHERE project_id = $1 AND id = $2`, bob)
	assert.ElementsMatch(t, []string{alice, machine}, w.adminIDs(ctx, t), "an account that was closed is in no list")
	_, err = w.RevokePlatformAdmin(staffAsks(ctx, machine), alice)
	staffRefused(t, err, connect.CodeFailedPrecondition, refusal.PlatformAdminLast)

	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.NotContains(t, refused.Say, alice, "the refusal names nobody")
}
