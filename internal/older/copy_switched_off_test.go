package older_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// copyScim is who a directory's own lines of the audit list name.
const copyScim = "system:scim"

// copyLine is a line of the audit list about alice. A line of a directory names its source too.
func copyLine(event, actor string, atMs int64, more copyRow) copySeed {
	line := copySeed{"audit_events", copyRow{"event_type": event, "actor": actor, "target": "alice", "success": true, "occurred_at_ms": atMs}}
	if actor == copyScim {
		line.row["details"] = `{"source":"scim"}`
	}
	return copyWith(line, more)
}

// copyOff is the line that somebody switched alice off.
func copyOff(atMs int64, actor string, more copyRow) copySeed {
	return copyLine("user_deactivated", actor, atMs, more)
}

// copyBack is the line that somebody brought alice back.
func copyBack(atMs int64, actor string) copySeed {
	return copyLine("user_reactivated", actor, atMs, nil)
}

// TestCopySwitchedOff makes those a directory can bring back that the directory switched off and nobody else did, and
// leaves every other account that is off as it is. Whoever can come back keeps the names they come back with.
//
// Each project has a second account whose address is one with alice's and was never proved. The check names it before
// the copy exactly where alice keeps her names in it, so the check and the copy go by one rule.
func TestCopySwitchedOff(t *testing.T) {
	t.Parallel()
	const byDirectory, byPeople, stillIn = "suspended with names", "deactivated without names", "active with names"
	alice := func(more copyRow) copySeed {
		return copyWith(copyUser("alice", copyRow{
			"email": "alice@acme.example", "email_verified": true, "email_verified_at_ms": 2, "external_id": "E1",
			"status": "deactivated", "created_at_ms": 1, "updated_at_ms": 9,
		}), more)
	}
	made := copyLine("user_invited", copyScim, 1, nil)
	child := func(event string, atMs int64, more copyRow) copySeed {
		return copyLine("guardian_child_"+event, "parent", atMs, more)
	}
	cases := []struct {
		name  string
		seeds []copySeed
		want  string
	}{
		{"by the directory", []copySeed{alice(nil), made, copyOff(9, copyScim, nil)}, byDirectory},
		{"by the directory, which said so again", []copySeed{alice(nil), made, copyOff(5, copyScim, nil), copyOff(9, copyScim, nil)}, byDirectory},
		{"by an admin", []copySeed{alice(copyRow{"deactivated_at_ms": 9}), made, copyOff(9, "admin", nil)}, byPeople},
		{
			"by an admin, and the directory said so after, which changed nothing",
			[]copySeed{alice(copyRow{"deactivated_at_ms": 5}), made, copyOff(5, "admin", nil), copyOff(9, copyScim, nil)},
			byPeople,
		},
		{
			"by the directory, and by an admin too",
			[]copySeed{alice(copyRow{"deactivated_at_ms": 9}), made, copyOff(5, copyScim, nil), copyOff(9, "admin", nil)},
			byPeople,
		},
		{
			"by an admin whose line was lost, and the directory said so after",
			[]copySeed{alice(copyRow{"deactivated_at_ms": 5}), made, copyOff(9, copyScim, nil)},
			byPeople,
		},
		{
			"by an admin at the time the directory brought them back",
			[]copySeed{alice(copyRow{"deactivated_at_ms": 5}), made, copyBack(5, copyScim), copyOff(5, "admin", nil), copyOff(9, copyScim, nil)},
			byPeople,
		},
		{
			"by an admin, brought back by the directory, and then by the directory",
			[]copySeed{alice(copyRow{"deactivated_at_ms": 3}), made, copyOff(3, "admin", nil), copyBack(5, copyScim), copyOff(9, copyScim, nil)},
			byDirectory,
		},
		{
			"by the directory, brought back by an admin, and then by an admin",
			[]copySeed{alice(copyRow{"deactivated_at_ms": 9}), made, copyOff(3, copyScim, nil), copyBack(5, "admin"), copyOff(9, "admin", nil)},
			byPeople,
		},
		{
			"by the directory, brought back, and then nobody wrote down who",
			[]copySeed{alice(nil), made, copyOff(3, copyScim, nil), copyBack(5, copyScim)},
			byPeople,
		},
		{"by a guardian, and the directory said so after", []copySeed{alice(nil), made, child("deactivated", 5, nil), copyOff(9, copyScim, nil)}, byPeople},
		{
			"by a guardian, brought back, and then by the directory",
			[]copySeed{alice(nil), made, child("deactivated", 3, nil), child("reactivated", 5, nil), copyOff(9, copyScim, nil)},
			byDirectory,
		},
		{
			"by the directory, after a guardian was refused",
			[]copySeed{alice(nil), made, child("deactivated", 5, copyRow{"success": false}), copyOff(9, copyScim, nil)},
			byDirectory,
		},
		{
			"by the directory, and a guardian was refused bringing them back",
			[]copySeed{alice(nil), made, copyOff(5, "admin", nil), child("reactivated", 7, copyRow{"success": false}), copyOff(9, copyScim, nil)},
			byPeople,
		},
		{"made for somebody who was out from the start", []copySeed{alice(copyRow{"updated_at_ms": 1}), made}, byDirectory},
		{"made by the directory, changed since, and nobody wrote down who switched it off", []copySeed{alice(nil), made}, byPeople},
		{"somebody who only says they are a directory", []copySeed{alice(nil), made, copyOff(9, "admin", copyRow{"details": `{"source":"scim"}`})}, byPeople},
		{"a line that says no source", []copySeed{alice(nil), made, copyOff(9, copyScim, copyRow{"details": "{}"})}, byPeople},
		{"a line about somebody else", []copySeed{alice(nil), made, copyOff(9, copyScim, copyRow{"target": "zoe"})}, byPeople},
		{"by the directory, which has no record that it made them", []copySeed{alice(nil), copyOff(9, copyScim, nil)}, byPeople},
		{"by the directory, which knows them by nothing any more", []copySeed{alice(copyRow{"external_id": ""}), made, copyOff(9, copyScim, nil)}, byPeople},
		{"an account a company made", []copySeed{
			{"tenants", copyRow{"id": "acme"}}, alice(copyRow{"managed_by_tenant_id": "acme"}), made, copyOff(9, copyScim, nil),
		}, byPeople},
		{"merged away", []copySeed{alice(copyRow{"merged_into_user_id": "zoe"}), made, copyOff(9, copyScim, nil)}, byPeople},
		{"brought back by the directory", []copySeed{alice(copyRow{"status": "active"}), made, copyOff(5, copyScim, nil), copyBack(9, copyScim)}, stillIn},
	}

	w := newCopyWorld(t)
	of := make([]context.Context, len(cases))
	named := make([]bool, len(cases))
	for i, c := range cases {
		of[i] = w.project(t, "shop"+strconv.Itoa(i), append(c.seeds, copyUser("zoe", copyRow{"email": "alice+zoe@acme.example", "created_at_ms": 2}))...)
		found, err := store.NewOlderMove(w.db).Addresses(of[i], identity.ProjectOf(of[i]).ID)
		require.NoError(t, err)
		named[i] = len(found) > 0
	}
	before := make([][]string, len(cases))
	const everyAccount = `SELECT to_jsonb(u)::text FROM users u WHERE u.project_id = $1 ORDER BY u.id`
	for i := range cases {
		before[i] = w.lines(of[i], t, everyAccount)
	}
	w.copies(t)

	became := func(ctx context.Context, t *testing.T) []string {
		t.Helper()
		return w.lines(ctx, t, `
			SELECT u.status || CASE WHEN EXISTS (
				SELECT 1 FROM identifiers i WHERE i.project_id = $1 AND i.user_id = u.id AND i.state = 'active' AND i.is_main) THEN ' with names' ELSE ' without names' END
			FROM users u WHERE u.project_id = $1 AND u.id LIKE '%-alice'`)
	}
	for i, c := range cases {
		// One after the other, as the way back below is for all of them.
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, []string{c.want}, became(of[i], t))
			assert.Equal(t, c.want != byPeople, named[i], "the check says who keeps the address as the copy does")
		})
	}

	t.Run("the way back leaves the accounts as they were", func(t *testing.T) {
		require.NoError(t, w.to(copyBefore))
		for i, c := range cases {
			assert.Equal(t, before[i], w.lines(of[i], t, everyAccount), c.name)
		}
	})
}

// TestCopySwitchedOffIsTold says in numbers how many accounts a directory can bring back and how many it cannot, and
// stops the copy where one of the first is not as it has to be.
func TestCopySwitchedOffIsTold(t *testing.T) {
	t.Parallel()
	w := newCopyWorld(t)
	off := func(id, by string, deactivatedAtMs int64) []copySeed {
		seeds := []copySeed{
			copyUser(id, copyRow{"email": id + "@acme.example", "external_id": id, "status": "deactivated", "deactivated_at_ms": deactivatedAtMs, "updated_at_ms": 9}),
			copyLine("user_invited", copyScim, 1, copyRow{"target": id}),
		}
		if by != "" {
			seeds = append(seeds, copyOff(9, by, copyRow{"target": id}))
		}
		return seeds
	}
	ctx := w.project(t, "shop")
	for _, seeds := range [][]copySeed{off("alice", copyScim, 0), off("bob", copyScim, 0), off("carol", "admin", 9), off("dan", "", 0)} {
		w.add(ctx, t, seeds...)
	}

	conn := w.conn(ctx, t)
	tx, err := conn.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, copySwallows("UPDATE ON users", "NEW.id = 'shop-bob'"))
	require.NoError(t, err)
	_, err = tx.Exec(ctx, copyText(t))
	var stopped *pgconn.PgError
	require.ErrorAs(t, err, &stopped)
	assert.Equal(t, "project shop: 1 accounts a directory switched off, and 2 were expected. Nothing was copied.", stopped.Message)
	require.NoError(t, tx.Rollback(ctx))

	assert.Contains(t, w.told(t)["shop"],
		"2 accounts a directory switched off, left out: 1 no record of who did it, 1 switched off by somebody else too")
}
