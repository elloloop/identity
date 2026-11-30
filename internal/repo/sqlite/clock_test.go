package sqlite

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
)

// nowSQL is the store's clock, in epoch milliseconds, as every statement of
// the non-human identity store and its triggers read it.
const nowSQL = "SELECT CAST(ROUND(unixepoch('subsec')*1000) AS INTEGER)"

// timeColumns are the columns that hold a time a case can observe, by table.
// A zero in one is "never" and stays zero.
var timeColumns = map[string][]string{
	"users":                           {"created_at_ms", "updated_at_ms", "last_login_at_ms", "deactivated_at_ms"},
	"sessions":                        {"created_at_ms", "revoked_at_ms"},
	"non_human_identity_keys":         {"created_at_ms", "expires_at_ms", "last_used_at_ms", "revoked_at_ms"},
	"non_human_identity_retired_keys": {"retired_at_ms"},
	"non_human_identity_assertions":   {"expires_at_ms"},
	"non_human_identity_sessions":     {"created_at_ms", "renewed_at_ms", "expires_at_ms"},
	"non_human_identity_states":       {"unowned_since_ms", "last_active_at_ms", "last_rotated_at_ms"},
}

// conformanceNow is conformance.Driver.Now: the database's clock.
func conformanceNow(t *testing.T, repo service.Repository) int64 {
	t.Helper()
	var ms int64
	if err := repo.(*sqliteRepository).db.QueryRow(context.Background(), nowSQL).Scan(&ms); err != nil {
		t.Fatalf("read the database clock: %v", err)
	}
	return ms
}

// conformanceElapse is conformance.Driver.Elapse. The database's clock cannot
// be set, so every time it holds, in every project, moves back by d: the store
// then reads exactly what it would have read had d passed since they were
// written.
func conformanceElapse(t *testing.T, repo service.Repository, d time.Duration) {
	t.Helper()
	db := repo.(*sqliteRepository).db
	for table, columns := range timeColumns {
		// One statement per table, so that a row's own checks (a key's
		// revocation is before its expiry) see all its times moved at once.
		// table and column are the constants above, not input.
		sets := make([]string, len(columns))
		for i, column := range columns {
			sets[i] = column + " = CASE WHEN " + column + " <> 0 THEN " + column + " - $1 ELSE 0 END"
		}
		if _, err := db.Exec(context.Background(), "UPDATE "+table+" SET "+strings.Join(sets, ", "), d.Milliseconds()); err != nil {
			t.Fatalf("move the times of %s back by %s: %v", table, d, err)
		}
	}
}
