package main

import (
	"bytes"
	"testing"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/store/storetest"
)

// TestRunMigrateCheck reads the exit code a deploy step goes by, and that the
// list is on the output and not in the log.
func TestRunMigrateCheck(t *testing.T) {
	t.Parallel()
	dsn := storetest.DSNAt(t, older.VersionLookedAt)
	var opts identityserver.Options
	opts.Config.PostgresDSN = dsn

	look := func(wantCode int, wantText string, wantLogged ...string) {
		t.Helper()
		core, logged := observer.New(zap.DebugLevel)
		var out bytes.Buffer
		if code := runMigrateCheck(opts, &out, zap.New(core)); code != wantCode {
			t.Errorf("exit code %d, want %d", code, wantCode)
		}
		if out.String() != wantText {
			t.Errorf("printed %q, want %q", out.String(), wantText)
		}
		var said []string
		for _, line := range logged.All() {
			said = append(said, line.Message)
		}
		if len(said) != len(wantLogged) || len(said) > 0 && said[0] != wantLogged[0] {
			t.Errorf("logged %v, want %v", said, wantLogged)
		}
	}
	look(0, "Nothing found. The move has nothing to decide.\n")

	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(t.Context()) }()
	if _, err := conn.Exec(t.Context(), `
		INSERT INTO projects (id, storage_scope_id, name, status, config_json, created_at_ms, updated_at_ms)
		VALUES ('shop', 'shop', 'Acme', 'active', '{"phone":[]}', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	look(1, "project shop: 1 project_setting_to_change. A setting of the project that no project may have any more. Change it first. "+
		"One without a name says that the settings are not one JSON object, or that a value is of another kind than it must be.\n",
		"identity_migrate_check_stops")

	opts.Config.PostgresDSN = "postgres://nobody@127.0.0.1:1/none"
	look(1, "", "identity_migrate_check_failed")
}
