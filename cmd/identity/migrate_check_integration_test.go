package main

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/store/storetest"
)

// TestRunMigrateCheck reads the exit code a deploy step goes by, and that the
// list is on the output and not in the log.
func TestRunMigrateCheck(t *testing.T) {
	t.Parallel()
	dsn := storetest.DSNAt(t, older.VersionLookedAt)
	opts := identityserver.Options{Config: *config.Load()}
	opts.Config.PostgresDSN = dsn
	opts.Config.ProjectSecretsKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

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
		VALUES ('shop', 'shop', 'Acme', 'active', '{"phone":[],"branding":{"product_name":"Acme"}}', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	// What one project set is told and stops nothing.
	const setAside = "project shop: 1 project_setting_to_change. A setting of the project that no project may have, or of " +
		"another kind than it must be. It is set aside: what restricts and cannot be read is taken at its strictest, and the " +
		"rest goes on with what a project starts with. One without a name says that the settings are not one JSON object, and " +
		"one that names a product, or a section other than recovery_emails, branding and links, says so of that: the project's " +
		"requests fail until they are corrected.\n  phone\n"
	look(0, setAside)

	// An account with an address nobody can read does stop the move.
	if _, err := conn.Exec(t.Context(), `SELECT set_config('app.current_project_id', 'shop', false)`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(t.Context(), `
		INSERT INTO users (id, project_id, email, created_at_ms, updated_at_ms)
		VALUES ('unread', 'shop', 'alice@büro.example', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	look(1, "project shop: 1 address_unreadable. An account with an address that cannot be read. Correct the address, "+
		"or take it off the account, first.\n  unread\n"+setAside, "identity_migrate_check_stops")

	refused := opts
	refused.Config.ProjectWaysJSON = `{`
	opts, refused = refused, opts
	look(1, "", "identity_migrate_check_failed")
	if code := runMigrate(opts, migrateCommand{}, zap.NewNop()); code != 1 {
		t.Errorf("runMigrate with a setting that is refused: want exit code 1, got %d", code)
	}
	var version int
	if err := conn.QueryRow(t.Context(), `SELECT version FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != older.VersionLookedAt {
		t.Errorf("schema version %d after a setting was refused, want %d", version, older.VersionLookedAt)
	}
	opts = refused

	opts.Config.PostgresDSN = "postgres://nobody@127.0.0.1:1/none"
	look(1, "", "identity_migrate_check_failed")
}
