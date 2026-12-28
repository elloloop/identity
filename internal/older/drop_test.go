package older_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
)

const (
	droppedTables = `oauth_identities|user_recovery_emails|phone_number_claims|login_policies|email_login_codes|` +
		`magic_link_tokens|phone_verification_codes|recovery_email_codes|email_change_tokens|email_verification_tokens|` +
		`login_challenges|oauth_one_time_codes|older_proofs|non_human_identity_authorizations|` +
		`non_human_identity_delegation_refresh_tokens|oauth_clients`
	droppedColumns = `email|email_fold|email_domain|email_verified|email_verified_at_ms|phone_number|phone_verified|` +
		`phone_verified_at_ms|username|recovery_email`
)

// dropsWhatIsOld runs drop.sql, which is no migration yet.
func dropsWhatIsOld(t *testing.T, w *copyWorld) error {
	t.Helper()
	statements, err := os.ReadFile(filepath.Join("drop", "drop.sql"))
	require.NoError(t, err)
	conn, err := pgx.Connect(t.Context(), w.dsn(t))
	require.NoError(t, err)
	defer func() { assert.NoError(t, conn.Close(t.Context())) }()
	_, err = conn.Exec(t.Context(), string(statements))
	return err
}

// droppedStill are the tables of the list, the columns of users, and what ended an older grant, that the database still
// has.
func droppedStill(t *testing.T, w *copyWorld) []string {
	t.Helper()
	return w.lines(copyIn(t.Context(), "none"), t, `
		SELECT table_name::text FROM information_schema.tables
		WHERE table_schema = 'public' AND table_name = ANY (string_to_array($2, '|')) AND $1::text <> ''
		UNION ALL
		SELECT 'users.' || column_name FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'users' AND column_name = ANY (string_to_array($3, '|'))
		UNION ALL
		SELECT proname::text FROM pg_proc
		WHERE pronamespace = 'public'::regnamespace AND (proname LIKE '%\_delegation\_%' OR prosrc LIKE '%\_delegation\_%')`,
		droppedTables, droppedColumns)
}

// TestDropTakesWhatIsOld removes the older tables and columns.
func TestDropTakesWhatIsOld(t *testing.T) {
	t.Parallel()
	copied := func(t *testing.T) *copyWorld {
		t.Helper()
		w := newCopyWorld(t)
		w.seedsEverything(t)
		w.putRight(t)
		w.newest(t)
		return w
	}
	names := func(t *testing.T, w *copyWorld) []string {
		t.Helper()
		return w.lines(copyIn(t.Context(), "shop"), t,
			`SELECT concat_ws(' ', user_id, kind, value, state) FROM identifiers WHERE project_id = $1 ORDER BY 1`)
	}

	t.Run("every table and column is gone, once", func(t *testing.T) {
		t.Parallel()
		w := copied(t)
		before := names(t, w)
		require.NotEmpty(t, before)
		require.NotEmpty(t, droppedStill(t, w))

		require.NoError(t, dropsWhatIsOld(t, w))
		assert.Empty(t, droppedStill(t, w))
		assert.Equal(t, before, names(t, w), "the names they sign in with are as they were")
		require.Error(t, dropsWhatIsOld(t, w), "a second run")
	})

	t.Run("a view on one of them stops it", func(t *testing.T) {
		t.Parallel()
		w := copied(t)
		_, err := w.db.Exec(copyIn(t.Context(), "none"), `CREATE VIEW addresses AS SELECT email FROM users`)
		require.NoError(t, err)
		before := droppedStill(t, w)

		require.ErrorContains(t, dropsWhatIsOld(t, w), "other objects depend on it")
		assert.ElementsMatch(t, before, droppedStill(t, w))
	})

	t.Run("a database that was never copied stops it", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		w.project(t, "shop", copySeed{"users", copyRow{"id": "alice", "email": "alice@acme.example"}})
		before := droppedStill(t, w)

		require.ErrorContains(t, dropsWhatIsOld(t, w), "never copied")
		assert.ElementsMatch(t, before, droppedStill(t, w))
	})
}

// droppedInSQL is a statement that names one of the tables, or one of the columns of users.
var droppedInSQL = regexp.MustCompile(`(?is)\b(?:FROM|JOIN|INTO|UPDATE)\s+(?:` + droppedTables + `)\b|` +
	`\b(?:FROM|JOIN|INTO|UPDATE)\s+users\b.*\b(?:` + droppedColumns + `)\b|` +
	`\bSELECT\b.*\b(?:` + droppedColumns + `)\b.*\bFROM\s+users\b`)

// droppedNamed are the strings of the source under dir that name what drop.sql takes away.
func droppedNamed(t *testing.T, dir string) []string {
	t.Helper()
	var found []string
	require.NoError(t, filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir() && entry.Name() == "migrations":
			return fs.SkipDir
		case entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go"):
			return nil
		}
		files := token.NewFileSet()
		file, err := parser.ParseFile(files, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(node ast.Node) bool {
			literal, is := node.(*ast.BasicLit)
			if !is || literal.Kind != token.STRING {
				return true
			}
			if text, err := strconv.Unquote(literal.Value); err == nil && droppedInSQL.MatchString(text) {
				found = append(found, files.Position(literal.Pos()).String())
			}
			return true
		})
		return nil
	}))
	return found
}

// TestNothingReadsWhatIsDropped runs the server on a database without the older tables. It waits for the last store
// that reads them to go, and is the last thing that has to pass before drop.sql becomes a migration.
func TestNothingReadsWhatIsDropped(t *testing.T) {
	t.Skip("the stores of the older calls still read the older tables: until they are gone, drop.sql is no migration")

	t.Run("every call answers", func(t *testing.T) {
		w := newCopyWorld(t)
		s := newCopyServer(t, w)
		require.NoError(t, dropsWhatIsOld(t, w))
		contract := reflect.TypeFor[identityv1connect.IdentityServiceHandler]()
		for i := range contract.NumMethod() {
			call := contract.Method(i).Name
			answer, err := s.web.Client().Post(s.web.URL+"/"+identityv1connect.IdentityServiceName+"/"+call,
				"application/json", strings.NewReader("{}"))
			require.NoError(t, err, call)
			assert.NotEqual(t, http.StatusInternalServerError, answer.StatusCode, call)
			require.NoError(t, answer.Body.Close(), call)
		}
	})

	t.Run("a statement that names a dropped column is found", func(t *testing.T) {
		assert.True(t, droppedInSQL.MatchString(`SELECT id FROM users WHERE email = $1`))
		assert.Empty(t, droppedNamed(t, "../../internal"))
		assert.Empty(t, droppedNamed(t, "../../cmd"))
	})
}
