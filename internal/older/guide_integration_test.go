package older

import (
	"context"
	"errors"
	"io"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/repo/postgres"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// guideFile is the upgrade guide that operators follow.
const guideFile = "../../docs/UPGRADE.md"

// The commands of the guide, as somebody types them.
const (
	guideCheck   = "identity migrate check"
	guideMigrate = "identity migrate"
	guideForce   = "identity migrate force "
)

// guideForced finds a command to force a version in a sentence of the guide.
var guideForced = regexp.MustCompile("`(" + guideForce + "[0-9]+)`")

// errGuideStops is a check that ends with 1, and errGuideUnknown a command that is none of the three above.
var (
	errGuideStops   = errors.New("something has to be put right first")
	errGuideUnknown = errors.New("no command of the guide")
)

// guideEntry is the entry of the guide whose heading names a migration, or "".
func guideEntry(guide, migration string) string {
	for entry := range strings.SplitSeq(guide, "\n## ") {
		if heading, _, _ := strings.Cut(entry, "\n"); strings.Contains(heading, migration) {
			return entry
		}
	}
	return ""
}

// guidePart is a text from the first line that begins with from up to the next one that begins with to, or to its end.
// It is "" where no line begins with from.
func guidePart(text, from, to string) string {
	var part []string
	for line := range strings.SplitSeq(text, "\n") {
		if part == nil {
			if strings.HasPrefix(line, from) {
				part = []string{line}
			}
			continue
		}
		if strings.HasPrefix(line, to) {
			break
		}
		part = append(part, line)
	}
	return strings.Join(part, "\n")
}

// guideBlocks are the blocks of code of one language in a text, in their order.
func guideBlocks(text, language string) []string {
	var (
		blocks []string
		block  []string
		inside bool
	)
	for line := range strings.SplitSeq(text, "\n") {
		switch {
		case !inside && line == "```"+language:
			inside, block = true, nil
		case inside && line == "```":
			inside, blocks = false, append(blocks, strings.Join(block, "\n"))
		case inside:
			block = append(block, line)
		}
	}
	return blocks
}

// guideStatements are the statements of a block of SQL. None of the guide's has a semicolon inside.
func guideStatements(block string) []string {
	var statements []string
	for statement := range strings.SplitSeq(block, ";") {
		if statement = strings.TrimSpace(statement); statement != "" {
			statements = append(statements, statement)
		}
	}
	return statements
}

// guideFill puts the project and the id of a finding where a statement of the guide has a place for them.
func guideFill(statement string, f Finding) string {
	return strings.NewReplacer("<project>", f.ProjectID, "<id>", f.ID).Replace(statement)
}

// guideVariables reads the lines NAME='value' of a block.
func guideVariables(block string) map[string]string {
	variables := map[string]string{}
	for line := range strings.SplitSeq(block, "\n") {
		if name, value, is := strings.Cut(line, "="); is {
			variables[name] = strings.Trim(value, "'")
		}
	}
	return variables
}

func TestGuidePieces(t *testing.T) {
	t.Parallel()
	const guide = "# Upgrading\n\n## Next (`0002_second`)\n\nRead it.\n\n### Before\n\n**1. Look.**\n\n```sh\nidentity migrate check\n```\n\n" +
		"#### `one`\n\n```sql\nUPDATE a SET b = '<id>' WHERE c = '<project>';\n```\n\n**2. Go.**\n\n```sql\nSELECT 1;\nSELECT 2;\n```\n\n" +
		"### Upgrading\n\nIt is `identity migrate force 1`.\n\n## Older (`0001_first`)\n\nNothing.\n"

	entry := guideEntry(guide, "0002_second")
	assert.True(t, strings.HasPrefix(entry, "Next (`0002_second`)\n"), entry)
	assert.NotContains(t, entry, "Nothing.")
	assert.Contains(t, guideEntry(guide, "0001_first"), "Nothing.")
	assert.Empty(t, guideEntry(guide, "0003_third"))

	before := guidePart(entry, "### Before", "### ")
	assert.Contains(t, before, "SELECT 2;")
	assert.NotContains(t, before, "force")
	assert.Contains(t, guidePart(entry, "### Upgrading", "### "), "force", "the last part goes to the end")
	assert.Empty(t, guidePart(entry, "### After", "### "))
	assert.NotContains(t, guidePart(entry, "**1.", "**2."), "SELECT")

	assert.Equal(t, []string{"identity migrate check"}, guideBlocks(before, "sh"))
	one := guideBlocks(guidePart(entry, "#### `one`", "#"), "sql")
	require.Len(t, one, 2)
	assert.Equal(t, []string{"UPDATE a SET b = 'alice' WHERE c = 'acme'"},
		guideStatements(guideFill(one[0], Finding{ProjectID: "acme", ID: "alice"})))
	assert.Equal(t, []string{"SELECT 1", "SELECT 2"}, guideStatements(one[1]))
	assert.Empty(t, guideBlocks("no code", "sh"))

	assert.Equal(t, map[string]string{"ONE": `{"a":"b=c"}`, "TWO": "2"}, guideVariables("ONE='{\"a\":\"b=c\"}'\nTWO=2\n"))
	assert.Equal(t, "identity migrate force 1", guideForced.FindStringSubmatch(entry)[1])
}

// guideDSN is the address of the database a test has, as an operator would give it to a server. It may hold a password:
// it is not for a log.
func guideDSN(t *testing.T, db *store.DB) string {
	t.Helper()
	var name, role string
	err := db.QueryRow(lookCtx(t.Context(), "none"), `SELECT current_database()::text, current_user::text`).Scan(&name, &role)
	require.NoError(t, err)
	address := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" { // The other form: key=value, the last one counts.
		return address + " dbname='" + name + "' role='" + role + "'"
	}
	q := u.Query()
	q.Del("database")
	q.Del("dbname")
	q.Set("role", role)
	u.Path, u.RawPath, u.RawQuery = "/"+name, "", q.Encode()
	return u.String()
}

// guideServer is the part of a new server that moves a database, with the server's variables as the guide has them.
func guideServer(t *testing.T, db *store.DB, host settings.Sections, said *tellSaid) *Service {
	t.Helper()
	projects := settings.New(settings.Deps{
		DB: db, Projects: store.NewProjects(db), Names: store.NewIdentifiers(db), Events: said, Seals: carrySeals{}, Scopes: carryScopes{},
		Host: host, KeepMs: 60_000,
		LookFits: func(identity.ProjectLook) error { return nil },
		Record:   func(string, string) string { return "" },
	})
	return New(Deps{
		DB: db, Steps: store.NewUpgradeSteps(db), Move: store.NewOlderMove(db), Events: said, Teller: said,
		Projects: projects, Kept: projects.Carrier(), SharedIssuer: lookShared,
		Host: Host{OwnProjects: []string{"own"}, Phones: true, LockoutSeconds: 900},
	})
}

// guideDo does what a command of the guide does to the database at dsn.
func guideDo(ctx context.Context, s *Service, dsn, command string) error {
	version, isForce := strings.CutPrefix(command, guideForce)
	switch {
	case command == guideCheck:
		found, err := s.Look(ctx)
		if err != nil {
			return err
		}
		stop, err := Print(io.Discard, found)
		if err == nil && stop {
			err = errGuideStops
		}
		return err
	case command == guideMigrate:
		return postgres.Migrate(dsn)
	case isForce:
		to, err := strconv.Atoi(version)
		if err != nil {
			return err
		}
		_, err = postgres.ForceMigrationVersion(dsn, to, false)
		return err
	}
	return errGuideUnknown
}

func TestGuideDo(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	carryProject(t, db, "one", "active", `{}`)
	s, dsn := guideServer(t, db, settings.Defaults(), &tellSaid{lines: store.NewAuditEvents(db)}), guideDSN(t, db)

	require.NoError(t, guideDo(t.Context(), s, dsn, guideCheck))
	carryProject(t, db, "two", "active", lookNamed)
	lookAdd(t, db, "two", "users", lookRow{"id": "two-unreadable", "email": "alice@büro.example", "email_verified": true})
	require.ErrorIs(t, guideDo(t.Context(), s, dsn, guideCheck), errGuideStops)
	require.ErrorIs(t, guideDo(t.Context(), s, dsn, guideForce+"97"), postgres.ErrForceRefused, "nothing failed here")
	require.Error(t, guideDo(t.Context(), s, dsn, guideForce+"none"))
	require.ErrorIs(t, guideDo(t.Context(), s, dsn, "identity serve"), errGuideUnknown)
	_, err := db.Exec(lookCtx(t.Context(), "two"), `DELETE FROM users WHERE id = 'two-unreadable'`)
	require.NoError(t, err)
	require.NoError(t, guideDo(t.Context(), s, dsn, guideMigrate))
}

// TestTheUpgradeGuideWorks follows the guide to the letter: every statement and every command is read from the page. The
// database is at the version before, with one of everything the move meets. In each case a transaction holds a row when
// the migration comes, so it ends, as the guide says it does.
func TestTheUpgradeGuideWorks(t *testing.T) {
	t.Parallel()
	guide, err := os.ReadFile(guideFile)
	require.NoError(t, err)
	entry := guideEntry(string(guide), copyMigration)
	require.NotEmpty(t, entry, "the guide has an entry for the move")
	before, upgrading := guidePart(entry, "### Before you upgrade", "### "), guidePart(entry, "### Upgrading", "### ")

	shell := guideBlocks(before, "sh")
	require.Len(t, shell, 2)
	require.Equal(t, guideCheck, shell[0])
	variables := guideVariables(shell[1])
	host, err := settings.ReadHost(variables["GATEWAY_PROJECT_WAYS"], variables["GATEWAY_PROJECT_LOOK"], func(identity.ProjectLook) error { return nil })
	require.NoError(t, err)
	assert.NotEqual(t, settings.Defaults(), host, "the example sets something")

	session := guideBlocks(guidePart(before, "**1.", "#### "), "sql")
	require.Len(t, session, 1)
	// The entry of a later release names the kinds that stop nothing any more, in a table.
	later := guideEntry(string(guide), "v8.0.1")
	require.NotEmpty(t, later)
	right, stopped := map[string]string{}, 0
	for _, k := range kinds {
		heading := "#### `" + k.kind + "`"
		if stops(k.kind) {
			blocks := guideBlocks(guidePart(before, heading, "#"), "sql")
			require.NotEmpty(t, blocks, k.kind)
			right[k.kind] = blocks[0]
		} else if strings.Contains(before, "\n"+heading) {
			assert.Contains(t, later, "\n| `"+k.kind+"` |", "a later entry says that it stops nothing")
			stopped++
		}
	}
	assert.Equal(t, len(right)+stopped, strings.Count(before, "\n#### `"))

	byHand := guideBlocks(guidePart(before, "**4.", "**5."), "sql")
	require.Len(t, byHand, 2)
	afterFailing := guideBlocks(upgrading, "sh")
	require.Len(t, afterFailing, 1)
	again := strings.Split(afterFailing[0], "\n")
	require.Len(t, again, 2)
	ofTheFirst := guideForced.FindStringSubmatch(upgrading)
	require.NotNil(t, ofTheFirst)

	for name, tc := range map[string]struct {
		// holds is the table with the held row, failed the version that ends on it, and commands how it goes on.
		holds    string
		failed   int
		commands []string
	}{
		"a lock the first file cannot get":  {holds: "users", failed: moveEmpty, commands: []string{ofTheFirst[1], again[1]}},
		"a lock the second file cannot get": {holds: "login_policies", failed: moveDone, commands: again},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db, _ := storetest.At(t, moveBefore)
			carryProject(t, db, "clean", "active", lookNamed)
			lookAdd(t, db, "clean", "users", lookRow{"id": "clean-stranger", "email": "grace@acme.example", "email_verified": true})
			every := lookEvery(t, db, "every", "clean-stranger")
			dsn := guideDSN(t, db)
			s := guideServer(t, db, host, &tellSaid{lines: store.NewAuditEvents(db)})
			conn, err := pgx.Connect(ctx, dsn)
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(ctx)) })

			// 1. Look, and put right what stops it.
			require.ErrorIs(t, guideDo(ctx, s, dsn, shell[0]), errGuideStops)
			found, err := s.Look(ctx)
			require.NoError(t, err)
			require.Equal(t, every, found)
			lost := 0
			for _, f := range found {
				if f.KeeperID != "" {
					lost++
				}
				if !stops(f.Kind) {
					continue
				}
				_, err := conn.Exec(ctx, guideFill(session[0], f))
				require.NoError(t, err, f.Kind)
				done, err := conn.Exec(ctx, guideFill(right[f.Kind], f))
				require.NoError(t, err, f.Kind)
				assert.EqualValues(t, 1, done.RowsAffected(), f.Kind)
			}
			require.NoError(t, guideDo(ctx, s, dsn, shell[0]))

			// 4. The indexes by hand.
			for _, statement := range guideStatements(byHand[0]) {
				_, err := conn.Exec(ctx, statement)
				require.NoError(t, err, statement)
			}
			done, err := conn.Exec(ctx, byHand[1])
			require.NoError(t, err)
			assert.Zero(t, done.RowsAffected(), "an index that is not valid")

			// Upgrading, while somebody holds a row.
			holder, err := conn.Begin(ctx)
			require.NoError(t, err)
			_, err = holder.Exec(ctx, `SELECT set_config('app.current_project_id', 'every', true)`)
			require.NoError(t, err)
			done, err = holder.Exec(ctx, `UPDATE `+tc.holds+` SET updated_at_ms = updated_at_ms + 1`)
			require.NoError(t, err)
			require.Positive(t, done.RowsAffected())
			err = guideDo(ctx, s, dsn, guideMigrate)
			dirty, is := errors.AsType[*postgres.DirtyMigrationError](err)
			require.True(t, is, "%v", err)
			assert.Equal(t, tc.failed, dirty.Version)
			assert.Equal(t, guideForce+strconv.Itoa(dirty.Previous), tc.commands[0], "the error says which")
			require.NoError(t, holder.Rollback(ctx))
			require.Error(t, guideDo(ctx, s, dsn, guideMigrate), "it stays marked as failed until somebody says where it is")
			for _, command := range tc.commands {
				require.NoError(t, guideDo(ctx, s, dsn, command), command)
			}

			// The first of the new servers.
			config, err := pgxpool.ParseConfig(dsn)
			require.NoError(t, err)
			config.PrepareConn = store.PrepareConn
			pool, err := pgxpool.NewWithConfig(ctx, config)
			require.NoError(t, err)
			t.Cleanup(pool.Close)
			moved := store.New(pool)
			said := &tellSaid{lines: store.NewAuditEvents(moved)}
			listened := false
			carried, told, err := moveStart(ctx, guideServer(t, moved, host, said), func() error { return postgres.Migrate(dsn) }, func() { listened = true })
			require.NoError(t, err)
			assert.True(t, listened)
			assert.Equal(t, 2, carried, "the settings of both projects")
			assert.Equal(t, lost, told, "everybody who lost a name")
			assert.Len(t, said.mails, lost)

			sections, err := settings.Read(carryRows(t, moved)["clean"].ConfigJSON)
			require.NoError(t, err)
			assert.Equal(t, host.Ways.MergeAccounts, sections.Ways.MergeAccounts, "what no project could say before comes from the server")
			assert.Equal(t, settings.DefaultWays().Companies, sections.Ways.Companies, "and what each said for itself does not")
			look := settings.DefaultLook()
			look.Name = "Acme"
			assert.Equal(t, look, sections.Look, "nor does the server's own look")
		})
	}
}
