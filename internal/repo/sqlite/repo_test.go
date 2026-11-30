package sqlite

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/repo/conformance"
	"github.com/elloloop/identity/internal/service"
)

// newTestRepo builds a fresh, isolated in-memory SQLite repository. Each call
// gets a uniquely-named shared-cache in-memory database (so subtests never
// share state), pinned to a single connection, migrated, and bound to
// projectID with the projects(id) seed row already in place. Close is
// registered on cleanup.
func newTestRepo(t *testing.T, projectID string) *sqliteRepository {
	t.Helper()
	ctx := context.Background()
	repo := openMigratedMemory(t, fmt.Sprintf("sqlite-test-%s-%d", t.Name(), time.Now().UnixNano()), projectID)
	t.Cleanup(repo.Close)
	if err := repo.EnsureDefaultProject(ctx, projectID, projectID); err != nil {
		t.Fatalf("seed default project: %v", err)
	}
	return repo
}

// TestConformance runs the driver-agnostic Repository conformance suite
// against the pure-Go SQLite driver. It needs no external service, so unlike
// the postgres leg it always runs in CI.
func TestConformance(t *testing.T) {
	t.Parallel()
	driver := conformance.Driver{
		Name: "sqlite",
		NewRepo: func(t *testing.T) service.Repository {
			t.Helper()
			return newTestRepo(t, "sqlite-conformance")
		},
		// Binding a project seeds its projects(id) row (the project_id FK
		// target) on the SAME backing store, then rebinds via WithProject so
		// the cross-project isolation subtest exercises the real per-request
		// scoping over one connection pool.
		BindProject: func(t *testing.T, base service.Repository, projectID string) service.Repository {
			t.Helper()
			repo := base.(*sqliteRepository)
			if err := repo.EnsureDefaultProject(context.Background(), projectID, projectID); err != nil {
				t.Fatalf("seed bound project: %v", err)
			}
			return repo.WithProject(projectID)
		},
		Now:            conformanceNow,
		Elapse:         conformanceElapse,
		SeedInvitation: seedInvitation,
	}
	conformance.RunConformance(t, driver)
	conformance.RunNonHumanIdentityDelegationConformance(t, driver)
	conformance.RunOIDCProviderConformance(t, driver)
	conformance.RunNonHumanIdentityConformance(t, driver)
}

// seedInvitation writes inv as an account invitation of repo's project, as the
// graph does where a deployment serves one.
func seedInvitation(t *testing.T, repo service.Repository, inv service.InvitationRecord) string {
	t.Helper()
	scoped := repo.(*sqliteRepository)
	id := newID()
	const insert = `
		INSERT INTO user_invitations
		  (id, project_id, token_hash, email, user_id, invited_by, role,
		   expires_at_ms, accepted_at_ms, created_at_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`
	if _, err := scoped.db.Exec(context.Background(), insert, id, scoped.projectID, inv.TokenHash,
		inv.Email, inv.UserID, inv.InvitedBy, inv.Role, inv.ExpiresAt, inv.AcceptedAt, inv.CreatedAt); err != nil {
		t.Fatalf("seed invitation: %v", err)
	}
	return id
}

// TestConcurrencyConformance_FileWAL runs the concurrency conformance cases,
// the provider-link race among them, against a file-backed store opened as a
// deployment opens it: WAL journal and a pool of DefaultMaxConns connections.
// TestConformance's in-memory store is pinned to one connection, which
// serialises every writer before SQLite's write lock is ever contended.
func TestConcurrencyConformance_FileWAL(t *testing.T) {
	t.Parallel()
	driver := conformance.Driver{
		Name: "sqlite-file",
		ChangeProjectPolicy: func(t *testing.T, base service.Repository) {
			t.Helper()
			scoped := base.(*sqliteRepository)
			for _, status := range []string{"suspended", "active"} {
				if _, err := scoped.db.Exec(context.Background(), "UPDATE projects SET status=$2 WHERE id=$1", scoped.projectID, status); err != nil {
					t.Fatal(err)
				}
			}
		},
		WriteProjectConfig: func(t *testing.T, base service.Repository, configJSON string) {
			t.Helper()
			scoped := base.(*sqliteRepository)
			if _, err := scoped.db.Exec(context.Background(), "UPDATE projects SET config_json=$2 WHERE id=$1", scoped.projectID, configJSON); err != nil {
				t.Fatal(err)
			}
		},
		Reopen: func(t *testing.T, base service.Repository) service.Repository {
			t.Helper()
			old := base.(*sqliteRepository)
			var seq int
			var name, path string
			if err := old.db.QueryRow(context.Background(), "PRAGMA database_list").Scan(&seq, &name, &path); err != nil {
				t.Fatal(err)
			}
			old.Close()
			next, err := New(context.Background(), Config{Path: path, ProjectID: old.projectID})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(next.Close)
			return next
		},
		NewRepo: func(t *testing.T) service.Repository {
			t.Helper()
			ctx := context.Background()
			path := t.TempDir() + "/identity.db"
			copyMigrated(t, path)
			repo, err := New(ctx, Config{Path: path, ProjectID: "sqlite-conformance"})
			if err != nil {
				t.Fatalf("open file-backed sqlite: %v", err)
			}
			t.Cleanup(repo.Close)
			if err := repo.EnsureDefaultProject(ctx, "sqlite-conformance", "sqlite-conformance"); err != nil {
				t.Fatalf("seed default project: %v", err)
			}
			return repo
		},
		BindProject: func(t *testing.T, base service.Repository, projectID string) service.Repository {
			t.Helper()
			repo := base.(*sqliteRepository)
			if err := repo.EnsureDefaultProject(context.Background(), projectID, projectID); err != nil {
				t.Fatal(err)
			}
			return repo.WithProject(projectID)
		},
		Now:            conformanceNow,
		Elapse:         conformanceElapse,
		SeedInvitation: seedInvitation,
	}
	conformance.RunConcurrencyConformance(t, driver)
	conformance.RunNonHumanIdentityDelegationConformance(t, driver)
	conformance.RunOIDCProviderConformance(t, driver)
	conformance.RunNonHumanIdentityConformance(t, driver)
}

// TestSQLite_CaseInsensitiveEmail verifies the lower(email) unique index
// gives case-insensitive lookup + uniqueness, the SQLite analogue of the
// postgres smoke test (the conformance suite only asserts exact-match).
func TestSQLite_CaseInsensitiveEmail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := newTestRepo(t, "sqlite-smoke")

	id, err := repo.CreateUser(ctx, &service.User{
		Email: "alice@example.com", Name: "Alice", Role: "admin", Status: "active",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if id == "" {
		t.Fatal("CreateUser returned empty id")
	}

	got, err := repo.FindUserByEmail(ctx, "Alice@Example.com")
	if err != nil {
		t.Fatalf("FindUserByEmail mixed-case: %v", err)
	}
	if got == nil || got.ID != id {
		t.Fatalf("case-insensitive lookup failed: got %#v", got)
	}

	// A second account with a case-variant of the same address must collide
	// on the lower(email) unique index -> ErrAlreadyExists.
	_, err = repo.CreateUser(ctx, &service.User{
		Email: "ALICE@example.com", Name: "Dup", Role: "member", Status: "active",
	})
	if err == nil {
		t.Fatal("expected ErrAlreadyExists on case-variant duplicate email")
	}
}

// TestSQLite_ForeignKeyCascade verifies DeleteUser cascades user-owned rows
// (FK ON DELETE CASCADE fires because foreign_keys is enabled per
// connection).
func TestSQLite_ForeignKeyCascade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := newTestRepo(t, "sqlite-fk")

	uid, err := repo.CreateUser(ctx, &service.User{Email: "bob@example.com", Status: "active"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, err := repo.CreateRefreshToken(ctx, &service.RefreshTokenRecord{
		UserID: uid, TokenHash: "rt-hash", ExpiresAt: 9_999_999, CreatedAt: 1,
	}); err != nil {
		t.Fatalf("CreateRefreshToken: %v", err)
	}

	if err := repo.DeleteUser(ctx, uid); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if got, _ := repo.GetUser(ctx, uid); got != nil {
		t.Fatal("user still present after DeleteUser")
	}
	if got, _ := repo.FindRefreshTokenByHash(ctx, "rt-hash"); got != nil {
		t.Fatal("refresh token not cascaded by DeleteUser")
	}
}

// TestSQLite_NonHumanIdentityRowsNameAnAccountOfTheirProject writes the rows
// of every non-human identity table straight to the database, past the checks
// of the store: each must be refused when its project_id is not the project of
// the account its identity_id names, and accepted when it is.
func TestSQLite_NonHumanIdentityRowsNameAnAccountOfTheirProject(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	home := newTestRepo(t, "nhi-fk-home")
	const otherProject = "nhi-fk-other"
	if err := home.EnsureDefaultProject(ctx, otherProject, otherProject); err != nil {
		t.Fatalf("seed the other project: %v", err)
	}
	identityID, err := home.CreateUser(ctx, &service.User{Status: service.StatusActive, Kind: service.UserKindNonHuman, OwnerUserID: "owner"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	inserts := map[string]string{
		"keys":       `INSERT INTO non_human_identity_keys(project_id,id,identity_id,name,algorithm,public_key,created_by,created_at_ms,expires_at_ms) VALUES($1,'k','` + identityID + `','n','es256',x'01','operator',1,2)`,
		"assertions": `INSERT INTO non_human_identity_assertions(project_id,identity_id,jti,expires_at_ms) VALUES($1,'` + identityID + `','j',1)`,
		"sessions":   `INSERT INTO non_human_identity_sessions(project_id,sid,identity_id,key_id,created_at_ms,renewed_at_ms) VALUES($1,'s','` + identityID + `','k',1,1)`,
		"states":     `INSERT INTO non_human_identity_states(project_id,identity_id) VALUES($1,'` + identityID + `')`,
	}
	for name, insert := range inserts {
		if _, err := home.db.Exec(ctx, insert, otherProject); err == nil {
			t.Errorf("%s: a row of project %q naming an account of project %q was accepted", name, otherProject, home.projectID)
		}
		if _, err := home.db.Exec(ctx, insert, home.projectID); err != nil {
			t.Errorf("%s: a row naming an account of its own project: %v", name, err)
		}
	}
}

// TestSQLite_FileBacked exercises the on-disk path end to end (open, migrate,
// CRUD, reopen) so the file branch — not just :memory: — is covered.
func TestSQLite_FileBacked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := t.TempDir() + "/identity.db"

	repo, err := New(ctx, Config{Path: path, ProjectID: "p1"})
	if err != nil {
		t.Fatalf("New file-backed: %v", err)
	}
	if err := repo.EnsureDefaultProject(ctx, "p1", "p1"); err != nil {
		t.Fatalf("EnsureDefaultProject: %v", err)
	}
	uid, err := repo.CreateUser(ctx, &service.User{Email: "carol@example.com", Status: "active"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	repo.Close()

	// Reopen the same file: the migration is idempotent and the row persists.
	repo2, err := New(ctx, Config{Path: path, ProjectID: "p1"})
	if err != nil {
		t.Fatalf("reopen file-backed: %v", err)
	}
	defer repo2.Close()
	got, err := repo2.GetUser(ctx, uid)
	if err != nil || got == nil {
		t.Fatalf("user did not persist across reopen: got=%#v err=%v", got, err)
	}
}

// TestSQLite_EnsureDefaultProjectIdempotent confirms the boot seed is safe to
// call twice.
func TestSQLite_EnsureDefaultProjectIdempotent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := newTestRepo(t, "sqlite-seed")
	if err := repo.EnsureDefaultProject(ctx, "sqlite-seed", "seed"); err != nil {
		t.Fatalf("second EnsureDefaultProject: %v", err)
	}
}
