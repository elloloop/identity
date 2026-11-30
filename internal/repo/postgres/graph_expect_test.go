package postgres

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/graph"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
)

// raceStagger is how much later each successive round's scheduler starts, so
// the rounds sweep from the scheduler winning to the reactivation winning.
const raceStagger = 250 * time.Microsecond

func graphExpectRepo(t *testing.T) (*pgRepository, string, context.Context) {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping postgres graph coverage test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	projectID := fmt.Sprintf("graph-expect-%d", time.Now().UnixNano())
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 16, ConnTimeout: 5 * time.Second, AutoMigrate: true, ProjectID: projectID})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	seedProject(ctx, t, repo, projectID)
	return repo, projectID, ctx
}

func graphExpectUser(ctx context.Context, t *testing.T, repo *pgRepository, emailAddr, status string) string {
	t.Helper()
	id, err := repo.CreateUser(ctx, &service.User{Email: emailAddr, Status: status, Role: "member"})
	require.NoError(t, err)
	return id
}

// An update that expects values writes only while the row holds them, in the
// one statement; a row that holds others, or is gone, fails the whole batch
// with graph.ErrPreconditionFailed and nothing in it is applied.
func TestPostgres_GraphUpdateExpectIsAConditionalWrite(t *testing.T) {
	repo, projectID, ctx := graphExpectRepo(t)
	target := graphExpectUser(ctx, t, repo, "target@example.com", "deactivated")
	bystander := graphExpectUser(ctx, t, repo, "bystander@example.com", "active")

	update := func(id string, patch, expect map[string]any) []graph.Operation {
		return []graph.Operation{{Type: graph.OpUpdateNode, TypeID: dbTypeUser, NodeID: id, Patch: patch, Expect: expect}}
	}

	_, err := repo.ExecuteAtomic(ctx, projectID, "actor",
		update(target, map[string]any{dbUfStatus: "active"}, map[string]any{dbUfStatus: "deactivated", dbUfMergedInto: ""}))
	require.NoError(t, err, "a row that holds the expected values is written")
	got, err := repo.GetUser(ctx, target)
	require.NoError(t, err)
	require.Equal(t, "active", got.Status)

	_, err = repo.ExecuteAtomic(ctx, projectID, "actor",
		update(target, map[string]any{dbUfStatus: "deactivated"}, map[string]any{dbUfStatus: "deactivated"}))
	require.ErrorIs(t, err, graph.ErrPreconditionFailed, "a row that holds another value is refused")
	got, err = repo.GetUser(ctx, target)
	require.NoError(t, err)
	require.Equal(t, "active", got.Status, "a refused update changed nothing")

	_, err = repo.ExecuteAtomic(ctx, projectID, "actor", []graph.Operation{
		update(bystander, map[string]any{dbUfName: "Renamed"}, nil)[0],
		update(target, map[string]any{dbUfName: "Never"}, map[string]any{dbUfStatus: "deactivated"})[0],
	})
	require.ErrorIs(t, err, graph.ErrPreconditionFailed)
	got, err = repo.GetUser(ctx, bystander)
	require.NoError(t, err)
	require.Empty(t, got.Name, "a refused batch applies none of its operations")

	_, err = repo.ExecuteAtomic(ctx, projectID, "actor",
		update("no-such-user", map[string]any{dbUfStatus: "active"}, map[string]any{dbUfStatus: "deactivated"}))
	require.ErrorIs(t, err, graph.ErrPreconditionFailed, "a missing row holds nothing")

	_, err = repo.ExecuteAtomic(ctx, projectID, "actor",
		update(target, map[string]any{dbUfName: "Renamed"}, map[string]any{"99999": "x"}))
	require.Error(t, err, "a field the type does not store cannot be expected")
	require.NotErrorIs(t, err, graph.ErrPreconditionFailed)
}

// beforeWriteDB runs hook just before each ExecuteAtomic, so a test can be the
// writer that lands between a service's read and its write.
type beforeWriteDB struct {
	service.DB
	hook func()
}

func (d *beforeWriteDB) ExecuteAtomic(ctx context.Context, projectID, actor string, ops []graph.Operation) (*graph.CommitResult, error) {
	if d.hook != nil {
		hook := d.hook
		d.hook = nil
		hook()
	}
	return d.DB.ExecuteAtomic(ctx, projectID, actor, ops)
}

// A deletion scheduled after the reactivation read the account and before it
// wrote is not overwritten: the reactivation is refused and the deletion
// stands.
func TestPostgres_ReactivationDoesNotOverwriteADeletionScheduledAfterTheRead(t *testing.T) {
	repo, projectID, ctx := graphExpectRepo(t)
	logger := zap.NewNop()
	admin, err := repo.CreateUser(ctx, &service.User{Email: "admin@example.com", Status: "active", Role: service.RoleAdmin})
	require.NoError(t, err)
	target := graphExpectUser(ctx, t, repo, "target@example.com", "deactivated")
	db := &beforeWriteDB{DB: repo}
	db.hook = func() {
		_, err := repo.ExecuteAtomic(ctx, projectID, "actor", []graph.Operation{{
			Type: graph.OpUpdateNode, TypeID: dbTypeUser, NodeID: target,
			Patch: map[string]any{dbUfStatus: service.StatusPendingDeletion},
		}})
		require.NoError(t, err)
	}
	svc := service.NewAdminService(repo, db, projectID, audit.NewLogger(nil, projectID, logger), &config.Config{}, email.NewLogOnly(logger), logger)

	err = svc.ReactivateUser(ctx, admin, service.SessionSignIn{}, target)

	require.ErrorIs(t, err, service.ErrAccountNotDeactivated)
	got, err := repo.GetUser(ctx, target)
	require.NoError(t, err)
	require.Equal(t, service.StatusPendingDeletion, got.Status)
}

// Reactivating an account and scheduling its deletion race for the same
// deactivated row. Exactly one lands, whichever interleaving the database
// picks, and the account ends as that one left it: the reactivation never
// overwrites a deletion scheduled between its read and its write. The
// scheduler starts later by a growing delay so both outcomes occur.
func TestPostgres_ReactivationRacesAScheduledDeletion(t *testing.T) {
	repo, projectID, ctx := graphExpectRepo(t)
	logger := zap.NewNop()
	admin, err := repo.CreateUser(ctx, &service.User{Email: "admin@example.com", Status: "active", Role: service.RoleAdmin})
	require.NoError(t, err)
	svc := service.NewAdminService(repo, repo, projectID, audit.NewLogger(nil, projectID, logger), &config.Config{}, email.NewLogOnly(logger), logger)

	const accounts = 24
	var reactivated, deleted int
	for i := range accounts {
		target := graphExpectUser(ctx, t, repo, fmt.Sprintf("target-%d@example.com", i), "deactivated")

		start := make(chan struct{})
		var wg sync.WaitGroup
		var reactivateErr, scheduleErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			reactivateErr = svc.ReactivateUser(ctx, admin, service.SessionSignIn{}, target)
		}()
		go func() {
			defer wg.Done()
			<-start
			time.Sleep(time.Duration(i) * raceStagger)
			_, scheduleErr = repo.ExecuteAtomic(ctx, projectID, "actor", []graph.Operation{{
				Type: graph.OpUpdateNode, TypeID: dbTypeUser, NodeID: target,
				Patch:  map[string]any{dbUfStatus: service.StatusPendingDeletion},
				Expect: map[string]any{dbUfStatus: "deactivated"},
			}})
		}()
		close(start)
		wg.Wait()

		got, err := repo.GetUser(ctx, target)
		require.NoError(t, err)
		switch {
		case reactivateErr == nil && scheduleErr != nil:
			require.ErrorIs(t, scheduleErr, graph.ErrPreconditionFailed)
			require.Equal(t, service.StatusActive, got.Status)
			reactivated++
		case reactivateErr != nil && scheduleErr == nil:
			require.ErrorIs(t, reactivateErr, service.ErrAccountNotDeactivated)
			require.Equal(t, service.StatusPendingDeletion, got.Status, "the scheduled deletion stands")
			deleted++
		default:
			t.Fatalf("account %d: exactly one writer must land, got reactivate=%v schedule=%v", i, reactivateErr, scheduleErr)
		}
	}
	t.Logf("reactivation won %d, scheduled deletion won %d", reactivated, deleted)
}
