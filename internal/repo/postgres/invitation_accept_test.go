package postgres

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

const (
	// developerProjectID is the project console accounts live in.
	developerProjectID = "control-plane"
	// projectStatusSuspended is a project that serves nothing.
	projectStatusSuspended = "suspended"
	// settleTime is how long a call that is meant to be waiting on a lock is
	// given to prove it is not.
	settleTime = 400 * time.Millisecond
	// acceptanceAtMs is when the acceptances below are made.
	acceptanceAtMs int64 = 1_700_000_000_000
)

// acceptanceFixture is a project with an invitee waiting to be set up and two
// inviters: accountInviter, an admin account of the project, and
// consoleInviter, a console account that manages it as an admin.
type acceptanceFixture struct {
	projects       *ProjectStore
	repo           *pgRepository
	projectID      string
	invitee        string
	accountInviter string
	consoleInviter string
	consoleOwner   string
}

func newAcceptanceFixture(ctx context.Context, t *testing.T) *acceptanceFixture {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping invitation acceptance test")
	}
	require.NoError(t, truncateAll(ctx, dsn))
	developer, err := New(ctx, Config{
		DSN: dsn, MaxConns: 10, ConnTimeout: 5 * time.Second, AutoMigrate: true, ProjectID: developerProjectID,
	})
	require.NoError(t, err)
	t.Cleanup(developer.Close)
	seedProject(ctx, t, developer, developerProjectID)

	now := time.Now()
	newUser := func(r *pgRepository, email, role, status string) string {
		id, err := r.CreateUser(ctx, &service.User{Email: email, Role: role, Status: status, CreatedAt: now, UpdatedAt: now})
		require.NoError(t, err)
		return id
	}
	consoleOwner := newUser(developer, "owner@console.example.com", service.RoleAdmin, service.StatusActive)
	consoleInviter := newUser(developer, "admin@console.example.com", service.RoleAdmin, service.StatusActive)

	projects := NewProjectStore(developer, true, nil)
	created, err := projects.CreateOwnedProject(ctx, service.OwnedProjectRequest{
		Name: "Acme", OwnerID: consoleOwner, MaxOwned: 5, PublishableKey: "pk_acme_acceptance",
	})
	require.NoError(t, err)
	_, err = developer.pool.Exec(ctx, `
		INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES ($1, $2, 'admin', 1)`,
		created.ID, consoleInviter)
	require.NoError(t, err)

	project := developer.WithProject(created.ID).(*pgRepository)
	return &acceptanceFixture{
		projects:       projects,
		repo:           project,
		projectID:      created.ID,
		invitee:        newUser(project, "invitee@example.com", service.RoleMember, service.StatusInvited),
		accountInviter: newUser(project, "inviter@example.com", service.RoleAdmin, service.StatusActive),
		consoleInviter: consoleInviter,
		consoleOwner:   consoleOwner,
	}
}

// admitsAdmins is the rule a store is handed: an inviter acting as an admin or
// an owner may give any role. onDecision runs when the store applies it, which
// is while it holds the inviter's lock.
func admitsAdmins(onDecision func()) service.InviterAuthority {
	return service.InviterAuthority{
		ActingRole: func(inviter *service.User) string {
			if inviter.Status != service.StatusActive {
				return ""
			}
			return inviter.Role
		},
		MayInvite: func(role string) bool {
			if onDecision != nil {
				onDecision()
			}
			return role == service.RoleAdmin || role == service.RoleOwner
		},
	}
}

// accept starts the acceptance of a fresh invitation by inviterID, as the
// invitee's setup, and returns its result when the call returns.
func (f *acceptanceFixture) accept(ctx context.Context, t *testing.T, inviterID string, rule service.InviterAuthority) <-chan error {
	t.Helper()
	// One invitation per address is open at a time, so each has its own.
	n := time.Now().UnixNano()
	//nolint:contextcheck // the driver hook shared with the conformance suite takes no context
	id := seedInvitation(t, f.repo, service.InvitationRecord{
		TokenHash: fmt.Sprintf("token-%d", n), Email: fmt.Sprintf("invitee-%d@example.com", n), UserID: f.invitee, InvitedBy: inviterID,
		Role: service.RoleAdmin, ExpiresAt: acceptanceAtMs + 3_600_000, CreatedAt: acceptanceAtMs - 1,
	})
	done := make(chan error, 1)
	go func() {
		done <- f.repo.AcceptInvitation(ctx, service.InvitationAcceptance{
			Invitation:   &service.InvitationRecord{NodeID: id, InvitedBy: inviterID, Role: service.RoleAdmin},
			UserID:       f.invitee,
			Activation:   map[string]any{"password_hash": "chosen-hash", "status": service.StatusActive},
			AcceptedAtMs: acceptanceAtMs,
			Inviter:      rule,
		})
	}()
	return done
}

// resetInvitee makes the invitee wait to be set up again.
func (f *acceptanceFixture) resetInvitee(ctx context.Context, t *testing.T) {
	t.Helper()
	_, err := f.repo.pool.Exec(ctx, `UPDATE users SET status = $3, password_hash = '' WHERE project_id = $1 AND id = $2`,
		f.projectID, f.invitee, service.StatusInvited)
	require.NoError(t, err)
}

func (f *acceptanceFixture) inviteeIsActive(ctx context.Context, t *testing.T) bool {
	t.Helper()
	got, err := f.repo.GetUser(ctx, f.invitee)
	require.NoError(t, err)
	require.NotNil(t, got)
	return got.Status == service.StatusActive
}

// A console account that manages the project is an inviter through its
// project_members row, judged as GetMemberProject reads it: an active project
// that lists them.
func TestAcceptInvitation_ConsoleInviter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newAcceptanceFixture(ctx, t)

	for name, c := range map[string]struct {
		inviter  func() string
		prepare  func(t *testing.T)
		accepted bool
	}{
		"a console admin": {func() string { return f.consoleInviter }, func(*testing.T) {}, true},
		"a console owner": {func() string { return f.consoleOwner }, func(*testing.T) {}, true},
		"a console member removed since": {func() string { return f.consoleInviter }, func(t *testing.T) {
			t.Helper()
			removed, err := f.projects.RemoveProjectMember(ctx, f.projectID, f.consoleInviter)
			require.NoError(t, err)
			require.NotNil(t, removed)
		}, false},
		"a console member of a suspended project": {func() string { return f.consoleOwner }, func(t *testing.T) {
			t.Helper()
			_, err := f.repo.pool.Exec(ctx, `UPDATE projects SET status = $2 WHERE id = $1`, f.projectID, projectStatusSuspended)
			require.NoError(t, err)
		}, false},
		"a console account that manages no project": {func() string { return "11111111-1111-1111-1111-111111111111" }, func(*testing.T) {}, false},
	} {
		t.Run(name, func(t *testing.T) {
			// Each case starts from an unaccepted invitee and a standing console.
			f.resetInvitee(ctx, t)
			_, err := f.repo.pool.Exec(ctx, `UPDATE projects SET status = $2 WHERE id = $1`, f.projectID, projectStatusActive)
			require.NoError(t, err)
			_, err = f.repo.pool.Exec(ctx, `
				INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES ($1, $2, 'admin', 1)
				ON CONFLICT (project_id, user_id) DO NOTHING`, f.projectID, f.consoleInviter)
			require.NoError(t, err)
			c.prepare(t)

			err = <-f.accept(ctx, t, c.inviter(), admitsAdmins(nil))

			if c.accepted {
				require.NoError(t, err)
				assert.True(t, f.inviteeIsActive(ctx, t))
				return
			}
			require.ErrorIs(t, err, service.ErrInviterMayNoLongerInvite)
			assert.False(t, f.inviteeIsActive(ctx, t), "a refused acceptance set the invitee up")
		})
	}
}

// A demotion that is still open when an acceptance reads the inviter holds
// the acceptance until it commits, and the acceptance then reads the demoted
// inviter and is refused: an invitation is never accepted for an admin role
// after the demotion that took it away has committed.
func TestAcceptInvitation_WaitsForAnOpenDemotionAndIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newAcceptanceFixture(ctx, t)

	for name, c := range map[string]struct {
		inviter  func() string
		demotion string
	}{
		"an account of the project": {
			func() string { return f.accountInviter },
			`UPDATE users SET role = 'member' WHERE project_id = '%s' AND id = '%s'`,
		},
		"a console account": {
			func() string { return f.consoleInviter },
			`DELETE FROM project_members WHERE project_id = '%s' AND user_id = '%s'`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f.resetInvitee(ctx, t)
			demotion := fmt.Sprintf(c.demotion, f.projectID, c.inviter())
			tx, err := f.repo.pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, demotion)
			require.NoError(t, err)

			done := f.accept(ctx, t, c.inviter(), admitsAdmins(nil))

			select {
			case err := <-done:
				t.Fatalf("the acceptance finished while the demotion was open, on the inviter's old standing: %v", err)
			case <-time.After(settleTime):
			}
			require.NoError(t, tx.Commit(ctx))
			require.ErrorIs(t, <-done, service.ErrInviterMayNoLongerInvite)
			assert.False(t, f.inviteeIsActive(ctx, t), "an invitation was accepted after its inviter was demoted")
		})
	}
}

// An acceptance that has read an admitting inviter holds that standing until
// it commits: a demotion that arrives meanwhile waits behind it, so the
// invitation it accepts was one its inviter still held when it took effect.
func TestAcceptInvitation_HoldsTheInviterUntilItCommits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newAcceptanceFixture(ctx, t)

	for name, c := range map[string]struct {
		inviter  func() string
		demotion func(ctx context.Context) error
	}{
		"an account of the project": {
			func() string { return f.accountInviter },
			func(ctx context.Context) error {
				return f.repo.UpdateUser(ctx, f.accountInviter, map[string]any{"role": service.RoleMember})
			},
		},
		"a console account": {
			func() string { return f.consoleInviter },
			func(ctx context.Context) error {
				_, err := f.projects.RemoveProjectMember(ctx, f.projectID, f.consoleInviter)
				return err
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f.resetInvitee(ctx, t)
			reached := make(chan struct{})
			release := make(chan struct{})
			// A failure below must not leave the acceptance holding its connection.
			var releaseOnce sync.Once
			releaseAcceptance := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(releaseAcceptance)
			done := f.accept(ctx, t, c.inviter(), admitsAdmins(func() {
				close(reached)
				<-release
			}))
			<-reached // the store has read the inviter and holds them

			demoted := make(chan error, 1)
			go func() { demoted <- c.demotion(ctx) }()
			select {
			case err := <-demoted:
				t.Fatalf("the demotion committed while an acceptance held the inviter: %v", err)
			case <-time.After(settleTime):
			}

			releaseAcceptance()
			require.NoError(t, <-done, "the acceptance was of an inviter that held the role when it read them")
			require.NoError(t, <-demoted)
			assert.True(t, f.inviteeIsActive(ctx, t))
		})
	}
}
