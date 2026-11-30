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

// standingFixture is a tenant with an invitee and the means to add inviters
// that hold an admin membership of it.
type standingFixture struct {
	ctx       context.Context
	t         *testing.T
	dsn       string
	ms        *MembershipStore
	repo      *pgRepository
	projectID string
	tenantID  string
	invitee   string
}

func newStandingFixture(ctx context.Context, t *testing.T) *standingFixture {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping inviter standing test")
	}
	require.NoError(t, truncateAll(ctx, dsn))
	ms, _, projectID, tenantID, _, invitee := newMembershipFixture(ctx, t, dsn)
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 4, ConnTimeout: 5 * time.Second, ProjectID: projectID})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	return &standingFixture{ctx: ctx, t: t, dsn: dsn, ms: ms, repo: repo, projectID: projectID, tenantID: tenantID, invitee: invitee}
}

// inviter creates an account like a, an active admin of the tenant.
func (f *standingFixture) inviter(a inviterAccount) string {
	f.t.Helper()
	id := newInviterAccount(f.ctx, f.t, f.dsn, f.projectID, a)
	_, err := f.ms.UpsertMembership(f.ctx, &service.TenantMembership{
		ProjectID: f.projectID, TenantID: f.tenantID, UserID: id, Role: service.RoleAdmin,
		Source: service.MembershipSourceAdded, Status: service.MembershipStatusActive,
	})
	require.NoError(f.t, err)
	return id
}

// grant accepts a fresh invitation from inviterID for the invitee under rule.
func (f *standingFixture) grant(inviterID, role string, rule service.TenantInviterRule) error {
	f.t.Helper()
	_, _, err := f.ms.GrantInvitedMembership(f.ctx, &service.TenantInvitation{
		ProjectID: f.projectID, TenantID: f.tenantID, InvitedBy: inviterID, Role: role,
	}, f.invitee, rule)
	return err
}

func (f *standingFixture) inviteeHolds() *service.TenantMembership {
	f.t.Helper()
	got, err := f.ms.GetMembership(f.ctx, f.projectID, f.tenantID, f.invitee)
	require.NoError(f.t, err)
	return got
}

func (f *standingFixture) resetInvitee() {
	f.t.Helper()
	_, err := f.ms.RemoveMembership(f.ctx, f.projectID, f.tenantID, f.invitee)
	require.NoError(f.t, err)
}

// An invitation is refused once its inviter's account has lost the standing
// that admits a sign-up, whatever role it carries, and whatever the inviter's
// membership of the tenant still says.
func TestMembershipStore_GrantInvitedMembershipRefusesAnInviterWhoNoLongerStands(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	f := newStandingFixture(ctx, t)

	for name, c := range map[string]struct {
		account inviterAccount
		granted bool
	}{
		"a human who stands":               {inviterAccount{}, true},
		"a human pending deletion":         {inviterAccount{status: service.StatusPendingDeletion}, true},
		"a deactivated human":              {inviterAccount{status: service.StatusDeactivated}, false},
		"a human not yet set up":           {inviterAccount{status: service.StatusInvited}, false},
		"an anonymous account":             {inviterAccount{anonymous: true}, false},
		"an account merged away":           {inviterAccount{mergedInto: "merged-target"}, false},
		"a non-human identity that stands": {inviterAccount{nonHuman: true}, true},
		"a deactivated non-human identity": {inviterAccount{nonHuman: true, status: service.StatusDeactivated}, false},
	} {
		for _, role := range []string{service.RoleMember, service.RoleAdmin} {
			t.Run(name+" invites a "+role, func(t *testing.T) {
				f.t = t
				f.resetInvitee()
				inviter := f.inviter(c.account)
				// Only the rule's verdict on a standing inviter differs by
				// kind; the store's refusal of one that does not stand is
				// independent of it, so the rule here admits everyone.
				admitAll := service.TenantInviterRule(func(bool, string) bool { return true })

				err := f.grant(inviter, role, admitAll)

				if c.granted {
					require.NoError(t, err)
					require.NotNil(t, f.inviteeHolds())
					return
				}
				require.ErrorIs(t, err, service.ErrInviterMayNoLongerInvite)
				require.Nil(t, f.inviteeHolds(), "a refused invitation granted a membership")
			})
		}
	}
}

// The standing the store reads in SQL (inviterStanding) is the one the
// service states in Go (InviterAccountStands): the open-invitation query, the
// grant of a tenant invitation and the acceptance of a project invitation hold
// an inviter to it together, so the two forms are pinned to one another over
// every account state that differs.
func TestInviterStanding_SQLAndServiceAgree(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newStandingFixture(ctx, t)

	statuses := []string{
		service.StatusActive, service.StatusInvited, service.StatusDeactivated, service.StatusPendingDeletion,
	}
	for _, status := range statuses {
		for _, anonymous := range []bool{false, true} {
			for _, merged := range []string{"", "merged-target"} {
				name := fmt.Sprintf("status=%s anonymous=%t merged=%q", status, anonymous, merged)
				t.Run(name, func(t *testing.T) {
					id := newInviterAccount(ctx, t, f.dsn, f.projectID, inviterAccount{status: status, anonymous: anonymous, mergedInto: merged})
					account, err := f.repo.GetUser(ctx, id)
					require.NoError(t, err)

					var inSQL bool
					err = f.repo.pool.QueryRow(ctx,
						`SELECT `+inviterStanding+` FROM users u WHERE u.project_id = $1 AND u.id = $2`,
						f.projectID, id).Scan(&inSQL)
					require.NoError(t, err)

					assert.Equal(t, service.InviterAccountStands(account), inSQL)
				})
			}
		}
	}
}

// A deactivation that is still open when a grant reads the inviter holds the
// grant until it commits, and the grant then reads the deactivated account and
// is refused; and a grant that holds the inviter holds a deactivation behind
// it until it commits. Either way an invitation is never accepted after the
// deactivation that took its inviter's standing away has committed.
func TestMembershipStore_GrantInvitedMembershipOrdersAgainstADeactivation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	f := newStandingFixture(ctx, t)
	admitAll := service.TenantInviterRule(func(bool, string) bool { return true })

	t.Run("an open deactivation holds the grant, which is then refused", func(t *testing.T) {
		f.t = t
		f.resetInvitee()
		inviter := f.inviter(inviterAccount{})
		tx, err := f.repo.pool.Begin(ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = tx.Exec(ctx, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`,
			f.projectID, inviter, service.StatusDeactivated)
		require.NoError(t, err)

		done := make(chan error, 1)
		go func() { done <- f.grant(inviter, service.RoleAdmin, admitAll) }()
		select {
		case err := <-done:
			t.Fatalf("the grant finished while the deactivation was open, on the inviter's old standing: %v", err)
		case <-time.After(settleTime):
		}
		require.NoError(t, tx.Commit(ctx))

		require.ErrorIs(t, <-done, service.ErrInviterMayNoLongerInvite)
		require.Nil(t, f.inviteeHolds(), "an invitation was accepted after its inviter was deactivated")
	})

	t.Run("a grant holding its inviter holds a deactivation behind it", func(t *testing.T) {
		f.t = t
		f.resetInvitee()
		inviter := f.inviter(inviterAccount{})
		reached := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		releaseGrant := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(releaseGrant)

		granted := make(chan error, 1)
		go func() {
			granted <- f.grant(inviter, service.RoleAdmin, func(bool, string) bool {
				close(reached)
				<-release
				return true
			})
		}()
		<-reached // the store holds the inviter's account and membership

		deactivated := make(chan error, 1)
		go func() {
			_, err := f.repo.pool.Exec(ctx, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`,
				f.projectID, inviter, service.StatusDeactivated)
			deactivated <- err
		}()
		select {
		case err := <-deactivated:
			t.Fatalf("the deactivation committed while a grant held the inviter: %v", err)
		case <-time.After(settleTime):
		}

		releaseGrant()
		require.NoError(t, <-granted, "the grant was of an inviter that stood when it read them")
		require.NoError(t, <-deactivated)
		require.NotNil(t, f.inviteeHolds())
	})
}

// Grants race the writes that end an inviter's standing, in both orders of the
// two locks a grant takes: none of them deadlocks or fails with an error of the
// store's own, and every grant is either made whole or refused with nothing
// written.
func TestMembershipStore_GrantInvitedMembershipRacesInviterChangesWithoutDeadlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	f := newStandingFixture(ctx, t)
	admitAll := service.TenantInviterRule(func(bool, string) bool { return true })

	changes := map[string]func(inviter string) error{
		"a deactivation": func(inviter string) error {
			_, err := f.repo.pool.Exec(ctx, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`,
				f.projectID, inviter, service.StatusDeactivated)
			return err
		},
		"a demotion": func(inviter string) error {
			_, err := f.ms.UpsertMembership(ctx, &service.TenantMembership{
				ProjectID: f.projectID, TenantID: f.tenantID, UserID: inviter, Role: service.RoleMember,
				Source: service.MembershipSourceAdded, Status: service.MembershipStatusActive,
			})
			return err
		},
		"a removal": func(inviter string) error {
			_, err := f.ms.RemoveMembership(ctx, f.projectID, f.tenantID, inviter)
			return err
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			f.t = t
			const rounds = 15
			for round := range rounds {
				f.resetInvitee()
				inviter := f.inviter(inviterAccount{})

				start := make(chan struct{})
				var wg sync.WaitGroup
				var grantErr, changeErr error
				wg.Add(2)
				go func() {
					defer wg.Done()
					<-start
					grantErr = f.grant(inviter, service.RoleAdmin, admitAll)
				}()
				go func() {
					defer wg.Done()
					<-start
					changeErr = change(inviter)
				}()
				close(start)
				wg.Wait()

				require.NoError(t, changeErr, "round %d: the change failed", round)
				if grantErr == nil {
					require.NotNil(t, f.inviteeHolds(), "round %d: an admitted grant wrote nothing", round)
					continue
				}
				require.ErrorIs(t, grantErr, service.ErrInviterMayNoLongerInvite, "round %d", round)
				require.Nil(t, f.inviteeHolds(), "round %d: a refused grant wrote a membership", round)
			}
		})
	}
}
