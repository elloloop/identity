package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// tenantSessionFixture is one project with a human and a non-human identity
// that are members of two tenants, and the identity's sessions: one in each
// tenant and one in none.
type tenantSessionFixture struct {
	ctx                       context.Context
	repo                      *pgRepository
	project                   string
	human, identity           string
	tenantA, tenantB          string
	inA, inB, none, humanSess string
}

func newTenantSessionFixture(t *testing.T) *tenantSessionFixture {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping the tenant session triggers")
	}
	ctx := context.Background()
	f := &tenantSessionFixture{ctx: ctx, project: fmt.Sprintf("tenant-sessions-%d", time.Now().UnixNano())}
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 5, ConnTimeout: 5 * time.Second, AutoMigrate: true, ProjectID: f.project})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	seedProject(ctx, t, repo, f.project)
	f.repo = repo

	now := time.Now()
	f.human, err = repo.CreateUser(ctx, &service.User{Email: "owner@example.test", Name: "Owner", Role: service.RoleMember, Status: service.StatusActive, Kind: service.UserKindHuman, CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	f.identity, err = repo.CreateUser(ctx, &service.User{Name: "Runner", Role: service.RoleMember, Status: service.StatusActive, Kind: service.UserKindNonHuman, OwnerUserID: f.human, CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)

	f.tenantA, f.tenantB = f.project+"-a", f.project+"-b"
	for _, tenant := range []string{f.tenantA, f.tenantB} {
		f.exec(t, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $1, 'claimed', 1, 1)`, tenant, f.project)
		for _, member := range []string{f.human, f.identity} {
			f.exec(t, `INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, status, created_at_ms, updated_at_ms)
 VALUES ($1, $2, $3, $4, 'added', 'member', 'active', 1, 1)`, tenant+"-"+member, f.project, tenant, member)
		}
	}

	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	key, err := repo.AddNonHumanIdentityKey(ctx, &service.NonHumanIdentityKey{
		ID: "key-1", IdentityID: f.identity, Name: "k", Algorithm: service.NonHumanIdentityKeyEdDSA, PublicKey: der, CreatedBy: service.OperatorActorID,
	}, f.human, time.Hour)
	require.NoError(t, err)
	open := func(sid, tenant string) string {
		_, err := repo.CreateNonHumanIdentitySession(ctx, &service.NonHumanIdentitySession{SID: sid, IdentityID: f.identity, KeyID: key.ID, TenantID: tenant}, service.NonHumanIdentitySessionLimits{Idle: time.Hour})
		require.NoError(t, err)
		return sid
	}
	f.inA, f.inB, f.none = open(f.project+"-in-a", f.tenantA), open(f.project+"-in-b", f.tenantB), open(f.project+"-none", "")
	f.humanSess = f.project + "-human"
	_, err = repo.CreateSession(ctx, &service.SessionRecord{SID: f.humanSess, UserID: f.human, CreatedAtMs: now.UnixMilli()})
	require.NoError(t, err)
	return f
}

func (f *tenantSessionFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := f.repo.pool.Exec(f.ctx, sql, args...)
	require.NoError(t, err)
}

// live reports, for each sid, whether its session record is not revoked.
func (f *tenantSessionFixture) live(t *testing.T, sids ...string) []bool {
	t.Helper()
	out := make([]bool, len(sids))
	for i, sid := range sids {
		rec, err := f.repo.GetSessionBySid(f.ctx, sid)
		require.NoError(t, err)
		out[i] = rec != nil && rec.RevokedAtMs == 0
	}
	return out
}

// Whatever ends a non-human identity's membership of a tenant, or stops the
// tenant, ends the sessions it signed in to that tenant with, and only those:
// its sessions in another tenant or in none, and a human member's, stay.
func TestNonHumanIdentityTenantSessions_EndWithTheMembership(t *testing.T) {
	for name, end := range map[string]func(*testing.T, *tenantSessionFixture){
		"membership suspended": func(t *testing.T, f *tenantSessionFixture) {
			t.Helper()
			f.exec(t, `UPDATE tenant_memberships SET status='suspended' WHERE tenant_id=$1 AND user_id IN ($2, $3)`, f.tenantA, f.identity, f.human)
		},
		"member removed": func(t *testing.T, f *tenantSessionFixture) {
			t.Helper()
			f.exec(t, `DELETE FROM tenant_memberships WHERE tenant_id=$1 AND user_id IN ($2, $3)`, f.tenantA, f.identity, f.human)
		},
		"tenant suspended": func(t *testing.T, f *tenantSessionFixture) {
			t.Helper()
			f.exec(t, `UPDATE tenants SET status='suspended' WHERE id=$1`, f.tenantA)
		},
		"tenant deleted": func(t *testing.T, f *tenantSessionFixture) {
			t.Helper()
			f.exec(t, `DELETE FROM tenants WHERE id=$1`, f.tenantA)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTenantSessionFixture(t)
			end(t, f)
			require.Equal(t, []bool{false, true, true, true}, f.live(t, f.inA, f.inB, f.none, f.humanSess))
		})
	}
}

// Restoring a membership does not bring back a session it ended.
func TestNonHumanIdentityTenantSessions_RestoreRevivesNothing(t *testing.T) {
	f := newTenantSessionFixture(t)
	f.exec(t, `UPDATE tenant_memberships SET status='suspended' WHERE tenant_id=$1 AND user_id=$2`, f.tenantA, f.identity)
	f.exec(t, `UPDATE tenant_memberships SET status='active' WHERE tenant_id=$1 AND user_id=$2`, f.tenantA, f.identity)
	require.Equal(t, []bool{false, true}, f.live(t, f.inA, f.inB))
}

// A sign-in to a tenant racing that tenant's deletion never deadlocks the
// deletion, never reaches its caller as anything but a refusal, and leaves
// no live session in the deleted tenant: the session insert takes the
// tenant's row before the membership's, as the deletion does.
func TestNonHumanIdentityTenantSessions_SignInRacingATenantDeletion(t *testing.T) {
	const rounds = 25
	f := newTenantSessionFixture(t)
	for round := range rounds {
		tenant := fmt.Sprintf("%s-race-%d", f.project, round)
		f.exec(t, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $1, 'claimed', 1, 1)`, tenant, f.project)
		f.exec(t, `INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, status, created_at_ms, updated_at_ms)
 VALUES ($1, $2, $3, $4, 'added', 'member', 'active', 1, 1)`, tenant+"-member", f.project, tenant, f.identity)
		sid := tenant + "-session"
		start := make(chan struct{})
		signInErr, deleteErr := make(chan error, 1), make(chan error, 1)
		go func() {
			<-start
			_, err := f.repo.CreateNonHumanIdentitySession(f.ctx, &service.NonHumanIdentitySession{SID: sid, IdentityID: f.identity, KeyID: "key-1", TenantID: tenant}, service.NonHumanIdentitySessionLimits{Idle: time.Hour})
			signInErr <- err
		}()
		go func() {
			<-start
			_, err := f.repo.pool.Exec(f.ctx, `DELETE FROM tenants WHERE project_id=$1 AND id=$2`, f.project, tenant)
			deleteErr <- err
		}()
		close(start)
		require.NoError(t, <-deleteErr, "round %d: the tenant's deletion", round)
		if err := <-signInErr; err != nil {
			require.Truef(t, errors.Is(err, service.ErrNonHumanIdentityTenantRefused) || errors.Is(err, service.ErrNonHumanIdentityTenantChanging),
				"round %d: the sign-in failed with something other than a refusal: %v", round, err)
		}
		require.Equal(t, []bool{false}, f.live(t, sid), "round %d: a live session in a deleted tenant", round)
	}
}

// A sign-in racing the kill switch either opens its session before the
// suspension, which then ends it, or is refused after it: once both commit
// no live session remains, so no token can be minted on one. The session's
// insert reads the identity's row FOR SHARE before anything else.
func TestNonHumanIdentitySessions_SignInRacingTheKillSwitch(t *testing.T) {
	const rounds = 25
	f := newTenantSessionFixture(t)
	for round := range rounds {
		sid := fmt.Sprintf("%s-kill-%d", f.project, round)
		start := make(chan struct{})
		signInErr, suspendErr := make(chan error, 1), make(chan error, 1)
		go func() {
			<-start
			_, err := f.repo.CreateNonHumanIdentitySession(f.ctx, &service.NonHumanIdentitySession{SID: sid, IdentityID: f.identity, KeyID: "key-1"}, service.NonHumanIdentitySessionLimits{Idle: time.Hour})
			signInErr <- err
		}()
		go func() {
			<-start
			_, err := f.repo.SuspendNonHumanIdentities(f.ctx, f.human, service.NonHumanIdentityAuthorityProjectAdmin)
			suspendErr <- err
		}()
		close(start)
		require.NoError(t, <-suspendErr, "round %d: the kill switch", round)
		if err := <-signInErr; err != nil {
			require.ErrorIsf(t, err, service.ErrNonHumanIdentityNotActive, "round %d: the sign-in failed with something other than a refusal", round)
		}
		require.Equal(t, []bool{false}, f.live(t, sid), "round %d: a live session after the kill switch", round)
		f.exec(t, `UPDATE users SET status='active' WHERE project_id=$1 AND id=$2`, f.project, f.identity)
	}
}

// A session in a tenant opens only while, in the same transaction, the
// identity is an active member of a tenant that may act; refused, nothing
// is stored. A session in no tenant, or in another tenant, is not affected.
func TestNonHumanIdentityTenantSessions_OpenOnlyForAnActiveMember(t *testing.T) {
	for name, end := range map[string]string{
		"membership suspended": `UPDATE tenant_memberships SET status='suspended' WHERE tenant_id=$1 AND user_id=$2`,
		"member removed":       `DELETE FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2`,
		"tenant suspended":     `UPDATE tenants SET status='suspended' WHERE id=$1 AND $2::TEXT <> ''`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newTenantSessionFixture(t)
			f.exec(t, end, f.tenantA, f.identity)
			open := func(sid, tenant string) error {
				_, err := f.repo.CreateNonHumanIdentitySession(f.ctx, &service.NonHumanIdentitySession{SID: sid, IdentityID: f.identity, KeyID: "key-1", TenantID: tenant}, service.NonHumanIdentitySessionLimits{Idle: time.Hour})
				return err
			}
			require.ErrorIs(t, open(f.project+"-refused", f.tenantA), service.ErrNonHumanIdentityTenantRefused)
			require.Equal(t, []bool{false}, f.live(t, f.project+"-refused"))
			require.NoError(t, open(f.project+"-other", f.tenantB))
			require.NoError(t, open(f.project+"-untenanted", ""))
		})
	}
}
