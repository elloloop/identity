package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/passwords"
)

// managedMembershipsMock is a ManagedMembershipReader that answers what the
// test programs and counts its reads.
type managedMembershipsMock struct {
	get   func(projectID, tenantID, userID string) (*TenantMembership, error)
	reads int
}

func (m *managedMembershipsMock) GetMembership(_ context.Context, projectID, tenantID, userID string) (*TenantMembership, error) {
	m.reads++
	return m.get(projectID, tenantID, userID)
}

func membershipIn(status string) func(string, string, string) (*TenantMembership, error) {
	return func(projectID, tenantID, userID string) (*TenantMembership, error) {
		return &TenantMembership{ProjectID: projectID, TenantID: tenantID, UserID: userID, Status: status}, nil
	}
}

// managedTenantsMock is a ManagedTenantStatusReader that answers what the
// test programs.
type managedTenantsMock struct {
	status func(projectID, tenantID string) (string, error)
}

func (m *managedTenantsMock) GetTenantStatus(_ context.Context, projectID, tenantID string) (string, error) {
	return m.status(projectID, tenantID)
}

func tenantIn(status string) *managedTenantsMock {
	return &managedTenantsMock{status: func(string, string) (string, error) { return status, nil }}
}

func TestRefuseManagedAccount(t *testing.T) {
	readErr := errors.New("db down")
	setUp := time.Now().UnixMilli()
	for name, tc := range map[string]struct {
		user    User
		reader  *managedMembershipsMock
		tenants *managedTenantsMock
		want    error
		reads   int
	}{
		"personal account, never read": {user: User{Status: StatusActive}, reader: &managedMembershipsMock{}, reads: 0},
		"active and set up":            {user: User{Status: StatusActive, ManagedByTenantID: mTestTenant, SetUpAtMs: setUp}, reader: &managedMembershipsMock{get: membershipIn(MembershipStatusActive)}, reads: 1},
		"suspended membership":         {user: User{Status: StatusActive, ManagedByTenantID: mTestTenant, SetUpAtMs: setUp}, reader: &managedMembershipsMock{get: membershipIn(MembershipStatusSuspended)}, want: ErrAccountNotActive, reads: 1},
		"no membership": {user: User{Status: StatusActive, ManagedByTenantID: mTestTenant, SetUpAtMs: setUp}, reader: &managedMembershipsMock{get: func(string, string, string) (*TenantMembership, error) {
			return nil, nil
		}}, want: ErrAccountNotActive, reads: 1},
		"read fails": {user: User{Status: StatusActive, ManagedByTenantID: mTestTenant, SetUpAtMs: setUp}, reader: &managedMembershipsMock{get: func(string, string, string) (*TenantMembership, error) {
			return nil, readErr
		}}, want: errManagedStandingUnread, reads: 1},
		"no reader":        {user: User{Status: StatusActive, ManagedByTenantID: mTestTenant, SetUpAtMs: setUp}, want: errManagedStandingUnread},
		"invited":          {user: User{Status: StatusInvited, ManagedByTenantID: mTestTenant, SetUpAtMs: setUp}, reader: &managedMembershipsMock{}, want: ErrAccountNotActive},
		"never set up":     {user: User{Status: StatusActive, ManagedByTenantID: mTestTenant}, reader: &managedMembershipsMock{}, want: ErrAccountNotActive},
		"pending deletion": {user: User{Status: StatusPendingDeletion, ManagedByTenantID: mTestTenant, SetUpAtMs: setUp}, reader: &managedMembershipsMock{}, want: ErrAccountNotActive},
		"suspended tenant": {user: User{Status: StatusActive, ManagedByTenantID: mTestTenant, SetUpAtMs: setUp}, reader: &managedMembershipsMock{get: membershipIn(MembershipStatusActive)}, tenants: tenantIn(TenantStatusSuspended), want: ErrAccountNotActive, reads: 1},
		"latent tenant":    {user: User{Status: StatusActive, ManagedByTenantID: mTestTenant, SetUpAtMs: setUp}, reader: &managedMembershipsMock{get: membershipIn(MembershipStatusActive)}, tenants: tenantIn(TenantStatusLatent), reads: 1},
		"tenant read fails": {user: User{Status: StatusActive, ManagedByTenantID: mTestTenant, SetUpAtMs: setUp}, reader: &managedMembershipsMock{get: membershipIn(MembershipStatusActive)}, tenants: &managedTenantsMock{status: func(string, string) (string, error) {
			return "", readErr
		}}, want: errManagedStandingUnread, reads: 1},
	} {
		t.Run(name, func(t *testing.T) {
			svc := newTestAuthService(t, newFakeRepo())
			if tc.reader != nil {
				tenants := tc.tenants
				if tenants == nil {
					tenants = tenantIn(TenantStatusClaimed)
				}
				svc.WithManagedMemberships(tc.reader, tenants)
			}
			err := svc.refuseManagedAccount(managedScope(admitted()), &tc.user, "session")
			if tc.want == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.want)
			}
			if tc.reader != nil {
				require.Equal(t, tc.reads, tc.reader.reads)
			}
		})
	}
}

// managedSignedIn is an AuthService with a set-up managed account of
// mTestTenant that has signed in, and the reader its sessions are judged by.
func managedSignedIn(t *testing.T) (*AuthService, *managedMembershipsMock, *LoginResult) {
	t.Helper()
	repo := newFakeRepo()
	reader := &managedMembershipsMock{get: membershipIn(MembershipStatusActive)}
	svc := newTestAuthService(t, repo).WithManagedMemberships(reader, tenantIn(TenantStatusClaimed))
	hash, err := passwords.Hash(signupPassword)
	require.NoError(t, err)
	now := time.Now()
	id, err := repo.CreateUser(context.Background(), &User{
		Email: maAddress, Name: "Ann Lee", Status: StatusActive, EmailVerified: true, PasswordHash: hash,
		ManagedByTenantID: mTestTenant, SetUpAtMs: now.UnixMilli(), SetupEpoch: 1, CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	res, err := svc.PasswordLogin(managedScope(admitted()), maAddress, signupPassword, "203.0.113.9", "ua")
	require.NoError(t, err)
	require.Equal(t, id, res.User.ID)
	require.NotEmpty(t, res.RefreshToken)
	return svc, reader, res
}

func TestPasswordLogin_ManagedAccountNeedsAnActiveMembership(t *testing.T) {
	svc, reader, _ := managedSignedIn(t)
	reader.get = membershipIn(MembershipStatusSuspended)
	_, err := svc.PasswordLogin(managedScope(admitted()), maAddress, signupPassword, "203.0.113.9", "ua")
	require.ErrorIs(t, err, ErrAccountNotActive)
}

func TestRefreshToken_ManagedAccountOutOfStandingSpendsTheToken(t *testing.T) {
	svc, reader, res := managedSignedIn(t)
	reader.get = membershipIn(MembershipStatusSuspended)
	_, _, _, err := svc.RefreshToken(managedScope(admitted()), res.RefreshToken, "", "203.0.113.9", "ua")
	require.ErrorIs(t, err, ErrAccountNotActive)
	reader.get = membershipIn(MembershipStatusActive)
	_, _, _, err = svc.RefreshToken(managedScope(admitted()), res.RefreshToken, "", "203.0.113.9", "ua")
	require.ErrorIs(t, err, ErrUnauthenticated, "the refused token was spent")
}

func TestRefreshToken_ManagedStandingUnreadKeepsTheToken(t *testing.T) {
	svc, reader, res := managedSignedIn(t)
	reader.get = func(string, string, string) (*TenantMembership, error) { return nil, errors.New("db down") }
	_, _, _, err := svc.RefreshToken(managedScope(admitted()), res.RefreshToken, "", "203.0.113.9", "ua")
	require.ErrorIs(t, err, ErrAccountNotActive)
	reader.get = membershipIn(MembershipStatusActive)
	_, access, refreshed, err := svc.RefreshToken(managedScope(admitted()), res.RefreshToken, "", "203.0.113.9", "ua")
	require.NoError(t, err, "a failed read leaves the token for a retry")
	require.NotEmpty(t, access)
	require.NotEmpty(t, refreshed)
}

// A refresh judges a managed account's standing once, before it consumes
// the token: the token issue that follows does not read it again, so a read
// failing then cannot spend the token.
func TestRefreshToken_ManagedStandingIsReadOnce(t *testing.T) {
	svc, reader, res := managedSignedIn(t)
	before := reader.reads
	reads := 0
	reader.get = func(projectID, tenantID, userID string) (*TenantMembership, error) {
		reads++
		if reads > 1 {
			return nil, errors.New("db down")
		}
		return &TenantMembership{ProjectID: projectID, TenantID: tenantID, UserID: userID, Status: MembershipStatusActive}, nil
	}
	_, access, refreshed, err := svc.RefreshToken(managedScope(admitted()), res.RefreshToken, "", "203.0.113.9", "ua")
	require.NoError(t, err)
	require.NotEmpty(t, access)
	require.NotEmpty(t, refreshed)
	require.Equal(t, 1, reads, "one read per refresh")
	require.Equal(t, before+1, reader.reads)
}

// A non-human identity whose owner a tenant manages holds no session, whether
// or not the owner stands in its tenant: an owner's standing does not reach
// its non-human identity's sessions (ADR-0025 §9). Its delegated access still
// follows the owner's standing (delegatedOwnerStanding).
func TestNonHumanIdentitySession_ManagedOwnerStandingIsNotConsulted(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	f.svc.cfg.RevocationMode = config.RevocationModeSession
	reader := &managedMembershipsMock{get: membershipIn(MembershipStatusActive)}
	f.svc.WithManagedMemberships(reader, tenantIn(TenantStatusClaimed))
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	f.repo.mu.Lock()
	f.owner.ManagedByTenantID, f.owner.SetUpAtMs = mTestTenant, 1
	f.repo.mu.Unlock()

	for name, membership := range map[string]func(string, string, string) (*TenantMembership, error){
		"owner in standing": membershipIn(MembershipStatusActive),
		"owner suspended":   membershipIn(MembershipStatusSuspended),
	} {
		reader.get = membership
		_, _, err := f.svc.issueTokensWithSessionStart(context.Background(), nonHumanIdentity, "", "", sessionGateRefresh, 0, 0, 0, "", "", credentialEnrollment{})
		require.ErrorIs(t, err, ErrNonHumanIdentitySignIn, name)
		raw, sid := plantNonHumanIdentityRefreshToken(t, f, nonHumanIdentity, name)
		_, _, _, err = f.svc.RefreshToken(context.Background(), raw, "", "", "")
		require.ErrorIs(t, err, ErrNonHumanIdentitySignIn, name)
		require.True(t, sessionRevoked(t, f.repo, sid), name)
	}
}

func TestIsEligibleNonHumanIdentityOwner_IsTheOneRule(t *testing.T) {
	require.True(t, isEligibleNonHumanIdentityOwner(&User{ID: "p", Kind: UserKindHuman, Status: StatusActive}))
	require.False(t, isEligibleNonHumanIdentityOwner(&User{ID: "a", Kind: UserKindNonHuman, Status: StatusActive}))
	require.True(t, isEligibleNonHumanIdentityOwner(&User{ID: "m", Kind: UserKindHuman, Status: StatusActive, ManagedByTenantID: mTestTenant, SetUpAtMs: 1}),
		"an account a tenant manages may own non-human identities; nonHumanIdentityOwnerStanding holds it to its standing")
	require.False(t, isEligibleNonHumanIdentityOwner(nil))
	require.True(t, isNonHumanIdentityDelegationAdmissionRefusal(ErrPermissionDenied))
}

func TestNonHumanIdentityOwnerStanding_IsTheOneRule(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo()).WithManagedMemberships(&managedMembershipsMock{get: membershipIn(MembershipStatusActive)}, tenantIn(TenantStatusClaimed))
	ctx := managedScope(admitted())
	require.NoError(t, svc.nonHumanIdentityOwnerStanding(ctx, &User{ID: "p", Kind: UserKindHuman, Status: StatusActive}))
	require.ErrorIs(t, svc.nonHumanIdentityOwnerStanding(ctx, &User{ID: "a", Kind: UserKindNonHuman, Status: StatusActive}), errNonHumanIdentityOwnerNotActive)
	managed := &User{ID: "m", Kind: UserKindHuman, Status: StatusActive, ManagedByTenantID: mTestTenant, SetUpAtMs: 1}
	require.NoError(t, svc.nonHumanIdentityOwnerStanding(ctx, managed), "a managed owner in standing")
	notSetUp := *managed
	notSetUp.SetUpAtMs = 0
	require.ErrorIs(t, svc.nonHumanIdentityOwnerStanding(ctx, &notSetUp), ErrAccountNotActive)

	require.NoError(t, svc.delegatedOwnerStanding(ctx, managed))
	require.ErrorIs(t, svc.delegatedOwnerStanding(ctx, &notSetUp), ErrAccountNotActive)
	require.False(t, isNonHumanIdentityDelegationAdmissionRefusal(errManagedStandingUnread), "an unread standing does not end a grant")
	require.True(t, isNonHumanIdentityDelegationAdmissionRefusal(ErrAccountNotActive))
}

// standsErr is the error of a standingBehind call.
func standsErr(_ []*User, err error) error { return err }
