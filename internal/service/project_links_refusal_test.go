package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noLinksScope is an open project that did not choose the host's link
// defaults and has no address of its own: nothing to build a link on. It
// takes the host's mail relay and return URLs, so only the address is missing.
func noLinksScope(projectID string) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: projectID, Access: ProjectAccessConfig{Mode: AccessModeOpen}, EmailDelivery: testHostMail,
		ReturnURLs: ProjectReturnURLs{Source: IntegrationSourceHostDefault},
	})
}

// A send that needs a link and has none is refused before anything it would
// have mailed a link to is stored: no account, token or invitation is left
// behind for a link nobody received.

func TestInviteUser_NoLinkBaseStoresNothing(t *testing.T) {
	db := newFakeDB()
	db.addUser("admin-1", "admin@test.com", "Admin", "admin", "active")
	svc := newTestAdminService(db)
	before := len(db.nodes)

	_, err := svc.InviteUser(noLinksScope("test-tenant"), "admin-1", SessionSignIn{}, "new@test.com", "New", "member", "", 1024, false)

	require.ErrorIs(t, err, ErrLinkBaseUnavailable)
	assert.Len(t, db.nodes, before, "no account is created for an invitation that cannot be sent")
}

func TestRequestEmailChange_NoLinkBaseStoresNoToken(t *testing.T) {
	svc, repo, rec := newAuthSvcWithMailer(t)
	user := seedUserWithPassword(t, repo, "old@test.com", "Str0ng!Pass1")

	err := svc.RequestEmailChange(noLinksScope("acme"), user.ID, SessionSignIn{}, "new@test.com", "Str0ng!Pass1")

	require.ErrorIs(t, err, ErrLinkBaseUnavailable)
	assert.Empty(t, repo.emailChanges, "no change token is stored")
	assert.Empty(t, rec.Sent(), "neither the confirmation nor the notice is mailed")
}

func TestCreateTenantInvitation_NoLinkBaseStoresNothing(t *testing.T) {
	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)

	_, err := f.svc.CreateTenantInvitation(noLinksScope(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")

	require.ErrorIs(t, err, ErrLinkBaseUnavailable)
	assert.Empty(t, f.invitations.byID, "no invitation is stored")
	assert.Zero(t, f.mailer.count())
}

// Without a delivering mailer the token goes to the caller, so there is no
// email that needs an address and the invitation is made as before.
func TestCreateTenantInvitation_NoLinkBaseNeededWhereTheMailerDoesNotDeliver(t *testing.T) {
	f := newMembershipFixtureNoMail()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)

	out, err := f.svc.CreateTenantInvitation(noLinksScope(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")

	require.NoError(t, err)
	assert.NotEmpty(t, out.RawToken)
	assert.Equal(t, EmailNotConfigured, out.EmailStatus)
	assert.Len(t, f.invitations.byID, 1)
}

func TestCreateManagedSetupInvitation_NoLinkBaseStoresNothing(t *testing.T) {
	created := false
	f, _ := managedMembershipFixture(&managedSetupsMock{create: func(s ManagedSetup) (*ManagedSetupIssued, error) {
		created = true
		return issuedFor(s, true, ""), nil
	}})
	access := admitted()
	access.Mode = AccessModeOpen
	ctx := WithProjectScope(context.Background(), &ProjectScope{ProjectID: mTestProject, Access: access, EmailDelivery: testHostMail})

	_, err := f.svc.CreateManagedSetupInvitation(ctx, mAdminID, SessionSignIn{}, annRequest(), "203.0.113.1", "ua")

	require.ErrorIs(t, err, ErrLinkBaseUnavailable)
	assert.False(t, created, "the account and its set-up link are not stored")
	assert.Zero(t, f.mailer.count())
}

func TestRequestMagicLink_NoLinkBaseStoresNoTokenAndSpendsNoCooldown(t *testing.T) {
	svc, repo, rec := passwordlessSvc(t)
	svc.emailThrottle = newKeyCooldown(0)

	// Answers as it does for any address: the refusal is only logged.
	require.NoError(t, svc.RequestMagicLink(noLinksScope("acme"), "ml@test.com", "https://app.test/cb"))
	assert.Empty(t, repo.magicLinkTokens, "no token is stored for a link that is not sent")
	assert.Empty(t, rec.Sent())

	// The cooldown was not spent, so the address can still be sent to.
	require.NoError(t, svc.RequestMagicLink(WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: "acme", Access: ProjectAccessConfig{Mode: AccessModeOpen}, EmailDelivery: testHostMail,
		ReturnURLs: ProjectReturnURLs{Source: IntegrationSourceHostDefault},
		Links:      ProjectLinksConfig{AppBaseURL: "https://app.acme.example"},
	}), "ml@test.com", "https://app.test/cb"))
	require.Len(t, rec.Sent(), 1)
	assert.Contains(t, rec.Sent()[0].Text, "https://app.acme.example/auth/magic-link?token=")
}

// The developer project is the host's own and takes the host's address unless
// it chose its own source; one that chose none has nothing to link to.
func TestConsoleLink_NoLinkBaseIsRefused(t *testing.T) {
	f := newConsoleFixture(t, false)
	ctx := WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: testConsoleProject, Links: ProjectLinksConfig{Source: IntegrationSourceNone},
	})

	link, ok, err := f.svc.ConsoleEmailLink(ctx, emailLinkPageResetPassword, consoleLinksTestToken)

	require.ErrorIs(t, err, ErrLinkBaseUnavailable)
	assert.False(t, ok)
	assert.Empty(t, link)
}

// A reset signs the account out everywhere and strips its credentials, so one
// whose new set-up link cannot be sent is refused before the store is asked.
func TestResetManagedAccount_NoLinkBaseResetsNothing(t *testing.T) {
	f := newManagedFixture(t)
	f.managed.reset = func(ManagedReset) (*ManagedResetDone, error) {
		t.Fatal("the account was reset though its link could not be built")
		return nil, nil
	}
	ctx := WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: ssProject, Access: ProjectAccessConfig{Mode: AccessModeOpen, AdmitManagedAccounts: true}, EmailDelivery: testHostMail,
	})

	_, err := f.svc.ResetManagedAccount(ctx, ssOwnerID, freshSignIn(), ownTenant, managedMemberID, managedDelivery, "203.0.113.7", "ua")

	require.ErrorIs(t, err, ErrLinkBaseUnavailable)
	assert.Empty(t, f.sessions.sids, "no session was ended")
	assert.Zero(t, f.mailer.count())
}
