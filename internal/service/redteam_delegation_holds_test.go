package service_test

// Red-team checks of delegated access (ADR-0016, kept by ADR-0025) on the
// in-memory and the SQLite stores. Every test here states a rule the code is
// expected to hold and fails when it does not.

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/repo/sqlite"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

// redTeamStores are the stores each check runs on.
func redTeamStores(t *testing.T) map[string]func(t *testing.T) service.Repository {
	t.Helper()
	return map[string]func(t *testing.T) service.Repository{
		"memory": func(*testing.T) service.Repository { return memory.New() },
		"sqlite": func(t *testing.T) service.Repository {
			t.Helper()
			path := "file:" + t.TempDir() + "/redteam.db"
			repo, err := sqlite.New(context.Background(), sqlite.Config{Path: path, ProjectID: delegationProject})
			require.NoError(t, err)
			t.Cleanup(repo.Close)
			require.NoError(t, repo.EnsureDefaultProject(context.Background(), delegationProject, delegationProject))
			return repo
		},
	}
}

// newDelegationOn is newDelegation over root.
func newDelegationOn(t *testing.T, root service.Repository) *delegation {
	t.Helper()
	cfg := delegationConfig(t)
	passkeysSvc, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin})
	require.NoError(t, err)
	events := &delegationEvents{}
	auth := service.NewAuthServiceWithOAuth(root, cfg, jwttest.NewSigner(t, "test-kid"), passkeysSvc,
		audit.NewLogger(events, delegationProject, zap.NewNop()),
		[]byte("01234567890123456789012345678901"), []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		nil, nil, zap.NewNop(), nil)
	svc, err := service.NewNonHumanIdentityDelegationService(auth, root, delegationResources(t, cfg))
	require.NoError(t, err)
	d := &delegation{
		svc: svc, auth: auth, store: root.WithProject(delegationProject), events: events,
		ctx: service.WithProjectScope(context.Background(), &service.ProjectScope{ProjectID: delegationProject, Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen}}),
	}
	d.owner = d.seedHuman(t, "owner@example.test", service.RoleMember)
	d.admin = d.seedHuman(t, "admin@example.test", service.RoleAdmin)
	d.identity = d.seedIdentity(t, d.owner.ID)
	d.client, err = auth.CreateOAuthClient(d.ctx, d.admin.ID, service.SessionSignIn{}, &service.OAuthClientRegistration{
		Name: "Acme CLI", RedirectURIs: []string{delegationRedirect},
		GrantTypes: []string{service.OAuthGrantAuthorizationCode, service.OAuthGrantRefreshToken},
		Resources:  []service.OAuthResourceBounds{{Resource: delegationResource, Product: delegationProduct, Scopes: []string{delegationScope}}},
	})
	require.NoError(t, err)
	return d
}

// dead asserts the grant behind tokens is gone for good: its access token
// reads inactive and its refresh token no longer rotates.
func (d *delegation) dead(t *testing.T, tokens *service.NonHumanIdentityDelegationTokens, why string) {
	t.Helper()
	_, err := d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
	assert.Error(t, err, "the refresh token still rotates: %s", why)
	result, err := d.svc.Introspect(d.ctx, delegationResource, tokens.AccessToken)
	require.NoError(t, err)
	assert.False(t, result.Active, "the access token still reads active: %s", why)
}

// A grant ends with the authority it was given under and never comes back
// when that authority does (ADR-0016: "no transparent restoration").
func TestRedTeamDelegation_GrantNeverOutlivesNorRevives(t *testing.T) {
	for name, open := range redTeamStores(t) {
		t.Run(name, func(t *testing.T) {
			t.Run("kill switch then reactivation, unused in between", func(t *testing.T) {
				d := newDelegationOn(t, open(t))
				_, tokens, _ := d.redeemed(t)
				ids, err := d.store.(service.NonHumanIdentityRepository).SuspendNonHumanIdentities(d.ctx, "", service.NonHumanIdentityAuthorityProjectAdmin)
				require.NoError(t, err)
				require.Contains(t, ids, d.identity.ID)
				require.NoError(t, d.store.UpdateUser(d.ctx, d.identity.ID, map[string]any{"status": service.StatusActive}))
				d.dead(t, tokens, "the identity was suspended by the kill switch and reactivated")
			})
			t.Run("transfer away and back", func(t *testing.T) {
				d := newDelegationOn(t, open(t))
				_, tokens, _ := d.redeemed(t)
				now := time.Now().UnixMilli()
				moved, _, err := d.store.SetNonHumanIdentityOwnership(d.ctx, d.identity.ID, d.owner.ID, d.admin.ID, "", now)
				require.NoError(t, err)
				require.True(t, moved)
				moved, _, err = d.store.SetNonHumanIdentityOwnership(d.ctx, d.identity.ID, d.admin.ID, d.owner.ID, "", now+1)
				require.NoError(t, err)
				require.True(t, moved)
				d.dead(t, tokens, "the identity left its owner and came back")
			})
			t.Run("the human signs out", func(t *testing.T) {
				d := newDelegationOn(t, open(t))
				_, tokens, human := d.redeemed(t)
				require.NoError(t, d.store.RevokeSession(d.ctx, human.SignIn.SessionID, time.Now().UnixMilli()))
				d.dead(t, tokens, "the human's session was revoked")
			})
			t.Run("every session of the human is revoked", func(t *testing.T) {
				d := newDelegationOn(t, open(t))
				_, tokens, _ := d.redeemed(t)
				require.NoError(t, d.store.RevokeSessionsForUser(d.ctx, d.owner.ID, time.Now().UnixMilli()))
				d.dead(t, tokens, "all of the human's sessions were revoked")
			})
			t.Run("the human is deactivated and reactivated", func(t *testing.T) {
				d := newDelegationOn(t, open(t))
				_, tokens, _ := d.redeemed(t)
				require.NoError(t, d.store.UpdateUser(d.ctx, d.owner.ID, map[string]any{"status": service.StatusDeactivated}))
				require.NoError(t, d.store.UpdateUser(d.ctx, d.owner.ID, map[string]any{"status": service.StatusActive}))
				d.dead(t, tokens, "the human was deactivated and reactivated")
			})
			t.Run("the human's password changes", func(t *testing.T) {
				d := newDelegationOn(t, open(t))
				_, tokens, _ := d.redeemed(t)
				require.NoError(t, d.store.UpdateUser(d.ctx, d.owner.ID, map[string]any{"password_hash": "another-hash"}))
				d.dead(t, tokens, "the human's password changed")
			})
			t.Run("the human is deleted", func(t *testing.T) {
				d := newDelegationOn(t, open(t))
				_, tokens, _ := d.redeemed(t)
				require.NoError(t, d.store.DeleteUser(d.ctx, d.owner.ID))
				d.dead(t, tokens, "the human was deleted")
			})
			t.Run("the identity's role changes", func(t *testing.T) {
				d := newDelegationOn(t, open(t))
				_, tokens, _ := d.redeemed(t)
				require.NoError(t, d.store.UpdateUser(d.ctx, d.identity.ID, map[string]any{"role": service.RoleAdmin}))
				d.dead(t, tokens, "the identity's role changed")
			})
		})
	}
}

// A consent, its code and its refresh token serve only the human, identity,
// client and resource they were given for.
func TestRedTeamDelegation_ConsentIsBoundToItsParties(t *testing.T) {
	for name, open := range redTeamStores(t) {
		t.Run(name, func(t *testing.T) {
			d := newDelegationOn(t, open(t))
			other := d.seedHuman(t, "other@example.test", service.RoleMember)
			othersIdentity := d.seedIdentity(t, other.ID)

			// A project admin does not own the member's identity and may not
			// lend it, nor may a human lend an identity of another human.
			for who, human := range map[string]service.NonHumanIdentityDelegationHuman{
				"a project admin": d.human(t, d.admin.ID),
				"another member":  d.human(t, other.ID),
			} {
				request := d.start(t)
				_, err := d.svc.Decide(d.ctx, human, request.ID, request.Revision, true, d.identity.ID)
				assert.Error(t, err, "%s approved access as an identity it does not own", who)
			}

			// A human account is never the identity of a grant.
			request := d.start(t)
			_, err := d.svc.Decide(d.ctx, d.human(t, d.owner.ID), request.ID, request.Revision, true, d.admin.ID)
			assert.Error(t, err, "a human account was approved as the identity")
			_, err = d.svc.Decide(d.ctx, d.human(t, d.owner.ID), request.ID, request.Revision, true, d.owner.ID)
			assert.Error(t, err, "the human approved themselves as the identity")

			// One human's live session does not stand for another human.
			othersSession := d.human(t, other.ID)
			forged := service.NonHumanIdentityDelegationHuman{UserID: d.owner.ID, SignIn: othersSession.SignIn}
			_, err = d.svc.Decide(d.ctx, forged, request.ID, request.Revision, true, d.identity.ID)
			assert.Error(t, err, "another human's session approved for the owner")

			// The identity's own session does not stand for its owner.
			_, err = d.store.CreateSession(d.ctx, &service.SessionRecord{SID: "identity-session", UserID: d.identity.ID, CreatedAtMs: time.Now().UnixMilli(), SecondFactor: true})
			require.NoError(t, err)
			asIdentity := service.NonHumanIdentityDelegationHuman{UserID: d.identity.ID, SignIn: service.SessionSignIn{SessionID: "identity-session", AuthTimeSec: time.Now().Unix()}}
			_, err = d.svc.Decide(d.ctx, asIdentity, request.ID, request.Revision, true, d.identity.ID)
			assert.Error(t, err, "an identity approved access as itself")
			asOwnerOnIdentitySession := service.NonHumanIdentityDelegationHuman{UserID: d.owner.ID, SignIn: asIdentity.SignIn}
			_, err = d.svc.Decide(d.ctx, asOwnerOnIdentitySession, request.ID, request.Revision, true, d.identity.ID)
			assert.Error(t, err, "the identity's session approved for its owner")

			// The other human's grant, code and refresh token do not serve the
			// owner's identity, and the owner cannot list or revoke them.
			othersHuman := d.human(t, other.ID)
			othersRequest := d.start(t)
			redirect, err := d.svc.Decide(d.ctx, othersHuman, othersRequest.ID, othersRequest.Revision, true, othersIdentity.ID)
			require.NoError(t, err)
			code := queryParam(t, redirect, "code")
			tokens, err := d.svc.Redeem(d.ctx, d.client.ID, delegationRedirect, delegationResource, code, pkceVerifier)
			require.NoError(t, err)
			result, err := d.svc.Introspect(d.ctx, delegationResource, tokens.AccessToken)
			require.NoError(t, err)
			require.True(t, result.Active)
			assert.Equal(t, othersIdentity.ID, result.Subject)
			assert.Equal(t, other.ID, result.Actor.Sub)

			ownerHuman := d.human(t, d.owner.ID)
			assert.Error(t, d.svc.Revoke(d.ctx, ownerHuman, othersRequest.ID), "a human revoked another human's grant")
			listed, err := d.svc.List(d.ctx, ownerHuman, "", 0)
			require.NoError(t, err)
			for _, grant := range listed {
				assert.NotEqual(t, othersRequest.ID, grant.ID, "a human was listed another human's grant")
			}

			// A code is spent once; a second redemption gets nothing.
			_, err = d.svc.Redeem(d.ctx, d.client.ID, delegationRedirect, delegationResource, code, pkceVerifier)
			assert.Error(t, err, "a code was redeemed twice")

			// A refresh token widens neither scope nor resource, and a replay
			// of a rotated one ends the grant.
			_, err = d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, delegationScope+" files.write")
			assert.Error(t, err, "a refresh widened the scope")
			_, err = d.svc.Refresh(d.ctx, d.client.ID, "https://other.example.test/v1", tokens.RefreshToken, "")
			assert.Error(t, err, "a refresh changed the resource")
			rotated, err := d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
			require.NoError(t, err)
			_, err = d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
			require.Error(t, err, "a rotated refresh token was used again")
			d.dead(t, rotated, "a rotated refresh token was replayed")
		})
	}
}

func queryParam(t *testing.T, raw, name string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	value := parsed.Query().Get(name)
	require.NotEmpty(t, value, "%s in %s", name, raw)
	return value
}
