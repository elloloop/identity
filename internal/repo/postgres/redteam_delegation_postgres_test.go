package postgres

// Red-team check of delegated access (ADR-0016, kept by ADR-0025) on the
// migrated PostgreSQL schema, through the service: a grant ends with the
// authority it was given under and never comes back when that authority does.
// Needs GATEWAY_TEST_POSTGRES_DSN; fails when the rule does not hold.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

const (
	redTeamResource = "https://api.example.test/v1"
	redTeamRedirect = "http://127.0.0.1/callback"
	redTeamScope    = "files.read"
	redTeamSecret   = "resource-secret"
)

type redTeamDelegation struct {
	svc             *service.NonHumanIdentityDelegationService
	store           service.Repository
	ctx             context.Context
	owner, identity string
	other           string
	client          *service.OAuthClient
	opened          int
}

func newRedTeamDelegation(t *testing.T, dsn string) *redTeamDelegation {
	t.Helper()
	ctx := context.Background()
	project := fmt.Sprintf("redteam-delegation-%d", time.Now().UnixNano())
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 4, ConnTimeout: 5 * time.Second, ProjectID: project})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	seedProject(ctx, t, repo, project)

	digest := sha256.Sum256([]byte(redTeamSecret))
	// #nosec G101 -- test configuration field names contain password/passkey labels.
	cfg := &config.Config{
		DefaultTenantID: "test-tenant", AuthAllowLocal: true,
		JWTExpirySeconds: 900, RefreshExpirySeconds: 604800,
		LoginMaxFailedAttempts: 5, LoginLockoutSeconds: 900, LoginChallengeExpirySeconds: 300,
		PasskeyRPID: "localhost", PasskeyRPName: "Test", PasskeyOrigin: "http://localhost:9002", PasskeyChallengeExpirySeconds: 300,
		AppBaseURL: "http://localhost:9002", QRLoginExpirySeconds: 300, TOTPIssuer: "Test", PasswordResetExpirySeconds: 3600,
		NonHumanIdentitiesEnabled: true, JWTIssuer: "https://id.example.test", RevocationMode: config.RevocationModeSession,
		NonHumanIdentityDelegationEnabled:                 true,
		NonHumanIdentityDelegationAccessSeconds:           config.DefaultNonHumanIdentityDelegationAccessSeconds,
		NonHumanIdentityDelegationConsentSeconds:          config.DefaultNonHumanIdentityDelegationConsentSeconds,
		NonHumanIdentityDelegationRefreshIdleSeconds:      config.DefaultNonHumanIdentityDelegationRefreshIdleSeconds,
		NonHumanIdentityDelegationResourceCredentialsJSON: `[{"id":"api","project_id":"` + project + `","resource":"` + redTeamResource + `","secret_sha256":"` + hex.EncodeToString(digest[:]) + `"}]`,
	}
	require.NoError(t, cfg.ValidateNonHumanIdentityDelegation())
	passkeysSvc, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin})
	require.NoError(t, err)
	auth := service.NewAuthServiceWithOAuth(repo, cfg, jwttest.NewSigner(t, "test-kid"), passkeysSvc,
		audit.NewLogger(nil, project, zap.NewNop()),
		[]byte("01234567890123456789012345678901"), []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		nil, nil, zap.NewNop(), nil)
	credentials, err := cfg.NonHumanIdentityDelegationCredentials()
	require.NoError(t, err)
	resources, err := service.NewSingleProjectResourceServers(project, credentials)
	require.NoError(t, err)
	svc, err := service.NewNonHumanIdentityDelegationService(auth, repo, resources)
	require.NoError(t, err)

	d := &redTeamDelegation{
		svc: svc, store: repo.WithProject(project),
		ctx: service.WithProjectScope(ctx, &service.ProjectScope{ProjectID: project, Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen}}),
	}
	now := time.Now()
	human := func(address, role string) string {
		id, err := d.store.CreateUser(d.ctx, &service.User{Email: address, Name: address, Role: role, Status: service.StatusActive, Kind: service.UserKindHuman, EmailVerified: true, PasswordHash: "hash-1", CreatedAt: now, UpdatedAt: now})
		require.NoError(t, err)
		return id
	}
	d.owner = human("owner@example.test", service.RoleMember)
	d.other = human("other@example.test", service.RoleMember)
	d.identity, err = d.store.CreateUser(d.ctx, &service.User{Name: "Builder", Role: service.RoleMember, Status: service.StatusActive, Kind: service.UserKindNonHuman, OwnerUserID: d.owner, CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	d.client = &service.OAuthClient{ID: "redteam-client", Kind: service.OAuthClientNativePublic, Revision: 1, ConsentRevision: 1, CreatedAt: 1, UpdatedAt: 1, Registration: service.OAuthClientRegistration{
		Name: "Acme CLI", RedirectURIs: []string{redTeamRedirect},
		GrantTypes: []string{service.OAuthGrantAuthorizationCode, service.OAuthGrantRefreshToken},
		Resources:  []service.OAuthResourceBounds{{Resource: redTeamResource, Product: "acme-files", Scopes: []string{redTeamScope}}},
	}}
	require.NoError(t, d.store.CreateOAuthClient(d.ctx, d.client))
	return d
}

// redeemed is the tokens of a grant the owner approved in a fresh session,
// and that session's id.
func (d *redTeamDelegation) redeemed(t *testing.T) (*service.NonHumanIdentityDelegationTokens, string) {
	t.Helper()
	d.opened++
	sid := fmt.Sprintf("session-%d-%s", d.opened, d.owner)
	_, err := d.store.CreateSession(d.ctx, &service.SessionRecord{SID: sid, UserID: d.owner, CreatedAtMs: time.Now().UnixMilli(), SecondFactor: true})
	require.NoError(t, err)
	human := service.NonHumanIdentityDelegationHuman{UserID: d.owner, SignIn: service.SessionSignIn{SessionID: sid, AuthTimeSec: time.Now().Unix()}}
	verifier := strings.Repeat("v", 43)
	digest := sha256.Sum256([]byte(verifier))
	request, err := d.svc.Start(d.ctx, service.NonHumanIdentityDelegationStart{ClientID: d.client.ID, RedirectURI: redTeamRedirect, Resource: redTeamResource, Scopes: []string{redTeamScope}, Challenge: base64.RawURLEncoding.EncodeToString(digest[:]), State: "state-1"})
	require.NoError(t, err)
	redirect, err := d.svc.Decide(d.ctx, human, request.ID, request.Revision, true, d.identity)
	require.NoError(t, err)
	target, err := url.Parse(redirect)
	require.NoError(t, err)
	tokens, err := d.svc.Redeem(d.ctx, d.client.ID, redTeamRedirect, redTeamResource, target.Query().Get("code"), verifier)
	require.NoError(t, err)
	live, err := d.svc.Introspect(d.ctx, redTeamResource, tokens.AccessToken)
	require.NoError(t, err)
	require.True(t, live.Active, "the control: a fresh grant is live")
	return tokens, sid
}

func (d *redTeamDelegation) dead(t *testing.T, tokens *service.NonHumanIdentityDelegationTokens, why string) {
	t.Helper()
	_, err := d.svc.Refresh(d.ctx, d.client.ID, redTeamResource, tokens.RefreshToken, "")
	assert.Error(t, err, "the refresh token still rotates: %s", why)
	result, err := d.svc.Introspect(d.ctx, redTeamResource, tokens.AccessToken)
	require.NoError(t, err)
	assert.False(t, result.Active, "the access token still reads active: %s", why)
}

func TestRedTeamDelegation_PostgresGrantNeverOutlivesNorRevives(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	require.NoError(t, Migrate(dsn))

	t.Run("kill switch then reactivation, unused in between", func(t *testing.T) {
		d := newRedTeamDelegation(t, dsn)
		tokens, _ := d.redeemed(t)
		ids, err := d.store.(service.NonHumanIdentityRepository).SuspendNonHumanIdentities(d.ctx, "", service.NonHumanIdentityAuthorityProjectAdmin)
		require.NoError(t, err)
		require.Contains(t, ids, d.identity)
		require.NoError(t, d.store.UpdateUser(d.ctx, d.identity, map[string]any{"status": service.StatusActive}))
		d.dead(t, tokens, "the identity was suspended by the kill switch and reactivated")
	})
	t.Run("owner-scoped kill switch then reactivation", func(t *testing.T) {
		d := newRedTeamDelegation(t, dsn)
		tokens, _ := d.redeemed(t)
		ids, err := d.store.(service.NonHumanIdentityRepository).SuspendNonHumanIdentities(d.ctx, d.owner, service.NonHumanIdentityAuthorityProjectAdmin)
		require.NoError(t, err)
		require.Contains(t, ids, d.identity)
		require.NoError(t, d.store.UpdateUser(d.ctx, d.identity, map[string]any{"status": service.StatusActive}))
		d.dead(t, tokens, "the identity was suspended by its owner's kill switch and reactivated")
	})
	t.Run("transfer away and back", func(t *testing.T) {
		d := newRedTeamDelegation(t, dsn)
		tokens, _ := d.redeemed(t)
		now := time.Now().UnixMilli()
		moved, _, err := d.store.SetNonHumanIdentityOwnership(d.ctx, d.identity, d.owner, d.other, "", now)
		require.NoError(t, err)
		require.True(t, moved)
		moved, _, err = d.store.SetNonHumanIdentityOwnership(d.ctx, d.identity, d.other, d.owner, "", now+1)
		require.NoError(t, err)
		require.True(t, moved)
		d.dead(t, tokens, "the identity left its owner and came back")
	})
	t.Run("accepted transfer offer", func(t *testing.T) {
		d := newRedTeamDelegation(t, dsn)
		tokens, _ := d.redeemed(t)
		now := time.Now().UnixMilli()
		offered, _, err := d.store.SetNonHumanIdentityOwnership(d.ctx, d.identity, d.owner, d.owner, d.other, now)
		require.NoError(t, err)
		require.True(t, offered)
		live, err := d.svc.Introspect(d.ctx, redTeamResource, tokens.AccessToken)
		require.NoError(t, err)
		require.True(t, live.Active, "an offer alone does not end the owner's grant")
		settled, _, err := d.store.SettleNonHumanIdentityTransfer(d.ctx, d.identity, d.other, true, now+1)
		require.NoError(t, err)
		require.True(t, settled)
		d.dead(t, tokens, "the identity was handed to another human")
	})
	t.Run("the human signs out", func(t *testing.T) {
		d := newRedTeamDelegation(t, dsn)
		tokens, sid := d.redeemed(t)
		require.NoError(t, d.store.RevokeSession(d.ctx, sid, time.Now().UnixMilli()))
		d.dead(t, tokens, "the human's session was revoked")
	})
	t.Run("every session of the human is revoked", func(t *testing.T) {
		d := newRedTeamDelegation(t, dsn)
		tokens, _ := d.redeemed(t)
		require.NoError(t, d.store.RevokeSessionsForUser(d.ctx, d.owner, time.Now().UnixMilli()))
		d.dead(t, tokens, "all of the human's sessions were revoked")
	})
	t.Run("the human is deactivated and reactivated", func(t *testing.T) {
		d := newRedTeamDelegation(t, dsn)
		tokens, _ := d.redeemed(t)
		require.NoError(t, d.store.UpdateUser(d.ctx, d.owner, map[string]any{"status": service.StatusDeactivated}))
		require.NoError(t, d.store.UpdateUser(d.ctx, d.owner, map[string]any{"status": service.StatusActive}))
		d.dead(t, tokens, "the human was deactivated and reactivated")
	})
	t.Run("the human is deleted", func(t *testing.T) {
		d := newRedTeamDelegation(t, dsn)
		tokens, _ := d.redeemed(t)
		require.NoError(t, d.store.DeleteUser(d.ctx, d.owner))
		d.dead(t, tokens, "the human was deleted")
	})
	t.Run("the identity's role changes", func(t *testing.T) {
		d := newRedTeamDelegation(t, dsn)
		tokens, _ := d.redeemed(t)
		require.NoError(t, d.store.UpdateUser(d.ctx, d.identity, map[string]any{"role": service.RoleAdmin}))
		d.dead(t, tokens, "the identity's role changed")
	})
	t.Run("a replayed refresh token ends the family", func(t *testing.T) {
		d := newRedTeamDelegation(t, dsn)
		tokens, _ := d.redeemed(t)
		rotated, err := d.svc.Refresh(d.ctx, d.client.ID, redTeamResource, tokens.RefreshToken, "")
		require.NoError(t, err)
		_, err = d.svc.Refresh(d.ctx, d.client.ID, redTeamResource, tokens.RefreshToken, "")
		require.Error(t, err)
		d.dead(t, rotated, "a rotated refresh token was replayed")
	})
}
