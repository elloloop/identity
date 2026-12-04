package conformance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
	"github.com/stretchr/testify/require"
)

func nonHumanIdentityDelegationHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func seedNonHumanIdentityDelegation(t *testing.T, base service.Repository) (service.NonHumanIdentityDelegationRepository, *service.NonHumanIdentityAuthorization, service.NonHumanIdentityDelegationMutation) {
	t.Helper()
	ctx := context.Background()
	repo, ok := base.(service.NonHumanIdentityDelegationRepository)
	require.True(t, ok)
	owner, err := base.CreateUser(ctx, &service.User{Email: "owner@example.test", Kind: service.UserKindHuman, Status: service.StatusActive})
	require.NoError(t, err)
	nonHumanIdentity, err := base.CreateUser(ctx, &service.User{Kind: service.UserKindNonHuman, Status: service.StatusActive, OwnerUserID: owner})
	require.NoError(t, err)
	_, err = base.CreateSession(ctx, &service.SessionRecord{SID: "human-sid", UserID: owner, CreatedAtMs: 100})
	require.NoError(t, err)
	client := oauthClientRecord("delegated-client")
	require.NoError(t, base.CreateOAuthClient(ctx, client))
	now := time.Now().UnixMilli()
	request := &service.NonHumanIdentityAuthorization{ID: "authorization", ClientID: client.ID, ClientRevision: client.Revision, RedirectURI: client.Registration.RedirectURIs[0], Resource: client.Registration.Resources[0].Resource, Scopes: []string{"read"}, Challenge: strings.Repeat("a", 43), CreatedAtMs: now, ExpiresAtMs: now + 60000, Decision: service.NonHumanIdentityAuthorizationPending, Revision: 1}
	require.NoError(t, repo.CreateNonHumanIdentityAuthorization(ctx, request))
	a, err := repo.NonHumanIdentityDelegationAuthority(ctx, owner, nonHumanIdentity, "human-sid", client.ID)
	require.NoError(t, err)
	approval := service.NonHumanIdentityDelegationMutation{Operation: service.NonHumanIdentityDelegationApprove, AtMs: now, ExpectedRevision: 1, OwnerID: owner, NonHumanIdentityID: nonHumanIdentity, HumanSID: "human-sid", GrantExpiresAtMs: now + 120000, CodeHash: nonHumanIdentityDelegationHash("code"), CodeExpiresAtMs: now + 30000, AuthorityFingerprint: a.Fingerprint()}
	return repo, request, approval
}

// RunNonHumanIdentityDelegationConformance verifies the optional delegated
// OAuth capability. Each supported driver runs this in addition to the core
// Repository contract.
func RunNonHumanIdentityDelegationConformance(t *testing.T, driver Driver) {
	t.Helper()
	t.Run(driver.Name+"/NonHumanIdentityDelegation", func(t *testing.T) {
		t.Run("ConsentAndCodeSingleWinner", func(t *testing.T) {
			base := driver.NewRepo(t)
			repo, r, approve := seedNonHumanIdentityDelegation(t, base)
			ctx := context.Background()
			var winners atomic.Int32
			var group sync.WaitGroup
			errs := make(chan error, 8)
			for range 8 {
				group.Go(func() {
					_, err := repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, approve)
					if err == nil {
						winners.Add(1)
					} else {
						errs <- err
					}
				})
			}
			group.Wait()
			close(errs)
			require.EqualValues(t, 1, winners.Load())
			for err := range errs {
				require.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationRevision)
			}
			saved, err := repo.FindNonHumanIdentityAuthorizationByCode(ctx, approve.CodeHash)
			require.NoError(t, err)
			require.Equal(t, r.ID, saved.ID)
			saved.Scopes[0] = "bad"
			saved, err = repo.GetNonHumanIdentityAuthorization(ctx, r.ID)
			require.NoError(t, err)
			require.Equal(t, []string{"read"}, saved.Scopes)
			redeem := service.NonHumanIdentityDelegationMutation{Operation: service.NonHumanIdentityDelegationRedeem, AtMs: approve.AtMs + 1, AuthorityFingerprint: approve.AuthorityFingerprint, CodeHash: nonHumanIdentityDelegationHash("wrong"), SessionID: "delegated-sid", NextRefreshHash: nonHumanIdentityDelegationHash("refresh"), RefreshExpiresAtMs: approve.GrantExpiresAtMs}
			_, err = repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, redeem)
			require.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant)
			redeem.CodeHash = approve.CodeHash
			winners.Store(0)
			for range 8 {
				group.Go(func() {
					_, err := repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, redeem)
					if err == nil {
						winners.Add(1)
					}
				})
			}
			group.Wait()
			require.EqualValues(t, 1, winners.Load())
			refresh, err := repo.FindNonHumanIdentityAuthorizationByRefresh(ctx, redeem.NextRefreshHash)
			require.NoError(t, err)
			require.Equal(t, "delegated-sid", refresh.SessionID)
			rotate := service.NonHumanIdentityDelegationMutation{Operation: service.NonHumanIdentityDelegationRotate, AtMs: approve.AtMs + 2, AuthorityFingerprint: approve.AuthorityFingerprint, RefreshHash: redeem.NextRefreshHash, NextRefreshHash: nonHumanIdentityDelegationHash("next"), RefreshExpiresAtMs: approve.GrantExpiresAtMs}
			_, err = repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, rotate)
			require.NoError(t, err)
			replay, err := repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, rotate)
			require.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant)
			require.NotZero(t, replay.RevokedAtMs)
			_, err = repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, service.NonHumanIdentityDelegationMutation{Operation: service.NonHumanIdentityDelegationValidate, AtMs: approve.AtMs + 3, AuthorityFingerprint: approve.AuthorityFingerprint})
			require.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant)
		})
		t.Run("TransferBackNeverRevives", func(t *testing.T) {
			base := driver.NewRepo(t)
			repo, r, m := seedNonHumanIdentityDelegation(t, base)
			ctx := context.Background()
			_, err := repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, m)
			require.NoError(t, err)
			other, err := base.CreateUser(ctx, &service.User{Email: "other@example.test", Kind: service.UserKindHuman, Status: service.StatusActive})
			require.NoError(t, err)
			changed, _, err := base.SetNonHumanIdentityOwnership(ctx, m.NonHumanIdentityID, m.OwnerID, other, "", m.AtMs+1)
			require.NoError(t, err)
			require.True(t, changed)
			changed, _, err = base.SetNonHumanIdentityOwnership(ctx, m.NonHumanIdentityID, other, m.OwnerID, "", m.AtMs+2)
			require.NoError(t, err)
			require.True(t, changed)
			grant, err := repo.GetNonHumanIdentityAuthorization(ctx, r.ID)
			require.NoError(t, err)
			require.NotZero(t, grant.RevokedAtMs)
		})
		t.Run("RetentionAndRefreshCascade", func(t *testing.T) {
			base := driver.NewRepo(t)
			repo, r, m := seedNonHumanIdentityDelegation(t, base)
			ctx := context.Background()
			_, err := repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, m)
			require.NoError(t, err)
			_, err = repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, service.NonHumanIdentityDelegationMutation{Operation: service.NonHumanIdentityDelegationRedeem, AtMs: m.AtMs + 1, AuthorityFingerprint: m.AuthorityFingerprint, CodeHash: m.CodeHash, SessionID: "delegated-sid", NextRefreshHash: nonHumanIdentityDelegationHash("refresh"), RefreshExpiresAtMs: m.GrantExpiresAtMs})
			require.NoError(t, err)
			require.ErrorIs(t, repo.DeleteExpiredNonHumanIdentityAuthorizations(ctx, m.GrantExpiresAtMs+1, 0), service.ErrInvalidArgument)
			require.NoError(t, repo.DeleteExpiredNonHumanIdentityAuthorizations(ctx, m.GrantExpiresAtMs, 1))
			got, err := repo.GetNonHumanIdentityAuthorization(ctx, r.ID)
			require.NoError(t, err)
			require.NotNil(t, got)
			require.NoError(t, repo.DeleteExpiredNonHumanIdentityAuthorizations(ctx, m.GrantExpiresAtMs+1, 1))
			got, err = repo.FindNonHumanIdentityAuthorizationByCode(ctx, m.CodeHash)
			require.NoError(t, err)
			require.Nil(t, got)
			got, err = repo.FindNonHumanIdentityAuthorizationByRefresh(ctx, nonHumanIdentityDelegationHash("refresh"))
			require.NoError(t, err)
			require.Nil(t, got)
		})
		t.Run("DelegatedUseIsActivity", func(t *testing.T) {
			base := driver.NewRepo(t)
			repo, r, approve := seedNonHumanIdentityDelegation(t, base)
			ctx := context.Background()
			const interval = 10_000
			lastActive := func() int64 {
				t.Helper()
				states, err := base.GetNonHumanIdentityStates(ctx, []string{approve.NonHumanIdentityID})
				require.NoError(t, err)
				return states[approve.NonHumanIdentityID].LastActiveAtMs
			}
			_, err := repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, approve)
			require.NoError(t, err)
			require.Zero(t, lastActive(), "approval is the owner's act, not the identity's")

			redeem := service.NonHumanIdentityDelegationMutation{Operation: service.NonHumanIdentityDelegationRedeem, AtMs: approve.AtMs + 1, AuthorityFingerprint: approve.AuthorityFingerprint, CodeHash: nonHumanIdentityDelegationHash("wrong"), SessionID: "delegated-sid", NextRefreshHash: nonHumanIdentityDelegationHash("refresh-1"), RefreshExpiresAtMs: approve.GrantExpiresAtMs, ActivityIntervalMs: interval}
			_, err = repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, redeem)
			require.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant)
			require.Zero(t, lastActive(), "a refused redeem is not activity")

			redeem.CodeHash = approve.CodeHash
			_, err = repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, redeem)
			require.NoError(t, err)
			require.Equal(t, redeem.AtMs, lastActive(), "the issue of a delegated token is the identity in use, and creates its state when it had none")

			rotate := func(at int64, presented, next string) service.NonHumanIdentityDelegationMutation {
				return service.NonHumanIdentityDelegationMutation{Operation: service.NonHumanIdentityDelegationRotate, AtMs: at, AuthorityFingerprint: approve.AuthorityFingerprint, RefreshHash: nonHumanIdentityDelegationHash(presented), NextRefreshHash: nonHumanIdentityDelegationHash(next), RefreshExpiresAtMs: approve.GrantExpiresAtMs, ActivityIntervalMs: interval}
			}
			_, err = repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, rotate(redeem.AtMs+interval-1, "refresh-1", "refresh-2"))
			require.NoError(t, err)
			require.Equal(t, redeem.AtMs, lastActive(), "a refresh within the interval of the last activity does not write")

			at := redeem.AtMs + interval
			_, err = repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, rotate(at, "refresh-2", "refresh-3"))
			require.NoError(t, err)
			require.Equal(t, at, lastActive(), "a refresh a full interval after the last activity records it")

			replayed := rotate(at+interval, "refresh-2", "refresh-4")
			_, err = repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, replayed)
			require.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant)
			require.Equal(t, at, lastActive(), "a replayed refresh token revokes the grant and is not activity")
		})
		t.Run("ProjectIsolation", func(t *testing.T) {
			if driver.BindProject == nil {
				t.Skip("driver has no project binding")
			}
			base := driver.NewRepo(t)
			one := driver.BindProject(t, base, "delegation-one")
			two := driver.BindProject(t, base, "delegation-two")
			repo, r, m := seedNonHumanIdentityDelegation(t, one)
			other, ok := two.(service.NonHumanIdentityDelegationRepository)
			require.True(t, ok)
			ctx := context.Background()
			got, err := other.GetNonHumanIdentityAuthorization(ctx, r.ID)
			require.NoError(t, err)
			require.Nil(t, got)
			_, err = other.MutateNonHumanIdentityAuthorization(ctx, r.ID, m)
			require.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant)
			require.NoError(t, other.DeleteExpiredNonHumanIdentityAuthorizations(ctx, m.GrantExpiresAtMs+1, 10))
			got, err = repo.GetNonHumanIdentityAuthorization(ctx, r.ID)
			require.NoError(t, err)
			require.NotNil(t, got)
		})

		t.Run("AddingScopesKeepsGrants", func(t *testing.T) {
			base := driver.NewRepo(t)
			repo, r, m := seedNonHumanIdentityDelegation(t, base)
			ctx := context.Background()
			_, err := repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, m)
			require.NoError(t, err)
			client, err := base.GetOAuthClient(ctx, r.ClientID)
			require.NoError(t, err)
			wider := client.Registration
			wider.Resources = []service.OAuthResourceBounds{{Resource: wider.Resources[0].Resource, Scopes: []string{"read", "write"}}}
			updated, err := base.UpdateOAuthClient(ctx, r.ClientID, 1, &wider, m.AtMs+1)
			require.NoError(t, err)
			require.EqualValues(t, 2, updated.Revision)
			require.EqualValues(t, 1, updated.ConsentRevision, "adding a scope keeps the consent revision")
			stored, err := base.GetOAuthClient(ctx, r.ClientID)
			require.NoError(t, err)
			require.Equal(t, updated, stored)

			grant, err := repo.GetNonHumanIdentityAuthorization(ctx, r.ID)
			require.NoError(t, err)
			require.Zero(t, grant.RevokedAtMs, "adding a scope does not revoke the grant")
			require.Equal(t, []string{"read"}, grant.Scopes, "the grant keeps the scopes it was approved for")
			authority, err := repo.NonHumanIdentityDelegationAuthority(ctx, m.OwnerID, m.NonHumanIdentityID, m.HumanSID, r.ClientID)
			require.NoError(t, err)
			require.True(t, authority.Valid(grant))
			redeem := service.NonHumanIdentityDelegationMutation{Operation: service.NonHumanIdentityDelegationRedeem, AtMs: m.AtMs + 2, AuthorityFingerprint: authority.Fingerprint(), CodeHash: m.CodeHash, SessionID: "delegated-sid", NextRefreshHash: nonHumanIdentityDelegationHash("refresh"), RefreshExpiresAtMs: m.GrantExpiresAtMs}
			redeemed, err := repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, redeem)
			require.NoError(t, err)
			require.Equal(t, []string{"read"}, redeemed.Scopes)

			again := updated.Registration
			again.Resources = []service.OAuthResourceBounds{{Resource: wider.Resources[0].Resource, Scopes: []string{"read", "write", "export"}}}
			updated, err = base.UpdateOAuthClient(ctx, r.ClientID, 2, &again, m.AtMs+3)
			require.NoError(t, err)
			require.EqualValues(t, 3, updated.Revision)
			require.EqualValues(t, 1, updated.ConsentRevision)
			grant, err = repo.GetNonHumanIdentityAuthorization(ctx, r.ID)
			require.NoError(t, err)
			require.Zero(t, grant.RevokedAtMs)

			narrower := updated.Registration
			narrower.Resources = []service.OAuthResourceBounds{{Resource: wider.Resources[0].Resource, Scopes: []string{"read", "write"}}}
			updated, err = base.UpdateOAuthClient(ctx, r.ClientID, 3, &narrower, m.AtMs+4)
			require.NoError(t, err)
			require.EqualValues(t, 4, updated.Revision)
			require.EqualValues(t, 2, updated.ConsentRevision, "removing a scope advances the consent revision")
			grant, err = repo.GetNonHumanIdentityAuthorization(ctx, r.ID)
			require.NoError(t, err)
			require.NotZero(t, grant.RevokedAtMs, "removing a scope revokes, even one the grant never had")
		})
		// An update that is not purely additive revokes, even when it also
		// adds a scope; so does any change outside the scopes.
		for name, mutate := range map[string]func(*service.OAuthClientRegistration){
			"add-and-remove-scope": func(r *service.OAuthClientRegistration) {
				r.Resources = []service.OAuthResourceBounds{{Resource: r.Resources[0].Resource, Scopes: []string{"write"}}}
			},
			"add-scope-and-redirect": func(r *service.OAuthClientRegistration) {
				r.Resources = []service.OAuthResourceBounds{{Resource: r.Resources[0].Resource, Scopes: []string{"read", "write"}}}
				r.RedirectURIs = []string{r.RedirectURIs[0], "https://app.example.test/callback"}
			},
			"add-scope-and-resource": func(r *service.OAuthClientRegistration) {
				r.Resources = []service.OAuthResourceBounds{{Resource: r.Resources[0].Resource, Scopes: []string{"read", "write"}}, {Resource: "urn:example:files", Scopes: []string{"read"}}}
			},
			"change-redirect": func(r *service.OAuthClientRegistration) { r.RedirectURIs = []string{"http://127.0.0.1/other"} },
			"change-product": func(r *service.OAuthClientRegistration) {
				r.Resources = []service.OAuthResourceBounds{{Resource: r.Resources[0].Resource, Product: "records", Scopes: []string{"read"}}}
			},
			"drop-refresh": func(r *service.OAuthClientRegistration) { r.GrantTypes = []string{service.OAuthGrantAuthorizationCode} },
			"rename":       func(r *service.OAuthClientRegistration) { r.Name = "Acme desktop 2" },
		} {
			t.Run("client-"+name, func(t *testing.T) {
				base := driver.NewRepo(t)
				repo, r, m := seedNonHumanIdentityDelegation(t, base)
				ctx := context.Background()
				_, err := repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, m)
				require.NoError(t, err)
				client, err := base.GetOAuthClient(ctx, r.ClientID)
				require.NoError(t, err)
				changed := client.Clone().Registration
				mutate(&changed)
				updated, err := base.UpdateOAuthClient(ctx, r.ClientID, 1, &changed, m.AtMs+1)
				require.NoError(t, err)
				require.EqualValues(t, 2, updated.ConsentRevision)
				got, err := repo.GetNonHumanIdentityAuthorization(ctx, r.ID)
				require.NoError(t, err)
				require.NotZero(t, got.RevokedAtMs)
			})
		}

		for _, operation := range []string{"owner-status", "non-human-identity-status", "owner-email", "owner-dob", "owner-epoch-dob", "owner-idv", "owner-market", "owner-delete", "sid-revoke", "sid-global", "client-revision", "owner-password", "owner-password-required", "refresh-delete", "refresh-global", "guardian-delete"} {
			t.Run(operation, func(t *testing.T) {
				base := driver.NewRepo(t)
				repo, r, m := seedNonHumanIdentityDelegation(t, base)
				ctx := context.Background()
				var refreshID string
				if operation == "refresh-delete" || operation == "refresh-global" {
					var err error
					refreshID, err = base.CreateRefreshToken(ctx, &service.RefreshTokenRecord{TokenHash: nonHumanIdentityDelegationHash("human-refresh"), UserID: m.OwnerID, SID: m.HumanSID, ExpiresAt: m.GrantExpiresAtMs})
					require.NoError(t, err)
				}
				if operation == "guardian-delete" {
					guardian, err := base.CreateUser(ctx, &service.User{Email: "guardian@example.test", Kind: service.UserKindHuman, Status: service.StatusActive})
					require.NoError(t, err)
					require.NoError(t, base.UpsertGuardianEdge(ctx, &service.GuardianEdge{GuardianUserID: guardian, ChildUserID: m.OwnerID}))
					authority, err := repo.NonHumanIdentityDelegationAuthority(ctx, m.OwnerID, m.NonHumanIdentityID, m.HumanSID, r.ClientID)
					require.NoError(t, err)
					m.AuthorityFingerprint = authority.Fingerprint()
				}
				_, err := repo.MutateNonHumanIdentityAuthorization(ctx, r.ID, m)
				require.NoError(t, err)
				switch operation {
				case "owner-password":
					require.NoError(t, base.UpdateUser(ctx, m.OwnerID, map[string]any{"password_hash": "changed-test-hash"}))
				case "owner-password-required":
					require.NoError(t, base.UpdateUser(ctx, m.OwnerID, map[string]any{"password_change_required": true}))
				case "refresh-delete":
					require.NoError(t, base.DeleteRefreshToken(ctx, refreshID))
				case "refresh-global":
					require.NoError(t, base.DeleteRefreshTokensForUser(ctx, m.OwnerID))
				case "guardian-delete":
					guardians, err := base.ListGuardiansOfChild(ctx, m.OwnerID, 1, 0)
					require.NoError(t, err)
					require.Len(t, guardians, 1)
					require.NoError(t, base.DeleteGuardianEdge(ctx, guardians[0].GuardianUserID, m.OwnerID))
				case "owner-status":
					require.NoError(t, base.UpdateUser(ctx, m.OwnerID, map[string]any{"status": service.StatusDeactivated}))
					require.NoError(t, base.UpdateUser(ctx, m.OwnerID, map[string]any{"status": service.StatusActive}))
				case "non-human-identity-status":
					require.NoError(t, base.UpdateUser(ctx, m.NonHumanIdentityID, map[string]any{"status": service.StatusDeactivated}))
					require.NoError(t, base.UpdateUser(ctx, m.NonHumanIdentityID, map[string]any{"status": service.StatusActive}))
				case "owner-email":
					require.NoError(t, base.UpdateUserEmail(ctx, m.OwnerID, "new@example.test", m.AtMs+1))
				case "owner-epoch-dob":
					_, err = base.SetDateOfBirthOnce(ctx, m.OwnerID, 0, "", m.AtMs+1)
					require.NoError(t, err)
				case "owner-dob":
					_, err = base.SetDateOfBirthOnce(ctx, m.OwnerID, 1, "", m.AtMs+1)
					require.NoError(t, err)
				case "owner-idv":
					require.NoError(t, base.SetUserIDVVerified(ctx, m.OwnerID, m.AtMs+1))
				case "owner-market":
					require.NoError(t, base.UpdateUser(ctx, m.OwnerID, map[string]any{"market": "IN"}))
				case "owner-delete":
					require.NoError(t, base.DeleteUser(ctx, m.OwnerID))
				case "sid-revoke":
					require.NoError(t, base.RevokeSession(ctx, m.HumanSID, m.AtMs+1))
				case "sid-global":
					require.NoError(t, base.RevokeSessionsForUser(ctx, m.OwnerID, m.AtMs+1))
				case "client-revision":
					client, err := base.GetOAuthClient(ctx, r.ClientID)
					require.NoError(t, err)
					client.Registration.Disabled = true
					_, err = base.UpdateOAuthClient(ctx, r.ClientID, 1, &client.Registration, m.AtMs+1)
					require.NoError(t, err)
				}
				got, err := repo.GetNonHumanIdentityAuthorization(ctx, r.ID)
				require.NoError(t, err)
				require.NotZero(t, got.RevokedAtMs)
			})
		}
		runProjectSettingsRevocation(t, driver)
	})
}
