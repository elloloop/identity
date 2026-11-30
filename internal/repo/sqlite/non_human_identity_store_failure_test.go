package sqlite

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// Every argument below is one the store accepts, so a refusal can only be the
// store's own failure.
func closedStoreCalls(repo *sqliteRepository) map[string]func(ctx context.Context) error {
	key := func() *service.NonHumanIdentityKey {
		return &service.NonHumanIdentityKey{ID: "key-1", IdentityID: "identity-1", Name: "ci", Algorithm: service.NonHumanIdentityKeyEdDSA, PublicKey: []byte("public-key"), CreatedBy: "identity-1"}
	}
	use := service.NonHumanIdentityAssertionUse{IdentityID: "identity-1", KeyID: "key-1", JWTID: "jti-1", NotBeforeMs: 1, ExpiresAtMs: 2}
	session := func() *service.NonHumanIdentitySession {
		return &service.NonHumanIdentitySession{SID: "sid-1", IdentityID: "identity-1", KeyID: "key-1"}
	}
	grant := &service.NonHumanIdentityAuthorization{
		ID: "request-1", ClientID: "client", ClientRevision: 1, Revision: 1, Decision: service.NonHumanIdentityAuthorizationPending,
		CreatedAtMs: 1, ExpiresAtMs: 2, Challenge: strings.Repeat("a", 43), Scopes: []string{"files:read"},
	}
	return map[string]func(ctx context.Context) error{
		"AddNonHumanIdentityKey": func(ctx context.Context) error {
			_, err := repo.AddNonHumanIdentityKey(ctx, key(), "owner-1", time.Hour)
			return err
		},
		"GetNonHumanIdentityKey": func(ctx context.Context) error {
			_, err := repo.GetNonHumanIdentityKey(ctx, "key-1")
			return err
		},
		"ListNonHumanIdentityKeys": func(ctx context.Context) error {
			_, err := repo.ListNonHumanIdentityKeys(ctx, "identity-1")
			return err
		},
		"RevokeNonHumanIdentityKey": func(ctx context.Context) error {
			_, err := repo.RevokeNonHumanIdentityKey(ctx, "identity-1", "key-1", service.NonHumanIdentityKeyRevoked)
			return err
		},
		"UseNonHumanIdentityAssertion": func(ctx context.Context) error {
			_, err := repo.UseNonHumanIdentityAssertion(ctx, use)
			return err
		},
		"RotateNonHumanIdentityKey": func(ctx context.Context) error {
			_, _, err := repo.RotateNonHumanIdentityKey(ctx, service.NonHumanIdentityKeyRotation{Use: use, Next: key(), Lifetime: time.Hour})
			return err
		},
		"CreateNonHumanIdentitySession": func(ctx context.Context) error {
			_, err := repo.CreateNonHumanIdentitySession(ctx, session(), service.NonHumanIdentitySessionLimits{Idle: time.Hour, Absolute: time.Hour})
			return err
		},
		"RenewNonHumanIdentitySession": func(ctx context.Context) error {
			_, err := repo.RenewNonHumanIdentitySession(ctx, "identity-1", "sid-1")
			return err
		},
		"ListNonHumanIdentitySessions": func(ctx context.Context) error {
			_, err := repo.ListNonHumanIdentitySessions(ctx, "identity-1")
			return err
		},
		"RevokeNonHumanIdentitySessions": func(ctx context.Context) error {
			_, err := repo.RevokeNonHumanIdentitySessions(ctx, "identity-1", "")
			return err
		},
		"GetNonHumanIdentityStates": func(ctx context.Context) error {
			_, err := repo.GetNonHumanIdentityStates(ctx, []string{"identity-1"})
			return err
		},
		"SetNonHumanIdentityAllowedNetworks": func(ctx context.Context) error {
			return repo.SetNonHumanIdentityAllowedNetworks(ctx, "identity-1", []string{"203.0.113.0/24"})
		},
		"SuspendNonHumanIdentities": func(ctx context.Context) error {
			_, err := repo.SuspendNonHumanIdentities(ctx, "owner-1", service.NonHumanIdentityAuthorityProjectAdmin)
			return err
		},
		"SweepNonHumanIdentities": func(ctx context.Context) error {
			_, err := repo.SweepNonHumanIdentities(ctx, service.NonHumanIdentitySweepPolicy{Dormant: time.Hour, OrphanGrace: time.Hour}, 10)
			return err
		},
		"CreateNonHumanIdentity": func(ctx context.Context) error {
			_, _, err := repo.CreateNonHumanIdentity(ctx, service.NonHumanIdentityCreation{
				CallerID: "owner-1", RequestID: "request-1", Fingerprint: strings.Repeat("a", 64), OwnerLimit: 1,
				NonHumanIdentity: &service.User{Kind: service.UserKindNonHuman, OwnerUserID: "owner-1", Status: service.StatusActive, Role: service.RoleMember},
			})
			return err
		},
		"InvalidateCallerNonHumanIdentityCreations": func(ctx context.Context) error {
			return repo.InvalidateCallerNonHumanIdentityCreations(ctx, "owner-1")
		},
		"SettleNonHumanIdentityTransfer": func(ctx context.Context) error {
			_, _, err := repo.SettleNonHumanIdentityTransfer(ctx, "identity-1", "owner-2", true, 1)
			return err
		},
		"SetNonHumanIdentityOwnership": func(ctx context.Context) error {
			_, _, err := repo.SetNonHumanIdentityOwnership(ctx, "identity-1", "owner-1", "owner-2", "", 1)
			return err
		},
		"CreateNonHumanIdentityAuthorization": func(ctx context.Context) error {
			return repo.CreateNonHumanIdentityAuthorization(ctx, grant)
		},
		"GetNonHumanIdentityAuthorization": func(ctx context.Context) error {
			_, err := repo.GetNonHumanIdentityAuthorization(ctx, "request-1")
			return err
		},
		"FindNonHumanIdentityAuthorizationByCode": func(ctx context.Context) error {
			_, err := repo.FindNonHumanIdentityAuthorizationByCode(ctx, "code-hash")
			return err
		},
		"FindNonHumanIdentityAuthorizationByRefresh": func(ctx context.Context) error {
			_, err := repo.FindNonHumanIdentityAuthorizationByRefresh(ctx, "refresh-hash")
			return err
		},
		"NonHumanIdentityDelegationAuthority": func(ctx context.Context) error {
			_, err := repo.NonHumanIdentityDelegationAuthority(ctx, "owner-1", "identity-1", "sid-1", "client")
			return err
		},
		"MutateNonHumanIdentityAuthorization": func(ctx context.Context) error {
			_, err := repo.MutateNonHumanIdentityAuthorization(ctx, "request-1", service.NonHumanIdentityDelegationMutation{AtMs: 1, ExpectedRevision: 1})
			return err
		},
		"ListNonHumanIdentityAuthorizations": func(ctx context.Context) error {
			_, err := repo.ListNonHumanIdentityAuthorizations(ctx, "owner-1", "", 10)
			return err
		},
		"DeleteExpiredNonHumanIdentityAuthorizations": func(ctx context.Context) error {
			return repo.DeleteExpiredNonHumanIdentityAuthorizations(ctx, 1, 10)
		},
	}
}

// When the store cannot be reached, no non-human identity operation reports
// success, "not found" or "refused": each returns the store's own failure, so
// a caller never mistakes an outage for an answer about the identity, key or
// grant (an unknown key, for one, is how a sign-in is refused).
func TestNonHumanIdentityStore_ReportsAnUnreachableStoreAsAFailure(t *testing.T) {
	ctx := context.Background()
	repo := newTestRepo(t, "unreachable")
	calls := closedStoreCalls(repo)
	repo.Close()

	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			err := call(ctx)
			require.Error(t, err)
			for _, answer := range []error{service.ErrNotFound, service.ErrPermissionDenied, service.ErrInvalidArgument, service.ErrAlreadyExists, service.ErrNonHumanIdentityKeyLimit} {
				assert.False(t, errors.Is(err, answer), "an unreachable store answered %v: %v", answer, err)
			}
		})
	}
}

// A project's grants are listed oldest id first, from the cursor, for one
// human; the page size is bounded.
func TestListNonHumanIdentityAuthorizations_PagesOneOwnersGrantsInIDOrder(t *testing.T) {
	ctx := context.Background()
	repo := newTestRepo(t, "grants-list")
	_, err := repo.db.Exec(ctx, `INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('grants-list','client','native_public','{}',1,1,1)`)
	require.NoError(t, err)
	for _, grant := range []struct{ id, owner string }{{"grant-c", "human-1"}, {"grant-a", "human-1"}, {"grant-b", "human-1"}, {"grant-x", "human-2"}} {
		_, err := repo.db.Exec(ctx, `INSERT INTO non_human_identity_authorizations(project_id,id,client_id,owner_id,non_human_identity_id,human_sid,code_hash,data_json,revision,expires_at_ms)
			VALUES('grants-list',$1,'client',$2,'identity-1','session-1',$3,$4,1,60000)`,
			grant.id, grant.owner, "code-"+grant.id, `{"ID":"`+grant.id+`","OwnerID":"`+grant.owner+`","NonHumanIdentityID":"identity-1","HumanSID":"session-1"}`)
		require.NoError(t, err)
	}
	ids := func(grants []*service.NonHumanIdentityAuthorization) []string {
		out := make([]string, 0, len(grants))
		for _, grant := range grants {
			out = append(out, grant.ID)
		}
		return out
	}

	first, err := repo.ListNonHumanIdentityAuthorizations(ctx, "human-1", "", 2)
	require.NoError(t, err)
	assert.Equal(t, []string{"grant-a", "grant-b"}, ids(first))
	rest, err := repo.ListNonHumanIdentityAuthorizations(ctx, "human-1", "grant-b", 2)
	require.NoError(t, err)
	assert.Equal(t, []string{"grant-c"}, ids(rest), "after the cursor, and not another human's grant")
	none, err := repo.ListNonHumanIdentityAuthorizations(ctx, "human-3", "", 2)
	require.NoError(t, err)
	assert.Empty(t, none)

	for name, args := range map[string]struct {
		owner string
		limit int
	}{
		"no owner":        {"", 2},
		"no page":         {"human-1", 0},
		"too large":       {"human-1", service.MaxNonHumanIdentityDelegationListLimit + 1},
		"negative length": {"human-1", -1},
	} {
		_, err := repo.ListNonHumanIdentityAuthorizations(ctx, args.owner, "", args.limit)
		assert.ErrorIs(t, err, service.ErrInvalidArgument, name)
	}

	assert.ErrorIs(t, repo.DeleteExpiredNonHumanIdentityAuthorizations(ctx, 1, 0), service.ErrInvalidArgument, "an empty batch")
}
