package connect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

const (
	classifierPublicID = "classifier-1"
	classifierSecret   = "classifier-secret"
)

// classifierCredentials holds the one machine credential of the project, of
// the kind it names.
type classifierCredentials struct{ kind string }

func (c classifierCredentials) CredentialByPublicIDInActiveProject(_ context.Context, publicID string) (*service.AdminProjectCredential, error) {
	if publicID != classifierPublicID {
		return nil, nil
	}
	digest := sha256.Sum256([]byte(classifierSecret))
	return &service.AdminProjectCredential{
		ID: "credential-1", ProjectID: runtimeProject, Kind: c.kind,
		PublicID: classifierPublicID, SecretHash: hex.EncodeToString(digest[:]),
	}, nil
}

func (r *nonHumanIdentityRuntime) seedAged(t *testing.T, address string, years int) string {
	t.Helper()
	born := time.Now().AddDate(-years, 0, 0).UnixMilli()
	id, err := r.store.CreateUser(r.ctx, &service.User{
		Email: address, Name: address, Role: service.RoleMember, Status: service.StatusActive,
		Kind: service.UserKindHuman, EmailVerified: true, DateOfBirthMs: &born,
	})
	require.NoError(t, err)
	return id
}

// With no classification service wired the call is not offered.
func TestClassifyAccounts_NotWiredIsUnimplemented(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	_, err := r.h.ClassifyAccounts(r.ctx, marked(&identitypb.ClassifyAccountsRequest{UserIds: []string{"a"}}, map[string]string{AccountClassifierKeyHeader: classifierPublicID + "." + classifierSecret}))
	requireCode(t, err, connect.CodeUnimplemented)
}

// A caller holding the project's classifier key learns whether each account
// is a known adult, a known minor, or neither, in the order asked.
func TestClassifyAccounts_AnswersEachAccountInOrder(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	h := r.h.WithAccountClassification(service.NewAccountClassificationService(classifierCredentials{kind: service.CredentialKindAccountClassifier}, r.auth))
	adult := r.seedAged(t, "adult@example.test", 35)
	minor := r.seedAged(t, "minor@example.test", 8)
	key := map[string]string{AccountClassifierKeyHeader: classifierPublicID + "." + classifierSecret}

	out, err := h.ClassifyAccounts(r.ctx, marked(&identitypb.ClassifyAccountsRequest{UserIds: []string{minor, "no-such-account"}}, key))
	require.NoError(t, err)
	require.Len(t, out.Msg.GetAccounts(), 2)
	assert.Equal(t, minor, out.Msg.GetAccounts()[0].GetUserId())
	assert.Equal(t, identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_ACTIVE_KNOWN_MINOR, out.Msg.GetAccounts()[0].GetClassification())
	assert.Equal(t, "no-such-account", out.Msg.GetAccounts()[1].GetUserId())
	assert.Equal(t, identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_DENIED, out.Msg.GetAccounts()[1].GetClassification())

	out, err = h.ClassifyAccounts(r.ctx, marked(&identitypb.ClassifyAccountsRequest{UserIds: []string{adult}}, key))
	require.NoError(t, err)
	require.Len(t, out.Msg.GetAccounts(), 1)
	assert.Equal(t, identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_ACTIVE_KNOWN_ADULT, out.Msg.GetAccounts()[0].GetClassification())
}

// A wrong key, and a request that is not one or two exact ids, are refused.
func TestClassifyAccounts_RefusesBadKeysAndBadIDs(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	h := r.h.WithAccountClassification(service.NewAccountClassificationService(classifierCredentials{kind: service.CredentialKindAccountClassifier}, r.auth))
	key := map[string]string{AccountClassifierKeyHeader: classifierPublicID + "." + classifierSecret}

	_, err := h.ClassifyAccounts(r.ctx, marked(&identitypb.ClassifyAccountsRequest{UserIds: []string{"a"}}, map[string]string{AccountClassifierKeyHeader: classifierPublicID + ".wrong"}))
	requireCode(t, err, connect.CodeUnauthenticated)
	_, err = h.ClassifyAccounts(r.ctx, marked(&identitypb.ClassifyAccountsRequest{UserIds: []string{"a"}}, nil))
	requireCode(t, err, connect.CodeUnauthenticated)
	for _, ids := range [][]string{nil, {"a", "b", "c"}, {"a", "a"}, {"a@example.test"}} {
		_, err = h.ClassifyAccounts(r.ctx, marked(&identitypb.ClassifyAccountsRequest{UserIds: ids}, key))
		assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err), "%v", ids)
	}
}

// With no managed-child service wired the call is not offered.
func TestGetManagedChildAuthorization_NotWiredIsUnimplemented(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	_, err := r.h.GetManagedChildAuthorization(r.ctx, marked(&identitypb.GetManagedChildAuthorizationRequest{ChildUserId: "c", GuardianUserId: "g"}, nil))
	requireCode(t, err, connect.CodeUnimplemented)
}

// A backend holding the project's reader key learns only whether a known
// adult guardian stands behind a known minor.
func TestGetManagedChildAuthorization_AnswersOnlyForAGuardedMinor(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	h := r.h.WithManagedChildAuthorization(service.NewManagedChildAuthorizationService(classifierCredentials{kind: service.CredentialKindManagedChildReader}, r.auth))
	guardian := r.seedAged(t, "guardian@example.test", 35)
	child := r.seedAged(t, "child@example.test", 8)
	stranger := r.seedAged(t, "stranger@example.test", 40)
	require.NoError(t, r.store.UpsertGuardianEdge(r.ctx, &service.GuardianEdge{ProjectID: runtimeProject, GuardianUserID: guardian, ChildUserID: child, CreatedAtMs: time.Now().UnixMilli()}))
	key := map[string]string{ManagedChildKeyHeader: classifierPublicID + "." + classifierSecret}

	guarded, err := h.GetManagedChildAuthorization(r.ctx, marked(&identitypb.GetManagedChildAuthorizationRequest{ChildUserId: child, GuardianUserId: guardian}, key))
	require.NoError(t, err)
	assert.True(t, guarded.Msg.GetAuthorized())

	unrelated, err := h.GetManagedChildAuthorization(r.ctx, marked(&identitypb.GetManagedChildAuthorizationRequest{ChildUserId: child, GuardianUserId: stranger}, key))
	require.NoError(t, err)
	assert.False(t, unrelated.Msg.GetAuthorized(), "no guardian edge, no authorization")

	_, err = h.GetManagedChildAuthorization(r.ctx, marked(&identitypb.GetManagedChildAuthorizationRequest{ChildUserId: child, GuardianUserId: guardian}, map[string]string{ManagedChildKeyHeader: classifierPublicID + ".wrong"}))
	requireCode(t, err, connect.CodeUnauthenticated)
	_, err = h.GetManagedChildAuthorization(r.ctx, marked(&identitypb.GetManagedChildAuthorizationRequest{ChildUserId: " ", GuardianUserId: guardian}, key))
	requireCode(t, err, connect.CodeInvalidArgument)
}
