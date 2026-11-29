//go:build realpostgres

package integration

import (
	"context"
	"maps"
	"testing"
	"time"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

// transferNonHumanIdentity gives the fixture's non-human identity a new owner,
// as an accepted transfer does.
func (f *nonHumanIdentityKeyFixture) transferNonHumanIdentity(t *testing.T, newOwnerID string) {
	t.Helper()
	moved, err := f.h.Users.SetNonHumanIdentityOwnership(context.Background(), f.nonHumanIdentityID, f.ownerID, newOwnerID, "", time.Now().UnixMilli())
	if err != nil || !moved {
		t.Fatalf("transfer the non-human identity: moved=%v err=%v", moved, err)
	}
}

// TestNonHumanIdentityKeys_ExchangeNeedsTheOwnerAdmitted: a non-human identity
// key mints a token only while the project admits the non-human identity's
// owner, as every other token a non-human identity gets requires. Here the
// deployment requires a verified email: the owner's address losing its
// verification stops the tokens, and proving it again brings them back.
func TestNonHumanIdentityKeys_ExchangeNeedsTheOwnerAdmitted(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t, func(c *config.Config) { c.AuthRequireVerifiedEmail = true })
	ctx := context.Background()
	private, public := p256Key(t)
	keyID, err := f.register(t, f.externalID("external-admission"), public)
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey: %v", err)
	}
	f.issue(t, keyID, signP256(t, private))

	if err = f.h.Users.UpdateUser(ctx, f.ownerID, map[string]any{"email_verified": false}); err != nil {
		t.Fatal(err)
	}
	requireNonHumanIdentityKeyCode(t, "an exchange for an owner the deployment no longer admits", f.exchangeOnce(t, keyID, signP256(t, private)), connect.CodeUnauthenticated)
	_, err = f.owner.CreateNonHumanIdentityKeyApproval(ctx, connect.NewRequest(&identitypb.CreateNonHumanIdentityKeyApprovalRequest{NonHumanIdentityId: f.nonHumanIdentityID, Labels: nonHumanIdentityKeyApprovedLabels()}))
	requireNonHumanIdentityKeyCode(t, "an approval by a person the deployment no longer admits", err, connect.CodeFailedPrecondition)

	if err = f.h.Users.UpdateUser(ctx, f.ownerID, map[string]any{"email_verified": true}); err != nil {
		t.Fatal(err)
	}
	if err = f.exchangeOnce(t, keyID, signP256(t, private)); err != nil {
		t.Fatalf("an exchange once the owner is admitted again: %v", err)
	}
}

// TestNonHumanIdentityKeys_AnAdminsApprovalEndsWithATransfer: a key is bound
// to the non-human identity's owner when it was approved. A project admin who
// approved it and is still an admin does not keep it alive once the non-human
// identity has another owner, and an approval made before the transfer
// registers nothing after it.
func TestNonHumanIdentityKeys_AnAdminsApprovalEndsWithATransfer(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	ctx := context.Background()
	admin, _ := f.personWithID(t, "admin", service.RoleAdmin)
	approvalFor := func(externalID string) string {
		t.Helper()
		approval, err := admin.CreateNonHumanIdentityKeyApproval(ctx, connect.NewRequest(&identitypb.CreateNonHumanIdentityKeyApprovalRequest{NonHumanIdentityId: f.nonHumanIdentityID, Labels: nonHumanIdentityKeyApprovedLabels()}))
		if err != nil {
			t.Fatalf("CreateNonHumanIdentityKeyApproval(admin, %s): %v", externalID, err)
		}
		return approval.Msg.ApprovalId
	}
	private, public := p256Key(t)
	externalID := f.externalID("external-admin")
	keyID, err := f.send(f.registration(externalID, public, approvalFor(externalID)))
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey: %v", err)
	}
	f.issue(t, keyID, signP256(t, private))
	lateExternalID := f.externalID("external-late")
	lateApproval := approvalFor(lateExternalID)

	newOwnerToken, newOwnerID := f.signedIn(t, "new-owner", "")
	f.transferNonHumanIdentity(t, newOwnerID)

	requireNonHumanIdentityKeyCode(t, "an exchange after the non-human identity moved, by a key a standing admin approved", f.exchangeOnce(t, keyID, signP256(t, private)), connect.CodeUnauthenticated)
	_, latePublic := p256Key(t)
	_, err = f.send(f.registration(lateExternalID, latePublic, lateApproval))
	requireNonHumanIdentityKeyCode(t, "registering with an approval made under the previous owner", err, connect.CodePermissionDenied)

	listed, err := personKeyClient(f.h, newOwnerToken).ListNonHumanIdentityKeys(ctx, connect.NewRequest(&identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: f.nonHumanIdentityID}))
	if err != nil || len(listed.Msg.Keys) != 1 || listed.Msg.Keys[0].KeyId != keyID || listed.Msg.Keys[0].OwnerUserId != f.ownerID {
		t.Fatalf("the new owner's list = %+v, %v; want the one key, bound to the previous owner", listed, err)
	}
	_, err = personKeyClient(f.h, f.ownerToken).ListNonHumanIdentityKeys(ctx, connect.NewRequest(&identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: f.nonHumanIdentityID}))
	requireNonHumanIdentityKeyCode(t, "the previous owner listing the non-human identity's keys", err, connect.CodePermissionDenied)

	afterExternalID := f.externalID("external-after")
	afterPrivate, afterPublic := p256Key(t)
	afterKey, err := f.send(f.registration(afterExternalID, afterPublic, approvalFor(afterExternalID)))
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey under the new owner: %v", err)
	}
	f.issue(t, afterKey, signP256(t, afterPrivate))
}

// TestNonHumanIdentityKeys_TheOwnerSeesAndStopsThem: the non-human identity's
// owner and a project admin list its keys and stop one at once; nobody else is
// told whether it has any; a provisioning service cannot say a person stopped
// a key.
func TestNonHumanIdentityKeys_TheOwnerSeesAndStopsThem(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	ctx := context.Background()
	private, public := p256Key(t)
	externalID := f.externalID("external-seen")
	keyID, err := f.register(t, externalID, public)
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey: %v", err)
	}
	otherPrivate, otherPublic := p256Key(t)
	otherKey, err := f.register(t, f.externalID("external-kept"), otherPublic)
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey: %v", err)
	}
	owner := personKeyClient(f.h, f.ownerToken)
	list := func(client identityconnectgen.NonHumanIdentityKeyServiceClient, req *identitypb.ListNonHumanIdentityKeysRequest) (*identitypb.ListNonHumanIdentityKeysResponse, error) {
		resp, err := client.ListNonHumanIdentityKeys(ctx, connect.NewRequest(req))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}

	all, err := list(owner, &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: f.nonHumanIdentityID})
	if err != nil || len(all.Keys) != 2 {
		t.Fatalf("ListNonHumanIdentityKeys(owner) = %+v, %v", all, err)
	}
	seen := map[string]*identitypb.NonHumanIdentityKey{}
	for _, key := range all.Keys {
		seen[key.KeyId] = key
	}
	if key := seen[keyID]; key == nil || key.ExternalId != externalID || key.NonHumanIdentityId != f.nonHumanIdentityID || !maps.Equal(key.Labels, nonHumanIdentityKeyLabels()) || key.ApprovedByUserId != f.ownerID || key.OwnerUserId != f.ownerID || key.CreatedAt == nil || key.RevokedAt != nil || key.RevocationReason != identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED {
		t.Fatalf("listed key = %+v", key)
	}
	first, err := list(owner, &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: f.nonHumanIdentityID, Limit: 1})
	if err != nil || len(first.Keys) != 1 || first.NextCursor != first.Keys[0].KeyId {
		t.Fatalf("first page = %+v, %v", first, err)
	}
	second, err := list(owner, &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: f.nonHumanIdentityID, Limit: 1, AfterKeyId: first.NextCursor})
	if err != nil || len(second.Keys) != 1 || second.Keys[0].KeyId == first.Keys[0].KeyId {
		t.Fatalf("second page = %+v, %v", second, err)
	}
	_, err = list(owner, &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: f.nonHumanIdentityID, Limit: 101})
	requireNonHumanIdentityKeyCode(t, "a page over the cap", err, connect.CodeInvalidArgument)

	_, err = list(personKeyClient(f.h, ""), &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: f.nonHumanIdentityID})
	requireNonHumanIdentityKeyCode(t, "listing with no session", err, connect.CodeUnauthenticated)
	_, err = list(f.keys, &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: f.nonHumanIdentityID})
	requireNonHumanIdentityKeyCode(t, "listing with a provisioning service's credential and no session", err, connect.CodeUnauthenticated)
	strangerToken, _ := f.signedIn(t, "stranger", "")
	stranger := personKeyClient(f.h, strangerToken)
	for name, nonHumanIdentity := range map[string]string{"another person's non-human identity": f.nonHumanIdentityID, "a person": f.ownerID, "nothing": "no-such-account"} {
		_, err = list(stranger, &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: nonHumanIdentity})
		requireNonHumanIdentityKeyCode(t, "a stranger listing the keys of "+name, err, connect.CodePermissionDenied)
		_, err = stranger.StopNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.StopNonHumanIdentityKeyRequest{NonHumanIdentityId: nonHumanIdentity, KeyId: keyID}))
		requireNonHumanIdentityKeyCode(t, "a stranger stopping a key of "+name, err, connect.CodePermissionDenied)
	}
	f.issue(t, keyID, signP256(t, private))

	_, err = f.keys.RevokeNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.RevokeNonHumanIdentityKeyRequest{ExternalId: externalID, Reason: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_STOPPED}))
	requireNonHumanIdentityKeyCode(t, "a provisioning service saying a person stopped the key", err, connect.CodeInvalidArgument)
	_, err = owner.StopNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.StopNonHumanIdentityKeyRequest{NonHumanIdentityId: f.nonHumanIdentityID, KeyId: "no-such-key"}))
	requireNonHumanIdentityKeyCode(t, "stopping a key the non-human identity does not have", err, connect.CodeNotFound)

	pending, err := f.challenge(t, keyID)
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityMachineChallenge: %v", err)
	}
	before := time.Now().Add(-time.Second)
	stopped, err := owner.StopNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.StopNonHumanIdentityKeyRequest{NonHumanIdentityId: f.nonHumanIdentityID, KeyId: keyID}))
	if err != nil || stopped.Msg.RevokedAt.AsTime().Before(before) || stopped.Msg.RevokedAt.AsTime().After(time.Now().Add(time.Second)) {
		t.Fatalf("StopNonHumanIdentityKey = %+v, %v", stopped, err)
	}
	_, err = f.exchange(t, keyID, pending.ChallengeId, signP256(t, private)(pending.Message))
	requireNonHumanIdentityKeyCode(t, "a challenge issued before the key was stopped", err, connect.CodeUnauthenticated)
	_, err = f.challenge(t, keyID)
	requireNonHumanIdentityKeyCode(t, "a challenge for a stopped key", err, connect.CodeUnauthenticated)
	again, err := owner.StopNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.StopNonHumanIdentityKeyRequest{NonHumanIdentityId: f.nonHumanIdentityID, KeyId: keyID}))
	if err != nil || !again.Msg.RevokedAt.AsTime().Equal(stopped.Msg.RevokedAt.AsTime()) {
		t.Fatalf("stopping it again = %+v, %v; want the same time", again, err)
	}
	all, err = list(owner, &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: f.nonHumanIdentityID})
	if err != nil {
		t.Fatalf("ListNonHumanIdentityKeys after the stop: %v", err)
	}
	for _, key := range all.Keys {
		if isStopped := key.RevocationReason == identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_STOPPED; isStopped != (key.KeyId == keyID) || isStopped != (key.RevokedAt != nil) {
			t.Fatalf("listed after the stop = %+v", key)
		}
	}
	f.issue(t, otherKey, signP256(t, otherPrivate))

	adminToken, _ := f.signedIn(t, "admin", service.RoleAdmin)
	admin := personKeyClient(f.h, adminToken)
	if listed, err := list(admin, &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: f.nonHumanIdentityID}); err != nil || len(listed.Keys) != 2 {
		t.Fatalf("ListNonHumanIdentityKeys(admin) = %+v, %v", listed, err)
	}
	if _, err = admin.StopNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.StopNonHumanIdentityKeyRequest{NonHumanIdentityId: f.nonHumanIdentityID, KeyId: otherKey})); err != nil {
		t.Fatalf("StopNonHumanIdentityKey(admin): %v", err)
	}
	requireNonHumanIdentityKeyCode(t, "an exchange by a key an admin stopped", f.exchangeOnce(t, otherKey, signP256(t, otherPrivate)), connect.CodeUnauthenticated)
	if got := nonHumanIdentityKeyCounter(t, f.h, "identity_non_human_identity_keys_revoked_total", map[string]string{"schedule": "immediate"}); got != 2 {
		t.Fatalf("revoked{immediate} = %v, want the two stops", got)
	}
}

// TestNonHumanIdentityKeys_StopWithTheCredentialThatRegisteredThem: revoking
// a non_human_identity_key_provisioner credential stops every key it
// registered, with no call per external id, and another credential does not
// bring one back.
func TestNonHumanIdentityKeys_StopWithTheCredentialThatRegisteredThem(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	ctx := context.Background()
	private, public := p256Key(t)
	externalID := f.externalID("external-leaked")
	approval := f.approve(t)
	keyID, err := f.send(f.registration(externalID, public, approval))
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey: %v", err)
	}
	second := mintNonHumanIdentityKeyCredential(t, f.h, service.CredentialKindNonHumanIdentityKeyProvisioner, "nk_second_"+f.unique)
	secondKeys := nonHumanIdentityKeyClient(f.h, second)
	keptPrivate, keptPublic := p256Key(t)
	keptExternalID := f.externalID("external-kept")
	kept, err := secondKeys.RegisterNonHumanIdentityKey(ctx, connect.NewRequest(f.registration(keptExternalID, keptPublic, f.approve(t))))
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey(second credential): %v", err)
	}
	f.issue(t, keyID, signP256(t, private))
	pending, err := f.challenge(t, keyID)
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityMachineChallenge: %v", err)
	}

	leaked, err := f.h.Built.ProjectStore.GetProjectCredentialByPublicID(ctx, "nk_"+f.unique)
	if err != nil || leaked == nil {
		t.Fatalf("read the credential: %+v, %v", leaked, err)
	}
	if err = f.h.Built.ProjectStore.RevokeProjectCredential(ctx, f.h.ProjectID, leaked.ID, 0); err != nil {
		t.Fatalf("RevokeProjectCredential: %v", err)
	}

	_, err = f.exchange(t, keyID, pending.ChallengeId, signP256(t, private)(pending.Message))
	requireNonHumanIdentityKeyCode(t, "an exchange by a key whose registering credential is revoked", err, connect.CodeUnauthenticated)
	_, err = f.challenge(t, keyID)
	requireNonHumanIdentityKeyCode(t, "a challenge for a key whose registering credential is revoked", err, connect.CodeUnauthenticated)
	if again, err := secondKeys.RegisterNonHumanIdentityKey(ctx, connect.NewRequest(f.registration(externalID, public, approval))); err != nil || again.Msg.KeyId != keyID {
		t.Fatalf("the same registration under another credential: %+v, %v; want the same key id", again, err)
	}
	_, err = f.challenge(t, keyID)
	requireNonHumanIdentityKeyCode(t, "a challenge after another credential repeated the registration", err, connect.CodeUnauthenticated)
	f.issue(t, kept.Msg.KeyId, signP256(t, keptPrivate))
}

// TestNonHumanIdentityKeys_ApprovalNeedsALiveSession: an approval is refused
// to a session the store has ended, even while this replica's session cache
// still holds it, so an access token left over from a sign-out approves
// nothing.
func TestNonHumanIdentityKeys_ApprovalNeedsALiveSession(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t, func(c *config.Config) { c.SessionCacheTTLSeconds = 300 })
	ctx := context.Background()
	request := func() *connect.Request[identitypb.CreateNonHumanIdentityKeyApprovalRequest] {
		return connect.NewRequest(&identitypb.CreateNonHumanIdentityKeyApprovalRequest{NonHumanIdentityId: f.nonHumanIdentityID, Labels: nonHumanIdentityKeyApprovedLabels()})
	}
	if _, err := f.owner.CreateNonHumanIdentityKeyApproval(ctx, request()); err != nil {
		t.Fatalf("CreateNonHumanIdentityKeyApproval from a live session: %v", err)
	}
	// Written to the store directly, as another replica's sign-out is: this
	// server's session cache is not told.
	if err := f.h.Users.RevokeSessionsForUser(ctx, f.ownerID, time.Now().UnixMilli()); err != nil {
		t.Fatalf("RevokeSessionsForUser: %v", err)
	}
	_, err := f.owner.CreateNonHumanIdentityKeyApproval(ctx, request())
	requireNonHumanIdentityKeyCode(t, "an approval from a session that has ended", err, connect.CodeFailedPrecondition)
}

// TestNonHumanIdentityKeys_AnExternalIDRevokedBeforeItsKeyNeverGetsOne:
// revoking an external id that has no key yet ends it, so a registration that
// arrives afterwards is refused.
func TestNonHumanIdentityKeys_AnExternalIDRevokedBeforeItsKeyNeverGetsOne(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	externalID := f.externalID("external-ended-early")
	revoked, err := f.revoke(externalID, time.Time{})
	if err != nil || revoked.RevokedAt != nil {
		t.Fatalf("RevokeNonHumanIdentityKey(an external id with no key) = %+v, %v", revoked, err)
	}
	_, public := p256Key(t)
	_, err = f.register(t, externalID, public)
	requireNonHumanIdentityKeyCode(t, "registering an external id revoked before it had a key", err, connect.CodeFailedPrecondition)
	if _, err = f.register(t, f.externalID("external-new"), public); err != nil {
		t.Fatalf("the key pair under a new external id: %v", err)
	}
}
