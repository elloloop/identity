//go:build realpostgres

package integration

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

// transferTeammate gives the fixture's teammate a new owner, as an accepted
// transfer does.
func (f *teammateFixture) transferTeammate(t *testing.T, newOwnerID string) {
	t.Helper()
	moved, err := f.h.Users.SetAgentOwnership(context.Background(), f.agentID, f.ownerID, newOwnerID, "", time.Now().UnixMilli())
	if err != nil || !moved {
		t.Fatalf("transfer the teammate: moved=%v err=%v", moved, err)
	}
}

// TestTeammateKeys_ExchangeNeedsTheOwnerAdmitted: a teammate key mints a
// token only while the project admits the teammate's owner, as every other
// token an agent gets requires. Here the deployment requires a verified
// email: the owner's address losing its verification stops the tokens, and
// proving it again brings them back.
func TestTeammateKeys_ExchangeNeedsTheOwnerAdmitted(t *testing.T) {
	f := newTeammateFixture(t, func(c *config.Config) { c.AuthRequireVerifiedEmail = true })
	ctx := context.Background()
	private, public := p256Key(t)
	keyID, err := f.register(t, f.claim("claim-admission"), public)
	if err != nil {
		t.Fatalf("RegisterTeammateKey: %v", err)
	}
	f.issue(t, keyID, signP256(t, private))

	if err = f.h.Users.UpdateUser(ctx, f.ownerID, map[string]any{"email_verified": false}); err != nil {
		t.Fatal(err)
	}
	requireTeammateCode(t, "an exchange for an owner the deployment no longer admits", f.exchangeOnce(t, keyID, signP256(t, private)), connect.CodeUnauthenticated)
	_, err = f.grants.CreateHireGrant(ctx, connect.NewRequest(&identitypb.CreateHireGrantRequest{TeammateId: f.agentID, PlacementId: "placement-unadmitted", CompanyId: "company-1"}))
	requireTeammateCode(t, "a hire granted by a person the deployment no longer admits", err, connect.CodeFailedPrecondition)

	if err = f.h.Users.UpdateUser(ctx, f.ownerID, map[string]any{"email_verified": true}); err != nil {
		t.Fatal(err)
	}
	if err = f.exchangeOnce(t, keyID, signP256(t, private)); err != nil {
		t.Fatalf("an exchange once the owner is admitted again: %v", err)
	}
}

// TestTeammateKeys_AnAdminsGrantEndsWithATransfer: a key is bound to the
// teammate's owner when the hire was granted. A project admin who granted it
// and is still an admin does not keep it alive once the teammate has another
// owner, and a grant made before the transfer registers nothing after it.
func TestTeammateKeys_AnAdminsGrantEndsWithATransfer(t *testing.T) {
	f := newTeammateFixture(t)
	ctx := context.Background()
	admin, _ := f.personWithID(t, "admin", service.RoleAdmin)
	grantFor := func(claim string) string {
		t.Helper()
		grant, err := admin.CreateHireGrant(ctx, connect.NewRequest(&identitypb.CreateHireGrantRequest{TeammateId: f.agentID, PlacementId: f.placement(claim), CompanyId: "company-1"}))
		if err != nil {
			t.Fatalf("CreateHireGrant(admin, %s): %v", claim, err)
		}
		return grant.Msg.GrantId
	}
	private, public := p256Key(t)
	claim := f.claim("claim-admin")
	keyID, err := f.send(f.registration(claim, public, grantFor(claim)))
	if err != nil {
		t.Fatalf("RegisterTeammateKey: %v", err)
	}
	f.issue(t, keyID, signP256(t, private))
	lateClaim := f.claim("claim-late")
	lateGrant := grantFor(lateClaim)

	newOwnerToken, newOwnerID := f.signedIn(t, "new-owner", "")
	f.transferTeammate(t, newOwnerID)

	requireTeammateCode(t, "an exchange after the teammate moved, by a key a standing admin granted", f.exchangeOnce(t, keyID, signP256(t, private)), connect.CodeUnauthenticated)
	_, latePublic := p256Key(t)
	_, err = f.send(f.registration(lateClaim, latePublic, lateGrant))
	requireTeammateCode(t, "registering with a grant made under the previous owner", err, connect.CodePermissionDenied)

	listed, err := personKeyClient(f.h, newOwnerToken).ListTeammateKeys(ctx, connect.NewRequest(&identitypb.ListTeammateKeysRequest{TeammateId: f.agentID}))
	if err != nil || len(listed.Msg.Keys) != 1 || listed.Msg.Keys[0].KeyId != keyID || listed.Msg.Keys[0].OwnerUserId != f.ownerID {
		t.Fatalf("the new owner's list = %+v, %v; want the one key, bound to the previous owner", listed, err)
	}
	_, err = personKeyClient(f.h, f.ownerToken).ListTeammateKeys(ctx, connect.NewRequest(&identitypb.ListTeammateKeysRequest{TeammateId: f.agentID}))
	requireTeammateCode(t, "the previous owner listing the teammate's keys", err, connect.CodePermissionDenied)

	afterClaim := f.claim("claim-after")
	afterPrivate, afterPublic := p256Key(t)
	afterKey, err := f.send(f.registration(afterClaim, afterPublic, grantFor(afterClaim)))
	if err != nil {
		t.Fatalf("RegisterTeammateKey under the new owner: %v", err)
	}
	f.issue(t, afterKey, signP256(t, afterPrivate))
}

// TestTeammateKeys_TheOwnerSeesAndStopsThem: the teammate's owner and a
// project admin list its keys and stop one at once; nobody else is told
// whether it has any; a managing service cannot claim a person stopped a key.
func TestTeammateKeys_TheOwnerSeesAndStopsThem(t *testing.T) {
	f := newTeammateFixture(t)
	ctx := context.Background()
	private, public := p256Key(t)
	claim := f.claim("claim-seen")
	keyID, err := f.register(t, claim, public)
	if err != nil {
		t.Fatalf("RegisterTeammateKey: %v", err)
	}
	otherPrivate, otherPublic := p256Key(t)
	otherKey, err := f.register(t, f.claim("claim-kept"), otherPublic)
	if err != nil {
		t.Fatalf("RegisterTeammateKey: %v", err)
	}
	owner := personKeyClient(f.h, f.ownerToken)
	list := func(client identityconnectgen.TeammateKeyServiceClient, req *identitypb.ListTeammateKeysRequest) (*identitypb.ListTeammateKeysResponse, error) {
		resp, err := client.ListTeammateKeys(ctx, connect.NewRequest(req))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}

	all, err := list(owner, &identitypb.ListTeammateKeysRequest{TeammateId: f.agentID})
	if err != nil || len(all.Keys) != 2 {
		t.Fatalf("ListTeammateKeys(owner) = %+v, %v", all, err)
	}
	seen := map[string]*identitypb.TeammateKey{}
	for _, key := range all.Keys {
		seen[key.KeyId] = key
	}
	if key := seen[keyID]; key == nil || key.ClaimId != claim || key.TeammateId != f.agentID || key.CompanyId != "company-1" || key.WorkstationId != "workstation-1" || key.GrantedByUserId != f.ownerID || key.OwnerUserId != f.ownerID || key.CreatedAt == nil || key.RevokedAt != nil || key.RevocationReason != identitypb.TeammateKeyRevocationReason_TEAMMATE_KEY_REVOCATION_REASON_UNSPECIFIED {
		t.Fatalf("listed key = %+v", key)
	}
	first, err := list(owner, &identitypb.ListTeammateKeysRequest{TeammateId: f.agentID, Limit: 1})
	if err != nil || len(first.Keys) != 1 || first.NextCursor != first.Keys[0].KeyId {
		t.Fatalf("first page = %+v, %v", first, err)
	}
	second, err := list(owner, &identitypb.ListTeammateKeysRequest{TeammateId: f.agentID, Limit: 1, AfterKeyId: first.NextCursor})
	if err != nil || len(second.Keys) != 1 || second.Keys[0].KeyId == first.Keys[0].KeyId {
		t.Fatalf("second page = %+v, %v", second, err)
	}
	_, err = list(owner, &identitypb.ListTeammateKeysRequest{TeammateId: f.agentID, Limit: 101})
	requireTeammateCode(t, "a page over the cap", err, connect.CodeInvalidArgument)

	_, err = list(personKeyClient(f.h, ""), &identitypb.ListTeammateKeysRequest{TeammateId: f.agentID})
	requireTeammateCode(t, "listing with no session", err, connect.CodeUnauthenticated)
	_, err = list(f.keys, &identitypb.ListTeammateKeysRequest{TeammateId: f.agentID})
	requireTeammateCode(t, "listing with a managing credential and no session", err, connect.CodeUnauthenticated)
	strangerToken, _ := f.signedIn(t, "stranger", "")
	stranger := personKeyClient(f.h, strangerToken)
	for name, teammate := range map[string]string{"another person's teammate": f.agentID, "a person": f.ownerID, "nothing": "no-such-account"} {
		_, err = list(stranger, &identitypb.ListTeammateKeysRequest{TeammateId: teammate})
		requireTeammateCode(t, "a stranger listing the keys of "+name, err, connect.CodePermissionDenied)
		_, err = stranger.StopTeammateKey(ctx, connect.NewRequest(&identitypb.StopTeammateKeyRequest{TeammateId: teammate, KeyId: keyID}))
		requireTeammateCode(t, "a stranger stopping a key of "+name, err, connect.CodePermissionDenied)
	}
	f.issue(t, keyID, signP256(t, private))

	_, err = f.keys.RevokeTeammateKey(ctx, connect.NewRequest(&identitypb.RevokeTeammateKeyRequest{ClaimId: claim, Reason: identitypb.TeammateKeyRevocationReason_TEAMMATE_KEY_REVOCATION_REASON_STOPPED}))
	requireTeammateCode(t, "a managing service saying a person stopped the key", err, connect.CodeInvalidArgument)
	_, err = owner.StopTeammateKey(ctx, connect.NewRequest(&identitypb.StopTeammateKeyRequest{TeammateId: f.agentID, KeyId: "no-such-key"}))
	requireTeammateCode(t, "stopping a key the teammate does not have", err, connect.CodeNotFound)

	pending, err := f.challenge(t, keyID)
	if err != nil {
		t.Fatalf("CreateAgentMachineChallenge: %v", err)
	}
	before := time.Now().Add(-time.Second)
	stopped, err := owner.StopTeammateKey(ctx, connect.NewRequest(&identitypb.StopTeammateKeyRequest{TeammateId: f.agentID, KeyId: keyID}))
	if err != nil || stopped.Msg.RevokedAt.AsTime().Before(before) || stopped.Msg.RevokedAt.AsTime().After(time.Now().Add(time.Second)) {
		t.Fatalf("StopTeammateKey = %+v, %v", stopped, err)
	}
	_, err = f.exchange(t, keyID, pending.ChallengeId, signP256(t, private)(pending.Message))
	requireTeammateCode(t, "a challenge issued before the key was stopped", err, connect.CodeUnauthenticated)
	_, err = f.challenge(t, keyID)
	requireTeammateCode(t, "a challenge for a stopped key", err, connect.CodeUnauthenticated)
	again, err := owner.StopTeammateKey(ctx, connect.NewRequest(&identitypb.StopTeammateKeyRequest{TeammateId: f.agentID, KeyId: keyID}))
	if err != nil || !again.Msg.RevokedAt.AsTime().Equal(stopped.Msg.RevokedAt.AsTime()) {
		t.Fatalf("stopping it again = %+v, %v; want the same time", again, err)
	}
	all, err = list(owner, &identitypb.ListTeammateKeysRequest{TeammateId: f.agentID})
	if err != nil {
		t.Fatalf("ListTeammateKeys after the stop: %v", err)
	}
	for _, key := range all.Keys {
		if isStopped := key.RevocationReason == identitypb.TeammateKeyRevocationReason_TEAMMATE_KEY_REVOCATION_REASON_STOPPED; isStopped != (key.KeyId == keyID) || isStopped != (key.RevokedAt != nil) {
			t.Fatalf("listed after the stop = %+v", key)
		}
	}
	f.issue(t, otherKey, signP256(t, otherPrivate))

	adminToken, _ := f.signedIn(t, "admin", service.RoleAdmin)
	admin := personKeyClient(f.h, adminToken)
	if listed, err := list(admin, &identitypb.ListTeammateKeysRequest{TeammateId: f.agentID}); err != nil || len(listed.Keys) != 2 {
		t.Fatalf("ListTeammateKeys(admin) = %+v, %v", listed, err)
	}
	if _, err = admin.StopTeammateKey(ctx, connect.NewRequest(&identitypb.StopTeammateKeyRequest{TeammateId: f.agentID, KeyId: otherKey})); err != nil {
		t.Fatalf("StopTeammateKey(admin): %v", err)
	}
	requireTeammateCode(t, "an exchange by a key an admin stopped", f.exchangeOnce(t, otherKey, signP256(t, otherPrivate)), connect.CodeUnauthenticated)
	if got := teammateCounter(t, f.h, "identity_teammate_keys_revoked_total", map[string]string{"schedule": "immediate"}); got != 2 {
		t.Fatalf("revoked{immediate} = %v, want the two stops", got)
	}
}

// TestTeammateKeys_StopWithTheCredentialThatRegisteredThem: revoking a
// teammate_key_manager credential stops every key it registered, with no
// call per claim, and another credential does not bring one back.
func TestTeammateKeys_StopWithTheCredentialThatRegisteredThem(t *testing.T) {
	f := newTeammateFixture(t)
	ctx := context.Background()
	private, public := p256Key(t)
	claim := f.claim("claim-leaked")
	grant := f.grant(t, f.placement(claim))
	keyID, err := f.send(f.registration(claim, public, grant))
	if err != nil {
		t.Fatalf("RegisterTeammateKey: %v", err)
	}
	second := mintTeammateCredential(t, f.h, service.CredentialKindTeammateKeyManager, "tk_second_"+f.unique)
	secondKeys := teammateKeyClient(f.h, second)
	keptPrivate, keptPublic := p256Key(t)
	keptClaim := f.claim("claim-kept")
	kept, err := secondKeys.RegisterTeammateKey(ctx, connect.NewRequest(f.registration(keptClaim, keptPublic, f.grant(t, f.placement(keptClaim)))))
	if err != nil {
		t.Fatalf("RegisterTeammateKey(second credential): %v", err)
	}
	f.issue(t, keyID, signP256(t, private))
	pending, err := f.challenge(t, keyID)
	if err != nil {
		t.Fatalf("CreateAgentMachineChallenge: %v", err)
	}

	leaked, err := f.h.Built.ProjectStore.GetProjectCredentialByPublicID(ctx, "tk_"+f.unique)
	if err != nil || leaked == nil {
		t.Fatalf("read the credential: %+v, %v", leaked, err)
	}
	if err = f.h.Built.ProjectStore.RevokeProjectCredential(ctx, f.h.ProjectID, leaked.ID, 0); err != nil {
		t.Fatalf("RevokeProjectCredential: %v", err)
	}

	_, err = f.exchange(t, keyID, pending.ChallengeId, signP256(t, private)(pending.Message))
	requireTeammateCode(t, "an exchange by a key whose registering credential is revoked", err, connect.CodeUnauthenticated)
	_, err = f.challenge(t, keyID)
	requireTeammateCode(t, "a challenge for a key whose registering credential is revoked", err, connect.CodeUnauthenticated)
	if again, err := secondKeys.RegisterTeammateKey(ctx, connect.NewRequest(f.registration(claim, public, grant))); err != nil || again.Msg.KeyId != keyID {
		t.Fatalf("the same registration under another credential: %+v, %v; want the same key id", again, err)
	}
	_, err = f.challenge(t, keyID)
	requireTeammateCode(t, "a challenge after another credential repeated the registration", err, connect.CodeUnauthenticated)
	f.issue(t, kept.Msg.KeyId, signP256(t, keptPrivate))
}

// TestTeammateKeys_HireGrantNeedsALiveSession: a hire grant is refused to a
// session the store has ended, even while this replica's session cache
// still holds it, so an access token left over from a sign-out grants
// nothing.
func TestTeammateKeys_HireGrantNeedsALiveSession(t *testing.T) {
	f := newTeammateFixture(t, func(c *config.Config) { c.SessionCacheTTLSeconds = 300 })
	ctx := context.Background()
	request := func() *connect.Request[identitypb.CreateHireGrantRequest] {
		return connect.NewRequest(&identitypb.CreateHireGrantRequest{TeammateId: f.agentID, PlacementId: "placement-1", CompanyId: "company-1"})
	}
	if _, err := f.grants.CreateHireGrant(ctx, request()); err != nil {
		t.Fatalf("CreateHireGrant from a live session: %v", err)
	}
	// Written to the store directly, as another replica's sign-out is: this
	// server's session cache is not told.
	if err := f.h.Users.RevokeSessionsForUser(ctx, f.ownerID, time.Now().UnixMilli()); err != nil {
		t.Fatalf("RevokeSessionsForUser: %v", err)
	}
	_, err := f.grants.CreateHireGrant(ctx, request())
	requireTeammateCode(t, "a hire granted from a session that has ended", err, connect.CodeFailedPrecondition)
}

// TestTeammateKeys_AClaimRevokedBeforeItsKeyNeverGetsOne: revoking a claim
// that has no key yet ends it, so a registration that arrives afterwards is
// refused.
func TestTeammateKeys_AClaimRevokedBeforeItsKeyNeverGetsOne(t *testing.T) {
	f := newTeammateFixture(t)
	claim := f.claim("claim-ended-early")
	revoked, err := f.revoke(claim, time.Time{})
	if err != nil || revoked.RevokedAt != nil {
		t.Fatalf("RevokeTeammateKey(a claim with no key) = %+v, %v", revoked, err)
	}
	_, public := p256Key(t)
	_, err = f.register(t, claim, public)
	requireTeammateCode(t, "registering a claim revoked before it had a key", err, connect.CodeFailedPrecondition)
	if _, err = f.register(t, f.claim("claim-new"), public); err != nil {
		t.Fatalf("the key pair under a new claim: %v", err)
	}
}
