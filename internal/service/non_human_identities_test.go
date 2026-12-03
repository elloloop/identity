package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/idv"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/secretcrypto"
	"github.com/elloloop/identity/pkg/totp"
)

// ── Fixture ────────────────────────────────────────────────────────────

// nonHumanIdentityFixture is a service with two people (an owner and a
// stranger), a project admin, and the purger and publisher wired, so every
// non-human identity operation can be driven and observed.
type nonHumanIdentityFixture struct {
	svc      *AuthService
	repo     *fakeRepo
	writer   *recordingAuditWriter
	purger   *fakePurger
	pub      *capturePublisher
	owner    *User
	stranger *User
	admin    *User
}

func newNonHumanIdentityFixture(t *testing.T) *nonHumanIdentityFixture {
	t.Helper()
	repo := newFakeRepo()
	writer := newRecordingAuditWriter()
	purger := &fakePurger{repo: repo}
	pub := &capturePublisher{}
	svc := newTestAuthServiceWithAudit(t, repo, writer).WithAccountPurger(purger).WithEventPublisher(pub)
	svc.cfg.NonHumanIdentitiesEnabled = true
	f := &nonHumanIdentityFixture{
		svc: svc, repo: repo, writer: writer, purger: purger, pub: pub,
		owner:    seedHuman(repo, "owner@example.com"),
		stranger: seedHuman(repo, "stranger@example.com"),
		admin:    seedHuman(repo, "admin@example.com"),
	}
	repo.mu.Lock()
	f.admin.Role = "admin"
	repo.mu.Unlock()
	return f
}

// nonHumanIdentityCapContext is a request context whose project caps the
// identities one owner holds at n.
func nonHumanIdentityCapContext(n int) context.Context {
	return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		EmailDelivery:      testHostMail,
		NonHumanIdentities: ProjectNonHumanIdentitiesConfig{MaxPerOwner: n},
	}))
}

// seedHuman seeds an active human account.
func seedHuman(repo *fakeRepo, email string) *User {
	u := seedUser(repo, email, "", StatusActive)
	repo.mu.Lock()
	u.Kind = UserKindHuman
	repo.mu.Unlock()
	return u
}

// seedNonHumanIdentity seeds an active non-human identity owned by ownerID.
func seedNonHumanIdentity(repo *fakeRepo, ownerID string) *User {
	u := seedUser(repo, "", "", StatusActive)
	repo.mu.Lock()
	u.Kind, u.OwnerUserID, u.Name = UserKindNonHuman, ownerID, "Helper"
	repo.mu.Unlock()
	return u
}

// forceNonHumanIdentity turns a seeded account into a non-human identity owned
// by ownerID while keeping whatever credential it holds: the corrupt row the
// sign-in refusal exists for, since no API path attaches a credential to a
// non-human identity.
func forceNonHumanIdentity(repo *fakeRepo, u *User, ownerID string) {
	repo.mu.Lock()
	defer repo.mu.Unlock()
	stored := repo.users[u.ID]
	stored.Kind, stored.OwnerUserID = UserKindNonHuman, ownerID
}

func (f *nonHumanIdentityFixture) setStatus(id, status string) {
	f.repo.mu.Lock()
	defer f.repo.mu.Unlock()
	f.repo.users[id].Status = status
}

// liveSessions reports whether userID holds a live session or a refresh
// token.
func liveSessions(repo *fakeRepo, userID string) bool {
	repo.mu.Lock()
	defer repo.mu.Unlock()
	for _, s := range repo.sessions {
		if s.UserID == userID && s.RevokedAtMs == 0 {
			return true
		}
	}
	for _, rt := range repo.refreshTokens {
		if rt.UserID == userID {
			return true
		}
	}
	return false
}

// ── Kind and claim ─────────────────────────────────────────────────────

func TestUser_IsNonHumanIdentity(t *testing.T) {
	var nilUser *User
	assert.False(t, nilUser.IsNonHumanIdentity())
	assert.False(t, (&User{}).IsNonHumanIdentity())
	assert.False(t, (&User{Kind: UserKindHuman}).IsNonHumanIdentity())
	assert.True(t, (&User{Kind: UserKindNonHuman}).IsNonHumanIdentity())
}

// ── CreateNonHumanIdentity ────────────────────────────────────────────────────────

func TestCreateNonHumanIdentity_OwnedByCaller(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()

	nonHumanIdentity, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "203.0.113.1", "ua"), "  Research helper ", "https://cdn.example.com/a.png", "", "")
	require.NoError(t, err)
	assert.True(t, nonHumanIdentity.IsNonHumanIdentity())
	assert.Equal(t, f.owner.ID, nonHumanIdentity.OwnerUserID)
	assert.Equal(t, "Research helper", nonHumanIdentity.Name)
	assert.Equal(t, "https://cdn.example.com/a.png", nonHumanIdentity.AvatarURL)
	assert.Equal(t, "member", nonHumanIdentity.Role)
	assert.Equal(t, StatusActive, nonHumanIdentity.Status)

	stored, err := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.True(t, stored.IsNonHumanIdentity())
	assert.Empty(t, stored.Email, "a non-human identity holds no address")
	assert.Empty(t, stored.Username, "a non-human identity holds no username")
	assert.Empty(t, stored.PasswordHash, "a non-human identity holds no password")

	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityCreated), f.owner.ID, nonHumanIdentity.ID))
	evs := f.pub.all()
	require.Len(t, evs, 1)
	assert.Equal(t, events.EventUserCreated, evs[0].Type)
	assert.Equal(t, UserKindNonHuman, evs[0].User.Kind)
	assert.Equal(t, f.owner.ID, evs[0].User.OwnerUserID)
}

func TestCreateNonHumanIdentity_Validation(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	for _, tc := range []struct{ name, nonHumanIdentityName, avatar string }{
		{"empty_name", "  ", ""},
		{"long_name", strings.Repeat("é", nonHumanIdentityNameMaxRunes+1), ""},
		{"relative_avatar", "A", "/a.png"},
		{"http_avatar", "A", "http://example.com/a.png"},
		{"script_avatar", "A", "javascript:alert(1)"},
		{"long_avatar", "A", "https://example.com/" + strings.Repeat("a", nonHumanIdentityAvatarURLMaxBytes)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), tc.nonHumanIdentityName, tc.avatar, "", "")
			require.ErrorIs(t, err, ErrInvalidArgument)
		})
	}
	n, err := f.repo.CountUsers(ctx, UserListFilter{Kinds: UserKindsNonHuman, OwnerUserID: f.owner.ID})
	require.NoError(t, err)
	assert.Zero(t, n, "a refused create writes nothing")
}

func TestCreateNonHumanIdentity_ForAnotherOwner(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()

	_, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), "A", "", f.owner.ID, "")
	require.ErrorIs(t, err, ErrPermissionDenied, "only an admin names another owner")

	nonHumanIdentity, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), "A", "", f.owner.ID, "")
	require.NoError(t, err)
	assert.Equal(t, f.owner.ID, nonHumanIdentity.OwnerUserID)

	// The named owner must be an active human.
	f.setStatus(f.stranger.ID, StatusDeactivated)
	for _, owner := range []string{nonHumanIdentity.ID, f.stranger.ID, "no-such-user"} {
		_, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), "A", "", owner, "")
		require.ErrorIs(t, err, ErrInvalidArgument, owner)
	}
}

func TestCreateNonHumanIdentity_RefusedCallers(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	anon := seedUser(f.repo, "", "", StatusActive)
	anon.IsAnonymous = true

	_, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller("", SessionSignIn{}, "", ""), "A", "", "", "")
	require.ErrorIs(t, err, ErrUnauthenticated)
	for _, caller := range []string{nonHumanIdentity.ID, anon.ID, "no-such-user"} {
		_, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(caller, SessionSignIn{}, "", ""), "A", "", "", "")
		require.ErrorIs(t, err, ErrPermissionDenied, caller)
	}
	f.setStatus(f.stranger.ID, StatusDeactivated)
	_, err = f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), "A", "", "", "")
	require.ErrorIs(t, err, ErrAccountNotActive)
}

// A new identity is a member, and no account makes a role above its own: a
// guest makes none, and the refusal is audited and leaves nothing behind.
func TestCreateNonHumanIdentity_AGuestMakesNone(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	f.repo.mu.Lock()
	f.stranger.Role = roleGuest
	f.repo.mu.Unlock()

	_, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), "A", "", "", "")
	require.ErrorIs(t, err, ErrPermissionDenied)
	assert.Equal(t, 1, f.writer.countByEventTypeAndDetail(string(audit.EventNonHumanIdentityCreated), "step", "below_member"))
	owned, err := f.svc.ListNonHumanIdentities(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), "")
	require.NoError(t, err)
	assert.Empty(t, owned)

	made, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "A", "", "", "")
	require.NoError(t, err)
	assert.Equal(t, RoleMember, made.Role, "a member makes a member identity")
}

func TestCreateNonHumanIdentity_PerOwnerCap(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := nonHumanIdentityCapContext(2)

	for range 2 {
		_, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "A", "", "", "")
		require.NoError(t, err)
	}
	_, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "A", "", "", "")
	require.ErrorIs(t, err, ErrNonHumanIdentityLimitReached)
	assert.Equal(t, 1, f.writer.countByEventTypeAndDetail(string(audit.EventNonHumanIdentityCreated), "step", "limit_reached"))

	// Another owner's capacity is their own.
	_, err = f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), "A", "", "", "")
	require.NoError(t, err)
}

// With the switch off (the default), every non-human identity operation
// answers ErrNonHumanIdentitiesDisabled before reading anything, whoever
// calls.
func TestNonHumanIdentityOps_DisabledByDefault(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	f.svc.cfg.NonHumanIdentitiesEnabled = false
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)

	_, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "A", "", "", "")
	require.ErrorIs(t, err, ErrNonHumanIdentitiesDisabled)
	_, err = f.svc.ListNonHumanIdentities(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), f.owner.ID)
	require.ErrorIs(t, err, ErrNonHumanIdentitiesDisabled)
	for _, op := range allNonHumanIdentityOps() {
		for _, caller := range []string{f.owner.ID, f.admin.ID, ""} {
			require.ErrorIs(t, op.call(f, caller, nonHumanIdentity.ID), ErrNonHumanIdentitiesDisabled, op.name)
		}
	}
	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	require.NotNil(t, stored)
	assert.Equal(t, StatusActive, stored.Status)
	assert.Empty(t, f.purger.calls)
}

// ── The guard: owner or admin, uniform refusal ─────────────────────────

type nonHumanIdentityOpCase struct {
	name string
	call func(f *nonHumanIdentityFixture, caller, nonHumanIdentityID string) error
}

func allNonHumanIdentityOps() []nonHumanIdentityOpCase {
	ctx := context.Background()
	return []nonHumanIdentityOpCase{
		{"update", func(f *nonHumanIdentityFixture, c, a string) error {
			_, err := f.svc.UpdateNonHumanIdentity(ctx, HumanCaller(c, SessionSignIn{}, "", ""), a, "Renamed", "")
			return err
		}},
		{"transfer", func(f *nonHumanIdentityFixture, c, a string) error {
			_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(c, SessionSignIn{}, "", ""), a, f.admin.ID)
			return err
		}},
		{"cancel_transfer", func(f *nonHumanIdentityFixture, c, a string) error {
			_, err := f.svc.CancelNonHumanIdentityTransfer(ctx, HumanCaller(c, SessionSignIn{}, "", ""), a)
			return err
		}},
		{"deactivate", func(f *nonHumanIdentityFixture, c, a string) error {
			return f.svc.DeactivateNonHumanIdentity(ctx, HumanCaller(c, SessionSignIn{}, "", ""), a, "")
		}},
		{"reactivate", func(f *nonHumanIdentityFixture, c, a string) error {
			return f.svc.ReactivateNonHumanIdentity(ctx, HumanCaller(c, SessionSignIn{}, "", ""), a)
		}},
		{"delete", func(f *nonHumanIdentityFixture, c, a string) error {
			return f.svc.DeleteNonHumanIdentity(ctx, HumanCaller(c, SessionSignIn{}, "", ""), a)
		}},
	}
}

// A caller who is neither the owner nor an admin gets the identical refusal
// whether the id names that non-human identity, a human, or nothing, and the
// refusal changes nothing.
func TestNonHumanIdentityOps_StrangerRefusedUniformly(t *testing.T) {
	for _, op := range allNonHumanIdentityOps() {
		t.Run(op.name, func(t *testing.T) {
			f := newNonHumanIdentityFixture(t)
			nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
			var msgs []string
			for _, target := range []string{nonHumanIdentity.ID, f.owner.ID, "no-such-user"} {
				err := op.call(f, f.stranger.ID, target)
				require.ErrorIs(t, err, ErrPermissionDenied, target)
				msgs = append(msgs, err.Error())
			}
			assert.Equal(t, msgs[0], msgs[1])
			assert.Equal(t, msgs[0], msgs[2])

			stored, _ := f.repo.GetUser(context.Background(), nonHumanIdentity.ID)
			require.NotNil(t, stored)
			assert.Equal(t, "Helper", stored.Name)
			assert.Equal(t, f.owner.ID, stored.OwnerUserID)
			assert.Equal(t, StatusActive, stored.Status)
			assert.Empty(t, f.purger.calls)
		})
	}
}

func TestNonHumanIdentityOps_OwnerAndAdminAdmitted(t *testing.T) {
	for _, op := range allNonHumanIdentityOps() {
		for _, who := range []string{"owner", "admin"} {
			t.Run(op.name+"/"+who, func(t *testing.T) {
				f := newNonHumanIdentityFixture(t)
				nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
				caller := f.owner.ID
				if who == "admin" {
					caller = f.admin.ID
				}
				if op.name == "reactivate" {
					// Only a deactivated identity can be reactivated.
					f.setStatus(nonHumanIdentity.ID, StatusDeactivated)
				}
				require.NoError(t, op.call(f, caller, nonHumanIdentity.ID))
			})
		}
	}
}

// A non-human identity may not manage non-human identities, its own sibling
// included.
func TestNonHumanIdentityOps_NonHumanIdentityCallerRefused(t *testing.T) {
	for _, op := range allNonHumanIdentityOps() {
		t.Run(op.name, func(t *testing.T) {
			f := newNonHumanIdentityFixture(t)
			nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
			sibling := seedNonHumanIdentity(f.repo, f.owner.ID)
			require.ErrorIs(t, op.call(f, sibling.ID, nonHumanIdentity.ID), ErrPermissionDenied)
		})
	}
}

func TestNonHumanIdentityOps_InputErrors(t *testing.T) {
	for _, op := range allNonHumanIdentityOps() {
		t.Run(op.name, func(t *testing.T) {
			f := newNonHumanIdentityFixture(t)
			require.ErrorIs(t, op.call(f, "", "x"), ErrUnauthenticated)
			require.ErrorIs(t, op.call(f, f.owner.ID, "  "), ErrInvalidArgument)
		})
	}
}

// ── ListNonHumanIdentities ─────────────────────────────────────────────────────────

func TestListNonHumanIdentities(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	a1 := seedNonHumanIdentity(f.repo, f.owner.ID)
	a2 := seedNonHumanIdentity(f.repo, f.owner.ID)
	seedNonHumanIdentity(f.repo, f.stranger.ID)

	got, err := f.svc.ListNonHumanIdentities(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{a1.ID, a2.ID}, idsOf(got))

	_, err = f.svc.ListNonHumanIdentities(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), f.owner.ID)
	require.ErrorIs(t, err, ErrPermissionDenied)

	got, err = f.svc.ListNonHumanIdentities(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), f.owner.ID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{a1.ID, a2.ID}, idsOf(got))

	// An admin finds the non-human identities a deleted owner left behind.
	require.NoError(t, f.repo.DeleteUser(ctx, f.owner.ID))
	got, err = f.svc.ListNonHumanIdentities(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), f.owner.ID)
	require.NoError(t, err)
	assert.Len(t, got, 2)

	_, err = f.svc.ListNonHumanIdentities(ctx, HumanCaller("", SessionSignIn{}, "", ""), "")
	require.ErrorIs(t, err, ErrUnauthenticated)
	_, err = f.svc.ListNonHumanIdentities(ctx, HumanCaller(a1.ID, SessionSignIn{}, "", ""), "")
	require.ErrorIs(t, err, ErrPermissionDenied)
}

// Listing another owner's non-human identities is recorded, and so is a
// refusal; listing one's own is not.
func TestListNonHumanIdentities_Audited(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	seedNonHumanIdentity(f.repo, f.owner.ID)

	_, err := f.svc.ListNonHumanIdentities(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "")
	require.NoError(t, err)
	assert.Zero(t, f.writer.countByEventType(string(audit.EventNonHumanIdentitiesListed)))

	_, err = f.svc.ListNonHumanIdentities(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), f.owner.ID)
	require.NoError(t, err)
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentitiesListed), f.admin.ID, f.owner.ID))

	_, err = f.svc.ListNonHumanIdentities(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), f.owner.ID)
	require.ErrorIs(t, err, ErrPermissionDenied)
	assert.Equal(t, 1, f.writer.countByEventTypeAndDetail(string(audit.EventNonHumanIdentitiesListed), "step", "not_permitted"))
}

// An owner can hold more non-human identities than one page (a merge can carry
// them past the cap); listing reaches every one.
func TestListNonHumanIdentities_PagesThroughEveryNonHumanIdentity(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	n := MaxUserListLimit + 1
	for range n {
		seedNonHumanIdentity(f.repo, f.owner.ID)
	}
	got, err := f.svc.ListNonHumanIdentities(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "")
	require.NoError(t, err)
	assert.Len(t, got, n)
}

func idsOf(us []*User) []string {
	out := make([]string, 0, len(us))
	for _, u := range us {
		out = append(out, u.ID)
	}
	return out
}

// ── UpdateNonHumanIdentity ────────────────────────────────────────────────────────

func TestUpdateNonHumanIdentity_ReplacesNameAndAvatar(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	f.repo.mu.Lock()
	f.repo.users[nonHumanIdentity.ID].AvatarURL = "https://cdn.example.com/old.png"
	f.repo.mu.Unlock()

	got, err := f.svc.UpdateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, "Renamed", "")
	require.NoError(t, err)
	assert.Equal(t, "Renamed", got.Name)
	assert.Empty(t, got.AvatarURL, "both fields are replaced, so an empty avatar clears it")
	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, "Renamed", stored.Name)
	assert.Empty(t, stored.AvatarURL)

	_, err = f.svc.UpdateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, "", "")
	require.ErrorIs(t, err, ErrInvalidArgument)
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityUpdated), f.owner.ID, nonHumanIdentity.ID))
}

// ── TransferNonHumanIdentity ──────────────────────────────────────────────────────

// A transfer is an offer: the non-human identity stays with its owner, usable
// under their standing, until the recipient accepts.
func TestTransferNonHumanIdentity_IsAnOffer(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	seedChildSession(t, f.repo, nonHumanIdentity.ID)

	got, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.stranger.ID)
	require.NoError(t, err)
	assert.Equal(t, f.owner.ID, got.OwnerUserID)
	assert.Equal(t, f.stranger.ID, got.PendingOwnerUserID)
	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, f.owner.ID, stored.OwnerUserID, "ownership waits for the recipient")
	assert.Equal(t, f.stranger.ID, stored.PendingOwnerUserID)
	assert.True(t, liveSessions(f.repo, nonHumanIdentity.ID), "an offer leaves the non-human identity's sessions alone")
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityTransferRequested), f.owner.ID, nonHumanIdentity.ID))
	assert.Zero(t, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityTransferred), f.owner.ID, nonHumanIdentity.ID))

	// The owner still manages it; the recipient does not yet.
	_, err = f.svc.UpdateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, "Still mine", "")
	require.NoError(t, err)
	_, err = f.svc.UpdateNonHumanIdentity(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, "Mine", "")
	require.ErrorIs(t, err, ErrPermissionDenied)

	// To the current owner: a no-op that leaves the offer standing.
	_, err = f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.owner.ID)
	require.NoError(t, err)
	stored, _ = f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, f.stranger.ID, stored.PendingOwnerUserID)
}

func TestAcceptNonHumanIdentityTransfer(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	seedChildSession(t, f.repo, nonHumanIdentity.ID)
	_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.stranger.ID)
	require.NoError(t, err)

	incoming, err := f.svc.ListIncomingNonHumanIdentityTransfers(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""))
	require.NoError(t, err)
	require.Len(t, incoming, 1)
	assert.Equal(t, nonHumanIdentity.ID, incoming[0].ID)

	got, err := f.svc.AcceptNonHumanIdentityTransfer(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
	require.NoError(t, err)
	assert.Equal(t, f.stranger.ID, got.OwnerUserID)
	assert.Empty(t, got.PendingOwnerUserID)
	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, f.stranger.ID, stored.OwnerUserID)
	assert.Empty(t, stored.PendingOwnerUserID)
	assert.False(t, liveSessions(f.repo, nonHumanIdentity.ID), "an accepted transfer ends the non-human identity's sessions")
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityTransferred), f.stranger.ID, nonHumanIdentity.ID))

	incoming, err = f.svc.ListIncomingNonHumanIdentityTransfers(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""))
	require.NoError(t, err)
	assert.Empty(t, incoming)

	// The previous owner has lost it; accepting again is refused.
	_, err = f.svc.UpdateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, "Mine", "")
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, err = f.svc.AcceptNonHumanIdentityTransfer(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
	require.ErrorIs(t, err, ErrPermissionDenied)
}

// Only the recipient may answer an offer; everyone else, a project admin
// and the owner included, gets the uniform refusal, and nothing changes.
func TestNonHumanIdentityTransferAnswer_OnlyTheRecipient(t *testing.T) {
	answers := map[string]func(f *nonHumanIdentityFixture, caller, nonHumanIdentityID string) error{
		"accept": func(f *nonHumanIdentityFixture, c, a string) error {
			_, err := f.svc.AcceptNonHumanIdentityTransfer(context.Background(), HumanCaller(c, SessionSignIn{}, "", ""), a)
			return err
		},
		"decline": func(f *nonHumanIdentityFixture, c, a string) error {
			_, err := f.svc.DeclineNonHumanIdentityTransfer(context.Background(), HumanCaller(c, SessionSignIn{}, "", ""), a)
			return err
		},
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			f := newNonHumanIdentityFixture(t)
			ctx := context.Background()
			nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
			unoffered := seedNonHumanIdentity(f.repo, f.owner.ID)
			sibling := seedNonHumanIdentity(f.repo, f.owner.ID)
			_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.stranger.ID)
			require.NoError(t, err)

			var msgs []string
			for _, tc := range []struct{ caller, target string }{
				{f.owner.ID, nonHumanIdentity.ID},
				{f.admin.ID, nonHumanIdentity.ID},
				{sibling.ID, nonHumanIdentity.ID},
				{f.stranger.ID, unoffered.ID},
				{f.stranger.ID, f.owner.ID},
				{f.stranger.ID, "no-such-user"},
			} {
				err := answer(f, tc.caller, tc.target)
				require.ErrorIs(t, err, ErrPermissionDenied, tc)
				msgs = append(msgs, err.Error())
			}
			for _, m := range msgs[1:] {
				assert.Equal(t, msgs[0], m)
			}
			require.ErrorIs(t, answer(f, "", nonHumanIdentity.ID), ErrUnauthenticated)
			require.ErrorIs(t, answer(f, f.stranger.ID, " "), ErrInvalidArgument)

			stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
			assert.Equal(t, f.owner.ID, stored.OwnerUserID)
			assert.Equal(t, f.stranger.ID, stored.PendingOwnerUserID)
		})
	}
}

func TestDeclineNonHumanIdentityTransfer(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.stranger.ID)
	require.NoError(t, err)

	got, err := f.svc.DeclineNonHumanIdentityTransfer(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
	require.NoError(t, err)
	assert.Equal(t, f.owner.ID, got.OwnerUserID)
	assert.Empty(t, got.PendingOwnerUserID)
	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, f.owner.ID, stored.OwnerUserID)
	assert.Empty(t, stored.PendingOwnerUserID)
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityTransferDeclined), f.stranger.ID, nonHumanIdentity.ID))

	_, err = f.svc.AcceptNonHumanIdentityTransfer(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
	require.ErrorIs(t, err, ErrPermissionDenied, "a declined offer cannot be accepted")
}

func TestCancelNonHumanIdentityTransfer(t *testing.T) {
	for _, who := range []string{"owner", "admin"} {
		t.Run(who, func(t *testing.T) {
			f := newNonHumanIdentityFixture(t)
			ctx := context.Background()
			nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
			_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.stranger.ID)
			require.NoError(t, err)
			caller := f.owner.ID
			if who == "admin" {
				caller = f.admin.ID
			}

			got, err := f.svc.CancelNonHumanIdentityTransfer(ctx, HumanCaller(caller, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
			require.NoError(t, err)
			assert.Empty(t, got.PendingOwnerUserID)
			stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
			assert.Equal(t, f.owner.ID, stored.OwnerUserID)
			assert.Empty(t, stored.PendingOwnerUserID)
			assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityTransferCancelled), caller, nonHumanIdentity.ID))

			_, err = f.svc.AcceptNonHumanIdentityTransfer(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
			require.ErrorIs(t, err, ErrPermissionDenied, "a cancelled offer cannot be accepted")
			// Cancelling again: nothing pending, the non-human identity comes
			// back as it is.
			_, err = f.svc.CancelNonHumanIdentityTransfer(ctx, HumanCaller(caller, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
			require.NoError(t, err)
		})
	}
}

// A new offer replaces a pending one: the first recipient can no longer
// accept.
func TestTransferNonHumanIdentity_ReplacesAPendingOffer(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.stranger.ID)
	require.NoError(t, err)
	_, err = f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.admin.ID)
	require.NoError(t, err)

	_, err = f.svc.AcceptNonHumanIdentityTransfer(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
	require.ErrorIs(t, err, ErrPermissionDenied)
	got, err := f.svc.AcceptNonHumanIdentityTransfer(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
	require.NoError(t, err)
	assert.Equal(t, f.admin.ID, got.OwnerUserID)
}

// An offer authorized against an owner the non-human identity no longer has
// (an earlier offer accepted in between) is refused, not planted on the new
// owner's non-human identity; so is an orphan reassignment that raced a change
// of owner.
func TestTransferNonHumanIdentity_OwnerChangedSinceReadRefused(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	stale, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	staleCopy := *stale
	_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.stranger.ID)
	require.NoError(t, err)
	_, err = f.svc.AcceptNonHumanIdentityTransfer(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
	require.NoError(t, err)

	_, err = f.svc.setNonHumanIdentityOwnership(ctx, nonHumanIdentityOpTransferRequest, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), &staleCopy, staleCopy.OwnerUserID, f.admin.ID, f.svc.nowMs())
	require.ErrorIs(t, err, ErrPermissionDenied)
	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, f.stranger.ID, stored.OwnerUserID)
	assert.Empty(t, stored.PendingOwnerUserID, "no offer the new owner did not make")

	_, err = f.svc.reassignOrphanNonHumanIdentity(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), &staleCopy, f.admin.ID)
	require.ErrorIs(t, err, ErrPermissionDenied)
	stored, _ = f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, f.stranger.ID, stored.OwnerUserID)
}

// An answer lands only on the offer it read: an offer withdrawn between the
// read and the write is refused, not applied.
func TestAcceptNonHumanIdentityTransfer_StaleOfferRefused(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.stranger.ID)
	require.NoError(t, err)
	stale, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	staleCopy := *stale
	_, err = f.svc.CancelNonHumanIdentityTransfer(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
	require.NoError(t, err)

	_, err = f.svc.settleNonHumanIdentityTransfer(ctx, nonHumanIdentityOpTransfer, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), &staleCopy, true, f.svc.nowMs())
	require.ErrorIs(t, err, ErrPermissionDenied)
	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, f.owner.ID, stored.OwnerUserID)
}

func TestTransferNonHumanIdentity_RecipientMustBeEligible(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	other := seedNonHumanIdentity(f.repo, f.owner.ID)
	inactive := seedHuman(f.repo, "inactive@example.com")
	f.setStatus(inactive.ID, StatusDeactivated)
	anon := seedUser(f.repo, "", "", StatusActive)
	anon.IsAnonymous = true
	merged := seedHuman(f.repo, "merged@example.com")
	merged.MergedIntoUserID = f.stranger.ID

	for _, to := range []string{other.ID, inactive.ID, anon.ID, merged.ID, "no-such-user"} {
		_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, to)
		require.ErrorIs(t, err, ErrInvalidArgument, to)
	}
	_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, " ")
	require.ErrorIs(t, err, ErrInvalidArgument)

	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, f.owner.ID, stored.OwnerUserID, "a refused transfer changes nothing")
}

// The recipient's cap is checked when they accept, not when the offer is
// made: their count can change in between.
func TestAcceptNonHumanIdentityTransfer_RespectsRecipientCap(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := nonHumanIdentityCapContext(1)
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	held := seedNonHumanIdentity(f.repo, f.stranger.ID)

	_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.stranger.ID)
	require.NoError(t, err, "the offer is not capped")
	_, err = f.svc.AcceptNonHumanIdentityTransfer(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
	require.ErrorIs(t, err, ErrNonHumanIdentityLimitReached)
	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, f.owner.ID, stored.OwnerUserID)
	assert.Equal(t, f.stranger.ID, stored.PendingOwnerUserID, "a capped accept leaves the offer to retry")

	require.NoError(t, f.svc.DeleteNonHumanIdentity(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), held.ID))
	_, err = f.svc.AcceptNonHumanIdentityTransfer(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID)
	require.NoError(t, err)
}

// An orphan (its owner no longer exists) has nobody to hand it over, so a
// project admin's transfer takes effect at once, under the recipient's cap.
func TestTransferNonHumanIdentity_OrphanReassignedByAdmin(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	seedChildSession(t, f.repo, nonHumanIdentity.ID)
	require.NoError(t, f.repo.DeleteUser(ctx, f.owner.ID))

	got, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.stranger.ID)
	require.NoError(t, err)
	assert.Equal(t, f.stranger.ID, got.OwnerUserID)
	assert.Empty(t, got.PendingOwnerUserID)
	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, f.stranger.ID, stored.OwnerUserID)
	assert.Empty(t, stored.PendingOwnerUserID)
	assert.False(t, liveSessions(f.repo, nonHumanIdentity.ID))
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityTransferred), f.admin.ID, nonHumanIdentity.ID))
}

func TestTransferNonHumanIdentity_OrphanRespectsRecipientCap(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := nonHumanIdentityCapContext(1)
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	seedNonHumanIdentity(f.repo, f.stranger.ID)
	require.NoError(t, f.repo.DeleteUser(ctx, f.owner.ID))

	_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.stranger.ID)
	require.ErrorIs(t, err, ErrNonHumanIdentityLimitReached)
	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, f.owner.ID, stored.OwnerUserID)
}

// A non-human identity whose owner is suspended is not an orphan: the owner
// exists and may come back, so an admin's transfer is still an offer.
func TestTransferNonHumanIdentity_SuspendedOwnerIsNotAnOrphan(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	f.setStatus(f.owner.ID, StatusDeactivated)

	got, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, f.stranger.ID)
	require.NoError(t, err)
	assert.Equal(t, f.owner.ID, got.OwnerUserID)
	assert.Equal(t, f.stranger.ID, got.PendingOwnerUserID)
}

// A merge re-points the offers made to the merged-away account at the
// survivor, and drops every offer that would leave a non-human identity
// offered to its own owner.
func TestAccountMerge_RepointsPendingTransfers(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	toOther := seedNonHumanIdentity(f.repo, f.owner.ID)
	ownedBySurvivor := seedNonHumanIdentity(f.repo, f.admin.ID)
	ownedByOther := seedNonHumanIdentity(f.repo, f.stranger.ID)
	_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), ownedByOther.ID, f.admin.ID)
	require.NoError(t, err)
	_, err = f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), toOther.ID, f.stranger.ID)
	require.NoError(t, err)
	_, err = f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), ownedBySurvivor.ID, f.stranger.ID)
	require.NoError(t, err)

	require.NoError(t, f.repo.ApplyAccountMerge(ctx, AccountMerge{SurvivorID: f.admin.ID, OtherID: f.stranger.ID, NonHumanIdentitiesMax: 25, AtMs: 1}))
	stored, _ := f.repo.GetUser(ctx, toOther.ID)
	assert.Equal(t, f.admin.ID, stored.PendingOwnerUserID)
	stored, _ = f.repo.GetUser(ctx, ownedBySurvivor.ID)
	assert.Empty(t, stored.PendingOwnerUserID)
	stored, _ = f.repo.GetUser(ctx, ownedByOther.ID)
	assert.Equal(t, f.admin.ID, stored.OwnerUserID)
	assert.Empty(t, stored.PendingOwnerUserID, "the retired account's offer to the survivor is moot")
}

// ── Deactivate / reactivate / delete ───────────────────────────────────

func TestDeactivateAndReactivateNonHumanIdentity(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	seedChildSession(t, f.repo, nonHumanIdentity.ID)

	require.NoError(t, f.svc.DeactivateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, "paused"))
	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, StatusDeactivated, stored.Status)
	assert.False(t, liveSessions(f.repo, nonHumanIdentity.ID))
	// Idempotent.
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, "paused"))

	require.NoError(t, f.svc.ReactivateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID))
	stored, _ = f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, StatusActive, stored.Status)
	// An active identity is refused, as ReactivateUser refuses an active
	// user, and nothing is written: no change to the account, no event, no
	// audit record.
	updatedAt, published, audited := stored.UpdatedAt, len(f.pub.all()), f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityReactivated), f.owner.ID, nonHumanIdentity.ID)
	require.ErrorIs(t, f.svc.ReactivateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID), ErrAccountNotDeactivated)
	stored, _ = f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Equal(t, StatusActive, stored.Status)
	assert.Equal(t, updatedAt, stored.UpdatedAt)
	assert.Len(t, f.pub.all(), published)
	assert.Equal(t, audited, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityReactivated), f.owner.ID, nonHumanIdentity.ID))

	// Another state is refused, not overwritten.
	f.setStatus(nonHumanIdentity.ID, StatusPendingDeletion)
	require.ErrorIs(t, f.svc.DeactivateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID, ""), ErrAccountNotActive)
	require.ErrorIs(t, f.svc.ReactivateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID), ErrAccountNotActive)

	types := make([]events.EventType, 0)
	for _, e := range f.pub.all() {
		types = append(types, e.Type)
	}
	assert.Equal(t, []events.EventType{events.EventUserDeactivated, events.EventUserUpdated}, types)
}

func TestDeleteNonHumanIdentity_DelegatesToThePurger(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)

	require.NoError(t, f.svc.DeleteNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), nonHumanIdentity.ID))
	assert.Equal(t, []string{f.owner.ID + "->" + nonHumanIdentity.ID}, f.purger.calls)
	stored, _ := f.repo.GetUser(ctx, nonHumanIdentity.ID)
	assert.Nil(t, stored)
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityDeleted), f.owner.ID, nonHumanIdentity.ID))

	f.svc.purger = nil
	other := seedNonHumanIdentity(f.repo, f.owner.ID)
	require.ErrorIs(t, f.svc.DeleteNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), other.ID), ErrServiceUnavailable)
}

// ── Sessions: a non-human identity holds none ──────────────────────────────────────

// nonHumanIdentityAccessScope is a resolved project with the given access
// config.
func nonHumanIdentityAccessScope(t *testing.T, cfg ProjectAccessConfig) context.Context {
	t.Helper()
	access, err := NewProjectAccessConfig(cfg)
	require.NoError(t, err)
	return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: "project-a", Access: access}))
}

// plantNonHumanIdentityRefreshToken stores the refresh token and the session a
// corrupt or pre-upgrade row would leave a non-human identity, and returns the
// raw token and the session id.
func plantNonHumanIdentityRefreshToken(t *testing.T, f *nonHumanIdentityFixture, nonHumanIdentity *User, tag string) (string, string) {
	t.Helper()
	ctx := context.Background()
	raw, sid := "planted-refresh-"+tag, "planted-sid-"+tag
	_, err := f.repo.CreateSession(ctx, &SessionRecord{UserID: nonHumanIdentity.ID, SID: sid})
	require.NoError(t, err)
	_, err = f.repo.CreateRefreshToken(ctx, &RefreshTokenRecord{
		UserID: nonHumanIdentity.ID, TokenHash: hashRefreshToken(raw), SID: sid,
		ExpiresAt: f.svc.nowMs() + time.Hour.Milliseconds(),
	})
	require.NoError(t, err)
	return raw, sid
}

// A non-human identity never holds a refresh-token session, and what a human's
// session is judged by changes nothing about that: its owner's standing no
// longer reaches its sessions (ADR-0025 §9), and the project's access mode and
// the deployment's verification gates judge humans. The issue chokepoint
// refuses it, and a refresh token found on its row renews nothing and ends the
// session it backed, in every case.
func TestNonHumanIdentitySession_NeverIssued(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(f *nonHumanIdentityFixture, nonHumanIdentity *User) context.Context
	}{
		{"owner_in_standing", func(*nonHumanIdentityFixture, *User) context.Context { return context.Background() }},
		{"owner_deactivated", func(f *nonHumanIdentityFixture, _ *User) context.Context {
			f.setStatus(f.owner.ID, StatusDeactivated)
			return context.Background()
		}},
		{"owner_pending_deletion", func(f *nonHumanIdentityFixture, _ *User) context.Context {
			f.setStatus(f.owner.ID, StatusPendingDeletion)
			return context.Background()
		}},
		{"owner_deleted", func(f *nonHumanIdentityFixture, _ *User) context.Context {
			require.NoError(t, f.repo.DeleteUser(context.Background(), f.owner.ID))
			return context.Background()
		}},
		{"owner_merged", func(f *nonHumanIdentityFixture, _ *User) context.Context {
			f.repo.mu.Lock()
			f.repo.users[f.owner.ID].MergedIntoUserID = f.stranger.ID
			f.repo.mu.Unlock()
			return context.Background()
		}},
		{"no_owner", func(f *nonHumanIdentityFixture, nonHumanIdentity *User) context.Context {
			f.repo.mu.Lock()
			f.repo.users[nonHumanIdentity.ID].OwnerUserID = ""
			f.repo.mu.Unlock()
			return context.Background()
		}},
		{"owner_email_unverified_where_verification_required", func(f *nonHumanIdentityFixture, _ *User) context.Context {
			f.svc.cfg.AuthRequireVerifiedEmail = true
			return context.Background()
		}},
		{"owner_unverified_where_identity_verification_required", func(f *nonHumanIdentityFixture, _ *User) context.Context {
			f.svc.cfg.IDVRequired = true
			return context.Background()
		}},
		{"owner_listed_in_allowlist", func(f *nonHumanIdentityFixture, _ *User) context.Context {
			return nonHumanIdentityAccessScope(t, ProjectAccessConfig{Mode: AccessModeAllowlist, AllowedEmails: []string{"owner@example.com"}})
		}},
		{"owner_not_listed_in_allowlist", func(f *nonHumanIdentityFixture, _ *User) context.Context {
			return nonHumanIdentityAccessScope(t, ProjectAccessConfig{Mode: AccessModeAllowlist, AllowedEmails: []string{"stranger@example.com"}})
		}},
		{"project_closed", func(f *nonHumanIdentityFixture, _ *User) context.Context {
			return nonHumanIdentityAccessScope(t, ProjectAccessConfig{Mode: AccessModeClosed})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newNonHumanIdentityFixture(t)
			f.svc.cfg.RevocationMode = config.RevocationModeSession
			nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
			ctx := tc.setup(f, nonHumanIdentity)

			_, _, err := f.svc.issueTokensWithSessionStart(ctx, nonHumanIdentity, "", "", sessionGateRefresh, 0, 0, 0, "", "", credentialEnrollment{})
			require.ErrorIs(t, err, ErrNonHumanIdentitySignIn)
			assert.False(t, liveSessions(f.repo, nonHumanIdentity.ID), "a refused issue writes no session material")

			raw, sid := plantNonHumanIdentityRefreshToken(t, f, nonHumanIdentity, "refresh")
			_, _, _, err = f.svc.RefreshToken(ctx, raw, "", "", "")
			require.ErrorIs(t, err, ErrNonHumanIdentitySignIn)
			assert.True(t, sessionRevoked(t, f.repo, sid), "the session a refresh token backed ends with it")
		})
	}
}

// Every access token carries its subject's kind: a human's says "human".
// A non-human identity's token is minted by its own sign-in, not here.
func TestHumanTokens_CarryTheHumanKind(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	seedUser(repo, "human@example.com", hashPW(t, strongPW), StatusActive)
	login, err := svc.PasswordLogin(context.Background(), "human@example.com", strongPW, "", "")
	require.NoError(t, err)
	claims, err := jwt.VerifyAccessToken(login.AccessToken, svc.signer, "", "", false)
	require.NoError(t, err)
	assert.Equal(t, UserKindHuman, claims.Kind)
}

// ── Cascade: ending an owner's access leaves its non-human identities' sessions ──────

// An owner answers for a non-human identity and does not run it (ADR-0025),
// so ending the owner's access ends the owner's sessions only.
func TestRevokeUserAccess_LeavesOwnedNonHumanIdentitiesTheirSessions(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	mine := seedNonHumanIdentity(f.repo, f.owner.ID)
	theirs := seedNonHumanIdentity(f.repo, f.stranger.ID)
	for _, id := range []string{f.owner.ID, mine.ID, theirs.ID} {
		seedChildSession(t, f.repo, id)
	}

	require.NoError(t, RevokeUserAccess(ctx, f.repo, f.owner.ID, time.Now().UnixMilli()))
	assert.False(t, liveSessions(f.repo, f.owner.ID))
	assert.True(t, liveSessions(f.repo, mine.ID), "the owner's non-human identity keeps its session")
	assert.True(t, liveSessions(f.repo, theirs.ID), "another owner's non-human identity is untouched")
}

func TestDeleteMyAccount_LeavesOwnedNonHumanIdentitiesTheirSessions(t *testing.T) {
	repo := newFakeRepo()
	owner := seedHuman(repo, "leaver@example.com")
	nonHumanIdentity := seedNonHumanIdentity(repo, owner.ID)
	seedChildSession(t, repo, nonHumanIdentity.ID)

	ps := newTestProfileServiceForDeletion(repo, newRecordingAuditWriter())
	_, err := ps.DeleteMyAccount(context.Background(), owner.ID, SessionSignIn{}, "")
	require.NoError(t, err)
	assert.True(t, liveSessions(repo, nonHumanIdentity.ID), "an owner's deletion starts its non-human identities' orphan grace and ends none of their sessions")
}

// ── Merge: non-human identities follow their owner; a non-human identity is never merged ─────────

func TestAccountMerge_ApplyToUsersRefusesNonHumanIdentities(t *testing.T) {
	nonHumanIdentity := &User{ID: "a", Kind: UserKindNonHuman, OwnerUserID: "p", Status: StatusActive}
	human := &User{ID: "p", Kind: UserKindHuman, Status: StatusActive}
	m := AccountMerge{SurvivorID: human.ID, OtherID: nonHumanIdentity.ID}
	require.ErrorIs(t, m.ApplyToUsers(human, nonHumanIdentity, nil, nil), ErrMergeConflict)
	m = AccountMerge{SurvivorID: nonHumanIdentity.ID, OtherID: human.ID}
	require.ErrorIs(t, m.ApplyToUsers(nonHumanIdentity, human, nil, nil), ErrMergeConflict)
}

// Both merge entry points share checkMergeable: a non-human identity is
// refused on either side, before anything is moved.
func TestCheckMergeable_RefusesNonHumanIdentities(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)

	require.ErrorIs(t, checkMergeable(ctx, f.repo, f.owner, nonHumanIdentity), ErrMergeRefused)
	require.ErrorIs(t, checkMergeable(ctx, f.repo, nonHumanIdentity, f.owner), ErrMergeRefused)
	require.ErrorIs(t, checkSurvivor(ctx, f.repo, nonHumanIdentity), ErrMergeRefused)
	require.NoError(t, checkMergeable(ctx, f.repo, f.owner, f.stranger), "two people still merge")
}

// ── Sign-in: a non-human identity has no sign-in method ────────────────────────────

// requireNonHumanIdentitySignInRefusal asserts the refusal and that no session
// material was written for the non-human identity.
func requireNonHumanIdentitySignInRefusal(t *testing.T, repo *fakeRepo, err error, nonHumanIdentityID string) {
	t.Helper()
	require.ErrorIs(t, err, ErrNonHumanIdentitySignIn)
	assert.False(t, liveSessions(repo, nonHumanIdentityID), "a refused sign-in writes no session material")
}

func TestNonHumanIdentitySignIn_Chokepoint(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)
	_, _, err := f.svc.issueTokens(context.Background(), nonHumanIdentity, "203.0.113.9", "ua", credentialEnrollment{Trusted: true})
	requireNonHumanIdentitySignInRefusal(t, f.repo, err, nonHumanIdentity.ID)
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityInteractiveSignInRefused), nonHumanIdentity.ID, nonHumanIdentity.ID))
}

func TestNonHumanIdentitySignIn_Password(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	u := seedUser(f.repo, "pw-non-human-identity@example.com", hashPW(t, strongPW), StatusActive)
	forceNonHumanIdentity(f.repo, u, f.owner.ID)
	_, err := f.svc.PasswordLogin(context.Background(), "pw-non-human-identity@example.com", strongPW, "", "")
	requireNonHumanIdentitySignInRefusal(t, f.repo, err, u.ID)
}

func TestNonHumanIdentitySignIn_UsernamePassword(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	u := seedManagedChild(t, f.repo, "non_human_identity.handle", 0)
	forceNonHumanIdentity(f.repo, u, f.owner.ID)
	_, err := f.svc.PasswordLogin(context.Background(), "non_human_identity.handle", strongPW, "", "")
	requireNonHumanIdentitySignInRefusal(t, f.repo, err, u.ID)
}

func TestNonHumanIdentitySignIn_OAuth(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	u := verified(seedUser(f.repo, "oauth-non-human-identity@example.com", "", StatusActive))
	forceNonHumanIdentity(f.repo, u, f.owner.ID)
	_, err := f.svc.OAuthLogin(context.Background(), OAuthLoginParams{
		Code:     fakeOAuthCode("oauth-non-human-identity@example.com", "Agent", "", "google"),
		Provider: "google", RedirectURI: "https://app/cb",
	})
	requireNonHumanIdentitySignInRefusal(t, f.repo, err, u.ID)
}

func TestNonHumanIdentitySignIn_NativeOAuth(t *testing.T) {
	repo := newFakeRepo()
	signer := newNativeTokenSigner(t)
	svc := newNativeTestAuthService(t, repo, signer, defaultNativeProjects(), nil)
	owner := seedHuman(repo, "native-owner@example.com")
	u := verified(seedUser(repo, "native-non-human-identity@example.com", "", StatusActive))
	forceNonHumanIdentity(repo, u, owner.ID)

	tok := signer.googleToken(t, "g-sub-agent", "native-non-human-identity@example.com", nativeGoogleAud)
	_, err := svc.NativeOAuthLogin(context.Background(), NativeOAuthLoginParams{
		Provider: "google", IDToken: tok, Product: "acme",
	})
	requireNonHumanIdentitySignInRefusal(t, repo, err, u.ID)
}

func TestNonHumanIdentitySignIn_HostedOAuth(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	u := verified(seedUser(f.repo, "hosted-non-human-identity@example.com", "", StatusActive))
	forceNonHumanIdentity(f.repo, u, f.owner.ID)
	ctx := withProject("proj-1")

	begin, err := f.svc.BeginHostedOAuth(ctx, "google",
		"https://identity.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "")
	require.NoError(t, err)
	_, err = f.svc.CompleteHostedOAuth(ctx, "google",
		fakeOAuthCode("hosted-non-human-identity@example.com", "Hosted", "", "google"),
		stateTokenFromAuthURL(t, begin.AuthorizationURL), "", "", "", []string{"csrf-123"})
	requireNonHumanIdentitySignInRefusal(t, f.repo, err, u.ID)
}

func TestNonHumanIdentitySignIn_EmailCode(t *testing.T) {
	svc, repo, rec := passwordlessSvc(t)
	ctx := context.Background()
	owner := seedHuman(repo, "otp-owner@example.test")
	u := verified(seedUser(repo, "otp-non-human-identity@example.test", "", StatusActive))
	forceNonHumanIdentity(repo, u, owner.ID)

	require.NoError(t, svc.RequestEmailLoginCode(ctx, "otp-non-human-identity@example.test"))
	code := extractCodeFromEmail(t, rec.Sent()[0].Text)
	_, err := svc.VerifyEmailLoginCode(ctx, "otp-non-human-identity@example.test", code, "", "")
	requireNonHumanIdentitySignInRefusal(t, repo, err, u.ID)
}

func TestNonHumanIdentitySignIn_MagicLink(t *testing.T) {
	svc, repo, rec := passwordlessSvc(t)
	ctx := context.Background()
	owner := seedHuman(repo, "ml-owner@example.test")
	u := verified(seedUser(repo, "ml-non-human-identity@example.test", "", StatusActive))
	forceNonHumanIdentity(repo, u, owner.ID)

	require.NoError(t, svc.RequestMagicLink(ctx, "ml-non-human-identity@example.test", "https://app.test/cb"))
	token := extractTokenFromLink(t, rec.Sent()[0].Text)
	_, err := svc.RedeemMagicLink(ctx, token, "", "")
	requireNonHumanIdentitySignInRefusal(t, repo, err, u.ID)
}

func TestNonHumanIdentitySignIn_Passkey(t *testing.T) {
	svc, repo, rec := newPasskeyVectorSvc(t)
	ctx := context.Background()
	owner := seedHuman(repo, "pk-owner@example.com")

	_, challengeID, err := svc.BeginPasskeySignup(ctx, pkVectorEmail, "My Key")
	require.NoError(t, err)
	otp := passkeySignupOTP(t, rec, pkVectorEmail)
	setFakeChallengeValue(repo, challengeID, pkB64URL(t, pkRegChallengeHex))
	res, err := svc.CompletePasskeySignup(ctx, challengeID, pkRegCredentialJSON(t), pkVectorEmail, otp, "My Key", "", "")
	require.NoError(t, err)
	stored, _ := repo.GetUser(ctx, res.User.ID)
	forceNonHumanIdentity(repo, stored, owner.ID)
	require.NoError(t, repo.DeleteRefreshTokensForUser(ctx, stored.ID))
	require.NoError(t, repo.RevokeSessionsForUser(ctx, stored.ID, time.Now().UnixMilli()))

	_, loginChallengeID, err := svc.BeginPasskeyLogin(ctx, pkVectorEmail)
	require.NoError(t, err)
	setFakeChallengeValue(repo, loginChallengeID, pkB64URL(t, pkLoginChallengeHex))
	_, err = svc.CompletePasskeyLogin(ctx, loginChallengeID, pkAssertionCredentialJSON(t), "", "")
	requireNonHumanIdentitySignInRefusal(t, repo, err, stored.ID)
}

func TestNonHumanIdentitySignIn_Totp(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	u := seedUser(f.repo, "totp-non-human-identity@example.com", hashPW(t, strongPW), StatusActive)
	forceNonHumanIdentity(f.repo, u, f.owner.ID)

	encrypted, err := secretcrypto.Encrypt("JBSWY3DPEHPK3PXP", testTotpKey())
	require.NoError(t, err)
	recoveryCode := "ABCDEFGHJK"
	f.repo.mu.Lock()
	f.repo.users[u.ID].TotpRequired = true
	credID := nextNodeID()
	f.repo.totpCreds[credID] = &TotpCredRecord{NodeID: credID, UserID: u.ID, SecretEncrypted: encrypted, Verified: true}
	rcID := nextNodeID()
	f.repo.recoveryCodes[rcID] = &RecoveryCodeRecord{
		NodeID: rcID, UserID: u.ID, CodeHash: totp.HashRecoveryCode(recoveryCode, testTotpRecoveryPepper()),
	}
	lcID := nextNodeID()
	f.repo.loginChallenges[lcID] = &LoginChallengeRecord{
		NodeID: lcID, ChallengeID: "non-human-identity-totp-challenge", UserID: u.ID,
		ExpiresAt: time.Now().Add(5 * time.Minute).UnixMilli(), CreatedAt: time.Now().UnixMilli(),
	}
	f.repo.mu.Unlock()

	_, err = f.svc.VerifyTotp(context.Background(), "non-human-identity-totp-challenge", recoveryCode, "", "")
	requireNonHumanIdentitySignInRefusal(t, f.repo, err, u.ID)
}

func TestNonHumanIdentitySignIn_QR(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)

	init, err := f.svc.InitiateQrLogin(ctx, "Pixel 8", "ua", "10.0.0.1")
	require.NoError(t, err)
	_, err = f.svc.ApproveQrLogin(ctx, init.SessionID, true, nonHumanIdentity.ID, SessionSignIn{}, "10.0.0.1", "ua")
	require.NoError(t, err)
	_, err = f.svc.PollQrLogin(ctx, init.SessionID, init.PollSecret, "10.0.0.1", "ua")
	requireNonHumanIdentitySignInRefusal(t, f.repo, err, nonHumanIdentity.ID)
}

func TestNonHumanIdentitySignIn_Invitation(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	u := seedUser(f.repo, "invited-non-human-identity@example.com", "", "invited")
	forceNonHumanIdentity(f.repo, u, f.owner.ID)
	seedInvitation(f.repo, &InvitationRecord{
		TokenHash: hashInvitationToken("non-human-identity-invite-token"),
		Email:     "invited-non-human-identity@example.com",
		UserID:    u.ID,
		ExpiresAt: time.Now().Add(time.Hour).UnixMilli(),
		CreatedAt: time.Now().UnixMilli(),
	})
	_, err := f.svc.AcceptInvitation(context.Background(), "non-human-identity-invite-token", strongPW, "Invitee", "", "")
	requireNonHumanIdentitySignInRefusal(t, f.repo, err, u.ID)
}

// ── Credentials are never attached to a non-human identity ─────────────────────────

func TestNonHumanIdentityCredentialAttach_Refused(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	f.svc.cfg.SMSEnabled = true
	ctx := context.Background()
	nonHumanIdentity := seedNonHumanIdentity(f.repo, f.owner.ID)

	_, _, err := f.svc.BeginPasskeyRegistration(ctx, nonHumanIdentity.ID, SessionSignIn{AuthTimeSec: f.svc.nowMs() / 1000, AMR: []string{AMRCredentialEnrollment}}, "Key", false)
	require.ErrorIs(t, err, ErrNonHumanIdentityCredential, "passkey")
	_, err = f.svc.LinkIdentity(ctx, nonHumanIdentity.ID, SessionSignIn{AuthTimeSec: f.svc.nowMs() / 1000, AMR: []string{AMRCredentialEnrollment}}, "code", "google", "https://app/cb", "", "", "")
	require.ErrorIs(t, err, ErrNonHumanIdentityCredential, "provider identity")
	require.ErrorIs(t, f.svc.RequestPhoneVerification(ctx, nonHumanIdentity.ID, SessionSignIn{}, "+15555550100"), ErrNonHumanIdentityCredential, "phone")
	_, err = f.svc.VerifyPhoneCode(ctx, nonHumanIdentity.ID, SessionSignIn{}, "+15555550100", "123456")
	require.ErrorIs(t, err, ErrNonHumanIdentityCredential, "phone verify")
	_, _, _, err = f.svc.BeginTotpSetup(ctx, nonHumanIdentity.ID, SessionSignIn{})
	require.ErrorIs(t, err, ErrNonHumanIdentityCredential, "totp")
	idvSvc := NewIdentityVerificationService(f.repo, idv.NewStubProvider(), "proj-1", nil)
	_, err = idvSvc.BeginIdentityVerification(ctx, nonHumanIdentity.ID)
	require.ErrorIs(t, err, ErrNonHumanIdentityCredential, "identity verification")
}

// ── Admin surfaces ─────────────────────────────────────────────────────

func addNonHumanIdentityNode(db *fakeDB, id, ownerID string) {
	db.addUser(id, "", "Helper", "member", "active")
	db.mu.Lock()
	db.nodes[id].Payload[ufKind] = UserKindNonHuman
	db.nodes[id].Payload[ufOwnerUserID] = ownerID
	db.mu.Unlock()
}

func TestAdminListUsers_FiltersByKind(t *testing.T) {
	db := newFakeDB()
	db.addUser("admin-1", "admin@example.test", "Admin", "admin", "active")
	db.addUser("user-1", "alice@example.test", "Alice", "member", "active")
	addNonHumanIdentityNode(db, "non-human-identity-1", "user-1")
	svc := newTestAdminService(db)

	users, _, total, err := svc.ListUsers(context.Background(), "admin-1", "", "", "", 50, UserKindsHuman)
	require.NoError(t, err)
	assert.Equal(t, 2, total)
	assert.NotContains(t, idsOf(users), "non-human-identity-1")

	users, _, total, err = svc.ListUsers(context.Background(), "admin-1", "", "", "", 50, UserKindsNonHuman)
	require.NoError(t, err)
	assert.Equal(t, 1, total)
	assert.Equal(t, []string{"non-human-identity-1"}, idsOf(users))

	users, _, total, err = svc.ListUsers(context.Background(), "admin-1", "", "", "", 50, UserKindsAll)
	require.NoError(t, err)
	assert.Equal(t, 3, total)
	require.Contains(t, idsOf(users), "non-human-identity-1")
	for _, u := range users {
		if u.ID == "non-human-identity-1" {
			assert.True(t, u.IsNonHumanIdentity())
			assert.Equal(t, "user-1", u.OwnerUserID)
		}
	}
}

func TestAdminUpdateUser_RefusesNonHumanIdentities(t *testing.T) {
	db := newFakeDB()
	db.addUser("admin-1", "admin@example.test", "Admin", "admin", "active")
	addNonHumanIdentityNode(db, "non-human-identity-1", "admin-1")
	svc := newTestAdminService(db)

	for _, tc := range []struct{ name, role, avatar string }{
		{"", "admin", ""},
		{strings.Repeat("x", nonHumanIdentityNameMaxRunes+1), "", ""},
		{"", "", "http://example.com/a.png"},
	} {
		_, err := svc.UpdateUser(context.Background(), "admin-1", SessionSignIn{}, "non-human-identity-1", tc.name, tc.role, tc.avatar)
		require.ErrorIs(t, err, ErrUseNonHumanIdentityControls)
	}
	assert.Equal(t, "member", db.nodes["non-human-identity-1"].Payload[ufRole])
	assert.Equal(t, "Helper", db.nodes["non-human-identity-1"].Payload[ufName])
}

func TestAdminResetUserPassword_RefusesNonHumanIdentities(t *testing.T) {
	db := newFakeDB()
	db.addUser("admin-1", "admin@example.test", "Admin", "admin", "active")
	addNonHumanIdentityNode(db, "non-human-identity-1", "admin-1")
	svc := newTestAdminService(db)

	_, err := svc.ResetUserPassword(context.Background(), "admin-1", SessionSignIn{}, "non-human-identity-1", true)
	require.ErrorIs(t, err, ErrNonHumanIdentityCredential)
}

// ── Directory ──────────────────────────────────────────────────────────

func TestDirectory_NeverReturnsNonHumanIdentities(t *testing.T) {
	nonHumanIdentity := &User{ID: "a", Kind: UserKindNonHuman, OwnerUserID: "p", Email: "forced@example.com", Status: StatusActive}
	assert.False(t, isActiveDirectoryAccount(nonHumanIdentity))
	assert.True(t, isActiveDirectoryAccount(&User{ID: "p", Email: "p@example.com", Status: StatusActive}))
}

// ── Events ─────────────────────────────────────────────────────────────

// Kind and owner ride on a non-human identity's event only; a human's payload
// is unchanged.
func TestToEventUser_KindAndOwner(t *testing.T) {
	ev := toEventUser(&User{ID: "a", Kind: UserKindNonHuman, OwnerUserID: "p", PendingOwnerUserID: "q"})
	assert.Equal(t, UserKindNonHuman, ev.Kind)
	assert.Equal(t, "p", ev.OwnerUserID)
	assert.Equal(t, "q", ev.PendingOwnerUserID)

	ev = toEventUser(&User{ID: "p", Kind: UserKindHuman})
	assert.Empty(t, ev.Kind)
	assert.Empty(t, ev.OwnerUserID)
	assert.Empty(t, ev.PendingOwnerUserID)
}
