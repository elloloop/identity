package apps

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestAChangedAppPutsItsPeopleOut(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	alice, bob, carol := b.person(t, "alice@example.com"), b.person(t, "bob@example.com"), b.person(t, "carol@example.com")
	editor := identity.AppAccess{WhoKind: WhoHuman, Who: alice.id, AppRole: "Editor"}
	viewer := identity.AppAccess{WhoKind: WhoEveryone, AppRole: "Viewer"}
	app, first := b.own(t, ownersFor(editor, viewer))
	inside := []identity.AppSession{b.inside(t, app, alice), b.inside(t, app, bob), b.inside(t, app, carol)}
	token := b.reads(t, app, inside[1])
	_, err := b.UserInfo(b.ctx, token)
	require.NoError(t, err)

	read, err := b.GetClient(b.ctx, "", app.Client.ID)
	require.NoError(t, err)
	assert.Equal(t, int32(3), read.Inside)
	narrower := ownersWiki(ownersFor(editor), func(r *Registration) { r.SignOutURL = "https://wiki.example.com/another" })
	changed, err := b.UpdateClient(b.ctx, "", app.Client.ID, read.Client.Revision, narrower)
	require.NoError(t, err)
	assert.Zero(t, changed.Inside)
	b.putOut(t, EndedAppChanged, ownersEnds, inside...)
	_, err = b.UserInfo(b.ctx, token)
	ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
	assert.True(t, ownersOpens(t, b, changed.Registered, alice), "whom a line still fits comes in again")
	assert.False(t, ownersOpens(t, b, changed.Registered, bob))

	before := b.kept(t)
	_, err = b.UpdateClient(b.ctx, "", app.Client.ID, read.Client.Revision, ownersWiki())
	ownersRefused(t, err, connect.CodeAborted, refusal.AppRevisionStale)
	assert.Equal(t, before, b.kept(t))
	assert.Equal(t, changed.Registered, b.stands(t, app.Client.ID), "a change at an old revision writes nothing")

	again := b.inside(t, changed.Registered, alice)
	kept := b.reads(t, changed.Registered, again)
	rotated, second, err := b.RotateSecret(b.ctx, "", app.Client.ID, changed.Client.Revision)
	require.NoError(t, err)
	b.stillInside(t, again)
	_, err = b.UserInfo(b.ctx, kept)
	require.NoError(t, err, "a new secret takes no token back")
	assert.False(t, b.passes(t, app.Client.ID, first))
	assert.True(t, b.passes(t, app.Client.ID, second))

	revision := rotated.Client.Revision
	for round := range 20 {
		names := []string{"Handbook " + strconv.Itoa(round), "Notes " + strconv.Itoa(round)}
		to := func(name string) func() error {
			return func() error {
				_, err := b.UpdateClient(b.ctx, "", app.Client.ID, revision, ownersWiki(ownersNamed(name)))
				return err
			}
		}
		errs := ownersAtOnce(to(names[0]), to(names[1]))
		require.Equal(t, 1, ownersFailed(t, errs, connect.CodeAborted, refusal.AppRevisionStale), "round %d", round)
		won := names[0]
		if errs[0] != nil {
			won = names[1]
		}
		revision++
		stands := b.stands(t, app.Client.ID)
		require.Equal(t, won, stands.Client.Name)
		require.Equal(t, revision, stands.Client.Revision)
	}
	assert.True(t, b.passes(t, app.Client.ID, second), "no change of the settings brought another secret back")
}

// ownersUngroup deletes a group as whoever deletes one does: with the group held, and its lines with it. Before the
// transaction ends it calls last.
func ownersUngroup(b *ownersBench, groupID string, last func()) error {
	groups := store.NewGroups(b.db)
	return b.db.InTx(b.ctx, func(ctx context.Context) error {
		_, held := groups.Lock(ctx, groupID)
		dropped := store.NewAppLines(b.db).DropGroup(ctx, groupID)
		_, deleted := groups.Delete(ctx, groupID)
		last()
		return errors.Join(held, dropped, deleted)
	})
}

// A line that is saved while its group is deleted waits for the group, and then sees that it is gone.
func TestALineWaitsForItsGroup(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b := newOwnersBench(t, cut.Into, insideMost(4))
	app, _ := b.own(t)
	id := b.group(t, "", "Writers")

	asks := make(chan struct{})
	reached := sync.OnceFunc(func() { close(asks) })
	saving := make(chan error, 1)
	err := ownersUngroup(b, id, func() {
		cut.When(func(sql string) storetest.Fate {
			if m := insideLock.FindStringSubmatch(sql); m != nil && m[1] == "groups" {
				reached()
			}
			return storetest.Answered
		})
		go func() {
			defer reached()
			_, err := b.UpdateClient(b.ctx, "", app.Client.ID, app.Client.Revision, ownersWiki(ownersForGroup(id)))
			saving <- err
		}()
		<-asks
	})
	require.NoError(t, err)
	ownersRefused(t, <-saving, connect.CodeInvalidArgument, refusal.AppLineInvalid)
	assert.Equal(t, app, b.stands(t, app.Client.ID))
}

// Whichever of the two is first, no line is left that names a group that is gone.
func TestALineAndItsGroupAtOnce(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	acme := b.company(t, "acme")
	own, _ := b.own(t)
	theirs, _ := b.ofCompany(t, acme)
	for round := range 20 {
		for tenantID, app := range map[string]Registered{"": own, acme: theirs} {
			id := b.group(t, tenantID, "Writers "+strconv.Itoa(round))
			was := b.stands(t, app.Client.ID)
			errs := ownersAtOnce(
				func() error {
					_, err := b.change(b.ctx, tenantID, app.Client.ID, was.Client.Revision, ownersWiki(ownersForGroup(id)))
					return err
				},
				func() error { return ownersUngroup(b, id, func() {}) },
			)
			require.NoError(t, errs[1])
			stands := b.stands(t, app.Client.ID)
			if errs[0] == nil {
				require.Empty(t, stands.Lines, "the line went with the group")
				continue
			}
			ownersRefused(t, errs[0], connect.CodeInvalidArgument, refusal.AppLineInvalid)
			require.Equal(t, was, stands)
		}
	}
}

// ownersLocks are the locks that saving an app takes, in its order.
type ownersLocks struct {
	Groups
	Places
	took []string
}

func (l *ownersLocks) Lock(ctx context.Context, id string) (*store.Group, error) {
	l.took = append(l.took, "group "+id)
	return l.Groups.Lock(ctx, id)
}

// ownersPlaces are the places of the same.
type ownersPlaces struct{ *ownersLocks }

func (l ownersPlaces) Lock(ctx context.Context, projectID string, which identity.Places) ([]identity.TenantMembership, error) {
	l.took = append(l.took, "place "+which.UserID)
	return l.Places.Lock(ctx, projectID, which)
}

// Two savings that name the same people and groups in another order must not wait for each other, nor for an opening,
// which holds the place before the group.
func TestLinesAreLockedInOneOrder(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	acme := b.company(t, "acme")
	alice, bob := b.person(t, "alice@example.com"), b.person(t, "bob@example.com")
	b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
	b.joins(t, bob, acme, identity.RoleMember, "bob@acme.example")
	groups := []string{b.group(t, acme, "Writers"), b.group(t, acme, "Readers")}
	slices.Sort(groups)
	locks := &ownersLocks{Groups: b.d.Groups, Places: b.d.Places}
	b.d.Groups, b.d.Places = locks, ownersPlaces{locks}

	line := func(kind, id string) identity.AppAccess {
		return identity.AppAccess{WhoKind: kind, Who: id, AppRole: "Viewer"}
	}
	b.ofCompany(t, acme, ownersFor(
		line(WhoGroup, groups[1]), line(WhoHuman, bob.id), line(WhoGroup, groups[0]), line(WhoHuman, alice.id),
	))
	assert.Equal(t, []string{
		"place " + alice.id, "place " + bob.id, "group " + groups[0], "group " + groups[1],
	}, locks.took)
}
