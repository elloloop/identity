package account

import (
	"context"
	"maps"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// keeperReplace is Replace as its callers call it, with the address as a directory writes it.
func (w *profileWorld) keeperReplace(ctx context.Context, userID, identifierID, typed string) (given identity.Identifier, err error) {
	name, err := w.s.Typed(ctx, identity.KindEmail, typed)
	if err != nil {
		return given, err
	}
	err = w.db.InTx(ctx, func(ctx context.Context) (err error) {
		given, err = w.s.Replace(ctx, userID, identifierID, name)
		return err
	})
	return given, err
}

func TestRename(t *testing.T) {
	t.Parallel()
	const picture = "https://example.com/bob.png"
	for _, tc := range []struct {
		name    string
		says    identity.Profile
		want    string
		picture string
		told    bool
	}{
		{"another name", identity.Profile{Name: "Robert Example"}, "Robert Example", "", true},
		{"the whole name before its parts", identity.Profile{Name: "Rob", GivenName: "Robert", FamilyName: "Example"}, "Rob", "", true},
		{"from its two parts", identity.Profile{GivenName: "Robert", FamilyName: "Example"}, "Robert Example", "", true},
		{"from one part", identity.Profile{FamilyName: "Example"}, "Example", "", true},
		{"a picture alone", identity.Profile{PictureURL: picture}, "Bob", picture, true},
		{"the same name", identity.Profile{Name: " Bob "}, "Bob", "", false},
		{"nothing", identity.Profile{}, "Bob", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			bob := w.person(ctx, t, identity.User{Name: "Bob"})
			require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error { return w.s.Rename(ctx, bob, tc.says) }))
			kept := w.account(ctx, t, bob)
			assert.Equal(t, tc.want, kept.Name)
			assert.Equal(t, tc.picture, kept.AvatarURL)
			if tc.told {
				assert.Equal(t, []string{eventUpdated}, w.events.of(bob))
			} else {
				assert.Empty(t, w.events.of(bob))
			}
		})
	}

	t.Run("a name nobody can read all of", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		bob := w.person(ctx, t, identity.User{Name: "Bob"})
		err := w.db.InTx(ctx, func(ctx context.Context) error {
			return w.s.Rename(ctx, bob, identity.Profile{GivenName: "Bob\n", FamilyName: "Example"})
		})
		requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
		assert.Equal(t, "Bob", w.account(ctx, t, bob).Name)
	})

	t.Run("an account that is not there is a fault", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		requireProfileFault(t, w.db.InTx(ctx, func(ctx context.Context) error {
			return w.s.Rename(ctx, "nobody", identity.Profile{Name: "Bob"})
		}))
	})
}

func TestOutside(t *testing.T) {
	t.Parallel()
	w, ctx := newProfileWorld(t)
	bob := w.person(ctx, t, identity.User{Name: "Bob"})
	for _, id := range []string{"0001", "0002", ""} {
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error { return w.s.Outside(ctx, bob, id) }))
		assert.Equal(t, id, w.account(ctx, t, bob).ExternalID)
	}
	assert.Equal(t, "Bob", w.account(ctx, t, bob).Name)
	requireProfileFault(t, w.db.InTx(ctx, func(ctx context.Context) error { return w.s.Outside(ctx, "nobody", "0003") }))
}

func TestReplace(t *testing.T) {
	t.Parallel()
	const before, after = "alice@acme.example", "evan@acme.example"

	t.Run("the main one", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice", PasswordHash: profileSecret + " hash"}, profileEmail(before))
		w.gives(ctx, t, alice, profileEmail("alice@example.com"))
		old := w.names(ctx, t, alice)[before]
		w.giveLink(ctx, t, alice)
		w.as(ctx, alice)

		given, err := w.keeperReplace(ctx, alice, old.ID, "Evan@Acme.example")
		require.NoError(t, err)
		assert.NotEqual(t, old.ID, given.ID)
		assert.Equal(t, after, given.Address)
		assert.Equal(t, "acme.example", given.Domain)
		assert.True(t, given.IsMain)
		assert.Equal(t, identity.IdentifierUnproved, given.State, "whoever reads the new mailbox is not let in by that alone")
		assert.Equal(t, identity.ForSignIn, given.Use)
		assert.Zero(t, given.ProvedAtMs, "only the directory says so")

		names := w.names(ctx, t, alice)
		assert.Len(t, names, 2)
		assert.Equal(t, given, names[after])
		assert.False(t, names["alice@example.com"].IsMain)
		assert.Equal(t, "taken_back directory", profileRead[string](ctx, t, w.db,
			`SELECT state || ' ' || taken_back_reason || taken_back_by_tenant_id FROM identifiers WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, old.ID))

		assert.Equal(t, []string{old.ID}, w.ended.read(&w.ended.unproved), "what the old address alone opened")
		assert.Equal(t, []string{old.ID}, w.ended.read(&w.ended.appPasswords))
		assert.Equal(t, []string{before}, w.ended.read(&w.ended.proofs))
		assert.False(t, w.linkOpen(ctx, t, alice), "the link was mailed to the old address")
		assert.Equal(t, 1, w.sessions.count(alice), "a session of the password goes on")
		assert.NotEmpty(t, w.account(ctx, t, alice).PasswordHash)

		told := w.teller.of(tellMainChanged, alice)
		require.Len(t, told, 1)
		assert.Equal(t, before, told[0].Typed, "whoever reads the old address hears of it")
		assert.Equal(t, map[string]string{"address": after}, told[0].Fields)
		for _, eventType := range []string{auditUnlinked, auditLinked} {
			lines := w.lines(ctx, t, eventType)
			require.Len(t, lines, 1)
			assert.Equal(t, alice, lines[0].Target)
			assert.JSONEq(t, `{"kind":"email"}`, string(lines[0].Details), "no address stands in the audit list")
		}
		assert.Equal(t, []string{eventUpdated}, w.events.of(alice))

		w.person(ctx, t, identity.User{Name: "Eve"}, profileEmail(before))
	})

	t.Run("another than the main one", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
		old := w.gives(ctx, t, alice, profileEmail(before))
		given, err := w.keeperReplace(ctx, alice, old, after)
		require.NoError(t, err)
		assert.False(t, given.IsMain)
		assert.True(t, w.names(ctx, t, alice)["alice@example.com"].IsMain)
		assert.Empty(t, w.teller.of(tellMainChanged, alice))
		assert.Equal(t, []string{eventUpdated}, w.events.of(alice))
	})

	t.Run("one for recovery stays one", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
		old := w.gives(ctx, t, alice, profileEmail(before, profileRecovery))
		given, err := w.keeperReplace(ctx, alice, old, after)
		require.NoError(t, err)
		assert.Equal(t, identity.ForRecovery, given.Use)
	})

	t.Run("one an admin switched off stays off", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before, profileState(identity.IdentifierSuspended)))
		given, err := w.keeperReplace(ctx, alice, w.names(ctx, t, alice)[before].ID, after)
		require.NoError(t, err)
		assert.Equal(t, identity.IdentifierSuspended, given.State)
		assert.Equal(t, profileStart, given.SuspendedAtMs)
		assert.True(t, given.IsMain)
	})

	t.Run("only written differently", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
		old := w.names(ctx, t, alice)[before]
		given, err := w.keeperReplace(ctx, alice, old.ID, "Alice+Work@acme.example")
		require.NoError(t, err)
		want := old
		want.Address = "alice+work@acme.example"
		assert.Equal(t, want, given, "it is the same mailbox, proved as it was")
		assert.Empty(t, w.events.of(alice))
		assert.Empty(t, w.teller.of(tellMainChanged, alice))
		assert.Empty(t, w.ended.read(&w.ended.unproved))
	})

	t.Run("kept as a digest", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		project := profileProject(ctx)
		project.Ways.AddressesKept = keptDigestOfWork
		ctx = identity.WithProject(ctx, project)
		digest := profileEmail(before, func(name *identity.Identifier) {
			name.Value, name.Address, name.ValueKeyVersion = "first-key:"+before, "", 1
		})
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, digest)
		old := w.names(ctx, t, alice)[digest.Value]
		given, err := w.keeperReplace(ctx, alice, old.ID, after)
		require.NoError(t, err)
		assert.Equal(t, "first-key:"+after, given.Value)
		assert.Equal(t, int32(1), given.ValueKeyVersion)
		assert.Empty(t, given.Address)
		told := w.teller.of(tellMainChanged, alice)
		require.Len(t, told, 1)
		assert.NotContains(t, told[0].Fields["address"], "evan")
	})

	for _, state := range []string{identity.IdentifierActive, identity.IdentifierSuspended} {
		t.Run("one another account has, "+state, func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
			eve := w.person(ctx, t, identity.User{Name: "Eve"}, profileEmail(after, profileState(state)))
			aliceBefore, eveBefore := w.names(ctx, t, alice), w.names(ctx, t, eve)
			_, err := w.keeperReplace(ctx, alice, aliceBefore[before].ID, after)
			requireProfileRefusal(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld)
			assert.NotContains(t, err.Error(), eve)
			assert.Equal(t, aliceBefore, w.names(ctx, t, alice))
			assert.Equal(t, eveBefore, w.names(ctx, t, eve))
			assert.Empty(t, w.ended.read(&w.ended.unproved))
			assert.Empty(t, w.events.of(alice))
			assert.Empty(t, w.lines(ctx, t, auditUnlinked))
		})
	}

	t.Run("one somebody else only typed", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
		eve := w.person(ctx, t, identity.User{Name: "Eve"}, profileUsername("eve"))
		typed := w.gives(ctx, t, eve, profileEmail(after, profileUnproved))
		given, err := w.keeperReplace(ctx, alice, w.names(ctx, t, alice)[before].ID, after)
		require.NoError(t, err)
		assert.Equal(t, alice, given.UserID)
		assert.NotContains(t, w.names(ctx, t, eve), after)
		assert.Contains(t, w.ended.read(&w.ended.unproved), typed)
	})

	t.Run("one the account has already takes the place", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
		has := w.gives(ctx, t, alice, profileEmail(after, profileUnproved, profileRecovery))
		given, err := w.keeperReplace(ctx, alice, w.names(ctx, t, alice)[before].ID, after)
		require.NoError(t, err)
		assert.Equal(t, has, given.ID)
		assert.True(t, given.IsMain)
		assert.Equal(t, identity.IdentifierUnproved, given.State)
		assert.Equal(t, identity.ForSignIn, given.Use)
		assert.Zero(t, given.ProvedAtMs)
		assert.Len(t, w.names(ctx, t, alice), 1)
	})

	t.Run("one the account proved itself takes the place as it is", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
		has := w.gives(ctx, t, alice, profileEmail(after))
		given, err := w.keeperReplace(ctx, alice, w.names(ctx, t, alice)[before].ID, after)
		require.NoError(t, err)
		assert.Equal(t, has, given.ID)
		assert.Equal(t, identity.IdentifierActive, given.State)
		assert.NotZero(t, given.ProvedAtMs)
	})

	t.Run("one that a company offered once and does not give now is only typed", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
		offer := w.gives(ctx, t, alice, profileEmail(after, func(name *identity.Identifier) {
			name.State, name.ProvedAtMs, name.OfferedByTenantID = identity.IdentifierOffered, 0, "beta"
		}))
		given, err := w.keeperReplace(ctx, alice, w.names(ctx, t, alice)[before].ID, after)
		require.NoError(t, err)
		assert.NotEqual(t, offer, given.ID)
		assert.Equal(t, identity.IdentifierUnproved, given.State)
		assert.Empty(t, given.OfferedByTenantID)
		assert.Len(t, w.names(ctx, t, alice), 1)
	})

	t.Run("one that a company's directory gives counts by its word", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta", "beta.example")
		gives := func(t *testing.T, userID, typed string) identity.Identifier {
			t.Helper()
			main := mainAmong(slices.Collect(maps.Values(w.names(ctx, t, userID))))
			require.NotNil(t, main)
			_, err := w.keeperReplace(ctx, userID, main.ID, typed)
			require.NoError(t, err)
			name, err := w.s.Typed(ctx, identity.KindEmail, typed)
			require.NoError(t, err)
			holder, err := w.s.Holder(ctx, name)
			require.NoError(t, err)
			require.NotNil(t, holder)
			assert.Equal(t, userID, holder.UserID)
			return *holder
		}
		member := func(t *testing.T, tenantID, address, status string) string {
			t.Helper()
			id := w.person(ctx, t, identity.User{}, profileEmail(address))
			w.place(ctx, t, tenantID, id, w.names(ctx, t, id)[address].ID, roleMember)
			_, err := w.db.Exec(ctx, `UPDATE tenant_memberships SET status = $3 WHERE project_id = $1 AND user_id = $2`,
				identity.ProjectOf(ctx).ID, id, status)
			require.NoError(t, err)
			return id
		}

		t.Run("an account it made", func(t *testing.T) {
			bob := w.person(ctx, t, identity.User{ManagedByTenantID: acme}, profileEmail("bob@acme.example", func(i *identity.Identifier) {
				i.ProvedAtMs, i.OfferedByTenantID = 0, acme
			}))
			now := gives(t, bob, "robert@acme.example")
			assert.Zero(t, now.ProvedAtMs)
			assert.Equal(t, identity.IdentifierActive, now.State)
			assert.True(t, now.Stands(acme))
			assert.False(t, now.Stands(""), "it is the company's word, and ends with its domain")
			assert.False(t, now.Stands(beta))

			away := gives(t, bob, "bob@beta.example")
			assert.False(t, away.Stands(beta), "Beta neither made the account nor has a place for it")
			assert.False(t, away.Stands(acme))
		})
		for status, stands := range map[string]bool{
			identity.PlaceActive: true, identity.PlaceSuspended: true, identity.PlaceInactive: false,
		} {
			t.Run("somebody whose place there is "+status, func(t *testing.T) {
				id := member(t, acme, status+"@acme.example", status)
				assert.Equal(t, stands, gives(t, id, status+".jones@acme.example").Stands(acme))
			})
		}
		t.Run("nobody's domain", func(t *testing.T) {
			id := member(t, acme, "dave@acme.example", identity.PlaceActive)
			now := gives(t, id, "dave@home.example")
			assert.Empty(t, now.OfferedByTenantID)
			assert.Equal(t, identity.IdentifierUnproved, now.State)
			assert.False(t, now.Stands(""))
		})
		t.Run("one the account only typed", func(t *testing.T) {
			id := member(t, acme, "erin@acme.example", identity.PlaceActive)
			typed := w.gives(ctx, t, id, profileEmail("erin.jones@acme.example", profileUnproved))
			now := gives(t, id, "erin.jones@acme.example")
			assert.Equal(t, typed, now.ID)
			assert.Equal(t, identity.IdentifierActive, now.State)
			assert.True(t, now.Stands(acme))
		})
		t.Run("one that somebody proved keeps what it says", func(t *testing.T) {
			id := member(t, acme, "frank@acme.example", identity.PlaceActive)
			has := w.gives(ctx, t, id, profileEmail("frank.jones@acme.example"))
			now := gives(t, id, "frank.jones@acme.example")
			assert.Equal(t, has, now.ID)
			assert.Empty(t, now.OfferedByTenantID)
			assert.True(t, now.Stands(""))
		})
		t.Run("one it writes another way", func(t *testing.T) {
			id := member(t, acme, "grace@acme.example", identity.PlaceActive)
			row := w.names(ctx, t, id)["grace@acme.example"]
			_, err := w.db.Exec(ctx, `UPDATE identifiers SET proved_at_ms = 0 WHERE project_id = $1 AND id = $2`, row.ProjectID, row.ID)
			require.NoError(t, err)
			now := gives(t, id, "grace+work@acme.example")
			assert.Equal(t, row.ID, now.ID)
			assert.True(t, now.Stands(acme))
		})
		t.Run("one that is off", func(t *testing.T) {
			id := w.person(ctx, t, identity.User{ManagedByTenantID: acme},
				profileEmail("heidi@acme.example", profileState(identity.IdentifierSuspended)))
			now := gives(t, id, "heidi.jones@acme.example")
			assert.Equal(t, identity.IdentifierSuspended, now.State)
			assert.Equal(t, acme, now.OfferedByTenantID, "a place that is suspended moves to it")
		})
	})

	t.Run("one the account does not have, or that is no address, is refused", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
		phone := w.gives(ctx, t, alice, profilePhone("+15550120"))
		eve := w.person(ctx, t, identity.User{Name: "Eve"}, profileEmail("eve@acme.example"))
		for _, id := range []string{w.names(ctx, t, eve)["eve@acme.example"].ID, phone, ""} {
			_, err := w.keeperReplace(ctx, alice, id, after)
			requireProfileRefusal(t, err, connect.CodePermissionDenied, refusal.DirectoryAccountOfHuman)
		}
		assert.Len(t, w.names(ctx, t, alice), 2)
	})

	t.Run("an account that is not there, and a new name that is no address, are faults", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
		old := w.names(ctx, t, alice)[before].ID
		_, err := w.keeperReplace(ctx, "nobody", old, after)
		requireProfileFault(t, err)
		requireProfileFault(t, w.db.InTx(ctx, func(ctx context.Context) error {
			_, err := w.s.Replace(ctx, alice, old, identity.Name{Kind: identity.KindUsername, Value: "alice"})
			return err
		}))
		assert.Equal(t, old, w.names(ctx, t, alice)[before].ID)
	})
}

func TestRenameUsername(t *testing.T) {
	t.Parallel()
	rename := func(ctx context.Context, w *profileWorld, userID, username string) error {
		return w.db.InTx(ctx, func(ctx context.Context) error { return w.s.RenameUsername(ctx, userID, username) })
	}

	t.Run("another", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		w.policy.AddressDomain = "accounts.example"
		acme := w.company(ctx, t, "Acme", "acme.example")
		bob := w.person(ctx, t, identity.User{Name: "Bob", AccountAddress: "bob@accounts.example"}, profileUsername("bob"))
		before := w.names(ctx, t, bob)["bob"]
		require.NoError(t, w.s.mark(ctx, bob, door.HeldIdentifier, before.ID, acme))
		w.as(ctx, bob)

		require.NoError(t, rename(ctx, w, bob, "Robert"))
		want := before
		want.Value = "robert"
		assert.Equal(t, map[string]identity.Identifier{"robert": want}, w.names(ctx, t, bob), "it is the same one")
		assert.Equal(t, "robert@accounts.example", w.account(ctx, t, bob).AccountAddress)
		assert.Equal(t, map[string]string{door.HeldIdentifier: acme}, w.marksOf(ctx, t, bob))
		assert.Equal(t, 1, w.sessions.count(bob))
		assert.Equal(t, []string{eventUpdated}, w.events.of(bob))
	})

	t.Run("one of two is not guessed", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileEmail("bob@example.com"))
		w.gives(ctx, t, bob, profileUsername("bobby"))
		w.gives(ctx, t, bob, profileUsername("bob"))

		err := rename(ctx, w, bob, "robert")
		requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.IdentifierChangeInvalid)
		require.ErrorContains(t, err, "bobby")
		require.NoError(t, rename(ctx, w, bob, "Bob"), "one it has already")
		names := w.names(ctx, t, bob)
		assert.Contains(t, names, "bob")
		assert.Contains(t, names, "bobby")
		assert.Empty(t, w.events.of(bob))
	})

	t.Run("one on a company's domain", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", madeWorking())
		require.NoError(t, rename(ctx, w, bob, "robert@acme.example"))
		given := w.names(ctx, t, bob)["robert@acme.example"]
		assert.Equal(t, "robert@acme.example", given.Address)
		assert.Equal(t, "acme.example", given.Domain)
	})

	t.Run("the same", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileUsername("bob"))
		require.NoError(t, rename(ctx, w, bob, "BOB"))
		assert.Contains(t, w.names(ctx, t, bob), "bob")
		assert.Empty(t, w.events.of(bob))
	})

	t.Run("one somebody else has", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileUsername("bob"))
		w.person(ctx, t, identity.User{Name: "Eve"}, profileUsername("robert"))
		for _, typed := range []string{"robert", "RoBert"} {
			requireProfileRefusal(t, rename(ctx, w, bob, typed), connect.CodeAlreadyExists, refusal.UsernameTaken)
		}
		assert.Contains(t, w.names(ctx, t, bob), "bob")
		assert.Empty(t, w.events.of(bob))
	})

	t.Run("two at once for one name", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		people := []string{
			w.person(ctx, t, identity.User{Name: "Bob"}, profileUsername("bob")),
			w.person(ctx, t, identity.User{Name: "Eve"}, profileUsername("eve")),
		}
		got := 0
		for n, err := range profileAtOnce(len(people), func(n int) error { return rename(ctx, w, people[n], "robert") }) {
			_, has := w.names(ctx, t, people[n])["robert"]
			assert.Equal(t, err == nil, has)
			if has {
				got++
				continue
			}
			requireProfileRefusal(t, err, connect.CodeAlreadyExists, refusal.UsernameTaken)
		}
		assert.Equal(t, 1, got)
	})

	t.Run("one that nobody gets any more", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileUsername("bob"))
		requireProfileRefusal(t, rename(ctx, w, bob, "admin"), connect.CodeInvalidArgument, refusal.UsernameInvalid)
		assert.Contains(t, w.names(ctx, t, bob), "bob")
		eve := w.person(ctx, t, identity.User{Name: "Eve"}, profileUsername("admin"))
		require.NoError(t, rename(ctx, w, eve, "Admin"), "the one they have")
		assert.Empty(t, w.events.of(eve))
	})

	t.Run("one that is no username, and an account that has none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileUsername("bob"))
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
		requireProfileRefusal(t, rename(ctx, w, bob, "b"), connect.CodeInvalidArgument, refusal.UsernameInvalid)
		requireProfileFault(t, rename(ctx, w, alice, "alice"))
		assert.Contains(t, w.names(ctx, t, bob), "bob")
		assert.Len(t, w.names(ctx, t, alice), 1)
	})
}

// keeperStaff is who switches accounts off and on in these tests.
const keeperStaff = "a directory"

func (w *profileWorld) switchOff(ctx context.Context, userID string) error {
	return w.db.InTx(ctx, func(ctx context.Context) error { return w.s.SwitchOff(ctx, userID, keeperStaff) })
}

func (w *profileWorld) switchOn(ctx context.Context, userID string) error {
	return w.db.InTx(ctx, func(ctx context.Context) error { return w.s.SwitchOn(ctx, userID, keeperStaff) })
}

// keeperMerged puts an account into the tables that was merged into another one.
func (w *profileWorld) keeperMerged(ctx context.Context, t *testing.T) string {
	t.Helper()
	into := w.person(ctx, t, identity.User{Name: "Alice"})
	merged := w.person(ctx, t, identity.User{Name: "Alice of before"})
	require.NoError(t, w.s.d.Users.SetMerged(ctx, merged, into, profileStart-profileDay))
	return merged
}

func TestSwitchOff(t *testing.T) {
	t.Parallel()

	for _, status := range []string{identity.StatusActive, identity.StatusPendingParentalConsent} {
		t.Run("one that is "+status+" is out at once", func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			bob := w.person(ctx, t, identity.User{Name: "Bob", Status: status})
			w.as(ctx, bob)
			for range 2 {
				require.NoError(t, w.switchOff(ctx, bob))
			}
			assert.Equal(t, identity.StatusSuspended, w.account(ctx, t, bob).Status)
			assert.Zero(t, w.sessions.count(bob))
			assert.Equal(t, []string{eventDeactivated}, w.events.of(bob), "twice is once")
			lines := w.lines(ctx, t, auditDeactivated)
			require.Len(t, lines, 1)
			assert.Equal(t, bob, lines[0].Target)
			assert.Equal(t, keeperStaff, lines[0].Actor)
		})
	}

	for _, tc := range []struct {
		name string
		make func(ctx context.Context, t *testing.T, w *profileWorld) string
	}{
		{"one that waits for its deletion", func(ctx context.Context, t *testing.T, w *profileWorld) string {
			t.Helper()
			return w.person(ctx, t, profileWaiting(profileStart+profileDay))
		}},
		{"one that waits to be set up", func(ctx context.Context, t *testing.T, w *profileWorld) string {
			t.Helper()
			return w.person(ctx, t, identity.User{Name: "Bob", Status: identity.StatusInvited})
		}},
		{"one that was merged", func(ctx context.Context, t *testing.T, w *profileWorld) string {
			t.Helper()
			return w.keeperMerged(ctx, t)
		}},
		{"one that staff took out of use", func(ctx context.Context, t *testing.T, w *profileWorld) string {
			t.Helper()
			return w.person(ctx, t, identity.User{Name: "Bob", Status: identity.StatusDeactivated})
		}},
	} {
		t.Run(tc.name+" stays so", func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			who := tc.make(ctx, t, w)
			before := w.account(ctx, t, who)
			require.NoError(t, w.switchOff(ctx, who))
			assert.Equal(t, before, w.account(ctx, t, who))
			assert.Empty(t, w.events.of(who))
			assert.Empty(t, w.lines(ctx, t, auditDeactivated))
		})
	}

	t.Run("one that is not there is a fault", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		requireProfileFault(t, w.switchOff(ctx, "nobody"))
	})
}

func TestTakeOut(t *testing.T) {
	t.Parallel()
	const reason = "left the company"
	takeOut := func(ctx context.Context, w *profileWorld, u identity.User) error {
		return w.db.InTx(ctx, func(ctx context.Context) error {
			return w.s.takeOut(ctx, u, identity.StatusDeactivated, keeperStaff, reason)
		})
	}

	t.Run("every device is out, and what is on its way in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice", PasswordHash: profileSecret + " hash"}, profileEmail("alice@acme.example"))
		w.gives(ctx, t, alice, profilePhone("+15550120"))
		address := w.names(ctx, t, alice)["alice@acme.example"].ID
		w.place(ctx, t, acme, alice, address, roleMember)
		agent := w.person(ctx, t, identity.User{Name: "An agent", Kind: identity.UserKindNonHuman, OwnerUserID: alice})
		w.giveLink(ctx, t, alice)
		w.as(ctx, alice)
		w.as(ctx, alice)
		w.as(ctx, agent)

		require.NoError(t, takeOut(ctx, w, w.account(ctx, t, alice)))
		assert.Equal(t, identity.StatusDeactivated, w.account(ctx, t, alice).Status)
		assert.Zero(t, w.sessions.count(alice))
		assert.Equal(t, []identity.End{{Why: whySuspended, By: keeperStaff}}, w.sessions.endsOf(alice))
		assert.ElementsMatch(t, []string{"alice@acme.example", "+15550120"}, w.ended.read(&w.ended.proofs),
			"a sign-in that was begun finishes nowhere")
		assert.False(t, w.linkOpen(ctx, t, alice))

		assert.Equal(t, identity.StatusActive, w.account(ctx, t, agent).Status, "what somebody owns runs without them")
		assert.Equal(t, 1, w.sessions.count(agent))
		assert.Equal(t, 1, profileRead[int](ctx, t, w.db,
			`SELECT count(*) FROM tenant_memberships WHERE project_id = $1 AND user_id = $2 AND identifier_id = $3 AND status = 'active'`,
			identity.ProjectOf(ctx).ID, alice, address), "its place is as it was")

		assert.Equal(t, []string{eventDeactivated}, w.events.of(alice))
		lines := w.lines(ctx, t, auditDeactivated)
		require.Len(t, lines, 1)
		assert.Equal(t, keeperStaff, lines[0].Actor)
		assert.JSONEq(t, `{"reason":"`+reason+`"}`, string(lines[0].Details))
	})

	t.Run("one that is out already is only cleared again", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice", Status: identity.StatusDeactivated}, profileEmail("alice@acme.example"))
		w.giveLink(ctx, t, alice)
		w.as(ctx, alice)
		require.NoError(t, takeOut(ctx, w, w.account(ctx, t, alice)))
		assert.Zero(t, w.sessions.count(alice))
		assert.False(t, w.linkOpen(ctx, t, alice))
		assert.Empty(t, w.events.of(alice))
		assert.Empty(t, w.lines(ctx, t, auditDeactivated))
	})

	t.Run("one that a directory switched off is staff's from now on, and no event says it again", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice", Status: identity.StatusSuspended})
		require.NoError(t, takeOut(ctx, w, w.account(ctx, t, alice)))
		assert.Equal(t, identity.StatusDeactivated, w.account(ctx, t, alice).Status)
		assert.Empty(t, w.events.of(alice))
		lines := w.lines(ctx, t, auditDeactivated)
		require.Len(t, lines, 1)
		assert.Equal(t, keeperStaff, lines[0].Actor)
	})

	t.Run("one that is not as it was read is a fault, and nothing of it ends", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, profileWaiting(profileStart+profileDay))
		read := w.account(ctx, t, alice)
		read.Status = identity.StatusActive
		w.as(ctx, alice)
		requireProfileFault(t, takeOut(ctx, w, read))
		assert.Equal(t, identity.StatusPendingDeletion, w.account(ctx, t, alice).Status)
		assert.Equal(t, 1, w.sessions.count(alice))
	})
}

func TestSwitchOn(t *testing.T) {
	t.Parallel()

	t.Run("one that was off", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		bob := w.person(ctx, t, identity.User{Name: "Bob"})
		require.NoError(t, w.switchOff(ctx, bob))
		for range 2 {
			require.NoError(t, w.switchOn(ctx, bob))
		}
		assert.Equal(t, identity.StatusActive, w.account(ctx, t, bob).Status)
		assert.Equal(t, []string{eventDeactivated, eventUpdated}, w.events.of(bob), "twice is once")
		lines := w.lines(ctx, t, auditReactivated)
		require.Len(t, lines, 1)
		assert.Equal(t, bob, lines[0].Target)
		assert.Equal(t, keeperStaff, lines[0].Actor)
	})

	t.Run("one that staff took out of use stays out, before the directory did and after", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		for _, first := range []string{identity.StatusActive, identity.StatusSuspended} {
			bob := w.person(ctx, t, identity.User{Name: "Bob", Status: first})
			require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
				return w.s.takeOut(ctx, w.account(ctx, t, bob), identity.StatusDeactivated, keeperStaff, "")
			}))
			require.NoError(t, w.switchOff(ctx, bob))
			require.NoError(t, w.switchOn(ctx, bob))
			assert.Equal(t, identity.StatusDeactivated, w.account(ctx, t, bob).Status)
		}
		assert.Empty(t, w.lines(ctx, t, auditReactivated))
	})

	for _, tc := range []struct {
		name string
		u    identity.User
	}{
		{"one that is active", identity.User{Name: "Bob"}},
		{"one that waits for a parent", identity.User{Name: "Bob", Status: identity.StatusPendingParentalConsent}},
		{"one that waits for its deletion", profileWaiting(profileStart + profileDay)},
		{"one that waits to be set up", identity.User{Name: "Bob", Status: identity.StatusInvited}},
	} {
		t.Run(tc.name+" stays so", func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			who := w.person(ctx, t, tc.u)
			before := w.account(ctx, t, who)
			require.NoError(t, w.switchOn(ctx, who))
			assert.Equal(t, before, w.account(ctx, t, who))
			assert.Empty(t, w.events.of(who))
		})
	}

	t.Run("one that was merged opens nothing again", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		merged := w.keeperMerged(ctx, t)
		require.NoError(t, w.switchOn(ctx, merged))
		assert.Equal(t, identity.StatusDeactivated, w.account(ctx, t, merged).Status)
		assert.Empty(t, w.events.of(merged))
	})

	t.Run("one that is not there is a fault", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		requireProfileFault(t, w.switchOn(ctx, "nobody"))
	})
}

func TestOutOfUse(t *testing.T) {
	t.Parallel()
	for status, want := range map[string]bool{
		identity.StatusDeactivated:            true,
		identity.StatusSuspended:              true,
		"":                                    false,
		identity.StatusActive:                 false,
		identity.StatusInvited:                false,
		identity.StatusPendingDeletion:        false,
		identity.StatusPendingParentalConsent: false,
	} {
		assert.Equal(t, want, outOfUse(status), status)
	}
}

func TestBringBack(t *testing.T) {
	t.Parallel()
	bringBack := func(ctx context.Context, w *profileWorld, u identity.User) error {
		return w.db.InTx(ctx, func(ctx context.Context) error { return w.s.bringBack(ctx, u, keeperStaff) })
	}

	t.Run("it signs in with what it had, and no session comes back", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice", PasswordHash: profileSecret + " hash"}, profileEmail("alice@acme.example"))
		w.givePasskey(ctx, t, alice, "a phone")
		w.as(ctx, alice)
		had := w.names(ctx, t, alice)
		require.NoError(t, w.switchOff(ctx, alice))
		require.NoError(t, bringBack(ctx, w, w.account(ctx, t, alice)))

		kept := w.account(ctx, t, alice)
		assert.Equal(t, identity.StatusActive, kept.Status)
		assert.Equal(t, profileSecret+" hash", kept.PasswordHash)
		assert.Equal(t, had, w.names(ctx, t, alice))
		answers, err := w.s.Answers(ctx, alice)
		require.NoError(t, err)
		assert.Equal(t, []string{identity.WayPassword, identity.WayPasskey}, answers)
		assert.Zero(t, w.sessions.count(alice))
	})

	for _, tc := range []struct {
		name     string
		consents bool
		want     string
	}{
		{"a child whose parent took the consent back waits for one", false, identity.StatusPendingParentalConsent},
		{"a child whose parent still agrees is back", true, identity.StatusActive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			child := w.person(ctx, t, identity.User{
				Name: "Eve", Status: identity.StatusDeactivated, DateOfBirthMs: profileBorn(9), Market: "US",
			})
			if tc.consents {
				w.family.consents(child)
			}
			require.NoError(t, bringBack(ctx, w, w.account(ctx, t, child)))
			assert.Equal(t, tc.want, w.account(ctx, t, child).Status)
			assert.Equal(t, []string{eventUpdated}, w.events.of(child))
		})
	}

	t.Run("one that is not out of use, or was merged, is a fault", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		active := w.person(ctx, t, identity.User{Name: "Bob"})
		merged := w.keeperMerged(ctx, t)
		for _, who := range []string{active, merged} {
			requireProfileFault(t, bringBack(ctx, w, w.account(ctx, t, who)))
			assert.Empty(t, w.events.of(who))
		}
		assert.Equal(t, identity.StatusDeactivated, w.account(ctx, t, merged).Status)
	})
}
