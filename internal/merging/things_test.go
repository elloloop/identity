package merging

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// movesNames runs moveNames with the names both accounts have.
func (b *mergeBench) movesNames(ctx context.Context, t *testing.T, survivorID, otherID string) {
	t.Helper()
	mine, err := b.d.Identifiers.Of(ctx, survivorID)
	require.NoError(t, err)
	theirs, err := b.d.Identifiers.Of(ctx, otherID)
	require.NoError(t, err)
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		return b.moveNames(ctx, survivorID, otherID, mine, theirs)
	}))
}

func TestMoveNames(t *testing.T) {
	t.Parallel()

	t.Run("every kind and state keeps its id and its times", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		hers := b.knows(ctx, t, ada, mergeEmail("ada@example.com"), mergeMain)
		b.knows(ctx, t, ada, mergeUsername("ada"))
		moved := []identity.Identifier{
			b.knows(ctx, t, alan, mergeEmail("alan@example.com"), mergeMain),
			b.knows(ctx, t, alan, mergeEmail("typed@example.com"), mergeUnproved),
			b.knows(ctx, t, alan, mergeEmail("offered@example.com"), mergeOffered),
			b.knows(ctx, t, alan, mergeEmail("stopped@example.com"), mergeSuspended),
			b.knows(ctx, t, alan, mergeEmail("back@example.com"), mergeRecovery),
			b.knows(ctx, t, alan, mergePhone("+15550100")),
			b.knows(ctx, t, alan, mergeUsername("alan")),
			b.knows(ctx, t, alan, mergeGoogle("7", "alan@example.com")),
			b.knows(ctx, t, alan, identity.Name{Kind: identity.KindCompany, Value: "8", Source: "a connection"}),
		}
		b.movesNames(ctx, t, ada, alan)
		assert.Empty(t, b.names(ctx, t, alan))
		for _, want := range moved {
			want.UserID, want.IsMain = ada, false
			assert.Equal(t, want, b.name(ctx, t, ada, want.ID))
		}
		assert.Equal(t, hers, b.name(ctx, t, ada, hers.ID), "the survivor's main address stays the main one")
		assert.Len(t, b.names(ctx, t, ada), len(moved)+2, "a username of each is among them")
	})

	t.Run("without a main address it takes the other's", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		b.knows(ctx, t, ada, mergePhone("+15550101"))
		main := b.knows(ctx, t, alan, mergeEmail("alan@example.com"), mergeMain)
		b.movesNames(ctx, t, ada, alan)
		assert.True(t, b.name(ctx, t, ada, main.ID).IsMain)
	})

	t.Run("what counts as a company's way still does", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
		number := b.knows(ctx, t, alan, mergePhone("+15550102"))
		require.NoError(t, b.d.Marks.Set(ctx, identity.CredentialUnderTenant{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: alan, Kind: "identifier", CredentialID: number.ID, TenantID: acme,
			AddedAtMs: b.clock.Load(),
		}))
		b.movesNames(ctx, t, ada, alan)
		marks, err := b.d.Marks.Of(ctx, ada)
		require.NoError(t, err)
		require.Len(t, marks, 1)
		assert.Equal(t, number.ID, marks[0].CredentialID)
		assert.Equal(t, acme, marks[0].TenantID)
	})

	t.Run("one a company took back stays behind", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
		gone := b.knows(ctx, t, alan, mergeEmail("alan@acme.example"))
		_, err := b.d.Identifiers.End(ctx, []string{gone.ID}, "directory", acme, b.clock.Load())
		require.NoError(t, err)
		b.movesNames(ctx, t, ada, alan)
		assert.Empty(t, b.names(ctx, t, ada))
		assert.Equal(t, 1, b.count(ctx, t, "identifiers", "id = $2 AND user_id = $3", gone.ID, alan))
	})

	t.Run("no names", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		b.movesNames(ctx, t, ada, alan)
		assert.Empty(t, b.names(ctx, t, ada))
	})
}

func TestMoveSecondStep(t *testing.T) {
	t.Parallel()
	works := func(codes ...string) func(context.Context, *testing.T, *mergeBench, string) {
		return func(ctx context.Context, t *testing.T, b *mergeBench, userID string) {
			t.Helper()
			b.authenticator(ctx, t, userID, codes...)
			b.counts(ctx, t, userID, "acme", door.HeldAuthenticator, door.HeldPassword, door.HeldRecoveryCodes)
			require.NoError(t, b.d.Users.SetTwoSteps(ctx, userID, true, 1))
		}
	}
	begun := func(ctx context.Context, t *testing.T, b *mergeBench, userID string) {
		t.Helper()
		b.begins(ctx, t, userID)
	}
	for name, c := range map[string]struct {
		mine, theirs []func(context.Context, *testing.T, *mergeBench, string)
		// want is what the survivor has after it, and left what the other keeps, of what the two had.
		want, left func(mine, theirs mergeSteps) mergeSteps
	}{
		"the other has one": {
			theirs: []func(context.Context, *testing.T, *mergeBench, string){works("one", "two")},
			want: func(_, theirs mergeSteps) mergeSteps {
				theirs.marks = []string{door.HeldAuthenticator, door.HeldRecoveryCodes}
				return theirs
			},
			left: func(_, _ mergeSteps) mergeSteps { return mergeSteps{marks: []string{door.HeldPassword}, asked: true} },
		},
		"the other has one and began another, and so did the survivor": {
			mine:   []func(context.Context, *testing.T, *mergeBench, string){begun},
			theirs: []func(context.Context, *testing.T, *mergeBench, string){works("one"), begun},
			want: func(mine, theirs mergeSteps) mergeSteps {
				return mergeSteps{
					works: theirs.works, begun: mine.begun, codes: []string{"one"},
					marks: []string{door.HeldAuthenticator, door.HeldRecoveryCodes}, asked: true,
				}
			},
			left: func(_, theirs mergeSteps) mergeSteps {
				return mergeSteps{begun: theirs.begun, marks: []string{door.HeldPassword}, asked: true}
			},
		},
		"the other has one, and the survivor codes of one that is gone, which a company's way opened": {
			mine: []func(context.Context, *testing.T, *mergeBench, string){
				func(ctx context.Context, t *testing.T, b *mergeBench, userID string) {
					t.Helper()
					require.NoError(t, b.d.RecoveryCodes.Replace(ctx, userID, []string{"one", "old"}, 1))
					b.counts(ctx, t, userID, "beta", door.HeldRecoveryCodes)
				},
			},
			theirs: []func(context.Context, *testing.T, *mergeBench, string){
				func(ctx context.Context, t *testing.T, b *mergeBench, userID string) {
					t.Helper()
					b.authenticator(ctx, t, userID, "one")
				},
			},
			want: func(_, theirs mergeSteps) mergeSteps {
				return mergeSteps{works: theirs.works, codes: []string{"one"}, asked: true}
			},
			left: func(_, _ mergeSteps) mergeSteps { return mergeSteps{} },
		},
		"both have one": {
			mine:   []func(context.Context, *testing.T, *mergeBench, string){works("hers")},
			theirs: []func(context.Context, *testing.T, *mergeBench, string){works("his")},
		},
		"the survivor has one": {
			mine: []func(context.Context, *testing.T, *mergeBench, string){works("hers")},
		},
		"the other began one": {
			theirs: []func(context.Context, *testing.T, *mergeBench, string){begun},
		},
		"the other is asked for two steps and has nothing to answer with": {
			theirs: []func(context.Context, *testing.T, *mergeBench, string){
				func(ctx context.Context, t *testing.T, b *mergeBench, userID string) {
					t.Helper()
					require.NoError(t, b.d.Users.SetTwoSteps(ctx, userID, true, 1))
				},
			},
		},
		"neither has one": {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newMergeBench(t)
			ada, alan, bob := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.person(ctx, t, "bob")
			for _, has := range c.mine {
				has(ctx, t, b, ada)
			}
			for _, has := range c.theirs {
				has(ctx, t, b, alan)
			}
			works("bob's")(ctx, t, b, bob)
			mine, theirs, bobs, before := b.steps(ctx, t, ada), b.steps(ctx, t, alan), b.steps(ctx, t, bob), b.tables(ctx, t)

			for _, call := range []string{"once", "again"} {
				require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.moveSecondStep(ctx, ada, alan) }), call)
				if c.want == nil {
					assert.Equal(t, before, b.tables(ctx, t), "%s: nothing moves", call)
					continue
				}
				assert.Equal(t, c.want(mine, theirs), b.steps(ctx, t, ada), call)
				assert.Equal(t, c.left(mine, theirs), b.steps(ctx, t, alan), call)
				assert.Equal(t, bobs, b.steps(ctx, t, bob), call)
			}
		})
	}
}

func TestDropWays(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
	project := identity.ProjectOf(ctx).ID
	resetLink := func(userID string) string {
		row := store.PasswordResetToken{
			ID: identity.NewID(), ProjectID: project, TokenHash: "digest of " + userID, UserID: userID, Address: "alan@example.com",
			ExpiresAtMs: b.clock.Load() + mergeHour, CreatedAtMs: b.clock.Load(),
		}
		require.NoError(t, b.d.ResetTokens.Insert(ctx, row))
		return row.TokenHash
	}
	var devices, links []string
	for i, who := range []string{ada, alan} {
		devices = append(devices, b.passkey(ctx, t, who))
		b.authenticator(ctx, t, who, "one of "+who, "another of "+who)
		links = append(links, resetLink(who))
		require.NoError(t, b.d.Marks.Set(ctx, identity.CredentialUnderTenant{
			ProjectID: project, UserID: who, Kind: "password", TenantID: acme, AddedAtMs: b.clock.Load(),
		}))
		added, err := b.d.Attached.Insert(ctx, identity.AttachedLogin{
			ID: identity.NewID(), ProjectID: project, TenantID: acme, UserID: who, Kind: identity.KindPhone, Value: fmt.Sprintf("+1555010%d", i),
			AddedAtMs: b.clock.Load(),
		})
		require.NoError(t, err)
		require.True(t, added)
	}
	b.passkey(ctx, t, alan)
	has := func(userID string) map[string]int {
		found := map[string]int{}
		for _, table := range []string{"passkeys", "totp_secrets", "recovery_codes", "credentials_under_tenant", "attached_logins"} {
			found[table] = b.count(ctx, t, table, "user_id = $2", userID)
		}
		return found
	}
	hers := has(ada)

	passkeys, err := b.dropWays(ctx, alan)
	require.NoError(t, err)
	assert.Equal(t, 2, passkeys)
	assert.Equal(t, map[string]int{
		"passkeys": 0, "totp_secrets": 0, "recovery_codes": 0, "credentials_under_tenant": 0, "attached_logins": 0,
	}, has(alan))
	assert.Equal(t, hers, has(ada), "the survivor's stay")

	mine, err := b.d.Passkeys.ByCredential(ctx, devices[0])
	require.NoError(t, err)
	assert.NotNil(t, mine)
	theirs, err := b.d.Passkeys.ByCredential(ctx, devices[1])
	require.NoError(t, err)
	assert.Nil(t, theirs, "a passkey of the other finds nobody")
	open, err := b.d.ResetTokens.ByHash(ctx, links[0])
	require.NoError(t, err)
	require.NotNil(t, open)
	assert.Zero(t, open.ConsumedAtMs)
	void, err := b.d.ResetTokens.ByHash(ctx, links[1])
	require.NoError(t, err)
	require.NotNil(t, void)
	assert.Equal(t, b.clock.Load(), void.ConsumedAtMs, "a reset link of the other opens nothing")

	passkeys, err = b.dropWays(ctx, b.person(ctx, t, "nothing"))
	require.NoError(t, err)
	assert.Zero(t, passkeys, "an account that has none")
}

func TestMoveAppPasswords(t *testing.T) {
	t.Parallel()

	t.Run("both have both", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string]struct {
			take         bool
			opens, ended []string
			moved        int
		}{
			"the survivor keeps its issued address": {
				opens: []string{"hers", "hers, issued", "his"}, ended: []string{"his, issued", "his, over"}, moved: 1,
			},
			"the survivor takes the other's": {
				take: true, opens: []string{"hers", "his", "his, issued"}, ended: []string{"hers, issued", "his, over"}, moved: 2,
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newMergeBench(t)
				ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
				hers := b.knows(ctx, t, ada, mergeEmail("ada@example.com"))
				his := b.knows(ctx, t, alan, mergeEmail("alan@example.com"))
				b.appPassword(ctx, t, ada, hers.ID, "hers")
				b.appPassword(ctx, t, ada, "", "hers, issued")
				b.appPassword(ctx, t, alan, his.ID, "his")
				b.appPassword(ctx, t, alan, "", "his, issued")
				over := b.appPassword(ctx, t, alan, his.ID, "his, over")
				_, err := b.d.AppPasswords.Revoke(ctx, alan, over.ID, b.clock.Load())
				require.NoError(t, err)

				moved, err := b.moveAppPasswords(ctx, ada, alan, c.take)
				require.NoError(t, err)
				assert.Equal(t, c.moved, moved, "the live ones that moved")
				for _, secret := range c.opens {
					assert.NotNil(t, b.opensMail(ctx, t, ada, secret), secret)
				}
				for _, secret := range c.ended {
					assert.Nil(t, b.opensMail(ctx, t, ada, secret), secret)
				}
				assert.Equal(t, his.ID, b.opensMail(ctx, t, ada, "his").IdentifierID, "it goes with the address it was made for")
				assert.Equal(t, 5, b.count(ctx, t, "app_passwords", "user_id = $2", ada), "those that ended moved too")
				assert.Zero(t, b.count(ctx, t, "app_passwords", "user_id = $2", alan))
			})
		}
	})

	t.Run("a mail program goes on with the password it has", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		// The survivor signs in with an account at a provider that carries the very address. It stays a name beside it.
		b.knows(ctx, t, ada, mergeGoogle("7", "alan@example.com"))
		his := b.knows(ctx, t, alan, mergeEmail("alan@example.com"))
		b.appPassword(ctx, t, alan, his.ID, "his")
		b.movesNames(ctx, t, ada, alan)
		_, err := b.moveAppPasswords(ctx, ada, alan, false)
		require.NoError(t, err)

		holder, err := b.d.AppPasswords.Holder(ctx, []string{"alan@example.com"}, "", "", b.clock.Load())
		require.NoError(t, err)
		require.NotNil(t, holder)
		assert.Equal(t, ada, holder.UserID)
		digest := sha256.Sum256([]byte("his"))
		found, err := b.d.AppPasswords.ByDigest(ctx, holder.UserID, digest[:])
		require.NoError(t, err)
		require.NotNil(t, found)
		assert.Equal(t, holder.IdentifierID, found.IdentifierID, "the address and the password name the same identifier")
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		moved, err := b.moveAppPasswords(ctx, b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), true)
		require.NoError(t, err)
		assert.Zero(t, moved)
	})
}

func TestMoveRecords(t *testing.T) {
	t.Parallel()
	// A table that only one group writes, in the order of the groups, with the name each group goes by.
	groups := []struct{ table, name string }{
		{"tenant_member_removals", "what companies wrote of a person"},
		{"directory_people", "whom a directory knows"},
		{"tenant_invitations", "invitations"},
		{"oidc_consents", "consents"},
		{"app_access", "who may open an app"},
		{"guardian_edges", "family"},
		{"project_members", "roles in the project"},
	}
	cut := &storetest.Cut{}
	b, ctx := newMergeBench(t, cut.Into)
	ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")

	var seen []string
	cut.When(func(sql string) storetest.Fate {
		for _, group := range groups {
			if strings.Contains(sql, group.table) && (len(seen) == 0 || seen[len(seen)-1] != group.table) {
				seen = append(seen, group.table)
			}
		}
		return storetest.Answered
	})
	moves := func() error {
		return b.db.InTx(ctx, func(ctx context.Context) error { return b.moveRecords(ctx, ada, alan) })
	}
	require.NoError(t, moves())
	cut.When(nil)
	want := make([]string, 0, len(groups))
	for _, group := range groups {
		want = append(want, group.table)
	}
	assert.Equal(t, want, seen, "each group once, in order")

	for _, group := range groups {
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, group.table) {
				return storetest.Lost
			}
			return storetest.Answered
		})
		err := moves()
		cut.When(nil)
		require.Error(t, err, group.name)
		assert.Contains(t, err.Error(), "moving "+group.name+":")
		assert.NotContains(t, err.Error(), ada)
		assert.NotContains(t, err.Error(), alan)
	}
}

// movesNonHumans runs moveNonHumans in a transaction, as a merge does.
func (b *mergeBench) movesNonHumans(ctx context.Context, survivorID, otherID string) (moved int, err error) {
	err = b.db.InTx(ctx, func(ctx context.Context) error {
		moved, err = b.moveNonHumans(ctx, survivorID, otherID)
		return err
	})
	return moved, err
}

func TestMoveNonHumans(t *testing.T) {
	t.Parallel()

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		b.fails("")
		moved, err := b.movesNonHumans(ctx, b.person(ctx, t, "ada"), b.person(ctx, t, "alan"))
		require.NoError(t, err)
		assert.Zero(t, moved)
		assert.Empty(t, b.parts(), "nobody is told of nothing")
	})

	t.Run("keys and sessions stop, and the owner hears of it once for each", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		one, two, bare := b.robot(ctx, t, "one", alan, ""), b.robot(ctx, t, "two", alan, ""), b.robot(ctx, t, "bare", alan, "")
		hers := b.robot(ctx, t, "hers", ada, "")
		keys := []string{b.key(ctx, t, one, alan), b.key(ctx, t, one, alan), b.key(ctx, t, two, alan)}
		stays := b.key(ctx, t, hers, ada)
		sids := []string{b.session(ctx, t, one), b.session(ctx, t, two), b.session(ctx, t, hers)}

		moved, err := b.movesNonHumans(ctx, ada, alan)
		require.NoError(t, err)
		assert.Equal(t, 3, moved)
		for _, id := range []string{one, two, bare} {
			who := b.robotIs(ctx, t, id)
			assert.Equal(t, ada, who.OwnerUserID)
			assert.Equal(t, identity.StatusActive, who.Status)
		}
		for _, id := range keys {
			key := b.keyIs(ctx, t, id)
			assert.Equal(t, b.clock.Load(), key.RevokedAtMs)
			assert.Equal(t, keysStopped, key.RevocationReason)
		}
		assert.Zero(t, b.keyIs(ctx, t, stays).RevokedAtMs, "a key of what the survivor had")
		assert.Equal(t, []string{whyMerged, whyMerged, mergeOpen}, b.why(ctx, t, sids...))
		told := map[string]int{}
		for _, event := range b.events.of("non_human.key_revoked") {
			assert.Equal(t, ada, event.UserID)
			told[event.NonHumanID] += event.Count
		}
		assert.Equal(t, map[string]int{one: 2, two: 1}, told)
	})

	t.Run("what was offered", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, carl := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.person(ctx, t, "carl")
		project := identity.ProjectOf(ctx).ID
		toHim, toHer, back := b.robot(ctx, t, "to him", carl, ""), b.robot(ctx, t, "to her", alan, ""), b.robot(ctx, t, "back", ada, "")
		require.NoError(t, b.d.NonHumans.SetOffer(ctx, project, toHim, alan, b.clock.Load()))
		require.NoError(t, b.d.NonHumans.SetOffer(ctx, project, toHer, ada, b.clock.Load()))
		require.NoError(t, b.d.NonHumans.SetOffer(ctx, project, back, alan, b.clock.Load()))

		moved, err := b.movesNonHumans(ctx, ada, alan)
		require.NoError(t, err)
		assert.Equal(t, 1, moved)
		who := b.robotIs(ctx, t, toHim)
		assert.Equal(t, carl, who.OwnerUserID)
		assert.Equal(t, ada, who.PendingOwnerUserID, "offered to the other, it is offered to the survivor")
		for _, id := range []string{toHer, back} {
			who := b.robotIs(ctx, t, id)
			assert.Equal(t, ada, who.OwnerUserID)
			assert.Empty(t, who.PendingOwnerUserID, "one of the two offered it to the other, and nothing waits any more")
		}
	})

	t.Run("a company's identity goes on with the key the other added", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
		theirs := b.robot(ctx, t, "of acme", "", acme)
		key, sid := b.key(ctx, t, theirs, alan), b.session(ctx, t, theirs)
		moved, err := b.movesNonHumans(ctx, ada, alan)
		require.NoError(t, err)
		assert.Zero(t, moved)
		now := b.keyIs(ctx, t, key)
		assert.Zero(t, now.RevokedAtMs)
		assert.Equal(t, ada, now.FirstAddedBy)
		assert.Equal(t, alan, now.CreatedBy, "who wrote the row is history")
		assert.Equal(t, []string{mergeOpen}, b.why(ctx, t, sid))
		assert.Equal(t, acme, b.robotIs(ctx, t, theirs).OwnerTenantID)
	})

	t.Run("an approval of the version before stays as it is", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		mergeApproval(ctx, t, b, "of alan", alan)
		mergeApproval(ctx, t, b, "of ada", ada)
		_, err := b.movesNonHumans(ctx, ada, alan)
		require.NoError(t, err)
		assert.Equal(t, 1, b.count(ctx, t, "non_human_identity_authorizations", "owner_id = $2 AND revoked_at_ms = 0", alan))
		assert.Equal(t, 1, b.count(ctx, t, "non_human_identity_authorizations", "owner_id = $2 AND revoked_at_ms = 0", ada))
	})
}

// mergeApproval has a person allow a client to act for a non-human identity of theirs.
func mergeApproval(ctx context.Context, t *testing.T, b *mergeBench, id, ownerID string) {
	t.Helper()
	project := identity.ProjectOf(ctx).ID
	if b.count(ctx, t, "oauth_clients", "id = 'robots'") == 0 {
		b.olderClients(ctx, t)
		b.exec(ctx, t, `INSERT INTO oauth_clients (project_id, id, kind, registration_json, revision, created_at_ms, updated_at_ms, consent_revision)
			VALUES ($1, 'robots', 'native_public', '{}', 1, 1, 1, 1)`, project)
	}
	b.exec(ctx, t, `INSERT INTO non_human_identity_authorizations (project_id, id, client_id, owner_id, data_json, revision, revoked_at_ms, expires_at_ms)
		VALUES ($1, $2, 'robots', $3, '{}', 1, 0, $4)`, project, project+"-"+id, ownerID, b.clock.Load()+mergeDay)
}

func TestKeepProfile(t *testing.T) {
	t.Parallel()
	born, later := int64(631152000000), int64(662688000000)
	for name, c := range map[string]struct {
		survivor, other, want identity.User
	}{
		"a name only the other has": {other: identity.User{Name: "Alan"}, want: identity.User{Name: "Alan"}},
		"both have a name": {
			survivor: identity.User{Name: "Ada"}, other: identity.User{Name: "Alan"}, want: identity.User{Name: "Ada"},
		},
		"a date of birth only the other has": {
			other: identity.User{DateOfBirthMs: &born}, want: identity.User{DateOfBirthMs: &born},
		},
		"both have a date of birth": {
			survivor: identity.User{DateOfBirthMs: &later}, other: identity.User{DateOfBirthMs: &born},
			want: identity.User{DateOfBirthMs: &later},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newMergeBench(t)
			like := func(has identity.User) func(*identity.User) {
				return func(u *identity.User) { u.Name, u.DateOfBirthMs = has.Name, has.DateOfBirthMs }
			}
			ada, alan := b.person(ctx, t, "ada", like(c.survivor)), b.person(ctx, t, "alan", like(c.other))
			b.keepsProfile(ctx, t, ada, alan, false)
			got := b.account(ctx, t, ada)
			assert.Equal(t, c.want.Name, got.Name)
			assert.Equal(t, c.want.DateOfBirthMs, got.DateOfBirthMs)
			assert.Equal(t, identity.StatusActive, got.Status)
			assert.Equal(t, c.other.Name, b.account(ctx, t, alan).Name, "the other's stays as it was")
		})
	}

	t.Run("a check only the other passed", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada", func(u *identity.User) { u.Name = "" }), b.person(ctx, t, "alan")
		checkedAt := b.clock.Load() - mergeDay
		require.NoError(t, b.d.Users.SetChecked(ctx, alan, checkedAt))
		b.keepsProfile(ctx, t, ada, alan, false)
		got := b.account(ctx, t, ada)
		assert.True(t, got.IDVVerified)
		assert.Equal(t, checkedAt, got.IDVVerifiedAt, "when they were checked, not when the accounts were joined")
		assert.Equal(t, b.clock.Load(), got.UpdatedAt.UnixMilli(), "the last change is the merge")
	})

	t.Run("nothing to take changes nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		before := b.account(ctx, t, ada)
		b.keepsProfile(ctx, t, ada, alan, false)
		assert.Equal(t, before, b.account(ctx, t, ada))
	})

	t.Run("the addresses the project issued", func(t *testing.T) {
		t.Parallel()
		const hers, his = "ada@people.example", "alan@people.example"
		for name, c := range map[string]struct {
			has, want [2]string
			take      bool
		}{
			"both, and it takes the other's":           {has: [2]string{hers, his}, take: true, want: [2]string{his, hers}},
			"both, and each keeps its own":             {has: [2]string{hers, his}, want: [2]string{hers, his}},
			"the other's only, and it takes that":      {has: [2]string{"", his}, take: true, want: [2]string{his, ""}},
			"the other's only, and it does not":        {has: [2]string{"", his}, want: [2]string{"", his}},
			"the survivor's only, and nothing to take": {has: [2]string{hers, ""}, want: [2]string{hers, ""}},
			"none": {},
		} {
			b, ctx := newMergeBench(t)
			ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
			for i, who := range []string{ada, alan} {
				if c.has[i] != "" {
					require.NoError(t, b.issue(ctx, who, "", c.has[i], b.clock.Load()), name)
				}
			}
			b.keepsProfile(ctx, t, ada, alan, c.take)
			assert.Equal(t, c.want, [2]string{b.account(ctx, t, ada).AccountAddress, b.account(ctx, t, alan).AccountAddress}, name)
			for _, address := range c.has {
				if address == "" {
					continue
				}
				carl := b.person(ctx, t, "carl-"+address)
				require.ErrorIs(t, b.issue(ctx, carl, "", address, b.clock.Load()), errAddressMeanwhile, "%s: %s is free", name, address)
			}
		}
	})
}

// keepsProfile runs keepProfile as a merge does: the other account is retired by then, and freed its issued address.
func (b *mergeBench) keepsProfile(ctx context.Context, t *testing.T, survivorID, otherID string, takeAddress bool) {
	t.Helper()
	survivor, other := b.account(ctx, t, survivorID), b.account(ctx, t, otherID)
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		if err := b.d.Users.SetMerged(ctx, otherID, survivorID, b.clock.Load()); err != nil {
			return err
		}
		return b.keepProfile(ctx, survivor, other, takeAddress)
	}))
}

func TestIssue(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	ada := b.person(ctx, t, "ada")
	require.NoError(t, b.issue(ctx, ada, "", "ada@people.example", 5))
	assert.Equal(t, "ada@people.example", b.account(ctx, t, ada).AccountAddress)
	require.ErrorIs(t, b.issue(ctx, ada, "somebody@people.example", "other@people.example", 6), errAddressMeanwhile,
		"it has another one than it was read with")
}

func TestProfileOf(t *testing.T) {
	t.Parallel()
	text := func(s string) *string { return &s }
	born := int64(631152000000)
	full := identity.User{
		Name: "Alan", AvatarURL: "https://example.com/alan.png", Market: "in", Role: identity.RoleAdmin, DateOfBirthMs: &born,
		IDVVerified: true, IDVVerifiedAt: 7, PasswordHash: "a digest", LockedUntil: 9,
	}
	empty := identity.User{Role: identity.RoleMember}
	mine := identity.User{Name: "Ada", AvatarURL: "https://example.com/ada.png", Market: "gb", Role: identity.RoleAdmin}
	mine.DateOfBirthMs, mine.IDVVerified, mine.IDVVerifiedAt = new(int64), true, 3
	for name, c := range map[string]struct {
		survivor, other identity.User
		change          store.UserChange
		more            kept
	}{
		"only the other has them": {
			empty, full,
			store.UserChange{Name: text("Alan"), AvatarURL: text("https://example.com/alan.png"), Market: text("in"), Role: text(identity.RoleAdmin)},
			kept{bornMs: &born, checkedAtMs: 7},
		},
		"only the survivor has them": {full, empty, store.UserChange{}, kept{}},
		"both have them":             {mine, full, store.UserChange{}, kept{}},
		"neither has them":           {empty, empty, store.UserChange{}, kept{}},
		"the survivor is a guest of the project, the other a member": {
			identity.User{Role: "guest"}, empty, store.UserChange{}, kept{},
		},
	} {
		change, more := profileOf(c.survivor, c.other)
		assert.Equal(t, c.change, change, name)
		assert.Equal(t, c.more, more, name)
	}
}

func TestKeepLanguage(t *testing.T) {
	t.Parallel()
	chosen := func(language string) *mergeLanguage { return &mergeLanguage{language: language, chosen: true} }
	heard := func(language string) *mergeLanguage { return &mergeLanguage{language: language} }
	for name, c := range map[string]struct{ mine, theirs, want *mergeLanguage }{
		"chosen on both":                         {chosen("hi"), chosen("de"), chosen("hi")},
		"chosen on the other only":               {nil, chosen("de"), chosen("de")},
		"chosen on the other, heard on mine":     {heard("hi"), chosen("de"), chosen("de")},
		"chosen on the survivor only":            {chosen("hi"), nil, chosen("hi")},
		"chosen on the survivor, heard on other": {chosen("hi"), heard("de"), chosen("hi")},
		"only heard on both":                     {heard("hi"), heard("de"), heard("hi")},
		"only heard on the other":                {nil, heard("de"), nil},
		"neither has one":                        {},
	} {
		b, ctx := newMergeBench(t)
		project := identity.ProjectOf(ctx).ID
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		for who, has := range map[string]*mergeLanguage{ada: c.mine, alan: c.theirs} {
			switch {
			case has == nil:
			case has.chosen:
				require.NoError(t, b.d.Languages.Choose(ctx, project, who, has.language, b.clock.Load()), name)
			default:
				require.NoError(t, b.d.Languages.Heard(ctx, project, who, has.language, b.clock.Load()), name)
			}
		}
		require.NoError(t, b.keepLanguage(ctx, ada, alan), name)
		of := func(who string) *mergeLanguage {
			found, err := b.d.Languages.Of(ctx, project, who)
			require.NoError(t, err, name)
			if found == nil {
				return nil
			}
			return &mergeLanguage{language: found.Language, chosen: found.Chosen}
		}
		assert.Equal(t, c.want, of(ada), name)
		assert.Nil(t, of(alan), name)
	}
}

// mergeLanguage is the language of an account, as somebody chose it or as an app said it.
type mergeLanguage struct {
	language string
	chosen   bool
}

func TestThingsSayWhatWentWrong(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
	b.robot(ctx, t, "one", alan, "")
	b.key(ctx, t, identity.ProjectOf(ctx).ID+"-one", alan)
	for _, part := range []string{"Ending.Sessions", "Events.Write"} {
		b.fails(part)
		_, err := b.movesNonHumans(ctx, ada, alan)
		require.ErrorIs(t, err, errMergeBroken, part)
		assert.NotContains(t, err.Error(), alan, part)
	}
	b.fails("")
	assert.Equal(t, alan, b.robotIs(ctx, t, identity.ProjectOf(ctx).ID+"-one").OwnerUserID, "it was undone")

	over, cancel := context.WithDeadline(ctx, time.Unix(0, 0))
	defer cancel()
	for name, call := range map[string]func() error{
		"names":    func() error { return b.moveNames(over, ada, alan, nil, nil) },
		"steps":    func() error { return b.moveSecondStep(over, ada, alan) },
		"ways":     func() error { _, err := b.dropWays(over, alan); return err },
		"mail":     func() error { _, err := b.moveAppPasswords(over, ada, alan, false); return err },
		"records":  func() error { return b.moveRecords(over, ada, alan) },
		"language": func() error { return b.keepLanguage(over, ada, alan) },
		"keys":     func() error { return b.stopKeys(over, ada, []string{alan}, 1) },
	} {
		err := call()
		require.ErrorIs(t, err, context.DeadlineExceeded, name)
		assert.NotContains(t, err.Error(), alan, name)
	}
}
