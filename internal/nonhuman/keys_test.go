package nonhuman

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

const keysDay = 24 * makingHour

// keysBench is the shared bench with a clock a test may move, rules it may set, and a teller that remembers.
type keysBench struct {
	*makingBench
	clock  atomic.Int64
	teller *keysTeller
}

func newKeysBench(t *testing.T) *keysBench {
	t.Helper()
	b := &keysBench{makingBench: newMakingBench(t), teller: &keysTeller{}}
	b.clock.Store(makingNow)
	b.now = b.clock.Load
	b.d.Rules, b.d.Teller = keysRules{}, b.teller
	return b
}

type keysRuleKey struct{}

// keysAsks is ctx where every company asks this of its identities.
func keysAsks(ctx context.Context, rule string) context.Context {
	return context.WithValue(ctx, keysRuleKey{}, rule)
}

type keysRules struct{ identity.Rules }

func (keysRules) Of(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	rule, _ := ctx.Value(keysRuleKey{}).(string)
	return identity.TenantRule{TenantID: tenantID, NonHuman: json.RawMessage(rule)}, nil
}

// keysMessage is a message that was told once its transaction was committed.
type keysMessage struct {
	kind  string
	about identity.Told
}

// keysTeller remembers what it was asked to tell, or fails with fault.
type keysTeller struct {
	identity.Teller
	fault error
	mu    sync.Mutex
	told  []keysMessage
}

func (k *keysTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	if k.fault != nil {
		return k.fault
	}
	store.After(ctx, func(context.Context) {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.told = append(k.told, keysMessage{kind: kind, about: about})
	})
	return nil
}

// of returns what was told in the project of ctx.
func (k *keysTeller) of(ctx context.Context) []keysMessage {
	k.mu.Lock()
	defer k.mu.Unlock()
	var told []keysMessage
	for _, one := range k.told {
		if one.about.ProjectID == identity.ProjectOf(ctx).ID {
			told = append(told, one)
		}
	}
	return told
}

// lately is ctx with a caller who signed in a minute ago, with two steps.
func (b *keysBench) lately(ctx context.Context) context.Context {
	c := identity.CallerOf(ctx)
	c.Claims.AuthTime, c.Claims.AMR = b.clock.Load()/1000-60, []string{"pwd", "mfa"}
	return identity.WithCaller(ctx, c)
}

// keysAcme is a company with two people who manage its identities, and an identity of its own.
type keysAcme struct{ id, bob, carol, nightly string }

func (b *keysBench) acme(ctx context.Context, t *testing.T) keysAcme {
	t.Helper()
	acme := keysAcme{id: b.company(ctx, t, "acme"), bob: b.person(ctx, t, "bob"), carol: b.person(ctx, t, "carol")}
	acme.nightly = b.existing(ctx, t, "", "Nightly", makingOwnOf(acme.id))
	b.place(ctx, t, acme.id, acme.bob, identity.RoleAdmin)
	b.place(ctx, t, acme.id, acme.carol, identity.RoleOwner)
	b.place(ctx, t, acme.id, acme.nightly, identity.RoleMember)
	return acme
}

// manages is ctx for a call of somebody who stands in a company to manage it, and signed in a minute ago.
func (b *keysBench) manages(ctx context.Context, tenantID, userID string) context.Context {
	return b.lately(makingCaller(ctx, userID, makingInside(tenantID)))
}

// placeBecomes changes the row of somebody's place in a company, such as "role = 'member'".
func (b *keysBench) placeBecomes(ctx context.Context, t *testing.T, tenantID, userID, what string) {
	t.Helper()
	b.exec(ctx, t, `UPDATE tenant_memberships SET `+what+` WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID)
}

// leaves ends somebody's place in a company, and what hangs on it here.
func (b *keysBench) leaves(ctx context.Context, tenantID, userID string) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		_, err := b.db.Exec(ctx, `DELETE FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
			identity.ProjectOf(ctx).ID, tenantID, userID)
		if err != nil {
			return err
		}
		_, err = b.Left(ctx, tenantID, userID)
		return err
	})
}

// rows are the keys of an identity as their table has them, the newest first.
func (b *keysBench) rows(ctx context.Context, t *testing.T, identityID string) []identity.NonHumanKey {
	t.Helper()
	keys, err := b.d.Keys.Of(ctx, identity.ProjectOf(ctx).ID, identityID)
	require.NoError(t, err)
	return keys
}

// written gives an identity a key whose row is not that of a key that works.
func (b *keysBench) written(ctx context.Context, t *testing.T, identityID, adderID string, change func(*identity.NonHumanKey)) makingKey {
	t.Helper()
	k := keysMade(t)
	k.id, k.identityID = identity.NewID(), identityID
	row := k.row(ctx, identityID, adderID)
	change(&row)
	added, err := b.d.Keys.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return k
}

// ranOutKey is a key of an identity that ran out a second ago.
func (b *keysBench) ranOutKey(ctx context.Context, t *testing.T, identityID, adderID string) makingKey {
	t.Helper()
	return b.written(ctx, t, identityID, adderID, func(row *identity.NonHumanKey) { row.ExpiresAtMs = makingNow - 1000 })
}

// revokedKey is a key of an identity that somebody stopped a second ago, because it was compromised.
func (b *keysBench) revokedKey(ctx context.Context, t *testing.T, identityID, adderID string) makingKey {
	t.Helper()
	k := b.key(ctx, t, identityID, adderID)
	stopped, err := b.d.Keys.Revoke(ctx, identity.ProjectOf(ctx).ID, identityID, k.id, RevokedCompromised, makingNow-1000)
	require.NoError(t, err)
	require.True(t, stopped)
	return k
}

// asserts is what the program that holds a key signs at this moment, with what change says beside.
func (b *keysBench) asserts(ctx context.Context, k makingKey, change func(*jwt.NonHumanIdentityAssertion)) (string, error) {
	jti, err := jwt.NewNonHumanIdentityJTI()
	if err != nil {
		return "", err
	}
	now := b.clock.Load() / 1000
	says := &jwt.NonHumanIdentityAssertion{
		Type: jwt.NonHumanIdentityAssertionType, KeyID: k.id, Issuer: k.identityID, Subject: k.identityID,
		Audience: jwt.NonHumanIdentityAudience(makingIssuer, identity.ProjectOf(ctx).ID),
		IssuedAt: now, ExpiresAt: now + 60, JWTID: jti,
	}
	change(says)
	return jwt.SignNonHumanIdentityAssertion(says, k.private)
}

// enters signs in the program that holds a key, in a company or in none, and returns the id of its session.
func (b *keysBench) enters(ctx context.Context, k makingKey, tenantID string) (string, error) {
	assertion, err := b.asserts(ctx, k, func(says *jwt.NonHumanIdentityAssertion) { says.Tenant = tenantID })
	if err != nil {
		return "", err
	}
	token, err := b.SignIn(identity.WithCaller(ctx, identity.Caller{Network: makingFrom}), assertion)
	return token.Session.SID, err
}

// rotates has the program that holds a key put next in its place, and returns the new key as it was answered.
func (b *keysBench) rotates(ctx context.Context, k, next makingKey) (identity.NonHumanKey, error) {
	assertion, err := b.asserts(ctx, k, func(says *jwt.NonHumanIdentityAssertion) {
		says.Type = jwt.NonHumanIdentityRotationType
		says.NewKey = &jwt.NonHumanIdentityNewKey{Name: "next", Algorithm: jwt.NonHumanIdentityAlgEdDSA, PublicKey: next.public}
	})
	if err != nil {
		return identity.NonHumanKey{}, err
	}
	added, _, err := b.Rotate(identity.WithCaller(ctx, identity.Caller{Network: makingFrom}), assertion)
	return added, err
}

// keysMade is a new pair of keys that no identity has yet.
func keysMade(t *testing.T) makingKey {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	return makingKey{public: der, private: private}
}

// keysAdding asks for a key of an identity, for as long as it may last.
func keysAdding(identityID string, k makingKey) NewKey {
	return NewKey{IdentityID: identityID, Name: "runtime", Algorithm: "eddsa", PublicKey: k.public}
}

// keysAdded is the pair of keys once a row was made of its public half.
func keysAdded(k makingKey, row identity.NonHumanKey) makingKey {
	k.id, k.identityID = row.ID, row.IdentityID
	return k
}

func TestAddKey(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)

	t.Run("a first and a second, and no third", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		projectID, alice := identity.ProjectOf(ctx).ID, b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports")
		calls := b.lately(makingCaller(ctx, alice))

		first := keysMade(t)
		n := keysAdding(id, first)
		n.Name = "  Night report "
		one, err := b.AddKey(calls, SurfaceOwn, n)
		require.NoError(t, err)

		assert.NotEmpty(t, one.ID)
		assert.Equal(t, identity.NonHumanKey{
			ProjectID: projectID, ID: one.ID, IdentityID: id, Name: "Night report", Algorithm: "eddsa", PublicKey: first.public,
			CreatedBy: alice, FirstAddedBy: alice, FirstAddedAtMs: makingNow, CreatedAtMs: makingNow, ExpiresAtMs: makingNow + 365*keysDay,
		}, one)
		assert.Equal(t, []identity.NonHumanKey{one}, b.rows(ctx, t, id), "the row is what was answered")

		lines := b.lines(ctx, t, audit.EventNonHumanIdentityKeyAdded)
		require.Len(t, lines, 1)
		assert.Equal(t, alice, lines[0].Actor)
		assert.Equal(t, id, lines[0].Target)
		assert.Empty(t, lines[0].TenantID)
		assert.JSONEq(t, fmt.Sprintf(`{"owner_user_id": %q, "key_id": %q, "algorithm": "eddsa", "fingerprint": %q, "expires_at_ms": %d}`,
			alice, one.ID, Fingerprint(first.public), one.ExpiresAtMs), string(lines[0].Details), "neither its name nor the key itself")

		two, err := b.AddKey(calls, SurfaceOwn, keysAdding(id, keysMade(t)))
		require.NoError(t, err)
		assert.NotEqual(t, one.ID, two.ID)

		_, err = b.AddKey(calls, SurfaceOwn, keysAdding(id, keysMade(t)))
		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.KeyLimit)
		assert.Len(t, b.rows(ctx, t, id), 2)

		_, err = b.enters(ctx, keysAdded(first, one), "")
		require.NoError(t, err, "the key signs in at once")
	})

	t.Run("the same again is the one that is there", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports")
		calls := b.lately(makingCaller(ctx, alice))
		n := keysAdding(id, keysMade(t))
		first, err := b.AddKey(calls, SurfaceOwn, n)
		require.NoError(t, err)
		_, err = b.AddKey(calls, SurfaceOwn, keysAdding(id, keysMade(t)))
		require.NoError(t, err)

		n.Name, n.ExpiresAtMs = "another name", makingNow+2*makingHour
		again, err := b.AddKey(calls, SurfaceOwn, n)
		require.NoError(t, err, "also where there is no room for another")

		assert.Equal(t, first, again)
		assert.Len(t, b.rows(ctx, t, id), 2)
		assert.Len(t, b.lines(ctx, t, audit.EventNonHumanIdentityKeyAdded), 2, "nothing was added")
	})

	taken := map[string]func(ctx context.Context, t *testing.T, id, other, alice string) makingKey{
		"another identity's": func(ctx context.Context, t *testing.T, _, other, alice string) makingKey {
			t.Helper()
			return b.key(ctx, t, other, alice)
		},
		"its own, revoked": func(ctx context.Context, t *testing.T, id, _, alice string) makingKey {
			t.Helper()
			return b.revokedKey(ctx, t, id, alice)
		},
		"its own, which ran out": func(ctx context.Context, t *testing.T, id, _, alice string) makingKey {
			t.Helper()
			return b.ranOutKey(ctx, t, id, alice)
		},
		"one that was revoked and is off the list": func(ctx context.Context, t *testing.T, _, other, alice string) makingKey {
			t.Helper()
			k := b.revokedKey(ctx, t, other, alice)
			gone, err := b.d.Keys.DeleteStopped(ctx, identity.ProjectOf(ctx).ID, makingNow, 10)
			require.NoError(t, err)
			require.Equal(t, 1, gone)
			return k
		},
		"one that ran out and is off the list": func(ctx context.Context, t *testing.T, id, _, alice string) makingKey {
			t.Helper()
			k := b.ranOutKey(ctx, t, id, alice)
			gone, err := b.d.Keys.DeleteStopped(ctx, identity.ProjectOf(ctx).ID, makingNow, 10)
			require.NoError(t, err)
			require.Equal(t, 1, gone)
			return k
		},
	}
	for name, has := range taken {
		t.Run("a public key the project had: "+name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			alice := b.person(ctx, t, "alice")
			id, other := b.existing(ctx, t, alice, "Reports"), b.existing(ctx, t, alice, "Backups")
			k := has(ctx, t, id, other, alice)
			before := b.rows(ctx, t, id)

			_, err := b.AddKey(b.lately(makingCaller(ctx, alice)), SurfaceOwn, keysAdding(id, k))

			said := makingRefused(t, err, connect.CodeAlreadyExists, refusal.KeyExists)
			assert.NotContains(t, said, other, "it is not said whose it is")
			assert.Equal(t, before, b.rows(ctx, t, id))
		})
	}

	t.Run("a public key another project has", func(t *testing.T) {
		t.Parallel()
		elsewhere, ctx := b.fresh(t), b.fresh(t)
		betty, alice := b.person(elsewhere, t, "betty"), b.person(ctx, t, "alice")
		k := b.key(elsewhere, t, b.existing(elsewhere, t, betty, "Reports"), betty)

		_, err := b.AddKey(b.lately(makingCaller(ctx, alice)), SurfaceOwn, keysAdding(b.existing(ctx, t, alice, "Reports"), k))
		require.NoError(t, err, "one project does not learn from this what another has")
	})

	t.Run("a suspended identity", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports", makingSuspended)

		_, err := b.AddKey(b.lately(makingCaller(ctx, alice)), SurfaceOwn, keysAdding(id, keysMade(t)))

		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanNotActive)
		assert.Empty(t, b.rows(ctx, t, id))
	})

	t.Run("somebody else's identity", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		id := b.existing(ctx, t, b.person(ctx, t, "alice"), "Reports")

		_, err := b.AddKey(b.lately(makingCaller(ctx, b.person(ctx, t, "bob"))), SurfaceOwn, keysAdding(id, keysMade(t)))

		makingRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		assert.Empty(t, b.rows(ctx, t, id))
	})

	t.Run("a key that is none", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		n := keysAdding(b.existing(ctx, t, alice, "Reports"), keysMade(t))
		n.Algorithm = "es256"

		_, err := b.AddKey(b.lately(makingCaller(ctx, alice)), SurfaceOwn, n)

		makingRefused(t, err, connect.CodeInvalidArgument, refusal.NewKeyInvalid)
	})

	t.Run("a sign-in of long ago", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports")
		old := makingCaller(ctx, alice, func(c *identity.Caller) {
			c.Claims.AuthTime, c.Claims.AMR = (makingNow-2*makingHour)/1000, []string{"pwd", "mfa"}
		})

		_, err := b.AddKey(old, SurfaceOwn, keysAdding(id, keysMade(t)))

		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanEnrolAgain)
		assert.Empty(t, b.rows(ctx, t, id))
	})
}

func TestAddKeyKeepsWhoAddedIt(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)

	// Each case returns the context of the call, and who the key is first added by.
	tests := map[string]struct {
		surface  Surface
		companys bool
		calls    func(ctx context.Context, t *testing.T, alice string, acme keysAcme) (calls context.Context, by string)
		// told is whether a message goes to whoever answers for the identity.
		told bool
	}{
		"its owner": {
			surface: SurfaceOwn,
			calls: func(ctx context.Context, _ *testing.T, alice string, _ keysAcme) (context.Context, string) {
				return makingCaller(ctx, alice), alice
			},
		},
		"an admin of the project": {
			surface: SurfaceOwn, told: true,
			calls: func(ctx context.Context, t *testing.T, _ string, _ keysAcme) (context.Context, string) {
				t.Helper()
				ada := b.person(ctx, t, "ada")
				return makingCaller(ctx, ada, makingAdmin), ada
			},
		},
		"the console": {
			surface: SurfaceProject, told: true,
			calls: func(ctx context.Context, _ *testing.T, _ string, _ keysAcme) (context.Context, string) {
				return makingConsole(ctx, "carol"), "carol"
			},
		},
		"an operator": {
			surface: SurfaceOperator, told: true,
			calls: func(ctx context.Context, _ *testing.T, _ string, _ keysAcme) (context.Context, string) {
				return makingOperator(ctx, "olga"), "olga"
			},
		},
		"the server's own secret": {
			surface: SurfaceOperator, told: true,
			calls: func(ctx context.Context, _ *testing.T, _ string, _ keysAcme) (context.Context, string) {
				return makingOperator(ctx, ""), "credential:server"
			},
		},
		"an admin of the company it is the own of": {
			surface: SurfaceOwn, companys: true, told: true,
			calls: func(ctx context.Context, _ *testing.T, _ string, acme keysAcme) (context.Context, string) {
				return makingCaller(ctx, acme.bob, makingInside(acme.id)), acme.bob
			},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			alice, acme := b.person(ctx, t, "alice"), b.acme(ctx, t)
			id, about := b.existing(ctx, t, alice, "Reports"), identity.Told{UserID: alice}
			which := "Reports: runtime"
			if tc.companys {
				id, about, which = acme.nightly, identity.Told{TenantID: acme.id}, "Nightly: runtime"
			}
			calls, by := tc.calls(ctx, t, alice, acme)

			added, err := b.AddKey(b.lately(calls), tc.surface, keysAdding(id, keysMade(t)))
			require.NoError(t, err)

			assert.Equal(t, by, added.FirstAddedBy)
			assert.Equal(t, by, added.CreatedBy)
			assert.Equal(t, makingNow, added.FirstAddedAtMs)
			lines := b.lines(ctx, t, audit.EventNonHumanIdentityKeyAdded)
			require.Len(t, lines, 1)
			assert.Equal(t, about.TenantID, lines[0].TenantID, "a company reads it in its own list")
			if !tc.told {
				assert.Empty(t, b.teller.of(ctx))
				return
			}
			about.ProjectID, about.EventID = identity.ProjectOf(ctx).ID, added.ID
			about.Fields = map[string]string{"what": "key_added", "which": which}
			assert.Equal(t, []keysMessage{{kind: "non_human_key_changed", about: about}}, b.teller.of(ctx))
		})
	}

	t.Run("staff do not add one to a company's own", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		acme := b.acme(ctx, t)
		for surface, calls := range map[Surface]context.Context{
			SurfaceProject: makingConsole(ctx, "carol"), SurfaceOperator: makingOperator(ctx, "olga"),
		} {
			_, err := b.AddKey(b.lately(calls), surface, keysAdding(acme.nightly, keysMade(t)))
			makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
		}
		assert.Empty(t, b.rows(ctx, t, acme.nightly))
	})
}

func TestAddKeyEnds(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)
	thirtyDays := func(ctx context.Context) context.Context {
		return identity.WithProject(ctx, identity.Project{
			ID: identity.ProjectOf(ctx).ID, Ways: identity.ProjectWays{NonHumanKeyMaxAgeSeconds: 30 * 24 * 60 * 60},
		})
	}
	aDay := func(ctx context.Context) context.Context { return keysAsks(ctx, `{"max_key_age_seconds": 86400}`) }
	both := func(ctx context.Context) context.Context { return aDay(thirtyDays(ctx)) }

	tests := map[string]struct {
		asks     func(ctx context.Context) context.Context
		companys bool
		longest  int64
	}{
		"a person's": {longest: 365 * keysDay},
		"a person's, whatever is asked of a company's": {asks: both, longest: 365 * keysDay},
		"a company's own":                         {companys: true, longest: 365 * keysDay},
		"a company's own, where the project asks": {asks: thirtyDays, companys: true, longest: 30 * keysDay},
		"a company's own, where the company asks": {asks: aDay, companys: true, longest: keysDay},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			if tc.asks != nil {
				ctx = tc.asks(ctx)
			}
			alice, acme := b.person(ctx, t, "alice"), b.acme(ctx, t)
			n, calls := keysAdding(b.existing(ctx, t, alice, "Reports"), keysMade(t)), b.lately(makingCaller(ctx, alice))
			if tc.companys {
				n.IdentityID, calls = acme.nightly, b.manages(ctx, acme.id, acme.bob)
			}

			n.ExpiresAtMs = makingNow + tc.longest + 1
			_, err := b.AddKey(calls, SurfaceOwn, n)
			makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
			assert.Empty(t, b.rows(ctx, t, n.IdentityID))

			n.ExpiresAtMs = 0
			added, err := b.AddKey(calls, SurfaceOwn, n)
			require.NoError(t, err)
			assert.Equal(t, makingNow+tc.longest, added.ExpiresAtMs)
		})
	}
}

func TestAddKeyOfSomebodyWhoDoesNotStandForIt(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)

	tests := map[string]string{
		"a member":                     "role = 'member'",
		"an admin with another duty":   "duties = '{people}'",
		"an admin who is switched off": "status = 'suspended'",
		"an admin whose place ended":   fmt.Sprintf("ends_at_ms = %d", makingNow),
	}
	for name, becomes := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			acme := b.acme(ctx, t)
			b.placeBecomes(ctx, t, acme.id, acme.bob, becomes)

			// Bob's token still says that Bob manages Acme.
			_, err := b.AddKey(b.manages(ctx, acme.id, acme.bob), SurfaceOwn, keysAdding(acme.nightly, keysMade(t)))

			makingRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanAdderOut)
			assert.Empty(t, b.rows(ctx, t, acme.nightly))
			assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityKeyAdded))
		})
	}

	t.Run("an admin with the duty", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		acme := b.acme(ctx, t)
		b.placeBecomes(ctx, t, acme.id, acme.bob, "duties = '{non_human}'")

		_, err := b.AddKey(b.manages(ctx, acme.id, acme.bob), SurfaceOwn, keysAdding(acme.nightly, keysMade(t)))
		require.NoError(t, err)
	})
}

func TestAddKeyThatCannotBeToldOf(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)
	b.teller.fault = errors.New("the message was not written")
	ctx := b.fresh(t)
	acme := b.acme(ctx, t)

	_, err := b.AddKey(b.manages(ctx, acme.id, acme.bob), SurfaceOwn, keysAdding(acme.nightly, keysMade(t)))

	require.ErrorIs(t, err, b.teller.fault)
	assert.Empty(t, b.rows(ctx, t, acme.nightly), "a key nobody hears of is not added")
	assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityKeyAdded))
}

func TestAddKeyInsideAnotherChange(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)
	ctx := b.fresh(t)
	alice := b.person(ctx, t, "alice")
	id := b.existing(ctx, t, alice, "Reports")
	undone := errors.New("the change around it was refused")

	err := b.db.InTx(makingOperator(ctx, ""), func(ctx context.Context) error {
		added, err := b.AddKey(ctx, SurfaceOperator, keysAdding(id, keysMade(t)))
		if err != nil {
			return err
		}
		assert.Equal(t, []identity.NonHumanKey{added}, b.rows(ctx, t, id))
		return undone
	})

	require.ErrorIs(t, err, undone)
	assert.Empty(t, b.rows(ctx, t, id), "the key goes with the change it was part of")
	assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityKeyAdded))
	assert.Empty(t, b.teller.of(ctx))
}

func TestAddKeyWhileLeaving(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)

	t.Run("the key first", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		acme, k := b.acme(ctx, t), keysMade(t)
		added, err := b.AddKey(b.manages(ctx, acme.id, acme.bob), SurfaceOwn, keysAdding(acme.nightly, k))
		require.NoError(t, err)
		k = keysAdded(k, added)
		_, err = b.enters(ctx, k, acme.id)
		require.NoError(t, err)

		require.NoError(t, b.leaves(ctx, acme.id, acme.bob))

		_, err = b.enters(ctx, k, acme.id)
		makingRefused(t, err, connect.CodeUnauthenticated, refusal.KeyStopped)
		assert.Zero(t, b.open(ctx, t, acme.nightly))
		rows := b.rows(ctx, t, acme.nightly)
		require.Len(t, rows, 1)
		assert.Equal(t, RevokedLeft, rows[0].RevocationReason)
	})

	t.Run("the leaving first", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		acme := b.acme(ctx, t)
		calls := b.manages(ctx, acme.id, acme.bob)
		require.NoError(t, b.leaves(ctx, acme.id, acme.bob))

		_, err := b.AddKey(calls, SurfaceOwn, keysAdding(acme.nightly, keysMade(t)))

		makingRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanAdderOut)
		assert.Empty(t, b.rows(ctx, t, acme.nightly))
	})

	// Whoever merges two accounts holds them, and moves the keys the one added to the other.
	t.Run("the adder's account is held", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		acme := b.acme(ctx, t)
		calls := b.manages(ctx, acme.id, acme.bob)

		err := identitiesTurns(ctx, t, b.makingBench,
			func(waited func(ctx context.Context) error) error {
				return b.db.InTx(ctx, func(ctx context.Context) error {
					if _, err := b.d.Accounts.LockPeople(ctx, identity.ProjectOf(ctx).ID, []string{acme.bob}); err != nil {
						return err
					}
					return waited(ctx)
				})
			},
			func() error {
				_, err := b.AddKey(calls, SurfaceOwn, keysAdding(acme.nightly, keysMade(t)))
				return err
			})

		require.NoError(t, err)
		assert.Len(t, b.rows(ctx, t, acme.nightly), 1)
	})

	t.Run("at once", func(t *testing.T) {
		t.Parallel()
		for range 10 {
			ctx := b.fresh(t)
			acme, k := b.acme(ctx, t), keysMade(t)
			calls := b.manages(ctx, acme.id, acme.bob)

			var added identity.NonHumanKey
			errs := makingAtOnce(
				func() (err error) {
					added, err = b.AddKey(calls, SurfaceOwn, keysAdding(acme.nightly, k))
					return err
				},
				func() error { return b.leaves(ctx, acme.id, acme.bob) },
			)

			require.NoError(t, errs[1])
			if errs[0] != nil {
				makingRefused(t, errs[0], connect.CodePermissionDenied, refusal.NonHumanAdderOut)
				assert.Empty(t, b.rows(ctx, t, acme.nightly))
				continue
			}
			_, err := b.enters(ctx, keysAdded(k, added), acme.id)
			makingRefused(t, err, connect.CodeUnauthenticated, refusal.KeyStopped)
		}
	})
}

func TestKeys(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")

		keys, err := b.Keys(makingCaller(ctx, alice), SurfaceOwn, b.existing(ctx, t, alice, "Reports"))
		require.NoError(t, err)
		assert.Empty(t, keys)
	})

	t.Run("each as it reads now, the newest first", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id, other := b.existing(ctx, t, alice, "Reports"), b.existing(ctx, t, alice, "Backups")
		b.key(ctx, t, other, alice)
		ranOut := b.written(ctx, t, id, alice, func(row *identity.NonHumanKey) {
			row.CreatedAtMs, row.FirstAddedAtMs, row.ExpiresAtMs = makingNow-3*makingHour, makingNow-3*makingHour, makingNow-1000
		})
		revoked := b.written(ctx, t, id, alice, func(row *identity.NonHumanKey) {
			row.CreatedAtMs, row.FirstAddedAtMs = makingNow-2*makingHour, makingNow-2*makingHour
			row.RevokedAtMs, row.RevocationReason = makingNow-1000, RevokedCompromised
		})
		works := b.key(ctx, t, id, alice)
		before := b.rows(ctx, t, id)

		keys, err := b.Keys(makingCaller(ctx, alice), SurfaceOwn, id)
		require.NoError(t, err)

		require.Len(t, keys, 3)
		assert.Equal(t, works.row(ctx, id, alice), keys[0])
		assert.Equal(t, revoked.id, keys[1].ID)
		assert.Equal(t, makingNow-1000, keys[1].RevokedAtMs)
		assert.Equal(t, RevokedCompromised, keys[1].RevocationReason)
		assert.Equal(t, ranOut.id, keys[2].ID)
		assert.Equal(t, makingNow-1000, keys[2].RevokedAtMs)
		assert.Equal(t, "expired", keys[2].RevocationReason)
		assert.Equal(t, before, b.rows(ctx, t, id), "reading writes no row")
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityKeysListed), "no line of the owner's own list")
	})

	t.Run("a rotated one has the first adder and the first day", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		acme := b.acme(ctx, t)
		old := b.key(ctx, t, acme.nightly, acme.bob)
		next, err := b.rotates(ctx, old, keysMade(t))
		require.NoError(t, err)

		keys, err := b.Keys(makingCaller(ctx, acme.carol, makingInside(acme.id)), SurfaceOwn, acme.nightly)
		require.NoError(t, err)

		require.Len(t, keys, 2)
		assert.Equal(t, next, keys[0])
		assert.Equal(t, acme.nightly, keys[0].CreatedBy)
		assert.Equal(t, acme.bob, keys[0].FirstAddedBy)
		assert.Equal(t, makingNow-makingHour, keys[0].FirstAddedAtMs)
		assert.Equal(t, makingNow, keys[0].CreatedAtMs)
		assert.Equal(t, old.id, keys[1].ID)
	})

	t.Run("a line is written for everybody but the owner", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, ada, acme := b.person(ctx, t, "alice"), b.person(ctx, t, "ada"), b.acme(ctx, t)
		id := b.existing(ctx, t, alice, "Reports")
		looks := []struct {
			surface                 Surface
			calls                   context.Context
			id, by, companyID, says string
		}{
			{SurfaceOwn, makingCaller(ctx, ada, makingAdmin), id, ada, "", `{"owner_user_id": "` + alice + `"}`},
			{SurfaceProject, makingConsole(ctx, "carol"), id, "carol", "", `{"owner_user_id": "` + alice + `"}`},
			{SurfaceOperator, makingOperator(ctx, "olga"), id, "olga", "", `{"owner_user_id": "` + alice + `"}`},
			{SurfaceOwn, makingCaller(ctx, acme.bob, makingInside(acme.id)), acme.nightly, acme.bob, acme.id, `{}`},
		}
		for _, look := range looks {
			_, err := b.Keys(look.calls, look.surface, look.id)
			require.NoError(t, err)
		}

		lines := map[string]identity.AuditEvent{}
		for _, line := range b.lines(ctx, t, audit.EventNonHumanIdentityKeysListed) {
			lines[line.Actor] = line
		}
		require.Len(t, lines, len(looks))
		for _, look := range looks {
			line := lines[look.by]
			assert.Equal(t, look.id, line.Target, look.by)
			assert.Equal(t, look.companyID, line.TenantID, look.by)
			assert.JSONEq(t, look.says, string(line.Details), look.by)
		}
	})

	t.Run("an identity nobody has", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, err := b.Keys(makingConsole(ctx, "carol"), SurfaceProject, "nobody")
		makingRefused(t, err, connect.CodeNotFound, refusal.NamedIdentityUnknown)
	})
}

func TestRevokeKey(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)

	t.Run("one that works, and once more", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports")
		k, other := b.key(ctx, t, id, alice), b.key(ctx, t, id, alice)
		first, second, stays := b.session(ctx, t, k, ""), b.session(ctx, t, k, ""), b.session(ctx, t, other, "")
		calls := makingCaller(ctx, alice)

		revoked, err := b.RevokeKey(calls, SurfaceOwn, id, " "+k.id+" ", RevokedCompromised)
		require.NoError(t, err)

		want := k.row(ctx, id, alice)
		want.RevokedAtMs, want.RevocationReason = makingNow, RevokedCompromised
		assert.Equal(t, want, revoked)
		assert.Contains(t, b.rows(ctx, t, id), want)
		assert.Contains(t, b.rows(ctx, t, id), other.row(ctx, id, alice))
		assert.Equal(t, map[string]string{first: "key_stopped", second: "key_stopped"}, b.ending.why(first, second, stays))
		assert.Equal(t, 1, b.open(ctx, t, id))
		news := []identity.Event{{
			Type: "non_human.key_revoked", ProjectID: identity.ProjectOf(ctx).ID, UserID: alice, NonHumanID: id, Count: 1,
		}}
		assert.Equal(t, news, b.events.of(identity.ProjectOf(ctx).ID))
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityKeyRevoked)
		require.Len(t, lines, 1)
		assert.Equal(t, alice, lines[0].Actor)
		assert.Equal(t, id, lines[0].Target)

		again, err := b.RevokeKey(calls, SurfaceOwn, id, k.id, "")
		require.NoError(t, err)

		assert.Equal(t, want, again, "it keeps its time and its reason")
		assert.Equal(t, news, b.events.of(identity.ProjectOf(ctx).ID), "nobody is told twice")
		assert.Len(t, b.lines(ctx, t, audit.EventNonHumanIdentityKeyRevoked), 2, "that somebody tried is kept")
	})

	t.Run("one that ran out loses the sessions it still had", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports")
		k := b.ranOutKey(ctx, t, id, alice)
		sid, before := b.session(ctx, t, k, ""), b.rows(ctx, t, id)

		revoked, err := b.RevokeKey(makingCaller(ctx, alice), SurfaceOwn, id, k.id, "")
		require.NoError(t, err)

		assert.Equal(t, "expired", revoked.RevocationReason)
		assert.Equal(t, makingNow-1000, revoked.RevokedAtMs)
		assert.Equal(t, before, b.rows(ctx, t, id))
		assert.Equal(t, map[string]string{sid: "key_stopped"}, b.ending.why(sid))
		assert.Empty(t, b.events.of(identity.ProjectOf(ctx).ID))
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityKeyRevoked)
		require.Len(t, lines, 1)
		assert.JSONEq(t, fmt.Sprintf(`{"owner_user_id": %q, "key_id": %q, "reason": "revoked", "unchanged": true, "sessions_ended": 1}`,
			alice, k.id), string(lines[0].Details))
	})

	t.Run("one of a company's own, by anybody who may", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			surface Surface
			calls   func(ctx context.Context, acme keysAcme) context.Context
		}{
			"an owner of the company": {SurfaceOwn, func(ctx context.Context, acme keysAcme) context.Context {
				return makingCaller(ctx, acme.carol, makingInside(acme.id))
			}},
			"the console": {SurfaceProject, func(ctx context.Context, _ keysAcme) context.Context { return makingConsole(ctx, "carol") }},
			"an operator": {SurfaceOperator, func(ctx context.Context, _ keysAcme) context.Context { return makingOperator(ctx, "olga") }},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				ctx := b.fresh(t)
				acme := b.acme(ctx, t)
				k := b.key(ctx, t, acme.nightly, acme.bob)
				sid := b.session(ctx, t, k, acme.id)

				revoked, err := b.RevokeKey(tc.calls(ctx, acme), tc.surface, acme.nightly, k.id, "")
				require.NoError(t, err, "a sign-in of any age and kind will do")

				assert.Equal(t, RevokedByHand, revoked.RevocationReason)
				assert.Equal(t, map[string]string{sid: "key_stopped"}, b.ending.why(sid))
				assert.Equal(t, []identity.Event{{
					Type: "non_human.key_revoked", ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme.id, UserID: acme.bob,
					NonHumanID: acme.nightly, Count: 1,
				}}, b.events.of(identity.ProjectOf(ctx).ID), "the company is told, and whose key it was")
				lines := b.lines(ctx, t, audit.EventNonHumanIdentityKeyRevoked)
				require.Len(t, lines, 1)
				assert.Equal(t, acme.id, lines[0].TenantID)
			})
		}
	})

	t.Run("one the identity does not have", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id, other := b.existing(ctx, t, alice, "Reports"), b.existing(ctx, t, alice, "Backups")
		others := b.key(ctx, t, other, alice)
		for _, keyID := range []string{others.id, "nobody's", ""} {
			_, err := b.RevokeKey(makingCaller(ctx, alice), SurfaceOwn, id, keyID, "")
			makingRefused(t, err, connect.CodeNotFound, refusal.KeyUnknown)
		}
		assert.Equal(t, []identity.NonHumanKey{others.row(ctx, other, alice)}, b.rows(ctx, t, other))
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityKeyRevoked))
	})

	t.Run("for a reason that is none", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports")
		k := b.key(ctx, t, id, alice)
		for _, reason := range []string{RevokedOwner, RevokedLeft, KeyExpired, "Revoked"} {
			_, err := b.RevokeKey(makingCaller(ctx, alice), SurfaceOwn, id, k.id, reason)
			makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		}
		assert.Equal(t, []identity.NonHumanKey{k.row(ctx, id, alice)}, b.rows(ctx, t, id))
	})

	t.Run("one of an identity nobody owns", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports")
		k := b.key(ctx, t, id, alice)
		b.session(ctx, t, k, "")
		calls := makingConsole(ctx, "carol")

		// The tables keep no identity without an owner, so it is the account that is held here that says so.
		nobodys := store.NonHumanAccount{ID: id, Kind: identity.UserKindNonHuman, Status: identity.StatusActive}
		err := b.db.InTx(calls, func(ctx context.Context) error {
			held := change{surface: SurfaceProject, caller: identity.CallerOf(ctx), who: nobodys, atMs: makingNow}
			_, err := b.revoke(ctx, held, k.id, RevokedByHand)
			return err
		})
		require.NoError(t, err)

		assert.Equal(t, RevokedByHand, b.rows(ctx, t, id)[0].RevocationReason)
		assert.Empty(t, b.events.of(identity.ProjectOf(ctx).ID), "there is nobody to tell")
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityKeyRevoked)
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"key_id": "`+k.id+`", "reason": "revoked", "unchanged": false, "sessions_ended": 1}`, string(lines[0].Details))
	})

	t.Run("at the moment its program signs in", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports")
		for range 20 {
			k := b.key(ctx, t, id, alice)
			errs := makingAtOnce(
				func() error {
					_, err := b.enters(ctx, k, "")
					return err
				},
				func() error {
					_, err := b.RevokeKey(makingCaller(ctx, alice), SurfaceOwn, id, k.id, "")
					return err
				},
			)
			require.NoError(t, errs[1])
			if errs[0] != nil {
				makingRefused(t, errs[0], connect.CodeUnauthenticated, refusal.KeyStopped)
			}
			assert.Zero(t, b.open(ctx, t, id), "whichever was first, no session is left")
		}
	})
}

func TestPlace(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)

	places := func(ctx context.Context, key identity.NonHumanKey) (placed identity.NonHumanKey, err error) {
		err = b.db.InTx(ctx, func(ctx context.Context) error {
			placed, err = b.Service.place(ctx, key)
			return err
		})
		return placed, err
	}
	asked := func(ctx context.Context, k makingKey, identityID, adderID string) identity.NonHumanKey {
		key := k.row(ctx, identityID, adderID)
		key.ProjectID, key.CreatedAtMs = "", makingNow
		return key
	}

	type gives func(ctx context.Context, t *testing.T, id, alice string)
	works := func(ctx context.Context, t *testing.T, id, alice string) {
		t.Helper()
		b.key(ctx, t, id, alice)
	}
	ranOut := func(ctx context.Context, t *testing.T, id, alice string) {
		t.Helper()
		b.ranOutKey(ctx, t, id, alice)
	}
	revoked := func(ctx context.Context, t *testing.T, id, alice string) {
		t.Helper()
		b.revokedKey(ctx, t, id, alice)
	}
	tests := map[string]struct {
		has  []gives
		full bool
	}{
		"none yet":                       {},
		"one that works":                 {has: []gives{works}},
		"two that work":                  {has: []gives{works, works}, full: true},
		"one that works and one ran out": {has: []gives{works, ranOut}},
		"one that works and a revoked":   {has: []gives{works, revoked}},
		"many that stopped":              {has: []gives{ranOut, ranOut, revoked, revoked}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			alice := b.person(ctx, t, "alice")
			id := b.existing(ctx, t, alice, "Reports")
			for _, give := range tc.has {
				give(ctx, t, id, alice)
			}
			key := asked(ctx, keysMade(t), id, alice)

			placed, err := places(ctx, key)

			if tc.full {
				makingRefused(t, err, connect.CodeFailedPrecondition, refusal.KeyLimit)
				assert.Len(t, b.rows(ctx, t, id), len(tc.has))
				return
			}
			require.NoError(t, err)
			assert.NotEmpty(t, placed.ID)
			key.ProjectID, key.ID = identity.ProjectOf(ctx).ID, placed.ID
			assert.Equal(t, key, placed)
			assert.Contains(t, b.rows(ctx, t, id), placed)
			assert.Len(t, b.rows(ctx, t, id), len(tc.has)+1)
		})
	}

	t.Run("one public key for two identities at once", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		for range 10 {
			id, other, k := b.existing(ctx, t, alice, "Reports"), b.existing(ctx, t, alice, "Backups"), keysMade(t)
			place := func(identityID string) func() error {
				return func() error {
					_, err := places(ctx, asked(ctx, k, identityID, alice))
					return err
				}
			}

			errs := makingAtOnce(place(id), place(other))

			late := errors.Join(errs...)
			makingRefused(t, late, connect.CodeAlreadyExists, refusal.KeyExists)
			assert.True(t, errs[0] == nil || errs[1] == nil, "one of them gets it")
			assert.Len(t, append(b.rows(ctx, t, id), b.rows(ctx, t, other)...), 1)
		}
	})
}

func TestTold(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)
	k := keysMade(t)
	key := identity.NonHumanKey{ID: "key", IdentityID: "identity", Name: "runtime", PublicKey: k.public}
	long := strings.Repeat("ü", 200)

	tests := map[string]struct {
		who store.NonHumanAccount
		// key is another name of the key.
		key string
		// told is who hears of it, with nothing else, and nil for nobody.
		told  *identity.Told
		which string
	}{
		"a person's": {
			who:  store.NonHumanAccount{Name: "Reports", OwnerUserID: "alice"},
			told: &identity.Told{UserID: "alice"}, which: "Reports: runtime",
		},
		"a company's own": {
			who:  store.NonHumanAccount{Name: "Nightly", OwnerTenantID: "acme"},
			told: &identity.Told{TenantID: "acme"}, which: "Nightly: runtime",
		},
		"nobody's": {who: store.NonHumanAccount{Name: "Reports"}},
		"two names as long as they may be": {
			who: store.NonHumanAccount{Name: long, OwnerUserID: "alice"}, key: long[:128],
			told: &identity.Told{UserID: "alice"}, which: long[:160],
		},
		"names that just fit": {
			who: store.NonHumanAccount{Name: long[:28], OwnerUserID: "alice"}, key: long[:128],
			told: &identity.Told{UserID: "alice"}, which: long[:28] + ": " + long[:128],
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			added := key
			if tc.key != "" {
				added.Name = tc.key
			}

			require.NoError(t, b.told(ctx, tc.who, added))

			if tc.told == nil {
				assert.Empty(t, b.teller.of(ctx))
				return
			}
			want := *tc.told
			want.ProjectID, want.EventID = identity.ProjectOf(ctx).ID, "key"
			want.Fields = map[string]string{"what": "key_added", "which": tc.which}
			assert.Equal(t, []keysMessage{{kind: "non_human_key_changed", about: want}}, b.teller.of(ctx))
		})
	}
}

func TestMayEnrol(t *testing.T) {
	t.Parallel()
	const within, consoleWithin = 15 * 60, 5 * 60
	policy := Policy{EnrolWithinMs: within * 1000, ConsoleEnrolWithinMs: consoleWithin * 1000}
	twoSteps, oneStep := []string{"pwd", "mfa"}, []string{"pwd"}

	// ago is a caller who signed in so many seconds ago.
	ago := func(seconds int64, amr []string) identity.Caller {
		return identity.Caller{
			UserID: "alice", Claims: identity.Claims{Kind: identity.ClaimPerson, AuthTime: makingNow/1000 - seconds, AMR: amr},
		}
	}
	never := identity.Caller{UserID: "alice", Claims: identity.Claims{Kind: identity.ClaimPerson, AMR: twoSteps}}
	secret := identity.Caller{Credential: "server", Operator: true}
	program := identity.Caller{UserID: "deployer", Operator: true, Claims: identity.Claims{Kind: identity.ClaimNonHuman}}

	tests := map[string]struct {
		surface Surface
		caller  identity.Caller
		policy  *Policy
		refused refusal.Reason
	}{
		"own, at the end of the window":     {surface: SurfaceOwn, caller: ago(within, twoSteps)},
		"own, a second past it":             {surface: SurfaceOwn, caller: ago(within+1, twoSteps), refused: refusal.NonHumanEnrolAgain},
		"own, with one step":                {surface: SurfaceOwn, caller: ago(1, oneStep), refused: refusal.NonHumanEnrolTwoSteps},
		"own, with no way named":            {surface: SurfaceOwn, caller: ago(1, nil), refused: refusal.NonHumanEnrolTwoSteps},
		"own, past it and with one step":    {surface: SurfaceOwn, caller: ago(within+1, oneStep), refused: refusal.NonHumanEnrolAgain},
		"own, ahead of the clock":           {surface: SurfaceOwn, caller: ago(-30, twoSteps)},
		"own, with no time":                 {surface: SurfaceOwn, caller: never, refused: refusal.NonHumanEnrolAgain},
		"own, with the server's secret":     {surface: SurfaceOwn, caller: secret, refused: refusal.NonHumanEnrolAgain},
		"console, at the end of its window": {surface: SurfaceProject, caller: ago(consoleWithin, twoSteps)},
		"console, a second past it":         {surface: SurfaceProject, caller: ago(consoleWithin+1, twoSteps), refused: refusal.NonHumanEnrolAgain},
		"console, with one step":            {surface: SurfaceProject, caller: ago(1, oneStep), refused: refusal.NonHumanEnrolTwoSteps},
		"console, whose window is the longer": {
			surface: SurfaceProject, caller: ago(within+1, twoSteps), refused: refusal.NonHumanEnrolAgain,
			policy: &Policy{EnrolWithinMs: within * 1000, ConsoleEnrolWithinMs: 2 * within * 1000},
		},
		"operator, at the end of the window":    {surface: SurfaceOperator, caller: ago(within, twoSteps)},
		"operator, a second past it":            {surface: SurfaceOperator, caller: ago(within+1, twoSteps), refused: refusal.NonHumanEnrolAgain},
		"operator, who was asked for two steps": {surface: SurfaceOperator, caller: ago(1, oneStep)},
		"operator, with no time":                {surface: SurfaceOperator, caller: never, refused: refusal.NonHumanEnrolAgain},
		"operator, with the server's secret":    {surface: SurfaceOperator, caller: secret},
		"operator, a program":                   {surface: SurfaceOperator, caller: program},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := policy
			if tc.policy != nil {
				p = *tc.policy
			}
			err := mayEnrol(p, tc.surface, tc.caller, makingNow)
			if tc.refused == "" {
				require.NoError(t, err)
				return
			}
			makingRefused(t, err, connect.CodeFailedPrecondition, tc.refused)
		})
	}
}

func TestReadKey(t *testing.T) {
	t.Parallel()
	pair := keysMade(t)
	secret, err := x509.MarshalPKCS8PrivateKey(pair.private)
	require.NoError(t, err)
	curve, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	es256, err := x509.MarshalPKIXPublicKey(&curve.PublicKey)
	require.NoError(t, err)
	offCurve := slices.Clone(es256)
	offCurve[len(offCurve)-1] ^= 1
	big, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rs256, err := x509.MarshalPKIXPublicKey(&big.PublicKey)
	require.NoError(t, err)

	good := map[string]struct {
		name, algorithm string
		public          []byte
		clean           string
	}{
		"EdDSA":                          {"runtime", "eddsa", pair.public, "runtime"},
		"ES256":                          {"runtime", "es256", es256, "runtime"},
		"spaces around the name":         {" \tNight report\n", "eddsa", pair.public, "Night report"},
		"a name of 64 characters":        {strings.Repeat("ü", 64), "eddsa", pair.public, strings.Repeat("ü", 64)},
		"a name of 64 and spaces around": {" " + strings.Repeat("a", 64) + " ", "eddsa", pair.public, strings.Repeat("a", 64)},
	}
	for name, tc := range good {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clean, err := readKey(tc.name, tc.algorithm, tc.public)
			require.NoError(t, err)
			assert.Equal(t, tc.clean, clean)
		})
	}

	bad := map[string]struct {
		name, algorithm string
		public          []byte
	}{
		"no name":                        {"", "eddsa", pair.public},
		"a name of spaces":               {" \t ", "eddsa", pair.public},
		"a name of 65 characters":        {strings.Repeat("ü", 65), "eddsa", pair.public},
		"a control character in a name":  {"Night\x00report", "eddsa", pair.public},
		"a line break in a name":         {"Night\nreport", "eddsa", pair.public},
		"a name that is no UTF-8":        {"Night \xff", "eddsa", pair.public},
		"no algorithm":                   {"runtime", "", pair.public},
		"an algorithm there is not":      {"runtime", "rs256", rs256},
		"an algorithm as tokens name it": {"runtime", "EdDSA", pair.public},
		"no key":                         {"runtime", "eddsa", nil},
		"an EdDSA key as ES256":          {"runtime", "es256", pair.public},
		"an ES256 key as EdDSA":          {"runtime", "eddsa", es256},
		"an RSA key":                     {"runtime", "es256", rs256},
		"a private key":                  {"runtime", "eddsa", secret},
		"a point off the curve":          {"runtime", "es256", offCurve},
		"something after the key":        {"runtime", "eddsa", append(slices.Clone(pair.public), 0)},
	}
	for name, tc := range bad {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clean, err := readKey(tc.name, tc.algorithm, tc.public)
			said := makingRefused(t, err, connect.CodeInvalidArgument, refusal.NewKeyInvalid)
			assert.Empty(t, clean)
			assert.NotContains(t, said, "Night", "what was sent is not said back")
		})
	}
}

func TestLongestKey(t *testing.T) {
	t.Parallel()
	const year, month, week = 365 * 24 * 60 * 60, 30 * 24 * 60 * 60, 7 * 24 * 60 * 60
	policy := Policy{KeyLongestMs: year * 1000}

	tests := map[string]struct {
		project, company int64
		companysOwn      bool
		seconds          int64
	}{
		"a person's":                            {seconds: year},
		"a person's, with both limits":          {project: month, company: week, seconds: year},
		"a company's own, with neither":         {companysOwn: true, seconds: year},
		"a company's own, with the project's":   {companysOwn: true, project: month, seconds: month},
		"a company's own, with the company's":   {companysOwn: true, company: week, seconds: week},
		"both, and the company's is shorter":    {companysOwn: true, project: month, company: week, seconds: week},
		"both, and the project's is shorter":    {companysOwn: true, project: week, company: month, seconds: week},
		"a company's that is longer than a key": {companysOwn: true, company: 2 * year, seconds: year},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			project, rule := identity.ProjectWays{NonHumanKeyMaxAgeSeconds: tc.project}, identity.NonHumanRule{MaxKeyAgeSeconds: tc.company}
			assert.Equal(t, tc.seconds*1000, longestKey(policy, project, rule, tc.companysOwn))
		})
	}
}

func TestKeyEnds(t *testing.T) {
	t.Parallel()
	const longest = 90 * keysDay

	good := map[string]struct{ asked, ends int64 }{
		"nothing asked": {0, makingNow + longest},
		"an hour":       {makingNow + makingHour, makingNow + makingHour},
		"a week":        {makingNow + 7*keysDay, makingNow + 7*keysDay},
		"the longest":   {makingNow + longest, makingNow + longest},
	}
	for name, tc := range good {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ends, err := keyEnds(tc.asked, makingNow, longest)
			require.NoError(t, err)
			assert.Equal(t, tc.ends, ends)
		})
	}

	for name, asked := range map[string]int64{
		"a second less than an hour": makingNow + makingHour - 1000,
		"a second more than may be":  makingNow + longest + 1000,
		"now":                        makingNow,
		"in the past":                makingNow - keysDay,
		"before there was any time":  -1,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := keyEnds(asked, makingNow, longest)
			said := makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
			assert.Equal(t, "expires_at must be between an hour and 90 days ahead", said)
		})
	}
}

func TestLasting(t *testing.T) {
	t.Parallel()
	for ms, says := range map[int64]string{
		makingHour:                "1h0m0s",
		2 * makingHour:            "2 hours",
		makingHour + makingHour/2: "1h30m0s",
		24 * makingHour:           "24 hours",
		36 * makingHour:           "36 hours",
		48 * makingHour:           "2 days",
		90 * keysDay:              "90 days",
		90*keysDay + makingHour:   "2161 hours",
	} {
		assert.Equal(t, says, lasting(ms))
	}
}

func TestAsOf(t *testing.T) {
	t.Parallel()
	const ends = makingNow + makingHour
	works := identity.NonHumanKey{ID: "key", ExpiresAtMs: ends}
	revoked := identity.NonHumanKey{ID: "key", ExpiresAtMs: ends, RevokedAtMs: makingNow, RevocationReason: RevokedCompromised}
	ranOut := identity.NonHumanKey{ID: "key", ExpiresAtMs: ends, RevokedAtMs: ends, RevocationReason: "expired"}

	tests := map[string]struct {
		key   identity.NonHumanKey
		atMs  int64
		reads identity.NonHumanKey
		// works is whether it signs in then, and stops when it stopped or will.
		works bool
		stops int64
	}{
		"works":                            {key: works, atMs: makingNow, reads: works, works: true, stops: ends},
		"at the moment before it ends":     {key: works, atMs: ends - 1, reads: works, works: true, stops: ends},
		"at that very moment":              {key: works, atMs: ends, reads: ranOut, stops: ends},
		"ran out":                          {key: works, atMs: ends + keysDay, reads: ranOut, stops: ends},
		"at the moment it was revoked":     {key: revoked, atMs: makingNow, reads: revoked, stops: makingNow},
		"revoked, and it would still work": {key: revoked, atMs: makingNow + 1, reads: revoked, stops: makingNow},
		"revoked before it ran out":        {key: revoked, atMs: ends + 1, reads: revoked, stops: makingNow},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.reads, asOf(tc.key, tc.atMs))
			assert.Equal(t, tc.works, worksAt(tc.key, tc.atMs))
			assert.Equal(t, tc.stops, stopsAt(tc.key))
		})
	}
}

func TestFingerprintOfKey(t *testing.T) {
	t.Parallel()
	public, err := base64.StdEncoding.DecodeString("MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=")
	require.NoError(t, err)
	assert.Equal(t, "a1e9156054e04fac899ae9f275132cdc07a5dbc4ea2c2ad3a1ffc6e0d253681f", Fingerprint(public))
}
