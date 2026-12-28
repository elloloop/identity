package session

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// opensBroken is a rule that no version of this server wrote.
const opensBroken = `{"again_after_seconds":-1}`

func TestComplete(t *testing.T) {
	t.Parallel()
	ways := opensWays()
	ways.DefaultRule = json.RawMessage(`{"members":{"two_steps":true}}`)
	byDefault := func(t *testing.T, tenantID string) identity.TenantRule {
		t.Helper()
		rule, err := door.Default(ways, tenantID)
		require.NoError(t, err)
		return rule
	}
	// asRead is Alice as the store reads her: nothing is there that no table holds.
	asRead := func(change ...func(v *store.Visiting)) store.Visiting {
		v := opensAlice(change...)
		v.Kind, v.Project, v.Network, v.NowMs = "", identity.ProjectWays{}, "", 0
		return v
	}
	unsaved := func(v *store.Visiting) { v.Rule = identity.TenantRule{} }

	t.Run("a company with a rule of its own", func(t *testing.T) {
		t.Parallel()
		v, err := complete(asRead(opensAtAcme(`{"ways":["passkey"]}`)), ways, opensPublicMail{}, "198.51.100.4", 42)
		require.NoError(t, err)
		assert.Equal(t, opensRule("acme", `{"ways":["passkey"]}`), v.Rule)
		assert.Equal(t, ways, v.Project)
		assert.Equal(t, "198.51.100.4", v.Network)
		assert.Equal(t, int64(42), v.NowMs)
		assert.Equal(t, identity.ClaimPerson, v.Kind)
	})

	t.Run("a company with none has the project's", func(t *testing.T) {
		t.Parallel()
		v, err := complete(asRead(opensAtAcme(`{}`), unsaved), ways, opensPublicMail{}, opensNetwork, opensStart)
		require.NoError(t, err)
		assert.Equal(t, byDefault(t, "acme"), v.Rule)
		assert.JSONEq(t, `{"two_steps":true}`, string(v.Rule.Members))
	})

	t.Run("a company that controls an address and has none has the project's", func(t *testing.T) {
		t.Parallel()
		read := asRead(func(v *store.Visiting) { v.ControllerRules["acme"] = identity.TenantRule{TenantID: "acme"} })
		v, err := complete(read, ways, opensPublicMail{}, opensNetwork, opensStart)
		require.NoError(t, err)
		assert.Equal(t, map[string]identity.TenantRule{"acme": byDefault(t, "acme"), "beta": opensRule("beta", `{}`)}, v.ControllerRules)
		assert.Equal(t, identity.TenantRule{TenantID: "acme"}, read.ControllerRules["acme"], "what was read is not changed")
		assert.Nil(t, read.PublicMail)
	})

	t.Run("the own space has no rule", func(t *testing.T) {
		t.Parallel()
		v, err := complete(asRead(), ways, opensPublicMail{}, opensNetwork, opensStart)
		require.NoError(t, err)
		assert.Empty(t, v.Rule)
	})

	t.Run("an address at a public mail provider is the person's own", func(t *testing.T) {
		t.Parallel()
		only := ways
		only.OwnAddresses = "public_mail"
		read := asRead(func(v *store.Visiting) {
			v.Identifiers = append(v.Identifiers, identity.Identifier{
				ID: "mail", UserID: "alice", Kind: identity.KindEmail, Value: "alice@mail.example", Address: "alice@mail.example",
				Domain: "mail.example", Use: identity.ForSignIn, State: identity.IdentifierActive, ProvedAtMs: 1,
			}, identity.Identifier{ID: "name", UserID: "alice", Kind: identity.KindUsername, Value: "alice", State: identity.IdentifierActive})
		})
		v, err := complete(read, only, opensPublicMail{}, opensNetwork, opensStart)
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{"mail": true}, v.PublicMail, "by the identifier's id")
		assert.Equal(t, 1, door.OwnWays(v.Visitor), "alice@home.example is on a domain nobody verified, and is not her own here")
	})

	t.Run("an address a company attached is looked at too", func(t *testing.T) {
		t.Parallel()
		read := asRead(opensAttached("phone", "acme"), func(v *store.Visiting) {
			v.Attached = append(v.Attached,
				identity.AttachedLogin{ID: "mail", TenantID: "acme", UserID: "alice", Kind: identity.KindEmail, Value: "alice@mail.example"},
				identity.AttachedLogin{ID: "job", TenantID: "acme", UserID: "alice", Kind: identity.KindEmail, Value: "alice@job.example"})
		})
		v, err := complete(read, ways, opensPublicMail{}, opensNetwork, opensStart)
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{"mail": true}, v.PublicMail, "by the attached login's id")
	})

	t.Run("a rule that does not read is no refusal and no open door", func(t *testing.T) {
		t.Parallel()
		v, err := complete(asRead(opensAtAcme(opensBroken)), ways, opensPublicMail{}, opensNetwork, opensStart)
		require.ErrorContains(t, err, "reading the rule of company acme")
		var why *identity.Refusal
		assert.NotErrorAs(t, err, &why)
		assert.Empty(t, v)
	})

	t.Run("a default that does not read lets nobody in", func(t *testing.T) {
		t.Parallel()
		broken := opensWays()
		broken.DefaultRule = json.RawMessage(`{"members":`)
		for name, read := range map[string]store.Visiting{
			"for the company":     asRead(opensAtAcme(`{}`), unsaved),
			"for a controller":    asRead(func(v *store.Visiting) { v.ControllerRules["beta"] = identity.TenantRule{TenantID: "beta"} }),
			"with no place there": asRead(opensAtAcme(`{}`), unsaved, func(v *store.Visiting) { v.Membership = identity.TenantMembership{} }),
		} {
			v, err := complete(read, broken, opensPublicMail{}, opensNetwork, opensStart)
			require.Error(t, err, name)
			assert.Empty(t, v, name)
		}
		_, err := complete(asRead(opensAtAcme(`{}`)), broken, opensPublicMail{}, opensNetwork, opensStart)
		assert.NoError(t, err, "a company with a rule of its own does not hang on it")
	})
}

func TestVisitorKind(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		account store.VisitedAccount
		want    string
	}{
		"a person":             {store.VisitedAccount{Kind: identity.UserKindHuman}, identity.ClaimPerson},
		"a child is one here":  {store.VisitedAccount{Kind: identity.UserKindHuman, HasGuardian: true}, identity.ClaimPerson},
		"without a name":       {store.VisitedAccount{Kind: identity.UserKindHuman, IsAnonymous: true}, identity.ClaimAnonymous},
		"a non-human identity": {store.VisitedAccount{Kind: identity.UserKindNonHuman}, identity.ClaimNonHuman},
	} {
		assert.Equal(t, c.want, visitorKind(c.account), name)
	}
}

func TestConnectionsWith(t *testing.T) {
	t.Parallel()
	all := identity.SignInConnection{ID: "for all", TenantID: "acme"}
	named := identity.SignInConnection{ID: "for one", TenantID: "acme", DomainID: "acme-domain"}
	other := identity.SignInConnection{ID: "for another", TenantID: "acme", DomainID: "acme-other"}
	read := opensAlice(func(v *store.Visiting) {
		v.Connections = map[string]string{"work": "the one that is on", "beta": "beta's"}
	})
	for name, c := range map[string]struct {
		on   []identity.SignInConnection
		want map[string]string
	}{
		"none":                              {nil, map[string]string{"beta": "beta's"}},
		"one for every domain":              {[]identity.SignInConnection{all}, map[string]string{"work": "for all", "beta": "beta's"}},
		"one that names the domain":         {[]identity.SignInConnection{named}, map[string]string{"work": "for one", "beta": "beta's"}},
		"the one that names it goes first":  {[]identity.SignInConnection{named, all}, map[string]string{"work": "for one", "beta": "beta's"}},
		"in whichever order they are given": {[]identity.SignInConnection{all, named}, map[string]string{"work": "for one", "beta": "beta's"}},
		"one that names another domain":     {[]identity.SignInConnection{other}, map[string]string{"beta": "beta's"}},
		"that one and one for every other":  {[]identity.SignInConnection{other, all}, map[string]string{"work": "for all", "beta": "beta's"}},
	} {
		assert.Equal(t, c.want, connectionsWith(read, "acme", c.on), name)
	}
	assert.Equal(t, map[string]string{"work": "the one that is on", "beta": "beta's"}, read.Connections, "what was read is not changed")
	assert.Equal(t, map[string]string{"work": "for all"}, connectionsWith(opensAlice(), "acme", []identity.SignInConnection{all}),
		"no company had a sign-in on before")
}

func TestServiceAt(t *testing.T) {
	t.Parallel()
	b, ctx := newOpensBench(t)
	alice := b.atAcme(ctx, t)
	sid := b.session(ctx, t, alice.id, opensCode(alice.work))
	b.clock.Add(5 * opensSecond)

	v, err := b.at(ctx, sid, alice.acme)
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.Equal(t, alice.acme, v.Tenant.ID)
	assert.Equal(t, alice.place, v.Membership.ID)
	assert.Equal(t, opensNetwork, v.Network)
	assert.Equal(t, opensStart+5*opensSecond, v.NowMs)
	assert.Equal(t, opensWays(), v.Project)
	require.Len(t, v.Proofs, 1)
	assert.Equal(t, alice.work, v.Proofs[0].IdentifierID)

	own, err := b.at(ctx, sid, "")
	require.NoError(t, err)
	require.NotNil(t, own)
	assert.Equal(t, alice.id, own.UserID)
	assert.Empty(t, own.Tenant.ID)
	assert.Empty(t, own.Membership)

	none, err := b.at(ctx, "no such session", alice.acme)
	require.NoError(t, err)
	assert.Nil(t, none)

	stopped, stop := context.WithCancel(ctx)
	stop()
	_, err = b.at(stopped, sid, alice.acme)
	assert.ErrorContains(t, err, "reading the visitor")
}

func TestServiceVisitor(t *testing.T) {
	t.Parallel()
	b, ctx := newOpensBench(t)
	alice := b.atAcme(ctx, t)
	b.rule(ctx, t, alice.acme, opensOffice)
	sid := b.session(ctx, t, alice.id, opensCode(alice.work))

	for name, c := range map[string]struct{ network, closed string }{
		"from the office":         {"198.51.100.9", ""},
		"from another network":    {"192.0.2.99", door.OtherNetwork},
		"where that is not asked": {"", ""},
	} {
		v, err := b.Visitor(ctx, sid, alice.acme, c.network)
		require.NoError(t, err, name)
		assert.Equal(t, alice.place, v.Membership.ID, name)
		assert.Equal(t, c.network, v.Network, name)
		assert.Equal(t, c.closed, door.Closed(v), name)
	}

	own, err := b.Visitor(ctx, sid, "", opensNetwork)
	require.NoError(t, err)
	assert.Equal(t, alice.id, own.UserID)
	assert.Empty(t, own.Membership)
	assert.Equal(t, identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: alice.home}}}, door.New().OwnSpace(own))

	ended := b.endedSession(ctx, t, alice)
	_, err = b.Visitor(ctx, ended, alice.acme, opensNetwork)
	opensIsOver(t, err)
	_, err = b.Visitor(ctx, "no such session", "", "")
	opensIsOver(t, err)
}

func TestServiceOfSession(t *testing.T) {
	t.Parallel()
	b, ctx := newOpensBench(t)
	alice := b.atAcme(ctx, t)
	beta := b.company(ctx, t, "Beta", "beta.example")
	sid := b.session(ctx, t, alice.id, opensCode(alice.work))

	v, err := b.OfSession(ctx, sid, alice.acme)
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.Equal(t, alice.place, v.Membership.ID)
	assert.Len(t, v.Proofs, 1)

	for name, at := range map[string]struct{ sid, tenantID string }{
		"no place there":       {sid, beta},
		"no such company":      {sid, "no such company"},
		"a session that ended": {b.endedSession(ctx, t, alice), alice.acme},
		"a session not there":  {"no such session", alice.acme},
	} {
		v, err := b.OfSession(ctx, at.sid, at.tenantID)
		require.NoError(t, err, name)
		assert.Nil(t, v, name)
	}

	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		b.rule(ctx, t, alice.acme, `{"ways":["passkey"]}`)
		v, err := b.OfSession(ctx, sid, alice.acme)
		if err != nil {
			return err
		}
		require.NotNil(t, v)
		assert.JSONEq(t, `{"ways":["passkey"]}`, string(v.Rule.Members), "the rule this transaction has just written")
		return nil
	}))
}

func TestServiceOfAccount(t *testing.T) {
	t.Parallel()

	t.Run("nobody is signed in, whoever calls", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice, bob := b.atAcme(ctx, t), b.person(ctx, t, "bob")
		b.rule(ctx, t, alice.acme, opensOffice)
		sid := b.session(ctx, t, alice.id, opensCode(alice.work))
		b.exec(ctx, t, `INSERT INTO tenant_visits (project_id, tenant_id, sid, membership_id, entered_at_ms, last_used_at_ms)
			VALUES ($1, $2, $3, $4, $5, $5)`, identity.ProjectOf(ctx).ID, alice.acme, sid, alice.place, opensStart)
		b.clock.Add(5 * opensSecond)

		for name, ctx := range map[string]context.Context{
			"her own session": b.calls(ctx, alice.id, sid),
			"somebody else":   b.calls(ctx, bob.id, "another session"),
			"no call at all":  identity.WithCaller(ctx, identity.Caller{}),
		} {
			v, err := b.OfAccount(ctx, alice.id, alice.acme)
			require.NoError(t, err, name)
			require.NotNil(t, v, name)
			assert.Equal(t, alice.id, v.UserID, name)
			assert.Equal(t, identity.ClaimPerson, v.Kind, name)
			assert.Equal(t, alice.place, v.Membership.ID, name)
			assert.JSONEq(t, opensOffice, string(v.Rule.Members), name)
			assert.Equal(t, alice.acme, v.ControlledBy[alice.work], name)
			assert.Equal(t, opensWays(), v.Project, name)
			assert.Equal(t, opensStart+5*opensSecond, v.NowMs, name)
			assert.Len(t, v.Identifiers, 2, name)
			assert.Empty(t, v.Proofs, name)
			assert.Empty(t, v.Visit, name)
			assert.Empty(t, v.Network, name)
		}
	})

	t.Run("where they have no place", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.atAcme(ctx, t)
		for name, tenantID := range map[string]string{
			"the own space":       "",
			"another company":     b.company(ctx, t, "Beta", "beta.example"),
			"a company not there": "no such company",
		} {
			v, err := b.OfAccount(ctx, alice.id, tenantID)
			require.NoError(t, err, name)
			require.NotNil(t, v, name)
			assert.Equal(t, alice.id, v.UserID, name)
			assert.Empty(t, v.Membership, name)
		}
	})

	t.Run("a child that a member of the company guards", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice, child := b.atAcme(ctx, t), b.person(ctx, t, "carol")
		b.place(ctx, t, identity.TenantMembership{TenantID: alice.acme, UserID: child.id, IdentifierID: child.home})
		b.exec(ctx, t, `INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms)
			VALUES ($1, $2, $3, 1)`, identity.ProjectOf(ctx).ID, alice.id, child.id)

		v, err := b.OfAccount(ctx, child.id, alice.acme)
		require.NoError(t, err)
		require.NotNil(t, v)
		assert.True(t, v.ManagedChild)
		guardian, err := b.OfAccount(ctx, alice.id, alice.acme)
		require.NoError(t, err)
		require.NotNil(t, guardian)
		assert.False(t, guardian.ManagedChild)
	})

	t.Run("an account that is not there", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.atAcme(ctx, t)
		elsewhere := identity.WithProject(ctx, identity.Project{ID: "another project", Ways: opensWays()})
		for name, asked := range map[string]struct {
			ctx    context.Context
			userID string
		}{
			"never was":          {ctx, "no such account"},
			"no id":              {ctx, ""},
			"of another project": {elsewhere, alice.id},
		} {
			v, err := b.OfAccount(asked.ctx, asked.userID, alice.acme)
			require.NoError(t, err, name)
			assert.Nil(t, v, name)
		}
	})

	t.Run("what this transaction has just written", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.atAcme(ctx, t)
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			b.exec(ctx, t, `UPDATE tenant_memberships SET status = 'suspended' WHERE id = $1`, alice.place)
			v, err := b.OfAccount(ctx, alice.id, alice.acme)
			if err != nil {
				return err
			}
			require.NotNil(t, v)
			assert.Equal(t, identity.PlaceSuspended, v.Membership.Status)
			return nil
		}))
	})

	t.Run("what cannot be read is an error and nobody", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.atAcme(ctx, t)
		stopped, stop := context.WithCancel(ctx)
		stop()
		v, err := b.OfAccount(stopped, alice.id, alice.acme)
		require.ErrorContains(t, err, "reading an account at a door")
		assert.Nil(t, v)

		b.rule(ctx, t, alice.acme, opensBroken)
		v, err = b.OfAccount(ctx, alice.id, alice.acme)
		require.ErrorContains(t, err, "reading the rule of company")
		assert.Nil(t, v)
	})
}

func TestServiceOfTenant(t *testing.T) {
	t.Parallel()

	t.Run("more people than are read at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		acme, beta := b.company(ctx, t, "Acme", "acme.example"), b.company(ctx, t, "Beta", "beta.example")
		storetest.Accounts(ctx, t, b.db, membersPage+1)
		b.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, value, state, added_at_ms, proved_at_ms)
			SELECT 'name of ' || id, project_id, id, 'username', 'name of ' || id, 'active', 1, 1 FROM users WHERE project_id = $1`,
			identity.ProjectOf(ctx).ID)
		b.exec(ctx, t, `INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
			SELECT 'place of ' || id, project_id, $2, user_id, id, 'added', 'member', 'active', 1, 1 FROM identifiers WHERE project_id = $1`,
			identity.ProjectOf(ctx).ID, acme)

		people, err := b.OfTenant(ctx, acme, nil)
		require.NoError(t, err)
		met := map[string]int{}
		for _, v := range people {
			met[v.UserID]++
			assert.Equal(t, acme, v.Membership.TenantID)
			assert.Empty(t, v.Proofs)
		}
		require.Len(t, people, membersPage+1)
		assert.Len(t, met, membersPage+1, "nobody twice")

		nobody, err := b.OfTenant(ctx, beta, nil)
		require.NoError(t, err)
		assert.Empty(t, nobody)
	})

	t.Run("the sign-ins it is told to count", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.atAcme(ctx, t)
		lab := b.domain(ctx, t, alice.acme, "lab.example")
		on := b.signIn(ctx, t, alice.acme, "", "on")
		draft := b.signIn(ctx, t, alice.acme, "", "draft")
		forLab := b.signIn(ctx, t, alice.acme, lab, "off")
		for name, c := range map[string]struct {
			count []identity.SignInConnection
			want  map[string]string
		}{
			"none of them, also the one that is on": {nil, map[string]string{}},
			"the one that is on":                    {[]identity.SignInConnection{on}, map[string]string{alice.work: on.ID}},
			"one that is not on yet":                {[]identity.SignInConnection{draft}, map[string]string{alice.work: draft.ID}},
			"one for another domain":                {[]identity.SignInConnection{forLab}, map[string]string{}},
		} {
			people, err := b.OfTenant(ctx, alice.acme, c.count)
			require.NoError(t, err, name)
			require.Len(t, people, 1, name)
			assert.Equal(t, c.want, people[0].Connections, name)
		}
	})

	t.Run("a rule that does not read fails the whole answer", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.atAcme(ctx, t)
		b.rule(ctx, t, alice.acme, opensBroken)
		people, err := b.OfTenant(ctx, alice.acme, nil)
		require.ErrorContains(t, err, "reading the rule of company")
		assert.Nil(t, people)
	})

	t.Run("and so does one of the company whose address a guest came by", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.atAcme(ctx, t)
		beta := b.company(ctx, t, "Beta", "beta.example")
		b.rule(ctx, t, beta, `{}`)
		b.place(ctx, t, identity.TenantMembership{TenantID: beta, UserID: alice.id, IdentifierID: alice.work, Role: identity.RoleGuest})
		project := identity.ProjectOf(ctx)
		project.Ways.DefaultRule = json.RawMessage(`{"members":`)
		people, err := b.OfTenant(identity.WithProject(ctx, project), beta, nil)
		require.Error(t, err, "Acme saved no rule, and the one every company starts with does not read")
		assert.Nil(t, people)
	})
}

func TestServiceOfPlaces(t *testing.T) {
	t.Parallel()
	b, ctx := newOpensBench(t)
	alice := b.atAcme(ctx, t)
	bob := b.person(ctx, t, "bob")
	beta := b.company(ctx, t, "Beta", "beta.example")
	inBeta := b.place(ctx, t, identity.TenantMembership{TenantID: beta, UserID: bob.id, IdentifierID: bob.home, Role: identity.RoleGuest})

	people, err := b.OfPlaces(ctx, inBeta, "a place that is gone", alice.place)
	require.NoError(t, err)
	require.Len(t, people, 2)
	assert.Equal(t, bob.id, people[0].UserID)
	assert.Equal(t, inBeta, people[0].Membership.ID)
	assert.Equal(t, alice.id, people[1].UserID)
	assert.Equal(t, alice.place, people[1].Membership.ID)
	assert.Equal(t, opensStart, people[1].NowMs)
	assert.Equal(t, opensWays(), people[1].Project)

	none, err := b.OfPlaces(ctx)
	require.NoError(t, err)
	assert.Empty(t, none)
}
