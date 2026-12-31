package grant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// mineTold asks what a token is worth, as a service that knows its secret, and wants no error.
func mineTold(ctx context.Context, t *testing.T, s *Service, asks identity.ResourceServer, secret, token string) Worth {
	t.Helper()
	w, err := s.Introspect(ctx, asks.ID, secret, token, "")
	require.NoError(t, err)
	if len(w.TenantDuties) == 0 {
		w.TenantDuties = nil // An empty list and none are the same to a service, which sees neither.
	}
	return w
}

// mineMemory is a memory with nothing in it.
func mineMemory() *remembered {
	return &remembered{told: map[string]told{}, over: map[string]int64{}}
}

func TestIntrospect(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	ctx = mineByHand(ctx, b)
	notes, secret := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	sheets, sheetsSecret := b.serves(ctx, t, "sheets", "sheets:read")
	helper, alice := b.known(ctx, t, "helper", identity.ProgramByAddress), b.person(ctx, t, "alice")
	acme := b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleAdmin, identity.PlaceActive)
	builder := b.nonHuman(ctx, t, alice, acme)
	in := b.signedIn(ctx, t, alice, "")
	seconds := b.now() / 1000

	g, tokens := b.acts(in, t, helper, notes.Resource)
	assert.Equal(t, Worth{
		Active: true, Issuer: benchOrigin, Subject: alice, Audience: notes.Resource, ClientID: helper, ClientName: "helper",
		KnownBy: identity.ProgramByAddress, Act: map[string]string{"sub": helper}, Grant: g.ID, Scope: "notes:read notes:write",
		Kind: identity.ClaimPerson, Email: "alice@acme.example", EmailVerified: true, Name: "alice",
		IssuedAt: seconds, ExpiresAt: seconds + 300, CacheSeconds: toldMs / 1000,
	}, mineTold(ctx, t, b.Service, notes, secret, tokens.Access), "an access token")

	inAcme, acmeTokens := b.acts(in, t, helper, notes.Resource, func(g *identity.ProgramGrant) {
		g.TenantID, g.ActsAsUserID = acme, builder
	})
	assert.Equal(t, Worth{
		Active: true, Issuer: benchOrigin, Subject: builder, Audience: notes.Resource, ClientID: helper, ClientName: "helper",
		KnownBy: identity.ProgramByAddress, Act: map[string]string{"sub": helper}, Grant: inAcme.ID, Scope: "notes:read notes:write",
		Kind: identity.ClaimNonHuman, Tenant: acme, TenantRole: identity.RoleMember, Owner: alice,
		IssuedAt: seconds, ExpiresAt: seconds + 300, CacheSeconds: toldMs / 1000,
	}, mineTold(ctx, t, b.Service, notes, secret, acmeTokens.Access), "one of an identity in a company")

	byHand, made := b.acts(in, t, "", notes.Resource)
	assert.Equal(t, Worth{
		Active: true, Issuer: benchOrigin, Subject: alice, Audience: notes.Resource, ClientName: "Build machine",
		KnownBy: byHuman, Grant: byHand.ID, Scope: "notes:read notes:write", Kind: identity.ClaimPerson, MadeByHand: true,
		Email: "alice@acme.example", EmailVerified: true, Name: "alice",
		IssuedAt: seconds, ExpiresAt: byHand.EndsAtMs / 1000, CacheSeconds: toldMs / 1000,
	}, mineTold(ctx, t, b.Service, notes, secret, made.Access), "one that was made by hand")

	keys, ok := b.d.Signer.(*jwttest.Signer)
	require.True(t, ok)
	session, err := keys.SignClaims(ctx, map[string]any{
		"iss": benchOrigin, "sub": alice, "aud": notes.Resource, "client_id": helper, "grant": g.ID, "scope": "notes:read",
		"iat": seconds, "exp": seconds + 300,
	})
	require.NoError(t, err)
	for name, c := range map[string]struct {
		asks          identity.ResourceServer
		secret, token string
	}{
		"a refresh token":                   {notes, secret, tokens.Refresh},
		"another service's token":           {sheets, sheetsSecret, tokens.Access},
		"another service's made by hand":    {sheets, sheetsSecret, made.Access},
		"a token of a session":              {notes, secret, session},
		"nothing":                           {notes, secret, ""},
		"nonsense":                          {notes, secret, "nonsense"},
		"the beginning of one made by hand": {notes, secret, identity.ProgramTokenPrefix},
		"one that nobody made":              {notes, secret, identity.ProgramTokenPrefix + benchSecret()},
	} {
		assert.Equal(t, Worth{}, mineTold(ctx, t, b.Service, c.asks, c.secret, c.token), name)
	}

	_, err = b.Introspect(ctx, notes.ID, sheetsSecret, tokens.Access, "")
	benchRefused(t, err, connect.CodeUnauthenticated, refusal.ServiceSecretWrong)
	lines := b.logs.FilterMessage("program_token_inactive").All()
	require.NotEmpty(t, lines)
	for _, line := range lines {
		fields := line.ContextMap()
		assert.NotEmpty(t, fields["why"], "the log says why, and the service is not told")
		for _, token := range []string{tokens.Access, tokens.Refresh, made.Access} {
			assert.NotContains(t, fmt.Sprint(fields), token)
		}
	}

	b.clock.Add(300 * 1000)
	assert.Equal(t, Worth{}, mineTold(ctx, t, b.Service, notes, secret, tokens.Access), "it ran out")
	assert.True(t, mineTold(ctx, t, b.Service, notes, secret, made.Access).Active)
	b.clock.Store(byHand.EndsAtMs)
	assert.Equal(t, Worth{}, mineTold(ctx, t, b.Service, notes, secret, made.Access), "it ran out as well")
}

func TestIntrospectSaysWhoItIs(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, secret := b.serves(ctx, t, "notes", "notes:read")
	sheets, sheetsSecret := b.serves(ctx, t, "sheets", "sheets:read")
	helper, projectID := b.known(ctx, t, "helper", identity.ProgramByAddress), identity.ProjectOf(ctx).ID
	acme := b.company(ctx, t, "Acme", nil)
	type scene struct{ alice, own, inAcme, asBuilder string }
	// person is somebody with a place in the company, and a program's token for each place it may act in.
	person := func(t *testing.T, name string) scene {
		t.Helper()
		s := scene{alice: b.person(ctx, t, name)}
		b.place(ctx, t, acme, s.alice, identity.RoleMember, identity.PlaceActive)
		builder, in := b.nonHuman(ctx, t, s.alice, acme), b.signedIn(ctx, t, s.alice, "")
		access := func(change func(g *identity.ProgramGrant)) string {
			_, tokens := b.acts(in, t, helper, notes.Resource, change)
			return tokens.Access
		}
		s.own = access(func(*identity.ProgramGrant) {})
		s.inAcme = access(func(g *identity.ProgramGrant) { g.TenantID = acme })
		s.asBuilder = access(func(g *identity.ProgramGrant) { g.TenantID, g.ActsAsUserID = acme, builder })
		return s
	}
	type who struct {
		address  string
		verified bool
		name     string
	}
	// told is what the service learns of who it is, asked of a server that remembers nothing.
	told := func(ctx context.Context, t *testing.T, token string) who {
		t.Helper()
		w := mineTold(ctx, t, b.second(), notes, secret, token)
		require.True(t, w.Active)
		return who{w.Email, w.EmailVerified, w.Name}
	}

	t.Run("a proved address and a name", func(t *testing.T) {
		s := person(t, "alice")
		want := who{"alice@acme.example", true, "alice"}
		assert.Equal(t, want, told(ctx, t, s.own))
		assert.Equal(t, want, told(ctx, t, s.inAcme))
	})
	t.Run("the address of the place, as a session's token has it", func(t *testing.T) {
		s := person(t, "bob")
		b.exec(ctx, t, `UPDATE identifiers SET is_main = false WHERE project_id = $1 AND user_id = $2`, projectID, s.alice)
		storetest.Address(ctx, t, b.db, s.alice, "bob@example.com", b.now())
		assert.Equal(t, who{"bob@example.com", true, "bob"}, told(ctx, t, s.own), "the main one")
		assert.Equal(t, who{"bob@acme.example", true, "bob"}, told(ctx, t, s.inAcme), "the one the company knows")
	})
	t.Run("an address nobody proved", func(t *testing.T) {
		s := person(t, "carol")
		b.exec(ctx, t, `UPDATE identifiers SET proved_at_ms = 0 WHERE project_id = $1 AND user_id = $2`, projectID, s.alice)
		assert.Equal(t, who{name: "carol"}, told(ctx, t, s.own))
		assert.Equal(t, who{name: "carol"}, told(ctx, t, s.inAcme))
	})
	t.Run("a place by a provider's account", func(t *testing.T) {
		s := person(t, "judy")
		account := identity.NewID()
		b.exec(ctx, t, `
			INSERT INTO identifiers (id, project_id, user_id, kind, value, source, address, domain, state, added_at_ms, proved_at_ms)
			VALUES ($1, $2, $3, 'provider', 'subject-judy', 'google', 'judy@example.com', 'example.com', 'active', $4, $4)`,
			account, projectID, s.alice, b.now())
		b.exec(ctx, t, `UPDATE tenant_memberships SET identifier_id = $3 WHERE project_id = $1 AND user_id = $2`,
			projectID, s.alice, account)
		assert.Equal(t, who{name: "judy"}, told(ctx, t, s.inAcme), "the provider names an address that nobody proved")

		b.exec(ctx, t, `UPDATE identifiers SET is_main = false WHERE project_id = $1 AND user_id = $2`, projectID, s.alice)
		storetest.Address(ctx, t, b.db, s.alice, "judy@example.com", b.now())
		assert.Equal(t, who{"judy@example.com", true, "judy"}, told(ctx, t, s.inAcme), "they proved it too")
	})
	t.Run("no name", func(t *testing.T) {
		address, name := named(judged{query: query{Visitor: identity.Visitor{
			Project:     identity.ProjectOf(ctx).Ways,
			Identifiers: []identity.Identifier{{ID: "main", Kind: identity.KindEmail, IsMain: true, State: identity.IdentifierActive, ProvedAtMs: 1, Address: "dave@acme.example"}},
		}}})
		assert.Equal(t, "dave@acme.example", address)
		assert.Empty(t, name)
	})
	t.Run("a project that names nobody", func(t *testing.T) {
		s := person(t, "erin")
		quiet := b.ways(ctx, func(ways *identity.ProjectWays) { ways.AddressInTokens = false })
		assert.Equal(t, who{}, told(quiet, t, s.own))
		assert.Equal(t, who{}, told(quiet, t, s.inAcme))
	})
	t.Run("an identity of the person", func(t *testing.T) {
		s := person(t, "frank")
		assert.Equal(t, who{}, told(ctx, t, s.asBuilder))
	})
	t.Run("another service, and a token that ran out", func(t *testing.T) {
		s := person(t, "grace")
		assert.Equal(t, Worth{}, mineTold(ctx, t, b.second(), sheets, sheetsSecret, s.own))
		b.clock.Add(300 * 1000)
		assert.Equal(t, Worth{}, mineTold(ctx, t, b.second(), notes, secret, s.own))
	})
	t.Run("the token itself names nobody", func(t *testing.T) {
		s := person(t, "heidi")
		for _, token := range []string{s.own, s.inAcme} {
			_, claims := tokensParts(t, token)
			assert.NotContains(t, fmt.Sprint(claims), "heidi")
			for _, name := range []string{"email", "email_verified", "name"} {
				assert.NotContains(t, claims, name)
			}
		}
	})
	t.Run("an account that cannot be read", func(t *testing.T) {
		s := person(t, "ivan")
		d := b.d
		d.People = noPeople{}
		w, err := New(d).Introspect(ctx, notes.ID, secret, s.own, "")
		require.ErrorIs(t, err, errNoPeople, "a fault is no word on the token")
		assert.Equal(t, Worth{}, w)
	})
}

// noPeople is a store of accounts that does not answer.
type noPeople struct{}

var errNoPeople = errors.New("the accounts cannot be read")

func (noPeople) Account(context.Context, string) (*identity.User, error) { return nil, errNoPeople }

func TestIntrospectSeesEachEnd(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	projectID := identity.ProjectOf(ctx).ID
	type scene struct {
		in                           context.Context
		notes                        identity.ResourceServer
		helper, grant                string
		alice, builder, acme, called string
	}
	refuses := func(t *testing.T, s scene, tenantID string) {
		t.Helper()
		written, err := b.d.Words.Put(ctx, identity.ProgramWord{
			ProjectID: projectID, TenantID: tenantID, ClientID: s.helper, Word: identity.ProgramRefused,
			Revision: 1, SetAtMs: b.now(),
		}, 0)
		require.NoError(t, err)
		require.True(t, written)
	}
	rules := func(t *testing.T, s scene, programs string) {
		t.Helper()
		b.company(ctx, t, s.called, func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(programs) })
	}
	for i, c := range []struct {
		name     string
		asBuilds bool
		change   func(t *testing.T, s scene)
	}{
		{"programs are turned off, and on again", false, nil},
		{"the person ends it", false, func(t *testing.T, s scene) {
			t.Helper()
			_, err := b.EndMine(s.in, Which{GrantID: s.grant})
			require.NoError(t, err)
		}},
		{"the account is no more active", false, func(t *testing.T, s scene) {
			t.Helper()
			b.exec(ctx, t, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`, projectID, s.alice, identity.StatusDeactivated)
		}},
		{"the place is paused", false, func(t *testing.T, s scene) {
			t.Helper()
			b.place(ctx, t, s.acme, s.alice, "", identity.PlacePaused)
		}},
		{"the place is gone", false, func(t *testing.T, s scene) {
			t.Helper()
			mineLeaves(ctx, t, b, s.acme, s.alice)
		}},
		{"the company is suspended", false, func(t *testing.T, s scene) {
			t.Helper()
			b.exec(ctx, t, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`, projectID, s.acme)
		}},
		{"the company takes no program", false, func(t *testing.T, s scene) {
			t.Helper()
			rules(t, s, `{"allowed": "nobody"}`)
		}},
		{"the company asks two steps", false, func(t *testing.T, s scene) {
			t.Helper()
			b.company(ctx, t, s.called, func(rule *identity.TenantRule) { rule.Members = json.RawMessage(`{"two_steps": true}`) })
		}},
		{"the company refuses the program", false, func(t *testing.T, s scene) {
			t.Helper()
			refuses(t, s, s.acme)
		}},
		{"the project refuses the program", false, func(t *testing.T, s scene) {
			t.Helper()
			refuses(t, s, "")
		}},
		{"the service has other scopes", false, func(t *testing.T, s scene) {
			t.Helper()
			b.serves(ctx, t, s.notes.Name, "notes:other")
		}},
		{"the identity's place is paused", true, func(t *testing.T, s scene) {
			t.Helper()
			b.place(ctx, t, s.acme, s.builder, "", identity.PlacePaused)
		}},
		{"the company takes no identities", true, func(t *testing.T, s scene) {
			t.Helper()
			rules(t, s, `{"non_human_allowed": false}`)
		}},
	} {
		number := strconv.Itoa(i)
		t.Run(c.name, func(t *testing.T) {
			s := scene{
				helper: b.known(ctx, t, "helper"+number, identity.ProgramByAddress),
				alice:  b.person(ctx, t, "alice"+number), called: "Acme " + number,
			}
			s.acme = b.company(ctx, t, s.called, nil)
			b.place(ctx, t, s.acme, s.alice, identity.RoleMember, identity.PlaceActive)
			s.builder, s.in = b.nonHuman(ctx, t, s.alice, s.acme), b.signedIn(ctx, t, s.alice, "")
			var secret string
			s.notes, secret = b.serves(ctx, t, "notes"+number, "notes:read")
			g, tokens := b.acts(s.in, t, s.helper, s.notes.Resource, func(g *identity.ProgramGrant) {
				g.TenantID = s.acme
				if c.asBuilds {
					g.ActsAsUserID = s.builder
				}
			})
			s.grant = g.ID
			require.True(t, mineTold(ctx, t, b.second(), s.notes, secret, tokens.Access).Active)

			if c.change == nil {
				off := b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.On = false })
				assert.Equal(t, Worth{}, mineTold(off, t, b.second(), s.notes, secret, tokens.Access), "programs are off")
				assert.True(t, mineTold(ctx, t, b.second(), s.notes, secret, tokens.Access).Active, "and on again")
				return
			}
			c.change(t, s)
			assert.Equal(t, Worth{}, mineTold(ctx, t, b.second(), s.notes, secret, tokens.Access))
		})
	}

	t.Run("the service is removed", func(t *testing.T) {
		boards, secret := b.serves(ctx, t, "boards", "boards:read")
		helper := b.known(ctx, t, "editor", identity.ProgramByAddress)
		_, tokens := b.acts(b.signedIn(ctx, t, b.person(ctx, t, "bob"), ""), t, helper, boards.Resource)
		require.True(t, mineTold(ctx, t, b.Service, boards, secret, tokens.Access).Active)
		_, err := b.d.Services.Delete(ctx, boards.ID)
		require.NoError(t, err)
		_, err = b.Introspect(ctx, boards.ID, secret, tokens.Access, "")
		benchRefused(t, err, connect.CodeUnauthenticated, refusal.ServiceSecretWrong)
	})
}

func TestIntrospectOnANetwork(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, secret := b.serves(ctx, t, "notes", "notes:read")
	alice := b.person(ctx, t, "alice")
	acme := b.company(ctx, t, "Acme", func(rule *identity.TenantRule) {
		rule.Members = json.RawMessage(`{"networks": ["198.51.100.0/24"]}`)
	})
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	_, tokens := b.acts(b.signedIn(ctx, t, alice, ""), t, b.known(ctx, t, "helper", identity.ProgramByAddress), notes.Resource,
		func(g *identity.ProgramGrant) { g.TenantID = acme })

	// They are asked of one server and in this order, so that an answer for one network is given for no other.
	from := func(s *Service, want map[string]bool) {
		t.Helper()
		for _, address := range []string{"198.51.100.9", "192.0.2.7", "", "198.51.100.200", anywhere, "somewhere"} {
			w, err := s.Introspect(ctx, notes.ID, secret, tokens.Access, address)
			require.NoError(t, err)
			assert.Equal(t, want[address], w.Active, "from %q", address)
		}
	}
	from(b.Service, map[string]bool{"198.51.100.9": true, "198.51.100.200": true})

	b.company(ctx, t, "Acme", func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"any_network": true}`) })
	from(b.second(), map[string]bool{
		"198.51.100.9": true, "192.0.2.7": true, "": true, "198.51.100.200": true, anywhere: true, "somewhere": true,
	})
}

func TestIntrospectRemembers(t *testing.T) {
	t.Parallel()
	counted := &knownStatements{}
	b, ctx := newBench(t, counted.into)
	notes, secret := b.serves(ctx, t, "notes", "notes:read")
	alice, helper := b.person(ctx, t, "alice"), b.known(ctx, t, "helper", identity.ProgramByAddress)
	acme := b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	_, tokens := b.acts(b.signedIn(ctx, t, alice, ""), t, helper, notes.Resource, func(g *identity.ProgramGrant) { g.TenantID = acme })
	ask := func() (w Worth, statements int64) {
		t.Helper()
		statements = counted.of(func() { w = mineTold(ctx, t, b.Service, notes, secret, tokens.Access) })
		return w, statements
	}
	first, _ := ask()
	require.True(t, first.Active)

	secretAlone := counted.of(func() {
		_, err := b.asking(ctx, notes.ID, secret)
		require.NoError(t, err)
	})
	b.clock.Add(4000)
	again, statements := ask()
	assert.Equal(t, secretAlone, statements, "the token is not judged again, and the secret is")
	assert.Equal(t, 6, again.CacheSeconds, "the service keeps it no longer than this server does")
	again.CacheSeconds = first.CacheSeconds
	assert.Equal(t, first, again)

	b.company(ctx, t, "Acme", func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"allowed": "nobody"}`) })
	b.clock.Add(5999)
	w, _ := ask()
	assert.True(t, w.Active, "for ten seconds, and no longer")
	b.clock.Add(1)
	w, _ = ask()
	assert.Equal(t, Worth{}, w)

	b.company(ctx, t, "Acme", func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{}`) })
	w, _ = ask()
	assert.True(t, w.Active, "a no is asked again each time")
}

func TestIntrospectWritesItsUse(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	ctx = mineByHand(ctx, b)
	notes, secret := b.serves(ctx, t, "notes", "notes:read")
	helper, alice := b.known(ctx, t, "helper", identity.ProgramByAddress), b.person(ctx, t, "alice")
	in := b.signedIn(ctx, t, alice, "")
	g, _ := b.acts(in, t, helper, notes.Resource)
	byHand, made := b.acts(in, t, "", notes.Resource)
	ask := func() {
		t.Helper()
		access, _ := b.access(ctx, t, g)
		require.True(t, mineTold(ctx, t, b.second(), notes, secret, access).Active)
		require.True(t, mineTold(ctx, t, b.second(), notes, secret, made.Access).Active)
	}
	used := func() []string {
		t.Helper()
		projectID, last := identity.ProjectOf(ctx).ID, []string{}
		for _, id := range []string{g.ID, byHand.ID} {
			last = append(last, b.text(ctx, t, `SELECT last_used_at_ms::text FROM program_grants WHERE project_id = $1 AND id = $2`, projectID, id))
		}
		return append(last, b.text(ctx, t, `SELECT last_used_at_ms::text FROM programs WHERE project_id = $1 AND client_id = $2`, projectID, helper))
	}
	at := func(ms int64) []string { return slices.Repeat([]string{strconv.FormatInt(ms, 10)}, 3) }

	ask()
	assert.Equal(t, at(benchAt), used())
	b.clock.Add(seenEveryMs - 1)
	ask()
	assert.Equal(t, at(benchAt), used(), "it is written once in five minutes")
	b.clock.Add(1)
	ask()
	assert.Equal(t, at(benchAt+seenEveryMs), used())

	b.clock.Add(seenEveryMs)
	sheets, sheetsSecret := b.serves(ctx, t, "sheets", "sheets:read")
	access, _ := b.access(ctx, t, g)
	assert.Equal(t, Worth{}, mineTold(ctx, t, b.second(), sheets, sheetsSecret, access))
	assert.Equal(t, at(benchAt+seenEveryMs), used(), "whoever asks about another's token uses nothing")
}

// A service that is told "not active" because the database is away would turn everybody out. So whichever statement of a
// question fails, the answer is an error.
func TestIntrospectFails(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b, ctx := newBench(t, cut.Into)
	ctx = mineByHand(ctx, b)
	notes, secret := b.serves(ctx, t, "notes", "notes:read")
	alice := b.person(ctx, t, "alice")
	acme := b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	in := b.signedIn(ctx, t, alice, "")
	for name, clientID := range map[string]string{"of a program": b.known(ctx, t, "helper", identity.ProgramByAddress), "by hand": ""} {
		_, tokens := b.acts(in, t, clientID, notes.Resource, func(g *identity.ProgramGrant) { g.TenantID = acme })
		failed := int64(0)
		for ; ; failed++ {
			require.Less(t, failed, int64(100), "%s: a question has an end", name)
			var reads atomic.Int64
			cut.When(func(sql string) storetest.Fate {
				if (strings.Contains(sql, "FROM") || strings.Contains(sql, "UPDATE")) && reads.Add(1) == failed+1 {
					return storetest.Lost
				}
				return storetest.Answered
			})
			w, err := b.second().Introspect(ctx, notes.ID, secret, tokens.Access, "")
			cut.When(nil)
			if reads.Load() <= failed {
				require.NoError(t, err, name)
				assert.True(t, w.Active, name)
				break
			}
			require.Error(t, err, "%s: statement %d", name, failed+1)
			var refused *identity.Refusal
			require.NotErrorAs(t, err, &refused, "%s: statement %d: nobody is told that the secret is wrong", name, failed+1)
			assert.Equal(t, Worth{}, w, "%s: statement %d", name, failed+1)
			assert.NotContains(t, err.Error(), tokens.Access)
		}
		assert.Greater(t, failed, int64(5), "%s: the secret, the grant, the person, their place, the rule and the service are read", name)
	}
}

func TestIntrospectWaitsForNobody(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, secret := b.serves(ctx, t, "notes", "notes:read")
	alice := b.person(ctx, t, "alice")
	acme := b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	g, tokens := b.acts(b.signedIn(ctx, t, alice, ""), t, b.known(ctx, t, "helper", identity.ProgramByAddress), notes.Resource,
		func(g *identity.ProgramGrant) { g.TenantID = acme })
	require.True(t, mineTold(ctx, t, b.Service, notes, secret, tokens.Access).Active, "its use is written")

	soon, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		b.exec(ctx, t, `SELECT 1 FROM users WHERE project_id = $1 AND id = $2 FOR UPDATE`, g.ProjectID, alice)
		if _, err := b.d.Rules.Hold(ctx, acme); err != nil {
			return err
		}
		if _, err := b.d.Services.Hold(ctx, notes.Resource); err != nil {
			return err
		}
		if _, err := b.d.Grants.Lock(ctx, store.ProgramGrantsOf{ID: g.ID}); err != nil {
			return err
		}
		w, err := b.second().Introspect(soon, notes.ID, secret, tokens.Access, "")
		assert.True(t, w.Active, "others hold every row of it, and the service is answered")
		return err
	}))
}

func TestAsking(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, secret := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	sheets, sheetsSecret := b.serves(ctx, t, "sheets", "sheets:read")
	other := knownOther(ctx, t, b)
	theirs, theirSecret := b.serves(other, t, "notes", "notes:read")

	svc, err := b.asking(ctx, notes.ID, secret)
	require.NoError(t, err)
	require.NotNil(t, svc)
	assert.Equal(t, notes.ID, svc.ID)
	assert.Equal(t, notes.Resource, svc.Resource)
	assert.Len(t, svc.Scopes, 2)

	for name, c := range map[string]struct {
		ctx        context.Context
		id, secret string
		registered bool
	}{
		"a wrong secret":                         {ctx, notes.ID, "wrong", true},
		"another service's secret":               {ctx, notes.ID, sheetsSecret, true},
		"no secret":                              {ctx, notes.ID, "", true},
		"the digest in place of it":              {ctx, notes.ID, string(notes.SecretSHA256), true},
		"no such service":                        {ctx, identity.NewID(), secret, false},
		"no service at all":                      {ctx, "", secret, false},
		"nothing at all":                         {ctx, "", "", false},
		"its address in place of its id":         {ctx, notes.Resource, secret, false},
		"an id that is no text":                  {ctx, notes.ID + "\x00", secret, false},
		"another project's service":              {ctx, theirs.ID, theirSecret, false},
		"this service, asked in another project": {other, notes.ID, secret, false},
	} {
		before := b.logs.Len()
		svc, err := b.asking(c.ctx, c.id, c.secret)
		benchRefused(t, err, connect.CodeUnauthenticated, refusal.ServiceSecretWrong)
		assert.Nil(t, svc, name)
		lines := b.logs.All()[before:]
		require.Len(t, lines, 1, name)
		assert.Equal(t, "program_service_refused", lines[0].Message, name)
		fields := lines[0].ContextMap()
		assert.Equal(t, c.registered, fields["registered"], name)
		_, named := fields["service_id"]
		assert.Equal(t, c.registered, named, "%s: an id that somebody made up is not in the log", name)
	}

	changed, err := b.d.Services.Secret(ctx, sheets.ID, benchDigest("another secret"), b.now())
	require.NoError(t, err)
	require.True(t, changed)
	_, err = b.asking(ctx, sheets.ID, sheetsSecret)
	benchRefused(t, err, connect.CodeUnauthenticated, refusal.ServiceSecretWrong)
	_, err = b.asking(ctx, sheets.ID, "another secret")
	require.NoError(t, err)

	b.exec(ctx, t, `UPDATE project_resource_servers SET scopes = '{"scope": 1}' WHERE project_id = $1 AND id = $2`,
		notes.ProjectID, notes.ID)
	_, err = b.asking(ctx, notes.ID, secret)
	require.Error(t, err)
	var refused *identity.Refusal
	require.NotErrorAs(t, err, &refused, "scopes that nobody can read are a fault of ours")
}

func TestWorthOf(t *testing.T) {
	t.Parallel()
	const agent = "https://agent.example/client.json"
	person := func(change func(w *Worth)) Worth {
		w := Worth{
			Active: true, Issuer: benchOrigin, Subject: "alice", Audience: questionAt, ClientID: agent, ClientName: "Agent",
			KnownBy: identity.ProgramByAddress, Act: map[string]string{"sub": agent}, Grant: "grant",
			Scope: "notes:read notes:write", Kind: identity.ClaimPerson, Tenant: "acme", TenantRole: identity.RoleMember,
			IssuedAt: (questionNow - questionMinute) / 1000, ExpiresAt: (questionNow + 4*questionMinute) / 1000,
			CacheSeconds: toldMs / 1000,
		}
		change(&w)
		return w
	}
	both := []string{"notes:read", "notes:write"}
	for _, c := range []struct {
		name    string
		changes []questionWith
		of      func(h *held, now *verdict, p *ShownProgram)
		want    Worth
	}{
		{"a person in a company", nil, nil, person(func(*Worth) {})},
		{
			"a person in their own space",
			[]questionWith{questionAtHome},
			func(h *held, _ *verdict, _ *ShownProgram) { h.Grant.TenantID = "" },
			person(func(w *Worth) { w.Tenant, w.TenantRole = "", "" }),
		},
		{
			"the role and the duties of now",
			[]questionWith{questionPlace(func(p *identity.TenantMembership) {
				p.Role, p.Duties = identity.RoleAdmin, []string{"billing"}
			})},
			nil,
			person(func(w *Worth) { w.TenantRole, w.TenantDuties = identity.RoleAdmin, []string{"billing"} }),
		},
		{
			"an identity",
			[]questionWith{questionActs(func(a *actor) { a.Role, a.Duties = identity.RoleGuest, []string{"security"} })},
			func(h *held, _ *verdict, _ *ShownProgram) { h.Grant.ActsAsUserID = "helper" },
			person(func(w *Worth) {
				w.Subject, w.Kind, w.Owner = "helper", identity.ClaimNonHuman, "alice"
				w.TenantRole, w.TenantDuties = identity.RoleGuest, []string{"security"}
			}),
		},
		{
			"by hand",
			[]questionWith{questionByHand},
			func(h *held, _ *verdict, p *ShownProgram) {
				h.Kind, h.Grant.ClientID, h.Grant.Name = identity.ProgramByHand, "", "Build machine"
				*p = ShownProgram{Name: "Build machine", KnownBy: byHuman}
			},
			person(func(w *Worth) {
				w.ClientID, w.Act, w.ClientName, w.KnownBy, w.MadeByHand = "", nil, "Build machine", byHuman, true
			}),
		},
		{
			"somebody who is no adult",
			[]questionWith{questionAccount(func(a *identity.User) { a.IsMinor = true })},
			nil,
			person(func(w *Worth) { w.IsMinor = true }),
		},
		{
			"a scope the rule took away", nil,
			func(_ *held, now *verdict, _ *ShownProgram) { now.Scopes = []string{"notes:read"} },
			person(func(w *Worth) { w.Scope = "notes:read" }),
		},
		{
			"a scope that is not in the token", nil,
			func(h *held, _ *verdict, _ *ShownProgram) { h.Scopes = []string{"notes:write"} },
			person(func(w *Worth) { w.Scope = "notes:write" }),
		},
		{
			"no scope that is in both", nil,
			func(h *held, now *verdict, _ *ShownProgram) {
				h.Scopes, now.Scopes = []string{"notes:write"}, []string{"notes:read"}
			},
			Worth{},
		},
		{
			"it ends with the place",
			[]questionWith{questionPlace(func(p *identity.TenantMembership) { p.EndsAtMs = questionNow + questionMinute })},
			nil,
			person(func(w *Worth) { w.ExpiresAt = (questionNow + questionMinute) / 1000 }),
		},
		{
			"it ends with the grant", nil,
			func(h *held, _ *verdict, _ *ShownProgram) { h.Grant.EndsAtMs = questionNow + 2*questionMinute },
			person(func(w *Worth) { w.ExpiresAt = (questionNow + 2*questionMinute) / 1000 }),
		},
		{
			"four seconds are left", nil,
			func(h *held, _ *verdict, _ *ShownProgram) { h.ExpiresAtMs = questionNow + 4999 },
			person(func(w *Worth) { w.ExpiresAt, w.CacheSeconds = questionNow/1000+4, 4 }),
		},
		{"it ends now", nil, func(h *held, _ *verdict, _ *ShownProgram) { h.ExpiresAtMs = questionNow }, Worth{}},
	} {
		h := held{
			Grant:      identity.ProgramGrant{ID: "grant", UserID: "alice", TenantID: "acme", ClientID: agent, Resource: questionAt, Scopes: both},
			Scopes:     both,
			IssuedAtMs: questionNow - questionMinute, ExpiresAtMs: questionNow + 4*questionMinute,
		}
		now, p := verdict{State: Open, Scopes: slices.Clone(both)}, ShownProgram{ClientID: agent, Name: "Agent", KnownBy: identity.ProgramByAddress}
		if c.of != nil {
			c.of(&h, &now, &p)
		}
		w := worthOf(benchOrigin, h, judged{query: questionOf(c.changes...), verdict: now}, p, questionNow)
		if len(w.TenantDuties) == 0 {
			w.TenantDuties = nil
		}
		assert.Equal(t, c.want, w, c.name)
	}
	assert.Equal(t, []string{"notes:read", "notes:write"}, both, "what was given stays as it was")
}

// The names are a contract with every service there is, and most of them are those of RFC 7662.
func TestWorthAsJSON(t *testing.T) {
	t.Parallel()
	whole, err := json.Marshal(Worth{
		Active: true, Issuer: "a", Subject: "b", Audience: "c", ClientID: "d", ClientName: "e", KnownBy: "f",
		Act: map[string]string{"sub": "d"}, Grant: "g", Scope: "h", Kind: "i", Email: "n", EmailVerified: true, Name: "o", Tenant: "j", TenantRole: "k",
		TenantDuties: []string{"l"}, Owner: "m", IsMinor: true, MadeByHand: true, IssuedAt: 1, ExpiresAt: 2, CacheSeconds: 3,
	})
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"active": true, "iss": "a", "sub": "b", "aud": "c", "client_id": "d", "client_name": "e", "known_by": "f",
		"act": {"sub": "d"}, "grant": "g", "scope": "h", "kind": "i", "email": "n", "email_verified": true, "name": "o",
		"tenant": "j", "tenant_role": "k",
		"tenant_duties": ["l"], "owner": "m", "is_minor": true, "made_by_hand": true, "iat": 1, "exp": 2, "cache_seconds": 3
	}`, string(whole))

	nothing, err := json.Marshal(Worth{})
	require.NoError(t, err)
	assert.Equal(t, `{"active":false}`, string(nothing), "of a token that is worth nothing it says no more")
}

func TestAskedKey(t *testing.T) {
	t.Parallel()
	key := askedKey("project", "service", "token", "192.0.2.7")
	assert.Equal(t, key, askedKey("project", "service", "token", "192.0.2.7"))
	assert.NotContains(t, key, "token", "no token is in the memory")
	seen := map[string]bool{key: true}
	for _, parts := range [][4]string{
		{"other", "service", "token", "192.0.2.7"},
		{"project", "other", "token", "192.0.2.7"},
		{"project", "service", "other", "192.0.2.7"},
		{"project", "service", "token", "192.0.2.8"},
		{"project", "service", "token", ""},
		{"projects", "ervice", "token", "192.0.2.7"},
		{"project", "servicet", "oken", "192.0.2.7"},
		{"project", "service", "token1", "92.0.2.7"},
		{"project", "service", "token9:192.0.2.7", ""},
		{"", "projectservice", "token", "192.0.2.7"},
	} {
		key := askedKey(parts[0], parts[1], parts[2], parts[3])
		assert.False(t, seen[key], "%q is a question of its own", parts)
		seen[key] = true
	}
}

func TestNotFor(t *testing.T) {
	t.Parallel()
	asks := service{ID: "notes", Resource: questionAt}
	of := func(kind, resource string, endedAtMs int64) *held {
		return &held{Kind: kind, Grant: identity.ProgramGrant{ID: "grant", Resource: resource, EndedAtMs: endedAtMs}}
	}
	for _, c := range []struct {
		name string
		h    *held
		want string
	}{
		{"none", nil, whyNoToken},
		{"an access token", of("", questionAt, 0), ""},
		{"by hand", of(identity.ProgramByHand, questionAt, 0), ""},
		{"to renew with", of(identity.ProgramRefresh, questionAt, 0), whyRefresh},
		{"another service's", of("", "https://sheets.example.com", 0), whyOtherToken},
		{"another service's, ended", of("", "https://sheets.example.com", questionNow), whyOtherToken},
		{"the same host with another path", of("", questionAt+"/", 0), whyOtherToken},
		{"ended", of("", questionAt, questionNow), whyEnded},
	} {
		assert.Equal(t, c.want, notFor(asks, c.h), c.name)
	}
}

func TestRememberedLook(t *testing.T) {
	t.Parallel()
	r, w := mineMemory(), Worth{Active: true, Subject: "alice", CacheSeconds: 10}
	r.keep("key", "grant", w, benchAt, benchAt+toldMs)
	for _, c := range []struct {
		name  string
		key   string
		atMs  int64
		there bool
		left  int
	}{
		{"at once", "key", benchAt, true, 10},
		{"a moment later", "key", benchAt + 1, true, 9},
		{"in its last second", "key", benchAt + toldMs - 1, true, 0},
		{"when it ran out", "key", benchAt + toldMs, false, 0},
		{"another question", "other", benchAt, false, 0},
	} {
		got, there := r.look(c.key, c.atMs)
		assert.Equal(t, c.there, there, c.name)
		want := Worth{}
		if c.there {
			want = w
			want.CacheSeconds = c.left
		}
		assert.Equal(t, want, got, c.name)
	}

	short := Worth{Active: true, CacheSeconds: 2}
	r.keep("short", "grant", short, benchAt, benchAt+toldMs)
	got, _ := r.look("short", benchAt)
	assert.Equal(t, 2, got.CacheSeconds, "one that is good for less stays so")
}

func TestRememberedKeep(t *testing.T) {
	t.Parallel()
	good := Worth{Active: true, Subject: "alice", CacheSeconds: 10}
	has := func(r *remembered, key string, atMs int64) bool {
		_, there := r.look(key, atMs)
		return there
	}

	r := mineMemory()
	r.keep("good", "grant", good, benchAt, benchAt+toldMs)
	r.keep("not active", "grant", Worth{}, benchAt, benchAt+toldMs)
	r.keep("late", "grant", good, benchAt+toldMs, benchAt+toldMs)
	assert.True(t, has(r, "good", benchAt))
	assert.Len(t, r.told, 1, "neither a no nor what ran out while it was asked is kept")

	r.forget([]string{"ended"}, benchAt+3000)
	r.keep("asked before the end", "ended", good, benchAt+4000, benchAt+toldMs)
	assert.False(t, has(r, "asked before the end", benchAt+4000), "the grant ended between the question and here")

	full := mineMemory()
	for i := range mostRemembered {
		full.keep(strconv.Itoa(i), "grant", good, benchAt, benchAt+toldMs)
	}
	full.keep("one more", "grant", good, benchAt, benchAt+toldMs)
	assert.False(t, has(full, "one more", benchAt), "there is no room")
	assert.Len(t, full.told, mostRemembered)
	full.keep("later", "grant", good, benchAt+toldMs, benchAt+2*toldMs)
	assert.True(t, has(full, "later", benchAt+toldMs), "what ran out made room")
	assert.Len(t, full.told, 1)
}

func TestRememberedForget(t *testing.T) {
	t.Parallel()
	good := Worth{Active: true, CacheSeconds: 10}
	r := mineMemory()
	for _, id := range []string{"one", "two", "three"} {
		r.keep(id+" here", id, good, benchAt, benchAt+toldMs)
		r.keep(id+" there", id, good, benchAt, benchAt+toldMs)
	}
	r.forget([]string{"one", "three"}, benchAt)
	for key, want := range map[string]bool{
		"one here": false, "one there": false, "two here": true, "two there": true, "three here": false, "three there": false,
	} {
		_, there := r.look(key, benchAt)
		assert.Equal(t, want, there, key)
	}
	assert.Len(t, r.over, 2)
	r.forget(nil, benchAt+toldMs)
	assert.Empty(t, r.over, "after that time no question from before the end can still come")

	for i := range 1000 {
		r, id := mineMemory(), strconv.Itoa(i)
		together(t, 2, func(who int) error {
			if who == 0 {
				r.keep("key", id, good, benchAt, benchAt+toldMs)
			} else {
				r.forget([]string{id}, benchAt)
			}
			return nil
		})
		_, there := r.look("key", benchAt)
		require.False(t, there, "whoever was first, an answer about a grant that ended does not stay")
	}
}
