package grant

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// mineByHand returns ctx with a project in which people may make tokens by hand.
func mineByHand(ctx context.Context, b *bench) context.Context {
	return b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.TokensByHand = true })
}

// mineStrong signs somebody in who has an authenticator, and who proved that and their password a minute ago. It is what
// a token made by hand asks for.
func mineStrong(ctx context.Context, t *testing.T, b *bench, userID, tenantID string) context.Context {
	t.Helper()
	mineAuthenticator(ctx, t, b, userID)
	return b.signedIn(ctx, t, userID, tenantID,
		identity.SessionProof{Way: identity.WayPassword}, identity.SessionProof{Way: identity.WayAuthenticator})
}

// mineAuthenticator gives an account an authenticator that works, unless it has one.
func mineAuthenticator(ctx context.Context, t *testing.T, b *bench, userID string) {
	t.Helper()
	has, err := store.NewTotpSecrets(b.db).Of(ctx, userID, true)
	require.NoError(t, err)
	if has == nil {
		b.exec(ctx, t, `
			INSERT INTO totp_secrets (id, project_id, user_id, secret_encrypted, verified, created_at_ms)
			VALUES ($1, $2, $3, 'sealed', true, $4)`, identity.NewID(), identity.ProjectOf(ctx).ID, userID, b.now())
	}
}

// mineAsks asks for a token that reads notes, as change leaves it.
func mineAsks(resource string, change ...func(m *HandMade)) HandMade {
	m := HandMade{Name: "Build machine", Resource: resource, Scopes: []string{"notes:read"}, ClientRequestID: identity.NewID()}
	for _, apply := range change {
		apply(&m)
	}
	return m
}

func TestMake(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	ctx = mineByHand(ctx, b)
	notes, secret := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	alice := b.person(ctx, t, "alice")
	acme := b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleAdmin, identity.PlaceActive)
	home, worker := b.nonHuman(ctx, t, alice, ""), b.nonHuman(ctx, t, alice, acme)

	for _, c := range []struct{ name, tenantID, actorID string }{
		{"in the own space", "", ""},
		{"in a company", acme, ""},
		{"as an identity", "", home},
		{"as an identity in a company", acme, worker},
	} {
		t.Run(c.name, func(t *testing.T) {
			events, lines, mails := len(b.wrote.events), len(b.wrote.lines), len(b.wrote.mails)
			asks := mineAsks(notes.Resource, func(m *HandMade) { m.TenantID, m.ActsAsUserID = c.tenantID, c.actorID })
			made, token, err := b.Make(mineStrong(ctx, t, b, alice, ""), asks)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(token, identity.ProgramTokenPrefix), "whoever finds it knows what it is")

			row, err := b.d.Grants.Get(ctx, made.Grant.ID)
			require.NoError(t, err)
			require.NotNil(t, row)
			proofs, err := readProofs(row.Proofs)
			require.NoError(t, err)
			assert.Len(t, proofs, 2)
			row.Proofs = nil
			assert.Equal(t, identity.ProgramGrant{
				ID: made.Grant.ID, ProjectID: identity.ProjectOf(ctx).ID, UserID: alice, TenantID: c.tenantID,
				ActsAsUserID: c.actorID, Name: "Build machine", Resource: notes.Resource, Scopes: []string{"notes:read"},
				MadeAtMs: b.now(), MadeFrom: benchNetwork, ClientRequestID: asks.ClientRequestID, EndsAtMs: b.now() + byHandUsualMs,
			}, *row)

			kept, err := b.d.Tokens.Get(ctx, digest(token))
			require.NoError(t, err)
			assert.Equal(t, &identity.ProgramToken{
				SHA256: digest(token), ProjectID: row.ProjectID, GrantID: row.ID, Kind: identity.ProgramByHand,
				MadeAtMs: row.MadeAtMs, ExpiresAtMs: row.EndsAtMs,
			}, kept, "only the digest of it is kept")

			assert.Equal(t, row.ID, made.Grant.ID)
			assert.Equal(t, ShownProgram{Name: "Build machine", KnownBy: byHuman}, made.Program)
			assert.Equal(t, notes.Resource, made.Service.Resource)
			assert.Equal(t, []ShownScope{{Scope: "notes:read", Label: "Label of notes:read"}}, made.Service.Scopes)
			subject := alice
			if c.actorID == "" {
				assert.Nil(t, made.ActsAs)
			} else {
				subject = c.actorID
				assert.Equal(t, &Actor{UserID: c.actorID, Name: "Builder " + c.actorID[:6]}, made.ActsAs)
			}

			worth, err := b.Introspect(ctx, notes.ID, secret, token, "")
			require.NoError(t, err)
			assert.True(t, worth.Active, "it opens the service")
			assert.True(t, worth.MadeByHand)
			assert.Equal(t, subject, worth.Subject)
			assert.Equal(t, c.tenantID, worth.Tenant)
			assert.Equal(t, "notes:read", worth.Scope)

			require.Len(t, b.wrote.events, events+1)
			assert.Equal(t, eventConnected, b.wrote.events[events].Type)
			assert.Equal(t, row.ID, b.wrote.events[events].GrantID)
			require.Len(t, b.wrote.lines, lines+1)
			assert.Equal(t, auditMade, b.wrote.lines[lines].EventType)
			require.Len(t, b.wrote.mails, mails+1)
			assert.Equal(t, mailConnected, b.wrote.mails[mails].Kind)
			assert.Equal(t, alice, b.wrote.mails[mails].About.UserID)
		})
	}
}

func TestMakeRefuses(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	ctx = mineByHand(ctx, b)
	notes, _ := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
	says := func(name, rule string) string {
		t.Helper()
		id := b.company(ctx, t, name, func(is *identity.TenantRule) { is.Programs = json.RawMessage(rule) })
		b.place(ctx, t, id, alice, identity.RoleMember, identity.PlaceActive)
		return id
	}
	acme := says("Acme", `{}`)
	closed, none, writes := says("Closed", `{"tokens_by_hand_allowed": false}`), says("None", `{"allowed": "nobody"}`),
		says("Reading", `{"changes_allowed": false}`)
	stranger := b.company(ctx, t, "Beta", nil)
	bobs := b.nonHuman(ctx, t, bob, "")

	in := mineStrong(ctx, t, b, alice, "")
	for _, c := range []struct {
		name   string
		ways   func(ways *identity.ProjectWays)
		change func(m *HandMade)
		code   connect.Code
		reason refusal.Reason
	}{
		{"programs are off", func(ways *identity.ProjectWays) { ways.Programs.On = false }, nil, connect.CodeFailedPrecondition, refusal.ProgramsOff},
		{"tokens by hand are off", func(ways *identity.ProjectWays) { ways.Programs.TokensByHand = false }, nil, connect.CodeFailedPrecondition, refusal.ProgramTokenOff},
		{"a request id too long", nil, func(m *HandMade) { m.ClientRequestID = strings.Repeat("a", mostRequestID+1) }, connect.CodeInvalidArgument, refusal.RequestIDInvalid},
		{"no name", nil, func(m *HandMade) { m.Name = "" }, connect.CodeInvalidArgument, refusal.ProgramTokenNameInvalid},
		{"a name on two lines", nil, func(m *HandMade) { m.Name = "Build\nmachine" }, connect.CodeInvalidArgument, refusal.ProgramTokenNameInvalid},
		{"a name with a space around", nil, func(m *HandMade) { m.Name = " Build machine" }, connect.CodeInvalidArgument, refusal.ProgramTokenNameInvalid},
		{"a name too long", nil, func(m *HandMade) { m.Name = strings.Repeat("a", mostNameRunes+1) }, connect.CodeInvalidArgument, refusal.ProgramTokenNameInvalid},
		{"no service", nil, func(m *HandMade) { m.Resource = "" }, connect.CodeInvalidArgument, refusal.ProgramServiceInvalid},
		{"no such service", nil, func(m *HandMade) { m.Resource = "https://other.example.com" }, connect.CodeInvalidArgument, refusal.ProgramServiceInvalid},
		{"a service that is no text", nil, func(m *HandMade) { m.Resource = "a\x00b" }, connect.CodeInvalidArgument, refusal.ProgramServiceInvalid},
		{"no scope", nil, func(m *HandMade) { m.Scopes = nil }, connect.CodeInvalidArgument, refusal.ProgramScopesInvalid},
		{"a scope the service has not", nil, func(m *HandMade) { m.Scopes = []string{"notes:read", "notes:all"} }, connect.CodeInvalidArgument, refusal.ProgramScopesInvalid},
		{"a scope twice", nil, func(m *HandMade) { m.Scopes = []string{"notes:read", "notes:read"} }, connect.CodeInvalidArgument, refusal.ProgramScopesInvalid},
		{"a scope the company leaves out", nil, func(m *HandMade) { m.TenantID, m.Scopes = writes, []string{"notes:write"} }, connect.CodeInvalidArgument, refusal.ProgramScopesInvalid},
		{"an end that has passed", nil, func(m *HandMade) { m.EndsAtMs = b.now() }, connect.CodeInvalidArgument, refusal.ProgramEndInvalid},
		{"a company they are not in", nil, func(m *HandMade) { m.TenantID = stranger }, connect.CodePermissionDenied, refusal.ProgramNotLet},
		{"no such company", nil, func(m *HandMade) { m.TenantID = identity.NewID() }, connect.CodePermissionDenied, refusal.ProgramNotLet},
		{"a company that is no text", nil, func(m *HandMade) { m.TenantID = "a\x00b" }, connect.CodePermissionDenied, refusal.ProgramNotLet},
		{"a company that takes no program", nil, func(m *HandMade) { m.TenantID = none }, connect.CodePermissionDenied, refusal.ProgramNotLet},
		{"a company that takes no token by hand", nil, func(m *HandMade) { m.TenantID = closed }, connect.CodePermissionDenied, refusal.ProgramNotLet},
		{"somebody else's identity", nil, func(m *HandMade) { m.ActsAsUserID = bobs }, connect.CodePermissionDenied, refusal.ProgramNotLet},
		{"no such identity", nil, func(m *HandMade) { m.ActsAsUserID = identity.NewID() }, connect.CodePermissionDenied, refusal.ProgramNotLet},
		{"an identity that is no text", nil, func(m *HandMade) { m.ActsAsUserID = "\xff" }, connect.CodePermissionDenied, refusal.ProgramNotLet},
		{"another person", nil, func(m *HandMade) { m.ActsAsUserID = bob }, connect.CodePermissionDenied, refusal.ProgramNotLet},
	} {
		t.Run(c.name, func(t *testing.T) {
			asks, asking := mineAsks(notes.Resource), in
			if c.change != nil {
				c.change(&asks)
			}
			if c.ways != nil {
				asking = b.ways(in, c.ways)
			}
			_, token, err := b.Make(asking, asks)
			benchRefused(t, err, c.code, c.reason)
			assert.Empty(t, token)
		})
	}

	for _, tenantID := range []string{"", acme} {
		for name, proofs := range map[string][]identity.SessionProof{
			"the password alone":   {{Way: identity.WayPassword}},
			"both, but not lately": {{Way: identity.WayPassword, ProvedAtMs: b.now() - 16*benchMinute}, {Way: identity.WayAuthenticator, ProvedAtMs: b.now() - 16*benchMinute}},
		} {
			_, token, err := b.Make(b.signedIn(ctx, t, alice, "", proofs...), mineAsks(notes.Resource, func(m *HandMade) { m.TenantID = tenantID }))
			refused := benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramNeedsProof)
			assert.NotEmpty(t, refused.Missing, "%s in %q: what to prove is said", name, tenantID)
			assert.False(t, door.IsNever(refused.Missing), "%s in %q: they can prove it", name, tenantID)
			assert.Empty(t, token)
		}
	}
	assert.Empty(t, b.alive(ctx, t, alice), "nothing is there after a refusal")
	assert.Empty(t, b.wrote.events)
	assert.Empty(t, b.wrote.lines)
	assert.Empty(t, b.wrote.mails)
}

func TestMakeWithAPasskey(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	ctx = mineByHand(ctx, b)
	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	alice := b.person(ctx, t, "alice")
	added, err := store.NewPasskeys(b.db).Insert(ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, CredentialID: "key", UserID: alice, PublicKey: "a key",
		CreatedAtMs: b.now(),
	})
	require.NoError(t, err)
	require.True(t, added)

	shown := identity.SessionProof{Way: identity.WayPasskey, CredentialID: "key"}
	_, _, err = b.Make(b.signedIn(ctx, t, alice, "", shown), mineAsks(notes.Resource))
	benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramNeedsProof)

	shown.TwoSteps = true
	_, token, err := b.Make(b.signedIn(ctx, t, alice, "", shown), mineAsks(notes.Resource))
	require.NoError(t, err, "one that was unlocked is enough")
	assert.NotEmpty(t, token)
}

func TestMakeEnds(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	ctx = mineByHand(ctx, b)
	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	alice := b.person(ctx, t, "alice")
	acme := b.company(ctx, t, "Acme", func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"longest_seconds": 3600}`) })
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	in, now := mineStrong(ctx, t, b, alice, ""), b.now()
	for _, c := range []struct {
		name         string
		tenantID     string
		days         int
		chosen, want int64
	}{
		{"none chosen", "", 365, 0, now + byHandUsualMs},
		{"none chosen, and the project lets it last less", "", 30, 0, now + 30*dayMs},
		{"tomorrow", "", 365, now + dayMs, now + dayMs},
		{"later than the usual", "", 365, now + 200*dayMs, now + 200*dayMs},
		{"too late", "", 365, now + 400*dayMs, now + 365*dayMs},
		{"too late for the company", acme, 365, now + dayMs, now + 60*benchMinute},
		{"none chosen in the company", acme, 365, 0, now + 60*benchMinute},
	} {
		made, token, err := b.Make(
			b.ways(in, func(ways *identity.ProjectWays) { ways.Programs.ByHandDays = c.days }),
			mineAsks(notes.Resource, func(m *HandMade) { m.TenantID, m.EndsAtMs = c.tenantID, c.chosen }))
		require.NoError(t, err, c.name)
		assert.Equal(t, c.want, made.Grant.EndsAtMs, c.name)
		kept, err := b.d.Tokens.Get(ctx, digest(token))
		require.NoError(t, err, c.name)
		require.NotNil(t, kept, c.name)
		assert.Equal(t, c.want, kept.ExpiresAtMs, c.name)
	}
}

func TestMakeAgain(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	ctx = mineByHand(ctx, b)
	notes, _ := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	sheets, _ := b.serves(ctx, t, "sheets", "notes:read")
	alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
	acme := b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	builder := b.nonHuman(ctx, t, alice, "")
	in, theirs := mineStrong(ctx, t, b, alice, ""), mineStrong(ctx, t, b, bob, "")
	asks := mineAsks(notes.Resource, func(m *HandMade) { m.Scopes = []string{"notes:write", "notes:read"} })
	made, token, err := b.Make(in, asks)
	require.NoError(t, err)
	require.NotEmpty(t, token)

	later := asks
	later.Scopes, later.EndsAtMs = []string{"notes:read", "notes:write"}, b.now()+dayMs
	for _, same := range []HandMade{asks, later} {
		again, token, err := b.Make(in, same)
		require.NoError(t, err)
		assert.Equal(t, made.Grant.ID, again.Grant.ID)
		assert.Equal(t, made.Grant.EndsAtMs, again.Grant.EndsAtMs)
		assert.Equal(t, made.Service, again.Service)
		assert.Empty(t, token, "it was shown once")
	}
	stale := b.signedIn(ctx, t, alice, "", identity.SessionProof{Way: identity.WayPassword})
	again, token, err := b.Make(stale, asks)
	require.NoError(t, err, "what is there is said without a fresh proof, as nothing is made")
	assert.Equal(t, made.Grant.ID, again.Grant.ID)
	assert.Empty(t, token)
	assert.Len(t, b.wrote.events, 1, "it was made once, and told once")
	assert.Len(t, b.wrote.lines, 1)
	assert.Len(t, b.wrote.mails, 1)

	for name, change := range map[string]func(m *HandMade){
		"another name":     func(m *HandMade) { m.Name = "Test machine" },
		"another service":  func(m *HandMade) { m.Resource, m.Scopes = sheets.Resource, []string{"notes:read"} },
		"fewer scopes":     func(m *HandMade) { m.Scopes = []string{"notes:read"} },
		"another place":    func(m *HandMade) { m.TenantID = acme },
		"another identity": func(m *HandMade) { m.ActsAsUserID = builder },
	} {
		other := asks
		change(&other)
		shown, token, err := b.Make(in, other)
		benchRefused(t, err, connect.CodeAlreadyExists, refusal.RequestIDReused)
		assert.Empty(t, token, name)
		assert.Zero(t, shown, name)
	}

	bobs, token, err := b.Make(theirs, asks)
	require.NoError(t, err)
	assert.NotEqual(t, made.Grant.ID, bobs.Grant.ID, "the same id of somebody else is another request")
	assert.NotEmpty(t, token)

	_, err = b.EndMine(in, Which{GrantID: made.Grant.ID})
	require.NoError(t, err)
	again, token, err = b.Make(in, asks)
	require.NoError(t, err)
	assert.Equal(t, made.Grant.ID, again.Grant.ID)
	assert.Equal(t, endedByHuman, again.Grant.EndedWhy, "one that ended is not made again")
	assert.Empty(t, token)

	nameless := mineAsks(notes.Resource, func(m *HandMade) { m.ClientRequestID = "" })
	first, _, err := b.Make(in, nameless)
	require.NoError(t, err)
	second, token, err := b.Make(in, nameless)
	require.NoError(t, err)
	assert.NotEqual(t, first.Grant.ID, second.Grant.ID, "with no id each is a request of its own")
	assert.NotEmpty(t, token)
}

func TestMakeMostGrants(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	ctx = b.ways(mineByHand(ctx, b), func(ways *identity.ProjectWays) { ways.Programs.MostGrants = 2 })
	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	alice := b.person(ctx, t, "alice")
	in := mineStrong(ctx, t, b, alice, "")
	b.acts(in, t, b.known(ctx, t, "helper", identity.ProgramByAddress), notes.Resource)
	made, _, err := b.Make(in, mineAsks(notes.Resource))
	require.NoError(t, err)

	_, token, err := b.Make(in, mineAsks(notes.Resource))
	benchRefused(t, err, connect.CodeResourceExhausted, refusal.ProgramGrantsTooMany)
	assert.Empty(t, token)
	_, err = b.EndMine(in, Which{GrantID: made.Grant.ID})
	require.NoError(t, err)
	_, _, err = b.Make(in, mineAsks(notes.Resource))
	require.NoError(t, err, "one that ended makes room")
}

func TestMakeFails(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	ctx = mineByHand(ctx, b)
	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	alice := b.person(ctx, t, "alice")
	in, asks := mineStrong(ctx, t, b, alice, ""), mineAsks(notes.Resource)

	b.wrote.fault = errors.New("the disk is full")
	fault := b.wrote.fault
	made, token, err := b.Make(in, asks)
	require.ErrorIs(t, err, fault)
	assert.Zero(t, made)
	assert.Empty(t, token, "a token that was not kept is not shown")
	assert.Empty(t, b.alive(ctx, t, alice))

	_, token, err = b.Make(in, asks)
	require.NoError(t, err, "the same request makes it once the fault is gone")
	assert.NotEmpty(t, token)

	stopped, stop := context.WithCancel(in)
	stop()
	_, _, err = b.Make(stopped, asks)
	require.ErrorIs(t, err, context.Canceled)
}

func TestMakeRaces(t *testing.T) {
	t.Parallel()

	t.Run("the same request at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newBench(t)
		ctx = mineByHand(ctx, b)
		notes, _ := b.serves(ctx, t, "notes", "notes:read")
		in, asks := mineStrong(ctx, t, b, b.person(ctx, t, "alice"), ""), mineAsks(notes.Resource)
		const most = 4
		var ids, tokens [most]string
		for _, err := range together(t, most, func(i int) error {
			made, token, err := b.Make(in, asks)
			ids[i], tokens[i] = made.Grant.ID, token
			return err
		}) {
			require.NoError(t, err)
		}
		shownOnce := 0
		for i := range ids {
			assert.Equal(t, ids[0], ids[i], "each is told of the same grant")
			if tokens[i] != "" {
				shownOnce++
			}
		}
		assert.Equal(t, 1, shownOnce, "one of them has the token")
		assert.Len(t, b.wrote.events, 1)
		assert.Len(t, b.wrote.mails, 1)
	})

	t.Run("the last place", func(t *testing.T) {
		t.Parallel()
		b, ctx := newBench(t)
		ctx = b.ways(mineByHand(ctx, b), func(ways *identity.ProjectWays) { ways.Programs.MostGrants = 2 })
		notes, _ := b.serves(ctx, t, "notes", "notes:read")
		alice := b.person(ctx, t, "alice")
		in := mineStrong(ctx, t, b, alice, "")
		b.acts(in, t, "", notes.Resource)
		made := 0
		for _, err := range together(t, 4, func(int) error {
			_, _, err := b.Make(in, mineAsks(notes.Resource))
			return err
		}) {
			if err == nil {
				made++
				continue
			}
			benchRefused(t, err, connect.CodeResourceExhausted, refusal.ProgramGrantsTooMany)
		}
		assert.Equal(t, 1, made)
		live, err := b.d.Grants.CountOf(ctx, alice)
		require.NoError(t, err)
		assert.Equal(t, 2, live)
	})

	// Somebody who has nothing yet has no grant that a second call could wait at.
	t.Run("the first and only place", func(t *testing.T) {
		t.Parallel()
		b, ctx := newBench(t)
		ctx = b.ways(mineByHand(ctx, b), func(ways *identity.ProjectWays) { ways.Programs.MostGrants = 1 })
		notes, _ := b.serves(ctx, t, "notes", "notes:read")
		for i := range 8 {
			who := b.person(ctx, t, "nobody-"+strconv.Itoa(i))
			in := mineStrong(ctx, t, b, who, "")
			made := 0
			for _, err := range together(t, 6, func(int) error {
				_, _, err := b.Make(in, mineAsks(notes.Resource))
				return err
			}) {
				if err == nil {
					made++
					continue
				}
				benchRefused(t, err, connect.CodeResourceExhausted, refusal.ProgramGrantsTooMany)
			}
			assert.Equal(t, 1, made)
			live, err := b.d.Grants.CountOf(ctx, who)
			require.NoError(t, err)
			assert.Equal(t, 1, live)
		}
	})

	t.Run("a rule that closes them", func(t *testing.T) {
		t.Parallel()
		b, ctx := newBench(t)
		ctx = mineByHand(ctx, b)
		notes, secret := b.serves(ctx, t, "notes", "notes:read")
		alice, rules := b.person(ctx, t, "alice"), store.NewTenantRules(b.db)
		in := mineStrong(ctx, t, b, alice, "")
		for round := range 5 {
			tenantID := b.company(ctx, t, "Acme "+strconv.Itoa(round), nil)
			b.place(ctx, t, tenantID, alice, identity.RoleMember, identity.PlaceActive)
			is, err := rules.Of(ctx, tenantID)
			require.NoError(t, err)
			require.NotNil(t, is)
			closed := *is
			closed.Programs, closed.Version = json.RawMessage(`{"tokens_by_hand_allowed": false}`), is.Version+1
			var token string
			errs := together(t, 2, func(i int) error {
				if i == 0 {
					var err error
					_, token, err = b.Make(in, mineAsks(notes.Resource, func(m *HandMade) { m.TenantID = tenantID }))
					return err
				}
				return b.db.InTx(ctx, func(ctx context.Context) error {
					if _, err := b.d.Rules.Hold(ctx, tenantID); err != nil {
						return err
					}
					written, err := rules.Save(ctx, closed, is.Version)
					if err == nil && !written {
						err = errors.New("somebody else changed the rule")
					}
					return err
				})
			})
			require.NoError(t, errs[1])
			if errs[0] != nil {
				benchRefused(t, errs[0], connect.CodePermissionDenied, refusal.ProgramNotLet)
				continue
			}
			worth, err := b.Introspect(ctx, notes.ID, secret, token, "")
			require.NoError(t, err)
			assert.Equal(t, Worth{}, worth, "one that was made before the rule is worth nothing after it")
		}
	})
}

func TestMakeAgainstEverythingThatEndsOne(t *testing.T) {
	t.Parallel()
	endings := standingEndings()
	for _, name := range []string{
		"she signs out everywhere", "the place ends", "the company is suspended", "the service is removed", "the account is closed",
		"the identity is stopped",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			byHandAgainst(t, endings[name], 12)
		})
	}
}

// byHandAgainst has Alice make a token by hand while something is taken away that the token stands on, each round in a
// world of its own. In the first round the token comes first, in the second it comes last, and from then on both come at
// the same moment. Whichever way it goes, nothing acts for her afterwards.
func byHandAgainst(t *testing.T, ends standingEnding, rounds int) {
	t.Helper()
	b, ctx := newBench(t)
	ctx = mineByHand(ctx, b)
	for round := range rounds {
		w := standingAdds(ctx, t, b, strconv.Itoa(round))
		in, builder := mineStrong(ctx, t, b, w.alice, w.acme), b.nonHuman(ctx, t, w.alice, w.acme)
		both := []func() error{
			func() error {
				_, _, err := b.Make(in, mineAsks(w.resource, func(m *HandMade) {
					m.TenantID, m.ActsAsUserID, m.Scopes = w.acme, builder, []string{"tasks:read"}
				}))
				return err
			},
			func() error { return ends(ctx, b, w, builder) },
		}
		errs := make([]error, 2)
		switch round {
		case 0:
			errs[0], errs[1] = both[0](), both[1]()
			require.NoError(t, errs[0], "nothing was taken away yet")
		case 1:
			errs[1], errs[0] = both[1](), both[0]()
			require.Error(t, errs[0], "it was all gone")
		default:
			errs = together(t, 2, func(i int) error { return both[i]() })
		}
		require.NoError(t, errs[1], "round %d", round)
		if errs[0] != nil {
			var refused *identity.Refusal
			require.ErrorAs(t, errs[0], &refused, "round %d", round)
		}
		require.Zero(t, answerActing(ctx, t, b, w.alice), "round %d", round)
	}
}

func TestIsRequestID(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]bool{
		"": true, "a request": true, "é": true, strings.Repeat("a", 128): true,
		strings.Repeat("a", 129): false, strings.Repeat("é", 65): false, "a\nb": false, "a\x00b": false, "\xff": false,
	} {
		assert.Equal(t, want, isRequestID(id), "%q", id)
	}
}

func TestIsSameAsked(t *testing.T) {
	t.Parallel()
	g := identity.ProgramGrant{
		Name: "Build machine", Resource: "https://notes.example.com", TenantID: "acme", ActsAsUserID: "builder",
		Scopes: []string{"notes:read", "notes:write"}, EndsAtMs: benchAt,
	}
	for _, c := range []struct {
		name   string
		change func(m *HandMade)
		want   bool
	}{
		{"the same", func(*HandMade) {}, true},
		{"the scopes in another order", func(m *HandMade) { m.Scopes = []string{"notes:write", "notes:read"} }, true},
		{"another end", func(m *HandMade) { m.EndsAtMs = benchAt + dayMs }, true},
		{"another name", func(m *HandMade) { m.Name = "Test machine" }, false},
		{"another service", func(m *HandMade) { m.Resource = "https://sheets.example.com" }, false},
		{"another place", func(m *HandMade) { m.TenantID = "" }, false},
		{"another identity", func(m *HandMade) { m.ActsAsUserID = "" }, false},
		{"fewer scopes", func(m *HandMade) { m.Scopes = []string{"notes:read"} }, false},
		{"a scope twice", func(m *HandMade) { m.Scopes = []string{"notes:read", "notes:read"} }, false},
	} {
		m := HandMade{
			Name: g.Name, Resource: g.Resource, TenantID: g.TenantID, ActsAsUserID: g.ActsAsUserID,
			Scopes: []string{"notes:read", "notes:write"}, EndsAtMs: g.EndsAtMs,
		}
		c.change(&m)
		sent := slices.Clone(m.Scopes)
		assert.Equal(t, c.want, isSameAsked(g, m), c.name)
		assert.Equal(t, sent, m.Scopes, "%s: what was sent stays as it was", c.name)
	}
}

func TestStrongly(t *testing.T) {
	t.Parallel()
	has := func(kind, id string) questionWith {
		return func(q *query) {
			q.Visitor.Credentials = append(q.Visitor.Credentials, identity.Credential{Kind: kind, ID: id})
		}
	}
	proves := func(way, id string, unlocked bool, agoMs int64) questionWith {
		return func(q *query) {
			q.Visitor.Proofs = append(q.Visitor.Proofs, identity.SessionProof{
				SID: "session", Way: way, CredentialID: id, TwoSteps: unlocked, ProvedAtMs: questionNow - agoMs,
			})
		}
	}
	authenticator, passkey := has(door.HeldAuthenticator, ""), has(door.HeldPasskey, "key")
	typed := proves(identity.WayAuthenticator, "", false, questionMinute)
	for _, c := range []struct {
		name    string
		changes []questionWith
		want    State
		why     string
	}{
		{"a no stays one", []questionWith{questionProject(func(s *identity.ProgramSettings) { s.On = false })}, Refused, whyOff},
		{"an admin is asked first", []questionWith{questionRule("allowed", identity.ProgramsListed)}, AskAdmin, whyNotListed},
		{"a password alone at home", []questionWith{questionAtHome, authenticator}, MoreProof, whyProof},
		{"a password and nothing to add to it at home", []questionWith{questionAtHome}, MoreProof, whyProof},
		{"two steps at home", []questionWith{questionAtHome, authenticator, typed}, Open, ""},
		{"an old second step at home", []questionWith{questionAtHome, authenticator, proves(identity.WayAuthenticator, "", false, 16*questionMinute)}, MoreProof, whyProof},
		{"an unlocked passkey at home", []questionWith{questionAtHome, passkey, proves(identity.WayPasskey, "key", true, questionMinute)}, Open, ""},
		{"a passkey that was only touched", []questionWith{questionAtHome, passkey, func(q *query) { q.Visitor.Proofs = nil }, proves(identity.WayPasskey, "key", false, questionMinute)}, MoreProof, whyProof},
		{"a password alone in a company", []questionWith{authenticator}, MoreProof, whyProof},
		{"two steps in a company", []questionWith{authenticator, typed}, Open, ""},
		{"an unlocked passkey in a company", []questionWith{passkey, proves(identity.WayPasskey, "key", true, questionMinute)}, Open, ""},
		{"a password, and a passkey the company does not take", []questionWith{
			passkey, proves(identity.WayPasskey, "key", true, questionMinute), questionDoor("ways", []string{identity.WayPassword, identity.WayAuthenticator}),
		}, Open, ""},
		{"a passkey a company that asks two steps does not take", []questionWith{
			passkey, proves(identity.WayPasskey, "key", true, questionMinute), questionDoor("ways", []string{identity.WayPassword, identity.WayAuthenticator}),
			questionDoor("two_steps", true),
		}, MoreProof, whyProof},
		{"a company that asks two steps anyway", []questionWith{authenticator, questionDoor("two_steps", true)}, MoreProof, whyProof},
		{
			"two steps from a network that is named", []questionWith{
				authenticator, typed, questionDoor("networks", []string{"198.51.100.0/24"}), questionRule("any_network", true),
			}, Open, "",
		},
	} {
		q := questionOf(c.changes...)
		was := judged{query: q, verdict: may(door.New(), q)}
		got, err := strongly(door.New(), was)
		require.NoError(t, err, c.name)
		assert.Equal(t, c.want, got.State, c.name)
		assert.Equal(t, c.why, got.Why, c.name)
		assert.Equal(t, c.want == MoreProof, len(got.Missing) > 0, c.name)
		assert.Equal(t, was.verdict.Scopes, got.verdict.Scopes, c.name)
	}

	broken := questionOf(func(q *query) { q.Visitor.Rule.Programs = json.RawMessage(`{`) })
	_, err := strongly(door.New(), judged{query: broken, verdict: verdict{State: Open}})
	require.Error(t, err, "a rule that cannot be read lets no token be made")
}
