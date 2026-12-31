package grant

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// What ends a grant is seen at once by the server it happened on, and within ten seconds by every other. What only
// narrows one is seen within ten seconds by all of them.
func TestAServiceIsToldTheTruthWithinTenSeconds(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	other, projectID := b.second(), identity.ProjectOf(ctx).ID
	type scene struct {
		in                         context.Context
		alice, acme, helper, grant string
		company                    string
		notes                      identity.ResourceServer
	}
	const reads = "notes:read"
	for i, c := range []struct {
		name   string
		ends   bool // the first server sees it at once
		scope  string
		change func(t *testing.T, s scene)
	}{
		{"the person ends it", true, "", func(t *testing.T, s scene) {
			t.Helper()
			count, err := b.EndMine(s.in, Which{GrantID: s.grant})
			require.NoError(t, err)
			require.Equal(t, 1, count)
		}},
		{"their place in the company ends", true, "", func(t *testing.T, s scene) {
			t.Helper()
			require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
				mineLeaves(ctx, t, b, s.acme, s.alice)
				_, err := b.End(ctx, identity.Which{ProjectID: projectID, TenantID: s.acme, UserID: s.alice}, "left")
				return err
			}))
		}},
		{"the company refuses the program", true, "", func(t *testing.T, s scene) {
			t.Helper()
			_, err := b.SetForCompany(s.in, SaidByCompany{TenantID: s.acme, ClientID: s.helper, Word: identity.ProgramRefused})
			require.NoError(t, err)
		}},
		{"the company lets programs only read", false, reads, func(t *testing.T, s scene) {
			t.Helper()
			b.company(ctx, t, s.company, func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"changes_allowed": false}`) })
		}},
		{"the service loses a scope", false, reads, func(t *testing.T, s scene) {
			t.Helper()
			_, err := b.UpdateService(ctx, projectID, s.notes.ID, ServiceSettings{
				Name: s.notes.Name, Places: identity.PlacesBoth, NonHuman: true,
				Scopes: []identity.ServiceScope{{Scope: reads, Labels: map[string]string{"en": "Read your notes"}, ByDefault: true}},
			}, s.notes.Revision)
			require.NoError(t, err)
		}},
	} {
		number := strconv.Itoa(i)
		t.Run(c.name, func(t *testing.T) {
			s := scene{
				alice: b.person(ctx, t, "alice"+number), helper: b.known(ctx, t, "helper"+number, identity.ProgramByAddress),
				company: "Acme " + number,
			}
			s.acme = b.company(ctx, t, s.company, nil)
			b.place(ctx, t, s.acme, s.alice, identity.RoleOwner, identity.PlaceActive)
			s.in = b.signedIn(ctx, t, s.alice, s.acme)
			var secret string
			s.notes, secret = b.serves(ctx, t, "notes"+number, reads, "notes:write")
			g, tokens := b.acts(s.in, t, s.helper, s.notes.Resource)
			s.grant = g.ID
			tells := func(who *Service) string {
				t.Helper()
				w := mineTold(ctx, t, who, s.notes, secret, tokens.Access)
				assert.Equal(t, w.Scope != "", w.Active)
				return w.Scope
			}

			asked, whole := b.now(), reads+" notes:write"
			require.Equal(t, whole, tells(b.Service))
			require.Equal(t, whole, tells(other))
			b.clock.Add(1000)
			c.change(t, s)
			if c.ends {
				assert.Equal(t, c.scope, tells(b.Service), "at once where it happened")
			}
			b.clock.Store(asked + toldMs)
			assert.Equal(t, c.scope, tells(b.Service))
			assert.Equal(t, c.scope, tells(other), "ten seconds later at every other")
		})
	}

	t.Run("a no is asked again each time", func(t *testing.T) {
		alice, helper := b.person(ctx, t, "bob"), b.known(ctx, t, "editor", identity.ProgramByAddress)
		beta := b.company(ctx, t, "Beta", func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"allowed": "nobody"}`) })
		b.place(ctx, t, beta, alice, identity.RoleMember, identity.PlaceActive)
		boards, secret := b.serves(ctx, t, "boards", "boards:read")
		_, tokens := b.acts(b.signedIn(ctx, t, alice, beta), t, helper, boards.Resource)
		for _, who := range []*Service{b.Service, other} {
			assert.Equal(t, Worth{}, mineTold(ctx, t, who, boards, secret, tokens.Access))
		}
		b.company(ctx, t, "Beta", func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{}`) })
		for _, who := range []*Service{b.Service, other} {
			assert.True(t, mineTold(ctx, t, who, boards, secret, tokens.Access).Active, "in the same moment")
		}
	})

	t.Run("it ends while everybody asks", func(t *testing.T) {
		in, helper := b.signedIn(ctx, t, b.person(ctx, t, "carol"), ""), b.known(ctx, t, "painter", identity.ProgramByAddress)
		sheets, secret := b.serves(ctx, t, "sheets", "sheets:read")
		for range 10 {
			g, tokens := b.acts(in, t, helper, sheets.Resource)
			for _, err := range together(t, 6, func(i int) error {
				if i == 0 {
					_, err := b.EndMine(in, Which{GrantID: g.ID})
					return err
				}
				_, err := b.Introspect(ctx, sheets.ID, secret, tokens.Access, "192.0.2."+strconv.Itoa(i))
				return err
			}) {
				require.NoError(t, err)
			}
			for i := 1; i < 6; i++ {
				w, err := b.Introspect(ctx, sheets.ID, secret, tokens.Access, "192.0.2."+strconv.Itoa(i))
				require.NoError(t, err)
				assert.Equal(t, Worth{}, w, "nothing that was said before the end is said after it")
			}
		}
	})

	t.Run("the memory is full", func(t *testing.T) {
		full, now := b.second(), b.now()
		for i := range mostRemembered {
			full.worth.keep(strconv.Itoa(i), "grant", Worth{Active: true}, now, now+toldMs)
		}
		alice, helper := b.person(ctx, t, "dave"), b.known(ctx, t, "reader", identity.ProgramByAddress)
		in := b.signedIn(ctx, t, alice, "")
		lists, secret := b.serves(ctx, t, "lists", "lists:read")
		_, tokens := b.acts(in, t, helper, lists.Resource)
		kept := func() bool {
			_, there := full.worth.look(askedKey(projectID, lists.ID, tokens.Access, ""), b.now())
			return there
		}
		assert.True(t, mineTold(ctx, t, full, lists, secret, tokens.Access).Active, "it is judged, as before")
		assert.False(t, kept(), "and takes nobody's room")
		b.clock.Add(toldMs)
		assert.True(t, mineTold(ctx, t, full, lists, secret, tokens.Access).Active)
		assert.True(t, kept(), "once the others ran out there is room")
	})
}

func TestAServiceLearnsNothingOfAnother(t *testing.T) {
	t.Parallel()
	counted := &knownStatements{}
	b, ctx := newBench(t, counted.into)
	ctx = mineByHand(ctx, b)
	elsewhere := mineByHand(knownOther(ctx, t, b), b)

	type asker struct {
		name   string
		ctx    context.Context
		userID string
		at     identity.ResourceServer
		secret string
		tokens map[string]string
	}
	askers := []*asker{{name: "notes", ctx: ctx}, {name: "sheets", ctx: ctx}, {name: "notes", ctx: elsewhere}}
	for _, a := range askers {
		a.at, a.secret = b.serves(a.ctx, t, a.name, a.name+":read")
	}
	alice, theirAlice := b.person(ctx, t, "alice"), b.person(elsewhere, t, "alice")
	askers[0].userID, askers[1].userID, askers[2].userID = alice, alice, theirAlice
	for _, a := range askers {
		in := b.signedIn(a.ctx, t, a.userID, "")
		helper := b.known(a.ctx, t, "helper-of-"+a.name, identity.ProgramByAddress)
		_, live := b.acts(in, t, helper, a.at.Resource)
		_, byHand := b.acts(in, t, "", a.at.Resource)
		over := func(g *identity.ProgramGrant) { g.EndedAtMs, g.EndedWhy = b.now(), endedByHuman }
		_, ended := b.acts(in, t, helper, a.at.Resource, over)
		_, endedByHand := b.acts(in, t, "", a.at.Resource, over)
		a.tokens = map[string]string{
			"access": live.Access, "refresh": live.Refresh, "by hand": byHand.Access,
			"ended access": ended.Access, "ended refresh": ended.Refresh, "ended by hand": endedByHand.Access,
		}
	}
	tells := func(a *asker, token string) string {
		t.Helper()
		w, err := b.Introspect(a.ctx, a.at.ID, a.secret, token, "")
		require.NoError(t, err)
		raw, err := json.Marshal(w)
		require.NoError(t, err)
		return string(raw)
	}
	const nothing = `{"active":false}`
	for _, a := range askers {
		assert.NotEqual(t, nothing, tells(a, a.tokens["access"]), "its own")
		assert.NotEqual(t, nothing, tells(a, a.tokens["by hand"]), "its own")
		for _, kind := range []string{"refresh", "ended access", "ended refresh", "ended by hand"} {
			assert.Equal(t, nothing, tells(a, a.tokens[kind]), "%s of its own", kind)
		}
		for _, theirs := range askers {
			if theirs == a {
				continue
			}
			for kind, token := range theirs.tokens {
				assert.Equal(t, nothing, tells(a, token), "%s of another", kind)
			}
		}
		for _, token := range []string{
			"", "nonsense", a.at.ID, a.secret, "a.b.c", identity.ProgramTokenPrefix + benchSecret(), identity.ProgramRefreshPrefix + benchSecret(),
			a.tokens["access"] + "x", strings.ToUpper(a.tokens["by hand"]), "\x00", "\xff",
		} {
			assert.Equal(t, nothing, tells(a, token), "%q", token)
		}
	}

	notes, sheets := askers[0], askers[1]
	refused := func(token string) int64 {
		t.Helper()
		return counted.of(func() {
			_, err := b.Introspect(ctx, notes.at.ID, sheets.secret, token, "")
			benchRefused(t, err, connect.CodeUnauthenticated, refusal.ServiceSecretWrong)
		})
	}
	alone := counted.of(func() {
		_, err := b.asking(ctx, notes.at.ID, sheets.secret)
		require.Error(t, err)
	})
	for kind, token := range notes.tokens {
		assert.Equal(t, alone, refused(token), "%s: nothing is read of a token before the secret is right", kind)
	}

	acme, beta := b.company(ctx, t, "Acme", nil), b.company(ctx, t, "Beta", nil)
	for _, tenantID := range []string{acme, beta} {
		b.place(ctx, t, tenantID, alice, identity.RoleAdmin, identity.PlaceActive)
	}
	b.exec(ctx, t, `UPDATE identifiers SET is_main = false WHERE project_id = $1 AND user_id = $2`, identity.ProjectOf(ctx).ID, alice)
	storetest.Address(ctx, t, b.db, alice, "alice@example.com", b.now())
	helper := b.known(ctx, t, "helper", identity.ProgramByAddress)
	in := b.signedIn(ctx, t, alice, "")
	_, own := b.acts(in, t, helper, notes.at.Resource)
	_, inAcme := b.acts(in, t, helper, notes.at.Resource, func(g *identity.ProgramGrant) { g.TenantID = acme })
	b.acts(in, t, helper, notes.at.Resource, func(g *identity.ProgramGrant) { g.TenantID = beta })
	// A project that names nobody in tokens has the service told no address and no name.
	quiet := b.ways(ctx, func(ways *identity.ProjectWays) { ways.AddressInTokens = false })
	quietly := func(token string) string {
		t.Helper()
		w, err := b.second().Introspect(quiet, notes.at.ID, notes.secret, token, "")
		require.NoError(t, err)
		raw, err := json.Marshal(w)
		require.NoError(t, err)
		return string(raw)
	}
	for _, c := range []struct {
		said  string
		holds bool
		// address is the one the answer names, or empty for none, and never are words that must not be in it.
		address string
		never   []string
	}{
		{tells(notes, own.Access), false, "alice@example.com", []string{"alice@acme.example"}},
		{tells(notes, inAcme.Access), true, "alice@acme.example", []string{"alice@example.com"}},
		{quietly(own.Access), false, "", []string{"@", `alice"`}},
		{quietly(inAcme.Access), true, "", []string{"@", `alice"`}},
	} {
		require.Contains(t, c.said, alice)
		assert.Equal(t, c.holds, strings.Contains(c.said, acme), "the company of the token, and of no other")
		if c.address != "" {
			assert.Contains(t, c.said, c.address)
			assert.Equal(t, 1, strings.Count(c.said, "@"), "the address of the place, and no other")
		}
		for _, more := range append(c.never, beta, "Acme", "Beta", benchNetwork, sheets.at.Resource) {
			assert.NotContains(t, c.said, more)
		}
	}
}

// mineHolding are the tables that have one of texts in any row, as text or as bytes.
func mineHolding(ctx context.Context, t *testing.T, b *bench, texts []string) []string {
	t.Helper()
	rows, err := b.db.Query(ctx, `
		SELECT table_name::text FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'
		ORDER BY table_name`)
	require.NoError(t, err)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.Contains(t, tables, "program_tokens")

	forms := make([]string, 0, 2*len(texts))
	for _, text := range texts {
		forms = append(forms, text, hex.EncodeToString([]byte(text)))
	}
	holding := []string{}
	for _, table := range tables {
		var holds bool
		err := b.db.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM `+pgx.Identifier{table}.Sanitize()+` AS whole_row, unnest($1::text[]) AS forms(one_form)
				WHERE strpos(whole_row::text, forms.one_form) > 0)`, forms).Scan(&holds)
		require.NoError(t, err, table)
		if holds {
			holding = append(holding, table)
		}
	}
	return holding
}

func TestATokenByHandIsLostOnTheWay(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b, ctx := newBench(t, cut.Into)
	ctx = mineByHand(ctx, b)
	notes, secret := b.serves(ctx, t, "notes", "notes:read")
	sheets, _ := b.serves(ctx, t, "sheets", "notes:read")
	alice := b.person(ctx, t, "alice")
	in := mineStrong(ctx, t, b, alice, "")
	rows := func() string {
		t.Helper()
		return b.text(ctx, t, `SELECT count(*)::text FROM program_grants WHERE project_id = $1 AND user_id = $2`,
			identity.ProjectOf(ctx).ID, alice)
	}

	// The browser is closed before the answer comes: the token below is one that nobody read.
	asks := mineAsks(notes.Resource)
	first, lost, err := b.Make(in, asks)
	require.NoError(t, err)
	require.NotEmpty(t, lost)
	for range 2 {
		again, token, err := b.Make(in, asks)
		require.NoError(t, err)
		assert.Equal(t, first.Grant.ID, again.Grant.ID)
		assert.Empty(t, token, "no token is how it says that it was made before")
	}
	assert.Equal(t, "1", rows())
	assert.Len(t, b.wrote.events, 1)
	assert.Len(t, b.wrote.lines, 1)
	assert.Len(t, b.wrote.mails, 1)
	for name, change := range map[string]func(m *HandMade){
		"another name":    func(m *HandMade) { m.Name = "Test machine" },
		"another service": func(m *HandMade) { m.Resource = sheets.Resource },
	} {
		other := asks
		change(&other)
		_, token, err := b.Make(in, other)
		benchRefused(t, err, connect.CodeAlreadyExists, refusal.RequestIDReused)
		assert.Empty(t, token, name)
	}
	assert.Equal(t, "1", rows())

	// They end what nobody can use, and make another.
	_, err = b.EndMine(in, Which{GrantID: first.Grant.ID})
	require.NoError(t, err)
	assert.Equal(t, Worth{}, mineTold(ctx, t, b.Service, notes, secret, lost))
	_, token, err := b.Make(in, mineAsks(notes.Resource))
	require.NoError(t, err)
	assert.True(t, mineTold(ctx, t, b.Service, notes, secret, token).Active)

	t.Run("the database keeps it and its answer is lost", func(t *testing.T) {
		asks := mineAsks(notes.Resource)
		cut.When(func(sql string) storetest.Fate {
			if sql == "commit" {
				return storetest.Unanswered
			}
			return storetest.Answered
		})
		made, token, err := b.Make(in, asks)
		cut.When(nil)
		require.NoError(t, err, "it is there, and is found")
		assert.Empty(t, token, "nobody knows whose it is, so it is not shown")
		again, token, err := b.Make(in, asks)
		require.NoError(t, err)
		assert.Equal(t, made.Grant.ID, again.Grant.ID)
		assert.Empty(t, token)
		assert.Equal(t, "3", rows())
	})

	t.Run("twenty of the same at once", func(t *testing.T) {
		events, mails := len(b.wrote.events), len(b.wrote.mails)
		asks := mineAsks(notes.Resource)
		const most = 20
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
			assert.Equal(t, ids[0], ids[i])
			if tokens[i] != "" {
				shownOnce++
			}
		}
		assert.Equal(t, 1, shownOnce)
		assert.Equal(t, "4", rows())
		assert.Len(t, b.wrote.events, events+1)
		assert.Len(t, b.wrote.mails, mails+1)
	})

	var pieces []string
	for _, token := range []string{lost, token} {
		bare := strings.TrimPrefix(token, identity.ProgramTokenPrefix)
		for at := 0; at+8 <= len(bare); at++ {
			pieces = append(pieces, bare[at:at+8])
		}
	}
	assert.Empty(t, mineHolding(ctx, t, b, pieces), "no row has eight letters of a token")
	assert.NotEmpty(t, mineHolding(ctx, t, b, []string{first.Grant.ID}), "it would be found")
	var told strings.Builder
	for _, entry := range b.logs.All() {
		fmt.Fprintln(&told, entry.Message, entry.ContextMap())
	}
	require.NoError(t, json.NewEncoder(&told).Encode([]any{b.wrote.events, b.wrote.lines, b.wrote.mails}))
	assert.Contains(t, told.String(), first.Grant.ID)
	for _, piece := range pieces {
		assert.NotContains(t, told.String(), piece)
	}
}
