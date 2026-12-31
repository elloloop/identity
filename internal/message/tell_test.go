package message

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/email"
)

const (
	tellingDay   = int64(24 * 60 * 60 * 1000)
	tellingStart = 365 * tellingDay // the time the tests begin at
	tellingHost  = "hello@host.example"
	tellingKey   = "a server's secret"

	tellingAliceHome = "alice@mail.example"
	tellingAliceAcme = "alice@acme.example"
	tellingBobHome   = "bob@mail.example"
	tellingBobAcme   = "bob@acme.example"
)

var errTelling = errors.New("the fake is broken")

// tellingWorld is one server on the real tables, with a relay and words that the test runs.
type tellingWorld struct {
	*Service
	t       *testing.T
	clock   *atomic.Int64
	relay   *tellingRelay
	phones  *tellingPhones
	words   *tellingWords
	events  *tellingEvents
	lines   *observer.ObservedLogs
	counted func(name string) map[string]int64
}

// newTellingWorld returns a server and the context of a project in its database: one that has the host's look, a name
// and a page, and whose mail the host's relay carries.
func newTellingWorld(t *testing.T, change ...func(*pgxpool.Config)) (*tellingWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	clock := &atomic.Int64{}
	clock.Store(tellingStart)
	return tellingServer(t, db, &tellingRelay{route: FromHost}, clock), tellingLook(ctx, nil)
}

// tellingLook gives the project of ctx the settings most tests need, changed by change.
func tellingLook(ctx context.Context, change func(*identity.Project)) context.Context {
	project := identity.Project{
		ID:   identity.ProjectOf(ctx).ID,
		Ways: identity.ProjectWays{OwnAddresses: "any"},
		Look: identity.ProjectLook{Source: hostLook, Name: "Acme", LinkBase: "https://acme.example"},
	}
	if change != nil {
		change(&project)
	}
	return identity.WithProject(ctx, project)
}

// tellingServer starts nothing: a server sends only when the test calls Send or Run.
func tellingServer(t *testing.T, db *store.DB, relay *tellingRelay, clock *atomic.Int64) *tellingWorld {
	t.Helper()
	log, lines := tellingLog()
	meters, counted := tellingMeters(t)
	w := &tellingWorld{
		t: t, clock: clock, relay: relay, phones: &tellingPhones{}, words: &tellingWords{}, events: &tellingEvents{},
		lines: lines, counted: counted,
	}
	w.Service = New(Deps{
		DB:            db,
		Outgoing:      store.NewOutgoingMessages(db),
		Recipients:    store.NewRecipients(db),
		Undeliverable: store.NewUndeliverableAddresses(db),
		Senders:       store.NewSenderDomains(db),
		Events:        w.events,
		Mail:          relay,
		Phones:        w.phones,
		Words:         w.words,
		Digests:       tellingDigests{},
		PublicMail:    tellingPublic{},
		Relay:         Relay{From: tellingHost, Delivers: true},
		Key:           []byte(tellingKey),
		Meters:        meters,
		Log:           log,
	})
	w.now = clock.Load
	return w
}

// another is one more server on the same database, with the same relay and the same time.
func (w *tellingWorld) another() *tellingWorld {
	w.t.Helper()
	server := tellingServer(w.t, w.DB, w.relay, w.clock)
	server.Projects = w.Projects
	return server
}

// tellingRelay takes what it is given, unless answer says otherwise.
type tellingRelay struct {
	route  string
	broken error // what asking whose it is answers

	mu     sync.Mutex
	answer func(ctx context.Context, m email.Message) error
	asked  int
	got    []email.Message
}

func (r *tellingRelay) Route(context.Context) (string, error) { return r.route, r.broken }

func (r *tellingRelay) Send(ctx context.Context, m email.Message) error {
	r.mu.Lock()
	r.asked++
	answer := r.answer
	r.mu.Unlock()
	if answer != nil {
		if err := answer(ctx, m); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, m)
	return nil
}

func (r *tellingRelay) answers(answer func(ctx context.Context, m email.Message) error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answer = answer
}

// refuses makes every answer of the relay err, and nil takes all again.
func (r *tellingRelay) refuses(err error) {
	r.answers(func(context.Context, email.Message) error { return err })
}

// took are the messages the relay said yes to, in the order it did.
func (r *tellingRelay) took() []email.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

// tries is how often the relay was asked.
func (r *tellingRelay) tries() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.asked
}

// tellingWords draws a message as a list of its values, so a test reads from a mail what was put into it.
type tellingWords struct {
	identity.Drawer
	languages map[string]string               // by account
	fail      func(m identity.Outgoing) error // what drawing answers
}

func (w *tellingWords) CheckFields(kind string, fields, secret map[string]string) error {
	for _, name := range identity.Kinds[kind].Required {
		values := fields
		if name == "code" || name == "link" || name == "report_link" {
			values = secret
		}
		if values[name] == "" {
			return fmt.Errorf("%s says nothing without %q", kind, name)
		}
	}
	return nil
}

func (w *tellingWords) Draw(_ context.Context, m identity.Outgoing, secret map[string]string) (identity.Drawn, error) {
	if w.fail != nil {
		if err := w.fail(m); err != nil {
			return identity.Drawn{}, err
		}
	}
	var fields map[string]string
	if err := json.Unmarshal(m.Fields, &fields); err != nil {
		return identity.Drawn{}, err
	}
	if err := w.CheckFields(m.Kind, fields, secret); err != nil {
		return identity.Drawn{}, err
	}
	var lines []string
	for _, values := range []map[string]string{fields, secret} {
		for _, name := range slices.Sorted(maps.Keys(values)) {
			lines = append(lines, name+"="+values[name])
		}
	}
	text := strings.Join(lines, "\n")
	d := identity.Drawn{
		ReplyTo: "help@acme.example", Subject: "About " + m.Kind, Text: text, HTML: "<pre>" + text + "</pre>",
		Language: cmp.Or(w.languages[m.UserID], m.Language, "en"),
	}
	switch {
	case m.Channel == byText:
		d.From = "Acme"
	case m.SentFrom != "":
		d.From = "Acme <" + m.SentFrom + ">"
	}
	return d, nil
}

// tellingEvents keeps the events that were written.
type tellingEvents struct {
	identity.Events
	err error

	mu    sync.Mutex
	wrote []identity.Event
}

func (e *tellingEvents) Write(_ context.Context, events ...identity.Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.err == nil {
		e.wrote = append(e.wrote, events...)
	}
	return e.err
}

// tellingID makes the id of a row its project's own, as an id is taken by one row in the whole database.
func tellingID(ctx context.Context, name string) string {
	return identity.ProjectOf(ctx).ID + "/" + name
}

func (w *tellingWorld) exec(ctx context.Context, sql string, args ...any) {
	w.t.Helper()
	_, err := w.DB.Exec(ctx, sql, args...)
	require.NoError(w.t, err)
}

// person adds an account that signs in with each of the addresses, the first being its main one, and returns its id.
func (w *tellingWorld) person(ctx context.Context, name string, addresses ...string) string {
	w.t.Helper()
	id, projectID := tellingID(ctx, name), identity.ProjectOf(ctx).ID
	w.exec(ctx, `INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 1, 1)`, id, projectID, name)
	for i, address := range addresses {
		w.exec(ctx, `
			INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, state, is_main, added_at_ms, proved_at_ms)
			VALUES ($1, $2, $3, 'email', $4, $4, $5, 'sign_in', 'active', $6, $7, $7)`,
			tellingID(ctx, address), projectID, id, address, domainOf(address), i == 0, i+1)
	}
	return id
}

// company adds a company that verified a domain, and returns its id.
func (w *tellingWorld) company(ctx context.Context, name, domain string) string {
	w.t.Helper()
	id, projectID := tellingID(ctx, name), identity.ProjectOf(ctx).ID
	w.exec(ctx, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'claimed', 1, 1)`,
		id, projectID, name)
	w.exec(ctx, `
		INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'dns_txt', 'verified', 1, 1)`, tellingID(ctx, domain), projectID, id, domain)
	return id
}

// place gives somebody a place in a company by one of their addresses.
func (w *tellingWorld) place(ctx context.Context, tenantID, userID, address, role string) {
	w.t.Helper()
	w.exec(ctx, `
		INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'added', $6, 'active', 1, 1)`,
		identity.NewID(), identity.ProjectOf(ctx).ID, tenantID, userID, tellingID(ctx, address), role)
}

// acme adds Acme with its owner Bob and its admin Alice. Each has an address of their own, which is their main one,
// and one at Acme, by which they are in it.
func (w *tellingWorld) acme(ctx context.Context) (acme, alice, bob string) {
	w.t.Helper()
	acme = w.company(ctx, "Acme", "acme.example")
	alice = w.person(ctx, "Alice", tellingAliceHome, tellingAliceAcme)
	bob = w.person(ctx, "Bob", tellingBobHome, tellingBobAcme)
	w.place(ctx, acme, alice, tellingAliceAcme, "admin")
	w.place(ctx, acme, bob, tellingBobAcme, "owner")
	return acme, alice, bob
}

// messages are the rows of the project of ctx, by address and then by kind.
func (w *tellingWorld) messages(ctx context.Context) []identity.Outgoing {
	w.t.Helper()
	rows, err := w.DB.Query(ctx, `
		SELECT id, project_id, kind, channel, event_id, user_id, tenant_id, to_address, to_digest, to_domain, language, fields,
			sent_from, created_at_ms, next_try_at_ms, tries, sent_at_ms, outcome
		FROM outgoing_messages
		WHERE project_id = $1
		ORDER BY to_address, kind, created_at_ms, id`, identity.ProjectOf(ctx).ID)
	require.NoError(w.t, err)
	messages, err := pgx.CollectRows(rows, pgx.RowToStructByName[identity.Outgoing])
	require.NoError(w.t, err)
	return messages
}

// told is who has a message waiting, each as its kind and its address.
func (w *tellingWorld) told(ctx context.Context) []string {
	w.t.Helper()
	told := []string{}
	for _, m := range w.messages(ctx) {
		told = append(told, m.Kind+" to "+m.ToAddress)
	}
	return told
}

// woken says for which projects Run was asked to send, and forgets them.
func (w *tellingWorld) woken() []string {
	woken := []string{}
	for {
		select {
		case projectID := <-w.due:
			woken = append(woken, projectID)
		default:
			return woken
		}
	}
}

// tellIn tells in a transaction, as the change it tells of does.
func (w *tellingWorld) tellIn(ctx context.Context, kind string, about identity.Told) error {
	return w.DB.InTx(ctx, func(ctx context.Context) error { return w.Tell(ctx, kind, about) })
}

func tellingFields(t *testing.T, m identity.Outgoing) map[string]string {
	t.Helper()
	var fields map[string]string
	require.NoError(t, json.Unmarshal(m.Fields, &fields))
	return fields
}

func TestTell(t *testing.T) {
	t.Parallel()
	passkey := map[string]string{"what": "passkey"}
	staff := map[string]string{"what": "owner_appointed"}
	place := func(acme, alice string) identity.Told {
		return identity.Told{EventID: "event", UserID: alice, TenantID: acme}
	}
	way := func(_, alice string) identity.Told {
		return identity.Told{EventID: "event", UserID: alice, Fields: passkey}
	}

	for name, c := range map[string]struct {
		kind  string
		about func(acme, alice string) identity.Told
		look  func(*identity.Project)
		route string
		want  []string
	}{
		"a place that ended is told at the address there and at no other": {
			kind: "place_ended", about: place, want: []string{"place_ended to " + tellingAliceAcme},
		},
		"a passkey that was added is told at her own address": {
			kind: "way_added", about: way, want: []string{"way_added to " + tellingAliceHome},
		},
		"two admins get one each": {
			kind: "staff_acted",
			about: func(acme, _ string) identity.Told {
				return identity.Told{EventID: "event", TenantID: acme, Fields: staff}
			},
			want: []string{"staff_acted to " + tellingAliceAcme, "staff_acted to " + tellingBobAcme},
		},
		"a kind the project stopped": {
			kind: "place_ended", about: place, look: func(p *identity.Project) { p.Look.Stopped = []string{"place_ended"} }, want: []string{},
		},
		"a kind the project named and may not stop": {
			kind: "way_added", about: way, look: func(p *identity.Project) { p.Look.Stopped = []string{"way_added"} },
			want: []string{"way_added to " + tellingAliceHome},
		},
		"no mail is set up": {kind: "way_added", about: way, route: FromNone, want: []string{}},
		"the relay is there and no address to send under yet": {
			kind: "way_added", about: way, look: func(p *identity.Project) { p.Look.Source = "own" }, want: []string{"way_added to " + tellingAliceHome},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			acme, alice, _ := w.acme(ctx)
			w.relay.route = cmp.Or(c.route, w.relay.route)
			ctx = tellingLook(ctx, c.look)
			require.NoError(t, w.tellIn(ctx, c.kind, c.about(acme, alice)))
			assert.Equal(t, c.want, w.told(ctx))
			var woken []string
			if len(c.want) > 0 {
				woken = []string{identity.ProjectOf(ctx).ID}
			}
			assert.ElementsMatch(t, woken, w.woken(), "it leaves at once, and nothing is asked for where nothing waits")
			assert.Zero(t, w.relay.tries(), "nothing leaves from inside the transaction")
			assert.NotContains(t, tellingLines(w.lines), "@", "no address is in the log")
		})
	}

	t.Run("told twice of one event", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		_, alice, _ := w.acme(ctx)
		for range 2 {
			require.NoError(t, w.tellIn(ctx, "way_added", identity.Told{EventID: "event", UserID: alice, Fields: passkey}))
		}
		assert.Equal(t, []string{"way_added to " + tellingAliceHome}, w.told(ctx))
	})
	t.Run("told twice of no event", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		_, alice, _ := w.acme(ctx)
		for range 2 {
			require.NoError(t, w.tellIn(ctx, "way_added", identity.Told{UserID: alice, Fields: passkey}))
		}
		assert.Equal(t, []string{"way_added to " + tellingAliceHome, "way_added to " + tellingAliceHome}, w.told(ctx))
	})
	t.Run("nobody is left to tell", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		carol := w.person(ctx, "Carol")
		require.NoError(t, w.tellIn(ctx, "way_added", identity.Told{EventID: "event", UserID: carol, Fields: passkey}))
		assert.Empty(t, w.told(ctx))
		assert.Empty(t, w.woken())
		assert.Len(t, w.lines.FilterMessage("message_to_nobody").All(), 1)
	})
	t.Run("the change is undone", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		_, alice, _ := w.acme(ctx)
		err := w.DB.InTx(ctx, func(ctx context.Context) error {
			require.NoError(t, w.Tell(ctx, "way_added", identity.Told{EventID: "event", UserID: alice, Fields: passkey}))
			return errTelling
		})
		require.ErrorIs(t, err, errTelling)
		assert.Empty(t, w.told(ctx))
		assert.Empty(t, w.woken())
	})

	for name, c := range map[string]struct {
		kind  string
		about identity.Told
		says  string
	}{
		"a kind that is not listed":    {kind: "way_renamed", says: "way_renamed"},
		"a code":                       {kind: "sign_in_code", about: identity.Told{Typed: tellingAliceHome}, says: "sign_in_code"},
		"a value that must be there":   {kind: "way_added", says: "what"},
		"an account that is not named": {kind: "way_removed", about: identity.Told{Fields: passkey}, says: "no account"},
	} {
		t.Run(name+" is an error", func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			_, alice, _ := w.acme(ctx)
			about := c.about
			if c.kind == "way_added" {
				about.UserID = alice
			}
			require.ErrorContains(t, w.tellIn(ctx, c.kind, about), c.says)
			assert.Empty(t, w.told(ctx))
			assert.Empty(t, w.woken())
		})
	}
	t.Run("whose relay it is cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		_, alice, _ := w.acme(ctx)
		w.relay.broken = errTelling
		require.ErrorIs(t, w.tellIn(ctx, "way_added", identity.Told{UserID: alice, Fields: passkey}), errTelling)
	})
}

func TestWhoGets(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		kind  string
		about identity.Told // UserID and TenantID are names
		want  []string
		says  string
	}{
		"her own address":                   {kind: "way_added", about: identity.Told{UserID: "Alice"}, want: []string{tellingAliceHome}},
		"every address":                     {kind: "account_closed", about: identity.Told{UserID: "Alice"}, want: []string{tellingAliceHome, tellingAliceAcme}},
		"the address of the place":          {kind: "place_paused", about: identity.Told{UserID: "Alice", TenantID: "Acme"}, want: []string{tellingAliceAcme}},
		"that address":                      {kind: "domain_claimed", about: identity.Told{Typed: "carol@example.com"}, want: []string{"carol@example.com"}},
		"the admins":                        {kind: "directory_held", about: identity.Told{TenantID: "Acme"}, want: []string{tellingAliceAcme, tellingBobAcme}},
		"the admins, also who did it":       {kind: "rule_changed", about: identity.Told{UserID: "Alice", TenantID: "Acme"}, want: []string{tellingAliceAcme, tellingBobAcme}},
		"the admins, but not who asked":     {kind: helpAsked, about: identity.Told{UserID: "Alice", TenantID: "Acme"}, want: []string{tellingBobAcme}},
		"a company's own thing":             {kind: "non_human_key_changed", about: identity.Told{UserID: "Alice", TenantID: "Acme"}, want: []string{tellingAliceAcme, tellingBobAcme}},
		"a person's own thing":              {kind: "non_human_key_changed", about: identity.Told{UserID: "Alice"}, want: []string{tellingAliceHome}},
		"the admins of no company":          {kind: "directory_held", about: identity.Told{UserID: "Alice"}, says: "no company"},
		"a person who is not named":         {kind: "way_added", about: identity.Told{TenantID: "Acme"}, says: "no account"},
		"a place of nobody":                 {kind: "place_paused", about: identity.Told{TenantID: "Acme"}, says: "no account"},
		"a thing of nobody":                 {kind: "non_human_key_changed", says: "no account"},
		"that address, and none is named":   {kind: "domain_claimed", about: identity.Told{UserID: "Alice"}, says: "no address"},
		"an address somebody just typed in": {kind: "existing_account", about: identity.Told{UserID: "Alice", Typed: tellingAliceHome}, says: "typed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			w.acme(ctx)
			about := c.about
			if about.UserID != "" {
				about.UserID = tellingID(ctx, about.UserID)
			}
			if about.TenantID != "" {
				about.TenantID = tellingID(ctx, about.TenantID)
			}
			got, err := w.whoGets(ctx, c.kind, identity.Kinds[c.kind], about)
			if c.says != "" {
				require.ErrorContains(t, err, c.says)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, tellingAddresses(got))
		})
	}

	t.Run("where only public mail is a person's own", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		ctx = tellingLook(ctx, func(p *identity.Project) { p.Ways.OwnAddresses = ownPublicMail })
		alice := w.person(ctx, "Alice", "alice@family.example", tellingAliceHome)
		got, err := w.whoGets(ctx, "way_added", identity.Kinds["way_added"], identity.Told{UserID: alice})
		require.NoError(t, err)
		assert.Equal(t, []string{tellingAliceHome}, tellingAddresses(got))
	})
}

func TestKeepOneRowEach(t *testing.T) {
	t.Parallel()
	t.Run("every column", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		acme, alice, _ := w.acme(ctx)
		ctx = identity.WithCaller(ctx, identity.Caller{UserID: alice, UserAgent: "Browser"})
		about := identity.Told{EventID: "event", UserID: alice, TenantID: acme, Language: "de"}
		people := []store.Recipient{{UserID: alice, Name: "Alice", Address: tellingAliceAcme}}
		require.NoError(t, w.keep(ctx, "place_ended", identity.Kinds["place_ended"], about, people))

		rows := w.messages(ctx)
		require.Len(t, rows, 1)
		m := rows[0]
		assert.Equal(t, map[string]string{
			"name": "Alice", "tenant": "Acme", "asked_from": "Browser", "asked_at": strconv.FormatInt(tellingStart, 10),
		}, tellingFields(t, m))
		assert.Len(t, m.ID, 32)
		m.ID, m.Fields = "", nil
		assert.Equal(t, identity.Outgoing{
			ProjectID: identity.ProjectOf(ctx).ID, Kind: "place_ended", Channel: byMail, EventID: "event", UserID: alice, TenantID: acme,
			ToAddress: tellingAliceAcme, ToDigest: messageDigest(w.Key, identity.ProjectOf(ctx).ID, tellingAliceAcme), ToDomain: "acme.example",
			Language: "de", CreatedAtMs: tellingStart, NextTryAtMs: tellingStart,
		}, m)
	})
	t.Run("the row of an admin names the admin", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		acme, alice, bob := w.acme(ctx)
		about := identity.Told{EventID: "event", UserID: alice, TenantID: acme, Fields: map[string]string{"who": tellingAliceAcme}}
		people := []store.Recipient{{UserID: bob, Name: "Bob", Address: tellingBobAcme}, {UserID: alice, Name: "Alice", Address: tellingAliceAcme}}
		require.NoError(t, w.keep(ctx, "member_left", identity.Kinds["member_left"], about, people))

		readers := map[string]string{}
		for _, m := range w.messages(ctx) {
			readers[m.UserID] = tellingFields(t, m)["name"]
			assert.Equal(t, tellingAliceAcme, tellingFields(t, m)["who"])
		}
		assert.Equal(t, map[string]string{alice: "Alice", bob: "Bob"}, readers)
		assert.Equal(t, map[string]string{"who": tellingAliceAcme}, about.Fields, "what the caller gave is not changed")
	})
	t.Run("a second time adds none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		_, alice, _ := w.acme(ctx)
		about := identity.Told{EventID: "event", UserID: alice}
		people := []store.Recipient{{UserID: alice, Address: tellingAliceHome}, {UserID: alice, Address: tellingAliceAcme}}
		for range 2 {
			require.NoError(t, w.keep(ctx, "account_closed", identity.Kinds["account_closed"], about, people))
		}
		assert.Equal(t, []string{"account_closed to " + tellingAliceAcme, "account_closed to " + tellingAliceHome}, w.told(ctx))
	})
	for _, kind := range []string{"sign_in_code", "invitation"} {
		t.Run("a message that carries a secret is never kept: "+kind, func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			about := identity.Told{Fields: map[string]string{"code": "482913", "link": "token"}}
			require.Error(t, w.keep(ctx, kind, identity.Kinds[kind], about, []store.Recipient{{Address: tellingAliceHome}}))
			assert.Empty(t, w.told(ctx))
		})
	}
}

// Whoever runs a company's mail reads what comes to its mailboxes. News of an account must not tell them where else its
// holder is, whatever kind it is of.
func TestWhatTheMailboxOfACompanyReads(t *testing.T) {
	t.Parallel()
	const bob = "bob@acme.example" // an admin of Acme
	type value struct{ kind, field string }
	// hidden are the values that hold a name of the reader's own account. what is the word beside it, if it needs one.
	hidden := map[value][]string{
		{"main_address_changed", "address"}:  {""},
		{"address_offered", "address"}:       {""},
		{"account_released", "address"}:      {""},
		{"account_release_asked", "address"}: {""},
		{"way_added", "which"}:               {"email", "phone", "username", "provider", "company"},
		{"way_removed", "which"}:             {"email", "phone", "username", "provider", "company"},
	}
	// given are all others that name somebody or something, each with one that is read as it was given.
	given := map[value]struct{ what, name string }{
		{"way_added", "which"}:             {"passkey", "Laptop"},
		{"way_removed", "which"}:           {"app_password", "Old phone"},
		{"non_human_key_changed", "which"}: {"key_added", "Night report"},

		// An admin of the company the news is of, by the address they are in it by.
		{"account_released", "who"}: {"", bob},
		{"staff_acted", "who"}:      {"rule_changed", bob},
		{"break_glass_used", "who"}: {"", bob},
		{"sign_in_changed", "who"}:  {"", bob},
		{"rule_changed", "who"}:     {"", bob},
		{"member_left", "who"}:      {"", bob},

		// Its admins read who asks them for something, by what the company knows them by, and whom it invited itself.
		{"help_asked", "account"}:          {"", bob},
		{"release_asked", "account"}:       {"", bob},
		{"program_asked", "account"}:       {"", bob},
		{"invitation_reported", "address"}: {"", "bob@mail.example"},
	}
	// Whatever is given here, a merged account is called by the address that reads of it.
	readers := []value{{"accounts_merged", "account"}}

	listed := slices.Concat(slices.Collect(maps.Keys(hidden)), slices.Collect(maps.Keys(given)), readers)
	for kind, what := range identity.Kinds {
		if what.GoesTo == identity.ToTyped {
			continue
		}
		for _, v := range words.ValuesOf(kind) {
			if slices.Contains([]string{"account", "address", "which", "who", "inviter_address"}, v.Name) {
				assert.Contains(t, listed, value{kind, v.Name}, "a value that names somebody has a line here that says who reads it")
			}
		}
	}

	w, ctx := newTellingWorld(t)
	acme, alice, _ := w.acme(ctx)
	w.exec(ctx, `
		INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, 'acme.test', 'dns_txt', 'verified', 1, 1)`, identity.NewID(), identity.ProjectOf(ctx).ID, acme)
	w.company(ctx, "Beta", "beta.example")
	reads := func(v value, what, name string) string {
		event := identity.NewID()
		about := identity.Told{EventID: event, UserID: alice, TenantID: acme, Fields: map[string]string{
			"what": what, "count": "3", "program": "Reports", "address": tellingAliceAcme,
		}}
		about.Fields[v.field] = name
		mailbox := store.Recipient{
			UserID: alice, IdentifierID: tellingID(ctx, tellingAliceAcme), Address: tellingAliceAcme, Domain: "acme.example", ControlledBy: acme,
		}
		require.NoError(t, w.keep(ctx, v.kind, identity.Kinds[v.kind], about, []store.Recipient{mailbox}), v)
		assert.Equal(t, name, about.Fields[v.field], "what the caller gave is not changed")
		for _, m := range w.messages(ctx) {
			if m.EventID == event {
				return tellingFields(t, m)[v.field]
			}
		}
		return "no message"
	}
	for v, whats := range hidden {
		for _, what := range whats {
			for name, want := range map[string]string{
				tellingAliceHome:        "a•••@mail.example",
				"a@mail.example":        "•••@mail.example",
				"+15550123456":          "•••• 3456",
				"alice.smith":           "a•••",
				"alice@beta.example":    "•••", // Nor that she is at another company.
				"alice.smith@acme.test": "alice.smith@acme.test",
				tellingAliceAcme:        tellingAliceAcme,
			} {
				assert.Equal(t, want, reads(v, what, name), "%s of %s %s: %s", v.field, v.kind, what, name)
			}
		}
	}
	for v, one := range given {
		assert.Equal(t, one.name, reads(v, one.what, one.name), "%s of %s", v.field, v.kind)
	}
	for _, v := range readers {
		assert.Equal(t, tellingAliceAcme, reads(v, "", tellingAliceHome), "%s of %s", v.field, v.kind)
	}
}

func TestNameFor(t *testing.T) {
	t.Parallel()
	w, ctx := newTellingWorld(t)
	acme := w.company(ctx, "Acme", "acme.example")
	w.company(ctx, "Beta", "beta.example")
	held := func(address, controlledBy string) store.Recipient {
		return store.Recipient{IdentifierID: "held", Address: address, Domain: domainOf(address), ControlledBy: controlledBy}
	}
	gone := func(address string) store.Recipient {
		return store.Recipient{Address: address, Domain: domainOf(address)}
	}
	for name, tc := range map[string]struct {
		reader          store.Recipient
		own, name, want string
	}{
		"her own mailbox reads another of her own":     {held(tellingAliceHome, ""), "any", "alice@family.example", "alice@family.example"},
		"her own reads the one a company runs":         {held(tellingAliceHome, ""), "any", "alice@beta.example", "alice@beta.example"},
		"her own reads a number":                       {held(tellingAliceHome, ""), "any", "+15550123456", "+15550123456"},
		"one at an employer the project does not know": {held("alice@family.example", ""), ownPublicMail, tellingAliceHome, "a•••@mail.example"},
		"public mail, where only that is her own":      {held(tellingAliceHome, ""), ownPublicMail, "alice@family.example", "alice@family.example"},
		"one the account has no more":                  {gone("alice@old.example"), "any", tellingAliceHome, "a•••@mail.example"},
		"one the account has no more reads itself":     {gone("alice@old.example"), "any", "Alice@old.example", "Alice@old.example"},
		"one she had at a company, of a new one there": {gone(tellingAliceAcme), "any", "alice.smith@acme.example", "alice.smith@acme.example"},
		"one she had at a company, of another's":       {gone(tellingAliceAcme), "any", "alice@beta.example", "•••"},
		"one a company runs, of its own":               {held(tellingAliceAcme, acme), "any", "alice.smith@acme.example", "alice.smith@acme.example"},
		"one a company runs, of a digest":              {held(tellingAliceAcme, acme), "any", "•••@beta.example", "•••"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := tellingLook(ctx, func(p *identity.Project) { p.Ways.OwnAddresses = tc.own })
			got, err := w.nameFor(ctx, tc.reader, tc.name)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("the news is not told where nobody can say who runs a mailbox", func(t *testing.T) {
		ctx, stop := context.WithCancel(ctx)
		stop()
		_, err := w.nameFor(ctx, held(tellingAliceAcme, acme), tellingAliceHome)
		require.ErrorIs(t, err, context.Canceled)
		assert.NotContains(t, err.Error(), "@")
	})
}

// Each mailbox of one account reads the same news in its own way.
func TestEachMailboxReadsWhatIsItsToRead(t *testing.T) {
	t.Parallel()
	t.Run("another address becomes the main one", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		_, alice, _ := w.acme(ctx)
		require.NoError(t, w.tellIn(ctx, "main_address_changed", identity.Told{
			UserID: alice, Typed: "alice@old.example", Fields: map[string]string{"address": tellingAliceHome},
		}))
		read := map[string]string{}
		for _, m := range w.messages(ctx) {
			read[m.ToAddress] = tellingFields(t, m)["address"]
		}
		assert.Equal(t, map[string]string{
			tellingAliceHome: tellingAliceHome, tellingAliceAcme: "a•••@mail.example", "alice@old.example": "a•••@mail.example",
		}, read)
	})
	t.Run("somebody known by their company's address alone adds their own", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.company(ctx, "Acme", "acme.example")
		carol := w.person(ctx, "Carol", "carol@acme.example")
		require.NoError(t, w.tellIn(ctx, "way_added", identity.Told{
			UserID: carol, Fields: map[string]string{"what": "email", "which": "carol@mail.example"},
		}))
		rows := w.messages(ctx)
		require.Len(t, rows, 1)
		assert.Equal(t, "carol@acme.example", rows[0].ToAddress)
		assert.Equal(t, "c•••@mail.example", tellingFields(t, rows[0])["which"])
	})
}

func TestTellDomain(t *testing.T) {
	t.Parallel()
	about := func(ctx context.Context) identity.Told {
		return identity.Told{EventID: "event", TenantID: tellingID(ctx, "Acme")}
	}

	t.Run("everybody on it, each by their name, and nobody else", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.acme(ctx)
		w.person(ctx, "Carol", "carol@acme.example")
		w.person(ctx, "Dan", "dan@beta.example")
		require.NoError(t, w.DB.InTx(ctx, func(ctx context.Context) error {
			return w.TellDomain(ctx, "domain_claimed", "Acme.example", about(ctx))
		}))

		names := map[string]string{}
		for _, m := range w.messages(ctx) {
			assert.Equal(t, "domain_claimed", m.Kind)
			assert.Equal(t, "Acme", tellingFields(t, m)["tenant"])
			names[m.ToAddress] = tellingFields(t, m)["name"]
		}
		assert.Equal(t, map[string]string{tellingAliceAcme: "Alice", tellingBobAcme: "Bob", "carol@acme.example": "Carol"}, names)
		assert.Equal(t, []string{identity.ProjectOf(ctx).ID}, w.woken())
	})
	for _, people := range []int{pageOfPeople, pageOfPeople + 1, 2*pageOfPeople + 1} {
		t.Run(strconv.Itoa(people)+" people", func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			w.company(ctx, "Acme", "acme.example")
			w.exec(ctx, `
				WITH person AS (
					INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms)
					SELECT $1::text || '/' || n, $1::text, 'person' || n, 1, 1 FROM generate_series(1, $2::bigint) AS n
					RETURNING id, name
				)
				INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, state, is_main, added_at_ms, proved_at_ms)
				SELECT id || '@', $1::text, id, 'email', name || '@acme.example', name || '@acme.example', 'acme.example', 'sign_in', 'active', true, 1, 1
				FROM person`, identity.ProjectOf(ctx).ID, people)
			for range 2 {
				require.NoError(t, w.TellDomain(ctx, "domain_claimed", "acme.example", about(ctx)))
			}
			assert.Len(t, w.messages(ctx), people, "each of them once, also when it is told again")
		})
	}
	t.Run("nobody is on it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.acme(ctx)
		require.NoError(t, w.TellDomain(ctx, "domain_claimed", "gamma.example", about(ctx)))
		assert.Empty(t, w.told(ctx))
		assert.Empty(t, w.woken())
		assert.Len(t, w.lines.FilterMessage("message_to_nobody").All(), 1)
	})
	t.Run("no mail is set up", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.acme(ctx)
		w.relay.route = FromNone
		require.NoError(t, w.TellDomain(ctx, "domain_claimed", "acme.example", about(ctx)))
		assert.Empty(t, w.told(ctx))
	})
	for name, kind := range map[string]string{"a kind for admins": "directory_held", "a kind that is not listed": "domain_lost"} {
		t.Run(name+" is an error", func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			w.acme(ctx)
			require.ErrorContains(t, w.TellDomain(ctx, kind, "acme.example", about(ctx)), kind)
			assert.Empty(t, w.told(ctx))
		})
	}
}
