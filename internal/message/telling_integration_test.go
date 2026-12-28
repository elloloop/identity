package message

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/email"
)

// live makes the project of ctx the one that Run sends for.
func (w *tellingWorld) live(ctx context.Context) {
	w.Projects = tellingProjects{live: []identity.Project{identity.ProjectOf(ctx)}}
}

// tellingDies ends a server at a statement, the first one that has last in it: the database does with that one what
// fate says, and hears nothing more until the test calls cut.When again.
func tellingDies(cut *storetest.Cut, last string, fate storetest.Fate) {
	gone := false
	cut.When(func(sql string) storetest.Fate {
		switch {
		case gone:
			return storetest.Lost
		case strings.Contains(sql, last):
			gone = true
			return fate
		default:
			return storetest.Answered
		}
	})
}

// tellingAtOnce does the same thing at each of the servers at one moment, and returns what went wrong.
func tellingAtOnce(servers []*tellingWorld, do func(server *tellingWorld) error) error {
	var (
		all   sync.WaitGroup
		start = make(chan struct{})
		errs  = make([]error, len(servers))
	)
	for i, server := range servers {
		all.Go(func() {
			<-start
			errs[i] = do(server)
		})
	}
	close(start)
	all.Wait()
	return errors.Join(errs...)
}

func TestNewsIsNeverLostAndNeverUntrue(t *testing.T) {
	t.Parallel()
	t.Run("a change that is undone tells nobody, and one that is kept is told at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		w.live(ctx)
		alice := w.person(ctx, "Alice", tellingAliceHome)
		given := w.relay.tells(nil)
		stop := w.runs()

		// The change is her name, which the news of it says.
		change := func(name string, end error) error {
			return w.DB.InTx(ctx, func(ctx context.Context) error {
				w.exec(ctx, `UPDATE users SET name = $1 WHERE id = $2`, name, alice)
				if err := w.Tell(ctx, "way_added", identity.Told{UserID: alice, Fields: map[string]string{"what": "passkey"}}); err != nil {
					return err
				}
				return end
			})
		}
		require.ErrorIs(t, change("Nobody", errTelling), errTelling)
		assert.Empty(t, w.messages(ctx))
		// The first may be found by the look at every project that Run begins with. The next look is far off, so the
		// second leaves only as it was just written.
		for _, name := range []string{"Alicia", "Ally"} {
			require.NoError(t, change(name, nil))
			assert.Contains(t, tellingNext(t, given).Text, "name="+name)
		}
		stop()
		went, waiting := w.split(ctx)
		assert.ElementsMatch(t, w.relay.ids(), went)
		assert.Len(t, went, 2)
		assert.Empty(t, waiting)
	})
	t.Run("a server that stops after its claim leaves the message to another, once the lease ends", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		alice := w.person(ctx, "Alice", tellingAliceHome)
		require.NoError(t, w.tellIn(ctx, "account_closed", identity.Told{UserID: alice}))
		claimed, err := w.Outgoing.Claim(ctx, identity.ProjectOf(ctx).ID, w.now(), w.now()+leaseFor.Milliseconds(), 1)
		require.NoError(t, err)
		require.Len(t, claimed, 1)

		other := w.another()
		w.clock.Add(leaseFor.Milliseconds() - 1)
		sent, err := other.Send(ctx)
		require.NoError(t, err)
		assert.Zero(t, sent, "the first server may still be at it")
		w.clock.Add(1)
		sent, err = other.Send(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, sent)
		assert.Equal(t, []string{claimed[0].ID}, w.relay.ids())
	})
	t.Run("told of one event by many at once, each address gets it once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		alice := w.person(ctx, "Alice", tellingAliceHome, tellingAliceAcme)
		about := identity.Told{EventID: "event", UserID: alice, Fields: map[string]string{"address": tellingAliceHome}}
		require.NoError(t, tellingAtOnce([]*tellingWorld{w, w, w, w.another(), w.another(), w.another()}, func(server *tellingWorld) error {
			return server.tellIn(ctx, "main_address_changed", about)
		}))
		assert.ElementsMatch(t, []string{
			"main_address_changed to " + tellingAliceHome, "main_address_changed to " + tellingAliceAcme,
		}, w.told(ctx))
	})
	t.Run("while the relay refuses the waits double up to an hour, and the message leaves when it is back", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		alice := w.person(ctx, "Alice", tellingAliceHome)
		require.NoError(t, w.tellIn(ctx, "account_closed", identity.Told{UserID: alice}))
		w.relay.refuses(errTelling)

		want := []time.Duration{
			time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, time.Hour, time.Hour,
		}
		var waits []time.Duration
		for range want {
			sent, err := w.Send(ctx)
			require.NoError(t, err, "a refusal is no error of the server")
			assert.Zero(t, sent)
			waiting := w.messages(ctx)
			require.Len(t, waiting, 1)
			waits = append(waits, time.Duration(waiting[0].NextTryAtMs-w.now())*time.Millisecond)

			w.clock.Store(waiting[0].NextTryAtMs - 1)
			_, err = w.Send(ctx)
			require.NoError(t, err)
			w.clock.Add(1)
		}
		assert.Equal(t, want, waits)
		assert.Equal(t, len(want), w.relay.tries(), "it is not tried before its time")

		w.relay.refuses(nil)
		sent, err := w.Send(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, sent)
		went, waiting := w.split(ctx)
		assert.Equal(t, w.relay.ids(), went)
		assert.Empty(t, waiting)
	})
	t.Run("a message that no relay took in a week is given up, and that is said", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		alice := w.person(ctx, "Alice", tellingAliceHome)
		require.NoError(t, w.tellIn(ctx, "account_closed", identity.Told{UserID: alice}))
		id := w.messages(ctx)[0].ID

		w.clock.Add(6 * tellingDay)
		swept, err := w.SweepOutgoing(ctx)
		require.NoError(t, err)
		assert.Zero(t, swept)
		assert.Len(t, w.messages(ctx), 1)

		w.clock.Add(2 * tellingDay)
		swept, err = w.SweepOutgoing(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, swept)
		assert.Empty(t, w.messages(ctx))
		lines := w.lines.FilterMessage("message_not_told").All()
		require.Len(t, lines, 1)
		assert.Equal(t, zap.ErrorLevel, lines[0].Level)
		assert.Equal(t, id, lines[0].ContextMap()["message_id"])
		assert.Equal(t, map[string]int64{"account_closed lost host": 1}, w.messagesCounted(ctx))
	})
}

// tellingWait waits until done is closed.
func tellingWait(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(time.Minute):
		require.Fail(t, "it did not come to that")
	}
}

func TestTwoServersShareTheRows(t *testing.T) {
	t.Parallel()
	t.Run("each message leaves once, though both are stopped on the way", func(t *testing.T) {
		t.Parallel()
		const (
			rows   = 500
			before = 100 // that many are with the relay, or were, when the servers are stopped
		)
		w, ctx := newTellingWorld(t, tellingConns)
		w.live(ctx)
		ids := w.write(ctx, rows)

		var (
			given    atomic.Int64
			some     = make(chan struct{})
			all      = make(chan struct{})
			stopped  = make(chan struct{})
			letAllBy = sync.OnceFunc(func() { close(stopped) })
		)
		w.relay.answers(func(ctx context.Context, _ email.Message) error {
			n := given.Add(1)
			switch n {
			case before:
				close(some)
			case rows:
				close(all)
			}
			if n >= before { // Whoever has a message with the relay waits for its answer until the servers are stopped.
				select {
				case <-stopped:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			time.Sleep(2 * time.Millisecond) // what a relay takes
			return nil
		})
		serve := func(until <-chan struct{}) {
			running, stop := context.WithCancel(ctx)
			defer stop()
			var (
				under   sync.WaitGroup
				servers = []*tellingWorld{w.another(), w.another()}
				errs    = make([]error, len(servers))
			)
			for i, server := range servers {
				under.Go(func() { errs[i] = server.Run(running) })
			}
			tellingWait(t, until)
			stop()
			letAllBy()
			under.Wait()
			require.NoError(t, errors.Join(errs...))
			for _, server := range servers {
				assert.Empty(t, server.lines.FilterLevelExact(zap.ErrorLevel).All(), "being stopped is no fault")
			}
		}

		serve(some)
		went, waiting := w.split(ctx)
		assert.ElementsMatch(t, w.relay.ids(), went, "what was with the relay is written down")
		assert.NotEmpty(t, waiting)

		// A server may have been stopped before it heard which messages it had claimed. Those wait for its lease.
		w.clock.Add(leaseFor.Milliseconds())
		serve(all)
		went, waiting = w.split(ctx)
		assert.ElementsMatch(t, ids, went)
		assert.Empty(t, waiting)
		assert.ElementsMatch(t, ids, w.relay.ids())
	})
	t.Run("no claim waits for the other", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		other, ids := w.another(), w.write(ctx, 20)
		claim := func(ctx context.Context, server *tellingWorld) ([]string, error) {
			claimed, err := server.Outgoing.Claim(ctx, identity.ProjectOf(ctx).ID, w.now(), w.now()+leaseFor.Milliseconds(), 10)
			got := make([]string, len(claimed))
			for i, m := range claimed {
				got[i] = m.ID
			}
			return got, err
		}
		var first, second []string
		require.NoError(t, w.DB.InTx(ctx, func(held context.Context) (err error) {
			if first, err = claim(held, w); err != nil {
				return err
			}
			// The first claim holds its rows until this transaction ends.
			soon, cancel := context.WithTimeout(ctx, tellingSoon)
			defer cancel()
			second, err = claim(soon, other)
			return err
		}))
		assert.Len(t, first, 10)
		assert.Len(t, second, 10)
		assert.ElementsMatch(t, ids, slices.Concat(first, second))
	})
}

// tellingTraced is a relay whose calls are traced as those of a server are.
type tellingTraced struct {
	email.Transport
	relay *tellingRelay
}

func (r tellingTraced) Route(ctx context.Context) (string, error) { return r.relay.Route(ctx) }

// tellingSpans keeps the spans of the whole process until the test ends, so nothing else may run meanwhile. It returns
// what gives them all as one text.
func tellingSpans(t *testing.T) func() string {
	t.Helper()
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	before := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	t.Cleanup(func() {
		otel.SetTracerProvider(before)
		_ = provider.Shutdown(context.Background())
	})
	return func() string {
		var all strings.Builder
		for _, span := range recorder.Ended() {
			attributes := span.Attributes()
			fmt.Fprintf(&all, "%s: %s", span.Name(), span.Status().Description)
			for _, event := range span.Events() {
				fmt.Fprintf(&all, " %s", event.Name)
				attributes = append(slices.Clone(attributes), event.Attributes...)
			}
			for _, a := range attributes {
				fmt.Fprintf(&all, " %s=%v", a.Key, a.Value.AsInterface())
			}
			all.WriteString("\n")
		}
		return all.String()
	}
}

// holding are the tables with a row that has one of texts anywhere in it, in capitals or not, as text or as bytes. A
// table that is held to a project is read for the one of ctx.
func (w *tellingWorld) holding(ctx context.Context, texts ...string) []string {
	w.t.Helper()
	rows, err := w.DB.Query(ctx, `
		SELECT table_name::text FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'
		ORDER BY table_name`)
	require.NoError(w.t, err)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(w.t, err)
	require.Contains(w.t, tables, "outgoing_messages")

	var forms []string
	for _, text := range texts {
		forms = append(forms, strings.ToLower(text), hex.EncodeToString([]byte(text)))
	}
	holding := []string{}
	for _, table := range tables {
		var holds bool
		err := w.DB.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM `+pgx.Identifier{table}.Sanitize()+` AS whole_row, unnest($1::text[]) AS forms(one_form)
				WHERE strpos(lower(whole_row::text), forms.one_form) > 0)`, forms).Scan(&holds)
		require.NoError(w.t, err, table)
		if holds {
			holding = append(holding, table)
		}
	}
	return holding
}

// It changes where the spans of the whole process go, so it does not run beside another test.
func TestACodeLeavesNoTrace(t *testing.T) {
	const code = "CODE-" + tellingCode // letters no id has, so none holds it by chance
	for name, c := range map[string]struct {
		answer func(m email.Message) error
		want   refusal.Reason // none where the message goes
		line   string         // what the log says of each message that does not go
	}{
		"the relay takes it": {answer: func(email.Message) error { return nil }},
		"the relay refuses it, and repeats all it was given": {
			answer: func(m email.Message) error { return fmt.Errorf("554 5.7.1 <%s>: %s", m.To, m.Text) },
			want:   refusal.RelayRefused, line: "message_refused_by_relay",
		},
		"there is no such mailbox, and the relay repeats all it was given": {
			answer: func(m email.Message) error {
				return fmt.Errorf("550 5.1.1 <%s>: %s: %w", m.To, m.Text, email.ErrNoMailbox)
			},
			want: refusal.AddressUnreachable, line: "message_came_back",
		},
	} {
		t.Run(name, func(t *testing.T) {
			spans := tellingSpans(t)
			w, ctx := newTellingWorld(t)
			given := w.relay.tells(func(_ context.Context, m email.Message) error { return c.answer(m) })
			w.Mail = tellingTraced{Transport: observability.WrapMailer(w.relay), relay: w.relay}
			acme, _, bob := w.acme(ctx)
			ctx = identity.WithCaller(ctx, identity.Caller{UserID: bob, UserAgent: "a browser"})

			token := identity.NewID()
			somebody, invited := identity.NewID()+"@mail.example", identity.NewID()+"@mail.example"
			var errs []string
			for _, m := range []struct {
				kind   string
				about  identity.Told
				secret map[string]string
			}{
				{kind: "sign_in_code", about: identity.Told{Typed: somebody}, secret: map[string]string{"code": code}},
				{
					kind:   "invitation",
					about:  identity.Told{TenantID: acme, Typed: invited, Fields: map[string]string{"inviter_address": tellingBobAcme}},
					secret: map[string]string{"link": token, "report_link": token},
				},
			} {
				_, err := w.Now(ctx, m.kind, m.about, m.secret)
				if c.want == "" {
					require.NoError(t, err)
				} else {
					errs = append(errs, fmt.Sprintf("%v %+v", err, *tellingRefused(t, err, c.want)))
				}
				mail := tellingNext(t, given)
				assert.Equal(t, m.about.Typed, mail.To)
				for _, secret := range m.secret {
					assert.Contains(t, mail.Text, secret, "the mail itself has it")
				}
			}

			traced := spans()
			assert.Equal(t, 2, strings.Count(traced, "email.Send:"))
			if c.line != "" {
				assert.Equal(t, 2, w.lines.FilterMessage(c.line).Len())
			}
			for where, text := range map[string]string{
				"a span": traced, "a log line": tellingLines(w.lines), "an error": strings.Join(errs, "\n"),
				"an event": fmt.Sprintf("%+v", w.events.wrote),
			} {
				for _, secret := range []string{code, token, somebody, invited} {
					assert.NotContains(t, strings.ToLower(text), strings.ToLower(secret), where)
				}
			}
			assert.Empty(t, w.holding(ctx, code, token, somebody, invited))

			kept := w.messages(ctx)
			if c.want != "" {
				assert.Empty(t, kept, "what did not go has no row")
				return
			}
			require.Len(t, kept, 2)
			var digests [][]byte
			for _, m := range kept {
				assert.Empty(t, m.ToAddress)
				assert.NotZero(t, m.SentAtMs)
				digests = append(digests, m.ToDigest)
			}
			projectID := identity.ProjectOf(ctx).ID
			assert.ElementsMatch(t, [][]byte{messageDigest(w.Key, projectID, somebody), messageDigest(w.Key, projectID, invited)}, digests)
			assert.Equal(t, []string{"outgoing_messages"}, w.holding(ctx, kept[0].ID), "what is in a row is found")
		})
	}
}

// tellingNews is one way a kind of news is told, and who gets it: before is while Alice is in Acme by her address
// there, and after is once Acme has taken that address back.
type tellingNews struct {
	ofAcme        bool   // it names Acme, and otherwise only Alice
	typed         string // the address that is named
	domain        bool   // everybody on Acme's domain is told
	before, after []string
}

func TestNewsGoesToTheRightMailbox(t *testing.T) {
	t.Parallel()
	const carol = "carol@acme.example"
	var (
		home = []string{tellingAliceHome}
		both = []string{tellingAliceHome, tellingAliceAcme}

		ofHers      = tellingNews{before: home, after: home}
		ofHersThere = tellingNews{ofAcme: true, before: home, after: home}
		ofAll       = tellingNews{before: both, after: home}
		ofAllThere  = tellingNews{ofAcme: true, before: both, after: home}
		ofHerPlace  = tellingNews{ofAcme: true, before: []string{tellingAliceAcme}, after: home}
		toAdmins    = tellingNews{
			ofAcme: true,
			before: []string{tellingAliceAcme, tellingBobAcme}, after: []string{tellingAliceHome, tellingBobAcme},
		}
	)
	news := map[string][]tellingNews{
		"way_added":             {ofHers},
		"way_removed":           {ofHers},
		"recovery_used":         {ofHers},
		"address_taken_back":    {ofHersThere},
		"main_address_changed":  {ofAll},
		"accounts_merged":       {ofAll},
		"account_closing":       {ofAll},
		"account_closed":        {ofAll},
		"account_released":      {ofAllThere},
		"account_release_asked": {ofAllThere},
		"non_human_key_changed": {ofHers, toAdmins},
		"program_connected":     {ofHers},
		"program_ended":         {ofHers},
		"guardian_changed":      {ofHers},
		"child_changed":         {ofHers},

		"place_ended":      {ofHerPlace},
		"place_ends_soon":  {ofHerPlace},
		"place_paused":     {ofHerPlace},
		"place_restored":   {ofHerPlace},
		"place_given":      {ofHerPlace},
		"door_closed":      {ofHerPlace},
		"address_offered":  {ofHerPlace},
		"account_reset":    {ofHerPlace},
		"program_answered": {ofHerPlace},

		"domain_claimed": {
			{ofAcme: true, domain: true, before: []string{tellingAliceAcme, tellingBobAcme}, after: []string{tellingBobAcme}},
		},
		"directory_waits": {{ofAcme: true, typed: carol, before: []string{carol}, after: []string{carol}}},

		"staff_acted":         {toAdmins},
		"break_glass_used":    {toAdmins},
		"sign_in_changed":     {toAdmins},
		"sign_in_failing":     {toAdmins},
		"sign_in_ending":      {toAdmins},
		"invitations_held":    {toAdmins},
		"invitation_reported": {toAdmins},
		"directory_held":      {toAdmins},
		"member_left":         {toAdmins},
		"rule_changed":        {toAdmins},
		"guests_paused":       {toAdmins},
		"release_asked":       {toAdmins},
		"program_asked":       {toAdmins},
		// Alice is who asks, so she is not told.
		"help_asked": {{ofAcme: true, before: []string{tellingBobAcme}, after: []string{tellingBobAcme}}},
	}
	var kinds []string
	for kind, what := range identity.Kinds {
		if what.GoesTo != identity.ToTyped {
			kinds = append(kinds, kind)
		}
	}
	require.ElementsMatch(t, kinds, slices.Collect(maps.Keys(news)), "each kind of news has a line here that says who gets it")

	for _, own := range []string{"any", ownPublicMail} {
		t.Run("where a person's own addresses are "+own, func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			ctx = tellingLook(ctx, func(p *identity.Project) { p.Ways.OwnAddresses = own })
			acme, alice, _ := w.acme(ctx)

			tell := func(when, kind string, i int, n tellingNews) (told []string) {
				about := identity.Told{
					EventID: fmt.Sprintf("%s/%s/%d", when, kind, i), UserID: alice, Typed: n.typed,
					Fields: map[string]string{
						"what": "passkey", "who": tellingBobAcme, "address": tellingAliceAcme, "role": "member", "count": "3",
						"program": "Reports", "service": "Notes", "guardian": "Bob", "child": "Robin", "until": "1709251200000",
					},
				}
				if n.ofAcme {
					about.TenantID = acme
				}
				require.NoError(t, w.DB.InTx(ctx, func(ctx context.Context) error {
					if n.domain {
						return w.TellDomain(ctx, kind, "acme.example", about)
					}
					return w.Tell(ctx, kind, about)
				}), "%s %s", kind, when)
				for _, m := range w.messages(ctx) {
					if m.EventID == about.EventID {
						assert.Equal(t, kind, m.Kind)
						told = append(told, m.ToAddress)
					}
				}
				return told
			}
			for kind, ways := range news {
				for i, n := range ways {
					assert.ElementsMatch(t, n.before, tell("before", kind, i, n), "%s, while she is there by her address", kind)
				}
			}
			w.exec(ctx, `UPDATE identifiers SET state = 'taken_back', taken_back_at_ms = $2, taken_back_by_tenant_id = $3, taken_back_reason = 'address' WHERE id = $1`,
				tellingID(ctx, tellingAliceAcme), w.now(), acme)
			for kind, ways := range news {
				for i, n := range ways {
					assert.ElementsMatch(t, n.after, tell("after", kind, i, n), "%s, once her address there was taken back", kind)
				}
			}
		})
	}
}

func TestAfterACrashItIsStillTold(t *testing.T) {
	t.Parallel()
	const claiming, writing = "UPDATE outgoing_messages AS m", "SET sent_at_ms"
	for name, c := range map[string]struct {
		last    string // the statement the server is gone at
		fate    storetest.Fate
		telling bool // it is gone while it writes the change, and otherwise while it sends
		taken   int  // how many messages the relay has by then
	}{
		"after the change is committed, and before anybody is woken": {last: "commit", fate: storetest.Unanswered, telling: true},
		"after the claim": {last: claiming, fate: storetest.Answered},
		"after the relay's yes, before it is written": {last: writing, fate: storetest.Lost, taken: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cut := &storetest.Cut{}
			w, ctx := newTellingWorld(t, tellingConns, cut.Into)
			w.live(ctx)
			alice := w.person(ctx, "Alice", tellingAliceHome)
			tell := func() error {
				return w.tellIn(ctx, "way_added", identity.Told{EventID: "event", UserID: alice, Fields: map[string]string{"what": "passkey"}})
			}
			if c.telling {
				tellingDies(cut, c.last, c.fate)
				require.Error(t, tell())
				assert.Empty(t, w.woken())
			} else {
				require.NoError(t, tell())
				tellingDies(cut, c.last, c.fate)
				_, err := w.Send(ctx)
				require.Error(t, err)
			}
			cut.When(nil)
			assert.Equal(t, c.taken, w.relay.tries())
			waiting := w.messages(ctx)
			require.Len(t, waiting, 1)
			assert.Zero(t, waiting[0].SentAtMs)
			id := waiting[0].ID

			next := w.another()
			if !c.telling {
				sent, err := next.Send(ctx)
				require.NoError(t, err)
				assert.Zero(t, sent, "the lease of the one that is gone has not ended")
				w.clock.Add(leaseFor.Milliseconds())
			}
			given := w.relay.tells(nil)
			stop := next.runs()
			assert.Equal(t, id, tellingNext(t, given).ID)
			stop()
			assert.Equal(t, slices.Repeat([]string{id}, c.taken+1), w.relay.ids())
			went, waits := w.split(ctx)
			assert.Equal(t, []string{id}, went)
			assert.Empty(t, waits)
		})
	}

	// sendsTwo asserts that Alice's two addresses have one message each, and that each leaves once.
	sendsTwo := func(ctx context.Context, t *testing.T, w *tellingWorld) {
		t.Helper()
		assert.ElementsMatch(t, []string{"account_closed to " + tellingAliceHome, "account_closed to " + tellingAliceAcme}, w.told(ctx))
		sent, err := w.Send(ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, sent)
		sent, err = w.Send(ctx)
		require.NoError(t, err)
		assert.Zero(t, sent)
	}
	t.Run("a request that is made again tells once", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		w, ctx := newTellingWorld(t, cut.Into)
		closed := identity.Told{EventID: "event", UserID: w.person(ctx, "Alice", tellingAliceHome, tellingAliceAcme)}
		tellingDies(cut, "commit", storetest.Unanswered)
		require.Error(t, w.tellIn(ctx, "account_closed", closed), "whoever asked does not know that it was done")
		cut.When(nil)
		require.NoError(t, w.tellIn(ctx, "account_closed", closed))
		sendsTwo(ctx, t, w)
	})
	t.Run("two servers that tell of one event tell once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		closed := identity.Told{EventID: "event", UserID: w.person(ctx, "Alice", tellingAliceHome, tellingAliceAcme)}
		require.NoError(t, tellingAtOnce([]*tellingWorld{w, w.another()}, func(server *tellingWorld) error {
			return server.tellIn(ctx, "account_closed", closed)
		}))
		sendsTwo(ctx, t, w)
	})
	t.Run("a change that is not kept tells nobody", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		w, ctx := newTellingWorld(t, cut.Into)
		closed := identity.Told{UserID: w.person(ctx, "Alice", tellingAliceHome)}
		require.ErrorIs(t, w.DB.InTx(ctx, func(ctx context.Context) error {
			if err := w.Tell(ctx, "account_closed", closed); err != nil {
				return err
			}
			return errTelling
		}), errTelling)
		tellingDies(cut, "commit", storetest.Lost)
		require.Error(t, w.tellIn(ctx, "account_closed", closed))
		cut.When(nil)

		assert.Empty(t, w.woken())
		assert.Empty(t, w.messages(ctx))
		sent, err := w.another().Send(ctx)
		require.NoError(t, err)
		assert.Zero(t, sent)
		assert.Zero(t, w.relay.tries())
	})
}
