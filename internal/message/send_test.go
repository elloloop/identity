package message

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/email"
)

// tellingSoon is how long a test waits for what happens at once. It is shorter than lookForWaiting, so a message that
// arrives in that time was sent as it was written and not by the next look at every project.
const tellingSoon = 5 * time.Second

func tellingConns(c *pgxpool.Config) { c.MaxConns = 12 }

// write keeps n messages of no event that wait from now on, each to an address of its own, and returns their ids.
func (w *tellingWorld) write(ctx context.Context, n int, change ...func(*identity.Outgoing)) []string {
	w.t.Helper()
	projectID, ids := identity.ProjectOf(ctx).ID, make([]string, n)
	for i := range n {
		address := "holder" + strconv.Itoa(i) + "@mail.example"
		m := identity.Outgoing{
			ID: identity.NewID(), ProjectID: projectID, Kind: "way_added", Channel: byMail, ToAddress: address,
			ToDigest: messageDigest(w.Key, projectID, address), ToDomain: "mail.example", Fields: json.RawMessage(`{"what":"passkey"}`),
			CreatedAtMs: w.now(), NextTryAtMs: w.now(),
		}
		for _, c := range change {
			c(&m)
		}
		added, err := w.Outgoing.Add(ctx, m)
		require.NoError(w.t, err)
		require.True(w.t, added)
		ids[i] = m.ID
	}
	return ids
}

// claimed writes one message and claims it, as a server that is about to send it does.
func (w *tellingWorld) claimed(ctx context.Context, change ...func(*identity.Outgoing)) identity.Outgoing {
	w.t.Helper()
	w.write(ctx, 1, change...)
	claimed, err := w.Outgoing.Claim(ctx, identity.ProjectOf(ctx).ID, w.now(), w.now()+leaseFor.Milliseconds(), 1)
	require.NoError(w.t, err)
	require.Len(w.t, claimed, 1)
	return claimed[0]
}

// split are the ids of the messages that went and of those that wait.
func (w *tellingWorld) split(ctx context.Context) (went, waiting []string) {
	w.t.Helper()
	for _, m := range w.messages(ctx) {
		if m.SentAtMs > 0 {
			went = append(went, m.ID)
		} else {
			waiting = append(waiting, m.ID)
		}
	}
	return went, waiting
}

// ids are the ids of the messages the relay said yes to, in their order.
func (r *tellingRelay) ids() []string {
	took := r.took()
	ids := make([]string, len(took))
	for i, m := range took {
		ids[i] = m.ID
	}
	return ids
}

// tells makes the relay say what it was given, each time before it answers with answer, or takes it where that is nil.
func (r *tellingRelay) tells(answer func(ctx context.Context, m email.Message) error) <-chan email.Message {
	given := make(chan email.Message, 64)
	r.answers(func(ctx context.Context, m email.Message) error {
		given <- m
		if answer == nil {
			return nil
		}
		return answer(ctx, m)
	})
	return given
}

// tellingNext is what arrives next.
func tellingNext(t *testing.T, given <-chan email.Message) email.Message {
	t.Helper()
	select {
	case m := <-given:
		return m
	case <-time.After(tellingSoon):
		require.Fail(t, "no message arrived")
		return email.Message{}
	}
}

// runs starts Run, and returns the function that stops it and waits until it has returned.
func (w *tellingWorld) runs() (stop func()) {
	w.t.Helper()
	ctx, end := context.WithCancel(w.t.Context())
	returned := make(chan error, 1)
	go func() { returned <- w.Run(ctx) }()
	stop = sync.OnceFunc(func() {
		end()
		select {
		case err := <-returned:
			assert.NoError(w.t, err)
		case <-time.After(tellingSoon):
			assert.Fail(w.t, "Run did not return")
		}
	})
	w.t.Cleanup(stop)
	return stop
}

func TestSend(t *testing.T) {
	t.Parallel()
	t.Run("ten leave in one call, and never more at once than the relay is asked to take", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		var (
			mu          sync.Mutex
			under, most int
		)
		w.relay.answers(func(context.Context, email.Message) error {
			mu.Lock()
			under++
			most = max(most, under)
			mu.Unlock()
			defer func() {
				mu.Lock()
				under--
				mu.Unlock()
			}()
			return nil
		})
		ids := w.write(ctx, 10)
		sent, err := w.Send(ctx)
		require.NoError(t, err)
		assert.Equal(t, 10, sent)
		assert.ElementsMatch(t, ids, w.relay.ids())
		went, waiting := w.split(ctx)
		assert.ElementsMatch(t, ids, went)
		assert.Empty(t, waiting)
		assert.LessOrEqual(t, most, atOnce)
		assert.Equal(t, map[string]int64{"way_added sent host": 10}, w.messagesCounted(ctx))

		sent, err = w.Send(ctx)
		require.NoError(t, err)
		assert.Zero(t, sent, "nothing is left")
		assert.Equal(t, 10, w.relay.tries())
	})
	t.Run("two servers at once send each message once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		ids := w.write(ctx, 40)
		var (
			servers sync.WaitGroup
			start   = make(chan struct{})
			sent    [2]int
			errs    [2]error
		)
		for i, server := range []*tellingWorld{w, w.another()} {
			servers.Go(func() {
				<-start
				sent[i], errs[i] = server.Send(ctx)
			})
		}
		close(start)
		servers.Wait()
		require.NoError(t, errors.Join(errs[:]...))
		assert.Equal(t, 40, sent[0]+sent[1])
		assert.ElementsMatch(t, ids, w.relay.ids())
	})
	t.Run("a relay that is down gets three tries, and what waits leaves when it is back", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		ids := w.write(ctx, 10)
		w.relay.refuses(errTelling)
		sent, err := w.Send(ctx)
		require.NoError(t, err, "a refusal of the relay is no error")
		assert.Zero(t, sent)
		assert.Equal(t, 3, w.relay.tries())
		tried := 0
		for _, m := range w.messages(ctx) {
			assert.Zero(t, m.SentAtMs)
			if m.Tries > 0 {
				tried++
				assert.Equal(t, tellingStart+firstWait.Milliseconds(), m.NextTryAtMs)
			}
		}
		assert.Equal(t, 3, tried)

		w.relay.refuses(nil)
		sent, err = w.Send(ctx)
		require.NoError(t, err)
		assert.Equal(t, 7, sent, "what was not tried goes at once")
		w.clock.Add(firstWait.Milliseconds())
		sent, err = w.Send(ctx)
		require.NoError(t, err)
		assert.Equal(t, 3, sent, "and the others a minute later")
		assert.ElementsMatch(t, ids, w.relay.ids())
	})
	t.Run("one message that panics while it is drawn does not stop the others", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		ids := w.write(ctx, 6)
		w.words.fail = func(m identity.Outgoing) error {
			if m.ID == ids[2] {
				panic("no words for " + m.ToAddress)
			}
			return nil
		}
		sent, err := w.Send(ctx)
		require.NoError(t, err)
		assert.Equal(t, 5, sent)
		_, waiting := w.split(ctx)
		assert.Equal(t, []string{ids[2]}, waiting)
		for _, m := range w.messages(ctx) {
			if m.ID == ids[2] {
				assert.Equal(t, tellingStart+firstWait.Milliseconds(), m.NextTryAtMs, "it is tried again")
			}
		}
		assert.Len(t, w.lines.FilterMessage("message_send_panic").All(), 1)
		assert.NotContains(t, tellingLines(w.lines), "holder2@")
	})
	t.Run("stopped in the middle, what the relay took is kept as sent", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		w.write(ctx, 10)
		running, stop := context.WithCancel(ctx)
		w.relay.answers(func(context.Context, email.Message) error { stop(); return nil })
		sent, err := w.Send(running)
		require.NoError(t, err)
		went, waiting := w.split(ctx)
		assert.Len(t, went, sent)
		assert.ElementsMatch(t, w.relay.ids(), went)
		assert.NotEmpty(t, went)
		assert.NotEmpty(t, waiting, "no more is claimed")
		for _, m := range w.messages(ctx) {
			if slices.Contains(waiting, m.ID) {
				assert.Zero(t, m.Tries)
				assert.Equal(t, tellingStart, m.NextTryAtMs, "another server takes it at once")
			}
		}
	})
	t.Run("with no address to send under nothing is claimed", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.write(ctx, 2)
		sent, err := w.Send(tellingLook(ctx, tellingOwnSender))
		require.NoError(t, err)
		assert.Zero(t, sent)
		for _, m := range w.messages(ctx) {
			assert.Zero(t, m.Tries)
		}
		sent, err = w.Send(ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, sent)
	})
	t.Run("the messages of another project stay", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		elsewhere := tellingLook(storetest.Project(t, w.DB), nil)
		w.write(ctx, 1)
		ids := w.write(elsewhere, 1)
		sent, err := w.Send(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, sent)
		_, waiting := w.split(elsewhere)
		assert.Equal(t, ids, waiting)
	})
	t.Run("what the database says is an error", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		w, ctx := newTellingWorld(t, cut.Into)
		w.write(ctx, 1)
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "UPDATE outgoing_messages AS m") {
				return storetest.Lost
			}
			return storetest.Answered
		})
		_, err := w.Send(ctx)
		require.Error(t, err)
		assert.Zero(t, w.relay.tries())
	})
}

func TestSendOne(t *testing.T) {
	t.Parallel()
	news := func(ctx context.Context) func(*identity.Outgoing) {
		return func(m *identity.Outgoing) {
			m.Kind, m.UserID, m.ToAddress, m.Fields = "place_ended", tellingID(ctx, "Alice"), tellingAliceAcme, json.RawMessage(`{"tenant":"Acme"}`)
			m.ToDigest = messageDigest([]byte(tellingKey), m.ProjectID, m.ToAddress)
		}
	}
	never := func(ctx context.Context) func(*identity.Outgoing) {
		return func(m *identity.Outgoing) {
			news(ctx)(m)
			m.Kind, m.Fields = "way_added", json.RawMessage(`{"what":"passkey"}`)
		}
	}

	for name, c := range map[string]struct {
		message func(ctx context.Context) func(*identity.Outgoing)
		before  func(ctx context.Context, w *tellingWorld)
		look    func(*identity.Project) // as it is when the message is sent
		want    result
		why     string // of a message that is dropped
		tries   int    // how often the relay is asked
	}{
		"taken": {message: news, want: taken, tries: 1},
		"its kind was stopped meanwhile": {
			message: news, look: func(p *identity.Project) { p.Look.Stopped = []string{"place_ended"} }, want: dropped, why: "stopped",
		},
		"its kind is one that is no longer listed": {
			message: func(context.Context) func(*identity.Outgoing) {
				return func(m *identity.Outgoing) { m.Kind = "way_renamed" }
			},
			want: dropped, why: "unlisted",
		},
		"mail came back meanwhile": {
			message: news, before: func(ctx context.Context, w *tellingWorld) { w.reported(ctx, tellingAliceAcme, Bounced) }, want: dropped, why: Bounced,
		},
		"mail came back, and the news is never stopped": {
			message: never, before: func(ctx context.Context, w *tellingWorld) { w.reported(ctx, tellingAliceAcme, Bounced) }, want: taken, tries: 1,
		},
		"mail came back and it is over": {
			message: news,
			before: func(ctx context.Context, w *tellingWorld) {
				w.reported(ctx, tellingAliceAcme, Bounced)
				w.clock.Add(tellingDay)
			},
			want: taken, tries: 1,
		},
		"unwanted": {
			message: news, before: func(ctx context.Context, w *tellingWorld) { w.reported(ctx, tellingAliceAcme, Complained) },
			want: dropped, why: Complained,
		},
		"unwanted, and signed in since": {
			message: news,
			before: func(ctx context.Context, w *tellingWorld) {
				w.reported(ctx, tellingAliceAcme, Complained)
				w.exec(ctx, `UPDATE users SET last_login_at_ms = $2 WHERE id = $1`, tellingID(ctx, "Alice"), tellingStart+1)
			},
			want: taken, tries: 1,
		},
		"unwanted, and the news is never stopped": {
			message: never, before: func(ctx context.Context, w *tellingWorld) { w.reported(ctx, tellingAliceAcme, Complained) },
			want: taken, tries: 1,
		},
		"no such mailbox": {
			message: never,
			before:  func(_ context.Context, w *tellingWorld) { w.relay.refuses(errors.Join(errTelling, email.ErrNoMailbox)) },
			want:    dropped, why: "no_mailbox", tries: 1,
		},
		"a relay that is down": {
			message: news, before: func(_ context.Context, w *tellingWorld) { w.relay.refuses(errTelling) }, want: waits, tries: 1,
		},
		"words that cannot be drawn": {
			message: news,
			before: func(_ context.Context, w *tellingWorld) {
				w.words.fail = func(identity.Outgoing) error { return errTelling }
			},
			want: waits,
		},
		"no address to send under any more": {message: news, look: tellingOwnSender, want: waits},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			w.acme(ctx)
			m := w.claimed(ctx, c.message(ctx))
			if c.before != nil {
				c.before(ctx, w)
			}
			ctx = tellingLook(ctx, c.look)
			got, err := w.sendOne(ctx, m)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
			assert.Equal(t, c.tries, w.relay.tries())
			assert.NotContains(t, tellingLines(w.lines), "@")

			rows, counted := w.messages(ctx), w.messagesCounted(ctx)
			switch c.want {
			case taken:
				require.Len(t, rows, 1)
				assert.Equal(t, w.now(), rows[0].SentAtMs)
				assert.Equal(t, "Acme <"+tellingHost+">", rows[0].SentFrom)
				assert.Equal(t, "en", rows[0].Language)
				assert.Empty(t, rows[0].ToAddress, "whose address it was goes with it")
				assert.Empty(t, tellingFields(t, rows[0]), "and so does whom its words named")
				assert.Equal(t, map[string]int64{m.Kind + " sent host": 1}, counted)
				assert.Equal(t, []string{m.ID}, w.relay.ids())
			case dropped:
				assert.Empty(t, rows)
				assert.Equal(t, map[string]int64{m.Kind + " dropped host": 1}, counted)
				lines := w.lines.FilterMessage("message_dropped").All()
				require.Len(t, lines, 1)
				assert.Equal(t, c.why, lines[0].ContextMap()["why"])
			case waits:
				require.Len(t, rows, 1)
				assert.Zero(t, rows[0].SentAtMs)
				assert.Equal(t, w.now()+firstWait.Milliseconds(), rows[0].NextTryAtMs)
				assert.Empty(t, counted)
			}
		})
	}

	t.Run("no such mailbox is kept against the address and told", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		_, alice, _ := w.acme(ctx)
		w.relay.refuses(email.ErrNoMailbox)
		_, err := w.sendOne(ctx, w.claimed(ctx, never(ctx)))
		require.NoError(t, err)
		bad := w.known(ctx, tellingAliceAcme)
		require.NotNil(t, bad)
		assert.Equal(t, Bounced, bad.Reason)
		require.Len(t, w.events.wrote, 1)
		assert.Equal(t, "address.unreachable", w.events.wrote[0].Type)
		assert.Equal(t, alice, w.events.wrote[0].UserID)
	})
	t.Run("where that cannot be kept, the message stays", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.acme(ctx)
		w.relay.refuses(email.ErrNoMailbox)
		w.events.err = errTelling
		_, err := w.sendOne(ctx, w.claimed(ctx, never(ctx)))
		require.ErrorIs(t, err, errTelling)
		assert.Len(t, w.messages(ctx), 1)
		assert.Nil(t, w.known(ctx, tellingAliceAcme))
	})
	t.Run("one the relay cannot take at all is dropped, and an error in the log", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.acme(ctx)
		w.relay.refuses(errors.Join(email.ErrInvalidMessage, errors.New("to: "+tellingAliceAcme)))
		got, err := w.sendOne(ctx, w.claimed(ctx, news(ctx)))
		require.NoError(t, err)
		assert.Equal(t, dropped, got)
		assert.Empty(t, w.messages(ctx))
		assert.Len(t, w.lines.FilterMessage("message_invalid").All(), 1)
		assert.NotContains(t, tellingLines(w.lines), "@")
		assert.Equal(t, map[string]int64{"place_ended dropped host": 1}, w.messagesCounted(ctx))
	})
	t.Run("each wait is twice the one before", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.acme(ctx)
		w.relay.refuses(errTelling)
		m := w.claimed(ctx, news(ctx))
		m.Tries = 0
		for _, minutes := range []int64{1, 2, 4, 8, 16, 32, 60, 60} {
			m.Tries++
			_, err := w.sendOne(ctx, m)
			require.NoError(t, err)
			assert.Equal(t, tellingStart+minutes*time.Minute.Milliseconds(), w.messages(ctx)[0].NextTryAtMs, "after try %d", m.Tries)
		}
	})
	t.Run("the project's own address became ready between writing and sending", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.acme(ctx)
		m := w.claimed(ctx, news(ctx))
		w.sender(ctx, SenderReady)
		w.relay.route = FromProject
		ctx = tellingLook(ctx, tellingOwnSender)
		got, err := w.sendOne(ctx, m)
		require.NoError(t, err)
		assert.Equal(t, taken, got)
		assert.Equal(t, "Acme <"+tellingSender+">", w.relay.took()[0].From)
		assert.Equal(t, "Acme <"+tellingSender+">", w.messages(ctx)[0].SentFrom)
		assert.Equal(t, map[string]int64{"place_ended sent project": 1}, w.messagesCounted(ctx))
	})
	t.Run("the relay hangs", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			relay := &tellingRelay{answer: func(ctx context.Context, _ email.Message) error {
				<-ctx.Done()
				return ctx.Err()
			}}
			began := time.Now()
			require.ErrorIs(t, New(Deps{Mail: relay}).hand(t.Context(), email.Message{}), context.DeadlineExceeded)
			assert.Equal(t, relayTakes, time.Since(began))
			assert.Less(t, relayTakes, leaseFor, "no other server has it by then")
		})
	})
}

func TestLetter(t *testing.T) {
	t.Parallel()
	m := identity.Outgoing{
		ID: "one", ProjectID: "project", Kind: "place_ended", Channel: byMail, EventID: "event", UserID: "alice", TenantID: "acme",
		ToAddress: tellingAliceAcme, Language: "de", SentFrom: tellingSender,
	}
	d := identity.Drawn{
		From: "Acme <" + tellingSender + ">", ReplyTo: "help@acme.example", Subject: "Your place", Text: "It ended.", HTML: "<p>It ended.</p>",
		Language: "fr",
	}
	want := email.Message{
		ID: "one", Kind: "place_ended", Language: "fr", To: tellingAliceAcme, From: "Acme <" + tellingSender + ">",
		ReplyTo: "help@acme.example", Subject: "Your place", Text: "It ended.", HTML: "<p>It ended.</p>",
	}
	assert.Equal(t, want, letter(m, d), "in the language it was drawn in")

	d.ReplyTo, want.ReplyTo = "", ""
	assert.Equal(t, want, letter(m, d), "with no address to answer to")
}

func TestRunSendsWhatWaits(t *testing.T) {
	t.Parallel()
	passkey := map[string]string{"what": "passkey"}

	t.Run("what is written while it runs leaves at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		_, alice, _ := w.acme(ctx)
		w.Projects = tellingProjects{live: []identity.Project{identity.ProjectOf(ctx)}}
		given := w.relay.tells(nil)
		first := w.write(ctx, 1)
		stop := w.runs()
		assert.Equal(t, first[0], tellingNext(t, given).ID, "what waited before it began leaves too")

		require.NoError(t, w.tellIn(ctx, "way_added", identity.Told{EventID: "event", UserID: alice, Fields: passkey}))
		assert.Equal(t, tellingAliceHome, tellingNext(t, given).To)
		stop()
		_, waiting := w.split(ctx)
		assert.Empty(t, waiting)
	})
	t.Run("how long the oldest has waited is reported each time", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		projectID := identity.ProjectOf(ctx).ID
		w.Projects = tellingProjects{live: []identity.Project{identity.ProjectOf(ctx)}}
		w.write(ctx, 1)
		w.clock.Add(90 * time.Second.Milliseconds())
		w.relay.refuses(errTelling)
		w.sendFor(t.Context(), projectID)
		assert.Equal(t, map[string]int64{"project=" + projectID: 90}, w.counted("identity_messages_oldest_waiting_seconds"))

		w.relay.refuses(nil)
		w.clock.Add(firstWait.Milliseconds())
		w.sendFor(t.Context(), projectID)
		assert.Equal(t, map[string]int64{"project=" + projectID: 0}, w.counted("identity_messages_oldest_waiting_seconds"))
	})
	t.Run("what is written while the relay is busy leaves right after", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		_, alice, _ := w.acme(ctx)
		w.Projects = tellingProjects{live: []identity.Project{identity.ProjectOf(ctx)}}
		answer := make(chan struct{})
		given := w.relay.tells(func(context.Context, email.Message) error { <-answer; return nil })
		w.write(ctx, 1)
		stop := w.runs()
		tellingNext(t, given)
		require.NoError(t, w.tellIn(ctx, "way_added", identity.Told{EventID: "event", UserID: alice, Fields: passkey}))
		close(answer)
		assert.Equal(t, tellingAliceHome, tellingNext(t, given).To)
		stop()
	})
	t.Run("what a server that died had claimed leaves after its lease", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		m := w.claimed(ctx)
		w.clock.Add(leaseFor.Milliseconds())
		next := w.another()
		next.Projects = tellingProjects{live: []identity.Project{identity.ProjectOf(ctx)}}
		given := w.relay.tells(nil)
		stop := next.runs()
		assert.Equal(t, m.ID, tellingNext(t, given).ID)
		stop()
		assert.Equal(t, []string{m.ID}, w.relay.ids())
	})
	for name, with := range map[string]func() error{
		"an error": func() error { return errTelling },
		"a panic":  func() error { panic("no such setting") },
	} {
		t.Run(name+" in one project does not stop another", func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t, tellingConns)
			broken := tellingLook(storetest.Project(t, w.DB), nil)
			w.Projects = tellingProjects{
				live: []identity.Project{identity.ProjectOf(broken), identity.ProjectOf(ctx)},
				with: func(projectID string) error {
					if projectID == identity.ProjectOf(broken).ID {
						return with()
					}
					return nil
				},
			}
			w.write(broken, 1)
			ids := w.write(ctx, 1)
			given := w.relay.tells(nil)
			stop := w.runs()
			assert.Equal(t, ids[0], tellingNext(t, given).ID)
			stop()
			assert.Equal(t, ids, w.relay.ids())
			lines := slices.Concat(w.lines.FilterMessage("messages_not_sent").All(), w.lines.FilterMessage("messages_panic").All())
			require.NotEmpty(t, lines)
			for _, line := range lines {
				assert.Equal(t, identity.ProjectOf(broken).ID, line.ContextMap()["project_id"])
			}
		})
	}
	t.Run("it does not return before the message under way is kept as sent", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t, tellingConns)
		w.Projects = tellingProjects{live: []identity.Project{identity.ProjectOf(ctx)}}
		answer := make(chan struct{})
		given := w.relay.tells(func(context.Context, email.Message) error { <-answer; return nil })
		ids := w.write(ctx, 1)

		running, end := context.WithCancel(t.Context())
		defer end()
		returned := make(chan error, 1)
		go func() { returned <- w.Run(running) }()
		tellingNext(t, given)
		end()
		select {
		case err := <-returned:
			require.Fail(t, "it returned while the relay had a message", "it said %v", err)
		default:
		}
		close(answer)
		select {
		case err := <-returned:
			require.NoError(t, err)
		case <-time.After(tellingSoon):
			require.Fail(t, "it did not return")
		}
		went, _ := w.split(ctx)
		assert.Equal(t, ids, went)
		assert.Empty(t, w.lines.FilterMessage("messages_not_sent").All(), "a server that stops is no error")
	})
	t.Run("asking for a project never waits", func(t *testing.T) {
		t.Parallel()
		s := New(Deps{})
		for range 2 * cap(s.due) {
			s.wake("project")
		}
		assert.Len(t, s.due, cap(s.due))
	})
}

func TestSweepOutgoing(t *testing.T) {
	t.Parallel()
	sentAt := func(atMs int64) func(*identity.Outgoing) {
		return func(m *identity.Outgoing) { m.CreatedAtMs, m.SentAtMs, m.ToAddress = atMs, atMs, "" }
	}
	writtenAt := func(atMs int64) func(*identity.Outgoing) {
		return func(m *identity.Outgoing) { m.CreatedAtMs, m.UserID, m.Tries = atMs, "alice", 40 }
	}

	t.Run("what was sent long ago, and what nobody took", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		elsewhere := storetest.Project(t, w.DB)
		w.write(ctx, 1, sentAt(tellingStart-30*tellingDay-1))
		stay := w.write(ctx, 1, sentAt(tellingStart-30*tellingDay))
		lost := w.write(ctx, 1, writtenAt(tellingStart-8*tellingDay))
		stay = append(stay, w.write(ctx, 1, writtenAt(tellingStart-7*tellingDay))...)
		w.write(elsewhere, 1, writtenAt(tellingStart-8*tellingDay))

		swept, err := w.SweepOutgoing(ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, swept)
		went, waiting := w.split(ctx)
		assert.ElementsMatch(t, stay, append(went, waiting...))
		assert.Len(t, w.messages(elsewhere), 1)

		lines := w.lines.FilterMessage("message_not_told").All()
		require.Len(t, lines, 1, "somebody was not told")
		assert.Equal(t, lost[0], lines[0].ContextMap()["message_id"])
		assert.Equal(t, "alice", lines[0].ContextMap()["user_id"])
		assert.Equal(t, "error", lines[0].Level.String())
		assert.NotContains(t, tellingLines(w.lines), "@")
		assert.Equal(t, map[string]int64{"way_added lost host": 1}, w.messagesCounted(ctx))

		swept, err = w.SweepOutgoing(ctx)
		require.NoError(t, err)
		assert.Zero(t, swept)
	})
	t.Run("more than one statement takes", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.exec(ctx, `
			INSERT INTO outgoing_messages (id, project_id, kind, channel, event_id, user_id, tenant_id, to_address, to_digest, to_domain,
				language, fields, sent_from, created_at_ms, next_try_at_ms, tries, sent_at_ms, outcome)
			SELECT $1::text || '/' || n, $1::text, 'way_added', 'mail', '', '', '', '', 'digest'::bytea, 'mail.example',
				'en', '{}', 'hello@host.example', 1, 1, 1, 1, ''
			FROM generate_series(1, $2::bigint) AS n`, identity.ProjectOf(ctx).ID, sweepAtOnce+1)
		swept, err := w.SweepOutgoing(ctx)
		require.NoError(t, err)
		assert.Equal(t, sweepAtOnce+1, swept)
		assert.Empty(t, w.messages(ctx))
	})
	t.Run("what the database says is an error, and nothing is counted as lost", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		w, ctx := newTellingWorld(t, cut.Into)
		w.write(ctx, 1, writtenAt(tellingStart-8*tellingDay))
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "DELETE FROM outgoing_messages") {
				return storetest.Lost
			}
			return storetest.Answered
		})
		_, err := w.SweepOutgoing(ctx)
		require.Error(t, err)
		assert.Empty(t, w.messagesCounted(ctx))
	})
}
