//go:build e2e || load

package ways

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

func TestEveryWorldStartsFromTheSameDatabase(t *testing.T) {
	t.Parallel()
	t.Run("two at once do not see each other's accounts", func(t *testing.T) {
		t.Parallel()
		one, other := New(t), New(t)
		assert.NotEqual(t, one.Database.DSN, other.Database.DSN)
		alice := one.Person("alice@example.com")
		alice.SignUp()
		assert.NotEmpty(t, one.Database.Holds("alice@example.com"))
		assert.Empty(t, other.Database.Holds("alice@example.com"))
		assert.Empty(t, other.Database.Holds(alice.ID))
	})
	t.Run("a copy has every migration and no project", func(t *testing.T) {
		t.Parallel()
		one, other := newDatabase(t, false), newDatabase(t, false)
		assert.Equal(t, 1, one.Kept("schema_migrations", "NOT dirty"))
		assert.Equal(t, worldTables(t, one), worldTables(t, other))
		assert.Contains(t, worldTables(t, one), "outgoing_messages")
		assert.Zero(t, one.Kept("projects", ""))
	})
}

// worldTables are the names of all tables of a database.
func worldTables(t *testing.T, d *Database) []string {
	t.Helper()
	var names []string
	d.ask(func(ctx context.Context, conn *pgx.Conn) error {
		all, err := tables(ctx, conn)
		for _, t := range all {
			names = append(names, t.name)
		}
		return err
	})
	return names
}

func TestAWorldHasADatabaseOfItsOwn(t *testing.T) {
	t.Parallel()
	t.Run("twenty at once", func(t *testing.T) {
		t.Parallel()
		copies := AtOnce(&World{T: t}, 20, func(int) string { return newDatabase(t, false).DSN })
		slices.Sort(copies)
		assert.Len(t, slices.Compact(copies), 20)
	})
	t.Run("it goes with its test", func(t *testing.T) {
		t.Parallel()
		var gone string
		t.Run("the test", func(t *testing.T) { gone = newDatabase(t, false).DSN })
		_, err := pgx.Connect(t.Context(), gone)
		assert.Error(t, err)
	})
	t.Run("a shared server is not stopped", func(t *testing.T) {
		t.Parallel()
		for name, change := range map[string]func(*Database){"stop": (*Database).Stop, "start": (*Database).Start} {
			own := failing(t, func(own *worldT) { change(newDatabase(own, false)) })
			assert.Contains(t, own.told(), "OwnDatabase", name)
		}
	})
	t.Run("a server of its own stops and comes back", func(t *testing.T) {
		t.Parallel()
		d := newDatabase(t, true)
		run := func(statement string) {
			d.ask(func(ctx context.Context, conn *pgx.Conn) error {
				_, err := conn.Exec(ctx, statement)
				return err
			})
		}
		run("CREATE TABLE ways_notes (words text)")
		run("INSERT INTO ways_notes VALUES ('kept')")
		address := d.DSN

		d.Stop()
		_, err := pgx.Connect(t.Context(), address)
		require.Error(t, err)

		d.Start()
		assert.Equal(t, address, d.DSN)
		assert.Equal(t, 1, d.Kept("ways_notes", "words = 'kept'"))
	})
}

func TestHoldsFindsATextAnywhere(t *testing.T) {
	t.Parallel()
	const secret = "Kept-Nowhere"
	d := newDatabase(t, false)
	d.ask(func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `CREATE TABLE ways_notes (n int, words text, body jsonb, list text[], raw bytea)`)
		if err != nil {
			return err
		}
		_, err = conn.Exec(ctx, `
			INSERT INTO ways_notes VALUES
				(1, 'a word before InWords-Found and after', NULL, NULL, NULL),
				(2, NULL, '{"deep": {"in": ["InJSON-Found"]}}', NULL, NULL),
				(3, NULL, NULL, ARRAY['one', 'InList-Found'], NULL),
				(4, NULL, NULL, NULL, 'InBytes-Found'::bytea),
				(5, $1, NULL, NULL, NULL),
				(6, NULL, NULL, NULL, decode($2, 'hex')),
				(7, 'Twice-Found', '"Twice-Found"', NULL, NULL)`,
			base64.StdEncoding.EncodeToString([]byte("InBase64-Found")), hex.EncodeToString([]byte("InHex-Found")))
		return err
	})
	tests := map[string]struct {
		text string
		in   []string
	}{
		"in a text":            {"InWords-Found", []string{"ways_notes.words"}},
		"in other letters":     {"inwords-found", []string{"ways_notes.words"}},
		"in JSON":              {"InJSON-Found", []string{"ways_notes.body"}},
		"in a list":            {"InList-Found", []string{"ways_notes.list"}},
		"in bytes":             {"InBytes-Found", []string{"ways_notes.raw"}},
		"in bytes, from hex":   {"InHex-Found", []string{"ways_notes.raw"}},
		"in base64":            {"InBase64-Found", []string{"ways_notes.words"}},
		"in more than one row": {"Twice-Found", []string{"ways_notes.body", "ways_notes.words"}},
		"in no table":          {secret, nil},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) { assert.Equal(t, test.in, d.Holds(test.text)) })
	}
	t.Run("a text that is too short", func(t *testing.T) {
		own := failing(t, func(own *worldT) { (&Database{t: own, DSN: d.DSN}).Holds("short") })
		assert.Contains(t, own.told(), "found by chance")
	})
}

func TestKeptCountsRows(t *testing.T) {
	t.Parallel()
	d := newDatabase(t, false)
	d.ask(func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `CREATE TABLE ways_empty (n int); CREATE TABLE ways_notes AS SELECT generate_series(1, 5) AS n`)
		return err
	})
	assert.Zero(t, d.Kept("ways_empty", ""))
	assert.Equal(t, 5, d.Kept("ways_notes", ""))
	assert.Equal(t, 2, d.Kept("ways_notes", "n > 3"))
	assert.Zero(t, d.Kept("ways_notes", "n > 5"))

	own := failing(t, func(own *worldT) { (&Database{t: own, DSN: d.DSN}).Kept("ways_nowhere", "") })
	assert.Contains(t, own.told(), "there is no table ways_nowhere")
}

// It runs beside no other test, as it looks at what the whole process does.
func TestAServiceStartsAndEndsWithItsWorld(t *testing.T) { //nolint:paralleltest // See above.
	w := New(t)
	n := w.nodes[0]

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+w.Product.Host+"/health", http.NoBody)
	require.NoError(t, err)
	res, err := w.transport(nil).RoundTrip(req)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	assert.Equal(t, http.StatusOK, res.StatusCode)

	laptop := w.Person("alice@example.com").SignUp()
	assert.Equal(t, w.Clock.Now().Unix(), w.Product.Reads(laptop.Access).AuthTime, "the service has another time")

	w.Events.mu.Lock()
	heard := len(w.Events.heard)
	w.Events.mu.Unlock()
	due, err := n.server.Work(t.Context())
	require.NoError(t, err)
	assert.Zero(t, heard, "an event was delivered and nobody settled")
	assert.Positive(t, due, "the event of the sign-up waits for whoever settles")

	n.end()
	for _, part := range []string{"identity/identityserver.", "identity/internal/app.", "identity/internal/event.", "identity/internal/message."} {
		assert.NotContains(t, goroutines(), part, "the service ended and still does something")
	}
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		var others int
		err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()`).Scan(&others)
		assert.Zero(t, others, "connections are still open")
		return err
	})
}

func TestRestartKeepsWhatWasCommitted(t *testing.T) {
	t.Parallel()
	w := New(t)
	bob := w.Person("bob@example.com")
	acme := w.Company("Acme", bob, "acme.example")
	laptop := w.Person("alice@example.com").SignUp()

	t.Run("a session renews", func(t *testing.T) {
		old := w.running()[0]
		w.Restart()
		assert.NotContains(t, w.running(), old)
		assert.Len(t, w.running(), 1)
		laptop.Renew()
		laptop.Works()
	})
	t.Run("mail that waits is sent once", func(t *testing.T) {
		admin := acme.Admin()
		Do(w, admin.CreateTenantInvitation, &pb.CreateTenantInvitationRequest{TenantId: acme.ID, Email: "carol@example.com"})
		w.Restart()
		w.Settle()
		w.Settle()
		assert.Len(t, w.Post.To("carol@example.com"), 1)
	})
	t.Run("a call under way is answered, or never came", func(t *testing.T) {
		const calls = 20
		refusals := AtOnce(w, calls+1, func(i int) *Refusal {
			if i == calls {
				w.Restart()
				return nil
			}
			_, refused := Try(w, laptop.ListIdentifiers, &pb.ListIdentifiersRequest{})
			return refused
		})
		for _, refused := range refusals {
			if refused != nil {
				assert.Equal(t, connect.CodeUnavailable, refused.Code, "%s", refused.Says)
				assert.Empty(t, refused.Reason)
			}
		}
		laptop.Works()
	})
}

func TestCallsGoToEveryServerInTurn(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		servers, calls int
		want           map[string]int
	}{
		"one server":         {1, 3, map[string]int{"0": 3}},
		"three servers":      {3, 6, map[string]int{"0": 2, "1": 2, "2": 2}},
		"a hundred at once":  {4, 100, map[string]int{"0": 25, "1": 25, "2": 25, "3": 25}},
		"fewer than servers": {3, 2, map[string]int{"0": 1, "1": 1}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := worldOf(t, test.servers, map[string]worldAnswer{"project": {config: "{}"}})
			calls := worldClient(w, "auth.harbour.example", nil)
			served := map[string]int{}
			for _, by := range AtOnce(w, test.calls, func(int) string {
				res, err := calls.GetProjectConfig(t.Context(), connect.NewRequest(worldAsks("project")))
				if err != nil {
					return err.Error()
				}
				return res.Header().Get(worldServedBy)
			}) {
				served[by]++
			}
			assert.Equal(t, test.want, served)
		})
	}
}

func TestACallCarriesWhereItComesFrom(t *testing.T) {
	t.Parallel()
	w := &World{T: t, Log: newLog(t)}
	came := make(chan *http.Request, 1)
	w.nodes = []*Node{worldNode(t, w, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		came <- r.Clone(r.Context())
		rw.Header().Set("Set-Cookie", "of="+r.UserAgent())
		rw.WriteHeader(http.StatusTeapot)
	}))}
	call := func(t *testing.T, d *Device, host string) *http.Request {
		t.Helper()
		r := connect.NewRequest(worldAsks("project"))
		if host != "" {
			r.Header().Set("Host", host)
		}
		_, err := worldClient(w, "auth.harbour.example", d).GetProjectConfig(t.Context(), r)
		require.Error(t, err)
		return <-came
	}
	laptop := &Device{Name: "Laptop", Network: "198.51.100.7", Language: "de"}
	phone := &Device{Name: "Phone", Network: "198.51.100.8", Language: "en"}

	t.Run("the product's host", func(t *testing.T) {
		assert.Equal(t, "auth.harbour.example", call(t, laptop, "").Host)
	})
	t.Run("another host", func(t *testing.T) {
		assert.Equal(t, "signin.acme.example", call(t, laptop, "signin.acme.example").Host)
	})
	t.Run("a network, a language and a name of its own", func(t *testing.T) {
		for _, d := range []*Device{laptop, phone} {
			got := call(t, d, "")
			assert.Equal(t, []string{d.Network}, got.Header.Values("X-Forwarded-For"))
			assert.Equal(t, d.Language, got.Header.Get("Accept-Language"))
			assert.Equal(t, d.Name, got.UserAgent())
		}
	})
	t.Run("a caller that is no device", func(t *testing.T) {
		got := call(t, nil, "")
		assert.Empty(t, got.Header.Values("X-Forwarded-For"))
		assert.Empty(t, got.Header.Get("Accept-Language"))
	})
	t.Run("the headers of the answer", func(t *testing.T) {
		call(t, laptop, "")
		call(t, phone, "")
		assert.Equal(t, "of=Laptop", w.Headers(laptop).Get("Set-Cookie"))
		assert.Equal(t, "of=Phone", w.Headers(phone).Get("Set-Cookie"))
		assert.Empty(t, w.Headers(&Device{}))
	})
}

func TestTheLogKeepsWhatProductionWrites(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	one, other := zap.New(l.core).With(zap.String("server", "one")), zap.New(l.core)
	one.Debug("not written")
	one.Info("written")
	other.Warn("written too")
	other.Named("part").Error("and this", zap.Error(errors.New("no answer")))

	var messages []string
	for _, line := range l.all() {
		messages = append(messages, line.Message)
	}
	assert.Equal(t, []string{"written", "written too", "and this"}, messages)
	assert.Equal(t, 1, l.Count("written", "server", "one"), "a logger's own fields are on its lines")
	assert.Zero(t, l.Count("written too", "server", "one"))
	assert.Equal(t, 1, l.Count("and this", "error", "no answer"))
}

func TestReasonIsReadFromTheLog(t *testing.T) {
	t.Parallel()
	line := func(message string, reason refusal.Reason) worldAnswer {
		return worldAnswer{message: message, reasons: []refusal.Reason{reason}}
	}
	tests := map[string]struct {
		lines []worldAnswer
		want  refusal.Reason
		wrong string
	}{
		"by a service":           {[]worldAnswer{line(refusal.MsgRPC, refusal.EntryMoreProof)}, refusal.EntryMoreProof, ""},
		"before any handler":     {[]worldAnswer{line(refusal.MsgAuth, refusal.TokenExpired)}, refusal.TokenExpired, ""},
		"not refused":            {nil, "", ""},
		"a line that is no such": {[]worldAnswer{line("something happened", refusal.TokenExpired)}, "", ""},
		"by a service that was called with a dead token": {
			[]worldAnswer{line(refusal.MsgAuth, refusal.TokenExpired), line(refusal.MsgRPC, refusal.EntryMoreProof)},
			refusal.EntryMoreProof, "",
		},
		"twice in one call": {
			[]worldAnswer{line(refusal.MsgRPC, refusal.EntryMoreProof), line(refusal.MsgRPC, refusal.AccountUnknown)},
			refusal.EntryMoreProof, "refused more than once",
		},
		"twice before any handler": {
			[]worldAnswer{line(refusal.MsgAuth, refusal.TokenExpired), line(refusal.MsgAuth, refusal.MissingBearer)},
			refusal.TokenExpired, "refused more than once",
		},
		"a reason nobody can look up": {[]worldAnswer{line(refusal.MsgRPC, "because")}, "because", "the catalog does not list"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var reason refusal.Reason
			own := failing(t, func(own *worldT) {
				l := newLog(own)
				s := &worldService{log: zap.New(l.core)}
				s.write("another", line(refusal.MsgRPC, refusal.AccountUnknown))
				for _, answer := range test.lines {
					s.write("this", answer)
				}
				s.log.Info("request", zap.String(observability.TraceIDLogField, "this"))
				reason = l.reason("this")
			})
			assert.Equal(t, test.want, reason)
			if test.wrong == "" {
				assert.Empty(t, own.told())
				return
			}
			assert.Contains(t, own.told(), test.wrong)
		})
	}
	t.Run("the last line is still to be written", func(t *testing.T) {
		t.Parallel()
		l := newLog(t)
		s := &worldService{log: zap.New(l.core)}
		read := make(chan refusal.Reason)
		go func() { read <- l.reason("this") }()
		s.write("this", line(refusal.MsgRPC, refusal.EntryMoreProof))
		s.log.Info("request", zap.String(observability.TraceIDLogField, "this"))
		assert.Equal(t, refusal.EntryMoreProof, <-read)
	})
}

func TestLogHoldsFindsATextInAnyField(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	log := zap.New(l.core)
	log.Info("a line about InMessage-Found")
	log.Info("a field", zap.String("name", "InField-Found"))
	log.Info("a field inside another", zap.Any("in", map[string]any{"deep": []string{"InDeep-Found"}}))
	log.Error("an error", zap.Error(errors.New("sending to InError-Found: no answer")))
	tests := map[string]struct{ text, line string }{
		"in the message":          {"InMessage-Found", "a line about"},
		"in a field":              {"infield-found", `"a field"`},
		"in a field of a field":   {"InDeep-Found", "a field inside another"},
		"in the text of an error": {"InError-Found", "an error"},
		"nowhere":                 {"Nowhere-Found", ""},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found := l.Holds(test.text)
			assert.Equal(t, test.line == "", found == "")
			assert.Contains(t, found, test.line)
		})
	}
}

func TestLogCountsLines(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	log := zap.New(l.core)
	for _, way := range []string{"passkey", "password", "passkey"} {
		log.Info("signed in", zap.String("way", way), zap.Int("steps", 1))
	}
	log.Info("signed out")
	assert.Equal(t, 3, l.Count("signed in", "", ""))
	assert.Equal(t, 2, l.Count("signed in", "way", "passkey"))
	assert.Equal(t, 3, l.Count("signed in", "steps", "1"))
	assert.Zero(t, l.Count("signed in", "way", "code"))
	assert.Zero(t, l.Count("signed in", "nowhere", ""))
	assert.Zero(t, l.Count("signed", "", ""))
}
