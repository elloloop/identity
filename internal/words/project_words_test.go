package words

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// projectWordsNow is 1 January 2026, 14:00 UTC.
const projectWordsNow = int64(1_767_276_000_000)

// projectWordsLook is the look of a product that set everything a person sees.
func projectWordsLook() identity.ProjectLook {
	return identity.ProjectLook{
		Source: "project", Name: "Acme Shop", LogoURL: "https://img.example.com/shop.png", LogoHosts: []string{"img.example.com"},
		Color: "#1a56db", Support: "help@example.com", TermsURL: "https://example.com/terms",
		PrivacyURL: "https://example.com/privacy", SenderAddress: "hello@mail.example.com", SenderName: "Acme Shop",
		ReplyTo: "help@example.com", TextName: "AcmeShop", TextDomain: "example.com", LinkBase: "https://example.com",
		AuthenticatorName: "Acme Shop", DefaultLanguage: English,
	}
}

// projectWordsEvents stands for the area that keeps the audit list. It writes into the real one, in the transaction it
// is called in, so a change that is undone leaves no line.
type projectWordsEvents struct {
	identity.Events
	lines *store.AuditEvents
	fails error
}

func (e *projectWordsEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if e.fails != nil {
		return e.fails
	}
	for i := range lines {
		lines[i].ID, lines[i].ProjectID, lines[i].OccurredAtMs = identity.NewID(), identity.ProjectOf(ctx).ID, projectWordsNow
		lines[i].Actor = identity.CallerOf(ctx).By()
	}
	return e.lines.Insert(ctx, lines)
}

// projectWordsProjects knows some projects by their ids.
type projectWordsProjects struct {
	identity.Projects
	known map[string]identity.Project
}

func (p projectWordsProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	project, ok := p.known[projectID]
	if !ok {
		return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such project.")
	}
	return identity.WithProject(ctx, project), nil
}

// projectWordsSent is one message as the relay was handed it.
type projectWordsSent struct {
	Message identity.Outgoing
	Drawn   identity.Drawn
}

// projectWordsMail stands for what sends. It keeps what it took, and refuses while fails is set.
type projectWordsMail struct {
	fails error
	sent  []projectWordsSent
}

func (m *projectWordsMail) InUse(context.Context) (address, whose string, err error) {
	return "hello@mail.example.com", FromProject, nil
}

func (m *projectWordsMail) TextsFrom(context.Context) (string, error) { return FromProject, nil }

func (m *projectWordsMail) Post(ctx context.Context, o identity.Outgoing, d identity.Drawn) error {
	if store.Inside(ctx) {
		return errors.New("a relay was waited for in a transaction")
	}
	if m.fails != nil {
		return m.fails
	}
	m.sent = append(m.sent, projectWordsSent{Message: o, Drawn: d})
	return nil
}

// projectWordsAddresses finds identifiers as the area that keeps them does: the caller's own, in the project the
// caller is signed in to.
type projectWordsAddresses struct {
	fails error
	rows  []identity.Identifier
}

func (a *projectWordsAddresses) Mine(ctx context.Context, identifierID string) (*identity.Identifier, error) {
	if a.fails != nil {
		return nil, a.fails
	}
	project, caller := identity.ProjectOf(ctx).ID, identity.CallerOf(ctx).UserID
	for _, row := range a.rows {
		if row.ID == identifierID && row.ProjectID == project && row.UserID == caller {
			return &row, nil
		}
	}
	return nil, nil
}

// projectWordsLimiter lets so many through under a key within an hour. It holds when each of them went.
type projectWordsLimiter map[string][]time.Time

func (l projectWordsLimiter) AllowWithin(key string, limit int, now time.Time) bool {
	l[key] = slices.DeleteFunc(l[key], func(at time.Time) bool { return now.Sub(at) >= time.Hour })
	if len(l[key]) >= limit {
		return false
	}
	l[key] = append(l[key], now)
	return true
}

// projectWordsWorld is a Service on the real database, with what is outside of it faked. ctx is a call of Alice's, who
// is signed in to the project Home. Other is a second project.
type projectWordsWorld struct {
	*Service
	db          *store.DB
	ctx         context.Context
	home, other string
	clock       *atomic.Int64
	outbox      *projectWordsMail
	mine        *projectWordsAddresses
	written     *projectWordsEvents
	logged      *observer.ObservedLogs
}

func projectWordsIn(t *testing.T) projectWordsWorld {
	t.Helper()
	db, homeCtx := storetest.New(t)
	home, other := identity.ProjectOf(homeCtx).ID, identity.ProjectOf(storetest.Project(t, db)).ID
	known := map[string]identity.Project{
		home:  {ID: home, Look: projectWordsLook()},
		other: {ID: other, Look: projectWordsLook()},
	}
	logs, logged := observer.New(zapcore.DebugLevel)
	w := projectWordsWorld{
		db: db, home: home, other: other, clock: &atomic.Int64{}, logged: logged,
		outbox:  &projectWordsMail{},
		written: &projectWordsEvents{lines: store.NewAuditEvents(db)},
		mine: &projectWordsAddresses{rows: []identity.Identifier{
			projectWordsAddress(home, "alice", "of-alice", identity.KindEmail, "alice@acme.example"),
			projectWordsAddress(home, "alice", "phone-of-alice", identity.KindPhone, "+15550123456"),
			projectWordsAddress(home, "bob", "of-bob", identity.KindEmail, "bob@acme.example"),
		}},
	}
	w.Service = New(Deps{
		DB: db, Looks: store.NewTenantLooks(db), Words: store.NewMessageWords(db), Languages: store.NewAccountLanguages(db),
		Library: testLibrary(t), Projects: projectWordsProjects{known: known}, Events: w.written, Mail: w.outbox,
		Addresses: w.mine, Tests: projectWordsLimiter{}, Log: zap.New(logs),
	})
	w.clock.Store(projectWordsNow)
	w.now = w.clock.Load
	w.ctx = identity.WithCaller(identity.WithProject(homeCtx, known[home]), identity.Caller{UserID: "alice", ProjectID: home})
	return w
}

// projectWordsAddress is an address or number somebody proved and has now.
func projectWordsAddress(project, user, id, kind, address string) identity.Identifier {
	row := identity.Identifier{
		ID: id, ProjectID: project, UserID: user, Kind: kind, Value: address,
		State: identity.IdentifierActive, ProvedAtMs: 1,
	}
	if kind == identity.KindEmail {
		row.Address = address // The database keeps an address as it was typed, and of a number only its value.
	}
	return row
}

// look changes the look of Home for this test's calls.
func (w *projectWordsWorld) look(change func(*identity.ProjectLook)) {
	project := identity.ProjectOf(w.ctx)
	change(&project.Look)
	w.ctx = identity.WithProject(w.ctx, project)
}

// also gives the library words of some kinds in one more language.
func (w *projectWordsWorld) also(language string, kinds ...string) {
	w.library = projectWordsAlso(w.library, language, kinds...)
}

// projectWordsAlso returns a library that has words of some kinds in one more language, which are those of English, as
// its phrases are.
func projectWordsAlso(l *Library, language string, kinds ...string) *Library {
	more := &Library{kinds: maps.Clone(l.kinds), phrases: maps.Clone(l.phrases)}
	more.phrases[language], more.kinds[language] = l.phrases[English], map[string]identity.Words{}
	for _, kind := range kinds {
		words := l.kinds[English][kind]
		words.Language = language
		more.kinds[language][kind] = words
	}
	return more
}

// later moves the clock on.
func (w *projectWordsWorld) later(by time.Duration) { w.clock.Add(by.Milliseconds()) }

// kept are the words a project wrote, as the table has them.
func (w *projectWordsWorld) kept(t *testing.T, project string) []identity.Words {
	t.Helper()
	rows, err := store.NewMessageWords(w.db).All(w.inProject(project), project)
	require.NoError(t, err)
	return rows
}

// lines are the audit lines of a project, the oldest first.
func (w *projectWordsWorld) lines(t *testing.T, project string) []identity.AuditEvent {
	t.Helper()
	lines, err := store.NewAuditEvents(w.db).Page(w.inProject(project), store.ProjectAuditFilter{Limit: 100})
	require.NoError(t, err)
	slices.Reverse(lines)
	return lines
}

func (w *projectWordsWorld) inProject(id string) context.Context {
	return identity.WithProject(w.ctx, identity.Project{ID: id})
}

// company adds a company to a project, with a mark of its own, and returns its id.
func (w *projectWordsWorld) company(t *testing.T, project, name string) string {
	t.Helper()
	id, ctx := identity.NewID(), w.inProject(project)
	_, err := w.db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'claimed', 1, 1)`,
		id, project, name)
	require.NoError(t, err)
	_, err = w.looks.Save(ctx, identity.TenantLook{
		ProjectID: project, TenantID: id, LogoURL: "https://img.example.com/company.png", UpdatedBy: "alice", UpdatedAtMs: 1,
	})
	require.NoError(t, err)
	return id
}

// projectWordsOf are words for a sign-in code in English that pass.
func projectWordsOf(body string) identity.Words {
	return identity.Words{Kind: "sign_in_code", Language: English, Subject: "Come in to {product}", Body: body}
}

// projectWordsRefused holds an error to be a refusal, and returns it.
func projectWordsRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	assert.NotEmpty(t, refused.Say)
	return *refused
}

func TestListKinds(t *testing.T) {
	t.Parallel()
	w := projectWordsIn(t)
	w.also("pt", "sign_in_code")
	w.look(func(l *identity.ProjectLook) { l.Stopped = []string{"place_ended"} })
	// Words that broke no rule when they were saved, in two languages. The second breaks one now.
	for _, own := range []identity.Words{projectWordsOf("Here: {code}"), {Kind: "sign_in_code", Language: "pt", Subject: "S", Body: "B"}} {
		own.ProjectID, own.UpdatedBy, own.UpdatedAtMs = w.home, "alice", 1
		_, err := w.words.Save(w.ctx, own)
		require.NoError(t, err)
	}

	listed, err := w.ListKinds(w.ctx, "")
	require.NoError(t, err)

	t.Run("every kind once, in the order of the groups", func(t *testing.T) {
		var want, got []string
		for _, group := range Groups {
			want = append(want, group.Kinds...)
		}
		for _, kind := range listed.Kinds {
			got = append(got, kind.ID)
			assert.Equal(t, identity.Kinds[kind.ID], kind.Kind)
		}
		assert.Equal(t, want, got)
		assert.ElementsMatch(t, slices.Collect(maps.Keys(identity.Kinds)), got)
	})
	t.Run("own words are listed also where they break a rule", func(t *testing.T) {
		assert.Equal(t, w.kept(t, w.home), listed.Own)
		assert.Len(t, listed.Own, 2)
	})
	t.Run("what is stopped", func(t *testing.T) {
		assert.Equal(t, []string{"place_ended"}, listed.Stopped)
	})
	t.Run("the built-in words, a language each", func(t *testing.T) {
		for _, kind := range listed.Kinds {
			want := []string{English}
			if kind.ID == "sign_in_code" {
				want = append(want, "pt")
			}
			var got []string
			for _, words := range kind.BuiltIn {
				got = append(got, words.Language)
				assert.Equal(t, kind.ID, words.Kind)
				assert.Zero(t, words.Version)
			}
			assert.Equal(t, want, got, kind.ID)
		}
	})
	t.Run("what the words must keep is among what they may name", func(t *testing.T) {
		for _, kind := range listed.Kinds {
			var names []string
			for _, value := range kind.Values {
				names = append(names, value.Name)
				assert.NotEmpty(t, value.Meaning, "%s of %s", value.Name, kind.ID)
			}
			assert.Subset(t, names, kind.Kind.Required, kind.ID)
		}
	})
	t.Run("examples read as they do in a message", func(t *testing.T) {
		examples := map[string]string{}
		for _, kind := range listed.Kinds {
			for _, value := range kind.Values {
				examples[kind.ID+"."+value.Name] = value.Example
			}
		}
		drawn := func(text string, err error) string {
			require.NoError(t, err)
			return text
		}
		browser := values["asked_from"].Example
		for name, want := range map[string]string{
			"sign_in_code.product":    "Acme Shop",
			"sign_in_code.support":    "help@example.com",
			"sign_in_code.code":       "123456",
			"sign_in_code.expires_in": drawn(w.library.writeWait(English, "600")),
			"invitation.expires_in":   drawn(w.library.writeWait(English, "604800")),
			"sign_in_code.asked_at":   drawn(w.library.writeTime(English, strconv.FormatInt(projectWordsNow, 10))),
			"sign_in_code.asked_from": drawn(w.library.askedFrom(English, browser)),
			"invitation.role":         drawn(w.library.phrase(English, "role.member", nil)),
			"way_added.what":          drawn(w.library.phrase(English, "what.passkey", nil)),
			"staff_acted.who":         drawn(w.library.phrase(English, "who.staff", nil)),
		} {
			assert.Equal(t, want, examples[name], name)
		}
		for name, example := range examples {
			assert.NotEqual(t, browser, example, name)
			assert.NotEqual(t, Staff, example, name)
		}
	})
	t.Run("a product with no name has no example of one", func(t *testing.T) {
		unnamed := identity.ProjectOf(w.ctx)
		unnamed.Look.Name = ""
		listed, err := w.ListKinds(identity.WithProject(w.ctx, unnamed), "")
		require.NoError(t, err)
		for _, value := range listed.Kinds[0].Values {
			if value.Name == "product" {
				assert.Empty(t, value.Example)
			}
		}
	})
	t.Run("the project named and not the caller's", func(t *testing.T) {
		listed, err := w.ListKinds(w.ctx, w.other)
		require.NoError(t, err)
		assert.Empty(t, listed.Own)
		assert.Empty(t, listed.Stopped)
	})
	t.Run("a project that is not there", func(t *testing.T) {
		_, err := w.ListKinds(w.ctx, "none")
		projectWordsRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
	})
	t.Run("words that cannot be read fail it", func(t *testing.T) {
		gone, cancel := context.WithCancel(w.ctx)
		cancel()
		_, err := w.ListKinds(gone, "")
		assert.ErrorIs(t, err, context.Canceled)
	})
}

func TestSetWords(t *testing.T) {
	t.Parallel()

	t.Run("saved, saved again, taken away and written again", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		first, err := w.SetWords(w.ctx, "", projectWordsOf("Here: {code}"))
		require.NoError(t, err)
		want := projectWordsOf("Here: {code}")
		want.ProjectID, want.Version, want.UpdatedBy, want.UpdatedAtMs = w.home, first.Version, "alice", projectWordsNow
		assert.Equal(t, want, first)
		assert.Positive(t, first.Version)
		assert.Equal(t, []identity.Words{first}, w.kept(t, w.home))

		w.later(time.Second)
		next := projectWordsOf("There: {code}")
		next.Version = first.Version
		second, err := w.SetWords(w.ctx, "", next)
		require.NoError(t, err)
		assert.Greater(t, second.Version, first.Version)
		assert.Equal(t, "There: {code}", second.Body)

		_, err = w.SetWords(w.ctx, "", next)
		projectWordsRefused(t, err, connect.CodeAborted, refusal.WordsChangedSince)
		assert.Equal(t, []identity.Words{second}, w.kept(t, w.home), "the same save sent twice is done once")

		w.later(time.Second)
		away := identity.Words{Kind: "sign_in_code", Language: English, Version: second.Version}
		none, err := w.SetWords(w.ctx, "", away)
		require.NoError(t, err)
		assert.Equal(t, identity.Words{ProjectID: w.home, Kind: "sign_in_code", Language: English}, none)
		assert.Empty(t, w.kept(t, w.home))

		_, err = w.SetWords(w.ctx, "", away)
		projectWordsRefused(t, err, connect.CodeAborted, refusal.WordsChangedSince)
		away.Version = 0
		again, err := w.SetWords(w.ctx, "", away)
		require.NoError(t, err, "there is nothing to take away, and nobody was wrong about it")
		assert.Equal(t, none, again)

		w.later(time.Second)
		last, err := w.SetWords(w.ctx, "", projectWordsOf("Here: {code}"))
		require.NoError(t, err)
		assert.Greater(t, last.Version, second.Version, "no version comes back, or a save could go over words nobody read")

		lines := w.lines(t, w.home)
		var details []string
		for _, line := range lines {
			assert.Equal(t, "words_changed", line.EventType)
			assert.Equal(t, "alice", line.Actor)
			assert.True(t, line.Success)
			assert.NotContains(t, string(line.Details), "Here")
			details = append(details, projectWordsJSON(t, line.Details))
		}
		assert.ElementsMatch(t, []string{
			projectWordsLine("sign_in_code", first.Version, false),
			projectWordsLine("sign_in_code", second.Version, false),
			projectWordsLine("sign_in_code", 0, true),
			projectWordsLine("sign_in_code", last.Version, false),
		}, details)
	})

	t.Run("words are in the project named", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		saved, err := w.SetWords(w.ctx, w.other, projectWordsOf("{code}"))
		require.NoError(t, err)
		assert.Equal(t, w.other, saved.ProjectID)
		assert.Empty(t, w.kept(t, w.home))
		assert.Len(t, w.kept(t, w.other), 1)
		_, err = w.SetWords(w.ctx, "none", projectWordsOf("{code}"))
		projectWordsRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
	})

	t.Run("as a page sends them", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		typed := identity.Words{
			Kind: "invitation", Language: "pt_br", Subject: " Come to {tenant}\r\n", Button: " Open ",
			Body: "\r\n{inviter_address} asks you into {tenant}.\r\n\r\n{link}\r\n\r\n{report_link}\r\n ",
		}
		saved, err := w.SetWords(w.ctx, "", typed)
		require.NoError(t, err)
		assert.Equal(t, "Come to {tenant}", saved.Subject)
		assert.Equal(t, "Open", saved.Button)
		assert.Equal(t, "{inviter_address} asks you into {tenant}.\n\n{link}\n\n{report_link}", saved.Body)
		assert.Equal(t, "pt-BR", saved.Language)
	})

	t.Run("a button alone is no words", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		saved, err := w.SetWords(w.ctx, "", projectWordsOf("{code}"))
		require.NoError(t, err)
		none, err := w.SetWords(w.ctx, "", identity.Words{
			Kind: "sign_in_code", Language: English, Subject: " ", Body: "\r\n", Button: "Open", Version: saved.Version,
		})
		require.NoError(t, err)
		assert.Empty(t, none.Button)
		assert.Empty(t, w.kept(t, w.home))
	})

	t.Run("nothing is saved", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		saved, err := w.SetWords(w.ctx, "", projectWordsOf("{code}"))
		require.NoError(t, err)
		lines := w.lines(t, w.home)
		for name, c := range map[string]struct {
			words  identity.Words
			code   connect.Code
			reason refusal.Reason
		}{
			"without the code": {
				identity.Words{Kind: "sign_in_code", Language: English, Subject: "S", Body: "No code", Version: saved.Version},
				connect.CodeInvalidArgument, refusal.WordsRefused,
			},
			"a kind that is not listed": {
				identity.Words{Kind: "greeting", Language: English, Subject: "S", Body: "B"},
				connect.CodeInvalidArgument, refusal.MessageKindUnknown,
			},
			"such a kind to take away": {
				identity.Words{Kind: "greeting", Language: English}, connect.CodeInvalidArgument, refusal.MessageKindUnknown,
			},
			"no language": {
				identity.Words{Kind: "sign_in_code", Language: "no language", Subject: "S", Body: "{code}"},
				connect.CodeInvalidArgument, refusal.LanguageUnknown,
			},
			"such a language to take away": {
				identity.Words{Kind: "sign_in_code"}, connect.CodeInvalidArgument, refusal.LanguageUnknown,
			},
			"as the first, where there are some": {
				projectWordsOf("Other: {code}"), connect.CodeAborted, refusal.WordsChangedSince,
			},
			"taken away as if there were none": {
				identity.Words{Kind: "sign_in_code", Language: English}, connect.CodeAborted, refusal.WordsChangedSince,
			},
		} {
			_, err := w.SetWords(w.ctx, "", c.words)
			t.Run(name, func(t *testing.T) { projectWordsRefused(t, err, c.code, c.reason) })
		}
		assert.Equal(t, []identity.Words{saved}, w.kept(t, w.home))
		assert.Equal(t, lines, w.lines(t, w.home))
	})

	t.Run("without its line in the audit list there is no change", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		w.written.fails = errors.New("the list is full")
		_, err := w.SetWords(w.ctx, "", projectWordsOf("{code}"))
		require.ErrorIs(t, err, w.written.fails)
		assert.Empty(t, w.kept(t, w.home))
	})

	t.Run("a database that does not answer", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		gone, cancel := context.WithCancel(w.ctx)
		cancel()
		_, err := w.SetWords(gone, "", projectWordsOf("{code}"))
		assert.ErrorIs(t, err, context.Canceled)
	})
}

// projectWordsLine is what an audit line says of words that changed in English.
func projectWordsLine(kind string, version int64, away bool) string {
	return `{"kind":"` + kind + `","language":"en","taken_away":` + strconv.FormatBool(away) +
		`,"version":` + strconv.FormatInt(version, 10) + `}`
}

// projectWordsJSON is an object with its fields in order.
func projectWordsJSON(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var fields map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	require.NoError(t, decoder.Decode(&fields))
	ordered, err := json.Marshal(fields)
	require.NoError(t, err)
	return string(ordered)
}

func TestPreview(t *testing.T) {
	t.Parallel()
	w := projectWordsIn(t)
	w.also("pt", "place_ended")
	company := w.company(t, w.home, "Beta")
	inUse, err := w.SetWords(w.ctx, "", projectWordsOf("The words in use: {code}"))
	require.NoError(t, err)

	t.Run("the words in use", func(t *testing.T) {
		drawn, err := w.Preview(w.ctx, PreviewOf{Kind: "sign_in_code", Language: English})
		require.NoError(t, err)
		assert.Contains(t, drawn.Text, "The words in use: 123456")
		assert.Contains(t, drawn.HTML, "The words in use: 123456")
		assert.Contains(t, drawn.Subject, "Come in to Acme Shop")
		assert.Equal(t, English, drawn.Language)
		assert.Equal(t, "Acme Shop <hello@mail.example.com>", drawn.From)
		assert.Equal(t, "help@example.com", drawn.ReplyTo)
	})
	t.Run("words not saved yet", func(t *testing.T) {
		tried := identity.Words{Subject: " Try it ", Body: "Tried:\r\n{code}"}
		drawn, err := w.Preview(w.ctx, PreviewOf{Kind: "sign_in_code", Words: &tried})
		require.NoError(t, err)
		assert.Contains(t, drawn.Subject, "Try it")
		assert.Contains(t, drawn.Text, "Tried:\n")
		assert.NotContains(t, drawn.Text, "The words in use")
		assert.Equal(t, English, drawn.Language, "the project's default")
		assert.Equal(t, " Try it ", tried.Subject, "the caller's words stay as they are")
	})
	t.Run("words not saved in a language of their own", func(t *testing.T) {
		tried := projectWordsOf("Hier: {code}")
		drawn, err := w.Preview(w.ctx, PreviewOf{Kind: "sign_in_code", Language: "de", Words: &tried})
		require.NoError(t, err)
		assert.Contains(t, drawn.Text, "Hier: 123456")
		assert.Equal(t, "de", drawn.Language)
	})
	t.Run("words not saved that are refused say why", func(t *testing.T) {
		tried := projectWordsOf("No code")
		_, err := w.Preview(w.ctx, PreviewOf{Kind: "sign_in_code", Language: English, Words: &tried})
		refused := projectWordsRefused(t, err, connect.CodeInvalidArgument, refusal.WordsRefused)
		assert.EqualError(t, Check("sign_in_code", tried), refused.Say)
	})
	t.Run("a language nobody has words in", func(t *testing.T) {
		drawn, err := w.Preview(w.ctx, PreviewOf{Kind: "place_ended", Language: "de"})
		require.NoError(t, err)
		assert.Equal(t, English, drawn.Language)
	})
	t.Run("no language is the project's default", func(t *testing.T) {
		project := identity.ProjectOf(w.ctx)
		project.Look.DefaultLanguage = "pt-BR"
		ctx := identity.WithProject(w.ctx, project)
		drawn, err := w.Preview(ctx, PreviewOf{Kind: "place_ended"})
		require.NoError(t, err)
		assert.Equal(t, "pt", drawn.Language)
		drawn, err = w.Preview(ctx, PreviewOf{Kind: "place_paused"})
		require.NoError(t, err)
		assert.Equal(t, English, drawn.Language)
	})
	t.Run("the language of the admin's own account does not count", func(t *testing.T) {
		storetest.Accounts(w.ctx, t, w.db, 1)
		admin := storetest.AccountID(w.ctx, 1)
		require.NoError(t, w.languages.Choose(w.ctx, w.home, admin, "pt", projectWordsNow))
		ctx := identity.WithCaller(w.ctx, identity.Caller{UserID: admin, ProjectID: w.home})
		drawn, err := w.Preview(ctx, PreviewOf{Kind: "place_ended"})
		require.NoError(t, err)
		assert.Equal(t, English, drawn.Language)
	})
	t.Run("a text that names no language", func(t *testing.T) {
		_, err := w.Preview(w.ctx, PreviewOf{Kind: "place_ended", Language: "no language"})
		projectWordsRefused(t, err, connect.CodeInvalidArgument, refusal.LanguageUnknown)
	})
	t.Run("a company's name and mark", func(t *testing.T) {
		drawn, err := w.Preview(w.ctx, PreviewOf{Kind: "place_ended", TenantID: company})
		require.NoError(t, err)
		assert.Contains(t, drawn.Text, "Beta")
		assert.Contains(t, drawn.HTML, "https://img.example.com/company.png")
		drawn, err = w.Preview(w.ctx, PreviewOf{Kind: "place_ended"})
		require.NoError(t, err)
		assert.NotContains(t, drawn.Text, "Beta")
		assert.NotContains(t, drawn.HTML, "company.png")
	})
	t.Run("a kind that is not about a company", func(t *testing.T) {
		with, err := w.Preview(w.ctx, PreviewOf{Kind: "sign_in_code", TenantID: company})
		require.NoError(t, err)
		without, err := w.Preview(w.ctx, PreviewOf{Kind: "sign_in_code"})
		require.NoError(t, err)
		assert.Equal(t, without, with)
	})
	t.Run("a company that is not there, or is another project's", func(t *testing.T) {
		for _, tenantID := range []string{"none", w.company(t, w.other, "Gamma")} {
			_, err := w.Preview(w.ctx, PreviewOf{Kind: "place_ended", TenantID: tenantID})
			projectWordsRefused(t, err, connect.CodeNotFound, refusal.TenantNotShown)
		}
	})
	t.Run("the project named", func(t *testing.T) {
		drawn, err := w.Preview(w.ctx, PreviewOf{ProjectID: w.other, Kind: "sign_in_code"})
		require.NoError(t, err)
		assert.NotContains(t, drawn.Text, "The words in use")
		_, err = w.Preview(w.ctx, PreviewOf{ProjectID: "none", Kind: "sign_in_code"})
		projectWordsRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
	})

	assert.Empty(t, w.outbox.sent, "a preview sends nothing")
	assert.Equal(t, []identity.Words{inUse}, w.kept(t, w.home), "and keeps nothing")
}

func TestExampleOfEveryKind(t *testing.T) {
	t.Parallel()
	w := projectWordsIn(t)
	phrase := func(t *testing.T, key string, with map[string]string) string {
		t.Helper()
		text, err := w.library.phrase(English, key, with)
		require.NoError(t, err)
		return text
	}
	for id, kind := range identity.Kinds {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			got, err := w.example(w.ctx, PreviewOf{Kind: id, Language: English}, false)
			require.NoError(t, err)

			fields, secret := exampleOf(id, "", projectWordsNow)
			raw, err := json.Marshal(fields)
			require.NoError(t, err)
			sent, err := w.Draw(w.ctx, identity.Outgoing{
				ID: "m", ProjectID: w.home, Kind: id, Channel: kind.Channel, Language: English, Fields: raw,
			}, secret)
			require.NoError(t, err)
			assert.Equal(t, sent, got, "an example goes the way a real one goes")

			test, err := w.example(w.ctx, PreviewOf{Kind: id, Language: English}, true)
			require.NoError(t, err)
			if kind.Channel == "text" {
				assert.Equal(t, got, test, "a text has no room for a mark")
				return
			}
			mark := phrase(t, "test.mark", nil)
			assert.Equal(t, phrase(t, "subject.test", map[string]string{"subject": got.Subject}), test.Subject)
			assert.Contains(t, test.Text, mark)
			assert.Contains(t, test.HTML, html.EscapeString(mark))
			assert.NotContains(t, got.Text, mark)
		})
	}
	t.Run("a kind that is not listed", func(t *testing.T) {
		t.Parallel()
		_, err := w.example(w.ctx, PreviewOf{Kind: "greeting"}, false)
		projectWordsRefused(t, err, connect.CodeInvalidArgument, refusal.MessageKindUnknown)
	})
	t.Run("what would not be sent is not drawn", func(t *testing.T) {
		t.Parallel()
		project := identity.ProjectOf(w.ctx)
		project.Look.LinkBase = ""
		_, err := w.example(identity.WithProject(w.ctx, project), PreviewOf{Kind: "invitation"}, false)
		projectWordsRefused(t, err, connect.CodeFailedPrecondition, refusal.LinkBaseMissing)
		project = identity.ProjectOf(w.ctx)
		project.Look.Name = ""
		_, err = w.example(identity.WithProject(w.ctx, project), PreviewOf{Kind: "place_ended"}, false)
		projectWordsRefused(t, err, connect.CodeFailedPrecondition, refusal.LookNameMissing)
	})
}

func TestSendTest(t *testing.T) {
	t.Parallel()
	code := PreviewOf{Kind: "sign_in_code", Language: English}

	t.Run("a mail to the caller's own address", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		shown, err := w.SendTest(w.ctx, code, "of-alice")
		require.NoError(t, err)
		assert.Equal(t, "a•••@acme.example", shown)
		drawn, err := w.example(w.ctx, code, true)
		require.NoError(t, err)
		require.Len(t, w.outbox.sent, 1)
		sent := w.outbox.sent[0]
		assert.NotEmpty(t, sent.Message.ID)
		assert.Equal(t, identity.Outgoing{
			ID: sent.Message.ID, ProjectID: w.home, Kind: "sign_in_code", Channel: "mail", UserID: "alice",
			ToAddress: "alice@acme.example", Language: English,
		}, sent.Message)
		assert.Equal(t, drawn, sent.Drawn, "with the mark of a test")

		logged := w.logged.FilterMessage("test_message_sent").All()
		require.Len(t, logged, 1)
		assert.Equal(t, map[string]any{
			"project_id": w.home, "kind": "sign_in_code", "message_id": sent.Message.ID,
		}, logged[0].ContextMap())
	})
	t.Run("from the console, in a call that runs in the project it names", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		in, err := w.in(w.ctx, w.other)
		require.NoError(t, err)
		named := code
		named.ProjectID = w.other
		shown, err := w.SendTest(in, named, "of-alice")
		require.NoError(t, err)
		assert.Equal(t, "a•••@acme.example", shown)
		require.Len(t, w.outbox.sent, 1)
		assert.Equal(t, w.other, w.outbox.sent[0].Message.ProjectID)
		assert.Equal(t, "alice@acme.example", w.outbox.sent[0].Message.ToAddress)
	})
	t.Run("a text to the caller's own number", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		shown, err := w.SendTest(w.ctx, PreviewOf{Kind: "sign_in_code_text"}, "phone-of-alice")
		require.NoError(t, err)
		assert.Equal(t, "•••• 3456", shown)
		require.Len(t, w.outbox.sent, 1)
		assert.Equal(t, "+15550123456", w.outbox.sent[0].Message.ToAddress)
		assert.Equal(t, "text", w.outbox.sent[0].Message.Channel)
	})
	t.Run("an address that is not one to test with", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		unproved := projectWordsAddress(w.home, "alice", "unproved", identity.KindEmail, "alice@beta.example")
		unproved.ProvedAtMs = 0
		gone := projectWordsAddress(w.home, "alice", "taken-back", identity.KindEmail, "alice@gamma.example")
		gone.State = identity.IdentifierTakenBack
		w.mine.rows = append(w.mine.rows, unproved, gone)
		var alike []identity.Refusal
		for _, id := range []string{"of-bob", "unproved", "taken-back", "none", ""} {
			_, err := w.SendTest(w.ctx, code, id)
			alike = append(alike, projectWordsRefused(t, err, connect.CodeFailedPrecondition, refusal.TestAddressNotOwn))
		}
		for _, refused := range alike {
			assert.Equal(t, alike[0], refused, "nobody learns what an id of somebody else stands for")
		}
		assert.Empty(t, w.outbox.sent)
	})
	t.Run("an address of the other channel", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		_, err := w.SendTest(w.ctx, PreviewOf{Kind: "sign_in_code_text"}, "of-alice")
		projectWordsRefused(t, err, connect.CodeInvalidArgument, refusal.TestAddressChannel)
		_, err = w.SendTest(w.ctx, code, "phone-of-alice")
		projectWordsRefused(t, err, connect.CodeInvalidArgument, refusal.TestAddressChannel)
		assert.Empty(t, w.outbox.sent)
	})
	t.Run("an address of which only a digest is kept", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		w.mine.rows[0].Address = ""
		_, err := w.SendTest(w.ctx, code, "of-alice")
		projectWordsRefused(t, err, connect.CodeFailedPrecondition, refusal.TestAddressNotKept)
		assert.Empty(t, w.outbox.sent)
	})
	t.Run("so many an hour, for each project", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		for range testsAnHour {
			_, err := w.SendTest(w.ctx, code, "of-alice")
			require.NoError(t, err)
		}
		_, err := w.SendTest(w.ctx, code, "of-alice")
		projectWordsRefused(t, err, connect.CodeResourceExhausted, refusal.TestsTooMany)
		assert.Len(t, w.outbox.sent, testsAnHour)

		other := code
		other.ProjectID = w.other
		_, err = w.SendTest(w.ctx, other, "of-alice")
		require.NoError(t, err)
		assert.Equal(t, w.other, w.outbox.sent[testsAnHour].Message.ProjectID)

		w.later(time.Hour)
		_, err = w.SendTest(w.ctx, code, "of-alice")
		require.NoError(t, err)
	})
	t.Run("the relay refuses", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		w.outbox.fails = identity.Refuse(connect.CodeUnavailable, refusal.RelayRefused, "The message did not go.")
		shown, err := w.SendTest(w.ctx, code, "of-alice")
		projectWordsRefused(t, err, connect.CodeUnavailable, refusal.RelayRefused)
		assert.Empty(t, shown)
		assert.Empty(t, w.logged.FilterMessage("test_message_sent").All())
	})
	t.Run("what is refused before anything is asked", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		w.mine.fails = errors.New("nobody answers")
		_, err := w.SendTest(w.ctx, PreviewOf{Kind: "greeting"}, "of-alice")
		projectWordsRefused(t, err, connect.CodeInvalidArgument, refusal.MessageKindUnknown)
		_, err = w.SendTest(w.ctx, code, "of-alice")
		require.ErrorIs(t, err, w.mine.fails)
	})
	t.Run("a project or a company that is not there", func(t *testing.T) {
		t.Parallel()
		w := projectWordsIn(t)
		_, err := w.SendTest(w.ctx, PreviewOf{ProjectID: "none", Kind: "sign_in_code"}, "of-alice")
		projectWordsRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
		_, err = w.SendTest(w.ctx, PreviewOf{Kind: "place_ended", TenantID: "none"}, "of-alice")
		projectWordsRefused(t, err, connect.CodeNotFound, refusal.TenantNotShown)
		assert.Empty(t, w.outbox.sent)
	})
}
