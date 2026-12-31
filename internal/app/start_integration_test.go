package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/pkg/jwt"
)

// startToken is a token of a directory as somebody put it into the environment.
const startToken = "a token of the test with more than 32 characters"

// startServer is one server on a database, before its start, and what it says while it starts.
type startServer struct {
	deps  Deps
	h     *host
	a     *areas
	lines *observer.ObservedLogs
}

func newStartServer(t *testing.T, w *workWorld) *startServer {
	t.Helper()
	s := &startServer{deps: w.deps}
	core, lines := observer.New(zapcore.InfoLevel)
	s.deps.Logger, s.lines = zap.New(core), lines
	s.deps.MetricsRegistry = prometheus.NewRegistry()
	s.h, s.a = areasUpTo(t, s.deps, w.db, "")
	lines.TakeAll() // What was said while it was made.
	return s
}

func (s *startServer) begin(ctx context.Context) error { return begin(ctx, s.deps, s.h, s.a) }

// said is how often this server wrote a line.
func (s *startServer) said(line string) int { return s.lines.FilterMessage(line).Len() }

// startCount is what a query counts in the default project.
func startCount(t *testing.T, w *workWorld, query string) (n int) {
	t.Helper()
	require.NoError(t, w.db.QueryRow(keptIn(t, wiringDefaultProject), query, w.named(wiringDefaultProject)).Scan(&n), query)
	return n
}

// startStep says whether the database has a step of the start as done.
func startStep(t *testing.T, w *workWorld, name string) bool {
	t.Helper()
	var done bool
	require.NoError(t, w.db.QueryRow(keptIn(t, wiringDefaultProject),
		`SELECT EXISTS (SELECT 1 FROM upgrade_steps WHERE name = $1)`, name).Scan(&done))
	return done
}

func startProject(t *testing.T, w *workWorld, id, stored string) {
	t.Helper()
	_, err := w.db.Exec(keptIn(t, id), `
		INSERT INTO projects (id, storage_scope_id, name, config_json, config_version, created_at_ms, updated_at_ms)
		VALUES ($1, $1, 'Acme', $2::jsonb, 1, 1, 1)`, id, stored)
	require.NoError(t, err)
}

// startOlderAccount adds an account as an older server made it, with its address on its own row. The move shut that row
// against older servers, so the door is held open for it.
func startOlderAccount(t *testing.T, w *workWorld, projectID string) {
	t.Helper()
	w.exec(t, projectID, `ALTER TABLE users DISABLE TRIGGER older_names_of_new_account`)
	w.exec(t, projectID, `INSERT INTO users (id, project_id, name, email, email_verified, created_at_ms, updated_at_ms)
		VALUES ('erin', @project, 'Erin', 'erin@acme.example', true, 1, 1)`)
	w.exec(t, projectID, `ALTER TABLE users ENABLE TRIGGER older_names_of_new_account`)
}

// startListening names one listener in the environment, in the default project.
func startListening(w *workWorld, url string) {
	w.deps.Config.WebhookSubscriptions = `[{"url":"` + url + `","secret":"a secret of the test","event_types":["user.created"]}]`
}

func TestBegin(t *testing.T) {
	t.Parallel()

	t.Run("a fresh database", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		s := newStartServer(t, w)
		require.NoError(t, s.begin(t.Context()))

		ready := s.lines.FilterMessage("server_ready").All()
		require.Len(t, ready, 1)
		assert.EqualValues(t, 3, ready[0].ContextMap()["projects"])
		for _, id := range []string{wiringDefaultProject, wiringDeveloperProject, workDigests} {
			stored := keptStored(t, w.db, id).config
			assert.Contains(t, stored, `"ways"`, id)
			assert.Contains(t, stored, `"look"`, id)
		}
		assert.Zero(t, s.said("webhook_subscriptions_import_done"), "the environment names none")
		assert.Zero(t, s.said("host_mail_has_no_address"))
	})

	t.Run("one that was moved, twice", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		startProject(t, w, "acme", `{"login":{"allowed_methods":"email_otp"},"cors":{"allowed_origins":["https://acme.example"]}}`)
		startOlderAccount(t, w, "acme")
		w.exec(t, "acme", `INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, is_main,
				state, added_at_ms, proved_at_ms)
			VALUES ('erin-mail', @project, 'erin', 'email', 'erin@acme.example', 'erin@acme.example', 'acme.example',
				'sign_in', true, 'active', 1, 1)`)
		all := []string{wiringDefaultProject, wiringDeveloperProject, workDigests, "acme"}

		first := newStartServer(t, w)
		require.NoError(t, first.begin(t.Context()))
		assert.Equal(t, 1, first.said("project_settings_carried"))
		in, err := first.a.settings.With(t.Context(), "acme")
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{identity.WayEmailCode, identity.WayAuthenticator, identity.WayRecoveryCode},
			identity.ProjectOf(in).Ways.Allowed, "the owner had turned the other ways off, and finds them off")
		after := map[string]keptRow{}
		for _, id := range all {
			after[id] = keptStored(t, w.db, id)
		}
		assert.NotContains(t, after["acme"].config, "allowed_methods")
		assert.Contains(t, after["acme"].config, "https://acme.example", "every other section stays")

		again := newStartServer(t, w)
		require.NoError(t, again.begin(t.Context()))
		for _, id := range all {
			assert.Equal(t, after[id], keptStored(t, w.db, id), id)
		}
		assert.Zero(t, again.said("project_settings_carried"))
		assert.Zero(t, again.said("host_defaults_adopted"))
		assert.Equal(t, 1, again.said("server_ready"))
	})

	t.Run("settings of one project that cannot be read", func(t *testing.T) {
		t.Parallel()
		const unread = `{"ways":{"max_emails":"alice@acme.example"}}`
		w := newWorkWorld(t)
		startListening(w, "https://acme.example/events")
		startStaff(t, w)
		startProject(t, w, "listed", `[]`)
		startProject(t, w, "worded", `{"login":{"lockout_seconds":"soon"}}`)
		startProject(t, w, "carried", unread)
		startProject(t, w, "sectioned", `{"login":["alice@acme.example"]}`)
		startProject(t, w, "short", `{"login":{"password_min_length":"alice@acme.example"}}`)
		for _, id := range []string{"staff", wiringDefaultProject} {
			w.exec(t, id, `UPDATE projects SET config_json = '`+unread+`' WHERE id = @project`)
		}

		s := newStartServer(t, w)
		require.NoError(t, s.begin(t.Context()))

		assert.Equal(t, 1, s.said("server_ready"))
		said := map[string]string{}
		for _, line := range s.lines.FilterMessage("project_settings_unreadable").All() {
			said[fmt.Sprint(line.ContextMap()["project_id"])] = fmt.Sprint(line.ContextMap()["setting"])
		}
		assert.Equal(t, map[string]string{
			"listed": "", "sectioned": "login", "short": "login.password_min_length", "carried": "ways.max_emails", "staff": "ways.max_emails", wiringDefaultProject: "ways.max_emails",
		}, said)
		for _, line := range s.lines.All() {
			assert.NotContains(t, fmt.Sprint(line.Message, line.ContextMap()), "alice")
		}
		assert.True(t, startStep(t, w, stepListeners+"/"), "the listeners are taken once the default project can be read")
		_, err := s.a.settings.With(t.Context(), "worded")
		assert.NoError(t, err)
	})

	t.Run("a project of the host that was passed over", func(t *testing.T) {
		t.Parallel()
		const unread = `{"login":["alice@acme.example"]}`
		w := newWorkWorld(t)
		startStaff(t, w)
		own := []string{"staff", wiringDefaultProject}
		set := func(config string) {
			for _, id := range own {
				w.exec(t, id, `UPDATE projects SET config_json = '`+config+`' WHERE id = @project`)
			}
		}
		set(unread)

		require.NoError(t, newStartServer(t, w).begin(t.Context()))
		for _, id := range own {
			assert.JSONEq(t, unread, keptStored(t, w.db, id).config, "it is not given what a project starts with")
		}

		set(`{"login":{"require_2fa":true}}`)
		s := newStartServer(t, w)
		require.NoError(t, s.begin(t.Context()))
		for _, id := range own {
			ctx, err := s.a.settings.With(t.Context(), id)
			require.NoError(t, err)
			assert.True(t, identity.ProjectOf(ctx).Ways.TwoSteps, id)
		}
	})

	t.Run("a project that was passed over and is corrected while the server runs", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		startProject(t, w, "waits", `[]`)
		startProject(t, w, "acme", `{"login":{"require_2fa":true}}`)
		running := newStartServer(t, w)
		require.NoError(t, running.begin(t.Context()))
		made, err := running.a.settings.NewConfig("made")
		require.NoError(t, err)
		startProject(t, w, "made", made)

		const corrected = `{"login":{"allowed_methods":"passkey","require_2fa":true}}`
		w.exec(t, "waits", `UPDATE projects SET config_json = '`+corrected+`' WHERE id = @project`)
		refused := func(err error) {
			t.Helper()
			unreadable, is := errors.AsType[*identity.UnreadableSettingsError](err)
			require.True(t, is, "%v", err)
			assert.Equal(t, "waits", unreadable.ProjectID)
		}
		_, err = running.a.settings.With(t.Context(), "waits")
		refused(err)
		before := keptStored(t, w.db, "waits")
		_, err = running.a.settings.Save(t.Context(), "waits", before.version,
			`{"login":{"allowed_methods":"passkey","require_2fa":true},"ways":{"max_emails":3}}`)
		refused(err)
		assert.Equal(t, before, keptStored(t, w.db, "waits"))
		others := map[string]identity.Project{}
		for _, id := range []string{"acme", "made"} {
			_, err := running.a.settings.With(t.Context(), id)
			require.NoError(t, err)
			stored := keptStored(t, w.db, id)
			_, err = running.a.settings.Save(t.Context(), id, stored.version, stored.config)
			require.NoError(t, err)
			in, err := running.a.settings.With(t.Context(), id)
			require.NoError(t, err)
			others[id] = identity.ProjectOf(in)
		}

		next := newStartServer(t, w)
		require.NoError(t, next.begin(t.Context()))
		in, err := next.a.settings.With(t.Context(), "waits")
		require.NoError(t, err)
		assert.True(t, identity.ProjectOf(in).Ways.TwoSteps)
		assert.NotContains(t, identity.ProjectOf(in).Ways.Allowed, identity.WayPassword)
		assert.NotContains(t, identity.ProjectOf(in).Ways.Allowed, identity.WayEmailCode)
		assert.Zero(t, next.said("project_settings_unreadable"))
		_, err = running.a.settings.With(t.Context(), "waits")
		require.NoError(t, err, "the server that still runs reads it too")
		for id, project := range others {
			in, err := next.a.settings.With(t.Context(), id)
			require.NoError(t, err)
			assert.Equal(t, project, identity.ProjectOf(in), id)
		}
	})

	t.Run("a project of the host that cannot take the server's ways", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		w.deps.Config.ProjectWaysJSON = `{"addresses_kept":"digest_of_work","own_addresses":"public_mail","address_in_tokens":false,"addresses_listed":false}`
		startOlderAccount(t, w, wiringDefaultProject)
		w.exec(t, wiringDefaultProject, `INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain,
				use, is_main, state, added_at_ms, proved_at_ms)
			VALUES ('erin-mail', @project, 'erin', 'email', 'erin@acme.example', 'erin@acme.example', 'acme.example',
				'sign_in', true, 'active', 1, 1)`)
		s := newStartServer(t, w)
		require.NoError(t, s.begin(t.Context()))

		left := s.lines.FilterMessage("host_project_not_filled").All()
		require.Len(t, left, 1)
		assert.Equal(t, wiringDefaultProject, left[0].ContextMap()["project_id"])
		assert.Equal(t, 1, s.said("server_ready"))
	})

	t.Run("a relay without an address", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		w.deps.Config.SMTPHost, w.deps.Config.SMTPFrom = "mail.example.com", ""
		s := newStartServer(t, w)
		require.NoError(t, s.begin(t.Context()), "whoever verified an address of their own can send")
		warned := s.lines.FilterMessage("host_mail_has_no_address").All()
		require.Len(t, warned, 1)
		assert.Equal(t, zapcore.WarnLevel, warned[0].Level)
		assert.Equal(t, "GATEWAY_SMTP_FROM", warned[0].ContextMap()["setting"])
	})

	t.Run("one that was not moved", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		startListening(w, "https://acme.example/events")
		startOlderAccount(t, w, wiringDefaultProject)
		s := newStartServer(t, w)
		err := s.begin(t.Context())
		require.ErrorContains(t, err, "identity migrate", "it names the command that moves it")
		assert.ErrorContains(t, err, "project "+wiringDefaultProject)
		assert.NotContains(t, err.Error(), "erin")
		assert.False(t, startStep(t, w, stepListeners), "what comes after it did not run")
		assert.Zero(t, s.said("server_ready"))
	})

	t.Run("a step fails", func(t *testing.T) {
		t.Parallel()
		for name, tc := range map[string]struct {
			change func(t *testing.T, w *workWorld)
			says   []string
			// adopted says whether the host's defaults were adopted before it.
			adopted bool
		}{
			"a project of the host is not there": {
				change: func(_ *testing.T, w *workWorld) { w.deps.Config.StaffProjectID = "staff" },
				says:   []string{"adopting the defaults of the host", "project staff"},
				// The projects before it have them, and the next start goes on from there.
				adopted: true,
			},
			"a listener of a project that is not there": {
				change: func(_ *testing.T, w *workWorld) {
					w.deps.Config.WebhookSubscriptions = `[{"url":"https://acme.example/events","secret":"secret","project_id":"nowhere"}]`
				},
				says:    []string{"importing what the environment names", "GATEWAY_WEBHOOK_SUBSCRIPTIONS[0]", "nowhere"},
				adopted: true,
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				w := newWorkWorld(t)
				tc.change(t, w)
				s := newStartServer(t, w)
				err := s.begin(t.Context())
				for _, says := range tc.says {
					require.ErrorContains(t, err, says)
				}
				assert.Equal(t, tc.adopted, strings.Contains(keptStored(t, w.db, wiringDefaultProject).config, `"ways"`))
				assert.False(t, startStep(t, w, stepListeners), "a step that fails is not recorded, and none runs after it")
				assert.Zero(t, s.said("server_ready"))
			})
		}
	})

	t.Run("two servers at once", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		startListening(w, "https://acme.example/events")
		w.deps.Config.SCIMEnabled = true
		w.deps.Config.SCIMProjectID, w.deps.Config.SCIMBearerToken = wiringDefaultProject, startToken
		servers := []*startServer{newStartServer(t, w), newStartServer(t, w)}
		startAtOnce(t, servers)
		for _, line := range []string{
			"project_settings_carried", "webhook_subscriptions_import_done", "scim_token_imported",
		} {
			assert.Equal(t, 1, servers[0].said(line)+servers[1].said(line), line)
		}
		for _, s := range servers {
			assert.Equal(t, 1, s.said("server_ready"))
		}
	})
}

func TestTwoServersOnOneDatabase(t *testing.T) {
	t.Parallel()
	w := routesWorld(t)
	startListening(w, "https://acme.example/events")
	w.deps.Config.SCIMEnabled = true
	w.deps.Config.SCIMProjectID, w.deps.Config.SCIMBearerToken = wiringDefaultProject, startToken
	servers := []*startServer{newStartServer(t, w), newStartServer(t, w)}
	startAtOnce(t, servers)

	for _, line := range []string{
		"project_settings_carried", "webhook_subscriptions_import_done", "scim_token_imported",
	} {
		assert.Equal(t, 1, servers[0].said(line)+servers[1].said(line), line)
	}
	assert.Equal(t, 1, startCount(t, w, `SELECT count(*) FROM project_webhook_subscriptions WHERE project_id = @project`))
	assert.Equal(t, 1, startCount(t, w, `SELECT count(*) FROM project_scim_tokens WHERE project_id = @project`))

	// Each answers with who it finds asking. The gate is not in it: what it says of a caller is tested on its own.
	says := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get(middleware.AuthenticatedUserIDHeader)) //nolint:gosec // G705: a stand-in that tells its test what it heard.
	}
	first, second := servers[0], servers[1]
	one, other := routesAround(t, first, says), routesAround(t, second, says)
	asks := func(server http.Handler, bearer string) string {
		t.Helper()
		r := routesRequest("POST "+routesCall+"AnyCall", "")
		r.Header.Set("Authorization", "Bearer "+bearer)
		answer := routesAnswer(server, r)
		assert.Equal(t, http.StatusOK, answer.Code, answer.Body)
		return answer.Body.String()
	}

	ctx, err := first.a.settings.With(t.Context(), wiringDefaultProject)
	require.NoError(t, err)
	var in identity.SignedIn
	require.NoError(t, first.h.db.InTx(ctx, func(ctx context.Context) (err error) {
		in, err = first.a.session.Open(ctx, identity.NewSession{UserID: "alice", Proved: []identity.SessionProof{{
			Way: identity.WayEmailCode, IdentifierID: "alice-mail", ProvedAtMs: w.clock.Load(),
		}}})
		return err
	}))
	assert.Equal(t, "alice", asks(one, in.AccessToken))
	assert.Equal(t, "alice", asks(other, in.AccessToken), "a session is good at every server")

	// It ends at the first, which forgets it. The other may go on with what it remembers, for a minute at the most.
	require.NoError(t, first.a.session.Session(ctx, in.SID, identity.End{Why: "signed_out", By: "alice"}))
	assert.Empty(t, asks(one, in.AccessToken))
	w.clock.Add((w.deps.Config.SessionCacheTTL() + time.Second).Milliseconds())
	assert.Empty(t, asks(other, in.AccessToken), "and is refused there once it ended elsewhere")
	assert.Equal(t, "bob", asks(other, routesToken(t, w, func(c *jwt.Claims) { c.Sub, c.SID = "bob", routesBobs })),
		"the token would still be good: it is the session that ended")
}

// startAtOnce lets servers begin in the same moment, and demands that each gets through.
func startAtOnce(t *testing.T, servers []*startServer) {
	t.Helper()
	var all sync.WaitGroup
	ready, errs := make(chan struct{}), make([]error, len(servers))
	for i, s := range servers {
		all.Go(func() {
			<-ready
			errs[i] = s.begin(t.Context())
		})
	}
	close(ready)
	all.Wait()
	require.NoError(t, errors.Join(errs...))
}

// startStaff names a project as the one of the host's staff, and adds it as the server that comes before begin does.
func startStaff(t *testing.T, w *workWorld) {
	t.Helper()
	w.deps.Config.StaffProjectID = "staff"
	startProject(t, w, "staff", `{"access":{"mode":"invite"}}`)
}

// startStaffKey is the key a server said the staff's project has, and whether it gave it.
func startStaffKey(t *testing.T, s *startServer) (key string, given bool) {
	t.Helper()
	said := s.lines.FilterMessage("staff_project_ensured").All()
	require.Len(t, said, 1)
	fields := said[0].ContextMap()
	require.Equal(t, "staff", fields["project_id"])
	key, _ = fields["publishable_key"].(string)
	require.NotEmpty(t, key)
	given, _ = fields["key_given"].(bool)
	return key, given
}

// startStaffKeys counts the public keys the staff's project ever had, and the lines the audit list has of them.
func startStaffKeys(t *testing.T, w *workWorld) (keys, lines int) {
	t.Helper()
	require.NoError(t, w.db.QueryRow(keptIn(t, "staff"), `
		SELECT (SELECT count(*) FROM project_credentials WHERE project_id = $1 AND kind = 'publishable'),
			(SELECT count(*) FROM audit_events WHERE project_id = $1 AND event_type = 'project_credential_created')`,
		"staff").Scan(&keys, &lines))
	return keys, lines
}

func TestStaffKey(t *testing.T) {
	t.Parallel()

	t.Run("once, and again when none is left", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		startStaff(t, w)
		first := newStartServer(t, w)
		require.NoError(t, first.begin(t.Context()))
		key, given := startStaffKey(t, first)
		assert.True(t, given)
		named, err := w.deps.ProjectResolver.ResolveByCredential(t.Context(), key)
		require.NoError(t, err)
		require.NotNil(t, named)
		assert.Equal(t, "staff", named.ID, "an app that sends it is in the staff's project")

		again := newStartServer(t, w)
		require.NoError(t, again.begin(t.Context()))
		same, given := startStaffKey(t, again)
		assert.Equal(t, key, same)
		assert.False(t, given)
		keys, lines := startStaffKeys(t, w)
		assert.Equal(t, []int{1, 1}, []int{keys, lines})

		w.exec(t, "staff", `UPDATE project_credentials SET status = 'revoked', revoked_at_ms = 1 WHERE project_id = @project`)
		after := newStartServer(t, w)
		require.NoError(t, after.begin(t.Context()))
		other, given := startStaffKey(t, after)
		assert.NotEqual(t, key, other, "one that somebody ended stays ended")
		assert.True(t, given)
		last := newStartServer(t, w)
		require.NoError(t, last.begin(t.Context()))
		same, given = startStaffKey(t, last)
		assert.Equal(t, other, same)
		assert.False(t, given)
		keys, lines = startStaffKeys(t, w)
		assert.Equal(t, []int{2, 2}, []int{keys, lines})
	})

	t.Run("two servers at once", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		startStaff(t, w)
		servers := []*startServer{newStartServer(t, w), newStartServer(t, w)}
		startAtOnce(t, servers)
		one, oneGave := startStaffKey(t, servers[0])
		two, twoGave := startStaffKey(t, servers[1])
		assert.Equal(t, one, two)
		assert.NotEqual(t, oneGave, twoGave)
		keys, lines := startStaffKeys(t, w)
		assert.Equal(t, []int{1, 1}, []int{keys, lines})
	})

	t.Run("a host without staff", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		s := newStartServer(t, w)
		require.NoError(t, keepStaffKey(t.Context(), s.h, s.a))
		assert.Zero(t, s.lines.Len())
	})
}

func TestImportOnce(t *testing.T) {
	t.Parallel()

	t.Run("each is taken once", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		startListening(w, "https://acme.example/events?token=of-the-listener")
		cfg := w.deps.Config
		cfg.SCIMEnabled, cfg.SCIMProjectID, cfg.SCIMBearerToken = true, wiringDeveloperProject, startToken
		cfg.NativeOAuthProductProjects = "desk=" + wiringDeveloperProject

		first := newStartServer(t, w)
		require.NoError(t, importOnce(t.Context(), first.deps, first.h, first.a))
		def, err := first.a.settings.With(t.Context(), wiringDefaultProject)
		require.NoError(t, err)
		listening, err := first.a.event.Listeners(def)
		require.NoError(t, err)
		require.Len(t, listening, 1, "one that names no project is the default project's")
		assert.Equal(t, []string{"user.created"}, listening[0].EventTypes)
		var directories int
		dev := keptIn(t, wiringDeveloperProject)
		require.NoError(t, w.db.QueryRow(dev, `SELECT count(*) FROM project_scim_tokens WHERE project_id = $1`,
			wiringDeveloperProject).Scan(&directories))
		assert.Equal(t, 1, directories)
		taken := []string{"webhook_subscriptions_import_done", "scim_token_imported", "native_products_imported"}
		for _, line := range taken {
			assert.Equal(t, 1, first.said(line), line)
		}
		for _, line := range first.lines.All() {
			for key, value := range line.ContextMap() {
				if text, is := value.(string); is {
					assert.NotContains(t, text, startToken, key)
					assert.NotContains(t, text, "of-the-listener", key)
				}
			}
		}

		// Somebody took the listener away since, and the environment still names it.
		require.NoError(t, first.a.event.RemoveListener(def, listening[0].ID))
		again := newStartServer(t, w)
		require.NoError(t, importOnce(t.Context(), again.deps, again.h, again.a))
		listening, err = again.a.event.Listeners(def)
		require.NoError(t, err)
		assert.Empty(t, listening, "it does not come back")
		for _, line := range taken {
			assert.Zero(t, again.said(line), line)
		}
		for _, line := range []string{"webhook_subscriptions_environment_ignored", "scim_token_environment_ignored"} {
			assert.Equal(t, 1, again.said(line), "somebody who changes the setting is told that nobody reads it: "+line)
		}

		// By now the setting is no list any more, which is nobody's concern.
		cfg.WebhookSubscriptions = "[{"
		later := newStartServer(t, w)
		require.NoError(t, importOnce(t.Context(), later.deps, later.h, later.a))
	})

	t.Run("nothing is named", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		w.deps.Config.SCIMEnabled = true
		s := newStartServer(t, w)
		require.NoError(t, importOnce(t.Context(), s.deps, s.h, s.a))
		assert.Zero(t, s.lines.Len())
		assert.True(t, startStep(t, w, stepListeners), "what is named later is not taken: it is added with a call")
	})

	t.Run("what is off is taken when it is on", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		startListening(w, "https://acme.example/events")
		cfg := w.deps.Config
		cfg.SCIMProjectID, cfg.SCIMBearerToken = wiringDefaultProject, startToken
		cfg.WebhooksEnabled = false
		off := newStartServer(t, w)
		require.NoError(t, importOnce(t.Context(), off.deps, off.h, off.a))
		assert.Zero(t, off.lines.Len())

		cfg.WebhooksEnabled, cfg.SCIMEnabled = true, true
		on := newStartServer(t, w)
		require.NoError(t, importOnce(t.Context(), on.deps, on.h, on.a))
		for _, line := range []string{"webhook_subscriptions_import_done", "scim_token_imported"} {
			assert.Equal(t, 1, on.said(line), line)
		}
	})

	const corrected = `{"login":{"require_2fa":true}}`
	for _, unread := range []string{`[]`, `{"login":["alice@acme.example"]}`} {
		t.Run("the directory token of a project whose settings cannot be read, "+unread, func(t *testing.T) {
			t.Parallel()
			w := newWorkWorld(t)
			startProject(t, w, "waits", unread)
			cfg := w.deps.Config
			cfg.SCIMEnabled, cfg.SCIMProjectID, cfg.SCIMBearerToken = true, "waits", startToken
			tokens := func() (n int) {
				t.Helper()
				require.NoError(t, w.db.QueryRow(keptIn(t, "waits"),
					`SELECT count(*) FROM project_scim_tokens WHERE project_id = 'waits'`).Scan(&n))
				return n
			}

			for range 2 {
				s := newStartServer(t, w)
				require.NoError(t, s.begin(t.Context()), "one project's settings stop no start")
				assert.Equal(t, 1, s.said("server_ready"))
				waits := s.lines.FilterMessage("scim_token_import_waits").All()
				require.Len(t, waits, 1)
				assert.Equal(t, "waits", waits[0].ContextMap()["project_id"])
				for _, line := range s.lines.All() {
					said := fmt.Sprint(line.Message, line.ContextMap())
					assert.NotContains(t, said, startToken)
					assert.NotContains(t, said, "alice")
				}
				assert.Zero(t, tokens())
			}

			w.exec(t, "waits", `UPDATE projects SET config_json = '`+corrected+`' WHERE id = @project`)
			for _, times := range []int{1, 0} {
				s := newStartServer(t, w)
				require.NoError(t, s.begin(t.Context()))
				assert.Equal(t, times, s.said("scim_token_imported"))
				assert.Zero(t, s.said("scim_token_import_waits"))
				assert.Equal(t, 1, tokens())
			}
		})
	}

	for _, waiting := range []string{"waits", wiringDefaultProject} {
		t.Run("listeners beside a project whose settings cannot be read, "+waiting, func(t *testing.T) {
			t.Parallel()
			w := newWorkWorld(t)
			startProject(t, w, "acme", `{}`)
			if waiting != wiringDefaultProject {
				startProject(t, w, waiting, `{}`)
			}
			w.exec(t, waiting, `UPDATE projects SET config_json = '[]' WHERE id = @project`)
			named := `,"project_id":"` + waiting + `"`
			if waiting == wiringDefaultProject {
				named = ""
			}
			w.deps.Config.WebhookSubscriptions = `[{"url":"https://waits.example/events","secret":"of-the-listener"` + named + `},
				{"url":"https://acme.example/events","secret":"of-the-listener","project_id":"acme"}]`
			listening := func(s *startServer, project string) []string {
				t.Helper()
				in, err := s.a.settings.With(t.Context(), project)
				require.NoError(t, err)
				list, err := s.a.event.Listeners(in)
				require.NoError(t, err)
				ids := make([]string, len(list))
				for i, one := range list {
					ids[i] = one.ID
				}
				return ids
			}

			first := newStartServer(t, w)
			require.NoError(t, first.begin(t.Context()))
			taken := listening(first, "acme")
			require.Len(t, taken, 1, "what the other project set keeps no event from this one")
			assert.Equal(t, 1, first.said("webhook_subscriptions_import_done"))
			in, err := first.a.settings.With(t.Context(), "acme")
			require.NoError(t, err)
			require.NoError(t, first.a.event.RemoveListener(in, taken[0]))

			second := newStartServer(t, w)
			require.NoError(t, second.begin(t.Context()))
			assert.Zero(t, second.said("webhook_subscriptions_import_done"))
			for _, s := range []*startServer{first, second} {
				waits := s.lines.FilterMessage("webhook_subscriptions_import_waits").All()
				require.Len(t, waits, 1, "each start says what waits")
				assert.Equal(t, waiting, waits[0].ContextMap()["project_id"])
				for _, line := range s.lines.All() {
					assert.NotContains(t, fmt.Sprint(line.Message, line.ContextMap()), "of-the-listener")
				}
			}
			id := waiting
			if named == "" {
				id = ""
			}
			assert.True(t, startStep(t, w, stepListeners+"/"+id), "it waits")

			w.exec(t, waiting, `UPDATE projects SET config_json = '`+corrected+`' WHERE id = @project`)
			for _, times := range []int{1, 0} {
				s := newStartServer(t, w)
				require.NoError(t, s.begin(t.Context()))
				assert.Equal(t, times, s.said("webhook_subscriptions_import_done"))
				assert.Zero(t, s.said("webhook_subscriptions_import_waits"))
				assert.Len(t, listening(s, waiting), 1)
				assert.Empty(t, listening(s, "acme"), "one that a person removed does not come back")
				assert.False(t, startStep(t, w, stepListeners+"/"+id), "nothing waits any more")
			}

			// Undone and done again, migration 0093 leaves no listener, and of the records it knows the first alone.
			w.exec(t, "acme", `DELETE FROM project_webhook_subscriptions WHERE project_id = @project`)
			w.exec(t, waiting, `DELETE FROM project_webhook_subscriptions WHERE project_id = @project`)
			w.exec(t, waiting, `DELETE FROM upgrade_steps WHERE name = '`+stepListeners+`' AND @project <> ''`)
			afresh := newStartServer(t, w)
			require.NoError(t, afresh.begin(t.Context()))
			assert.Len(t, listening(afresh, waiting), 1)
			assert.Len(t, listening(afresh, "acme"), 1)
		})
	}

	t.Run("a directory token that waited, once an admin decided about the project's own", func(t *testing.T) {
		t.Parallel()
		for name, revokes := range map[string]bool{"rotated": false, "rotated and revoked": true} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				w := newWorkWorld(t)
				startProject(t, w, "waits", `[]`)
				cfg := w.deps.Config
				cfg.SCIMEnabled, cfg.SCIMProjectID, cfg.SCIMBearerToken = true, "waits", startToken
				s := newStartServer(t, w)
				require.NoError(t, s.begin(t.Context()))
				require.Equal(t, 1, s.said("scim_token_import_waits"))
				require.True(t, startStep(t, w, "scim_token_from_environment/waits"))

				// Corrected in the words of today, it is served without another start.
				w.exec(t, "waits", `UPDATE projects SET config_json = '{"ways":{},"look":{}}' WHERE id = @project`)
				in, err := s.a.settings.With(t.Context(), "waits")
				require.NoError(t, err)
				_, _, err = s.a.directory.RotateProject(in, "waits", false)
				require.NoError(t, err)
				assert.False(t, startStep(t, w, "scim_token_from_environment/waits"), "it waits no longer")
				if revokes {
					require.NoError(t, s.a.directory.RevokeProject(in, "waits", false))
				}

				next := newStartServer(t, w)
				require.NoError(t, next.begin(t.Context()))
				assert.Zero(t, next.said("scim_token_imported"))
				token, err := next.a.directory.ProjectToken(in, "waits")
				require.NoError(t, err)
				assert.Equal(t, !revokes, token.Set, "what the admin decided stays")
			})
		}
	})

	t.Run("listeners that name no project, once they were taken", func(t *testing.T) {
		t.Parallel()
		for name, change := range map[string]func(t *testing.T, w *workWorld){
			"another project is the default": func(_ *testing.T, w *workWorld) { w.deps.Config.DefaultProjectID = "acme" },
			"the default project is suspended": func(t *testing.T, w *workWorld) {
				t.Helper()
				w.exec(t, wiringDefaultProject, `UPDATE projects SET status = 'suspended' WHERE id = @project`)
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				w := newWorkWorld(t)
				startProject(t, w, "acme", `{"ways":{},"look":{}}`)
				startProject(t, w, "waits", `[]`)
				w.deps.Config.WebhookSubscriptions = `[{"url":"https://acme.example/events","secret":"secret"},
					{"url":"https://waits.example/events","secret":"secret","project_id":"waits"}]`
				counts := func(project string) (n int) {
					t.Helper()
					require.NoError(t, w.db.QueryRow(keptIn(t, project),
						`SELECT count(*) FROM project_webhook_subscriptions WHERE project_id = $1`, project).Scan(&n))
					return n
				}
				first := newStartServer(t, w)
				require.NoError(t, importOnce(t.Context(), first.deps, first.h, first.a))
				require.Equal(t, 1, counts(wiringDefaultProject))

				change(t, w)
				second := newStartServer(t, w)
				require.NoError(t, importOnce(t.Context(), second.deps, second.h, second.a), "what was taken stops nothing")
				assert.Equal(t, 1, second.said("webhook_subscriptions_import_waits"))
				w.exec(t, "waits", `UPDATE projects SET config_json = '{"ways":{},"look":{}}' WHERE id = @project`)
				third := newStartServer(t, w)
				require.NoError(t, importOnce(t.Context(), third.deps, third.h, third.a))
				assert.Equal(t, 1, counts("waits"))
				assert.Equal(t, 1, counts(wiringDefaultProject))
				assert.Zero(t, counts("acme"), "the entry was the other project's")
				assert.True(t, startStep(t, w, stepListeners))
			})
		}
	})

	for name, tc := range map[string]struct {
		change func(*Deps)
		says   string
	}{
		"listeners that cannot be read": {
			func(d *Deps) { d.Config.WebhookSubscriptions = "[{" }, "GATEWAY_WEBHOOK_SUBSCRIPTIONS must be a JSON array",
		},
		"listeners without a default project": {
			func(d *Deps) {
				d.Config.WebhookSubscriptions = `[{"url":"https://acme.example/events","secret":"secret"}]`
				d.Config.DefaultProjectID = "nowhere"
			},
			"the default project",
		},
		"half of a directory": {
			func(d *Deps) { d.Config.SCIMEnabled, d.Config.SCIMBearerToken = true, startToken },
			"the token of a directory",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorkWorld(t)
			s := newStartServer(t, w)
			tc.change(&s.deps)
			err := importOnce(t.Context(), s.deps, s.h, s.a)
			require.ErrorContains(t, err, tc.says)
			assert.NotContains(t, err.Error(), startToken)
		})
	}
}

func TestTellAfterwards(t *testing.T) {
	t.Parallel()
	w := newWorkWorld(t)
	// Two of them had an address and a username that the move left with Bob. Alice alone has an address left.
	for _, statement := range slices.Concat([]string{workPeople, workNames[0]}, []string{
		`INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, state, added_at_ms,
				proved_at_ms, taken_back_at_ms)
			VALUES
				('bob-mail', @project, 'bob', 'email', 'sales@acme.example', 'sales@acme.example', 'acme.example', 'sign_in', 'active', 1, 1, 0),
				('alice-lost', @project, 'alice', 'email', 'sales@acme.example', 'sales@acme.example', 'acme.example', 'sign_in', 'taken_back', 1, 0, 5)`,
		`INSERT INTO identifiers (id, project_id, user_id, kind, value, use, state, added_at_ms, proved_at_ms, taken_back_at_ms)
			VALUES
				('bob-name', @project, 'bob', 'username', 'sales', 'sign_in', 'active', 1, 1, 0),
				('carol-lost', @project, 'leaving', 'username', 'sales', 'sign_in', 'taken_back', 1, 1, 5)`,
	}) {
		w.exec(t, wiringDefaultProject, statement)
	}
	const (
		lines = `SELECT count(*) FROM audit_events WHERE project_id = @project AND event_type = 'identity_unlinked'`
		mails = `SELECT count(*) FROM outgoing_messages WHERE project_id = @project AND kind = 'way_removed'`
	)

	failing := newStartServer(t, w)
	ended, end := context.WithCancel(t.Context())
	end()
	tellAfterwards(ended, failing.h, failing.a)
	assert.Equal(t, 1, failing.said("names_of_two_not_told"))
	assert.Zero(t, startCount(t, w, lines), "all of it is undone")

	first := newStartServer(t, w)
	tellAfterwards(t.Context(), first.h, first.a)
	told := first.lines.FilterMessage("names_of_two_told").All()
	require.Len(t, told, 1, "the start after it tries again")
	assert.EqualValues(t, 2, told[0].ContextMap()["names"])
	assert.Equal(t, 2, startCount(t, w, lines))
	assert.Equal(t, 1, startCount(t, w, mails))

	again := newStartServer(t, w)
	tellAfterwards(t.Context(), again.h, again.a)
	assert.Zero(t, again.lines.Len(), "nobody is told twice, and nobody is no line")
	assert.Equal(t, 2, startCount(t, w, lines))
	assert.Equal(t, 1, startCount(t, w, mails))
	assert.True(t, startStep(t, w, "tell_names_of_two"))
}
