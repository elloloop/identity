package app

import (
	"context"
	"crypto/x509"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/events"
)

const (
	// workDigests is a project that keeps digests of addresses, and changed the key they are made with.
	workDigests = "beta"
	// workStarted is how long before hostTime that key was changed. By hostTime the one from before is over.
	workStarted = 100 * 24 * time.Hour
)

// workWorld is a server's database with something due for every piece of work by the clock, and whoever its servers
// call: an address of the test's own and a relay that keeps what it is given.
type workWorld struct {
	deps    Deps
	db      *store.DB
	clock   atomic.Int64
	outside *httptest.Server

	mu     sync.Mutex
	heard  map[string]int // how often each event and each word to an app came
	mailed map[string]int // how often each message came, by its id
}

func newWorkWorld(t *testing.T) *workWorld {
	t.Helper()
	w := &workWorld{heard: map[string]int{}, mailed: map[string]int{}}
	w.outside = httptest.NewTLSServer(http.HandlerFunc(w.hear))
	t.Cleanup(w.outside.Close)

	w.deps, w.db = keptWorld(t, map[string]string{
		wiringDefaultProject:   `{"look":{"source":"host_default","name":"Acme"}}`,
		wiringDeveloperProject: `{"look":{"name":"Acme","sender_address":"no-reply@acme.example"}}`,
		workDigests:            `{}`,
	})
	w.clock.Store(hostTime.Add(-workStarted).UnixMilli())
	w.deps.Clock = func() time.Time { return time.UnixMilli(w.clock.Load()) }
	w.deps.MeterProvider = metricnoop.NewMeterProvider()
	w.deps.DNSResolver = workNoNames{}
	w.deps.EmailTransport = w
	w.deps.Outside.Networks = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	w.deps.Outside.Roots = x509.NewCertPool()
	w.deps.Outside.Roots.AddCert(w.outside.Certificate())

	cfg := w.deps.Config
	cfg.JWTIssuer, cfg.SMTPFrom = "https://auth.example.com", "no-reply@example.com"
	cfg.WebhooksEnabled, cfg.WebhooksBatchSize, cfg.WebhooksWorkerIntervalSeconds = true, 50, 1
	cfg.WebhooksBackoffBaseSeconds, cfg.WebhooksBackoffMaxSeconds = 2, 300
	cfg.AnonymousRetentionDays, cfg.AssuranceDeviceRetentionDays = 30, 90
	cfg.NonHumanIdentitiesEnabled = true
	cfg.RevocationMode, cfg.SessionCacheTTLSeconds = config.RevocationModeSession, 60
	return w
}

// workNoNames is a resolver that knows no name.
type workNoNames struct{}

func (workNoNames) LookupTXT(_ context.Context, host string) ([]string, error) {
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// Send stands for the relay.
func (w *workWorld) Send(_ context.Context, m email.Message) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.mailed[m.ID]++
	return nil
}

// hear stands for a product that listens to events and for an app that is told of a session that ended.
func (w *workWorld) hear(_ http.ResponseWriter, r *http.Request) {
	what := "event " + r.Header.Get(events.EventIDHeader)
	if r.URL.Path == "/app" {
		what = "a word that is none"
		if r.PostFormValue("logout_token") != "" {
			what = "the end of a session"
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.heard[what]++
}

// came is what was heard and mailed so far.
func (w *workWorld) came() (heard, mailed map[string]int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return maps.Clone(w.heard), maps.Clone(w.mailed)
}

// server is one more server on this database, whose work is counted into said.
func (w *workWorld) server(t *testing.T, said *workSaid) (*areas, *clockwork) {
	t.Helper()
	deps := w.deps
	deps.MetricsRegistry = prometheus.NewRegistry()
	h, a := areasUpTo(t, deps, w.db, "")
	list := workOf(h, a)
	for i, piece := range list {
		list[i].run = func(ctx context.Context) (int, error) {
			n, err := piece.run(ctx)
			said.add(piece.name, n)
			return n, err
		}
	}
	c, err := clockworkOf(h, list, a.settings.Each)
	require.NoError(t, err)
	return a, c
}

// exec runs a statement of one project, with what the statements of this file name.
func (w *workWorld) exec(t *testing.T, projectID, statement string) {
	t.Helper()
	_, err := w.db.Exec(keptIn(t, projectID), statement, w.named(projectID))
	require.NoError(t, err, statement)
}

func (w *workWorld) named(projectID string) pgx.NamedArgs {
	return pgx.NamedArgs{"project": projectID, "now": hostTime.UnixMilli(), "app": w.outside.URL + "/app"}
}

// workSaid is how much the runs of each piece of work said they did, on all servers together.
type workSaid struct {
	mu   sync.Mutex
	done map[string]int
}

func (s *workSaid) add(name string, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done == nil {
		s.done = map[string]int{}
	}
	s.done[name] += n
}

// workDue is something due for one piece of work.
type workDue struct {
	// project is where it is due; the default project where it says none.
	project string
	// seed makes it due, where neither workPeople nor makeDue does already.
	seed []string
	// rows is how many rows that is, and so what the runs say together.
	rows int
	// twice says that both servers may do it: they ask somebody outside, and write the same answer.
	twice bool
	// left counts what is still due.
	left string
}

// workInMemory is the work that is on one server and in no table, with the reason.
var workInMemory = map[string]string{
	"help": "who asks for help waits on the server that was asked, and no other server sees it",
}

// workPeople are the accounts of the default project that the rows below are of. Alice alone has an address, so that no
// message goes out but the one that is due.
const workPeople = `
	INSERT INTO users (id, project_id, name, status, is_anonymous, anonymous_last_seen_ms, deletion_scheduled_at_ms,
		identity_kind, owner_user_id, created_at_ms, updated_at_ms)
	VALUES
		('alice', @project, 'Alice', 'active', false, 0, 0, 'human', '', @now, @now),
		('bob', @project, 'Bob', 'active', false, 0, 0, 'human', '', @now, @now),
		('leaving', @project, 'Carol', 'pending_deletion', false, 0, 1, 'human', '', 1, 1),
		('nameless', @project, '', 'active', true, 1, 0, 'human', '', 1, 1),
		('robot-idle', @project, 'Reports', 'active', false, 0, 0, 'non_human', 'bob', @now, @now),
		('robot-off', @project, 'Backups', 'deactivated', false, 0, 0, 'non_human', 'bob', @now, @now)`

// workNames is what else those rows hang on: Alice's address, a company, an app, and the client of a non-human identity.
var workNames = []string{
	`INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, is_main, state,
		added_at_ms, proved_at_ms)
	VALUES ('alice-mail', @project, 'alice', 'email', 'alice@acme.example', 'alice@acme.example', 'acme.example',
		'sign_in', true, 'active', 1, 1)`,
	`INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
	VALUES ('acme', @project, 'Acme', 'claimed', 1, 1)`,
	`INSERT INTO oidc_clients (project_id, id, name, type, redirect_uris, scopes, require_pkce, require_consent,
		access_token_seconds, id_token_seconds, revision, created_at_ms, updated_at_ms)
	VALUES (@project, 'desk', 'Desk', 'public', '["https://desk.example.com/back"]', '["openid"]', true, false,
		300, 300, 1, 1, 1)`,
}

// workTable is something due for every piece of work, by its name.
var workTable = map[string]workDue{
	"messages": {rows: 1, left: `SELECT count(*) FROM outgoing_messages WHERE project_id = @project AND sent_at_ms = 0`},
	"events": {
		rows: 1, left: `SELECT count(*) FROM event_deliveries WHERE project_id = @project AND delivered_at_ms = 0`,
	},
	"app_words": {
		seed: []string{`INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, began_at_ms, expires_at_ms,
				ended_at_ms, ended_why, tell, next_tell_at_ms)
			VALUES ('to-tell', @project, 'desk', 'bob', 'told', 1, @now, @now, 'signed_out',
				jsonb_build_object('kind', 'oidc', 'url', @app::text), 1)`},
		rows: 1, left: `SELECT count(*) FROM app_sessions WHERE project_id = @project AND next_tell_at_ms > 0`,
	},

	"sessions": {
		seed: []string{`INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms)
			VALUES ('ran-out', @project, 'ran-out', 'bob', 1)`},
		rows: 1, left: `SELECT count(*) FROM sessions WHERE project_id = @project AND revoked_at_ms = 0`,
	},
	"app_sessions": {
		seed: []string{`INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, began_at_ms, expires_at_ms)
			VALUES ('over', @project, 'desk', 'bob', 'over', 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM app_sessions WHERE project_id = @project AND ended_at_ms = 0`,
	},
	"programs": {
		seed: []string{`INSERT INTO program_grants (id, project_id, user_id, name, resource, scopes, proofs, made_at_ms, ends_at_ms)
			VALUES ('ran-out', @project, 'bob', 'Nightly export', 'https://files.example.com', '{files.read}', '[]', 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM program_grants WHERE project_id = @project AND ended_at_ms = 0`,
	},
	"guests": {
		seed: []string{`INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status,
				ends_at_ms, created_at_ms, updated_at_ms)
			VALUES ('visit', @project, 'acme', 'bob', 'bob-mail', 'invited', 'guest', 'active', 1, 1, 1)`},
		rows: 1,
		left: `SELECT count(*) FROM tenant_memberships WHERE project_id = @project AND status = 'active'
			AND ends_at_ms > 0 AND ends_at_ms <= @now`,
	},
	"guardian_invitations": {
		seed: []string{`INSERT INTO guardian_invitations (id, project_id, child_user_id, email, invited_by_user_id, token_sha256,
				status, created_at_ms, expires_at_ms)
			VALUES ('ran-out', @project, 'bob', 'carol@acme.example', 'alice', sha256('ran out'), 'open', 1, 2)`},
		rows: 1, left: `SELECT count(*) FROM guardian_invitations WHERE project_id = @project`,
	},
	"guests_ending": {
		seed: []string{
			`INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
			VALUES ('visited', @project, 'Visited', 'claimed', 1, 1)`,
			`INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status,
				ends_at_ms, created_at_ms, updated_at_ms)
			VALUES ('ending', @project, 'visited', 'bob', 'bob-mail', 'invited', 'guest', 'active', @now::bigint + 1000, 1, 1)`,
		},
		rows: 1,
		left: `SELECT count(*) FROM tenant_memberships WHERE project_id = @project AND ends_at_ms > @now AND ends_told_at_ms = 0`,
	},
	"passkey_challenges": {
		seed: []string{`INSERT INTO passkey_challenges (id, project_id, challenge, challenge_type, expires_at_ms, created_at_ms)
			VALUES ('challenge', @project, 'challenge', 'authentication', 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM passkey_challenges WHERE project_id = @project`,
	},

	"proofs": {
		seed: []string{`INSERT INTO proof_attempts (id, project_id, use, way, created_at_ms, expires_at_ms)
			VALUES ('attempt', @project, 'sign_in', 'email_code', 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM proof_attempts WHERE project_id = @project`,
	},
	"anonymous_accounts": {rows: 1, left: `SELECT count(*) FROM users WHERE project_id = @project AND is_anonymous`},
	"old_sessions": {
		seed: []string{
			`INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms, revoked_at_ms)
			VALUES ('ended', @project, 'ended', 'bob', 1, 1)`,
			`INSERT INTO refresh_tokens (id, project_id, token_hash, user_id, expires_at_ms, created_at_ms)
			VALUES ('spent', @project, 'spent', 'bob', 1, 1)`,
			`INSERT INTO qr_login_sessions (id, project_id, session_id, status, expires_at_ms, created_at_ms, updated_at_ms)
			VALUES ('code', @project, 'code', 'consumed', 1, 1, 1)`,
		},
		rows: 3,
		left: `SELECT (SELECT count(*) FROM sessions WHERE project_id = @project AND revoked_at_ms = 1)
			+ (SELECT count(*) FROM refresh_tokens WHERE project_id = @project)
			+ (SELECT count(*) FROM qr_login_sessions WHERE project_id = @project)`,
	},
	"deleted_accounts": {
		rows: 1, left: `SELECT count(*) FROM users WHERE project_id = @project AND status = 'pending_deletion'`,
	},
	"password_resets": {
		seed: []string{`INSERT INTO password_reset_tokens (id, project_id, token_hash, user_id, expires_at_ms, created_at_ms)
			VALUES ('link', @project, 'link', 'bob', 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM password_reset_tokens WHERE project_id = @project`,
	},
	"old_programs": {
		seed: []string{`INSERT INTO program_requests (id, project_id, client_id, resource, scopes, redirect_uri, challenge,
				asked_at_ms, expires_at_ms)
			VALUES ('ran-out', @project, 'https://helper.example.com/program', 'https://files.example.com', '{files.read}',
				'https://helper.example.com/back', 'challenge', 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM program_requests WHERE project_id = @project`,
	},
	"old_app_sessions": {
		seed: []string{
			`INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, began_at_ms, expires_at_ms, ended_at_ms, ended_why)
			VALUES ('long-over', @project, 'desk', 'bob', 'long-over', 1, 1, 1, 'signed_out')`,
			`INSERT INTO oidc_authorizations (project_id, id, client_id, client_revision, redirect_uri, scopes,
				created_at_ms, expires_at_ms, status, retain_until_ms, revision)
			VALUES (@project, 'request', 'desk', 1, 'https://desk.example.com/back', '["openid"]', 1, 1, 'pending', 1, 1)`,
			`INSERT INTO oidc_consents (project_id, user_id, client_id, client_revision, scopes, granted_at_ms)
			VALUES (@project, 'somebody-gone', 'desk', 1, '["openid"]', 1)`,
		},
		rows: 3,
		left: `SELECT (SELECT count(*) FROM app_sessions WHERE project_id = @project AND ended_at_ms = 1)
			+ (SELECT count(*) FROM oidc_authorizations WHERE project_id = @project)
			+ (SELECT count(*) FROM oidc_consents WHERE project_id = @project)`,
	},
	"directory_people": {
		seed: []string{`INSERT INTO directory_people (project_id, id, active, updated_at_ms, removed_at_ms)
			VALUES (@project, 'person', false, 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM directory_people WHERE project_id = @project`,
	},
	"old_events": {
		seed: []string{`INSERT INTO event_deliveries (event_id, subscription_id, project_id, payload, created_at_ms,
				next_try_at_ms, delivered_at_ms)
			VALUES ('long-ago', 'listener', @project, '{}', 1, 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM event_deliveries WHERE project_id = @project AND delivered_at_ms = 1`,
	},
	"client_requests": {
		seed: []string{`INSERT INTO client_requests (project_id, user_id, procedure, client_request_id, result_id,
				request_digest, created_at_ms)
			VALUES (@project, 'bob', '/identity.v1.IdentityService/CreateTenant', 'request', 'acme', 'digest', 1)`},
		rows: 1, left: `SELECT count(*) FROM client_requests WHERE project_id = @project`,
	},
	"audit_events": {
		seed: []string{`INSERT INTO audit_events (id, project_id, event_type, occurred_at_ms)
			VALUES ('line', @project, 'login_success', 1)`},
		rows: 1, left: `SELECT count(*) FROM audit_events WHERE project_id = @project AND occurred_at_ms = 1`,
	},
	"sent_messages": {
		seed: []string{`INSERT INTO outgoing_messages (id, project_id, kind, channel, to_digest, language, created_at_ms, sent_at_ms)
			VALUES ('sent', @project, 'way_added', 'mail', '\x01', 'en', 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM outgoing_messages WHERE project_id = @project AND sent_at_ms = 1`,
	},
	"help_requests": {
		seed: []string{`INSERT INTO managed_help_notices (id, project_id, tenant_id, user_id, source_key, created_at_ms)
			VALUES ('notice', @project, 'acme', 'bob', 'network', 1)`},
		rows: 1, left: `SELECT count(*) FROM managed_help_notices WHERE project_id = @project`,
	},
	"invitation_reports": {
		seed: []string{`INSERT INTO invitation_reports (project_id, tenant_id, invitation_id, to_digest, reported_at_ms)
			VALUES (@project, 'acme', 'invitation', '\x01', 1)`},
		rows: 1, left: `SELECT count(*) FROM invitation_reports WHERE project_id = @project`,
	},
	"senders": {
		project: wiringDeveloperProject,
		seed: []string{`INSERT INTO sender_domains (project_id, domain, state, checked_at_ms)
			VALUES (@project, 'acme.example', 'not_ready', 1)`},
		rows: 1, twice: true,
		left: `SELECT count(*) FROM sender_domains WHERE project_id = @project AND checked_at_ms = 1`,
	},
	"idle_non_human_identities": {
		seed: []string{`INSERT INTO non_human_identity_states (project_id, identity_id, unowned_since_ms)
			VALUES (@project, 'robot-idle', 1)`},
		rows: 1,
		left: `SELECT count(*) FROM users WHERE project_id = @project AND identity_kind = 'non_human' AND status = 'active'`,
	},
	"spent_non_human_keys": {
		seed: []string{
			`INSERT INTO non_human_identity_assertions (project_id, identity_id, jti, expires_at_ms)
			VALUES (@project, 'robot-off', 'assertion', 1)`,
			`INSERT INTO non_human_identity_keys (project_id, id, identity_id, name, algorithm, public_key, created_by,
				created_at_ms, expires_at_ms, revoked_at_ms, revocation_reason)
			VALUES (@project, 'key', 'robot-off', 'nightly', 'es256', '\x01', 'bob', 1, 3, 2, 'replaced')`,
			`INSERT INTO non_human_identity_sessions (project_id, sid, identity_id, key_id, created_at_ms, renewed_at_ms, expires_at_ms)
			VALUES (@project, 'robot', 'robot-off', 'key', 1, 1, 2)`,
		},
		rows: 3,
		left: `SELECT (SELECT count(*) FROM non_human_identity_assertions WHERE project_id = @project)
			+ (SELECT count(*) FROM non_human_identity_keys WHERE project_id = @project)
			+ (SELECT count(*) FROM non_human_identity_sessions WHERE project_id = @project)`,
	},

	"attached_logins": {
		seed: []string{`INSERT INTO attached_logins (id, project_id, tenant_id, user_id, kind, value, added_at_ms, last_used_at_ms)
			VALUES ('phone', @project, 'acme', 'bob', 'phone', '+15550100', 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM attached_logins WHERE project_id = @project`,
	},
	"undeliverable": {
		seed: []string{`INSERT INTO undeliverable_addresses (project_id, to_digest, domain, reason, until_ms, updated_at_ms)
			VALUES (@project, '\x01', 'acme.example', 'bounced', 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM undeliverable_addresses WHERE project_id = @project`,
	},
	"password_keys": {
		project: workDigests,
		rows:    1, left: `SELECT count(*) FROM identifiers WHERE project_id = @project AND state <> 'taken_back'`,
	},
	"address_keys": {
		project: workDigests,
		rows:    1,
		left: `SELECT count(*) FROM projects
			WHERE id = @project AND coalesce(config_json #>> '{address_keys,before_key_enc}', '') <> ''`,
	},

	"native_token_redemptions": {
		seed: []string{`INSERT INTO native_token_redemptions (id, project_id, replay_key, expires_at_ms, created_at_ms)
			VALUES ('token', @project, 'token', 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM native_token_redemptions WHERE project_id = @project`,
	},
	"assurance_challenges": {
		seed: []string{`INSERT INTO assurance_challenges (id, project_id, challenge, expires_at_ms, created_at_ms)
			VALUES ('assurance', @project, 'assurance', 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM assurance_challenges WHERE project_id = @project`,
	},
	"attested_devices": {
		seed: []string{`INSERT INTO attested_devices (id, project_id, platform, key_id, public_key_spki, created_at_ms, last_used_at_ms)
			VALUES ('device', @project, 'ios', 'device', 'spki', 1, 1)`},
		rows: 1, left: `SELECT count(*) FROM attested_devices WHERE project_id = @project`,
	},
}

// makeDue does with the areas what no statement of the table does, and puts the clock at hostTime: an address kept under
// a key that is over since, a message, and an event with a listener.
func (w *workWorld) makeDue(t *testing.T, a *areas) {
	t.Helper()
	w.exec(t, workDigests, `INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms)
		VALUES ('dave', @project, 'Dave', 1, 1)`)
	digests, err := a.settings.With(t.Context(), workDigests)
	require.NoError(t, err)
	_, err = a.settings.Save(digests, workDigests, 1, `{"ways":{"addresses_kept":"digest_of_work",
		"own_addresses":"public_mail","address_in_tokens":false,"addresses_listed":false}}`)
	require.NoError(t, err)
	require.NoError(t, w.db.InTx(digests, func(ctx context.Context) error {
		ctx, err := a.settings.Hold(ctx)
		if err != nil {
			return err
		}
		forms, newest, err := a.settings.Digests(ctx, "dave@acme.example")
		if err != nil {
			return err
		}
		_, err = store.NewIdentifiers(w.db).Insert(ctx, identity.Identifier{
			ID: "dave-mail", ProjectID: workDigests, UserID: "dave", Kind: identity.KindEmail,
			Value: forms[0], Domain: "acme.example", Use: identity.ForSignIn, State: identity.IdentifierActive,
			AddedAtMs: w.clock.Load(), ProvedAtMs: w.clock.Load(), ValueKeyVersion: newest,
		})
		return err
	}))
	require.NoError(t, a.settings.NewKey(digests, workDigests))
	w.clock.Store(hostTime.UnixMilli())

	def, err := a.settings.With(t.Context(), wiringDefaultProject)
	require.NoError(t, err)
	listening, err := a.event.ImportListeners(def, []events.Subscription{{
		URL: w.outside.URL + "/events", Secret: "a secret of the test", EventTypes: []events.EventType{"member.joined"},
	}})
	require.NoError(t, err)
	require.Equal(t, 1, listening)
	require.NoError(t, w.db.InTx(def, func(ctx context.Context) error {
		if err := a.message.Tell(ctx, "way_added", identity.Told{
			UserID: "alice", Fields: map[string]string{"what": "passkey"},
		}); err != nil {
			return err
		}
		return a.event.Write(ctx, identity.Event{
			ID: "joined", Type: "member.joined", TenantID: "acme", UserID: "alice", Role: "member",
		})
	}))
}

// left is what is still due for a piece of work.
func (w *workWorld) left(t *testing.T, due workDue) int {
	t.Helper()
	projectID := due.at()
	var n int
	require.NoError(t, w.db.QueryRow(keptIn(t, projectID), due.left, w.named(projectID)).Scan(&n), due.left)
	return n
}

func (d workDue) at() string {
	if d.project == "" {
		return wiringDefaultProject
	}
	return d.project
}

func TestTwoServersDoAllWorkOnce(t *testing.T) {
	t.Parallel()
	w := newWorkWorld(t)
	said := &workSaid{done: map[string]int{}}
	a, first := w.server(t, said)
	_, second := w.server(t, said)

	w.exec(t, wiringDefaultProject, workPeople)
	for _, statement := range workNames {
		w.exec(t, wiringDefaultProject, statement)
	}
	for _, due := range workTable {
		for _, statement := range due.seed {
			w.exec(t, due.at(), statement)
		}
	}
	w.makeDue(t, a)

	// A piece of work that is new needs something due here, or the reason why two servers cannot meet over it.
	var named []string
	for _, piece := range first.list {
		if piece.stands || workInMemory[piece.name] != "" {
			continue
		}
		named = append(named, piece.name)
		due, is := workTable[piece.name]
		if assert.True(t, is, "nothing is due for %s", piece.name) {
			assert.Positive(t, w.left(t, due), "nothing is due for %s", piece.name)
		}
	}
	for name := range workTable {
		assert.Contains(t, named, name, "nobody does this work")
	}

	begin := make(chan struct{})
	var servers sync.WaitGroup
	for _, server := range []*clockwork{first, second} {
		servers.Go(func() {
			<-begin
			for {
				n, err := server.all(t.Context())
				if !assert.NoError(t, err) || n == 0 {
					return
				}
			}
		})
	}
	close(begin)
	servers.Wait()

	for name, due := range workTable {
		assert.Zero(t, w.left(t, due), "%s left something", name)
		if due.twice {
			assert.Contains(t, []int{due.rows, 2 * due.rows}, said.done[name], name)
			continue
		}
		assert.Equal(t, due.rows, said.done[name], "%s, on both servers together", name)
	}
	heard, mailed := w.came()
	assert.Equal(t, map[string]int{"event joined": 1, "the end of a session": 1}, heard)
	assert.Equal(t, []int{1}, slices.Collect(maps.Values(mailed)), "one message, and once")

	for _, server := range []*clockwork{first, second} {
		n, err := server.all(t.Context())
		require.NoError(t, err)
		assert.Zero(t, n, "whoever comes later finds nothing")
	}
}
