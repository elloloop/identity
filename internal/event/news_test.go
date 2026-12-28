package event

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// newsNow is what the clock of newsService shows: a time with a part of a second.
const newsNow = int64(1_800_000_000_123)

// newsTold is one thing that people were told.
type newsTold struct {
	Kind   string
	Domain string
	About  identity.Told
	// Inside says that it was told in a transaction.
	Inside bool
}

// newsTeller remembers what people are told. It sends nothing: a test that asked it to would end there.
type newsTeller struct {
	identity.Teller
	told []newsTold
	fail error
}

func (n *newsTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	n.told = append(n.told, newsTold{Kind: kind, About: about, Inside: store.Inside(ctx)})
	return n.fail
}

func (n *newsTeller) TellDomain(ctx context.Context, kind, domain string, about identity.Told) error {
	n.told = append(n.told, newsTold{Kind: kind, Domain: domain, About: about, Inside: store.Inside(ctx)})
	return n.fail
}

// newsService returns the events of a server that sends, with the teller it tells people by.
func newsService(t *testing.T, db *store.DB, change ...func(*Deps)) (*Service, *newsTeller) {
	t.Helper()
	meters, _ := metersRead(t)
	teller := &newsTeller{}
	d := Deps{
		DB:         db,
		Deliveries: store.NewEventDeliveries(db),
		Audits:     store.NewAuditEvents(db),
		Teller:     teller,
		Domains:    teller,
		Sending:    Sending{On: true},
		Meters:     meters,
		Log:        zap.NewNop(),
	}
	for _, c := range change {
		c(&d)
	}
	s := New(d)
	s.now = func() int64 { return newsNow }
	return s, teller
}

// newsWays returns ctx with other settings of its project.
func newsWays(ctx context.Context, ways identity.ProjectWays) context.Context {
	return identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: ways})
}

// newsListener adds a listener to the project of ctx that wants the given types, and every type where there are none.
func newsListener(ctx context.Context, t *testing.T, db *store.DB, id string, types ...string) {
	t.Helper()
	_, err := db.Exec(ctx, `
		INSERT INTO project_webhook_subscriptions (project_id, id, url, event_types, secret_enc, created_at_ms, secret_set_at_ms)
		VALUES ($1, $2, 'https://example.com/listener', $3, 'sealed', 1, 1)`,
		identity.ProjectOf(ctx).ID, id, append([]string{}, types...))
	require.NoError(t, err)
}

// newsKept is one event that waits for a listener.
type newsKept struct {
	EventID        string          `db:"event_id"`
	SubscriptionID string          `db:"subscription_id"`
	Payload        json.RawMessage `db:"payload"`
	CreatedAtMs    int64           `db:"created_at_ms"`
}

// newsWaiting returns what waits for the listeners of the project of ctx, by listener and event.
func newsWaiting(ctx context.Context, t *testing.T, db *store.DB) []newsKept {
	t.Helper()
	rows, err := db.Query(ctx, `
		SELECT event_id, subscription_id, payload, created_at_ms
		FROM event_deliveries
		WHERE project_id = $1
		ORDER BY subscription_id, event_id`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByName[newsKept])
	require.NoError(t, err)
	return list
}

// newsPayload reads the JSON of a payload.
func newsPayload(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var fields map[string]any
	require.NoError(t, json.Unmarshal(body, &fields))
	return fields
}

// newsAudit returns the lines of the audit list of the project of ctx, the oldest first.
func newsAudit(ctx context.Context, t *testing.T, db *store.DB) []identity.AuditEvent {
	t.Helper()
	rows, err := db.Query(ctx, `
		SELECT id, project_id, tenant_id, event_type, actor, actor_address, target, ip_address, user_agent, success, details,
			occurred_at_ms
		FROM audit_events
		WHERE project_id = $1
		ORDER BY occurred_at_ms, id`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByName[identity.AuditEvent])
	require.NoError(t, err)
	return list
}

// newsCompany is the id of a company of the project of ctx. An id is taken once in the whole database.
func newsCompany(ctx context.Context, name string) string {
	return identity.ProjectOf(ctx).ID + "-" + name
}

// newsMain gives the nth account of storetest.Accounts a main address of its own.
func newsMain(ctx context.Context, t *testing.T, db *store.DB, n int, address string) {
	t.Helper()
	newsAddress(ctx, t, db, storetest.AccountID(ctx, n), address, true)
}

// newsPlace gives an account a place at a company by an address, and by none where there is none.
func newsPlace(ctx context.Context, t *testing.T, db *store.DB, userID, company, address string) {
	t.Helper()
	var by string
	if address != "" {
		by = newsAddress(ctx, t, db, userID, address, false)
	}
	project, tenantID := identity.ProjectOf(ctx).ID, newsCompany(ctx, company)
	_, err := db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'claimed', 1, 1)
		ON CONFLICT (id) DO NOTHING`, tenantID, project, company)
	require.NoError(t, err)
	_, err = db.Exec(ctx, `
		INSERT INTO tenant_memberships
			(id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'added', 'member', 'active', 1, 1)`,
		identity.NewID(), project, tenantID, userID, by)
	require.NoError(t, err)
}

func newsAddress(ctx context.Context, t *testing.T, db *store.DB, userID, address string, main bool) string {
	t.Helper()
	id := identity.NewID()
	_, domain, _ := strings.Cut(address, "@")
	_, err := db.Exec(ctx, `
		INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, is_main, state, added_at_ms, proved_at_ms)
		VALUES ($1, $2, $3, 'email', $4, $4, $5, $6, 'active', 1, 1)`,
		id, identity.ProjectOf(ctx).ID, userID, address, domain, main)
	require.NoError(t, err)
	return id
}

// newsRobot adds a non-human identity that a person owns.
func newsRobot(ctx context.Context, t *testing.T, db *store.DB, name, ownerID string) string {
	t.Helper()
	id := identity.NewID()
	_, err := db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, 'non_human', $4, 1, 1)`, id, identity.ProjectOf(ctx).ID, name, ownerID)
	require.NoError(t, err)
	return id
}
