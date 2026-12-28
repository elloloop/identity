package connect

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// gateCallsSeen is one call, with the answer the handlers of before gave on the same rows.
type gateCallsSeen struct {
	call string
	// by may make the call, and not may not. For the first platform admin both are what is sent as the server's secret.
	by  []string
	not string
	// code and reason are what not is answered.
	code   connect.Code
	reason refusal.Reason
	// fresh is a server without a platform admin.
	fresh bool
	send  func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error)
	// want reads what the server made up, such as an id, from the rows the call left.
	want func(t *testing.T, w *gateCallsWorld) proto.Message
}

// gateCallsAs makes a call, and returns its answer as a message of any kind.
func gateCallsAs[Q, A any, M interface {
	*A
	proto.Message
}](t *testing.T, call func(context.Context, *connect.Request[Q]) (*connect.Response[A], error), who string, msg *Q,
) (proto.Message, error) {
	t.Helper()
	res, err := gateCallsSend(t, call, who, msg)
	if err != nil {
		return nil, err
	}
	return M(res), nil
}

// rows is all that the calls of the gate can change, in each project. The lines that say a call was refused are left
// out, as they are written of the calls that change nothing.
func (w *gateCallsWorld) rows(t *testing.T) []string {
	t.Helper()
	var all []string
	for _, ctx := range []context.Context{w.product, w.other, w.console, w.staff} {
		for _, table := range []string{"users", "identifiers", "platform_admin_grants", "project_webhook_subscriptions", "audit_events"} {
			var rows string
			require.NoError(t, w.db.QueryRow(ctx, `
				SELECT COALESCE(string_agg(r::text, E'\n' ORDER BY r::text), '')
				FROM `+table+` r
				WHERE r.project_id = $1 AND to_jsonb(r) ->> 'event_type' IS DISTINCT FROM 'call_refused'`,
				identity.ProjectOf(ctx).ID).Scan(&rows))
			all = append(all, table+"\n"+rows)
		}
	}
	return all
}

// kept is a listener of the product as its row has it, with the secret that is sealed there.
func (w *gateCallsWorld) kept(t *testing.T, id string) (*identitypb.WebhookSubscription, string) {
	t.Helper()
	some, err := store.NewWebhookSubscriptions(w.db).Some(w.product, []string{id})
	require.NoError(t, err)
	row, ok := some[id]
	require.True(t, ok, "the row of the listener")
	secret, err := gateCallsSeals{}.OpenRecordSecret(identity.ProjectOf(w.product).ID, "webhook_subscription:"+id, row.SecretEnc)
	require.NoError(t, err)
	return &identitypb.WebhookSubscription{
		SubscriptionId: row.ID, Url: row.URL, EventTypes: row.EventTypes, CreatedAtMs: row.CreatedAtMs, SecretSetAtMs: row.SecretSetAtMs,
	}, secret
}

// added is the listener a call added to the two there were, and its secret.
func (w *gateCallsWorld) added(t *testing.T) (*identitypb.WebhookSubscription, string) {
	t.Helper()
	ids := w.listeners(w.product, t)
	require.Len(t, ids, 3)
	made, secret := w.kept(t, ids[2])
	gateCallsSame(t, &identitypb.WebhookSubscription{
		SubscriptionId: made.GetSubscriptionId(), Url: "https://hooks.acme.example/in", EventTypes: []string{"member.joined"},
		CreatedAtMs: made.GetCreatedAtMs(), SecretSetAtMs: made.GetCreatedAtMs(),
	}, made)
	return made, secret
}

// rotated is the listener a call gave a new secret, and that secret.
func (w *gateCallsWorld) rotated(t *testing.T) (*identitypb.WebhookSubscription, string) {
	t.Helper()
	changed, secret := w.kept(t, "whs_one")
	assert.Greater(t, changed.GetSecretSetAtMs(), int64(1000))
	assert.NotEqual(t, gateCallsSecretOf("whs_one"), secret)
	gateCallsSame(t, &identitypb.WebhookSubscription{
		SubscriptionId: "whs_one", Url: "https://hooks.acme.example/whs_one", EventTypes: []string{"member.joined"},
		CreatedAtMs: 1000, SecretSetAtMs: changed.GetSecretSetAtMs(),
	}, changed)
	return changed, secret
}

// holder is the account of the staff project that has an address.
func (w *gateCallsWorld) holder(t *testing.T, address string) string {
	t.Helper()
	held, err := gateCallsAccounts{db: w.db}.Holder(w.staff, identity.Name{Kind: identity.KindEmail, Value: address})
	require.NoError(t, err)
	require.NotNil(t, held)
	return held.UserID
}

func TestTheThirteenCallsAnswerAsBefore(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	product := func(w *gateCallsWorld) string { return identity.ProjectOf(w.product).ID }
	// The audit list has two lines, the product two listeners, and the staff project two platform admins and bob.
	fill := func(t *testing.T, w *gateCallsWorld) {
		t.Helper()
		require.NoError(t, store.NewAuditEvents(db).Insert(w.product, []identity.AuditEvent{
			{
				ID: product(w) + "-1", ProjectID: product(w), TenantID: "acme", EventType: "entered", Actor: "alice",
				ActorAddress: "alice@acme.example", Target: "acme", IPAddress: "192.0.2.7", UserAgent: "an app", Success: true,
				Details: json.RawMessage(`{"way":"passkey"}`), OccurredAtMs: 1_700_000_000_123,
			},
			{
				ID: product(w) + "-2", ProjectID: product(w), EventType: "sign_up", Actor: "bob",
				Details: json.RawMessage(`{}`), OccurredAtMs: 1_700_000_001_000,
			},
		}))
		gateCallsTwoListeners(t, w)
		w.person(t, "bob@acme.example")
		_, err := store.NewPlatformAdmins(db).Grant(w.staff, w.person(t, "carol@acme.example"), w.operator, 2500)
		require.NoError(t, err)
	}
	two := []*identitypb.WebhookSubscription{
		{SubscriptionId: "whs_one", Url: "https://hooks.acme.example/whs_one", EventTypes: []string{"member.joined"}, CreatedAtMs: 1000, SecretSetAtMs: 1000},
		{SubscriptionId: "whs_two", Url: "https://hooks.acme.example/whs_two", CreatedAtMs: 2000, SecretSetAtMs: 2000},
	}
	operator, owner := []string{gateCallsOperator}, []string{gateCallsOwner}

	calls := []gateCallsSeen{
		{
			call: "ListAuditEvents", by: []string{gateCallsAdmin}, not: gateCallsMember,
			code: connect.CodePermissionDenied, reason: refusal.CallerProjectRole,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				// Up to the last line of before: that somebody was refused this list is a later one.
				return gateCallsAs(t, w.client.ListAuditEvents, who, &identitypb.ListAuditEventsRequest{EndTimeMs: 1_700_000_001_000})
			},
			want: func(_ *testing.T, w *gateCallsWorld) proto.Message {
				return &identitypb.ListAuditEventsResponse{Events: []*identitypb.AuditEvent{
					{
						Id: product(w) + "-2", EventType: "sign_up", ActorUserId: "bob", Details: "{}",
						CreatedAt: &timestamppb.Timestamp{Seconds: 1_700_000_001},
					},
					{
						Id: product(w) + "-1", EventType: "entered", ActorUserId: "alice", TargetUserId: "acme", IpAddress: "192.0.2.7",
						UserAgent: "an app", Success: true, Details: `{"way": "passkey"}`,
						CreatedAt: &timestamppb.Timestamp{Seconds: 1_700_000_000, Nanos: 123_000_000},
					},
				}}
			},
		},
		{
			call: "CreateFirstPlatformAdmin", by: []string{gateCallsSecret}, not: "another-secret", fresh: true,
			code: connect.CodePermissionDenied, reason: refusal.OperatorSecretWrong,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				return w.first(t, who, &identitypb.CreateFirstPlatformAdminRequest{Email: "alice@acme.example", Password: gateCallsPassword})
			},
			want: func(t *testing.T, w *gateCallsWorld) proto.Message {
				t.Helper()
				alice := w.holder(t, "alice@acme.example")
				assert.Equal(t, []string{alice}, w.admins(t))
				return &identitypb.CreateFirstPlatformAdminResponse{AdminId: alice, Email: "alice@acme.example"}
			},
		},
		{
			call: "AdminGrantPlatformAdmin", by: operator, not: gateCallsOwner,
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOperator,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				return gateCallsAs(t, w.client.AdminGrantPlatformAdmin, who,
					&identitypb.AdminGrantPlatformAdminRequest{UserId: w.holder(t, "bob@acme.example")})
			},
			want: func(t *testing.T, w *gateCallsWorld) proto.Message {
				t.Helper()
				assert.Equal(t, []string{w.operator, w.holder(t, "carol@acme.example"), w.holder(t, "bob@acme.example")}, w.admins(t))
				return &identitypb.AdminGrantPlatformAdminResponse{Granted: true}
			},
		},
		{
			call: "AdminRevokePlatformAdmin", by: operator, not: gateCallsOwner,
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOperator,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				return gateCallsAs(t, w.client.AdminRevokePlatformAdmin, who,
					&identitypb.AdminRevokePlatformAdminRequest{UserId: w.holder(t, "carol@acme.example")})
			},
			want: func(t *testing.T, w *gateCallsWorld) proto.Message {
				t.Helper()
				assert.Equal(t, []string{w.operator}, w.admins(t))
				return &identitypb.AdminRevokePlatformAdminResponse{Revoked: true}
			},
		},
		{
			call: "AdminListPlatformAdmins", by: operator, not: gateCallsOwner,
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOperator,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				return gateCallsAs(t, w.client.AdminListPlatformAdmins, who, &identitypb.AdminListPlatformAdminsRequest{})
			},
			want: func(t *testing.T, w *gateCallsWorld) proto.Message {
				t.Helper()
				return &identitypb.AdminListPlatformAdminsResponse{PlatformAdmins: []*identitypb.PlatformAdmin{
					{UserId: w.operator, Email: "olivia@acme.example", GrantedAt: &timestamppb.Timestamp{Seconds: 1}},
					{
						UserId: w.holder(t, "carol@acme.example"), Email: "carol@acme.example", GrantedBy: w.operator,
						GrantedAt: &timestamppb.Timestamp{Seconds: 2, Nanos: 500_000_000},
					},
				}}
			},
		},
		{
			call: "AdminCreateWebhookSubscription", by: operator, not: gateCallsOwner,
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOperator,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				return gateCallsAs(t, w.client.AdminCreateWebhookSubscription, who, &identitypb.AdminCreateWebhookSubscriptionRequest{
					ProjectId: product(w), Url: "https://hooks.acme.example/in", EventTypes: []string{"member.joined"},
				})
			},
			want: func(t *testing.T, w *gateCallsWorld) proto.Message {
				t.Helper()
				made, secret := w.added(t)
				return &identitypb.AdminCreateWebhookSubscriptionResponse{Subscription: made, SigningSecret: secret}
			},
		},
		{
			call: "AdminDeleteWebhookSubscription", by: operator, not: gateCallsOwner,
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOperator,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				return gateCallsAs(t, w.client.AdminDeleteWebhookSubscription, who,
					&identitypb.AdminDeleteWebhookSubscriptionRequest{ProjectId: product(w), SubscriptionId: "whs_one"})
			},
			want: func(t *testing.T, w *gateCallsWorld) proto.Message {
				t.Helper()
				assert.Equal(t, []string{"whs_two"}, w.listeners(w.product, t))
				return &identitypb.AdminDeleteWebhookSubscriptionResponse{}
			},
		},
		{
			call: "AdminListWebhookSubscriptions", by: operator, not: gateCallsOwner,
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOperator,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				return gateCallsAs(t, w.client.AdminListWebhookSubscriptions, who,
					&identitypb.AdminListWebhookSubscriptionsRequest{ProjectId: product(w)})
			},
			want: func(*testing.T, *gateCallsWorld) proto.Message {
				return &identitypb.AdminListWebhookSubscriptionsResponse{Subscriptions: two}
			},
		},
		{
			call: "AdminRotateWebhookSubscriptionSecret", by: operator, not: gateCallsOwner,
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOperator,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				return gateCallsAs(t, w.client.AdminRotateWebhookSubscriptionSecret, who,
					&identitypb.AdminRotateWebhookSubscriptionSecretRequest{ProjectId: product(w), SubscriptionId: "whs_one"})
			},
			want: func(t *testing.T, w *gateCallsWorld) proto.Message {
				t.Helper()
				changed, secret := w.rotated(t)
				return &identitypb.AdminRotateWebhookSubscriptionSecretResponse{Subscription: changed, SigningSecret: secret}
			},
		},
		{
			call: "CreateProjectWebhookSubscription", by: owner, not: gateCallsStranger,
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOfProject,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				return gateCallsAs(t, w.client.CreateProjectWebhookSubscription, who, &identitypb.CreateProjectWebhookSubscriptionRequest{
					ProjectId: product(w), Url: "https://hooks.acme.example/in", EventTypes: []string{"member.joined"},
				})
			},
			want: func(t *testing.T, w *gateCallsWorld) proto.Message {
				t.Helper()
				made, secret := w.added(t)
				return &identitypb.CreateProjectWebhookSubscriptionResponse{Subscription: made, SigningSecret: secret}
			},
		},
		{
			call: "DeleteProjectWebhookSubscription", by: owner, not: gateCallsStranger,
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOfProject,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				return gateCallsAs(t, w.client.DeleteProjectWebhookSubscription, who,
					&identitypb.DeleteProjectWebhookSubscriptionRequest{ProjectId: product(w), SubscriptionId: "whs_one"})
			},
			want: func(t *testing.T, w *gateCallsWorld) proto.Message {
				t.Helper()
				assert.Equal(t, []string{"whs_two"}, w.listeners(w.product, t))
				return &identitypb.DeleteProjectWebhookSubscriptionResponse{}
			},
		},
		{
			call: "ListProjectWebhookSubscriptions", by: []string{gateCallsOwner, gateCallsOperator}, not: gateCallsStranger,
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOfProject,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				return gateCallsAs(t, w.client.ListProjectWebhookSubscriptions, who,
					&identitypb.ListProjectWebhookSubscriptionsRequest{ProjectId: product(w)})
			},
			want: func(*testing.T, *gateCallsWorld) proto.Message {
				return &identitypb.ListProjectWebhookSubscriptionsResponse{Subscriptions: two}
			},
		},
		{
			call: "RotateProjectWebhookSubscriptionSecret", by: owner, not: gateCallsStranger,
			code: connect.CodePermissionDenied, reason: refusal.CallerNotOfProject,
			send: func(t *testing.T, w *gateCallsWorld, who string) (proto.Message, error) {
				t.Helper()
				return gateCallsAs(t, w.client.RotateProjectWebhookSubscriptionSecret, who,
					&identitypb.RotateProjectWebhookSubscriptionSecretRequest{ProjectId: product(w), SubscriptionId: "whs_one"})
			},
			want: func(t *testing.T, w *gateCallsWorld) proto.Message {
				t.Helper()
				changed, secret := w.rotated(t)
				return &identitypb.RotateProjectWebhookSubscriptionSecretResponse{Subscription: changed, SigningSecret: secret}
			},
		},
	}
	require.Len(t, calls, 13)

	for _, tc := range calls {
		for i, who := range tc.by {
			t.Run(fmt.Sprintf("%s %d", tc.call, i), func(t *testing.T) {
				w := newGateCallsWorld(t, db, func(w *gateCallsWorld) { w.fresh = tc.fresh })
				if !tc.fresh {
					fill(t, w)
				}
				before := w.rows(t)
				_, err := tc.send(t, w, tc.not)
				w.refused(t, err, tc.code, tc.reason)
				assert.Equal(t, before, w.rows(t), "a refused call changes no row")

				got, err := tc.send(t, w, who)
				require.NoError(t, err)
				gateCallsSame(t, tc.want(t, w), got)
			})
		}
	}
}

// gateCallsRead keeps the last page of the audit list that was asked of the database, as it was asked.
type gateCallsRead struct {
	mu   sync.Mutex
	sql  string
	args []any
}

func (r *gateCallsRead) into(config *pgxpool.Config) { config.ConnConfig.Tracer = r }

func (r *gateCallsRead) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "FROM audit_events") {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.sql, r.args = data.SQL, data.Args
	}
	return ctx
}

func (*gateCallsRead) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// plan is how the database reads that page. It is told to leave out reading the whole table, which is quicker while the
// table is as small as a test's.
func (r *gateCallsRead) plan(ctx context.Context, t *testing.T, db *store.DB) string {
	t.Helper()
	r.mu.Lock()
	sql, args := r.sql, r.args
	r.mu.Unlock()
	require.NotEmpty(t, sql)
	var lines []string
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		if _, err := db.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
			return err
		}
		rows, err := db.Query(ctx, `EXPLAIN (COSTS OFF) `+sql, args...)
		if err != nil {
			return err
		}
		lines, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}))
	return strings.Join(lines, "\n")
}

func TestTheAuditListIsReadToItsEnd(t *testing.T) {
	t.Parallel()
	const (
		all  = 5000
		from = int64(1_700_000_000_000) // long ago, so that whatever is written now is newer
	)
	read := &gateCallsRead{}
	db, _ := storetest.New(t, read.into)
	w := newGateCallsWorld(t, db)
	project := identity.ProjectOf(w.product).ID

	// Forty lines are of the same millisecond, one actor, one target and one type have twenty lines each.
	lines := make([]identity.AuditEvent, all)
	for n := range lines {
		lines[n] = identity.AuditEvent{
			ID: fmt.Sprintf("%s-old-%04d", project, n), ProjectID: project, EventType: "entered", Actor: "somebody", Target: "acme",
			Success: true, Details: json.RawMessage(`{}`), OccurredAtMs: from + int64(n),
		}
		if n >= 1000 && n < 1040 {
			lines[n].OccurredAtMs = from + 1000
		}
		switch n % 250 {
		case 7:
			lines[n].Actor = "alice"
		case 17:
			lines[n].Target = "bob"
		case 27:
			lines[n].EventType = "member_changed"
		}
	}
	for start := 0; start < all; start += all / 2 {
		require.NoError(t, store.NewAuditEvents(db).Insert(w.product, lines[start:start+all/2]))
	}
	number := func(t *testing.T, e *identitypb.AuditEvent) (int, bool) {
		t.Helper()
		text, old := strings.CutPrefix(e.GetId(), project+"-old-")
		if !old {
			return 0, false
		}
		n, err := strconv.Atoi(text)
		require.NoError(t, err)
		return n, true
	}
	page := func(t *testing.T, asks *identitypb.ListAuditEventsRequest) (*identitypb.ListAuditEventsResponse, error) {
		t.Helper()
		return gateCallsSend(t, w.client.ListAuditEvents, gateCallsAdmin, asks)
	}
	written := 0
	write := func(t *testing.T, count int) {
		t.Helper()
		newer := make([]identity.AuditEvent, count)
		for i := range newer {
			newer[i] = identity.AuditEvent{EventType: "entered", Target: "acme", Success: true, Details: json.RawMessage(`{}`)}
		}
		require.NoError(t, w.events.Audit(identity.WithCaller(w.product, identity.Caller{UserID: "somebody"}), newer...))
		written += count
	}

	t.Run("all of it, while others write", func(t *testing.T) {
		// With three before them, the forty of one millisecond are on two pages.
		write(t, 3)
		times, newer, last := map[int]int{}, map[string]int{}, int64(0)
		asks := &identitypb.ListAuditEventsRequest{Limit: 50}
		for pages := 1; ; pages++ {
			require.LessOrEqual(t, pages, 101, "a page starts where the one before ended")
			got, err := page(t, asks)
			require.NoError(t, err)
			for _, e := range got.GetEvents() {
				if n, old := number(t, e); old {
					times[n]++
				} else {
					newer[e.GetId()]++
				}
				at := e.GetCreatedAt().AsTime().UnixMilli()
				require.True(t, last == 0 || at <= last, "the newest first")
				last = at
			}
			if got.GetNextCursor() == "" {
				break
			}
			require.Len(t, got.GetEvents(), 50)
			asks.Cursor = got.GetNextCursor()
			write(t, 2)
		}
		require.Len(t, times, all)
		for n, seen := range times {
			require.Equal(t, 1, seen, "line %d", n)
		}
		assert.Len(t, newer, 3, "those from before the first page")
		for id, seen := range newer {
			assert.Equal(t, 1, seen, id)
		}
		assert.Greater(t, written, 200)
	})

	every250 := func(first int) []int {
		var want []int
		for n := all - 250 + first; n >= 0; n -= 250 {
			want = append(want, n)
		}
		return want
	}
	between := make([]int, 20)
	for i := range between {
		between[i] = 2019 - i
	}
	for name, tc := range map[string]struct {
		asks *identitypb.ListAuditEventsRequest
		want []int
		plan string
	}{
		"by who did it": {&identitypb.ListAuditEventsRequest{ActorUserId: "alice"}, every250(7), "audit_project_actor_time_idx"},
		// This one is found by the project and the time, as no index has whom a line is about.
		"by whom it is about": {&identitypb.ListAuditEventsRequest{TargetUserId: "bob"}, every250(17), `Index Cond: \(+project_id = `},
		"by its type":         {&identitypb.ListAuditEventsRequest{EventType: "member_changed"}, every250(27), "audit_project_event_type_idx"},
		"between two times": {
			&identitypb.ListAuditEventsRequest{StartTimeMs: from + 2000, EndTimeMs: from + 2019}, between, "audit_project_time_idx",
		},
	} {
		t.Run(name, func(t *testing.T) {
			tc.asks.Limit = 8
			var got []int
			for pages := 1; ; pages++ {
				require.LessOrEqual(t, pages, 3)
				part, err := page(t, tc.asks)
				require.NoError(t, err)
				for _, e := range part.GetEvents() {
					n, old := number(t, e)
					require.True(t, old)
					got = append(got, n)
				}
				if part.GetNextCursor() == "" {
					break
				}
				tc.asks.Cursor = part.GetNextCursor()
			}
			assert.Equal(t, tc.want, got)

			plan := read.plan(w.product, t, db)
			assert.Regexp(t, tc.plan, plan)
			assert.NotContains(t, plan, "Seq Scan")
		})
	}

	t.Run("a cursor this list did not give", func(t *testing.T) {
		first, err := page(t, &identitypb.ListAuditEventsRequest{Limit: 1})
		require.NoError(t, err)
		require.NotEmpty(t, first.GetNextCursor())
		for name, cursor := range map[string]string{
			"another list's": base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(from+9, 10) + "." + lines[9].ID)),
			"an older one":   strconv.FormatInt(from+9, 10),
			"cut short":      first.GetNextCursor()[:len(first.GetNextCursor())-4],
			"made up":        "the second page",
		} {
			_, err := page(t, &identitypb.ListAuditEventsRequest{Cursor: cursor})
			w.refused(t, err, connect.CodeInvalidArgument, refusal.AuditCursorInvalid)
			assert.Error(t, err, name)
		}
	})
}
