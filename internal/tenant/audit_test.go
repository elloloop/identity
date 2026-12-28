package tenant

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
)

// auditBench is the service on the real audit list, in a project of its own.
type auditBench struct {
	*Service
	events *store.AuditEvents
}

func newAuditBench(t *testing.T) (*auditBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	return &auditBench{
		Service: New(Deps{DB: db, Audit: store.NewTenantAudit(db)}), events: store.NewAuditEvents(db),
	}, ctx
}

// write puts lines into the list as the event writer leaves them there. The id of each is its name in the project.
func (b *auditBench) write(ctx context.Context, t *testing.T, lines ...identity.AuditEvent) {
	t.Helper()
	for i := range lines {
		lines[i].ProjectID = identity.ProjectOf(ctx).ID
		lines[i].ID = lines[i].ProjectID + " " + lines[i].ID
		if lines[i].Details == nil {
			lines[i].Details = json.RawMessage(`{}`)
		}
	}
	require.NoError(t, b.events.Insert(ctx, lines))
}

// listed returns the names of the lines of a page, and the cursor of the next one.
func (b *auditBench) listed(ctx context.Context, t *testing.T, ask AuditAsk) ([]string, string) {
	t.Helper()
	lines, next, err := b.ListAudit(ctx, ask)
	require.NoError(t, err)
	names := make([]string, 0, len(lines))
	for _, line := range lines {
		names = append(names, line.ID[len(line.ProjectID)+1:])
	}
	return names, next
}

func TestServiceListAudit(t *testing.T) {
	t.Parallel()
	b, ctx := newAuditBench(t)
	b.write(ctx, t,
		identity.AuditEvent{
			ID: "a", TenantID: "acme", EventType: "entered", Actor: "alice", ActorAddress: "alice@acme.example",
			IPAddress: "192.0.2.1", Success: true, OccurredAtMs: 1000,
		},
		identity.AuditEvent{
			ID: "b", TenantID: "acme", EventType: "refused", Actor: "bob", ActorAddress: "bob@acme.example",
			Details: json.RawMessage(`{"reason":"needs_passkey","tenant":"beta"}`), OccurredAtMs: 2000,
		},
		identity.AuditEvent{
			ID: "c", TenantID: "acme", EventType: "rule_changed", Actor: "alice", ActorAddress: "alice@acme.example",
			Details: json.RawMessage(`{"reason":"A new policy","turned_off":["sms"]}`), Success: true, OccurredAtMs: 2000,
		},
		identity.AuditEvent{ID: "d", TenantID: "acme", EventType: "member_changed", Actor: "alice", Target: "bob", OccurredAtMs: 3000},
		identity.AuditEvent{ID: "of beta", TenantID: "beta", EventType: "entered", Actor: "alice", OccurredAtMs: 2000},
		identity.AuditEvent{ID: "of alice", EventType: "entered", Actor: "alice", OccurredAtMs: 2000},
	)

	lines, next, err := b.ListAudit(ctx, AuditAsk{TenantID: "acme", FromMs: 2000, ToMs: 3000})
	require.NoError(t, err)
	assert.Empty(t, next)
	assert.Equal(t, []AuditLine{
		{AuditEvent: identity.AuditEvent{
			ID: identity.ProjectOf(ctx).ID + " c", ProjectID: identity.ProjectOf(ctx).ID, TenantID: "acme", EventType: "rule_changed",
			Actor: "alice", ActorAddress: "alice@acme.example", Success: true, OccurredAtMs: 2000,
		}, GivenReason: "A new policy"},
		{AuditEvent: identity.AuditEvent{
			ID: identity.ProjectOf(ctx).ID + " b", ProjectID: identity.ProjectOf(ctx).ID, TenantID: "acme", EventType: "refused",
			Actor: "bob", ActorAddress: "bob@acme.example", OccurredAtMs: 2000,
		}, Reason: "needs_passkey"},
	}, lines)

	for name, test := range map[string]struct {
		ask  AuditAsk
		want []string
	}{
		"all":                        {AuditAsk{TenantID: "acme"}, []string{"d", "c", "b", "a"}},
		"by type":                    {AuditAsk{TenantID: "acme", Type: "entered"}, []string{"a"}},
		"by who did it":              {AuditAsk{TenantID: "acme", UserID: "alice"}, []string{"d", "c", "a"}},
		"by whom it was done to":     {AuditAsk{TenantID: "acme", UserID: "bob"}, []string{"d", "b"}},
		"from a time on":             {AuditAsk{TenantID: "acme", FromMs: 2000}, []string{"d", "c", "b"}},
		"up to a time":               {AuditAsk{TenantID: "acme", ToMs: 2000}, []string{"a"}},
		"another company":            {AuditAsk{TenantID: "beta"}, []string{"of beta"}},
		"no company":                 {AuditAsk{}, []string{}},
		"a type no line can have":    {AuditAsk{TenantID: "acme", Type: "entered\x00"}, []string{}},
		"a person no line can have":  {AuditAsk{TenantID: "acme", UserID: "\x00"}, []string{}},
		"a page of as many as there": {AuditAsk{TenantID: "acme", Limit: 4}, []string{"d", "c", "b", "a"}},
	} {
		t.Run(name, func(t *testing.T) {
			got, next := b.listed(ctx, t, test.ask)
			assert.Equal(t, test.want, got)
			assert.Empty(t, next)
		})
	}

	t.Run("a page and the next, over two of one millisecond", func(t *testing.T) {
		first, next := b.listed(ctx, t, AuditAsk{TenantID: "acme", Limit: 2})
		assert.Equal(t, []string{"d", "c"}, first)
		second, next := b.listed(ctx, t, AuditAsk{TenantID: "acme", Limit: 2, Cursor: next})
		assert.Equal(t, []string{"b", "a"}, second)
		assert.Empty(t, next)
	})

	for name, test := range map[string]struct {
		ask    AuditAsk
		reason refusal.Reason
	}{
		"the end before the beginning": {AuditAsk{TenantID: "acme", FromMs: 2000, ToMs: 1000}, refusal.TenantRequestInvalid},
		"no time between the two":      {AuditAsk{TenantID: "acme", FromMs: 2000, ToMs: 2000}, refusal.TenantRequestInvalid},
		"a cursor of no list":          {AuditAsk{TenantID: "acme", Cursor: "%"}, refusal.TenantCursorInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := b.ListAudit(ctx, test.ask)
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
			assert.Equal(t, test.reason, refused.Reason)
		})
	}

	t.Run("a line that cannot be read", func(t *testing.T) {
		b.write(ctx, t, identity.AuditEvent{
			ID: "e", TenantID: "gamma", EventType: "refused", Details: json.RawMessage(`[]`), OccurredAtMs: 1000,
		})
		lines, _, err := b.ListAudit(ctx, AuditAsk{TenantID: "gamma"})
		require.ErrorIs(t, err, errNoObject)
		assert.Empty(t, lines)
	})

	t.Run("how many a page has", func(t *testing.T) {
		many := make([]identity.AuditEvent, usualAuditLines+1)
		for n := range many {
			many[n] = identity.AuditEvent{ID: "many " + strconv.Itoa(n), TenantID: "delta", EventType: "entered", OccurredAtMs: 1000}
		}
		b.write(ctx, t, many...)
		got, next := b.listed(ctx, t, AuditAsk{TenantID: "delta"})
		assert.Len(t, got, usualAuditLines)
		assert.NotEmpty(t, next)
		got, next = b.listed(ctx, t, AuditAsk{TenantID: "delta", Limit: 100_000})
		assert.Len(t, got, usualAuditLines+1)
		assert.Empty(t, next)
	})
}

func TestShownLine(t *testing.T) {
	t.Parallel()
	line := func(eventType, address, details string) identity.AuditEvent {
		return identity.AuditEvent{
			ID: "a", ProjectID: "p", TenantID: "acme", EventType: eventType, Actor: "alice", ActorAddress: address, Target: "bob",
			IPAddress: "192.0.2.1", UserAgent: "a browser", Success: true, Details: json.RawMessage(details), OccurredAtMs: 1000,
		}
	}
	for name, test := range map[string]struct {
		event               identity.AuditEvent
		kept                string
		actor, address, ip  string
		reason, givenReason string
		appName, appRole    string
		changes             []identity.AuditChange
	}{
		"a member's": {
			event: line("member_changed", "alice@acme.example", `{}`), kept: "all",
			actor: "alice", address: "alice@acme.example", ip: "192.0.2.1",
		},
		"staff's": {
			event: line("staff_change", "staff", `{"what":"renamed","reason":"They asked"}`), kept: "all",
			address: "staff", givenReason: "They asked",
		},
		"where the project keeps digests": {
			event: line("entered", "alice@acme.example", `{}`), kept: digestsKept, actor: "alice", ip: "192.0.2.1",
		},
		"a report of an invitation, by somebody with an account": {
			event: line("invitation_reported", "alice@example.com", `{}`), kept: "all",
		},
		"staff's, where the project keeps digests": {
			event: line("tenant_suspended", "staff", `{"reason":"They asked"}`), kept: digestsKept,
			address: "staff", givenReason: "They asked",
		},
		"refused": {
			event: line("refused", "", `{"reason":"needs_passkey","came_from":"beta"}`), actor: "alice", ip: "192.0.2.1", reason: "needs_passkey",
		},
		"a machine that was refused": {
			event: line("non_human_identity_sign_in_refused", "", `{"reason":"non_human_network","key_id":"beta"}`),
			actor: "alice", ip: "192.0.2.1",
			reason: "non_human_network",
		},
		"an app that opened": {
			event: line("app_opened", "", `{"app_session_id":"beta","app_name":"Wiki","role":"editor"}`),
			actor: "alice", ip: "192.0.2.1", appName: "Wiki", appRole: "editor",
		},
		"an app that did not open": {
			event: line("app_refused", "", `{"reason":"no_line"}`), actor: "alice", ip: "192.0.2.1", reason: "no_line",
		},
		"a name in the line of a change to an app": {
			event: line("app_changed", "", `{"what":"created","app_name":"beta","role":"beta"}`), actor: "alice", ip: "192.0.2.1",
		},
		"a word of the service's own": {
			event: line("address_taken_back", "", `{"reason":"domain"}`), actor: "alice", ip: "192.0.2.1",
		},
		"what a rule changed": {
			event: line("rule_changed", "", `{"version": 2, "changes": [{"now": ["passkey"], "was": [], "field": "members.ways"}]}`),
			actor: "alice", ip: "192.0.2.1",
			changes: []identity.AuditChange{{Field: "members.ways", Was: json.RawMessage(`[]`), Now: json.RawMessage(`["passkey"]`)}},
		},
		"what a line of another type changed": {
			event: line("connection_changed", "", `{"changes":[{"field":"client_secret"}]}`), actor: "alice", ip: "192.0.2.1",
			changes: []identity.AuditChange{{Field: "client_secret"}},
		},
		"a detail that is no reason": {
			event: line("rule_changed", "", `{"paused_at":"beta"}`), actor: "alice", ip: "192.0.2.1",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := shownLine(test.event, test.kept)
			require.NoError(t, err)
			want := test.event
			want.Actor, want.ActorAddress, want.IPAddress, want.Details = test.actor, test.address, test.ip, nil
			if test.ip == "" { // Neither where they were, nor with what.
				want.UserAgent = ""
			}
			assert.Equal(t, AuditLine{
				AuditEvent: want, Reason: test.reason, GivenReason: test.givenReason, AppName: test.appName, AppRole: test.appRole,
				Changes: test.changes,
			}, got)
		})
	}

	for name, event := range map[string]identity.AuditEvent{
		"details that are a list":   line("entered", "", `["beta"]`),
		"details that are null":     line("entered", "", `null`),
		"no details":                line("entered", "", ``),
		"a refusal that is no text": line("refused", "", `{"reason":["beta"]}`),
		"a refusal that is null":    line("refused", "", `{"reason":null}`),
		"a reason that is no text":  line("rule_changed", "", `{"reason":{"of":"beta"}}`),
		"a name that is no text":    line("app_opened", "", `{"app_name":["beta"],"role":"editor"}`),
		"changes that are no list":  line("rule_changed", "", `{"changes":"beta"}`),
		"a role that is no text":    line("app_opened", "", `{"app_name":"Wiki","role":["beta"]}`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := shownLine(event, "all")
			require.Error(t, err)
			assert.Empty(t, got)
			assert.NotContains(t, err.Error(), "beta", "an error does not quote what the line holds")
		})
	}
}

func TestReasonedTypesAreTypesOfTheList(t *testing.T) {
	t.Parallel()
	assert.Subset(t, identity.AuditEventTypes, reasonedTypes)
	assert.Subset(t, slices.Concat(identity.AuditEventTypes, audit.EventTypes()), refusedTypes)
	for _, kind := range refusedTypes {
		assert.NotContains(t, reasonedTypes, kind, "one name says one thing in a line")
	}
}

func TestTextOf(t *testing.T) {
	t.Parallel()
	details := map[string]json.RawMessage{"reason": json.RawMessage(`"They asked"`), "count": json.RawMessage(`2`)}
	text, err := textOf(details, "reason")
	require.NoError(t, err)
	assert.Equal(t, "They asked", text)
	text, err = textOf(details, "what")
	require.NoError(t, err)
	assert.Empty(t, text)
	_, err = textOf(details, "count")
	require.ErrorIs(t, err, errNoText)
}
