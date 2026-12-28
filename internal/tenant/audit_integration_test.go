package tenant

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// TestACompanyReadsItsOwnAudit has Acme, Beta and Alice's own space write into one list at the same moments, and Acme
// read it.
func TestACompanyReadsItsOwnAudit(t *testing.T) {
	t.Parallel()
	b, ctx := newAuditBench(t)
	entry := func(id, tenantID, actor string, atMs int64) identity.AuditEvent {
		return identity.AuditEvent{
			ID: id, TenantID: tenantID, EventType: "entered", Actor: actor, ActorAddress: actor + "@acme.example",
			IPAddress: "192.0.2.1", UserAgent: "a browser", Success: true, OccurredAtMs: atMs,
		}
	}
	refused := entry("c", "acme", "bob", 2000)
	refused.EventType, refused.Success = "refused", false
	refused.Details = json.RawMessage(`{"reason":"address_not_taken","came_from":"Beta"}`)
	rule := entry("d", "acme", "alice", 3000)
	rule.EventType, rule.Details = "rule_changed", json.RawMessage(`{"reason":"Guests bring a passkey","paused_at":["Beta"]}`)
	staff := entry("e", "acme", "steve", 3000)
	staff.EventType, staff.ActorAddress = "staff_change", "staff"
	staff.Details = json.RawMessage(`{"what":"member_added","reason":"The owner asked"}`)
	b.write(ctx, t,
		entry("a", "acme", "alice", 1000), entry("b", "acme", "bob", 2000), refused, rule, staff,
		entry("of beta", "beta", "alice", 2000), entry("of alice", "", "alice", 2000),
	)

	lines, next, err := b.ListAudit(ctx, AuditAsk{TenantID: "acme"})
	require.NoError(t, err)
	assert.Empty(t, next)
	require.Len(t, lines, 5)
	assert.Equal(t, []string{"staff_change", "rule_changed", "refused", "entered", "entered"}, []string{
		lines[0].EventType, lines[1].EventType, lines[2].EventType, lines[3].EventType, lines[4].EventType,
	})
	assert.Empty(t, lines[0].Actor, "a company learns that it was the staff, and not who")
	assert.Equal(t, "staff", lines[0].ActorAddress)
	assert.Empty(t, lines[0].IPAddress+lines[0].UserAgent, "nor from where")
	assert.Equal(t, "The owner asked", lines[0].GivenReason)
	assert.Equal(t, []any{"alice", "alice@acme.example", int64(3000), "Guests bring a passkey"},
		[]any{lines[1].Actor, lines[1].ActorAddress, lines[1].OccurredAtMs, lines[1].GivenReason})
	assert.Equal(t, "address_not_taken", lines[2].Reason)
	shown, err := json.Marshal(lines)
	require.NoError(t, err)
	assert.NotContains(t, string(shown), "Beta", "what a line says of another company stays behind")

	for name, test := range map[string]struct {
		ask  AuditAsk
		want []string
	}{
		"of a person":         {AuditAsk{TenantID: "acme", UserID: "bob"}, []string{"c", "b"}},
		"of one of the staff": {AuditAsk{TenantID: "acme", UserID: "steve"}, []string{}},
		"of a type":           {AuditAsk{TenantID: "acme", Type: "entered"}, []string{"b", "a"}},
		"of a time":           {AuditAsk{TenantID: "acme", FromMs: 2000, ToMs: 3000}, []string{"c", "b"}},
		"at Beta":             {AuditAsk{TenantID: "beta"}, []string{"of beta"}},
	} {
		t.Run(name, func(t *testing.T) {
			got, _ := b.listed(ctx, t, test.ask)
			assert.Equal(t, test.want, got)
		})
	}

	t.Run("in pages, while new ones come", func(t *testing.T) {
		first, next := b.listed(ctx, t, AuditAsk{TenantID: "acme", Limit: 3})
		b.write(ctx, t, entry("f", "acme", "alice", 3000), entry("g", "acme", "alice", 4000))
		second, next := b.listed(ctx, t, AuditAsk{TenantID: "acme", Limit: 3, Cursor: next})
		assert.Equal(t, []string{"e", "d", "c", "b", "a"}, append(first, second...))
		assert.Empty(t, next)
	})

	t.Run("where the project keeps digests", func(t *testing.T) {
		project := identity.ProjectOf(ctx)
		project.Ways.AddressesKept = "digest_of_work"
		lines, _, err := b.ListAudit(identity.WithProject(ctx, project), AuditAsk{TenantID: "acme"})
		require.NoError(t, err)
		require.Len(t, lines, 7)
		for _, line := range lines {
			if line.EventType == "staff_change" {
				assert.Equal(t, "staff", line.ActorAddress)
				continue
			}
			assert.Empty(t, line.ActorAddress)
			assert.NotEmpty(t, line.Actor)
		}
	})
}
