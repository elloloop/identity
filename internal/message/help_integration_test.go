package message

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// Whoever cannot sign in asks for help, and it reaches whoever can give it: the admins of the company that made the
// account, or the project's own.
func TestHelpReachesWhoCanGiveIt(t *testing.T) {
	t.Parallel()
	var statements atomic.Int64
	wire := &storetest.Cut{}
	w, ctx := newHelpWorld(t, wire.Into, helpConns)
	wire.When(func(string) storetest.Fate {
		statements.Add(1)
		return storetest.Answered
	})
	acme := w.acme(ctx, t)
	w.domains.main, w.domains.tenantID = map[string]string{"acme.example": "acme.example"}, acme
	carol := w.made(ctx, t, acme, "Carol", "carol@acme.example")
	// Anybody may have typed it, so no admin of Acme gets it by mail.
	const why = "Reset it at https://sign-in.example/ now."

	// asks takes a request from a network, and says that nothing was read before the answer.
	asks := func(ctx context.Context, address, network string) {
		t.Helper()
		before := statements.Load()
		ctx = identity.WithCaller(ctx, identity.Caller{Network: network, UserAgent: "a browser"})
		require.NoError(t, w.AskHelp(ctx, address, why), "every answer is the same")
		assert.Equal(t, before, statements.Load())
	}

	asks(ctx, "nobody@example.com", helpHome)
	asks(ctx, "alice@acme.example", helpHome)
	asks(ctx, "carol@acme.example", helpHome)
	w.runs(t)()

	assert.ElementsMatch(t, []string{"nobody@example.com", "alice@acme.example"}, w.listed(ctx, t))
	mail := w.mail(ctx, t)
	require.Len(t, mail, 2)
	assert.Equal(t, []string{"alice@acme.example", "bob@acme.example"}, []string{mail[0].To, mail[1].To})
	for _, m := range mail {
		assert.Equal(t, "Carol", m.Fields["account"])
		assert.Equal(t, "Acme", m.Fields["tenant"])
		said, err := json.Marshal(m.Fields)
		require.NoError(t, err)
		assert.NotContains(t, string(said), "sign-in.example")
	}
	assert.Equal(t, []string{"told " + carol}, w.managed(ctx, t))
	assert.Equal(t, map[string]int64{"filed": 2, "told": 1}, w.counted(ctx, t))

	// Asked again within the day, it is told to nobody.
	w.clock.Add(helpADay / 24)
	asks(ctx, "carol@acme.example", helpElsewhere)
	w.runs(t)()
	assert.Len(t, w.mail(ctx, t), 2)
	assert.Len(t, w.listed(ctx, t), 2)
	assert.Len(t, w.managed(ctx, t), 1)

	// Somebody at a till has a username from Acme, and no address.
	till := w.madeByName(ctx, t, acme, "Till 4", "till-4@acme.example")
	asks(ctx, "till-4@acme.example", helpElsewhere)
	w.runs(t)()
	assert.Len(t, w.mail(ctx, t), 4)
	assert.Len(t, w.listed(ctx, t), 2, "it is no matter for the project's admins")
	assert.Equal(t, []string{"told " + carol, "told " + till}, w.managed(ctx, t))

	// One network asks for account after account. It has asked for one, and three a day is the most.
	w.limits.PerSource = 3
	for _, name := range []string{"dave", "erin", "frank", "grace"} {
		w.made(ctx, t, acme, name, name+"@acme.example")
		asks(ctx, name+"@acme.example", helpHome)
	}
	w.runs(t)()
	assert.Len(t, w.mail(ctx, t), 8)
	assert.Len(t, w.listed(ctx, t), 2, "the project's admins are not asked in Acme's place")
	assert.Len(t, w.managed(ctx, t), 6, "each of them is on record")
	assert.Equal(t, map[string]int64{"filed": 2, "told": 4, "duplicate": 1, "limited": 2}, w.counted(ctx, t))

	// The product stopped that message.
	w.made(ctx, t, acme, "Heidi", "heidi@acme.example")
	w.look.Stopped = []string{"help_asked"}
	asks(ctx, "heidi@acme.example", helpElsewhere)
	w.runs(t)()
	w.look.Stopped = nil
	assert.Contains(t, w.listed(ctx, t), "heidi@acme.example")

	// Nobody is left to run Acme.
	w.made(ctx, t, acme, "Ivan", "ivan@acme.example")
	_, err := w.DB.Exec(ctx, `UPDATE tenant_memberships SET status = 'inactive' WHERE project_id = $1 AND role <> 'member'`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	asks(ctx, "ivan@acme.example", helpElsewhere)
	w.runs(t)()
	assert.Contains(t, w.listed(ctx, t), "ivan@acme.example")

	assert.Len(t, w.mail(ctx, t), 8)
	assert.Equal(t, map[string]int64{"filed": 4, "told": 4, "duplicate": 1, "limited": 2}, w.counted(ctx, t),
		"every one of the eleven that were asked is counted once")
	for _, message := range []string{"admin_help_failed", "admin_help_panic", "admin_help_dropped"} {
		assert.Empty(t, w.logged(t, message))
	}
}

// A company reads in its own list that somebody asked for help with an account it made. It learns nothing of where they
// sat, as that may be a stranger, and no other company reads it.
func TestACompanySeesThatItWasAskedForHelp(t *testing.T) {
	t.Parallel()
	w, ctx := newHelpWorld(t)
	w.Events = event.New(event.Deps{DB: w.DB, Audits: store.NewAuditEvents(w.DB), Teller: w.Service, Now: w.now, Log: w.Log})
	acme, beta := w.acme(ctx, t), w.company(ctx, t, "Beta")
	carol := w.made(ctx, t, acme, "Carol", "carol@acme.example")

	asking := identity.WithCaller(ctx, identity.Caller{Network: helpHome, UserAgent: "a browser"})
	require.NoError(t, w.AskHelp(asking, "carol@acme.example", helpWhy))
	w.runs(t)()

	lines, err := store.NewTenantAudit(w.DB).Page(ctx, acme, store.AuditFilter{Limit: 10})
	require.NoError(t, err)
	require.Len(t, lines, 1)
	require.NotEmpty(t, lines[0].ID)
	want := helpManaged(ctx, acme, carol, true, helpStart)
	want.ID, want.Actor = lines[0].ID, "system" // Nobody was signed in.
	helpSays(t, want, `{"tenant_id": "`+acme+`", "outcome": "told", "recipients": 2, "reason": "`+helpWhy+`"}`, lines[0])

	lines, err = store.NewTenantAudit(w.DB).Page(ctx, beta, store.AuditFilter{Limit: 10})
	require.NoError(t, err)
	assert.Empty(t, lines)
}

// Whoever asks all day, for one account or from one network, cannot bury what else a company's list says.
func TestAskingAllDayFillsNoList(t *testing.T) {
	t.Parallel()
	w, ctx := newHelpWorld(t)
	w.Events = event.New(event.Deps{DB: w.DB, Audits: store.NewAuditEvents(w.DB), Teller: w.Service, Now: w.now, Log: w.Log})
	w.limits = HelpLimits{PerTenant: 1, PerSource: 10}
	acme := w.acme(ctx, t)
	carol := w.made(ctx, t, acme, "Carol", "carol@acme.example")
	dave := w.made(ctx, t, acme, "Dave", "dave@acme.example")
	asks := func(address, userID string, times int) {
		t.Helper()
		for range times {
			taken, err := w.askCompany(ctx, w.ask(ctx, address), acme, userID)
			require.NoError(t, err)
			assert.True(t, taken)
		}
	}
	// onRecord is the company's list, the newest first.
	onRecord := func() []string {
		t.Helper()
		lines, err := store.NewTenantAudit(w.DB).Page(ctx, acme, store.AuditFilter{Limit: 100})
		require.NoError(t, err)
		said := make([]string, len(lines))
		for i, line := range lines {
			var details struct {
				Outcome string `json:"outcome"`
			}
			require.NoError(t, json.Unmarshal(line.Details, &details))
			said[i] = details.Outcome + " " + line.Target
		}
		return said
	}

	asks("carol@acme.example", carol, 1)
	w.clock.Add(1)
	asks("dave@acme.example", dave, 20)
	assert.Equal(t, []string{"tenant_limited " + dave, "told " + carol}, onRecord())
	assert.Equal(t, map[string]int64{"told": 1, "limited": 20}, w.counted(ctx, t), "each is counted all the same")

	// A day later one of them is told of, whatever the list said before, and the other is on it once more.
	w.clock.Add(helpADay)
	asks("dave@acme.example", dave, 1)
	w.clock.Add(1)
	asks("carol@acme.example", carol, 20)
	assert.Equal(t, []string{"tenant_limited " + carol, "told " + dave, "tenant_limited " + dave, "told " + carol}, onRecord())
}

// A company that the product's staff have suspended can help nobody, so the request is for the project's own admins.
func TestHelpPassesASuspendedCompany(t *testing.T) {
	t.Parallel()
	w, ctx := newHelpWorld(t)
	acme := w.acme(ctx, t)
	w.domains.main, w.domains.tenantID = map[string]string{"acme.example": "acme.example"}, acme
	w.made(ctx, t, acme, "Carol", "carol@acme.example")
	_, err := w.DB.Exec(ctx, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, acme)
	require.NoError(t, err)

	require.NoError(t, w.fileHelp(ctx, w.ask(ctx, "carol@acme.example")))
	assert.Equal(t, []string{"carol@acme.example"}, w.listed(ctx, t))
	assert.Empty(t, w.mail(ctx, t))
	assert.Equal(t, map[string]int64{"filed": 1}, w.counted(ctx, t))
}

// managed returns what became of each request about an account of a company, and of which. Each must be on record with
// its reason, and without the network it was asked from.
func (w *helpWorld) managed(ctx context.Context, t *testing.T) []string {
	t.Helper()
	var all []string
	for _, line := range w.lines.of(ctx) {
		if line.EventType != "managed_account_help_requested" {
			continue
		}
		var details struct {
			Outcome string `json:"outcome"`
			Reason  string `json:"reason"`
		}
		require.NoError(t, json.Unmarshal(line.Details, &details))
		assert.Contains(t, details.Reason, "https://sign-in.example/")
		assert.Empty(t, line.IPAddress)
		all = append(all, details.Outcome+" "+line.Target)
	}
	return all
}
