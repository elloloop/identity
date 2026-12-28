package event

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
)

func TestServiceAudit(t *testing.T) {
	t.Parallel()

	t.Run("each caller", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		storetest.Accounts(ctx, t, db, 1)
		alice := storetest.AccountID(ctx, 1)
		newsMain(ctx, t, db, 1, "alice@home.example")
		newsPlace(ctx, t, db, alice, "acme", "alice@acme.example")
		newsPlace(ctx, t, db, alice, "beta", "alice@beta.example")
		acme, beta := newsCompany(ctx, "acme"), newsCompany(ctx, "beta")
		cases := []struct {
			name           string
			caller         identity.Caller
			tenantID       string
			actor, address string
		}{
			{"a member, by the address of that company", identity.Caller{UserID: alice}, acme, alice, "alice@acme.example"},
			{"the same person at another company", identity.Caller{UserID: alice}, beta, alice, "alice@beta.example"},
			{"a line of no company", identity.Caller{UserID: alice}, "", alice, ""},
			{"somebody with no place there", identity.Caller{UserID: "bob"}, acme, "bob", ""},
			{"the product's staff, without who of them", identity.Caller{UserID: alice, Staff: true}, acme, alice, "staff"},
			{"a machine credential", identity.Caller{Credential: "billing"}, acme, "credential:billing", ""},
			{"a sweep", identity.Caller{}, acme, "system", ""},
			{"somebody who is not signed in", identity.Caller{Network: "192.0.2.7"}, acme, "", ""},
		}
		for _, c := range cases {
			s, _ := newsService(t, db)
			id := identity.NewID()
			line := identity.AuditEvent{ID: id, EventType: "member_changed", TenantID: c.tenantID, Target: "bob", Success: true}
			require.NoError(t, s.Audit(identity.WithCaller(ctx, c.caller), line), c.name)
			for _, got := range newsAudit(ctx, t, db) {
				if got.ID == id {
					assert.Equal(t, []string{c.actor, c.address}, []string{got.Actor, got.ActorAddress}, c.name)
				}
			}
		}
		assert.Len(t, newsAudit(ctx, t, db), len(cases))
	})

	t.Run("lines of two companies in one call", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		db, ctx := storetest.New(t, cut.Into)
		storetest.Accounts(ctx, t, db, 1)
		alice := storetest.AccountID(ctx, 1)
		newsPlace(ctx, t, db, alice, "acme", "alice@acme.example")
		newsPlace(ctx, t, db, alice, "beta", "alice@beta.example")
		s, _ := newsService(t, db)
		inserts := 0
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "INSERT INTO audit_events") {
				inserts++
			}
			return storetest.Answered
		})
		line := func(id, company string) identity.AuditEvent {
			return identity.AuditEvent{ID: newsCompany(ctx, id), EventType: "rule_changed", TenantID: newsCompany(ctx, company), Success: true}
		}
		require.NoError(t, s.Audit(identity.WithCaller(ctx, identity.Caller{UserID: alice}), line("1", "acme"), line("2", "beta"), line("3", "acme")))
		cut.When(nil)
		assert.Equal(t, 1, inserts, "they are one statement")
		var addresses []string
		for _, got := range newsAudit(ctx, t, db) {
			addresses = append(addresses, got.ActorAddress)
		}
		assert.Equal(t, []string{"alice@acme.example", "alice@beta.example", "alice@acme.example"}, addresses)
	})

	t.Run("a line that brings everything", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		s, teller := newsService(t, db)
		line := identity.AuditEvent{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: "acme", EventType: "refused", Actor: "bob",
			ActorAddress: "bob@acme.example", Target: "crm", IPAddress: "192.0.2.7", UserAgent: "an app",
			Details: json.RawMessage(`{"reason": "outside_ip_ranges"}`), OccurredAtMs: 5,
		}
		caller := identity.Caller{UserID: "alice", Reason: "asked by phone", Network: "192.0.2.1", UserAgent: "a browser"}
		require.NoError(t, s.Audit(identity.WithCaller(ctx, caller), line))
		assert.Equal(t, []identity.AuditEvent{line}, newsAudit(ctx, t, db))
		assert.Empty(t, teller.told)
	})

	t.Run("types", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		s, _ := newsService(t, db)
		require.NoError(t, s.Audit(ctx, identity.AuditEvent{EventType: string(audit.EventSCIMAuthFailed)}), "one from before")
		require.Len(t, newsAudit(ctx, t, db), 1)

		err := s.Audit(ctx, identity.AuditEvent{EventType: "entered"}, identity.AuditEvent{EventType: "enterd"})
		require.ErrorContains(t, err, `"enterd"`)
		assert.Len(t, newsAudit(ctx, t, db), 1, "none of a call with a type nobody knows")
	})

	t.Run("no lines", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		s, _ := newsService(t, db)
		require.NoError(t, s.Audit(ctx))
	})

	t.Run("a line stands or falls with its change, and one of no change stands", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		s, _ := newsService(t, db)
		require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
			require.NoError(t, s.Audit(ctx, identity.AuditEvent{EventType: "rule_changed", Success: true}))
			return errNewsFail
		}), errNewsFail)
		assert.Empty(t, newsAudit(ctx, t, db))

		require.NoError(t, s.Audit(ctx, identity.AuditEvent{EventType: "call_refused"}), "a refused call has no transaction")
		assert.Len(t, newsAudit(ctx, t, db), 1)
	})
}

func TestServiceAuditTellsAdmins(t *testing.T) {
	t.Parallel()
	staff := identity.Caller{UserID: "carol", Staff: true, Reason: "Asked for on the phone"}
	line := func(eventType, details string) identity.AuditEvent {
		return identity.AuditEvent{ID: "a-line", TenantID: "acme", EventType: eventType, Success: true, Details: json.RawMessage(details)}
	}
	failed, nobodys := line(staffChange, `{"what":"rule_changed"}`), line(staffChange, `{"what":"rule_changed"}`)
	failed.Success, nobodys.TenantID = false, ""
	noReason := staff
	noReason.Reason = ""

	cases := []struct {
		name   string
		caller identity.Caller
		line   identity.AuditEvent
		want   map[string]string // the fields, and nil where nobody is told
	}{
		{"with the reason of the call", staff, line(staffChange, `{"what":"rule_changed"}`), map[string]string{"what": "rule_changed", "reason": "Asked for on the phone"}},
		{"with a reason of its own", staff, line(staffChange, `{"what":"look_cleared","reason":"A name of somebody else"}`), map[string]string{"what": "look_cleared", "reason": "A name of somebody else"}},
		{"with none", noReason, line(staffChange, `{"what":"member_added"}`), map[string]string{"what": "member_added"}},
		{"a new owner", staff, line(ownerAppointed, `{"what":"owner_appointed"}`), map[string]string{"what": "owner_appointed", "reason": "Asked for on the phone"}},
		{"a try that failed", staff, failed, nil},
		{"a line of no company", staff, nobodys, nil},
		{"another type", staff, line("rule_changed", `{"what":"rule_changed"}`), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			meters, read := metersRead(t)
			s, teller := newsService(t, db, func(d *Deps) { d.Meters = meters })
			c.line.ID = identity.NewID()
			require.NoError(t, db.InTx(identity.WithCaller(ctx, c.caller), func(ctx context.Context) error {
				require.NoError(t, s.Audit(ctx, c.line))
				assert.Empty(t, read(metersStaffName), "it counts once it is so")
				return nil
			}))
			require.Len(t, newsAudit(ctx, t, db), 1)
			if c.want == nil {
				assert.Empty(t, teller.told)
				assert.Empty(t, read(metersStaffName))
				return
			}
			assert.Equal(t, []newsTold{{Kind: staffActed, Inside: true, About: identity.Told{
				ProjectID: identity.ProjectOf(ctx).ID, EventID: c.line.ID, TenantID: "acme", Fields: c.want,
			}}}, teller.told)
			assert.Equal(t, map[string]float64{c.want["what"]: 1}, read(metersStaffName))
		})
	}

	t.Run("what was undone is told to nobody and not counted", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		meters, read := metersRead(t)
		s, teller := newsService(t, db, func(d *Deps) { d.Meters = meters })
		teller.fail = errNewsFail
		require.ErrorIs(t, s.Audit(identity.WithCaller(ctx, staff), line(staffChange, `{"what":"rule_changed"}`)), errNewsFail)
		assert.Empty(t, newsAudit(ctx, t, db), "a line whose message cannot be written")
		assert.Empty(t, read(metersStaffName))
	})

	t.Run("a line that does not say what was done", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		s, teller := newsService(t, db)
		for _, details := range []string{`{}`, `{"what":""}`, `{"what":3}`} {
			require.Error(t, s.Audit(identity.WithCaller(ctx, staff), line(staffChange, details)), details)
		}
		assert.Empty(t, newsAudit(ctx, t, db))
		assert.Empty(t, teller.told)
	})
}

func TestComplete(t *testing.T) {
	t.Parallel()
	project := identity.Project{ID: "p"}
	digests := identity.Project{ID: "p", Ways: identity.ProjectWays{AddressesKept: "digest_of_work"}}
	alice := identity.Caller{UserID: "alice", Network: "192.0.2.1", UserAgent: "a browser"}
	given := identity.AuditEvent{ID: "1", EventType: "rule_changed", OccurredAtMs: 7, Details: json.RawMessage(`{"a":1}`)}
	by := func(change func(*identity.Caller)) identity.Caller {
		c := alice
		change(&c)
		return c
	}
	of := func(change func(*identity.AuditEvent)) identity.AuditEvent {
		line := given
		change(&line)
		return line
	}
	// whole is given as alice's call completes it, with one difference.
	whole := func(change func(*identity.AuditEvent)) identity.AuditEvent {
		return of(func(line *identity.AuditEvent) {
			line.ProjectID, line.Actor, line.ActorAddress = "p", "alice", "alice@acme.example"
			line.IPAddress, line.UserAgent = "192.0.2.1", "a browser"
			change(line)
		})
	}
	long := strings.Repeat("é", 2000)
	details := func(text string) func(*identity.AuditEvent) {
		return func(line *identity.AuditEvent) { line.Details = json.RawMessage(text) }
	}

	cases := []struct {
		name    string
		line    identity.AuditEvent
		caller  identity.Caller
		project identity.Project
		want    identity.AuditEvent
	}{
		{"what it leaves empty", given, alice, project, whole(func(*identity.AuditEvent) {})},
		{
			"no time", of(func(line *identity.AuditEvent) { line.OccurredAtMs = 0 }), alice, project,
			whole(func(line *identity.AuditEvent) { line.OccurredAtMs = 99 }),
		},
		{"no details", of(func(line *identity.AuditEvent) { line.Details = nil }), alice, project, whole(details(`{}`))},
		{"what it brings stays", of(func(line *identity.AuditEvent) {
			line.ProjectID, line.Actor, line.ActorAddress, line.IPAddress, line.UserAgent = "p", "alice", "a@beta.example", "192.0.2.9", "an app"
		}), alice, project, whole(func(line *identity.AuditEvent) {
			line.ActorAddress, line.IPAddress, line.UserAgent = "a@beta.example", "192.0.2.9", "an app"
		})},
		{
			"a line about somebody else gets no address of the caller", of(func(line *identity.AuditEvent) { line.Actor = "bob" }), alice, project,
			whole(func(line *identity.AuditEvent) { line.Actor, line.ActorAddress = "bob", "" }),
		},
		{"work nobody asked for", given, identity.Caller{}, digests, of(func(line *identity.AuditEvent) {
			line.ProjectID, line.Actor = "p", "system"
		})},
		{
			"a call nobody signed in makes, from where it came", given,
			identity.Caller{Network: "192.0.2.1", UserAgent: "a browser"},
			digests,
			whole(func(line *identity.AuditEvent) { line.Actor, line.ActorAddress = "", "" }),
		},
		{"a project that keeps no work address", given, alice, digests, whole(func(line *identity.AuditEvent) { line.ActorAddress = "" })},
		{
			"the product's staff, by no address of theirs", given, by(func(c *identity.Caller) { c.Staff = true }), project,
			whole(func(line *identity.AuditEvent) { line.ActorAddress = "staff" }),
		},
		{
			"the staff in a project that keeps no work address", given, by(func(c *identity.Caller) { c.Staff = true }), digests,
			whole(func(line *identity.AuditEvent) { line.ActorAddress = "staff" }),
		},
		{
			"the host's operator", given, by(func(c *identity.Caller) { c.UserID, c.Operator, c.Credential = "", true, "server" }), project,
			whole(func(line *identity.AuditEvent) { line.Actor, line.ActorAddress = "credential:server", "staff" }),
		},
		{
			"the reason of the call", given, by(func(c *identity.Caller) { c.Reason = `a "new" owner` }), project,
			whole(details(`{"a":1,"reason":"a \"new\" owner"}`)),
		},
		{"the reason of the line", of(details(`{"reason":"wrong_code"}`)), alice, project, whole(details(`{"reason":"wrong_code"}`))},
		{
			"a reason of both", of(details(`{"reason":"wrong_code"}`)), by(func(c *identity.Caller) { c.Reason = "asked by phone" }), project,
			whole(details(`{"reason":"wrong_code"}`)),
		},
		{
			"a long user agent", given, by(func(c *identity.Caller) { c.UserAgent = long }), project,
			whole(func(line *identity.AuditEvent) { line.UserAgent = strings.Repeat("é", 512) }),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := complete(c.line, c.caller, "alice@acme.example", c.project, 99)
			require.NoError(t, err)
			assert.JSONEq(t, string(c.want.Details), string(got.Details))
			got.Details = c.want.Details
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("a new id for each", func(t *testing.T) {
		t.Parallel()
		line := of(func(line *identity.AuditEvent) { line.ID = "" })
		one, err := complete(line, alice, "", project, 99)
		require.NoError(t, err)
		other, err := complete(line, alice, "", project, 99)
		require.NoError(t, err)
		assert.NotEmpty(t, one.ID)
		assert.NotEqual(t, one.ID, other.ID)
	})

	t.Run("another project's", func(t *testing.T) {
		t.Parallel()
		_, err := complete(of(func(line *identity.AuditEvent) { line.ProjectID = "other" }), alice, "", project, 99)
		require.Error(t, err)
	})

	for _, text := range []string{`["alice@acme.example"]`, `"alice@acme.example"`, `null`, `{"a":alice@acme.example}`} {
		t.Run("details that are no object: "+text, func(t *testing.T) {
			t.Parallel()
			_, err := complete(of(details(text)), alice, "", project, 99)
			require.ErrorIs(t, err, errNoObject)
			assert.NotContains(t, err.Error(), "alice", "an error tells nothing of what they hold")
		})
	}
}

func TestFirstOf(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		text string
		want string
	}{
		{"shorter", "ab", "ab"},
		{"as long", "abc", "abc"},
		{"longer", "abcd", "abc"},
		{"of letters with more than one byte", "éüñx", "éüñ"},
		{"with a byte that is no letter", "a\xffbc", "a\uFFFDb"},
		{"empty", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, firstOf(c.text, 3))
		})
	}
}

// What is written with an audit line stays in one transaction also when the caller has none.
func TestServiceAuditInItsOwnTransaction(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	s, teller := newsService(t, db)
	line := identity.AuditEvent{TenantID: "acme", EventType: staffChange, Success: true, Details: json.RawMessage(`{"what":"rule_changed"}`)}
	require.False(t, store.Inside(ctx))
	require.NoError(t, s.Audit(identity.WithCaller(ctx, identity.Caller{UserID: "carol", Staff: true}), line))
	require.Len(t, teller.told, 1)
	assert.True(t, teller.told[0].Inside)
}
