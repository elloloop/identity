package event

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// newsWritingTeller keeps each message as a row, in the transaction it is called in.
type newsWritingTeller struct {
	identity.Teller
	db *store.DB
}

func (n newsWritingTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	_, err := n.db.Exec(ctx, `
		INSERT INTO outgoing_messages (id, project_id, kind, channel, event_id, user_id, tenant_id, to_digest, language, created_at_ms)
		VALUES ($1, $2, $3, 'mail', $4, $5, $6, '', 'en', 1)`,
		identity.NewID(), identity.ProjectOf(ctx).ID, kind, about.EventID, about.UserID, about.TenantID)
	return err
}

func TestAnEventStandsOrFallsWithItsChange(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		// ends is how the change ends, and killed that the server goes away as it commits.
		ends   error
		killed bool
		kept   bool
	}{
		{name: "committed", kept: true},
		{name: "undone", ends: errNewsFail},
		{name: "killed between the last write and the commit", killed: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			cut := &storetest.Cut{}
			db, ctx := storetest.New(t, cut.Into)
			storetest.Accounts(ctx, t, db, 1)
			project, alice, acme := identity.ProjectOf(ctx).ID, storetest.AccountID(ctx, 1), newsCompany(ctx, "acme")
			newsPlace(ctx, t, db, alice, "acme", "alice@acme.example")
			newsListener(ctx, t, db, "1-all")
			newsListener(ctx, t, db, "2-pauses", "member.paused")
			newsListener(ctx, t, db, "3-domains", "domain.verified")
			s, _ := newsService(t, db, func(d *Deps) { d.Teller = newsWritingTeller{db: db} })
			if c.killed {
				cut.When(func(sql string) storetest.Fate {
					if sql == "commit" {
						return storetest.Lost
					}
					return storetest.Answered
				})
			}

			err := db.InTx(ctx, func(ctx context.Context) error {
				_, err := db.Exec(ctx, `
					UPDATE tenant_memberships SET status = 'paused' WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
					project, acme, alice)
				require.NoError(t, err)
				require.NoError(t, s.Write(ctx, identity.Event{Type: "member.paused", TenantID: acme, UserID: alice}))
				require.NoError(t, s.Audit(ctx, identity.AuditEvent{EventType: "member_changed", TenantID: acme, Target: alice, Success: true}))
				return c.ends
			})
			cut.When(nil)
			switch {
			case c.ends != nil:
				require.ErrorIs(t, err, c.ends)
			case c.killed:
				require.Error(t, err)
			default:
				require.NoError(t, err)
			}

			var changed, told int
			require.NoError(t, db.QueryRow(ctx, `
				SELECT count(*) FROM tenant_memberships WHERE project_id = $1 AND status = 'paused'`, project).Scan(&changed))
			waiting, lines, woken := newsWaiting(ctx, t, db), newsAudit(ctx, t, db), newsWoken(s)
			if !c.kept {
				require.NoError(t, db.QueryRow(ctx, `
					SELECT count(*) FROM outgoing_messages WHERE project_id = $1`, project).Scan(&told))
				assert.Zero(t, changed)
				assert.Empty(t, waiting)
				assert.Empty(t, lines)
				assert.Zero(t, told)
				assert.Empty(t, woken, "nobody goes to look for what is not there")
				return
			}
			assert.Equal(t, 1, changed)
			require.Len(t, waiting, 2, "one for each listener that asked for the type")
			assert.Equal(t, []string{"1-all", "2-pauses"}, []string{waiting[0].SubscriptionID, waiting[1].SubscriptionID})
			assert.Equal(t, waiting[0].EventID, waiting[1].EventID)
			require.Len(t, lines, 1)
			assert.Equal(t, []string{"member_changed", acme, alice}, []string{lines[0].EventType, lines[0].TenantID, lines[0].Target})
			require.NoError(t, db.QueryRow(ctx, `
				SELECT count(*) FROM outgoing_messages
				WHERE project_id = $1 AND kind = 'place_paused' AND event_id = $2 AND user_id = $3 AND tenant_id = $4`,
				project, waiting[0].EventID, alice, acme).Scan(&told))
			assert.Equal(t, 1, told, "the message is of that event")
			assert.Equal(t, []string{project}, woken)
		})
	}
}

func TestEveryLineSaysWho(t *testing.T) {
	t.Parallel()
	const reason = "Asked for on the phone"
	type said struct{ actor, address, details string }
	for _, digests := range []bool{false, true} {
		name := "a project that keeps addresses"
		if digests {
			name = "a project that keeps digests of work addresses"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			address := "alice@acme.example"
			if digests {
				ctx = newsWays(ctx, identity.ProjectWays{AddressesKept: "digest_of_work"})
				address = ""
			}
			storetest.Accounts(ctx, t, db, 2)
			alice, carol := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
			newsMain(ctx, t, db, 1, "alice@home.example")
			newsMain(ctx, t, db, 2, "carol@example.com")
			newsPlace(ctx, t, db, alice, "acme", "alice@acme.example")
			acme := newsCompany(ctx, "acme")
			project := identity.ProjectOf(ctx).ID
			s, _ := newsService(t, db)

			const given = `{"reason": "` + reason + `"}`
			calls := []struct {
				name   string
				caller identity.Caller
				want   said
			}{
				{"a member", identity.Caller{UserID: alice, ProjectID: project}, said{alice, address, `{}`}},
				{
					"an admin of the product",
					identity.Caller{UserID: carol, ProjectID: project, Staff: true, Reason: reason},
					said{carol, "staff", given},
				},
				{
					"a machine credential of the project",
					identity.Caller{Credential: "billing", Staff: true, Reason: reason},
					said{"credential:billing", "staff", given},
				},
				{
					"the staff, from the console",
					identity.Caller{UserID: "dora", ProjectID: "the-console", Staff: true, Reason: reason},
					said{"dora", "staff", given},
				},
				{"a sweep", identity.Caller{}, said{"system", "", `{}`}},
			}
			for i, call := range calls {
				require.NoError(t, s.Audit(identity.WithCaller(ctx, call.caller), identity.AuditEvent{
					EventType: "rule_changed", TenantID: acme, Success: true, OccurredAtMs: int64(i + 1),
				}), call.name)
			}
			require.NoError(t, s.Audit(ctx, identity.AuditEvent{EventType: "rule_changed", TenantID: newsCompany(ctx, "beta"), Success: true}))

			whole := newsAudit(ctx, t, db)
			require.Len(t, whole, len(calls)+1, "the project's own list has every company's")
			rows, err := db.Query(ctx, `
				SELECT actor_address, target, details::text, ip_address, user_agent
				FROM audit_events
				WHERE project_id = $1 AND tenant_id = $2
				ORDER BY occurred_at_ms`, project, acme)
			require.NoError(t, err)
			defer rows.Close()
			shown := 0
			for ; rows.Next(); shown++ {
				require.Less(t, shown, len(calls))
				call, line := calls[shown], whole[shown]
				assert.Equal(t, call.want.actor, line.Actor, "%s: who it was", call.name)

				var by, target, details, network, userAgent string
				require.NoError(t, rows.Scan(&by, &target, &details, &network, &userAgent))
				assert.Equal(t, call.want.address, by, "%s: as the company sees it", call.name)
				assert.JSONEq(t, call.want.details, details, call.name)
				for _, text := range []string{by, target, details, network, userAgent} {
					assert.NotContains(t, text, "carol", call.name)
					assert.NotContains(t, text, carol, call.name)
					assert.NotContains(t, text, "dora", call.name)
					assert.NotContains(t, text, "billing", call.name)
				}
			}
			require.NoError(t, rows.Err())
			assert.Equal(t, len(calls), shown, "a company's list has its own lines and no other")
		})
	}
}
