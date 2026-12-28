package member

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/genproto/googleapis/rpc/errdetails"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// invitingBench is madeBench with the real audit list and the real way to do a call once, a log a test can read, and a
// company, Acme, whose owner Olive invites.
type invitingBench struct {
	*madeBench
	logs  *observer.ObservedLogs
	acme  identity.Tenant
	olive string
	// children says who manages a child, by the child.
	children map[string]string
}

func newInvitingBench(t *testing.T, change ...func(*pgxpool.Config)) (*invitingBench, context.Context) {
	t.Helper()
	made, ctx := newMadeBench(t, change...)
	core, logs := observer.New(zapcore.DebugLevel)
	meters, err := event.NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	b := &invitingBench{madeBench: made, logs: logs, children: map[string]string{}}
	b.s.d.Log = zap.New(core)
	b.s.d.Events = event.New(event.Deps{
		DB: b.db, Deliveries: store.NewEventDeliveries(b.db), Listeners: store.NewWebhookSubscriptions(b.db),
		Audits: store.NewAuditEvents(b.db), Requests: store.NewClientRequests(b.db), Teller: b.d.Teller, Meters: meters, Log: b.s.d.Log,
	})
	b.s.d.People = invitingPeople{People: b.d.People, users: b.users}
	b.s.d.Children = invitingChildren{of: b.children}
	b.acme = b.company(ctx, t, "Acme", "acme.example")
	b.write(ctx, t, `UPDATE tenants SET primary_domain = $2 WHERE project_id = $1 AND id = $3`, "acme.example", b.acme.ID)
	b.olive = b.person(ctx, t, "Olive", "olive@acme.example")
	b.joins(ctx, t, b.acme.ID, b.olive, identity.RoleOwner)
	return b, madeAs(ctx, b.olive)
}

// invitingPeople is madePeople that can also delete an account nobody set up.
type invitingPeople struct {
	People
	users *store.Users
}

func (p invitingPeople) Unmake(ctx context.Context, userID string) error {
	gone, err := p.users.Delete(ctx, userID, identity.StatusInvited)
	if err == nil && !gone {
		return errors.New("an account that was to be deleted was not there, or was in use")
	}
	return err
}

// invitingChildren says that the people in of manage the children it names.
type invitingChildren struct{ of map[string]string }

func (c invitingChildren) Manages(_ context.Context, parentID, childID string) (bool, error) {
	return parentID != "" && c.of[childID] == parentID, nil
}

// invitingNobody is ctx for work that nobody asked for, such as what a directory brings.
func invitingNobody(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{})
}

// to asks for an invitation of a member to Acme.
func (b *invitingBench) to(address string) ToInvite {
	return ToInvite{TenantID: b.acme.ID, Email: address, Role: identity.RoleMember}
}

// invitingOnce is p with the id of its request, and with the request itself.
func invitingOnce(requestID string, p ToInvite) ToInvite {
	p.RequestID = requestID
	p.Request = &identitypb.CreateTenantInvitationRequest{
		TenantId: p.TenantID, Email: p.Email, Role: p.Role, Note: p.Note, ManagedChildUserId: p.ChildID, ClientRequestId: requestID,
	}
	return p
}

// sends sends an invitation, and fails the test where it or its mail did not go out.
func (b *invitingBench) sends(ctx context.Context, t *testing.T, p ToInvite) identity.TenantInvitation {
	t.Helper()
	sent, err := b.s.SendInvitation(ctx, p)
	require.NoError(t, err)
	require.Equal(t, MailSent, sent.Mail)
	return sent.Invitation
}

// kept returns the row of an invitation.
func (b *invitingBench) kept(ctx context.Context, t *testing.T, invitationID string) identity.TenantInvitation {
	t.Helper()
	row, err := b.d.TenantInvitations.Get(ctx, identity.ProjectOf(ctx).ID, invitationID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// rows returns the rows of Acme's invitations, the newest first.
func (b *invitingBench) rows(ctx context.Context, t *testing.T) []identity.TenantInvitation {
	t.Helper()
	rows, err := b.d.TenantInvitations.List(ctx, identity.ProjectOf(ctx).ID, b.acme.ID)
	require.NoError(t, err)
	return rows
}

// openIDs returns the ids of those of Acme's invitations that are pending.
func (b *invitingBench) openIDs(ctx context.Context, t *testing.T) []string {
	t.Helper()
	var ids []string
	for _, inv := range b.rows(ctx, t) {
		if inv.Status == identity.InvitationPending {
			ids = append(ids, inv.ID)
		}
	}
	return ids
}

// said returns what the audit list says of an invitation, by the change each line names. No change is there twice.
func (b *invitingBench) said(ctx context.Context, t *testing.T, invitationID string) map[string]map[string]string {
	t.Helper()
	rows, err := b.db.Query(ctx, `SELECT details::text FROM audit_events
		WHERE project_id = $1 AND target = $2 AND event_type = 'member_changed'`, identity.ProjectOf(ctx).ID, invitationID)
	require.NoError(t, err)
	texts, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	said := map[string]map[string]string{}
	for _, text := range texts {
		var details map[string]string
		require.NoError(t, json.Unmarshal([]byte(text), &details))
		require.NotContains(t, said, details["change"], "one change has one line")
		said[details["change"]] = details
	}
	return said
}

// invitingLeft is what the calls of a test left behind, in the whole project.
type invitingLeft struct{ rows, lines, mails int }

func (b *invitingBench) left(ctx context.Context, t *testing.T) invitingLeft {
	t.Helper()
	left := invitingLeft{mails: len(b.mails(invitationMail)) + len(b.mails(setUpMail))}
	require.NoError(t, b.db.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM tenant_invitations WHERE project_id = $1), (SELECT count(*) FROM audit_events WHERE project_id = $1)`,
		identity.ProjectOf(ctx).ID).Scan(&left.rows, &left.lines))
	return left
}

// logged is everything the service wrote to its log.
func (b *invitingBench) logged() string {
	var text strings.Builder
	for _, entry := range b.logs.All() {
		fmt.Fprintln(&text, entry.Message, entry.ContextMap())
	}
	return text.String()
}

// name reads an address as whoever typed it is read.
func (b *invitingBench) name(ctx context.Context, t *testing.T, address string) identity.Name {
	t.Helper()
	n, err := b.d.People.Typed(ctx, identity.KindEmail, address)
	require.NoError(t, err)
	return n
}

// admin adds somebody who is an admin of Acme, with these duties, or with all of them where none is named.
func (b *invitingBench) admin(ctx context.Context, t *testing.T, name string, duties ...string) string {
	t.Helper()
	id := b.person(ctx, t, name, strings.ToLower(name)+"@acme.example")
	b.joins(ctx, t, b.acme.ID, id, identity.RoleAdmin)
	if len(duties) > 0 {
		b.write(ctx, t, `UPDATE tenant_memberships SET duties = $2 WHERE project_id = $1 AND user_id = $3`, duties, id)
	}
	return id
}

// goes takes somebody out of Acme, without a word to anybody.
func (b *invitingBench) goes(ctx context.Context, userID string) error {
	_, err := b.db.Exec(ctx, `DELETE FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, b.acme.ID, userID)
	return err
}

// accepts accepts an invitation as somebody, by the first address their account has.
func (b *invitingBench) accepts(ctx context.Context, userID, invitationID string) error {
	ids, err := b.ids.Of(ctx, userID)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return errors.New("somebody without an address was to accept")
	}
	_, err = b.s.Accept(madeAs(ctx, userID), invitationID, userID, ids[0].ID)
	return err
}

// comes adds somebody with an address, who accepts an invitation, and returns their account.
func (b *invitingBench) comes(ctx context.Context, t *testing.T, name, address, invitationID string) string {
	t.Helper()
	id := b.person(ctx, t, name, address)
	require.NoError(t, b.accepts(ctx, id, invitationID))
	return id
}

// draft is an invitation of Olive's that is not stored yet, and its token.
func (b *invitingBench) draft(ctx context.Context, address string) (inv identity.TenantInvitation, token string) {
	token, hash := newToken()
	return identity.TenantInvitation{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: b.acme.ID, TokenHash: hash, Email: address, InvitedBy: b.olive,
		Role: identity.RoleMember, Status: identity.InvitationPending, CreatedAtMs: b.now(), TokenOnlyInEmail: true,
	}, token
}

// keeps is keep in a transaction of its own that holds Acme, as each of its callers does.
func (b *invitingBench) keeps(ctx context.Context, inv *identity.TenantInvitation) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := b.companies.Lock(ctx, inv.TenantID); err != nil {
			return err
		}
		return b.s.keep(ctx, inv)
	})
}

// invitingWait returns how long a refusal says to wait.
func invitingWait(t *testing.T, err error) time.Duration {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	detail, ok := refused.Detail.(*errdetails.RetryInfo)
	require.True(t, ok, "the refusal does not say how long to wait")
	return detail.GetRetryDelay().AsDuration()
}

// invitingInOrder runs first in a transaction, starts second beside it, and commits the first only once the second
// waits for it. It returns what the second came to.
func invitingInOrder(ctx context.Context, t *testing.T, db *store.DB, first, second func(ctx context.Context) error) error {
	t.Helper()
	after := make(chan error, 1)
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if err := first(inside); err != nil {
			return err
		}
		var pid int32
		if err := db.QueryRow(inside, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() { after <- second(ctx) }()
		for waits := false; !waits; {
			if len(after) > 0 {
				return errors.New("the second did not wait for the first")
			}
			err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
			if err != nil {
				return err
			}
		}
		return nil
	}))
	return <-after
}

// invitingConns is for a test in which one transaction waits for another: it takes no connection from the other tests.
func invitingConns(c *pgxpool.Config) { c.MaxConns = 6 }

func TestSendInvitation(t *testing.T) {
	t.Parallel()

	t.Run("a member", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)

		sent, err := b.s.SendInvitation(ctx, b.to(" Alice.Ames+work@Mail.example "))

		require.NoError(t, err)
		assert.Equal(t, MailSent, sent.Mail)
		assert.Empty(t, sent.Token, "the inviter is never given the link of a mail")
		inv := sent.Invitation
		assert.NotEmpty(t, inv.ID)
		assert.Equal(t, identity.TenantInvitation{
			ID: inv.ID, ProjectID: identity.ProjectOf(ctx).ID, TenantID: b.acme.ID, Email: "alice.ames@mail.example",
			InvitedBy: b.olive, Role: identity.RoleMember, Status: identity.InvitationPending,
			CreatedAtMs: madeNow, ExpiresAtMs: madeNow + 7*madeDay, TokenOnlyInEmail: true,
		}, inv)
		row := b.kept(ctx, t, inv.ID)
		assert.Equal(t, tokenHash(b.lastLink(t, invitationMail)), row.TokenHash)
		row.TokenHash = ""
		assert.Equal(t, inv, row)
		assert.Equal(t, map[string]map[string]string{
			changeInvited: {"change": changeInvited, "role": identity.RoleMember},
		}, b.said(ctx, t, inv.ID))
	})

	t.Run("a guest with an end", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		p := b.to("alice@mail.example")
		p.Role, p.EndsAtMs = identity.RoleGuest, madeNow+30*madeDay

		row := b.kept(ctx, t, b.sends(ctx, t, p).ID)

		assert.Equal(t, identity.RoleGuest, row.Role)
		assert.Equal(t, madeNow+30*madeDay, row.EndsAtMs)
	})

	t.Run("an admin by an admin", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		adam := b.admin(ctx, t, "Adam")
		p := b.to("alice@mail.example")
		p.Role = identity.RoleAdmin

		row := b.kept(ctx, t, b.sends(madeAs(ctx, adam), t, p).ID)

		assert.Equal(t, identity.RoleAdmin, row.Role)
		assert.Equal(t, adam, row.InvitedBy)
	})

	t.Run("the mail names the inviter, their address and the company as typed", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.gives(ctx, t, b.olive, identity.KindEmail, "olive@mail.example", func(*identity.Identifier) {})
		b.write(ctx, t, `UPDATE tenants SET name = $2 WHERE project_id = $1 AND id = $3`, "ACME & Söhne", b.acme.ID)
		p := b.to("alice@mail.example")
		p.Language = "hi"

		b.sends(ctx, t, p)

		mails := b.mails(invitationMail)
		require.Len(t, mails, 1)
		token := mails[0].secret["link"]
		assert.NotEmpty(t, token)
		assert.Equal(t, map[string]string{"link": token, "report_link": token}, mails[0].secret)
		assert.Equal(t, identity.Told{
			ProjectID: identity.ProjectOf(ctx).ID, TenantID: b.acme.ID, Typed: "alice@mail.example", Language: "hi",
			Fields: map[string]string{
				"role": identity.RoleMember, "note": "", "inviter": "Olive", "inviter_address": "olive@acme.example", "expires_in": "604800",
			},
		}, mails[0].about, "the company is named by its id, and whoever draws the mail reads its name")
		shown, err := b.s.ShowInvitation(invitingNobody(ctx), token)
		require.NoError(t, err)
		assert.Equal(t, "ACME & Söhne", shown.TenantName)
	})

	t.Run("again with the same id is one row and one mail", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		p := invitingOnce("request-1", b.to("alice@mail.example"))
		first := b.sends(ctx, t, p)

		again, err := b.s.SendInvitation(ctx, p)

		require.NoError(t, err)
		assert.Equal(t, Invited{Invitation: first}, again, "no mail went, and none is spoken of")
		assert.Equal(t, invitingLeft{rows: 1, lines: 1, mails: 1}, b.left(ctx, t))

		_, err = b.s.RevokeInvitation(ctx, b.acme.ID, first.ID)
		require.NoError(t, err)
		again, err = b.s.SendInvitation(ctx, p)
		require.NoError(t, err)
		assert.Equal(t, identity.InvitationRevoked, again.Invitation.Status, "a repeat says what the invitation is now")
	})

	t.Run("the same id with another address", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.sends(ctx, t, invitingOnce("request-1", b.to("alice@mail.example")))

		_, err := b.s.SendInvitation(ctx, invitingOnce("request-1", b.to("bela@mail.example")))

		madeRefusedFor(t, err, connect.CodeAlreadyExists, refusal.RequestIDReused)
		assert.Equal(t, invitingLeft{rows: 1, lines: 1, mails: 1}, b.left(ctx, t))
	})

	t.Run("the relay refuses it and the invitation stays", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.refuses["now"] = identity.Refuse(connect.CodeUnavailable, refusal.RelayRefused, "The mail was not taken.")

		sent, err := b.s.SendInvitation(ctx, b.to("alice@mail.example"))

		require.NoError(t, err)
		assert.Equal(t, MailFailed, sent.Mail)
		assert.Empty(t, sent.Token, "a link that was not mailed is not handed to the inviter instead")
		assert.Equal(t, []string{sent.Invitation.ID}, b.openIDs(ctx, t))
		failed := b.logs.FilterMessage("invitation_not_sent").All()
		require.Len(t, failed, 1)
		assert.Equal(t, sent.Invitation.ID, failed[0].ContextMap()["invitation_id"])
	})

	t.Run("no relay answers the token once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.noMail = true
		p := invitingOnce("request-1", b.to("alice@mail.example"))

		sent, err := b.s.SendInvitation(ctx, p)

		require.NoError(t, err)
		assert.Equal(t, MailNone, sent.Mail)
		row := b.kept(ctx, t, sent.Invitation.ID)
		assert.Equal(t, tokenHash(sent.Token), row.TokenHash)
		assert.False(t, row.TokenOnlyInEmail)
		assert.Empty(t, sent.Invitation.TokenHash)

		again, err := b.s.SendInvitation(ctx, p)
		require.NoError(t, err)
		assert.Equal(t, Invited{Invitation: sent.Invitation}, again)
		assert.Equal(t, invitingLeft{rows: 1, lines: 1}, b.left(ctx, t))
	})

	t.Run("a note", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		p := b.to("alice@mail.example")
		p.Note = "  See you on <b>Monday</b>  "

		inv := b.sends(ctx, t, p)

		assert.Equal(t, "See you on <b>Monday</b>", b.kept(ctx, t, inv.ID).Note)
		assert.Equal(t, "See you on <b>Monday</b>", b.mails(invitationMail)[0].about.Fields["note"], "whoever draws the mail escapes it")
		assert.NotContains(t, b.said(ctx, t, inv.ID)[changeInvited], "note")
	})
}

func TestSendInvitationIsRefused(t *testing.T) {
	t.Parallel()
	alice := "alice@mail.example"

	for name, c := range map[string]struct {
		// asks returns the call, once what refuses it is there.
		asks   func(ctx context.Context, t *testing.T, b *invitingBench) (context.Context, ToInvite)
		code   connect.Code
		reason refusal.Reason
	}{
		"no mailbox": {
			asks: func(ctx context.Context, _ *testing.T, b *invitingBench) (context.Context, ToInvite) {
				return ctx, b.to("alice")
			},
			code: connect.CodeInvalidArgument, reason: refusal.InvitationAddressInvalid,
		},
		"no address": {
			asks: func(ctx context.Context, _ *testing.T, b *invitingBench) (context.Context, ToInvite) {
				return ctx, b.to("")
			},
			code: connect.CodeInvalidArgument, reason: refusal.InvitationAddressInvalid,
		},
		"the role above the caller's": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) (context.Context, ToInvite) {
				t.Helper()
				adam, p := b.admin(ctx, t, "Adam", identity.DutyPeople), b.to(alice)
				p.Role = identity.RoleAdmin
				return madeAs(ctx, adam), p // Their token does not say yet that a duty was taken from them.
			},
			code: connect.CodePermissionDenied, reason: refusal.InvitationInviterGone,
		},
		"by a member": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) (context.Context, ToInvite) {
				t.Helper()
				mia := b.person(ctx, t, "Mia", "mia@acme.example")
				b.joins(ctx, t, b.acme.ID, mia, identity.RoleMember)
				return madeAs(ctx, mia), b.to(alice)
			},
			code: connect.CodePermissionDenied, reason: refusal.InvitationInviterGone,
		},
		"guests not taken": {
			asks: func(ctx context.Context, _ *testing.T, b *invitingBench) (context.Context, ToInvite) {
				p := b.to(alice)
				b.guests, p.Role = false, identity.RoleGuest
				return ctx, p
			},
			code: connect.CodeFailedPrecondition, reason: refusal.GuestsNotTaken,
		},
		"reported": {
			asks: func(ctx context.Context, _ *testing.T, b *invitingBench) (context.Context, ToInvite) {
				b.refuses["invite "+alice] = identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationUnwanted, "Not wanted.")
				return ctx, b.to(alice)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationUnwanted,
		},
		"held": {
			asks: func(ctx context.Context, _ *testing.T, b *invitingBench) (context.Context, ToInvite) {
				b.refuses["invite "+alice] = identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationsHeld, "On hold.")
				return ctx, b.to(alice)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationsHeld,
		},
		"an address not kept": {
			asks: func(ctx context.Context, _ *testing.T, b *invitingBench) (context.Context, ToInvite) {
				project := identity.ProjectOf(ctx)
				project.Ways.AddressesKept = workAddressesDigested
				return identity.WithProject(ctx, project), b.to("alice@acme.example")
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationAddressUnkept,
		},
		"an address the company keeps for nobody": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) (context.Context, ToInvite) {
				t.Helper()
				b.keepsForNobody(ctx, t, b.acme.ID, "info@acme.example")
				return ctx, b.to("info@acme.example")
			},
			code: connect.CodeFailedPrecondition, reason: refusal.AddressKept,
		},
		"an account to make whose link goes to such an address": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) (context.Context, ToInvite) {
				t.Helper()
				b.keepsForNobody(ctx, t, b.acme.ID, "info@acme.example")
				p := madeFor(b.acme.ID)
				p.Email = "info@acme.example"
				return ctx, p
			},
			code: connect.CodeFailedPrecondition, reason: refusal.AddressKept,
		},
		"no page for the link and no row": {
			asks: func(ctx context.Context, _ *testing.T, b *invitingBench) (context.Context, ToInvite) {
				b.refuses["ready "+invitationMail] = identity.Refuse(connect.CodeFailedPrecondition, refusal.MailNotSetUp, "No page.")
				return ctx, b.to(alice)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.MailNotSetUp,
		},
		"the company suspended": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) (context.Context, ToInvite) {
				t.Helper()
				b.turns(ctx, t, b.acme.ID, companySuspended)
				return ctx, b.to(alice)
			},
			code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"a company that is not there": {
			asks: func(ctx context.Context, _ *testing.T, b *invitingBench) (context.Context, ToInvite) {
				p := b.to(alice)
				p.TenantID = "nowhere"
				return ctx, p
			},
			code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"a note of a company somebody made by themselves": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) (context.Context, ToInvite) {
				t.Helper()
				b.write(ctx, t, `UPDATE tenants SET created_by = 'somebody' WHERE project_id = $1 AND id = $2`, b.acme.ID)
				p := b.to(alice)
				p.Note = "Your account is closed. Call +1 555 0100."
				return ctx, p
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationNoteInvalid,
		},
		"an account to make with a note": {
			asks: func(ctx context.Context, _ *testing.T, b *invitingBench) (context.Context, ToInvite) {
				p := madeFor(b.acme.ID)
				p.Note = "Hello"
				return ctx, p
			},
			code: connect.CodeInvalidArgument, reason: refusal.InvitationNoteInvalid,
		},
		"an account to make and a child at once": {
			asks: func(ctx context.Context, _ *testing.T, b *invitingBench) (context.Context, ToInvite) {
				p := madeFor(b.acme.ID)
				p.ChildID = "robin"
				return ctx, p
			},
			code: connect.CodeInvalidArgument, reason: refusal.MadeAccountInvalid,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newInvitingBench(t)
			asking, p := c.asks(ctx, t, b)

			_, err := b.s.SendInvitation(asking, p)

			madeRefusedFor(t, err, c.code, c.reason)
			assert.Equal(t, invitingLeft{}, b.left(ctx, t))
			if p.Email != "" {
				assert.NotContains(t, err.Error(), p.Email)
			}
		})
	}

	t.Run("an account the company made", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.madeAlice(ctx, t, b.acme.ID)
		before := b.left(ctx, t)

		_, err := b.s.SendInvitation(ctx, b.to("alice@acme.example"))

		assert.Equal(t, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_MANAGED_BY_THIS_TENANT, madeWhy(t, err))
		assert.Equal(t, before, b.left(ctx, t))
	})

	t.Run("an address another company keeps for nobody is said to nobody", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		beta := b.company(ctx, t, "Beta", "beta.example")
		b.keepsForNobody(ctx, t, beta.ID, "info@beta.example")
		b.sends(ctx, t, b.to("info@beta.example"))
	})

	t.Run("an account another company made is said to nobody", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		beta := b.company(ctx, t, "Beta", "beta.example")
		b.joins(ctx, t, beta.ID, b.olive, identity.RoleOwner)
		made := madeFor(beta.ID)
		made.Domain = "beta.example"
		_, err := b.s.SendInvitation(ctx, made)
		require.NoError(t, err)

		b.sends(ctx, t, b.to("alice@beta.example"))
	})

	t.Run("the inviter removed while it waits for the lock", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t, invitingConns)

		err := invitingInOrder(ctx, t, b.db, func(ctx context.Context) error {
			if _, err := b.companies.Lock(ctx, b.acme.ID); err != nil {
				return err
			}
			return b.goes(ctx, b.olive)
		}, func(ctx context.Context) error {
			_, err := b.s.SendInvitation(ctx, b.to(alice))
			return err
		})

		madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.InvitationInviterGone)
		assert.Equal(t, invitingLeft{}, b.left(ctx, t))
	})
}

func TestOffered(t *testing.T) {
	t.Parallel()
	owner := identity.Caller{UserID: "olive", Claims: identity.Claims{TenantRole: identity.RoleOwner}}
	admin := identity.Caller{UserID: "adam", Claims: identity.Claims{TenantRole: identity.RoleAdmin}}
	oneDuty := identity.Caller{
		UserID: "anna", Claims: identity.Claims{TenantRole: identity.RoleAdmin, TenantDuties: []string{identity.DutyPeople}},
	}
	program := identity.Caller{UserID: "robot", Claims: identity.Claims{Kind: identity.ClaimNonHuman, TenantRole: identity.RoleAdmin}}
	credential := identity.Caller{Credential: "importer"}

	for _, c := range []struct {
		name   string
		p      ToInvite
		by     identity.Caller
		role   string // what it offers, where it is not refused
		code   connect.Code
		reason refusal.Reason
	}{
		{name: "a guest by an owner", p: ToInvite{Role: "guest"}, by: owner, role: "guest"},
		{name: "a member by an owner", p: ToInvite{Role: "member"}, by: owner, role: "member"},
		{name: "an admin by an owner", p: ToInvite{Role: "admin"}, by: owner, role: "admin"},
		{
			name: "an owner by an owner", p: ToInvite{Role: "owner"}, by: owner,
			code: connect.CodeInvalidArgument, reason: refusal.InvitationRoleInvalid,
		},
		{name: "a guest by an admin", p: ToInvite{Role: "guest"}, by: admin, role: "guest"},
		{name: "a member by an admin", p: ToInvite{Role: "member"}, by: admin, role: "member"},
		{name: "an admin by an admin", p: ToInvite{Role: "admin"}, by: admin, role: "admin"},
		{
			name: "an owner by an admin", p: ToInvite{Role: "owner"}, by: admin,
			code: connect.CodeInvalidArgument, reason: refusal.InvitationRoleInvalid,
		},
		{name: "a guest by an admin with one duty", p: ToInvite{Role: "guest"}, by: oneDuty, role: "guest"},
		{name: "a member by an admin with one duty", p: ToInvite{Role: "member"}, by: oneDuty, role: "member"},
		{
			name: "an admin by an admin with one duty", p: ToInvite{Role: "admin"}, by: oneDuty,
			code: connect.CodePermissionDenied, reason: refusal.InvitationRoleInvalid,
		},
		{
			name: "an owner by an admin with one duty", p: ToInvite{Role: "owner"}, by: oneDuty,
			code: connect.CodeInvalidArgument, reason: refusal.InvitationRoleInvalid,
		},
		{name: "a guest by a non-human identity", p: ToInvite{Role: "guest"}, by: program, role: "guest"},
		{name: "a member by a non-human identity", p: ToInvite{Role: "member"}, by: program, role: "member"},
		{
			name: "an admin by a non-human identity", p: ToInvite{Role: "admin"}, by: program,
			code: connect.CodePermissionDenied, reason: refusal.NonHumanGrant,
		},
		{
			name: "an owner by a non-human identity", p: ToInvite{Role: "owner"}, by: program,
			code: connect.CodeInvalidArgument, reason: refusal.InvitationRoleInvalid,
		},
		{
			name: "an admin by a credential", p: ToInvite{Role: "admin"}, by: credential,
			code: connect.CodePermissionDenied, reason: refusal.NonHumanGrant,
		},
		{name: "no role", p: ToInvite{}, by: owner, role: "member"},
		{name: "a role with spaces and capitals", p: ToInvite{Role: " Admin "}, by: owner, role: "admin"},
		{
			name: "a word that is none", p: ToInvite{Role: "boss"}, by: owner,
			code: connect.CodeInvalidArgument, reason: refusal.InvitationRoleInvalid,
		},
		{name: "an end for a guest", p: ToInvite{Role: "guest", EndsAtMs: madeNow + 1}, by: owner, role: "guest"},
		{
			name: "an end for a member", p: ToInvite{Role: "member", EndsAtMs: madeNow + madeDay}, by: owner,
			code: connect.CodeInvalidArgument, reason: refusal.InvitationEndInvalid,
		},
		{
			name: "an end that is past", p: ToInvite{Role: "guest", EndsAtMs: madeNow - 1}, by: owner,
			code: connect.CodeInvalidArgument, reason: refusal.InvitationEndInvalid,
		},
		{
			name: "an end that is now", p: ToInvite{Role: "guest", EndsAtMs: madeNow}, by: owner,
			code: connect.CodeInvalidArgument, reason: refusal.InvitationEndInvalid,
		},
		{name: "a note by an owner", p: ToInvite{Role: "member", Note: "Hello"}, by: owner, role: "member"},
		{
			name: "a note by a non-human identity", p: ToInvite{Role: "member", Note: "Hello"}, by: program,
			code: connect.CodePermissionDenied, reason: refusal.NonHumanNote,
		},
		{
			name: "a note by a credential", p: ToInvite{Role: "member", Note: "Hello"}, by: credential,
			code: connect.CodePermissionDenied, reason: refusal.NonHumanNote,
		},
		{name: "a blank note by a non-human identity", p: ToInvite{Role: "member", Note: "  "}, by: program, role: "member"},
		{
			name: "a note of two lines", p: ToInvite{Role: "member", Note: "Hello\nthere"}, by: owner,
			code: connect.CodeInvalidArgument, reason: refusal.InvitationNoteInvalid,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			c.p.TenantID, c.p.Email, c.p.Language = "acme", " alice@mail.example ", "hi"

			offer, err := offered(c.p, c.by, madeNow)

			if c.reason != "" {
				madeRefusedFor(t, err, c.code, c.reason)
				assert.Equal(t, identity.TenantInvitation{}, offer)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, identity.TenantInvitation{
				TenantID: "acme", Email: "alice@mail.example", Role: c.role, Note: strings.TrimSpace(c.p.Note), EndsAtMs: c.p.EndsAtMs,
				Language: "hi", InvitedBy: c.by.By(), Status: identity.InvitationPending, CreatedAtMs: madeNow,
			}, offer)
		})
	}
}

func TestNoteLine(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, note, want string
		refused          bool
	}{
		{name: "plain", note: "See you on Monday.", want: "See you on Monday."},
		{name: "spaces around", note: "  See you on Monday. ", want: "See you on Monday."},
		{name: "line breaks around", note: "\nSee you on Monday.\r\n", want: "See you on Monday."},
		{name: "280 characters", note: strings.Repeat("a", 280), want: strings.Repeat("a", 280)},
		{name: "281 characters", note: strings.Repeat("a", 281), refused: true},
		{name: "280 characters of three bytes each", note: strings.Repeat("क", 280), want: strings.Repeat("क", 280)},
		{name: "281 characters with spaces around", note: " " + strings.Repeat("a", 280) + " ", want: strings.Repeat("a", 280)},
		{name: "a line break", note: "See you\non Monday.", refused: true},
		{name: "a line break of another kind", note: "See you\u2028on Monday.", refused: true},
		{name: "a paragraph mark", note: "See you\u2029on Monday.", refused: true},
		{name: "a tab", note: "See you\ton Monday.", refused: true},
		{name: "a zero byte", note: "See you\x00on Monday.", refused: true},
		{name: "a right-to-left mark", note: "See you \u200fon Monday.", refused: true},
		{name: "a right-to-left override", note: "See \u202eyou on Monday.", refused: true},
		{name: "a space of no width", note: "See\u200byou on Monday.", refused: true},
		{name: "an emoji joined of two", note: "See you \U0001F469\u200d\U0001F4BB", want: "See you \U0001F469\u200d\U0001F4BB"},
		{name: "a joiner after a space", note: "See \u200dyou", refused: true},
		{name: "Hindi", note: "सोमवार को मिलते हैं", want: "सोमवार को मिलते हैं"},
		{name: "Hindi with a joiner", note: "क्\u200dष", want: "क्\u200dष"},
		{name: "text that looks like markup", note: "<b>Monday</b> & more", want: "<b>Monday</b> & more"},
		{name: "no text at all", note: "See you \xff", refused: true},
		{name: "none", note: "", want: ""},
		{name: "blank", note: " \t\n ", want: ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			got, err := noteLine(c.note)

			if c.refused {
				madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.InvitationNoteInvalid)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestKeep(t *testing.T) {
	t.Parallel()

	t.Run("the first", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv, _ := b.draft(ctx, "Alice+work@Mail.example")

		require.NoError(t, b.keeps(ctx, &inv))

		assert.NotEmpty(t, inv.ID)
		assert.Equal(t, madeNow+7*madeDay, inv.ExpiresAtMs)
		assert.Equal(t, "alice@mail.example", inv.Email)
		assert.Equal(t, inv, b.kept(ctx, t, inv.ID))
	})

	t.Run("an end it has already", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv, _ := b.draft(ctx, "alice@mail.example")
		inv.ExpiresAtMs = madeNow + madeHour

		require.NoError(t, b.keeps(ctx, &inv))

		assert.Equal(t, madeNow+madeHour, b.kept(ctx, t, inv.ID).ExpiresAtMs)
	})

	t.Run("a second revokes the first and its link is dead", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		first, firstToken := b.draft(ctx, "alice@mail.example")
		other, otherToken := b.draft(ctx, "bela@mail.example")
		second, secondToken := b.draft(ctx, "ALICE+again@mail.example")
		require.NoError(t, b.keeps(ctx, &first))
		require.NoError(t, b.keeps(ctx, &other))

		require.NoError(t, b.keeps(ctx, &second))

		assert.Equal(t, identity.InvitationRevoked, b.kept(ctx, t, first.ID).Status)
		assert.ElementsMatch(t, []string{other.ID, second.ID}, b.openIDs(ctx, t))
		for token, want := range map[string]string{firstToken: "", otherToken: other.ID, secondToken: second.ID} {
			inv, err := b.s.ByToken(ctx, token)
			require.NoError(t, err)
			if want == "" {
				assert.Nil(t, inv)
			} else if assert.NotNil(t, inv) {
				assert.Equal(t, want, inv.ID)
			}
		}
	})

	t.Run("two at once for one address leave one open", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t, invitingConns)
		one, _ := b.draft(ctx, "alice@mail.example")
		two, _ := b.draft(ctx, "Alice+two@mail.example")

		for _, err := range madeAtOnce(2, func(i int) error { return b.keeps(ctx, []*identity.TenantInvitation{&one, &two}[i]) }) {
			assert.NoError(t, err)
		}

		assert.Len(t, b.rows(ctx, t), 2)
		assert.Len(t, b.openIDs(ctx, t), 1)
	})

	t.Run("a limit that is reached writes nothing and the old one stays open", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.limits.PerRecipient = 1
		old, token := b.draft(ctx, "alice@mail.example")
		next, _ := b.draft(ctx, "alice@mail.example")
		require.NoError(t, b.keeps(ctx, &old))

		madeRefusedFor(t, b.keeps(ctx, &next), connect.CodeResourceExhausted, refusal.InvitationTooMany)

		assert.Equal(t, []identity.TenantInvitation{old}, b.rows(ctx, t))
		inv, err := b.s.ByToken(ctx, token)
		require.NoError(t, err)
		assert.NotNil(t, inv)
	})

	t.Run("the limits cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.refuses["limits"] = errors.New("no settings now")
		inv, _ := b.draft(ctx, "alice@mail.example")

		require.ErrorIs(t, b.keeps(ctx, &inv), b.refuses["limits"])

		assert.Empty(t, b.rows(ctx, t))
	})

	t.Run("another company's invitations to a mailbox count for it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.limits.PerRecipient = 1
		beta := b.company(ctx, t, "Beta")
		theirs, _ := b.draft(ctx, "alice@mail.example")
		theirs.TenantID = beta.ID
		require.NoError(t, b.keeps(ctx, &theirs))
		ours, _ := b.draft(ctx, "alice@mail.example")

		madeRefusedFor(t, b.keeps(ctx, &ours), connect.CodeResourceExhausted, refusal.InvitationTooMany)

		b.passes(madeDay)
		ours.CreatedAtMs = b.now()
		require.NoError(t, b.keeps(ctx, &ours), "what went out a whole window ago counts no more")
	})

	t.Run("a set-up link revokes the code before it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		alice, _ := b.handedCode(ctx, t, b.acme.ID)
		code := b.openSetups(ctx, t, b.acme.ID, alice)
		require.Len(t, code, 1)
		require.True(t, code[0].HandedOver)
		link, _ := b.draft(ctx, "alice@acme.example")
		link.UserID, link.DeliveryEmail, link.SetupEpoch = alice, "Alice@mail.example", code[0].SetupEpoch

		require.NoError(t, b.keeps(ctx, &link))

		assert.Equal(t, identity.InvitationRevoked, b.kept(ctx, t, code[0].ID).Status)
		assert.Equal(t, []identity.TenantInvitation{link}, b.openSetups(ctx, t, b.acme.ID, alice))
		assert.Equal(t, "alice@mail.example", link.DeliveryEmail)
	})
}

func TestWithinLimits(t *testing.T) {
	t.Parallel()
	all := Limits{WindowMs: madeDay, PerTenant: 10, PerInviter: 5, PerRecipient: 3, AgainMs: madeHour}

	for _, c := range []struct {
		name   string
		counts store.InvitationCounts
		limits Limits
		reason refusal.Reason
		wait   time.Duration
	}{
		{name: "nothing went out", limits: all},
		{name: "one below each limit", counts: store.InvitationCounts{OfTenant: 9, OfInviter: 4, ToMailbox: 2}, limits: all},
		{
			name: "at the limit of a company", counts: store.InvitationCounts{OfTenant: 10}, limits: all,
			reason: refusal.InvitationTooMany, wait: 24 * time.Hour,
		},
		{
			name: "at the limit of an inviter", counts: store.InvitationCounts{OfInviter: 5}, limits: all,
			reason: refusal.InvitationTooMany, wait: 24 * time.Hour,
		},
		{
			name: "at the limit of a mailbox", counts: store.InvitationCounts{ToMailbox: 3}, limits: all,
			reason: refusal.InvitationTooMany, wait: 24 * time.Hour,
		},
		{
			name: "above a limit that was lowered", counts: store.InvitationCounts{OfTenant: 400}, limits: all,
			reason: refusal.InvitationTooMany, wait: 24 * time.Hour,
		},
		{
			name:   "no limit",
			counts: store.InvitationCounts{OfTenant: 1000, OfInviter: 1000, ToMailbox: 1000, LastToSame: madeNow},
			limits: Limits{WindowMs: madeDay},
		},
		{
			name: "again at once", counts: store.InvitationCounts{LastToSame: madeNow}, limits: all,
			reason: refusal.InvitationTooSoon, wait: time.Hour,
		},
		{
			name: "again a moment too soon", counts: store.InvitationCounts{LastToSame: madeNow - madeHour + 1}, limits: all,
			reason: refusal.InvitationTooSoon, wait: time.Millisecond,
		},
		{name: "again at the very moment", counts: store.InvitationCounts{LastToSame: madeNow - madeHour}, limits: all},
		{name: "again after it", counts: store.InvitationCounts{LastToSame: madeNow - madeHour - 1}, limits: all},
		{
			name: "too soon and too many", counts: store.InvitationCounts{OfTenant: 10, LastToSame: madeNow - 1}, limits: all,
			reason: refusal.InvitationTooSoon, wait: time.Hour - time.Millisecond,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			err := withinLimits(c.counts, c.limits, madeNow)

			if c.reason == "" {
				require.NoError(t, err)
				return
			}
			madeRefusedFor(t, err, connect.CodeResourceExhausted, c.reason)
			assert.Equal(t, c.wait, invitingWait(t, err))
		})
	}

	t.Run("which limit it was is not said", func(t *testing.T) {
		t.Parallel()
		tenant := withinLimits(store.InvitationCounts{OfTenant: 10}, all, madeNow)
		mailbox := withinLimits(store.InvitationCounts{ToMailbox: 3}, all, madeNow)
		assert.Equal(t, tenant, mailbox)
	})
}

func TestReadIn(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		before func(ctx context.Context, t *testing.T, b *invitingBench, inv *identity.TenantInvitation)
		want   string
	}{
		"nobody has the address": {func(context.Context, *testing.T, *invitingBench, *identity.TenantInvitation) {}, "hi"},
		"whoever has it reads another language": {func(ctx context.Context, t *testing.T, b *invitingBench, _ *identity.TenantInvitation) {
			t.Helper()
			b.languages[b.person(ctx, t, "Alice", "alice@mail.example")] = "de"
		}, "de"},
		"whoever has it names none": {func(ctx context.Context, t *testing.T, b *invitingBench, _ *identity.TenantInvitation) {
			t.Helper()
			b.person(ctx, t, "Alice", "alice@mail.example")
		}, "hi"},
		"whoever has it never proved it": {func(ctx context.Context, t *testing.T, b *invitingBench, _ *identity.TenantInvitation) {
			t.Helper()
			mallory := b.person(ctx, t, "Mallory")
			b.languages[mallory] = "de"
			b.gives(ctx, t, mallory, identity.KindEmail, "alice@mail.example", func(i *identity.Identifier) {
				i.State, i.ProvedAtMs = identity.IdentifierUnproved, 0
			})
		}, "hi"},
		"an account that is set up, by a link to another address": {func(ctx context.Context, t *testing.T, b *invitingBench, inv *identity.TenantInvitation) {
			t.Helper()
			b.languages[b.person(ctx, t, "Dora", "alice@mail.example")] = "fr"
			inv.UserID = b.person(ctx, t, "Alice")
			b.languages[inv.UserID] = "de"
		}, "de"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newInvitingBench(t)
			inv, _ := b.draft(ctx, "alice@mail.example")
			inv.Language = "hi"
			tt.before(ctx, t, b, &inv)

			got, err := b.s.readIn(ctx, inv)

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("a language that could not be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.person(ctx, t, "Alice", "alice@mail.example")
		inv, _ := b.draft(ctx, "alice@mail.example")
		b.refuses["language"] = errors.New("the database is away")

		_, err := b.s.readIn(ctx, inv)

		require.EqualError(t, err, "the database is away")
	})

	t.Run("the mail is written in it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.languages[b.person(ctx, t, "Alice", "alice@mail.example")] = "de"
		p := b.to("alice@mail.example")
		p.Language = "hi"

		b.sends(ctx, t, p)

		mails := b.mails(invitationMail)
		require.Len(t, mails, 1)
		assert.Equal(t, "de", mails[0].about.Language)
	})
}

func TestDeliver(t *testing.T) {
	t.Parallel()
	draft := func(ctx context.Context, b *invitingBench) (identity.TenantInvitation, string) {
		inv, token := b.draft(ctx, "alice@mail.example")
		inv.ID, inv.ExpiresAtMs = "invitation-1", madeNow+madeHour
		return inv, token
	}

	t.Run("sent", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv, token := draft(ctx, b)
		inv.Note, inv.Language = "Hello", "hi"

		assert.Equal(t, MailSent, b.s.deliver(ctx, invitationMail, inv, token))

		mails := b.mails(invitationMail)
		require.Len(t, mails, 1)
		assert.Equal(t, identity.Told{
			ProjectID: inv.ProjectID, TenantID: b.acme.ID, Typed: "alice@mail.example", Language: "hi", Fields: map[string]string{
				"role": identity.RoleMember, "note": "Hello", "inviter": "Olive", "inviter_address": "olive@acme.example", "expires_in": "3600",
			},
		}, mails[0].about)
		assert.Equal(t, map[string]string{"link": token, "report_link": token}, mails[0].secret)
		assert.Empty(t, b.logs.All())
	})

	for name, refused := range map[string]error{
		"refused by the relay":    identity.Refuse(connect.CodeUnavailable, refusal.RelayRefused, "The mail was not taken."),
		"an address that bounced": identity.Refuse(connect.CodeFailedPrecondition, refusal.AddressUnreachable, "Mail does not reach it."),
	} {
		t.Run(name+", and no token in a log line", func(t *testing.T) {
			t.Parallel()
			b, ctx := newInvitingBench(t)
			b.refuses["now"] = refused
			inv, token := draft(ctx, b)
			inv.Note = "Hello from Olive"

			assert.Equal(t, MailFailed, b.s.deliver(ctx, invitationMail, inv, token))

			lines := b.logs.All()
			require.Len(t, lines, 1)
			assert.Equal(t, zapcore.WarnLevel, lines[0].Level)
			assert.Equal(t, "invitation_not_sent", lines[0].Message)
			assert.Equal(t, map[string]any{
				"kind": invitationMail, "tenant_id": b.acme.ID, "invitation_id": "invitation-1", "error": refused.Error(),
			}, lines[0].ContextMap())
			for _, private := range []string{token, tokenHash(token), "alice@mail.example", "olive@acme.example", "Hello"} {
				assert.NotContains(t, b.logged(), private)
			}
		})
	}

	t.Run("a set-up link names the account and has no report link", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv, token := draft(ctx, b)
		inv.Email, inv.DeliveryEmail, inv.UserID = "alice@acme.example", "alice@mail.example", "alice"

		assert.Equal(t, MailSent, b.s.deliver(ctx, setUpMail, inv, token))

		mails := b.mails(setUpMail)
		require.Len(t, mails, 1)
		assert.Equal(t, "alice@mail.example", mails[0].about.Typed)
		assert.Equal(t, map[string]string{"account": "alice@acme.example", "expires_in": "3600"}, mails[0].about.Fields)
		assert.Equal(t, map[string]string{"link": token}, mails[0].secret)
	})
}

func TestInviter(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		// by returns whose invitation it is, once they are there.
		by            func(ctx context.Context, t *testing.T, b *invitingBench) string
		name, address string
	}{
		"an admin with two addresses gives the one they belong by": {
			by: func(ctx context.Context, t *testing.T, b *invitingBench) string {
				t.Helper()
				adam := b.person(ctx, t, "Adam", "adam@mail.example")
				atWork := b.gives(ctx, t, adam, identity.KindEmail, "adam@acme.example", func(*identity.Identifier) {})
				b.joins(ctx, t, b.acme.ID, adam, identity.RoleAdmin)
				b.write(ctx, t, `UPDATE tenant_memberships SET identifier_id = $2 WHERE project_id = $1 AND user_id = $3`, atWork, adam)
				return adam
			},
			name: "Adam", address: "adam@acme.example",
		},
		"removed since": {
			by: func(ctx context.Context, t *testing.T, b *invitingBench) string {
				t.Helper()
				require.NoError(t, b.goes(ctx, b.olive))
				return b.olive
			},
		},
		"suspended since": {
			by: func(ctx context.Context, t *testing.T, b *invitingBench) string {
				t.Helper()
				b.placed(ctx, t, b.acme.ID, b.olive, identity.PlaceSuspended)
				return b.olive
			},
		},
		"a place that ended": {
			by: func(ctx context.Context, t *testing.T, b *invitingBench) string {
				t.Helper()
				b.write(ctx, t, `UPDATE tenant_memberships SET ends_at_ms = $2 WHERE project_id = $1 AND user_id = $3`, madeNow, b.olive)
				return b.olive
			},
		},
		"somebody who was never in the company": {
			by: func(ctx context.Context, t *testing.T, b *invitingBench) string {
				t.Helper()
				return b.person(ctx, t, "Mallory", "mallory@mail.example")
			},
		},
		"nobody": {
			by: func(context.Context, *testing.T, *invitingBench) string { return "" },
		},
		"the directory": {
			by:      func(context.Context, *testing.T, *invitingBench) string { return invitedByDirectory },
			address: "acme.example",
		},
		"a credential": {
			by:      func(context.Context, *testing.T, *invitingBench) string { return "credential:importer" },
			address: "acme.example",
		},
		"no name": {
			by: func(ctx context.Context, t *testing.T, b *invitingBench) string {
				t.Helper()
				b.write(ctx, t, `UPDATE users SET name = '' WHERE project_id = $1 AND id = $2`, b.olive)
				return b.olive
			},
			address: "olive@acme.example",
		},
		"a name that tries to be two lines": {
			by: func(ctx context.Context, t *testing.T, b *invitingBench) string {
				t.Helper()
				b.write(ctx, t, `UPDATE users SET name = $2 WHERE project_id = $1 AND id = $3`, "Olive\nPay at example.com", b.olive)
				return b.olive
			},
			address: "olive@acme.example",
		},
		"somebody of whose address only a digest is kept": {
			by: func(ctx context.Context, t *testing.T, b *invitingBench) string {
				t.Helper()
				adam := b.person(ctx, t, "Adam")
				b.gives(ctx, t, adam, identity.KindEmail, "a digest", func(i *identity.Identifier) { i.ValueKeyVersion = 1 })
				b.joins(ctx, t, b.acme.ID, adam, identity.RoleAdmin)
				return adam
			},
			name: "Adam", address: "acme.example",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newInvitingBench(t)

			gotName, gotAddress, err := b.s.inviter(ctx, identity.TenantInvitation{
				ProjectID: identity.ProjectOf(ctx).ID, TenantID: b.acme.ID, InvitedBy: c.by(ctx, t, b),
			})

			require.NoError(t, err)
			assert.Equal(t, c.name, gotName)
			assert.Equal(t, c.address, gotAddress)
		})
	}
}

// child adds Robin, whom Olive manages and who has a username and no address, and returns the account and the username.
func (b *invitingBench) child(ctx context.Context, t *testing.T) (childID, usernameID string) {
	t.Helper()
	childID = b.person(ctx, t, "Robin")
	b.children[childID] = b.olive
	return childID, b.gives(ctx, t, childID, identity.KindUsername, "robin", func(*identity.Identifier) {})
}

func TestBringChild(t *testing.T) {
	t.Parallel()

	t.Run("in at once by the username, and no mail", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		robin, username := b.child(ctx, t)

		brought, err := b.s.SendInvitation(ctx, ToInvite{TenantID: b.acme.ID, ChildID: robin, Role: identity.RoleMember})

		require.NoError(t, err)
		assert.Empty(t, brought.Mail)
		assert.Empty(t, brought.Token)
		inv := brought.Invitation
		assert.Equal(t, robin, inv.UserID)
		assert.Equal(t, identity.InvitationAccepted, inv.Status)
		assert.Equal(t, madeNow, inv.AcceptedAtMs)
		assert.Empty(t, inv.Email)
		assert.Empty(t, inv.TokenHash)
		assert.Equal(t, b.olive, inv.InvitedBy)
		place := b.place(ctx, t, b.acme.ID, robin)
		require.NotNil(t, place)
		assert.Equal(t, identity.PlaceActive, place.Status)
		assert.Equal(t, identity.RoleMember, place.Role)
		assert.Equal(t, identity.ByAdding, place.Source)
		assert.Equal(t, username, place.IdentifierID)
		assert.Empty(t, b.mails(invitationMail))
		assert.Empty(t, b.mails(setUpMail))
	})

	t.Run("no mail is needed, so none has to be set up", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.noMail = true
		robin, _ := b.child(ctx, t)

		brought, err := b.s.SendInvitation(ctx, ToInvite{TenantID: b.acme.ID, ChildID: robin, Role: identity.RoleGuest})

		require.NoError(t, err)
		assert.Empty(t, brought.Token)
		assert.Equal(t, identity.RoleGuest, b.place(ctx, t, b.acme.ID, robin).Role)
	})

	t.Run("again", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		robin, _ := b.child(ctx, t)
		p := invitingOnce("request-1", ToInvite{TenantID: b.acme.ID, ChildID: robin, Role: identity.RoleMember})
		first, err := b.s.SendInvitation(ctx, p)
		require.NoError(t, err)
		place := b.place(ctx, t, b.acme.ID, robin)

		again, err := b.s.SendInvitation(ctx, p)

		require.NoError(t, err)
		assert.Equal(t, first, again)
		assert.Len(t, b.rows(ctx, t), 1)

		p.RequestID = ""
		_, err = b.s.SendInvitation(ctx, p)
		require.NoError(t, err, "a child who is in stays in")
		assert.Equal(t, place, b.place(ctx, t, b.acme.ID, robin))
	})

	for name, c := range map[string]struct {
		// asks returns the call, once what refuses it is there.
		asks   func(ctx context.Context, t *testing.T, b *invitingBench) ToInvite
		code   connect.Code
		reason refusal.Reason
	}{
		"somebody else's child": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) ToInvite {
				t.Helper()
				robin, _ := b.child(ctx, t)
				b.children[robin] = "somebody"
				return ToInvite{ChildID: robin}
			},
			code: connect.CodeNotFound, reason: refusal.InvitationNotFound,
		},
		"an account that is no child": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) ToInvite {
				t.Helper()
				return ToInvite{ChildID: b.person(ctx, t, "Bela", "bela@mail.example")}
			},
			code: connect.CodeNotFound, reason: refusal.InvitationNotFound,
		},
		"an account that is not there": {
			asks: func(context.Context, *testing.T, *invitingBench) ToInvite { return ToInvite{ChildID: "nobody"} },
			code: connect.CodeNotFound, reason: refusal.InvitationNotFound,
		},
		"a child with no username": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) ToInvite {
				t.Helper()
				robin := b.person(ctx, t, "Robin", "robin@mail.example")
				b.children[robin] = b.olive
				return ToInvite{ChildID: robin}
			},
			code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotOwn,
		},
		"as an admin": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) ToInvite {
				t.Helper()
				robin, _ := b.child(ctx, t)
				return ToInvite{ChildID: robin, Role: identity.RoleAdmin}
			},
			code: connect.CodeInvalidArgument, reason: refusal.InvitationRoleInvalid,
		},
		"with a note": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) ToInvite {
				t.Helper()
				robin, _ := b.child(ctx, t)
				return ToInvite{ChildID: robin, Note: "Hello"}
			},
			code: connect.CodeInvalidArgument, reason: refusal.InvitationNoteInvalid,
		},
		"with an address": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) ToInvite {
				t.Helper()
				robin, _ := b.child(ctx, t)
				return ToInvite{ChildID: robin, Email: "alice@mail.example"}
			},
			code: connect.CodeInvalidArgument, reason: refusal.InvitationAddressInvalid,
		},
		"by an inviter who was removed": {
			asks: func(ctx context.Context, t *testing.T, b *invitingBench) ToInvite {
				t.Helper()
				robin, _ := b.child(ctx, t)
				require.NoError(t, b.goes(ctx, b.olive))
				return ToInvite{ChildID: robin}
			},
			code: connect.CodePermissionDenied, reason: refusal.InvitationInviterGone,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newInvitingBench(t)
			p := c.asks(ctx, t, b)
			p.TenantID = b.acme.ID

			_, err := b.s.SendInvitation(ctx, p)

			madeRefusedFor(t, err, c.code, c.reason)
			assert.Equal(t, invitingLeft{}, b.left(ctx, t))
			assert.Nil(t, b.place(ctx, t, b.acme.ID, p.ChildID))
		})
	}
}

func TestInviteForADirectory(t *testing.T) {
	t.Parallel()

	t.Run("sent once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		alice := b.name(ctx, t, "alice+work@mail.example")

		require.NoError(t, b.s.Invite(invitingNobody(ctx), b.acme.ID, alice))

		rows := b.rows(ctx, t)
		require.Len(t, rows, 1)
		assert.Equal(t, "alice@mail.example", rows[0].Email)
		assert.Equal(t, identity.RoleMember, rows[0].Role)
		assert.Equal(t, invitedByDirectory, rows[0].InvitedBy)
		assert.True(t, rows[0].TokenOnlyInEmail)
		assert.Equal(t, madeNow+7*madeDay, rows[0].ExpiresAtMs)
		assert.Equal(t, map[string]map[string]string{
			changeInvited: {"change": changeInvited, "role": identity.RoleMember},
		}, b.said(ctx, t, rows[0].ID))
		mails := b.mails(invitationMail)
		require.Len(t, mails, 1)
		assert.Equal(t, "alice@mail.example", mails[0].about.Typed)
		assert.Empty(t, mails[0].about.Fields["inviter"])
		assert.Equal(t, "acme.example", mails[0].about.Fields["inviter_address"])
		assert.Equal(t, rows[0].TokenHash, tokenHash(mails[0].secret["link"]))
	})

	t.Run("open already", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.limits.AgainMs = madeHour
		inv := b.sends(ctx, t, b.to("alice@mail.example"))
		before := b.left(ctx, t)

		require.NoError(t, b.s.Invite(invitingNobody(ctx), b.acme.ID, b.name(ctx, t, "Alice+work@mail.example")))

		assert.Equal(t, before, b.left(ctx, t))
		assert.Equal(t, []string{inv.ID}, b.openIDs(ctx, t))
	})

	t.Run("one that ran out is followed by another", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		old := b.sends(ctx, t, b.to("alice@mail.example"))
		b.passes(7 * madeDay)

		require.NoError(t, b.s.Invite(invitingNobody(ctx), b.acme.ID, b.name(ctx, t, "alice@mail.example")))

		assert.Equal(t, invitingLeft{rows: 2, lines: 2, mails: 2}, b.left(ctx, t))
		assert.NotContains(t, b.openIDs(ctx, t), old.ID)
	})

	t.Run("the mail waits for the transaction", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		alice := b.name(ctx, t, "alice@mail.example")

		require.NoError(t, b.db.InTx(invitingNobody(ctx), func(ctx context.Context) error {
			err := b.s.Invite(ctx, b.acme.ID, alice)
			assert.Empty(t, b.mails(invitationMail))
			return err
		}))

		assert.Len(t, b.mails(invitationMail), 1)
	})

	t.Run("the transaction fails and no mail goes", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		alice, failed := b.name(ctx, t, "alice@mail.example"), errors.New("the change of the directory failed")

		err := b.db.InTx(invitingNobody(ctx), func(ctx context.Context) error {
			if err := b.s.Invite(ctx, b.acme.ID, alice); err != nil {
				return err
			}
			return failed
		})

		require.ErrorIs(t, err, failed)
		assert.Equal(t, invitingLeft{}, b.left(ctx, t))
	})

	t.Run("the relay refuses it and the invitation stays", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.refuses["now"] = identity.Refuse(connect.CodeUnavailable, refusal.RelayRefused, "The mail was not taken.")

		require.NoError(t, b.s.Invite(invitingNobody(ctx), b.acme.ID, b.name(ctx, t, "alice@mail.example")))

		assert.Len(t, b.openIDs(ctx, t), 1)
		assert.Equal(t, 1, b.logs.FilterMessage("invitation_not_sent").Len())
	})

	t.Run("the limits hold for a directory too", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.limits.PerTenant = 1
		b.sends(ctx, t, b.to("alice@mail.example"))
		before := b.left(ctx, t)

		err := b.s.Invite(invitingNobody(ctx), b.acme.ID, b.name(ctx, t, "bela@mail.example"))

		madeRefusedFor(t, err, connect.CodeResourceExhausted, refusal.InvitationTooMany)
		assert.Equal(t, madeDay, invitingWait(t, err).Milliseconds())
		assert.Equal(t, before, b.left(ctx, t))
	})

	for name, c := range map[string]struct {
		before func(ctx context.Context, t *testing.T, b *invitingBench) context.Context
		code   connect.Code
		reason refusal.Reason
	}{
		"the company's invitations are held": {
			before: func(ctx context.Context, _ *testing.T, b *invitingBench) context.Context {
				b.refuses["invite alice@acme.example"] = identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationsHeld, "On hold.")
				return ctx
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationsHeld,
		},
		"no mail is sent here": {
			before: func(ctx context.Context, _ *testing.T, b *invitingBench) context.Context {
				b.noMail = true
				return ctx
			},
			code: connect.CodeFailedPrecondition, reason: refusal.MailNotSetUp,
		},
		"the company is suspended": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) context.Context {
				t.Helper()
				b.turns(ctx, t, b.acme.ID, companySuspended)
				return ctx
			},
			code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"an address that is not kept": {
			before: func(ctx context.Context, _ *testing.T, _ *invitingBench) context.Context {
				project := identity.ProjectOf(ctx)
				project.Ways.AddressesKept = workAddressesDigested
				return identity.WithProject(ctx, project)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationAddressUnkept,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newInvitingBench(t)
			alice := b.name(ctx, t, "alice@acme.example")

			err := b.s.Invite(invitingNobody(c.before(ctx, t, b)), b.acme.ID, alice)

			madeRefusedFor(t, err, c.code, c.reason)
			assert.Equal(t, invitingLeft{}, b.left(ctx, t))
		})
	}
}

func TestUninvite(t *testing.T) {
	t.Parallel()

	t.Run("open", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv, other := b.sends(ctx, t, b.to("alice@mail.example")), b.sends(ctx, t, b.to("bela@mail.example"))

		require.NoError(t, b.s.Uninvite(invitingNobody(ctx), b.acme.ID, b.name(ctx, t, "Alice+work@mail.example")))

		assert.Equal(t, identity.InvitationRevoked, b.kept(ctx, t, inv.ID).Status)
		assert.Equal(t, []string{other.ID}, b.openIDs(ctx, t))
		assert.Equal(t, map[string]string{"change": changeRevoked, "role": identity.RoleMember}, b.said(ctx, t, inv.ID)[changeRevoked])
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)

		require.NoError(t, b.s.Uninvite(invitingNobody(ctx), b.acme.ID, b.name(ctx, t, "alice@mail.example")))

		assert.Equal(t, invitingLeft{}, b.left(ctx, t))
	})

	t.Run("another company's stays", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		beta := b.company(ctx, t, "Beta")
		inv := b.sends(ctx, t, b.to("alice@mail.example"))

		require.NoError(t, b.s.Uninvite(invitingNobody(ctx), beta.ID, b.name(ctx, t, "alice@mail.example")))

		assert.Equal(t, []string{inv.ID}, b.openIDs(ctx, t))
	})

	t.Run("accepted stays", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv := b.sends(ctx, t, b.to("alice@mail.example"))
		alice := b.comes(ctx, t, "Alice", "alice@mail.example", inv.ID)

		require.NoError(t, b.s.Uninvite(invitingNobody(ctx), b.acme.ID, b.name(ctx, t, "alice@mail.example")))

		assert.Equal(t, identity.InvitationAccepted, b.kept(ctx, t, inv.ID).Status)
		assert.Equal(t, identity.PlaceActive, b.place(ctx, t, b.acme.ID, alice).Status)
		assert.NotContains(t, b.said(ctx, t, inv.ID), changeRevoked)
	})

	t.Run("a set-up link stays", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		alice, _ := b.madeAlice(ctx, t, b.acme.ID)

		require.NoError(t, b.s.Uninvite(invitingNobody(ctx), b.acme.ID, b.name(ctx, t, "alice@acme.example")))
		require.NoError(t, b.s.Uninvite(invitingNobody(ctx), b.acme.ID, b.name(ctx, t, "alice@mail.example")))

		assert.Len(t, b.openSetups(ctx, t, b.acme.ID, alice), 1)
	})
}

func TestListInvitations(t *testing.T) {
	t.Parallel()

	t.Run("in order, each with what it is", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		beta := b.company(ctx, t, "Beta")
		b.joins(ctx, t, beta.ID, b.olive, identity.RoleOwner)
		theirs := b.to("alice@mail.example")
		theirs.TenantID = beta.ID
		b.sends(ctx, t, theirs)

		ranOut := b.sends(ctx, t, b.to("dana@mail.example"))
		b.passes(madeHour)
		accepted := b.sends(ctx, t, b.to("carla@mail.example"))
		b.comes(ctx, t, "Carla", "carla@mail.example", accepted.ID)
		b.passes(madeHour)
		revoked := b.sends(ctx, t, b.to("bela@mail.example"))
		_, err := b.s.RevokeInvitation(ctx, b.acme.ID, revoked.ID)
		require.NoError(t, err)
		b.passes(madeHour)
		alice, _ := b.madeAlice(ctx, t, b.acme.ID)
		b.clock.Store(madeNow + 7*madeDay) // The very moment the first one ends.

		list, _, err := b.s.ListInvitations(ctx, InvitationsAsked{TenantID: b.acme.ID})

		require.NoError(t, err)
		require.Len(t, list, 4)
		assert.Equal(t, alice, list[0].UserID)
		assert.Equal(t, "alice@acme.example", list[0].Email)
		assert.Equal(t, identity.InvitationPending, list[0].Status)
		for i, want := range []struct{ id, status string }{
			{revoked.ID, identity.InvitationRevoked}, {accepted.ID, identity.InvitationAccepted}, {ranOut.ID, "expired"},
		} {
			assert.Equal(t, want.id, list[i+1].ID)
			assert.Equal(t, want.status, list[i+1].Status)
		}
		for _, inv := range list {
			assert.Empty(t, inv.TokenHash)
		}
		assert.Equal(t, identity.InvitationPending, b.kept(ctx, t, ranOut.ID).Status, "that it ran out is written nowhere")
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)

		list, _, err := b.s.ListInvitations(ctx, InvitationsAsked{TenantID: b.acme.ID})

		require.NoError(t, err)
		assert.Empty(t, list)
	})
}

func TestRevokeInvitation(t *testing.T) {
	t.Parallel()

	t.Run("open, and twice", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv := b.sends(ctx, t, b.to("alice@mail.example"))
		want := inv
		want.Status = identity.InvitationRevoked

		for range 2 {
			got, err := b.s.RevokeInvitation(ctx, b.acme.ID, inv.ID)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		}

		assert.Equal(t, identity.InvitationRevoked, b.kept(ctx, t, inv.ID).Status)
		assert.Equal(t, map[string]string{"change": changeRevoked, "role": identity.RoleMember}, b.said(ctx, t, inv.ID)[changeRevoked],
			"the second time writes no line")
		usable, err := b.s.ByToken(ctx, b.lastLink(t, invitationMail))
		require.NoError(t, err)
		assert.Nil(t, usable)
	})

	t.Run("accepted", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv := b.sends(ctx, t, b.to("alice@mail.example"))
		alice := b.comes(ctx, t, "Alice", "alice@mail.example", inv.ID)

		_, err := b.s.RevokeInvitation(ctx, b.acme.ID, inv.ID)

		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Equal(t, identity.PlaceActive, b.place(ctx, t, b.acme.ID, alice).Status)
	})

	t.Run("run out", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv := b.sends(ctx, t, b.to("alice@mail.example"))
		b.passes(7 * madeDay)
		before := b.left(ctx, t)

		got, err := b.s.RevokeInvitation(ctx, b.acme.ID, inv.ID)

		require.NoError(t, err)
		assert.Equal(t, invitationExpired, got.Status)
		assert.Equal(t, identity.InvitationPending, b.kept(ctx, t, inv.ID).Status)
		assert.Equal(t, before, b.left(ctx, t))
	})

	t.Run("another company's, and one that is unknown", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		beta := b.company(ctx, t, "Beta")
		inv := b.sends(ctx, t, b.to("alice@mail.example"))

		_, theirs := b.s.RevokeInvitation(ctx, beta.ID, inv.ID)
		_, unknown := b.s.RevokeInvitation(ctx, beta.ID, "nowhere")

		madeRefusedFor(t, theirs, connect.CodeNotFound, refusal.InvitationNotFound)
		assert.Equal(t, unknown, theirs, "nobody learns that another company has it")
		assert.Equal(t, []string{inv.ID}, b.openIDs(ctx, t))
	})

	t.Run("a set-up link deletes the account nobody used", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		alice, _ := b.madeAlice(ctx, t, b.acme.ID)
		inv := b.openSetups(ctx, t, b.acme.ID, alice)[0]

		got, err := b.s.RevokeInvitation(ctx, b.acme.ID, inv.ID)

		require.NoError(t, err)
		assert.Equal(t, identity.InvitationRevoked, got.Status)
		gone, err := b.users.Get(ctx, alice)
		require.NoError(t, err)
		assert.Nil(t, gone)
		assert.Empty(t, b.values(ctx, t, alice), "the name can be given again")
		assert.Nil(t, b.place(ctx, t, b.acme.ID, alice))
		assert.Equal(t, map[string]string{
			"change": changeRevoked, "role": identity.RoleMember, "account": alice, "account_deleted": "true",
		}, b.said(ctx, t, inv.ID)[changeRevoked])
	})

	t.Run("after a reset the account stays", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		alice := b.aliceIn(ctx, t, b.acme.ID)
		reset, err := b.s.ResetAccount(ctx, ToReset{TenantID: b.acme.ID, UserID: alice, Delivery: "alice@acme.example"})
		require.NoError(t, err)

		_, err = b.s.RevokeInvitation(ctx, b.acme.ID, reset.Invitation.ID)

		require.NoError(t, err)
		assert.Equal(t, identity.StatusInvited, b.account(ctx, t, alice).Status, "it waits for another link")
		assert.NotNil(t, b.place(ctx, t, b.acme.ID, alice))
		assert.Empty(t, b.openSetups(ctx, t, b.acme.ID, alice))
		assert.Equal(t, "false", b.said(ctx, t, reset.Invitation.ID)[changeRevoked]["account_deleted"])
	})

	t.Run("an owner's set-up by an admin", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		adam := b.admin(ctx, t, "Adam")
		alice := b.aliceIn(ctx, t, b.acme.ID)
		b.write(ctx, t, `UPDATE tenant_memberships SET role = 'owner' WHERE project_id = $1 AND user_id = $2`, alice)
		reset, err := b.s.ResetAccount(ctx, ToReset{TenantID: b.acme.ID, UserID: alice, Delivery: "alice@acme.example"})
		require.NoError(t, err)

		_, err = b.s.RevokeInvitation(madeAs(ctx, adam), b.acme.ID, reset.Invitation.ID)
		madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.NamedAboveCaller)
		assert.Len(t, b.openSetups(ctx, t, b.acme.ID, alice), 1)

		_, err = b.s.RevokeInvitation(ctx, b.acme.ID, reset.Invitation.ID)
		require.NoError(t, err, "another owner may")
		assert.Empty(t, b.openSetups(ctx, t, b.acme.ID, alice))
	})

	t.Run("revoked and accepted at once, revoked first", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t, invitingConns)
		inv, alice := b.sends(ctx, t, b.to("alice@mail.example")), b.person(ctx, t, "Alice", "alice@mail.example")

		err := invitingInOrder(ctx, t, b.db, func(ctx context.Context) error {
			_, err := b.s.RevokeInvitation(ctx, b.acme.ID, inv.ID)
			return err
		}, func(ctx context.Context) error { return b.accepts(ctx, alice, inv.ID) })

		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Nil(t, b.place(ctx, t, b.acme.ID, alice))
		assert.Equal(t, identity.InvitationRevoked, b.kept(ctx, t, inv.ID).Status)
	})

	t.Run("revoked and accepted at once, accepted first", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t, invitingConns)
		inv, alice := b.sends(ctx, t, b.to("alice@mail.example")), b.person(ctx, t, "Alice", "alice@mail.example")

		err := invitingInOrder(ctx, t, b.db, func(ctx context.Context) error {
			return b.accepts(ctx, alice, inv.ID)
		}, func(ctx context.Context) error {
			_, err := b.s.RevokeInvitation(ctx, b.acme.ID, inv.ID)
			return err
		})

		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Equal(t, identity.PlaceActive, b.place(ctx, t, b.acme.ID, alice).Status)
		assert.Equal(t, identity.InvitationAccepted, b.kept(ctx, t, inv.ID).Status)
	})
}

// shows is what the page of a link says to somebody who is not signed in.
func (b *invitingBench) shows(ctx context.Context, t *testing.T, token string) Shown {
	t.Helper()
	shown, err := b.s.ShowInvitation(invitingNobody(ctx), token)
	require.NoError(t, err)
	return shown
}

func TestShowInvitation(t *testing.T) {
	t.Parallel()

	t.Run("open", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		p := b.to("alice@mail.example")
		p.Note = "See you on Monday."
		b.sends(ctx, t, p)
		before := b.left(ctx, t)

		shown := b.shows(ctx, t, " "+b.lastLink(t, invitationMail)+"\n")

		assert.Equal(t, Shown{
			TenantID: b.acme.ID, TenantName: "Acme", InviterName: "Olive", InviterAddress: "olive@acme.example",
			Address: "alice@mail.example", Role: identity.RoleMember, Status: identity.InvitationPending,
			ExpiresAtMs: madeNow + 7*madeDay, Note: "See you on Monday.",
		}, shown)
		assert.Equal(t, before, b.left(ctx, t))
	})

	t.Run("accepted, revoked and run out", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		tokens := map[string]string{}
		for status, address := range map[string]string{
			identity.InvitationAccepted: "alice@mail.example", identity.InvitationRevoked: "bela@mail.example", invitationExpired: "carla@mail.example",
		} {
			inv := b.sends(ctx, t, b.to(address))
			tokens[status] = b.lastLink(t, invitationMail)
			switch status {
			case identity.InvitationAccepted:
				b.comes(ctx, t, "Alice", address, inv.ID)
			case identity.InvitationRevoked:
				_, err := b.s.RevokeInvitation(ctx, b.acme.ID, inv.ID)
				require.NoError(t, err)
			}
		}
		b.passes(7 * madeDay)

		for status, token := range tokens {
			assert.Equal(t, status, b.shows(ctx, t, token).Status)
		}
	})

	t.Run("an account exists and does not", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.person(ctx, t, "Alice", "alice@mail.example")
		b.sends(ctx, t, b.to("alice@mail.example"))
		assert.True(t, b.shows(ctx, t, b.lastLink(t, invitationMail)).AccountExists)
		b.sends(ctx, t, b.to("bela@mail.example"))
		assert.False(t, b.shows(ctx, t, b.lastLink(t, invitationMail)).AccountExists)
	})

	t.Run("whether an account exists is not said where the token was answered to the inviter", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.noMail = true
		b.person(ctx, t, "Alice", "alice@mail.example")
		sent, err := b.s.SendInvitation(ctx, b.to("alice@mail.example"))
		require.NoError(t, err)

		shown := b.shows(ctx, t, sent.Token)

		assert.False(t, shown.AccountExists)
		assert.Equal(t, identity.InvitationPending, shown.Status)
	})

	t.Run("a set-up link", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		alice, token := b.madeAlice(ctx, t, b.acme.ID)
		want := Shown{
			TenantID: b.acme.ID, TenantName: "Acme", InviterName: "Olive", InviterAddress: "olive@acme.example",
			Role: identity.RoleMember, Status: identity.InvitationPending, ExpiresAtMs: madeNow + 7*madeDay,
			IsSetUp: true, AccountAddress: "alice@acme.example", DisplayName: "Alice Ames",
		}
		assert.Equal(t, want, b.shows(ctx, t, token), "where the link was sent is not said")

		b.write(ctx, t, `UPDATE tenants SET created_by = 'somebody' WHERE project_id = $1 AND id = $2`, b.acme.ID)
		want.DisplayName = ""
		assert.Equal(t, want, b.shows(ctx, t, token), "anybody can make such a company and type a name")

		b.write(ctx, t, `UPDATE users SET setup_epoch = setup_epoch + 1 WHERE project_id = $1 AND id = $2`, alice)
		assert.Empty(t, b.shows(ctx, t, token).AccountAddress, "another link has taken its place")
	})

	t.Run("an old set-up link after a reset", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		alice := b.aliceIn(ctx, t, b.acme.ID)
		tokens := []string{b.lastLink(t, setUpMail)}
		for range 2 {
			_, err := b.s.ResetAccount(ctx, ToReset{TenantID: b.acme.ID, UserID: alice, Delivery: "alice@acme.example"})
			require.NoError(t, err)
			tokens = append(tokens, b.lastLink(t, setUpMail))
		}

		for i, status := range []string{identity.InvitationAccepted, identity.InvitationRevoked} {
			shown := b.shows(ctx, t, tokens[i])
			assert.Equal(t, status, shown.Status)
			assert.True(t, shown.IsSetUp)
			assert.Empty(t, shown.AccountAddress)
			assert.Empty(t, shown.DisplayName)
		}
		assert.Equal(t, "alice@acme.example", b.shows(ctx, t, tokens[2]).AccountAddress)
	})

	t.Run("the inviter gone", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		b.sends(ctx, t, b.to("alice@mail.example"))
		require.NoError(t, b.goes(ctx, b.olive))

		shown := b.shows(ctx, t, b.lastLink(t, invitationMail))

		assert.Equal(t, identity.InvitationRevoked, shown.Status)
		assert.Empty(t, shown.InviterName)
		assert.Empty(t, shown.InviterAddress)
		assert.Equal(t, "Acme", shown.TenantName)
	})

	t.Run("unknown and empty tokens", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv := b.sends(ctx, t, b.to("alice@mail.example"))
		token := b.lastLink(t, invitationMail)
		for _, c := range []struct {
			ctx   context.Context
			token string
			code  connect.Code
		}{
			{ctx, "", connect.CodeInvalidArgument},
			{ctx, " \n", connect.CodeInvalidArgument},
			{ctx, "nothing", connect.CodeNotFound},
			{ctx, inv.ID, connect.CodeNotFound},
			{ctx, tokenHash(token), connect.CodeNotFound},
			{storetest.Project(t, b.db), token, connect.CodeNotFound},
		} {
			shown, err := b.s.ShowInvitation(c.ctx, c.token)
			madeRefusedFor(t, err, c.code, refusal.InvitationNotFound)
			assert.Equal(t, Shown{}, shown)
		}
	})
}

func TestInvitationWaits(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		// before returns the name that is asked about, once what is asked about it is there.
		before func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name
		want   bool
	}{
		"open": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.sends(ctx, t, b.to("alice@mail.example"))
				return b.name(ctx, t, "Alice+work@mail.example")
			},
			want: true,
		},
		"open, from the directory": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				alice := b.name(ctx, t, "alice@mail.example")
				require.NoError(t, b.s.Invite(invitingNobody(ctx), b.acme.ID, alice))
				return alice
			},
			want: true,
		},
		"none": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.sends(ctx, t, b.to("bela@mail.example"))
				return b.name(ctx, t, "alice@mail.example")
			},
		},
		"revoked": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				_, err := b.s.RevokeInvitation(ctx, b.acme.ID, b.sends(ctx, t, b.to("alice@mail.example")).ID)
				require.NoError(t, err)
				return b.name(ctx, t, "alice@mail.example")
			},
		},
		"run out": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.sends(ctx, t, b.to("alice@mail.example"))
				b.passes(7 * madeDay)
				return b.name(ctx, t, "alice@mail.example")
			},
		},
		"the inviter gone": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.sends(ctx, t, b.to("alice@mail.example"))
				require.NoError(t, b.goes(ctx, b.olive))
				return b.name(ctx, t, "alice@mail.example")
			},
		},
		"from a company somebody made by themselves": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.sends(ctx, t, b.to("alice@mail.example"))
				b.write(ctx, t, `UPDATE tenants SET created_by = 'somebody' WHERE project_id = $1 AND id = $2`, b.acme.ID)
				return b.name(ctx, t, "alice@mail.example")
			},
		},
		"a set-up link": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.madeAlice(ctx, t, b.acme.ID)
				return b.name(ctx, t, "alice@acme.example")
			},
		},
		"an address on another name of the company's domain": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.aliases["acme.test"] = "acme.example"
				b.sends(ctx, t, b.to("alice@acme.example"))
				return b.name(ctx, t, "alice@acme.test")
			},
			want: true,
		},
		"invited on another name of the company's domain": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.aliases["acme.test"] = "acme.example"
				b.sends(ctx, t, b.to("alice@acme.test"))
				return b.name(ctx, t, "alice@acme.test")
			},
			want: true,
		},
		"a provider's account with the address": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.sends(ctx, t, b.to("alice@mail.example"))
				return identity.Name{Kind: identity.KindProvider, Value: "subject-1", Address: "alice@mail.example", Domain: "mail.example"}
			},
			want: true,
		},
		"a provider's account that only looks like an address": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.sends(ctx, t, b.to("alice@mail.example"))
				return identity.Name{Kind: identity.KindProvider, Value: "alice@mail.example"}
			},
		},
		"a name that is no address": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.sends(ctx, t, b.to("alice@mail.example"))
				return identity.Name{Kind: identity.KindUsername, Value: "alice"}
			},
		},
		"a username that looks like an address": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.sends(ctx, t, b.to("alice@mail.example"))
				return identity.Name{Kind: identity.KindUsername, Value: "alice@mail.example", Address: "alice@mail.example", Domain: "mail.example"}
			},
		},
		"no name at all": {
			before: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Name {
				t.Helper()
				b.sends(ctx, t, b.to("alice@mail.example"))
				return identity.Name{}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newInvitingBench(t)
			who := c.before(ctx, t, b)

			waits, err := b.s.Waits(invitingNobody(ctx), who)

			require.NoError(t, err)
			assert.Equal(t, c.want, waits)
		})
	}
}

// invitingFates sends one invitation of each fate from Acme, and returns the token and the id of each by what it is
// now. One of them has run out, so a week has passed.
func (b *invitingBench) invitingFates(ctx context.Context, t *testing.T) map[string]struct{ token, id string } {
	t.Helper()
	fates := map[string]struct{ token, id string }{}
	sends := func(address string) (token, id string) {
		inv := b.sends(ctx, t, b.to(address))
		return b.lastLink(t, invitationMail), inv.ID
	}
	token, id := sends("alice@mail.example")
	b.comes(ctx, t, "Alice", "alice@mail.example", id)
	fates[identity.InvitationAccepted] = struct{ token, id string }{token, id}
	token, id = sends("bela@mail.example")
	_, err := b.s.RevokeInvitation(ctx, b.acme.ID, id)
	require.NoError(t, err)
	fates[identity.InvitationRevoked] = struct{ token, id string }{token, id}
	token, id = sends("carla@mail.example")
	fates[invitationExpired] = struct{ token, id string }{token, id}
	b.passes(7 * madeDay)
	token, id = sends("dana@mail.example")
	fates[identity.InvitationPending] = struct{ token, id string }{token, id}
	return fates
}

func TestInvitationByToken(t *testing.T) {
	t.Parallel()

	t.Run("open; accepted, revoked and run out are none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)

		for status, fate := range b.invitingFates(ctx, t) {
			inv, err := b.s.ByToken(ctx, fate.token)
			require.NoError(t, err)
			if status != identity.InvitationPending {
				assert.Nil(t, inv, status)
				continue
			}
			if assert.NotNil(t, inv) {
				assert.Equal(t, fate.id, inv.ID)
			}
		}
	})

	t.Run("a set-up link", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		_, token := b.madeAlice(ctx, t, b.acme.ID)

		inv, err := b.s.ByToken(ctx, token)

		require.NoError(t, err)
		assert.Nil(t, inv)
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		for _, token := range []string{"", " ", "nothing"} {
			inv, err := b.s.ByToken(ctx, token)
			require.NoError(t, err)
			assert.Nil(t, inv)
		}
	})
}

func TestNamed(t *testing.T) {
	t.Parallel()

	t.Run("each status", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)

		for status, fate := range b.invitingFates(ctx, t) {
			inv, err := b.s.Named(ctx, " "+fate.token+" ")
			require.NoError(t, err)
			if assert.NotNil(t, inv, status) {
				assert.Equal(t, fate.id, inv.ID)
				assert.Equal(t, status, statusAt(*inv, b.now()))
			}
		}
	})

	t.Run("empty, unknown, and another project's", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv := b.sends(ctx, t, b.to("alice@mail.example"))
		token := b.lastLink(t, invitationMail)
		for _, c := range []struct {
			ctx   context.Context
			token string
		}{
			{ctx, ""}, {ctx, "\t"}, {ctx, "nothing"}, {ctx, inv.ID}, {ctx, strings.ToUpper(token)}, {storetest.Project(t, b.db), token},
		} {
			named, err := b.s.Named(c.ctx, c.token)
			require.NoError(t, err)
			assert.Nil(t, named)
		}
	})

	t.Run("a set-up link", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		alice, token := b.madeAlice(ctx, t, b.acme.ID)

		named, err := b.s.Named(ctx, token)

		require.NoError(t, err)
		require.NotNil(t, named)
		assert.Equal(t, alice, named.UserID)
	})

	t.Run("a code that was handed over", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		alice, code := b.handedCode(ctx, t, b.acme.ID)
		require.Len(t, b.openSetups(ctx, t, b.acme.ID, alice), 1)

		named, err := b.s.Named(ctx, code)

		require.NoError(t, err)
		assert.Nil(t, named)
	})
}

func TestWithdraw(t *testing.T) {
	t.Parallel()

	t.Run("open, and twice", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv, other := b.sends(ctx, t, b.to("alice@mail.example")), b.sends(ctx, t, b.to("bela@mail.example"))

		require.NoError(t, b.s.Withdraw(invitingNobody(ctx), inv.ID, "reported"))
		require.NoError(t, b.s.Withdraw(invitingNobody(ctx), inv.ID, "reported again"))

		assert.Equal(t, identity.InvitationRevoked, b.kept(ctx, t, inv.ID).Status)
		assert.Equal(t, []string{other.ID}, b.openIDs(ctx, t))
		assert.Equal(t, map[string]string{"change": changeRevoked, "role": identity.RoleMember, "why": "reported"},
			b.said(ctx, t, inv.ID)[changeRevoked])
	})

	t.Run("accepted a moment before stays accepted", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t, invitingConns)
		inv, alice := b.sends(ctx, t, b.to("alice@mail.example")), b.person(ctx, t, "Alice", "alice@mail.example")

		require.NoError(t, invitingInOrder(ctx, t, b.db, func(ctx context.Context) error {
			return b.accepts(ctx, alice, inv.ID)
		}, func(ctx context.Context) error {
			return b.s.Withdraw(invitingNobody(ctx), inv.ID, "reported")
		}))

		assert.Equal(t, identity.InvitationAccepted, b.kept(ctx, t, inv.ID).Status)
		assert.Equal(t, identity.PlaceActive, b.place(ctx, t, b.acme.ID, alice).Status)
		assert.NotContains(t, b.said(ctx, t, inv.ID), changeRevoked)
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t)
		inv := b.sends(ctx, t, b.to("alice@mail.example"))

		require.NoError(t, b.s.Withdraw(ctx, "nowhere", "reported"))
		require.NoError(t, b.s.Withdraw(storetest.Project(t, b.db), inv.ID, "reported"), "another project's is none")

		assert.Equal(t, []string{inv.ID}, b.openIDs(ctx, t))
	})
}

func TestStatusAt(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, status string
		expiresAtMs  int64
		want         string
	}{
		{name: "pending", status: identity.InvitationPending, expiresAtMs: madeNow + 1, want: identity.InvitationPending},
		{name: "at that very millisecond", status: identity.InvitationPending, expiresAtMs: madeNow, want: invitationExpired},
		{name: "past", status: identity.InvitationPending, expiresAtMs: madeNow - madeDay, want: invitationExpired},
		{name: "revoked and past", status: identity.InvitationRevoked, expiresAtMs: madeNow - 1, want: identity.InvitationRevoked},
		{name: "accepted and past", status: identity.InvitationAccepted, expiresAtMs: madeNow - 1, want: identity.InvitationAccepted},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, statusAt(identity.TenantInvitation{Status: c.status, ExpiresAtMs: c.expiresAtMs}, madeNow))
		})
	}
}
