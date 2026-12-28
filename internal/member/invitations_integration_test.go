package member

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// holding returns the tables that have one of these texts anywhere in a row, whatever its case, as it is or in hex.
func (b *invitingBench) holding(ctx context.Context, t *testing.T, texts ...string) []string {
	t.Helper()
	rows, err := b.db.Query(ctx, `
		SELECT table_name::text FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'
		ORDER BY table_name`)
	require.NoError(t, err)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)

	forms := make([]string, 0, 2*len(texts))
	for _, text := range texts {
		forms = append(forms, strings.ToLower(text), hex.EncodeToString([]byte(text)))
	}
	var holding []string
	for _, table := range tables {
		var holds bool
		err := b.db.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM `+pgx.Identifier{table}.Sanitize()+` AS whole_row, unnest($1::text[]) AS forms(one_form)
				WHERE strpos(lower(whole_row::text), forms.one_form) > 0)`, forms).Scan(&holds)
		require.NoError(t, err, table)
		if holds {
			holding = append(holding, table)
		}
	}
	return holding
}

func TestAnInvitationFromMadeToGone(t *testing.T) {
	t.Parallel()
	const alice, note = "alice@mail.example", "See you on Monday."
	b, ctx := newInvitingBench(t)

	var (
		answers strings.Builder // everything the admin and whoever holds a link were answered
		tokens  []string        // of each mail, in the order they were sent
	)
	sends := func(requestID string) identity.TenantInvitation {
		p := b.to(alice)
		p.Note = note
		sent, err := b.s.SendInvitation(ctx, invitingOnce(requestID, p))
		require.NoError(t, err)
		require.Equal(t, MailSent, sent.Mail)
		fmt.Fprintf(&answers, "%+v\n", sent)
		tokens = append(tokens, b.lastLink(t, invitationMail))
		return sent.Invitation
	}
	lists := func() []identity.TenantInvitation {
		list, _, err := b.s.ListInvitations(ctx, InvitationsAsked{TenantID: b.acme.ID})
		require.NoError(t, err)
		fmt.Fprintf(&answers, "%+v\n", list)
		return list
	}
	says := func(token string) string {
		shown := b.shows(ctx, t, token)
		fmt.Fprintf(&answers, "%+v\n", shown)
		return shown.Status
	}
	invited := map[string]string{"change": changeInvited, "role": identity.RoleMember}
	withdrawn := map[string]string{"change": changeRevoked, "role": identity.RoleMember}

	// Made and mailed.
	first := sends("request-1")
	mail := b.mails(invitationMail)[0]
	assert.Equal(t, alice, mail.about.Typed)
	assert.Equal(t, note, mail.about.Fields["note"])
	row := b.kept(ctx, t, first.ID)
	assert.Equal(t, identity.InvitationPending, row.Status)
	assert.Equal(t, tokenHash(tokens[0]), row.TokenHash)
	assert.Equal(t, map[string]map[string]string{changeInvited: invited}, b.said(ctx, t, first.ID))
	assert.Equal(t, identity.InvitationPending, says(tokens[0]))

	// Listed.
	assert.Equal(t, []identity.TenantInvitation{first}, lists())

	// Made again: the first link is dead.
	b.passes(madeHour)
	second := sends("request-2")
	assert.NotEqual(t, tokens[0], tokens[1])
	assert.Equal(t, []string{second.ID}, b.openIDs(ctx, t))
	assert.Equal(t, identity.InvitationRevoked, b.kept(ctx, t, first.ID).Status)
	assert.Equal(t, map[string]map[string]string{changeInvited: invited}, b.said(ctx, t, second.ID))
	assert.Equal(t, identity.InvitationRevoked, says(tokens[0]))
	assert.Equal(t, identity.InvitationPending, says(tokens[1]))
	dead, err := b.s.ByToken(ctx, tokens[0])
	require.NoError(t, err)
	assert.Nil(t, dead)

	// Withdrawn.
	revoked, err := b.s.RevokeInvitation(ctx, b.acme.ID, second.ID)
	require.NoError(t, err)
	fmt.Fprintf(&answers, "%+v\n", revoked)
	assert.Equal(t, identity.InvitationRevoked, revoked.Status)
	assert.Empty(t, b.openIDs(ctx, t))
	assert.Equal(t, map[string]map[string]string{changeInvited: invited, changeRevoked: withdrawn}, b.said(ctx, t, second.ID))
	assert.Equal(t, identity.InvitationRevoked, says(tokens[1]))
	for _, inv := range lists() {
		assert.Equal(t, identity.InvitationRevoked, inv.Status)
	}

	// The directory's invitation and an admin's to one address: one row is open.
	b.passes(madeHour)
	directory := b.name(ctx, t, "Alice+work@mail.example")
	require.NoError(t, b.s.Invite(invitingNobody(ctx), b.acme.ID, directory))
	tokens = append(tokens, b.lastLink(t, invitationMail))
	joiner := b.openIDs(ctx, t)
	require.Len(t, joiner, 1)
	assert.Equal(t, map[string]map[string]string{changeInvited: invited}, b.said(ctx, t, joiner[0]))
	assert.Equal(t, identity.InvitationPending, says(tokens[2]))
	b.passes(madeHour)
	third := sends("request-3")
	assert.Equal(t, []string{third.ID}, b.openIDs(ctx, t))
	assert.Equal(t, identity.InvitationRevoked, says(tokens[2]))
	require.NoError(t, b.s.Invite(invitingNobody(ctx), b.acme.ID, directory))
	assert.Equal(t, []string{third.ID}, b.openIDs(ctx, t), "the admin's stays open, and the directory sends no other")
	assert.Len(t, b.mails(invitationMail), len(tokens))

	// Reported by its reader: it ended, and the next one is refused.
	reported, err := b.s.Named(ctx, tokens[3])
	require.NoError(t, err)
	require.NotNil(t, reported)
	require.NoError(t, b.s.Withdraw(invitingNobody(ctx), reported.ID, "reported"))
	b.refuses["invite "+alice] = identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationUnwanted, "Not wanted.")
	assert.Empty(t, b.openIDs(ctx, t))
	assert.Equal(t, map[string]string{"change": changeRevoked, "role": identity.RoleMember, "why": "reported"},
		b.said(ctx, t, third.ID)[changeRevoked])
	assert.Equal(t, identity.InvitationRevoked, says(tokens[3]))
	before := b.left(ctx, t)
	_, err = b.s.SendInvitation(ctx, invitingOnce("request-4", b.to(alice)))
	madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationUnwanted)
	err = b.s.Invite(invitingNobody(ctx), b.acme.ID, b.name(ctx, t, alice))
	madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationUnwanted)
	assert.Equal(t, before, b.left(ctx, t))

	// The token of a mail is nowhere but in the mail.
	digests := make([]string, len(tokens))
	for i, token := range tokens {
		digests[i] = tokenHash(token)
		for _, secret := range []string{token, digests[i]} {
			assert.NotContains(t, answers.String(), secret)
			assert.NotContains(t, b.logged(), secret)
		}
	}
	assert.Empty(t, b.holding(ctx, t, tokens...))
	assert.Equal(t, []string{"tenant_invitations"}, b.holding(ctx, t, digests...), "what is in a row is found")
}

func TestTheLimitsAreExactUnderRaces(t *testing.T) {
	t.Parallel()
	const alice = "alice@mail.example"

	for name, c := range map[string]struct {
		limit func(l *Limits)
		calls int
		// asks returns who makes the i-th call, and the call. Adam is an admin of Acme, and Olive owns Acme and Beta.
		asks   func(b *invitingBench, adam, beta string, i int) (by string, p ToInvite)
		sent   int
		reason refusal.Reason
		wait   int64
	}{
		"twenty of one company": {
			limit: func(l *Limits) { l.PerTenant = 10 },
			calls: 20,
			asks: func(b *invitingBench, adam, _ string, i int) (string, ToInvite) {
				return []string{b.olive, adam}[i%2], b.to(fmt.Sprintf("person%d@mail.example", i))
			},
			sent: 10, reason: refusal.InvitationTooMany, wait: madeDay,
		},
		"one inviter in two companies": {
			limit: func(l *Limits) { l.PerInviter = 10 },
			calls: 20,
			asks: func(b *invitingBench, _, beta string, i int) (string, ToInvite) {
				p := b.to(fmt.Sprintf("person%d@mail.example", i))
				p.TenantID = []string{b.acme.ID, beta}[i%2]
				return b.olive, p
			},
			sent: 10, reason: refusal.InvitationTooMany, wait: madeDay,
		},
		"one mailbox written three ways, by two companies": {
			limit: func(l *Limits) { l.PerRecipient = 3 },
			calls: 12,
			asks: func(b *invitingBench, adam, beta string, i int) (string, ToInvite) {
				p := b.to([]string{alice, "Alice@Mail.example", "alice+work@mail.example"}[i%3])
				if i%2 == 0 {
					return adam, p
				}
				p.TenantID = beta
				return b.olive, p
			},
			sent: 3, reason: refusal.InvitationTooMany, wait: madeDay,
		},
		"one address with a while to wait": {
			limit: func(l *Limits) { l.AgainMs = madeHour },
			calls: 10,
			asks: func(b *invitingBench, adam, _ string, i int) (string, ToInvite) {
				return []string{b.olive, adam}[i%2], b.to(alice)
			},
			sent: 1, reason: refusal.InvitationTooSoon, wait: madeHour,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newInvitingBench(t, invitingConns)
			c.limit(&b.limits)
			adam, beta := b.admin(ctx, t, "Adam"), b.company(ctx, t, "Beta").ID
			b.joins(ctx, t, beta, b.olive, identity.RoleOwner)

			sent := make([]Invited, c.calls)
			errs := madeAtOnce(c.calls, func(i int) error {
				by, p := c.asks(b, adam, beta, i)
				var err error
				sent[i], err = b.s.SendInvitation(madeAs(ctx, by), p)
				return err
			})

			went := 0
			for i, err := range errs {
				if err == nil {
					went++
					assert.Equal(t, MailSent, sent[i].Mail)
					continue
				}
				madeRefusedFor(t, err, connect.CodeResourceExhausted, c.reason)
				assert.Equal(t, time.Duration(c.wait)*time.Millisecond, invitingWait(t, err))
			}
			assert.Equal(t, c.sent, went)
			assert.Equal(t, invitingLeft{rows: c.sent, lines: c.sent, mails: c.sent}, b.left(ctx, t))
			var twice int
			require.NoError(t, b.db.QueryRow(ctx, `SELECT count(*) FROM (
				SELECT 1 FROM tenant_invitations WHERE project_id = $1 AND status = 'pending'
				GROUP BY tenant_id, email HAVING count(*) > 1) AS twice`, identity.ProjectOf(ctx).ID).Scan(&twice))
			assert.Zero(t, twice, "a company has one open invitation to an address")
		})
	}

	t.Run("one request ten times", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInvitingBench(t, invitingConns)
		p := invitingOnce("request-1", b.to(alice))

		sent := make([]Invited, 10)
		errs := madeAtOnce(len(sent), func(i int) error {
			var err error
			sent[i], err = b.s.SendInvitation(ctx, p)
			return err
		})

		mailed := 0
		for i, err := range errs {
			require.NoError(t, err)
			assert.Equal(t, sent[0].Invitation, sent[i].Invitation)
			assert.Empty(t, sent[i].Token)
			if sent[i].Mail == MailSent {
				mailed++
			} else {
				assert.Empty(t, sent[i].Mail, "a repeat sends no mail, and says so")
			}
		}
		assert.Equal(t, 1, mailed)
		assert.Equal(t, invitingLeft{rows: 1, lines: 1, mails: 1}, b.left(ctx, t))
	})
}

// invitingNo is what an offer is refused with.
type invitingNo struct {
	code   connect.Code
	reason refusal.Reason
}

func TestWhatAnInviterMayOffer(t *testing.T) {
	t.Parallel()
	var (
		nobodyOffers = invitingNo{connect.CodeInvalidArgument, refusal.InvitationRoleInvalid}
		aboveDuties  = invitingNo{connect.CodePermissionDenied, refusal.InvitationRoleInvalid}
		noProgram    = invitingNo{connect.CodePermissionDenied, refusal.NonHumanGrant}
		mayNot       = invitingNo{connect.CodePermissionDenied, refusal.InvitationInviterGone}
	)

	for name, c := range map[string]struct {
		// comes adds the inviter, and returns them as the call says who makes it.
		comes   func(ctx context.Context, t *testing.T, b *invitingBench) identity.Caller
		refused map[string]invitingNo // by the role that is offered
	}{
		"an owner": {
			comes: func(_ context.Context, _ *testing.T, b *invitingBench) identity.Caller {
				return identity.Caller{UserID: b.olive, Claims: identity.Claims{TenantRole: identity.RoleOwner}}
			},
			refused: map[string]invitingNo{identity.RoleOwner: nobodyOffers},
		},
		"an admin": {
			comes: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Caller {
				t.Helper()
				return identity.Caller{UserID: b.admin(ctx, t, "Adam"), Claims: identity.Claims{TenantRole: identity.RoleAdmin}}
			},
			refused: map[string]invitingNo{identity.RoleOwner: nobodyOffers},
		},
		"an admin with the duty people": {
			comes: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Caller {
				t.Helper()
				return identity.Caller{UserID: b.admin(ctx, t, "Adam", identity.DutyPeople), Claims: identity.Claims{
					TenantRole: identity.RoleAdmin, TenantDuties: []string{identity.DutyPeople},
				}}
			},
			refused: map[string]invitingNo{identity.RoleOwner: nobodyOffers, identity.RoleAdmin: aboveDuties},
		},
		"an admin with the duty people, whose token does not say so yet": {
			comes: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Caller {
				t.Helper()
				return identity.Caller{
					UserID: b.admin(ctx, t, "Adam", identity.DutyPeople), Claims: identity.Claims{TenantRole: identity.RoleAdmin},
				}
			},
			refused: map[string]invitingNo{identity.RoleOwner: nobodyOffers, identity.RoleAdmin: mayNot},
		},
		"an admin without the duty people": {
			comes: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Caller {
				t.Helper()
				return identity.Caller{UserID: b.admin(ctx, t, "Adam", identity.DutyDomains), Claims: identity.Claims{
					TenantRole: identity.RoleAdmin, TenantDuties: []string{identity.DutyDomains},
				}}
			},
			refused: map[string]invitingNo{
				identity.RoleOwner: nobodyOffers, identity.RoleAdmin: aboveDuties, identity.RoleMember: mayNot, identity.RoleGuest: mayNot,
			},
		},
		"a non-human identity that is an admin": {
			comes: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Caller {
				t.Helper()
				id := identity.ProjectOf(ctx).ID + "-importer"
				require.NoError(t, b.users.Insert(ctx, identity.User{
					ID: id, Name: "Importer", Role: "member", Kind: identity.UserKindNonHuman, OwnerUserID: b.olive, Status: identity.StatusActive,
					CreatedAt: time.UnixMilli(madeNow - madeDay), UpdatedAt: time.UnixMilli(madeNow - madeDay),
				}))
				b.joins(ctx, t, b.acme.ID, id, identity.RoleAdmin)
				return identity.Caller{UserID: id, Claims: identity.Claims{Kind: identity.ClaimNonHuman, TenantRole: identity.RoleAdmin}}
			},
			refused: map[string]invitingNo{identity.RoleOwner: nobodyOffers, identity.RoleAdmin: noProgram},
		},
		"a member": {
			comes: func(ctx context.Context, t *testing.T, b *invitingBench) identity.Caller {
				t.Helper()
				id := b.person(ctx, t, "Mona", "mona@acme.example")
				b.joins(ctx, t, b.acme.ID, id, identity.RoleMember)
				return identity.Caller{UserID: id, Claims: identity.Claims{TenantRole: identity.RoleMember}}
			},
			refused: map[string]invitingNo{
				identity.RoleOwner: nobodyOffers, identity.RoleAdmin: mayNot, identity.RoleMember: mayNot, identity.RoleGuest: mayNot,
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newInvitingBench(t)
			caller := c.comes(ctx, t, b)
			caller.Procedure, caller.ProjectID = "/identity.v1.TenantService/Call", identity.ProjectOf(ctx).ID
			ctx = identity.WithCaller(ctx, caller)

			var want invitingLeft
			for _, role := range []string{identity.RoleGuest, identity.RoleMember, identity.RoleAdmin, identity.RoleOwner} {
				p := b.to(role + "@mail.example")
				p.Role = role
				sent, err := b.s.SendInvitation(ctx, p)
				if no, refused := c.refused[role]; refused {
					madeRefusedFor(t, err, no.code, no.reason)
				} else if assert.NoError(t, err, role) {
					row := b.kept(ctx, t, sent.Invitation.ID)
					assert.Equal(t, role, row.Role)
					assert.Equal(t, caller.UserID, row.InvitedBy)
					want.rows, want.lines, want.mails = want.rows+1, want.lines+1, want.mails+1
				}
				assert.Equal(t, want, b.left(ctx, t), role)
			}
		})
	}

	for name, change := range map[string]func(ctx context.Context, b *invitingBench, adam string) error{
		"removed": func(ctx context.Context, b *invitingBench, adam string) error { return b.goes(ctx, adam) },
		"made a member": func(ctx context.Context, b *invitingBench, adam string) error {
			_, err := b.db.Exec(ctx, `UPDATE tenant_memberships SET role = 'member', duties = '{}' WHERE project_id = $1 AND user_id = $2`,
				identity.ProjectOf(ctx).ID, adam)
			return err
		},
		"given other duties": func(ctx context.Context, b *invitingBench, adam string) error {
			_, err := b.db.Exec(ctx, `UPDATE tenant_memberships SET duties = '{domains}' WHERE project_id = $1 AND user_id = $2`,
				identity.ProjectOf(ctx).ID, adam)
			return err
		},
		"switched off": func(ctx context.Context, b *invitingBench, adam string) error {
			_, err := b.db.Exec(ctx, `UPDATE users SET status = $2 WHERE project_id = $1 AND id = $3`,
				identity.ProjectOf(ctx).ID, identity.StatusDeactivated, adam)
			return err
		},
	} {
		t.Run("an inviter who is "+name+" between the gate and the lock offers nothing", func(t *testing.T) {
			t.Parallel()
			b, ctx := newInvitingBench(t, invitingConns)
			adam := b.admin(ctx, t, "Adam", identity.DutyPeople)

			err := invitingInOrder(ctx, t, b.db, func(ctx context.Context) error {
				if _, err := b.companies.Lock(ctx, b.acme.ID); err != nil {
					return err
				}
				return change(ctx, b, adam)
			}, func(ctx context.Context) error {
				_, err := b.s.SendInvitation(madeAs(ctx, adam), b.to("alice@mail.example"))
				return err
			})

			madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.InvitationInviterGone)
			assert.Equal(t, invitingLeft{}, b.left(ctx, t))
		})
	}
}
