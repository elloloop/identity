package member

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// acceptingNew is what Dana, who has no account, types on the page of an invitation.
func acceptingNew(token string) ToSignUp {
	return ToSignUp{Token: token, Name: "Dana", Password: madeSecret}
}

// acceptingBeta is a company that Alice made by herself, and owns.
func acceptingBeta(b *acceptingBench) string {
	b.t.Helper()
	beta := identity.Tenant{
		ID: b.id("beta"), ProjectID: b.project, Name: "beta", Status: "claimed", CreatedBy: b.alice, CreatedAtMs: placesNow, UpdatedAtMs: placesNow,
	}
	require.NoError(b.t, b.tenants.Add(b.ctx, beta))
	b.place(beta.ID, b.alice, identity.RoleOwner)
	return beta.ID
}

// accounts returns how many accounts the project has.
func (b *acceptingBench) accounts() int {
	b.t.Helper()
	var n int
	require.NoError(b.t, b.db.QueryRow(b.ctx, `SELECT count(*) FROM users WHERE project_id = $1`, b.project).Scan(&n))
	return n
}

// nobody is the context of a call that comes with no session.
func (b *acceptingBench) nobody() context.Context {
	return identity.WithCaller(b.ctx, identity.Caller{ProjectID: b.project})
}

func TestSignUp(t *testing.T) {
	t.Parallel()

	t.Run("by an invitation", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		_, token := b.invite(b.acme, "dana@example.com", b.alice, identity.RoleGuest)
		in, err := b.s.SignUp(b.nobody(), acceptingNew(token))
		require.NoError(t, err)
		assert.Equal(t, []string{"dana@example.com unproved"}, b.has(in.User.ID))
	})

	t.Run("by a set-up link", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, token := b.madeAlice(ctx, t, acme.ID)
		in, err := b.s.SignUp(madeAs(ctx, ""), ToSignUp{Token: token, Password: madeSecret})
		require.NoError(t, err)
		assert.Equal(t, userID, in.User.ID)
		assert.Equal(t, acme.ID, in.Session.TenantID)
	})

	t.Run("by a code that was handed over", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, code := b.handedCode(ctx, t, acme.ID)
		in, err := b.s.SignUp(madeAs(ctx, ""), ToSignUp{Token: code, AccountName: "alice@acme.example", Password: madeSecret})
		require.NoError(t, err)
		assert.Equal(t, userID, in.User.ID)
	})

	for name, token := range map[string]string{"no token": " ", "a token of nothing": "a guess"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newAcceptingBench(t)
			in, err := b.s.SignUp(b.nobody(), acceptingNew(token))
			placesRefused(t, err, connect.CodeNotFound, refusal.InvitationNotFound)
			assert.Empty(t, in)
		})
	}

	t.Run("the project asks for the word of the app", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		b.fails["assured"] = errPlaces
		inv, token := b.invite(b.acme, "dana@example.com", b.alice, identity.RoleGuest)
		before := b.accounts()

		p := acceptingNew(token)
		_, err := b.s.SignUp(b.nobody(), p)
		require.ErrorIs(t, err, errPlaces)
		assert.Equal(t, before, b.accounts())
		assert.Equal(t, identity.InvitationPending, b.became(inv.ID))

		p.Assured = "a person is there"
		_, err = b.s.SignUp(b.nobody(), p)
		require.NoError(t, err)
	})
}

func TestSignUpInvited(t *testing.T) {
	t.Parallel()

	t.Run("an account whose address is not proved, and then a code", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		inv, token := b.invite(b.acme, "Dana@example.com", b.alice, identity.RoleMember)
		p := acceptingNew(token)
		p.Name = "  Dana   Ames "

		in, err := b.s.SignUp(b.nobody(), p)
		require.NoError(t, err)
		dana := in.User.ID
		kept, err := b.users.Get(b.ctx, dana)
		require.NoError(t, err)
		assert.Equal(t, "Dana Ames", kept.Name)
		assert.Equal(t, "hash of "+madeSecret, kept.PasswordHash)
		assert.Equal(t, []string{"dana@example.com unproved"}, b.has(dana))
		assert.Empty(t, b.at(b.acme, dana), "a link proves no address, so nobody is in yet")
		assert.Equal(t, identity.InvitationPending, b.became(inv.ID))
		assert.Empty(t, b.gate.noted("verify"))
		assert.Equal(t, placesTold{}, b.took())
		assert.True(t, in.Session.NewAccount)
		steps, err := b.steps.Of(b.ctx, in.Session.SID)
		require.NoError(t, err)
		if assert.Len(t, steps, 1) {
			assert.Equal(t, identity.WayPassword, steps[0].Way)
			assert.Empty(t, steps[0].IdentifierID)
			assert.Equal(t, placesNow, steps[0].ProvedAtMs)
		}

		_, err = b.s.AcceptByToken(b.by(dana, in.Session.SID), token, "")
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotProved)
		got, err := b.s.AcceptByToken(b.by(dana, in.Session.SID), token, b.proof("a code", in.Session.SID, "dana@example.com"))
		require.NoError(t, err)
		assert.Equal(t, identity.RoleMember, got.Member.Role)
		assert.Equal(t, []string{"dana@example.com"}, b.has(dana))
		assert.Equal(t, identity.InvitationAccepted, b.became(inv.ID))
	})

	for name, sent := range map[string]bool{"the project proves an address before a session": true, "and the mail cannot go out": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newAcceptingBench(t)
			b.gate.provedFirst = true
			if !sent {
				b.gate.refuses["verify"] = errPlaces
			}
			_, token := b.invite(b.acme, "dana@example.com", b.alice, identity.RoleGuest)

			in, err := b.s.SignUp(b.nobody(), acceptingNew(token))
			require.NoError(t, err)
			assert.Empty(t, in.Session)
			assert.Equal(t, []string{"dana@example.com unproved"}, b.has(in.User.ID))
			live, err := storetest.LiveSessions(b.ctx, b.db, in.User.ID)
			require.NoError(t, err)
			assert.Empty(t, live)
			assert.Equal(t, []string{in.User.ID}, b.gate.noted("verify"))
			lines := b.logs.FilterMessage("sign_up_mail_failed").All()
			if sent {
				assert.Empty(t, lines)
				return
			}
			if assert.Len(t, lines, 1) {
				assert.Equal(t, in.User.ID, lines[0].ContextMap()["user_id"])
			}
		})
	}

	t.Run("somebody has the address meanwhile", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		inv, token := b.invite(b.acme, "dana@example.com", b.alice, identity.RoleGuest)
		b.person("dana", "dana@example.com")
		before := b.accounts()

		in, err := b.s.SignUp(b.nobody(), acceptingNew(token))
		placesRefused(t, err, connect.CodeAlreadyExists, refusal.InvitationAddressHeld)
		assert.Empty(t, in)
		assert.Equal(t, before, b.accounts())
		assert.Equal(t, identity.InvitationPending, b.became(inv.ID))
	})

	t.Run("twice at the same moment", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t, placesConns)
		_, token := b.invite(b.acme, "dana@example.com", b.alice, identity.RoleGuest)
		before := b.accounts()
		call := func() error {
			_, err := b.s.SignUp(b.nobody(), acceptingNew(token))
			return err
		}

		errs := placesAtOnce(call, call)
		if errs[0] == nil {
			errs[0], errs[1] = errs[1], errs[0]
		}
		placesRefused(t, errs[0], connect.CodeAlreadyExists, refusal.InvitationAddressHeld)
		require.NoError(t, errs[1])
		assert.Equal(t, before+1, b.accounts())
	})

	t.Run("no session can be opened", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		b.fails["open"] = errPlaces
		_, token := b.invite(b.acme, "dana@example.com", b.alice, identity.RoleGuest)
		before := b.accounts()
		_, err := b.s.SignUp(b.nobody(), acceptingNew(token))
		require.ErrorIs(t, err, errPlaces)
		assert.Equal(t, before, b.accounts(), "an account nobody can use yet is not left behind")
	})
}

func TestSignUpInvitedIsRefused(t *testing.T) {
	t.Parallel()
	now := func(status string) func(*identity.TenantInvitation) {
		return func(i *identity.TenantInvitation) { i.Status = status }
	}
	cases := map[string]struct {
		// before is what is so, or happened, before somebody signs up.
		before func(b *acceptingBench)
		// invitation changes the invitation, and typed what is typed.
		invitation func(*identity.TenantInvitation)
		typed      func(*ToSignUp)
		code       connect.Code
		reason     refusal.Reason
	}{
		"the project lets nobody sign up by an invitation": {
			before: func(b *acceptingBench) { b.gate.refuses["invited_sign_up"] = errPlaces },
			code:   connect.CodeFailedPrecondition, reason: refusal.InvitationNoSignUp,
		},
		"the project sends no mail": {
			before: func(b *acceptingBench) { b.gate.noMail = true }, code: connect.CodeFailedPrecondition, reason: refusal.InvitationNoSignUp,
		},
		"its inviter was given the token": {
			invitation: func(i *identity.TenantInvitation) { i.TokenOnlyInEmail = false },
			code:       connect.CodeFailedPrecondition, reason: refusal.InvitationNoSignUp,
		},
		"no name": {
			typed: func(p *ToSignUp) { p.Name = " " }, code: connect.CodeInvalidArgument, reason: refusal.InvitationNameInvalid,
		},
		"a name on two lines": {
			typed: func(p *ToSignUp) { p.Name = "Dana\nAmes" }, code: connect.CodeInvalidArgument, reason: refusal.InvitationNameInvalid,
		},
		"a weak password": {
			typed: func(p *ToSignUp) { p.Password = "dana" }, code: connect.CodeInvalidArgument, reason: refusal.PasswordTooWeak,
		},
		"a list keeps the address out": {
			before: func(b *acceptingBench) {
				b.gate.refuses["sign_up dana@example.com"] = identity.Refuse(connect.CodePermissionDenied, refusal.SignUpByInvitationOnly, "Not you.")
			}, code: connect.CodePermissionDenied, reason: refusal.SignUpByInvitationOnly,
		},
		"the mailbox opens with this login": {
			before: func(b *acceptingBench) { b.domain(b.acme, "example.com", madeBehindLogin) },
			code:   connect.CodeFailedPrecondition, reason: refusal.MailboxBehindLogin,
		},
		"the project has to know an age": {
			before: func(b *acceptingBench) {
				b.ages = identity.Refuse(connect.CodeInvalidArgument, refusal.DateOfBirthInvalid, "Say when you were born.")
			}, code: connect.CodeInvalidArgument, reason: refusal.DateOfBirthInvalid,
		},
		"run out": {
			invitation: func(i *identity.TenantInvitation) { i.ExpiresAtMs = placesNow },
			code:       connect.CodeFailedPrecondition, reason: refusal.InvitationExpired,
		},
		"revoked": {
			invitation: now(identity.InvitationRevoked), code: connect.CodeFailedPrecondition, reason: refusal.InvitationNotOpen,
		},
		"accepted": {
			invitation: now(identity.InvitationAccepted), code: connect.CodeFailedPrecondition, reason: refusal.InvitationNotOpen,
		},
		"the inviter is gone": {
			invitation: func(i *identity.TenantInvitation) { i.InvitedBy = "somebody who left" },
			code:       connect.CodePermissionDenied, reason: refusal.InvitationInviterGone,
		},
		"the company is suspended": {
			before: func(b *acceptingBench) { b.turn(b.acme, companySuspended) },
			code:   connect.CodePermissionDenied, reason: refusal.InvitationInviterGone,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newAcceptingBench(t)
			if c.before != nil {
				c.before(b)
			}
			var change []func(*identity.TenantInvitation)
			if c.invitation != nil {
				change = append(change, c.invitation)
			}
			inv, token := b.invite(b.acme, "dana@example.com", b.alice, identity.RoleGuest, change...)
			p := acceptingNew(token)
			if c.typed != nil {
				c.typed(&p)
			}
			before := b.accounts()

			in, err := b.s.SignUp(b.nobody(), p)
			placesRefused(t, err, c.code, c.reason)
			assert.Empty(t, in)
			assert.Equal(t, before, b.accounts())
			assert.Equal(t, inv.Status, b.became(inv.ID))
			assert.Empty(t, b.gate.noted("verify"))
		})
	}

	t.Run("a company that somebody made by themself", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		_, token := b.invite(acceptingBeta(b), "dana@example.com", b.alice, identity.RoleGuest)
		before := b.accounts()
		_, err := b.s.SignUp(b.nobody(), acceptingNew(token))
		placesRefused(t, err, connect.CodePermissionDenied, refusal.InvitationNoSignUp)
		assert.Equal(t, before, b.accounts())
	})
}

func TestNameLine(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ typed, kept string }{
		"plain":                   {"Dana Ames", "Dana Ames"},
		"spaces around":           {"  Dana Ames\t", "Dana Ames"},
		"a hundred characters":    {strings.Repeat("é", identity.MostHumanName), strings.Repeat("é", identity.MostHumanName)},
		"an emoji joined of two":  {"Dana 👩\u200d👧", "Dana 👩\u200d👧"},
		"in Devanagari":           {"आशा शर्मा", "आशा शर्मा"},
		"two spaces between them": {"Dana  Ames", "Dana Ames"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := nameLine(c.typed)
			require.NoError(t, err)
			assert.Equal(t, c.kept, got)
		})
	}

	for name, typed := range map[string]string{
		"empty": "", "only spaces": "  ", "one character too many": strings.Repeat("é", identity.MostHumanName+1),
		"a line break": "Dana\nAmes", "a zero-width space": "Dana\u200bAmes", "no text at all": "\xff",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := nameLine(typed)
			placesRefused(t, err, connect.CodeInvalidArgument, refusal.InvitationNameInvalid)
			assert.Empty(t, got)
		})
	}
}
