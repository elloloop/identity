package member

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// welcomeAddress is where the person these tests invite reads their mail.
const welcomeAddress = "alice@beta.example"

// newWelcomeBench is a bench with an admin of the project, and a call that they make.
func newWelcomeBench(t *testing.T) (b *madeBench, ctx context.Context, adminID string) {
	t.Helper()
	b, ctx = newMadeBench(t)
	adminID = b.person(ctx, t, "Ada", "ada@acme.example")
	b.welcomeRole(ctx, t, adminID, identity.RoleAdmin)
	return b, madeAs(ctx, adminID), adminID
}

// welcomeFor asks for Alice as a member.
func welcomeFor() ToWelcome {
	return ToWelcome{Email: "Alice@beta.example", Name: "Alice Ames", Role: identity.RoleMember}
}

// welcomeRole sets the role of an account in the project.
func (b *madeBench) welcomeRole(ctx context.Context, t *testing.T, userID, role string) {
	t.Helper()
	b.write(ctx, t, `UPDATE users SET role = $2 WHERE project_id = $1 AND id = $3`, role, userID)
}

// welcomeAlice invites Alice, and returns her account and the token of her link.
func (b *madeBench) welcomeAlice(ctx context.Context, t *testing.T) (userID, token string) {
	t.Helper()
	got, err := b.s.InviteUser(ctx, welcomeFor())
	require.NoError(t, err)
	require.Equal(t, MailSent, got.Mail)
	return got.User.ID, b.lastLink(t, productInvitation)
}

// welcomeCounts says how many accounts and how many invitations the project has.
func (b *madeBench) welcomeCounts(ctx context.Context, t *testing.T) (accounts, invitations int) {
	t.Helper()
	row := b.db.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM users WHERE project_id = $1), (SELECT count(*) FROM user_invitations WHERE project_id = $1)`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, row.Scan(&accounts, &invitations))
	return accounts, invitations
}

// welcomeKept returns the invitation of a token.
func (b *madeBench) welcomeKept(ctx context.Context, t *testing.T, token string) *store.UserInvitation {
	t.Helper()
	inv, err := b.d.ProductInvitations.ByToken(ctx, identity.ProjectOf(ctx).ID, tokenHash(token))
	require.NoError(t, err)
	return inv
}

// welcomeWaits checks that an account still waits for its holder, and that its link opens.
func (b *madeBench) welcomeWaits(ctx context.Context, t *testing.T, userID, token string) {
	t.Helper()
	u := b.account(ctx, t, userID)
	assert.Equal(t, identity.StatusInvited, u.Status)
	assert.Empty(t, u.PasswordHash)
	inv := b.welcomeKept(ctx, t, token)
	if assert.NotNil(t, inv) {
		assert.Zero(t, inv.AcceptedAtMs)
	}
	assert.Empty(t, b.sessions())
	assert.Zero(t, b.made(userID))
}

func TestInviteUser(t *testing.T) {
	t.Parallel()

	t.Run("somebody new", func(t *testing.T) {
		t.Parallel()
		b, ctx, adminID := newWelcomeBench(t)
		by := identity.CallerOf(ctx)
		by.Language = "de"
		p := welcomeFor()
		p.QuotaBytes = 1 << 20

		got, err := b.s.InviteUser(identity.WithCaller(ctx, by), p)

		require.NoError(t, err)
		assert.Equal(t, MailSent, got.Mail)
		u := b.account(ctx, t, got.User.ID)
		assert.Equal(t, identity.StatusInvited, u.Status)
		assert.Equal(t, "Alice Ames", u.Name)
		assert.Equal(t, identity.RoleMember, u.Role)
		assert.EqualValues(t, 1<<20, u.QuotaBytes)
		assert.Empty(t, u.PasswordHash)
		assert.Equal(t, []string{"email " + welcomeAddress}, b.values(ctx, t, u.ID))
		assert.Zero(t, b.made(u.ID), "nobody has the account yet")

		mails := b.mails(productInvitation)
		require.Len(t, mails, 1)
		assert.Equal(t, welcomeAddress, mails[0].about.Typed)
		assert.Equal(t, u.ID, mails[0].about.UserID)
		assert.Equal(t, "de", mails[0].about.Language)
		assert.Equal(t, map[string]string{"expires_in": "604800", "inviter": "Ada"}, mails[0].about.Fields)

		token := mails[0].secret["link"]
		assert.NotContains(t, fmt.Sprintf("%+v", got), token, "the admin is never given the link")
		inv := b.welcomeKept(ctx, t, token)
		require.NotNil(t, inv)
		want := store.UserInvitation{
			ID: inv.ID, ProjectID: identity.ProjectOf(ctx).ID, TokenHash: tokenHash(token), Email: welcomeAddress, UserID: u.ID,
			InvitedBy: adminID, Role: identity.RoleMember, ExpiresAtMs: madeNow + 7*madeDay, CreatedAtMs: madeNow,
		}
		assert.Equal(t, want, *inv)

		lines := b.linesOf("user_invited")
		require.Len(t, lines, 1)
		assert.Equal(t, u.ID, lines[0].Target)
		assert.True(t, lines[0].Success)
		assert.JSONEq(t, `{"role":"member"}`, string(lines[0].Details))
	})

	t.Run("again while it waits", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, first := b.welcomeAlice(ctx, t)
		b.passes(madeHour)

		againID, second := b.welcomeAlice(ctx, t)

		assert.Equal(t, userID, againID)
		assert.NotEqual(t, first, second)
		assert.Nil(t, b.welcomeKept(ctx, t, first), "the first link is dead")
		assert.Equal(t, madeNow+madeHour+7*madeDay, b.welcomeKept(ctx, t, second).ExpiresAtMs)
		accounts, invitations := b.welcomeCounts(ctx, t)
		assert.Equal(t, 2, accounts)
		assert.Equal(t, 1, invitations)
	})

	t.Run("again by another spelling of the mailbox", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, first := b.welcomeAlice(ctx, t)
		p := welcomeFor()
		p.Email = "alice+news@beta.example"

		got, err := b.s.InviteUser(ctx, p)

		require.NoError(t, err)
		assert.Equal(t, userID, got.User.ID)
		assert.Nil(t, b.welcomeKept(ctx, t, first))
		_, invitations := b.welcomeCounts(ctx, t)
		assert.Equal(t, 1, invitations)
	})

	t.Run("with another role while it waits", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, token := b.welcomeAlice(ctx, t)
		p := welcomeFor()
		p.Role = identity.RoleAdmin

		_, err := b.s.InviteUser(ctx, p)
		madeRefusedFor(t, err, connect.CodeAlreadyExists, refusal.InvitationAddressHeld)
		b.welcomeWaits(ctx, t, userID, token)

		p.Again = true
		got, err := b.s.InviteUser(ctx, p)
		require.NoError(t, err)
		assert.Equal(t, identity.RoleMember, got.User.Role, "the account keeps its own")
		assert.Equal(t, identity.RoleMember, b.welcomeKept(ctx, t, b.lastLink(t, productInvitation)).Role)
	})

	t.Run("without a name or a role", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)

		got, err := b.s.InviteUser(ctx, ToWelcome{Email: welcomeAddress})

		require.NoError(t, err)
		assert.Empty(t, got.User.Name, "none is made up from the address")
		assert.Equal(t, identity.RoleMember, got.User.Role)
	})

	t.Run("by the project's own server", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		ctx = identity.WithCaller(ctx, identity.Caller{Credential: "project_server", ProjectID: identity.ProjectOf(ctx).ID})

		_, token := b.welcomeAlice(ctx, t)

		assert.Equal(t, "credential:project_server", b.welcomeKept(ctx, t, token).InvitedBy)
		assert.NotContains(t, b.mails(productInvitation)[0].about.Fields, "inviter")
	})

	t.Run("the relay refuses", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		b.refuses["now"] = errors.New("the relay is away")

		got, err := b.s.InviteUser(ctx, welcomeFor())

		require.NoError(t, err, "the account stands")
		assert.Equal(t, MailFailed, got.Mail)
		assert.Equal(t, identity.StatusInvited, b.account(ctx, t, got.User.ID).Status)

		delete(b.refuses, "now")
		userID, _ := b.welcomeAlice(ctx, t)
		assert.Equal(t, got.User.ID, userID)
	})

	t.Run("two at once make one account", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)

		errs := madeAtOnce(2, func(int) error {
			_, err := b.s.InviteUser(ctx, welcomeFor())
			return err
		})

		sent := 0
		for _, err := range errs {
			if err == nil {
				sent++
				continue
			}
			madeRefusedFor(t, err, connect.CodeAlreadyExists, refusal.InvitationAddressHeld)
		}
		assert.Positive(t, sent)
		assert.Len(t, b.mails(productInvitation), sent)
		accounts, invitations := b.welcomeCounts(ctx, t)
		assert.Equal(t, 2, accounts, "the admin and Alice")
		assert.Equal(t, 1, invitations)
	})

	t.Run("an address somebody gave up after they had accepted", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		before, token := b.welcomeAlice(ctx, t)
		_, err := b.s.AcceptInvitation(ctx, token, madeSecret, "")
		require.NoError(t, err)
		b.welcomeTakes(ctx, t, before)

		after, _ := b.welcomeAlice(ctx, t)

		assert.NotEqual(t, before, after)
	})
}

// welcomeTakes takes every name of an account back.
func (b *madeBench) welcomeTakes(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	names, err := b.ids.Of(ctx, userID)
	require.NoError(t, err)
	require.NotEmpty(t, names)
	ids := make([]string, len(names))
	for i, name := range names {
		ids[i] = name.ID
	}
	_, err = b.ids.End(ctx, ids, takenRemoved, "", b.now())
	require.NoError(t, err)
}

func TestInviteUserIsRefused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		before func(ctx context.Context, t *testing.T, b *madeBench)
		change func(p *ToWelcome)
		code   connect.Code
		reason refusal.Reason
	}{
		"a password to hand over": {
			change: func(p *ToWelcome) { p.Handed = true },
			code:   connect.CodeInvalidArgument, reason: refusal.InvitationHandsOver,
		},
		"an address to recover the account by": {
			change: func(p *ToWelcome) { p.RecoveryEmail = "ada@acme.example" },
			code:   connect.CodeInvalidArgument, reason: refusal.InvitationHandsOver,
		},
		"no address": {
			change: func(p *ToWelcome) { p.Email = "alice" },
			code:   connect.CodeInvalidArgument, reason: refusal.InvitationAddressInvalid,
		},
		"somebody has the address": {
			before: func(ctx context.Context, t *testing.T, b *madeBench) {
				t.Helper()
				b.person(ctx, t, "Alice", welcomeAddress)
			},
			code: connect.CodeAlreadyExists, reason: refusal.InvitationAddressHeld,
		},
		"the mailbox opens with this login": {
			before: func(ctx context.Context, t *testing.T, b *madeBench) {
				t.Helper()
				b.domain(ctx, t, b.company(ctx, t, "Beta").ID, "beta.example", madeBehindLogin)
			},
			code: connect.CodeInvalidArgument, reason: refusal.MailboxBehindLogin,
		},
		"a company's account that waits has it": {
			before: func(ctx context.Context, t *testing.T, b *madeBench) {
				t.Helper()
				company := b.company(ctx, t, "Beta", "beta.example")
				userID := b.person(ctx, t, "Alice", welcomeAddress)
				b.write(ctx, t, `UPDATE users SET status = 'invited', managed_by_tenant_id = $2 WHERE project_id = $1 AND id = $3`,
					company.ID, userID)
			},
			code: connect.CodeAlreadyExists, reason: refusal.InvitationAddressHeld,
		},
		"the project has no accounts with an address": {
			before: func(_ context.Context, _ *testing.T, b *madeBench) { b.refuses["email_accounts"] = errors.New("none") },
			code:   connect.CodeFailedPrecondition, reason: refusal.InvitationNoSignUp,
		},
		"a list keeps the address out": {
			before: func(_ context.Context, _ *testing.T, b *madeBench) { b.welcomeKeepsOut() },
			code:   connect.CodePermissionDenied, reason: refusal.InvitationNoSignUp,
		},
		"an owner": {
			change: func(p *ToWelcome) { p.Role = identity.RoleOwner },
			code:   connect.CodeInvalidArgument, reason: refusal.InvitationRoleInvalid,
		},
		"a name that is none": {
			change: func(p *ToWelcome) { p.Name = "Alice\nAmes" },
			code:   connect.CodeInvalidArgument, reason: refusal.InvitationNameInvalid,
		},
		"no mail": {
			before: func(_ context.Context, _ *testing.T, b *madeBench) { b.noMail = true },
			code:   connect.CodeFailedPrecondition, reason: refusal.MailNotSetUp,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, _ := newWelcomeBench(t)
			if tt.before != nil {
				tt.before(ctx, t, b)
			}
			p := welcomeFor()
			if tt.change != nil {
				tt.change(&p)
			}
			accounts, _ := b.welcomeCounts(ctx, t)

			_, err := b.s.InviteUser(ctx, p)

			madeRefusedFor(t, err, tt.code, tt.reason)
			after, invitations := b.welcomeCounts(ctx, t)
			assert.Equal(t, accounts, after)
			assert.Zero(t, invitations)
			assert.Empty(t, b.mails(productInvitation))
			assert.Empty(t, b.linesOf("user_invited"))
		})
	}

	for _, step := range []string{"limits", "audit"} {
		t.Run(step+" cannot be used", func(t *testing.T) {
			t.Parallel()
			b, ctx, _ := newWelcomeBench(t)
			away := errors.New("away")
			b.refuses[step] = away

			_, err := b.s.InviteUser(ctx, welcomeFor())

			require.ErrorIs(t, err, away)
			accounts, invitations := b.welcomeCounts(ctx, t)
			assert.Equal(t, 1, accounts)
			assert.Zero(t, invitations)
			assert.Empty(t, b.mails(productInvitation))
		})
	}
}

// welcomeRaced plays another invitation that takes the address while this one makes its account. Where stays is set,
// the account making is refused every time and the address is found by nobody.
type welcomeRaced struct {
	*madePeople
	// outside is a call of the same project that is in no transaction, so what it writes stays.
	outside context.Context
	stays   bool
	tries   int
}

func (p *welcomeRaced) MakeInvited(_ context.Context, n identity.NewAccount, role string, quotaBytes int64) (identity.User, error) {
	p.tries++
	if !p.stays {
		if _, err := p.madePeople.MakeInvited(p.outside, n, role, quotaBytes); err != nil {
			return identity.User{}, err
		}
	}
	return identity.User{}, identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Another account has this name.")
}

func TestInviteUserWhoseAddressIsTakenAtThatMoment(t *testing.T) {
	t.Parallel()

	t.Run("by the same invitation, sent twice", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		raced := &welcomeRaced{madePeople: &madePeople{madeWorld: b.madeWorld}, outside: ctx}
		b.s.d.People = raced
		accounts, _ := b.welcomeCounts(ctx, t)

		got, err := b.s.InviteUser(ctx, welcomeFor())

		require.NoError(t, err)
		assert.Equal(t, MailSent, got.Mail)
		assert.Equal(t, 1, raced.tries, "the second time the account is found")
		assert.Equal(t, []string{"email " + welcomeAddress}, b.values(ctx, t, got.User.ID))
		after, invitations := b.welcomeCounts(ctx, t)
		assert.Equal(t, accounts+1, after)
		assert.Equal(t, 1, invitations)
	})

	t.Run("and it stays taken", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		raced := &welcomeRaced{madePeople: &madePeople{madeWorld: b.madeWorld}, outside: ctx, stays: true}
		b.s.d.People = raced
		accounts, _ := b.welcomeCounts(ctx, t)

		_, err := b.s.InviteUser(ctx, welcomeFor())

		madeRefusedFor(t, err, connect.CodeAlreadyExists, refusal.InvitationAddressHeld)
		assert.Equal(t, 2, raced.tries, "it is tried once more")
		after, invitations := b.welcomeCounts(ctx, t)
		assert.Equal(t, accounts, after)
		assert.Zero(t, invitations)
		assert.Empty(t, b.mails(productInvitation))
	})
}

// welcomeKeepsOut puts Alice's address on the list of those the project does not take.
func (w *madeWorld) welcomeKeepsOut() {
	w.refuses["sign_up "+welcomeAddress] = identity.Refuse(connect.CodePermissionDenied, refusal.InvitationNoSignUp, "Not here.")
}

func TestInviteProjectUser(t *testing.T) {
	t.Parallel()

	t.Run("somebody new, by an owner in the console", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		ctx = identity.WithCaller(ctx, identity.Caller{UserID: "olive", ProjectID: "console"})

		got, err := b.s.InviteProjectUser(ctx, welcomeFor())

		require.NoError(t, err)
		assert.Equal(t, MailSent, got.Mail)
		assert.Equal(t, identity.StatusInvited, got.User.Status)
		inv := b.welcomeKept(ctx, t, b.lastLink(t, productInvitation))
		assert.Equal(t, "console/olive", inv.InvitedBy)
		assert.NotContains(t, b.mails(productInvitation)[0].about.Fields, "inviter")
	})

	t.Run("again, whatever the role", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, first := b.welcomeAlice(ctx, t)
		p := welcomeFor()
		p.Role = identity.RoleGuest

		got, err := b.s.InviteProjectUser(ctx, p)

		require.NoError(t, err)
		assert.Equal(t, userID, got.User.ID)
		assert.Equal(t, identity.RoleMember, got.User.Role)
		assert.Nil(t, b.welcomeKept(ctx, t, first))
	})

	t.Run("switched off in the console", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		b.refuses["owners_invite"] = identity.Refuse(connect.CodePermissionDenied, refusal.CallerProjectRole, "Owners do not.")

		_, err := b.s.InviteProjectUser(ctx, welcomeFor())

		madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.CallerProjectRole)
		accounts, _ := b.welcomeCounts(ctx, t)
		assert.Equal(t, 1, accounts)
	})

	t.Run("an address of an account that is set up", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		b.person(ctx, t, "Alice", welcomeAddress)

		_, err := b.s.InviteProjectUser(ctx, welcomeFor())

		madeRefusedFor(t, err, connect.CodeAlreadyExists, refusal.InvitationAddressHeld)
		assert.Empty(t, b.mails(productInvitation))
	})
}

func TestAcceptInvitation(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct{ typed, want string }{
		"with a name": {"  Alice Baker ", "Alice Baker"},
		"without one": {"", "Alice Ames"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, _ := newWelcomeBench(t)
			userID, token := b.welcomeAlice(ctx, t)
			b.passes(madeHour)

			in, err := b.s.AcceptInvitation(ctx, token, madeSecret, tt.typed)

			require.NoError(t, err)
			assert.Equal(t, userID, in.User.ID)
			assert.Equal(t, identity.StatusActive, in.User.Status)
			assert.Equal(t, tt.want, in.User.Name)
			assert.Equal(t, identity.RoleMember, in.User.Role)
			assert.NotEmpty(t, in.Session.SID)
			assert.Equal(t, "hash of "+madeSecret, b.account(ctx, t, userID).PasswordHash)
			assert.Equal(t, 1, b.made(userID))
			assert.Equal(t, []identity.NewSession{{
				UserID: userID, NewAccount: true,
				Proved: []identity.SessionProof{{
					ProjectID: identity.ProjectOf(ctx).ID, Way: identity.WayPassword, ProvedAtMs: madeNow + madeHour,
				}},
			}}, b.sessions())
			assert.Equal(t, madeNow+madeHour, b.welcomeKept(ctx, t, token).AcceptedAtMs)
			assert.Empty(t, b.noted("verify"))

			names, err := b.ids.Of(ctx, userID)
			require.NoError(t, err)
			require.Len(t, names, 1)
			assert.Zero(t, names[0].ProvedAtMs, "a mail gets forwarded, so its link proves no address")
		})
	}

	t.Run("the project wants the address proved first", func(t *testing.T) {
		t.Parallel()
		for name, away := range map[string]error{"the mail goes": nil, "the mail does not go": errors.New("the relay is away")} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx, _ := newWelcomeBench(t)
				b.provedFirst, b.refuses["verify"] = true, away
				userID, token := b.welcomeAlice(ctx, t)

				in, err := b.s.AcceptInvitation(ctx, token, madeSecret, "")

				require.NoError(t, err)
				assert.Equal(t, identity.StatusActive, in.User.Status)
				assert.Empty(t, in.Session.SID)
				assert.Empty(t, b.sessions())
				assert.Equal(t, []string{userID}, b.noted("verify"))
			})
		}
	})

	t.Run("invited to own a project", func(t *testing.T) {
		t.Parallel()
		b, ctx, adminID := newWelcomeBench(t)
		userID, token := b.welcomeAlice(ctx, t)
		b.invited[welcomeAddress] = true
		b.welcomeRole(ctx, t, adminID, identity.RoleMember) // The console's list says whether it stands, not the inviter.

		in, err := b.s.AcceptInvitation(ctx, token, madeSecret, "")

		require.NoError(t, err)
		assert.NotEmpty(t, in.Session.SID)
		assert.Equal(t, []string{userID}, b.noted("owner"))
	})

	t.Run("invited by nobody of this project", func(t *testing.T) {
		t.Parallel()
		for name, by := range map[string]identity.Caller{
			"its server":            {Credential: "project_server"},
			"an owner's console":    {UserID: "olive", ProjectID: "console"},
			"the service by itself": {},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx, _ := newWelcomeBench(t)
				_, token := b.welcomeAlice(identity.WithCaller(ctx, by), t)

				in, err := b.s.AcceptInvitation(ctx, token, madeSecret, "")

				require.NoError(t, err)
				assert.NotEmpty(t, in.Session.SID)
			})
		}
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, token := b.welcomeAlice(ctx, t)
		_, err := b.s.AcceptInvitation(ctx, token, madeSecret, "")
		require.NoError(t, err)

		_, err = b.s.AcceptInvitation(ctx, token, "another secret of theirs", "Mallory")

		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		u := b.account(ctx, t, userID)
		assert.Equal(t, "hash of "+madeSecret, u.PasswordHash)
		assert.Equal(t, "Alice Ames", u.Name)
		assert.Len(t, b.sessions(), 1)
	})

	t.Run("twice at once sets one password", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, token := b.welcomeAlice(ctx, t)
		secrets := []string{"the first secret", "the second secret"}

		errs := madeAtOnce(2, func(i int) error {
			_, err := b.s.AcceptInvitation(ctx, token, secrets[i], "")
			return err
		})

		won := 0
		if errs[0] != nil {
			won = 1
		}
		require.NoError(t, errs[won])
		madeRefusedFor(t, errs[1-won], connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Equal(t, "hash of "+secrets[won], b.account(ctx, t, userID).PasswordHash)
		assert.Len(t, b.sessions(), 1)
		assert.Equal(t, 1, b.made(userID))
	})
}

func TestAcceptInvitationIsRefused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		before   func(ctx context.Context, t *testing.T, b *madeBench, userID, adminID string)
		token    string
		password string
		typed    string
		code     connect.Code
		reason   refusal.Reason
	}{
		"a token of nobody": {token: "somebody else's", code: connect.CodeUnauthenticated, reason: refusal.InvitationNotFound},
		"replaced by a newer one": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _, _ string) {
				t.Helper()
				b.welcomeAlice(ctx, t)
			},
			code: connect.CodeUnauthenticated, reason: refusal.InvitationNotFound,
		},
		"run out": {
			before: func(_ context.Context, _ *testing.T, b *madeBench, _, _ string) { b.passes(7 * madeDay) },
			code:   connect.CodeFailedPrecondition, reason: refusal.InvitationExpired,
		},
		"the account was closed": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, userID, _ string) {
				t.Helper()
				done, err := b.users.SetStatus(ctx, userID, identity.StatusInvited, identity.StatusDeactivated, b.now())
				require.NoError(t, err)
				require.True(t, done)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationAccountOff,
		},
		"the account was merged": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, userID, adminID string) {
				t.Helper()
				require.NoError(t, b.users.SetMerged(ctx, userID, adminID, b.now()))
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationAccountOff,
		},
		"the account was deleted": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, userID, _ string) {
				t.Helper()
				done, err := b.users.Delete(ctx, userID, "")
				require.NoError(t, err)
				require.True(t, done)
			},
			code: connect.CodeUnauthenticated, reason: refusal.InvitationNotFound,
		},
		"the address was taken back": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, userID, _ string) {
				t.Helper()
				b.welcomeTakes(ctx, t, userID)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationAccountOff,
		},
		"somebody else has the address": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, userID, _ string) {
				t.Helper()
				b.welcomeTakes(ctx, t, userID)
				b.person(ctx, t, "Bob", welcomeAddress)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationAccountOff,
		},
		"the inviter is no admin any more": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _, adminID string) {
				t.Helper()
				b.welcomeRole(ctx, t, adminID, identity.RoleMember)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationInviterGone,
		},
		"the inviter was suspended": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _, adminID string) {
				t.Helper()
				done, err := b.users.SetStatus(ctx, adminID, identity.StatusActive, identity.StatusDeactivated, b.now())
				require.NoError(t, err)
				require.True(t, done)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationInviterGone,
		},
		"the inviter is gone": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _, adminID string) {
				t.Helper()
				done, err := b.users.Delete(ctx, adminID, "")
				require.NoError(t, err)
				require.True(t, done)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationInviterGone,
		},
		"taken off the list of owners": {
			before: func(_ context.Context, _ *testing.T, b *madeBench, _, _ string) { b.invited[welcomeAddress] = false },
			code:   connect.CodeFailedPrecondition, reason: refusal.InvitationNotOpen,
		},
		"a list keeps the address out now": {
			before: func(_ context.Context, _ *testing.T, b *madeBench, _, _ string) { b.welcomeKeepsOut() },
			code:   connect.CodePermissionDenied, reason: refusal.InvitationNoSignUp,
		},
		"a weak password":     {password: "short", code: connect.CodeInvalidArgument, reason: refusal.PasswordTooWeak},
		"a name that is none": {typed: "Alice\nAmes", code: connect.CodeInvalidArgument, reason: refusal.InvitationNameInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, adminID := newWelcomeBench(t)
			userID, token := b.welcomeAlice(ctx, t)
			if tt.before != nil {
				tt.before(ctx, t, b, userID, adminID)
			}
			if tt.token != "" {
				token = tt.token
			}
			password := madeSecret
			if tt.password != "" {
				password = tt.password
			}

			in, err := b.s.AcceptInvitation(ctx, token, password, tt.typed)

			madeRefusedFor(t, err, tt.code, tt.reason)
			assert.Empty(t, in)
			assert.NotContains(t, err.Error(), token)
			assert.Empty(t, b.sessions())
			assert.Zero(t, b.made(userID))
			assert.Empty(t, b.noted("owner"))
			u, err := b.users.Get(ctx, userID)
			require.NoError(t, err)
			if u != nil {
				assert.Empty(t, u.PasswordHash)
				assert.NotEqual(t, identity.StatusActive, u.Status)
			}
		})
	}

	t.Run("nothing typed", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, token := b.welcomeAlice(ctx, t)
		for _, typed := range [][2]string{{"", madeSecret}, {token, ""}, {"", ""}} {
			_, err := b.s.AcceptInvitation(ctx, typed[0], typed[1], "")
			madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.InvitationNotFound)
		}
		b.welcomeWaits(ctx, t, userID, token)
	})

	t.Run("a weak password leaves the link open", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, token := b.welcomeAlice(ctx, t)
		_, err := b.s.AcceptInvitation(ctx, token, "short", "")
		madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.PasswordTooWeak)
		b.welcomeWaits(ctx, t, userID, token)

		_, err = b.s.AcceptInvitation(ctx, token, madeSecret, "")
		require.NoError(t, err)
	})

	t.Run("a session that does not open leaves the link open", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, token := b.welcomeAlice(ctx, t)
		away := errors.New("no session now")
		b.refuses["open"] = away

		_, err := b.s.AcceptInvitation(ctx, token, madeSecret, "")

		require.ErrorIs(t, err, away)
		b.welcomeWaits(ctx, t, userID, token)
	})
}

func TestSetUpByProofOfSomebodyInvited(t *testing.T) {
	t.Parallel()

	for name, by := range map[string]*identity.Caller{
		"by an admin":        nil,
		"by its server":      {Credential: "project_server"},
		"by another project": {UserID: "olive", ProjectID: "console"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, _ := newWelcomeBench(t)
			if by != nil {
				ctx = identity.WithCaller(ctx, *by)
			}
			userID, token := b.welcomeAlice(ctx, t)

			opened, err := b.proves(ctx, t, userID, welcomeAddress)

			require.NoError(t, err)
			assert.True(t, opened)
			u := b.account(ctx, t, userID)
			assert.Equal(t, identity.StatusActive, u.Status)
			assert.Empty(t, u.PasswordHash)
			assert.Equal(t, "Alice Ames", u.Name)
			assert.Equal(t, identity.RoleMember, u.Role)
			assert.Equal(t, 1, b.made(userID))
			lines := b.linesOf(accountSetUp)
			require.Len(t, lines, 1)
			assert.Empty(t, lines[0].TenantID)
			var said setUpLine
			require.NoError(t, json.Unmarshal(lines[0].Details, &said))
			assert.Equal(t, setUpLine{Way: byProof, FirstSetUp: true, InvitationID: b.welcomeKept(ctx, t, token).ID}, said)
			_, err = b.s.AcceptInvitation(ctx, token, madeSecret, "")
			madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
			assert.Empty(t, b.sessions())
		})
	}

	t.Run("after the link ran out", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, _ := b.welcomeAlice(ctx, t)
		b.passes(8 * madeDay)

		opened, err := b.proves(ctx, t, userID, welcomeAddress)

		require.NoError(t, err)
		assert.True(t, opened)
	})

	t.Run("invited to own a project, the link still gives it", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, token := b.welcomeAlice(ctx, t)
		b.invited[welcomeAddress] = true

		opened, err := b.proves(ctx, t, userID, welcomeAddress)

		require.NoError(t, err)
		assert.True(t, opened)
		assert.Empty(t, b.noted("owner"))
		in, err := b.s.AcceptInvitation(ctx, token, madeSecret, "")
		require.NoError(t, err)
		assert.Equal(t, []string{userID}, b.noted("owner"))
		assert.Empty(t, in.Session, "the link is no way into an account that is open")
		assert.Empty(t, b.account(ctx, t, userID).PasswordHash)
	})

	t.Run("taken off the list of owners", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, _ := b.welcomeAlice(ctx, t)
		b.invited[welcomeAddress] = false

		opened, err := b.proves(ctx, t, userID, welcomeAddress)

		require.NoError(t, err)
		assert.True(t, opened, "the account is theirs, and owns nothing")
		assert.Empty(t, b.noted("owner"))
	})

	for name, spoil := range map[string]func(ctx context.Context, t *testing.T, b *madeBench, userID, adminID string){
		"the inviter is no admin any more": func(ctx context.Context, t *testing.T, b *madeBench, _, adminID string) {
			t.Helper()
			b.welcomeRole(ctx, t, adminID, identity.RoleMember)
		},
		"the inviter is gone": func(ctx context.Context, t *testing.T, b *madeBench, _, adminID string) {
			t.Helper()
			done, err := b.users.Delete(ctx, adminID, "")
			require.NoError(t, err)
			require.True(t, done)
		},
		"a list keeps the address out now": func(_ context.Context, _ *testing.T, b *madeBench, _, _ string) { b.welcomeKeepsOut() },
		"the address was taken back": func(ctx context.Context, t *testing.T, b *madeBench, userID, _ string) {
			t.Helper()
			b.welcomeTakes(ctx, t, userID)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, adminID := newWelcomeBench(t)
			userID, token := b.welcomeAlice(ctx, t)
			spoil(ctx, t, b, userID, adminID)

			opened, err := b.proves(ctx, t, userID, welcomeAddress)

			require.NoError(t, err)
			assert.False(t, opened)
			assert.Zero(t, b.made(userID))
			assert.Empty(t, b.linesOf(accountSetUp))
			b.welcomeWaits(ctx, t, userID, token)
		})
	}
}

// newWelcomeOwner is a bench where Alice has an account, and an invitation from the console to own a project.
func newWelcomeOwner(t *testing.T) (b *madeBench, ctx context.Context, userID, token string) {
	t.Helper()
	b, ctx, _ = newWelcomeBench(t)
	userID = b.person(ctx, t, "Alice", welcomeAddress)
	token, hash := newToken()
	kept, err := b.d.ProductInvitations.Put(ctx, store.UserInvitation{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TokenHash: hash, Email: welcomeAddress, UserID: userID,
		InvitedBy: "system:owner_admission", Role: identity.RoleMember, ExpiresAtMs: madeNow + madeDay, CreatedAtMs: madeNow,
	})
	require.NoError(t, err)
	require.True(t, kept)
	b.invited[welcomeAddress] = true
	return b, ctx, userID, token
}

func TestOwnOnly(t *testing.T) {
	t.Parallel()

	t.Run("the password stays and no session opens", func(t *testing.T) {
		t.Parallel()
		b, ctx, userID, token := newWelcomeOwner(t)

		in, err := b.s.AcceptInvitation(ctx, token, madeSecret, "Mallory")

		require.NoError(t, err)
		assert.Equal(t, userID, in.User.ID)
		assert.Empty(t, in.Session)
		assert.Empty(t, b.sessions())
		u := b.account(ctx, t, userID)
		assert.Equal(t, "kept", u.PasswordHash)
		assert.Equal(t, "Alice", u.Name)
		assert.Equal(t, []string{userID}, b.noted("owner"))
		assert.Equal(t, madeNow, b.welcomeKept(ctx, t, token).AcceptedAtMs)
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		b, ctx, userID, token := newWelcomeOwner(t)
		inv := *b.welcomeKept(ctx, t, token)
		_, err := b.s.ownOnly(ctx, inv)
		require.NoError(t, err)

		_, err = b.s.ownOnly(ctx, inv)

		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Equal(t, []string{userID}, b.noted("owner"))
	})

	t.Run("the account was closed meanwhile", func(t *testing.T) {
		t.Parallel()
		b, ctx, userID, token := newWelcomeOwner(t)
		done, err := b.users.SetStatus(ctx, userID, identity.StatusActive, identity.StatusDeactivated, b.now())
		require.NoError(t, err)
		require.True(t, done)

		_, err = b.s.ownOnly(ctx, *b.welcomeKept(ctx, t, token))

		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationAccountOff)
		assert.Empty(t, b.noted("owner"))
		assert.Zero(t, b.welcomeKept(ctx, t, token).AcceptedAtMs)
	})
}

func TestNameOf(t *testing.T) {
	t.Parallel()
	b, ctx, adminID := newWelcomeBench(t)
	old := b.person(ctx, t, "Bob")
	b.write(ctx, t, `UPDATE users SET name = $2 WHERE project_id = $1 AND id = $3`, "Bob\nClick here", old)
	for name, tt := range map[string]struct{ userID, want string }{
		"somebody":                      {adminID, "Ada"},
		"nobody":                        {"", ""},
		"somebody who is gone":          {"gone", ""},
		"a name of before it was asked": {old, ""},
	} {
		got, err := b.s.nameOf(ctx, tt.userID)
		require.NoError(t, err, name)
		assert.Equal(t, tt.want, got, name)
	}
}

func TestSentBy(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		by      identity.Caller
		kept    string
		inviter string
	}{
		"an admin of the project": {identity.Caller{UserID: "ada", ProjectID: "acme"}, "ada", "ada"},
		"a person of the console": {identity.Caller{UserID: "olive", ProjectID: "console"}, "console/olive", ""},
		"a credential":            {identity.Caller{Credential: "project_server"}, "credential:project_server", ""},
		"nobody":                  {identity.Caller{}, identity.Caller{}.By(), ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			kept := sentBy(tt.by, "acme")
			assert.Equal(t, tt.kept, kept)
			assert.Equal(t, tt.inviter, projectInviter(store.UserInvitation{InvitedBy: kept}))
		})
	}
}

func TestUserAmong(t *testing.T) {
	t.Parallel()
	users := []identity.User{{ID: "ada"}, {ID: "bob"}}
	assert.Same(t, &users[1], userAmong(users, "bob"))
	assert.Nil(t, userAmong(users, "carol"))
	assert.Nil(t, userAmong(nil, "ada"))
}
