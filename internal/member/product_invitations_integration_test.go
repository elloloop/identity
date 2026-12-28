package member

import (
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestAProductsInvitationFromMailToSession(t *testing.T) {
	t.Parallel()

	for name, provedFirst := range map[string]bool{"and is signed in": false, "and proves the address first": true} {
		t.Run("invited twice, sets a password "+name, func(t *testing.T) {
			t.Parallel()
			b, ctx, _ := newWelcomeBench(t)
			b.provedFirst = provedFirst
			accounts, _ := b.welcomeCounts(ctx, t)
			userID, first := b.welcomeAlice(ctx, t)
			b.passes(madeHour)

			// An owner of the project invites them again from the console, which is another project.
			again := welcomeFor()
			again.Again = true
			got, err := b.s.InviteProjectUser(identity.WithCaller(ctx, identity.Caller{UserID: "olive", ProjectID: "console"}), again)
			require.NoError(t, err)
			assert.Equal(t, userID, got.User.ID)
			assert.Equal(t, MailSent, got.Mail)
			second := b.lastLink(t, productInvitation)
			assert.NotEqual(t, first, second)
			now, invitations := b.welcomeCounts(ctx, t)
			assert.Equal(t, accounts+1, now)
			assert.Equal(t, 1, invitations)
			_, err = b.s.AcceptInvitation(ctx, first, madeSecret, "")
			madeRefusedFor(t, err, connect.CodeUnauthenticated, refusal.InvitationNotFound)
			b.welcomeWaits(ctx, t, userID, second)

			in, err := b.s.AcceptInvitation(ctx, second, madeSecret, "")

			require.NoError(t, err)
			assert.Equal(t, userID, in.User.ID)
			u := b.account(ctx, t, userID)
			assert.Equal(t, identity.StatusActive, u.Status)
			assert.Equal(t, "hash of "+madeSecret, u.PasswordHash)
			assert.Equal(t, 1, b.made(userID))
			names, err := b.ids.Of(ctx, userID)
			require.NoError(t, err)
			require.Len(t, names, 1)
			assert.Zero(t, names[0].ProvedAtMs, "a mail gets forwarded, so its link proves no address")
			if provedFirst {
				assert.Empty(t, in.Session.SID)
				assert.Empty(t, b.sessions())
				assert.Equal(t, []string{userID}, b.noted("verify"))
			} else {
				assert.NotEmpty(t, in.Session.SID)
				assert.Len(t, b.sessions(), 1)
				assert.Empty(t, b.noted("verify"))
			}

			_, err = b.s.AcceptInvitation(ctx, second, "another secret of theirs", "")
			madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
			assert.Equal(t, u, b.account(ctx, t, userID))
		})
	}

	t.Run("a link that ran out", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, token := b.welcomeAlice(ctx, t)
		b.passes(b.welcomeKept(ctx, t, token).ExpiresAtMs - madeNow)

		_, err := b.s.AcceptInvitation(ctx, token, madeSecret, "")

		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationExpired)
		b.welcomeWaits(ctx, t, userID, token)
	})

	t.Run("the link of an account that was deleted", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, token := b.welcomeAlice(ctx, t)
		gone, err := b.users.Delete(ctx, userID, identity.StatusInvited)
		require.NoError(t, err)
		require.True(t, gone)

		_, err = b.s.AcceptInvitation(ctx, token, madeSecret, "")

		madeRefusedFor(t, err, connect.CodeUnauthenticated, refusal.InvitationNotFound)
		assert.Empty(t, b.sessions())
		left, err := b.users.Get(ctx, userID)
		require.NoError(t, err)
		assert.Nil(t, left)

		// The address is free, so a new invitation makes a new account.
		next, fresh := b.welcomeAlice(ctx, t)
		assert.NotEqual(t, userID, next)
		_, err = b.s.AcceptInvitation(ctx, fresh, madeSecret, "")
		require.NoError(t, err)
	})

	t.Run("the address was taken back", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, token := b.welcomeAlice(ctx, t)
		b.welcomeTakes(ctx, t, userID)

		_, err := b.s.AcceptInvitation(ctx, token, madeSecret, "")

		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationAccountOff)
		b.welcomeWaits(ctx, t, userID, token)
	})

	t.Run("used twice at once it opens one session", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		userID, token := b.welcomeAlice(ctx, t)

		errs := madeAtOnce(2, func(int) error {
			_, err := b.s.AcceptInvitation(ctx, token, madeSecret, "")
			return err
		})

		won := 0
		if errs[0] != nil {
			won = 1
		}
		require.NoError(t, errs[won])
		madeRefusedFor(t, errs[1-won], connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Len(t, b.sessions(), 1)
		assert.Equal(t, 1, b.made(userID))
	})
}

func TestAnInvitedOwnerWithAnAccount(t *testing.T) {
	t.Parallel()

	t.Run("the link makes them the owner and changes nothing else", func(t *testing.T) {
		t.Parallel()
		b, ctx, userID, token := newWelcomeOwner(t)
		before := b.account(ctx, t, userID)

		in, err := b.s.AcceptInvitation(ctx, token, "whatever they typed", "Mallory")

		require.NoError(t, err)
		assert.Equal(t, userID, in.User.ID)
		assert.Empty(t, in.Session)
		assert.Empty(t, b.sessions())
		assert.Equal(t, before, b.account(ctx, t, userID))
		assert.Equal(t, []string{userID}, b.noted("owner"))
		assert.Zero(t, b.made(userID))

		_, err = b.s.AcceptInvitation(ctx, token, "whatever they typed", "")
		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Len(t, b.noted("owner"), 1)
	})

	t.Run("they were taken off the list before", func(t *testing.T) {
		t.Parallel()
		b, ctx, userID, token := newWelcomeOwner(t)
		before := b.account(ctx, t, userID)
		b.invited[welcomeAddress] = false

		_, err := b.s.AcceptInvitation(ctx, token, madeSecret, "")

		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Equal(t, before, b.account(ctx, t, userID))
		assert.Empty(t, b.noted("owner"))
		assert.Empty(t, b.sessions())
		assert.Zero(t, b.welcomeKept(ctx, t, token).AcceptedAtMs)
	})
}

// The console names an owner by an address. The link goes out once it has written down what they are to own.
func TestInviteOwner(t *testing.T) {
	t.Parallel()
	const console = "the console"

	t.Run("somebody without an account, twice", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		b.invited[welcomeAddress] = true
		accounts, _ := b.welcomeCounts(ctx, t)

		first, err := b.s.InviteOwner(ctx, console, "Alice+Owner@beta.example")
		require.NoError(t, err)
		b.passes(madeHour)
		second, err := b.s.InviteOwner(ctx, console, "Alice+Owner@beta.example")
		require.NoError(t, err)

		now, invitations := b.welcomeCounts(ctx, t)
		assert.Equal(t, accounts+1, now)
		assert.Equal(t, 1, invitations)
		assert.Equal(t, first.User.ID, second.User.ID)
		assert.Equal(t, identity.StatusInvited, second.User.Status)
		assert.Equal(t, identity.RoleMember, second.User.Role)
		kept := b.welcomeKept(ctx, t, second.Token)
		assert.Equal(t, WelcomedOwner{
			User: second.User, Address: "alice@beta.example", Typed: "alice+owner@beta.example", InvitationID: kept.ID,
			Token: second.Token, ExpiresAtMs: kept.ExpiresAtMs,
		}, second)
		assert.Equal(t, console, kept.InvitedBy)
		assert.Empty(t, b.mails(productInvitation))

		assert.Equal(t, MailSent, b.s.MailOwner(ctx, second, "Notes"))
		mails := b.mails(productInvitation)
		require.Len(t, mails, 1)
		assert.Equal(t, "alice+owner@beta.example", mails[0].about.Typed, "it may be another mailbox without its tag")
		assert.Equal(t, second.User.ID, mails[0].about.UserID)
		assert.Equal(t, map[string]string{
			"expires_in": strconv.FormatInt((second.ExpiresAtMs-b.now())/1000, 10), "project": "Notes",
		}, mails[0].about.Fields)
		assert.Equal(t, map[string]string{"link": second.Token}, mails[0].secret)

		_, err = b.s.AcceptInvitation(ctx, first.Token, madeSecret, "")
		madeRefusedFor(t, err, connect.CodeUnauthenticated, refusal.InvitationNotFound)

		in, err := b.s.AcceptInvitation(ctx, second.Token, madeSecret, "")
		require.NoError(t, err)
		assert.Equal(t, second.User.ID, in.User.ID)

		_, err = b.s.InviteOwner(ctx, console, "Alice+Owner@beta.example")
		madeRefusedFor(t, err, connect.CodeAlreadyExists, refusal.InvitationAddressHeld)
	})

	t.Run("no address", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		_, err := b.s.InviteOwner(ctx, console, "alice")
		madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.InvitationAddressInvalid)
	})

	t.Run("an address the project does not admit", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		b.welcomeKeepsOut()
		accounts, _ := b.welcomeCounts(ctx, t)

		_, err := b.s.InviteOwner(ctx, console, welcomeAddress)

		madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.InvitationNoSignUp)
		now, invitations := b.welcomeCounts(ctx, t)
		assert.Equal(t, accounts, now)
		assert.Zero(t, invitations)
		assert.Empty(t, b.mails(productInvitation))
	})

	t.Run("nobody can be mailed", func(t *testing.T) {
		t.Parallel()
		b, ctx, _ := newWelcomeBench(t)
		b.invited[welcomeAddress] = true
		accounts, _ := b.welcomeCounts(ctx, t)
		b.noMail = true
		_, err := b.s.InviteOwner(ctx, console, "Alice+Owner@beta.example")
		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.MailNotSetUp)
		now, _ := b.welcomeCounts(ctx, t)
		assert.Equal(t, accounts, now, "an account that nobody could open is not made")
	})
}
