package family

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
)

// secondHome is a bench where Sam came to look after Robin at Pat's word, and Lee at Sam's.
func secondHome(t *testing.T) (b *secondBench, sam, lee string) {
	t.Helper()
	b = newSecondBench(t)
	sam, lee = b.somebody("sam", secondSam), b.somebody("lee", "lee@home.example")
	_, link := b.invites(b.pat, b.robin, secondSam)
	b.later(1)
	b.joins(sam, link)
	_, link = b.invites(sam, b.robin, "lee@home.example")
	b.later(1)
	b.joins(lee, link)
	b.clear()
	return b, sam, lee
}

// secondLeft are the lines that say that somebody with a consent looks after a child no more.
func secondLeft(by, childID, guardianID, consentID string) []guardLine {
	return []guardLine{
		{Event: audit.EventGuardianEdgeRemoved, By: by, Of: childID, Success: true, Details: map[string]any{"consent_id": consentID}},
		{Event: audit.EventParentalConsentRevoked, By: by, Of: childID, Success: true, Details: map[string]any{
			"consent_id": consentID, "reason": "", "child_status": identity.StatusActive, "sessions": float64(0), "still_covered": true,
		}},
		secondLine(by, childID, "removed", map[string]any{"guardian_user_id": guardianID}),
	}
}

// consentBy returns the id of the consent somebody gave for a child, and who took it back.
func (b *secondBench) consentBy(guardianID, childID string) (id, takenBackBy string) {
	b.t.Helper()
	for _, consent := range b.kept(childID) {
		if consent.ConsentingUserID == guardianID {
			return consent.ID, consent.RevokedByUserID
		}
	}
	b.t.Fatal("they gave none")
	return "", ""
}

// comes makes somebody a child's guardian after all it has now, with no consent.
func (b *secondBench) comes(guardianID, childID string) {
	b.t.Helper()
	b.later(1)
	added, err := b.Guardians.Add(b.ctx, guardianID, childID, b.clock.Load())
	require.NoError(b.t, err)
	require.True(b.t, added)
}

func TestRemoveGuardian(t *testing.T) {
	t.Parallel()

	t.Run("whoever came later goes, and their consent", func(t *testing.T) {
		t.Parallel()
		b, sam, lee := secondHome(t)
		b.session(b.robin)
		consentID, _ := b.consentBy(sam, b.robin)
		require.NoError(t, b.RemoveGuardian(b.as(b.pat), " "+b.robin+" ", sam, guardRight))
		assert.False(t, b.guards(sam, b.robin))
		assert.True(t, b.guards(b.pat, b.robin))
		assert.True(t, b.guards(lee, b.robin), "whom they had asked in stays")
		_, by := b.consentBy(sam, b.robin)
		assert.Equal(t, b.pat, by)
		assert.Equal(t, identity.StatusActive, b.status(b.robin))
		assert.Equal(t, 1, b.live(b.robin), "another guardian's consent holds")
		assert.ElementsMatch(t, secondLeft(b.pat, b.robin, sam, consentID), b.took())
		assert.Equal(t, []string{"guardian.removed " + sam}, b.audits.news.took(), "no listener learns of the child")
		assert.ElementsMatch(t, []secondMail{
			secondNews(b.pat, "guardian_removed", "sam", "robin"), secondNews(lee, "guardian_removed", "sam", "robin"),
			secondNews(sam, "guardian_removed", "sam", "robin"),
		}, b.mails.took(), "whoever went is told as well")

		assert.Equal(t, 1, b.logs.FilterMessage("guardian_removed").Len())
		require.NoError(t, b.RemoveGuardian(b.as(b.pat), b.robin, sam, guardRight))
		assert.Equal(t, []guardLine{
			secondLine(b.pat, b.robin, "removed", map[string]any{"guardian_user_id": sam, "unchanged": true}),
		}, b.took())
		assert.Equal(t, 1, b.logs.FilterMessage("guardian_removed").Len(), "the second time nobody went")
		assert.Empty(t, b.audits.news.took())
		assert.Empty(t, b.mails.took())
	})

	t.Run("anybody may go themself, the first one too", func(t *testing.T) {
		t.Parallel()
		b, sam, lee := secondHome(t)
		consentID, _ := b.consentBy(b.pat, b.robin)
		require.NoError(t, b.RemoveGuardian(b.as(b.pat), b.robin, b.pat, guardRight))
		assert.False(t, b.guards(b.pat, b.robin))
		assert.ElementsMatch(t, secondLeft(b.pat, b.robin, b.pat, consentID), b.took())
		require.NoError(t, b.RemoveGuardian(b.as(sam), b.robin, lee, guardRight), "the second one is the first now")
		b.clear()

		assert.Equal(t, errLastGuardian, b.RemoveGuardian(b.as(sam), b.robin, sam, guardRight))
		assert.Equal(t, []guardLine{secondNo(removeGuardian, sam, b.robin, string(refusal.GuardianLast))}, b.took())
		assert.True(t, b.guards(sam, b.robin))
	})

	t.Run("nobody puts out who came before them", func(t *testing.T) {
		t.Parallel()
		b, sam, lee := secondHome(t)
		for _, tt := range []struct{ by, whom string }{{sam, b.pat}, {lee, b.pat}, {lee, sam}} {
			assert.Equal(t, errCameBefore, b.RemoveGuardian(b.as(tt.by), b.robin, tt.whom, guardRight))
			assert.Equal(t, []guardLine{secondNo(removeGuardian, tt.by, b.robin, string(refusal.GuardianCameBefore))}, b.took())
			assert.True(t, b.guards(tt.whom, b.robin))
		}
		assert.Empty(t, b.audits.news.took())
		assert.Empty(t, b.mails.took())
	})

	t.Run("who came back is the last one", func(t *testing.T) {
		t.Parallel()
		b, sam, _ := secondHome(t)
		require.NoError(t, b.RemoveGuardian(b.as(b.pat), b.robin, b.pat, guardRight))
		b.mailbox(b.pat, "pat@home.example")
		_, link := b.invites(sam, b.robin, "pat@home.example")
		b.later(1)
		b.joins(b.pat, link)
		assert.Equal(t, errCameBefore, b.RemoveGuardian(b.as(b.pat), b.robin, sam, guardRight))
		require.NoError(t, b.RemoveGuardian(b.as(sam), b.robin, b.pat, guardRight))
	})

	t.Run("one whose account is off does not stay in anybody's place", func(t *testing.T) {
		t.Parallel()
		b, sam, lee := secondHome(t)
		require.NoError(t, b.RemoveGuardian(b.as(b.pat), b.robin, lee, guardRight))
		b.turn(sam, identity.StatusSuspended)
		assert.Equal(t, errLastGuardian, b.RemoveGuardian(b.as(b.pat), b.robin, b.pat, guardRight))
		require.NoError(t, b.RemoveGuardian(b.as(b.pat), b.robin, sam, guardRight), "and such a one can go")
	})

	t.Run("what they had asked others is over, and what the others asked is not", func(t *testing.T) {
		t.Parallel()
		b, sam, _ := secondHome(t)
		alex := b.child9("alex")
		b.tie(sam, alex)
		_, _ = b.invites(sam, b.robin, "one@home.example")
		_, _ = b.invites(b.pat, b.robin, "two@home.example")
		_, _ = b.invites(sam, alex, "three@home.example")
		require.NoError(t, b.RemoveGuardian(b.as(b.pat), b.robin, sam, guardRight))
		assert.Equal(t, []string{"two@home.example"}, b.open(b.robin))
		assert.Equal(t, []string{"three@home.example"}, b.open(alex), "it is about another child")
	})

	t.Run("a child whose only consent goes waits for one", func(t *testing.T) {
		t.Parallel()
		b, sam, lee := secondHome(t)
		_, err := b.Revoke(b.as(b.pat), b.robin, "")
		require.NoError(t, err)
		b.comes(b.pat, b.robin) // Pat looks after Robin again, and has given no new consent.
		require.NoError(t, b.RemoveGuardian(b.as(sam), b.robin, lee, guardRight))
		require.NoError(t, b.RemoveGuardian(b.as(sam), b.robin, b.pat, guardRight), "one who gave no consent goes as well")
		assert.Equal(t, identity.StatusActive, b.status(b.robin))
		b.comes(b.pat, b.robin)
		b.session(b.robin)
		b.clear()
		require.NoError(t, b.RemoveGuardian(b.as(sam), b.robin, sam, guardRight))
		assert.Equal(t, identity.StatusPendingParentalConsent, b.status(b.robin))
		assert.Zero(t, b.live(b.robin))
		assert.Equal(t, []string{"user.deactivated " + b.robin, "guardian.removed " + sam}, b.audits.news.took())
	})

	t.Run("who may not", func(t *testing.T) {
		t.Parallel()
		b, sam, lee := secondHome(t)
		stranger := b.guardian("stranger")
		assert.Equal(t, errNotGuardian, b.RemoveGuardian(b.as(stranger), b.robin, sam, guardRight))
		assert.Equal(t, errStepUpFailed, b.RemoveGuardian(b.as(b.pat), b.robin, sam, StepUp{Password: "a guess"}))
		assert.Equal(t, errStepUpFailed, b.RemoveGuardian(b.as(b.pat), b.robin, sam, b.answers.ask(b.pat, inviteGuardian, b.robin)))
		for _, wrong := range []string{"", "a\x00b", strings.Repeat("a", 300)} {
			guardRefused(t, b.RemoveGuardian(b.as(b.pat), b.robin, wrong, guardRight),
				connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
		}
		b.settings.rules = AgeRules{Bands: true, Otherwise: Thresholds{ChildMaxAge: 5, AdultAge: 9}}
		assert.Equal(t, errRightsOver, b.RemoveGuardian(b.as(b.pat), b.robin, sam, guardRight))
		assert.ElementsMatch(t, []guardLine{
			secondNo(removeGuardian, stranger, b.robin, refusedAtTie), secondNo(removeGuardian, b.pat, b.robin, refusedAtStepUp),
			secondNo(removeGuardian, b.pat, b.robin, refusedAtStepUp), secondNo(removeGuardian, b.pat, b.robin, refusedAtAge),
		}, b.took())
		assert.True(t, b.guards(sam, b.robin))
		assert.True(t, b.guards(lee, b.robin))
	})
}

// takesBack has a guardian take back the consent they gave.
func (b *secondBench) takesBack(guardianID, childID string) {
	b.t.Helper()
	_, err := b.Revoke(b.as(guardianID), childID, "")
	require.NoError(b.t, err)
}

// grants has somebody consent to a child's account that waits for it.
func (b *secondBench) grants(guardianID, childID string) error {
	_, err := b.Grant(b.as(guardianID), childID, "2026-02", guardRight)
	return err
}

func TestWhoWasPutOutNeedsAnInvitation(t *testing.T) {
	t.Parallel()

	t.Run("they come back by one, and not by a consent", func(t *testing.T) {
		t.Parallel()
		b, sam, lee := secondHome(t)
		require.NoError(t, b.RemoveGuardian(b.as(b.pat), b.robin, sam, guardRight))
		b.takesBack(lee, b.robin)
		b.takesBack(b.pat, b.robin)
		require.Equal(t, identity.StatusPendingParentalConsent, b.status(b.robin))
		consents := b.kept(b.robin)
		b.clear()

		assert.Equal(t, errWasRemoved, b.grants(sam, b.robin))
		assert.Equal(t, []guardLine{guardNo(grantConsent, sam, b.robin, "guardian_was_removed")}, b.took())
		assert.Equal(t, consents, b.kept(b.robin))
		assert.False(t, b.guards(sam, b.robin))
		assert.Equal(t, identity.StatusPendingParentalConsent, b.status(b.robin))
		assert.Empty(t, b.audits.news.took())

		b.later(1)
		require.NoError(t, b.grants(b.pat, b.robin), "whoever took their own consent back may give it again")
		b.later(secondWait)
		_, link := b.invites(b.pat, b.robin, secondSam)
		b.later(1)
		b.joins(sam, link)
		b.later(1)
		b.takesBack(b.pat, b.robin)
		b.takesBack(sam, b.robin)
		require.Equal(t, identity.StatusPendingParentalConsent, b.status(b.robin))
		b.later(1)
		require.NoError(t, b.grants(sam, b.robin), "this time nobody put them out")
		assert.True(t, b.guards(sam, b.robin))
	})

	t.Run("they may consent for another child", func(t *testing.T) {
		t.Parallel()
		b, sam, _ := secondHome(t)
		alex := b.account("alex", 9, identity.StatusPendingParentalConsent)
		require.NoError(t, b.RemoveGuardian(b.as(b.pat), b.robin, sam, guardRight))
		require.NoError(t, b.grants(sam, alex))
	})
}

// saysLeft is tellLeft in a transaction, as the calls make it.
func (b *secondBench) saysLeft(childID, guardianID string, left leaving, to ...string) error {
	return b.DB.InTx(b.as(b.pat), func(ctx context.Context) error {
		return b.tellLeft(ctx, childID, guardianID, left, to)
	})
}

func TestTellGuardians(t *testing.T) {
	t.Parallel()
	t.Run("nothing changed, so nobody hears of it", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		b.clear()
		require.NoError(t, b.saysLeft(b.robin, b.pat, leaving{}, b.pat))
		assert.Empty(t, b.audits.news.took())
		assert.Empty(t, b.mails.took())
	})

	t.Run("the last one is gone, with nobody left to tell", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		b.clear()
		require.NoError(t, b.saysLeft(b.robin, "gone", leaving{untied: true}))
		assert.Equal(t, []string{"guardian.removed gone"}, b.audits.news.took())
		assert.Empty(t, b.mails.took())
	})

	for name, tt := range map[string]struct{ child, guardian func(b *secondBench) string }{
		"the child":    {func(*secondBench) string { return "gone" }, func(b *secondBench) string { return b.pat }},
		"the guardian": {func(b *secondBench) string { return b.robin }, func(*secondBench) string { return "gone" }},
	} {
		t.Run("no mail can name an account that is gone: "+name, func(t *testing.T) {
			t.Parallel()
			b := newSecondBench(t)
			b.clear()
			err := b.saysLeft(tt.child(b), tt.guardian(b), leaving{untied: true}, b.pat)
			assert.ErrorContains(t, err, "the mail guardian_removed is about an account that is gone")
			assert.Empty(t, b.mails.took())
		})
	}
}

func TestShownAs(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		user identity.User
		want string
	}{
		"by their name": {
			identity.User{Name: "Pat Larch", Email: "pat@home.example", Username: "pat", PhoneNumber: "+15550100"}, "Pat Larch",
		},
		"a name of two lines is none": {
			identity.User{Name: "Pat\nCall us", Email: "pat@home.example"}, identity.Hidden(identity.KindEmail, "pat@home.example"),
		},
		"by an address, most of it hidden": {
			identity.User{Email: "pat@home.example", Username: "pat", PhoneNumber: "+15550100"},
			identity.Hidden(identity.KindEmail, "pat@home.example"),
		},
		"by a username, most of it hidden": {
			identity.User{Username: "patricia", PhoneNumber: "+15550100"}, identity.Hidden(identity.KindUsername, "patricia"),
		},
		"by a number, most of it hidden": {
			identity.User{PhoneNumber: "+15550100"}, identity.Hidden(identity.KindPhone, "+15550100"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := shownAs(&tt.user)
			assert.Equal(t, tt.want, got)
			assert.NotEmpty(t, got)
			if tt.want != tt.user.Name {
				for _, whole := range []string{tt.user.Email, tt.user.Username, tt.user.PhoneNumber} {
					assert.NotEqual(t, whole, got, "never the whole of it")
				}
			}
		})
	}
}

func TestTwoGuardiansGoAtOnce(t *testing.T) {
	t.Parallel()
	goes := func(b *secondBench, by, whom string) func(context.Context) error {
		return func(ctx context.Context) error { return b.RemoveGuardian(b.by(ctx, by), b.robin, whom, guardRight) }
	}
	for name, tt := range map[string]struct {
		first, second func(b *secondBench, sam string) func(context.Context) error
		want          error
		stays         func(b *secondBench, sam string) string
	}{
		"both by their own will: one of them stays": {
			first:  func(b *secondBench, _ string) func(context.Context) error { return goes(b, b.pat, b.pat) },
			second: func(b *secondBench, sam string) func(context.Context) error { return goes(b, sam, sam) },
			want:   errLastGuardian, stays: func(_ *secondBench, sam string) string { return sam },
		},
		"one is put out while they go themself": {
			first:  func(b *secondBench, sam string) func(context.Context) error { return goes(b, b.pat, sam) },
			second: func(b *secondBench, sam string) func(context.Context) error { return goes(b, sam, sam) },
			want:   errNotGuardian, stays: func(b *secondBench, _ string) string { return b.pat },
		},
		"one is put out by somebody who goes": {
			first:  func(b *secondBench, _ string) func(context.Context) error { return goes(b, b.pat, b.pat) },
			second: func(b *secondBench, sam string) func(context.Context) error { return goes(b, b.pat, sam) },
			want:   errNotGuardian, stays: func(_ *secondBench, sam string) string { return sam },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newSecondBench(t, guardConns)
			sam := b.guardian("sam")
			b.comes(sam, b.robin)
			first, second := b.inOrder(tt.first(b, sam), tt.second(b, sam))
			require.NoError(t, first)
			assert.Equal(t, tt.want, second)
			left, err := b.Guardians.AsTheyCame(b.ctx, b.robin)
			require.NoError(t, err)
			assert.Equal(t, []string{tt.stays(b, sam)}, left, "never none")
		})
	}
}
