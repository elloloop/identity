package family

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/audit"
)

// closes deletes the account of a guardian who asked for it.
func (b *secondBench) closes(guardianID string) error {
	return b.people.Close(b.as(guardianID), guardianID, guardianClosed)
}

// leftBehind are the lines that say that a guardian's account was closed, which shut that of a child of theirs.
func leftBehind(by, childID, consentID string, sessions int) []guardLine {
	return []guardLine{
		{Event: audit.EventGuardianEdgeRemoved, By: by, Of: childID, Success: true, Details: map[string]any{"consent_id": consentID}},
		{Event: audit.EventParentalConsentRevoked, By: by, Of: childID, Success: true, Details: map[string]any{
			"consent_id": consentID, "reason": "account_closed", "child_status": identity.StatusPendingParentalConsent,
			"sessions": float64(sessions), "still_covered": false,
		}},
	}
}

func TestAGuardianWhoClosesTheirAccount(t *testing.T) {
	t.Parallel()

	t.Run("a child with nobody left waits for a consent", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		alex, kim := b.child9("alex"), b.child9("kim")
		b.consent(b.pat, alex)
		b.consent(b.guardian("sam"), kim)
		b.session(b.robin)
		b.session(b.robin)
		b.session(kim)
		_, _ = b.invites(b.pat, b.robin, secondSam)
		robins, _ := b.consentBy(b.pat, b.robin)
		alexs, _ := b.consentBy(b.pat, alex)
		b.clear()

		require.NoError(t, b.closes(b.pat))
		assert.Nil(t, b.user(b.pat))
		for _, childID := range []string{b.robin, alex} {
			assert.Equal(t, identity.StatusPendingParentalConsent, b.status(childID))
			assert.Zero(t, b.live(childID))
			_, takenBackBy := b.consentBy(b.pat, childID)
			assert.Equal(t, b.pat, takenBackBy, "the consent stays on record")
		}
		assert.Empty(t, b.open(b.robin), "whom they had asked may not come in their name")
		assert.Equal(t, identity.StatusActive, b.status(kim), "a child of somebody else")
		assert.Equal(t, 1, b.live(kim))
		lines := b.took()
		for _, line := range append(leftBehind(b.pat, b.robin, robins, 2), leftBehind(b.pat, alex, alexs, 0)...) {
			assert.Contains(t, lines, line)
		}
		news := b.audits.news.took()
		for _, childID := range []string{b.robin, alex} {
			assert.Contains(t, news, "user.deactivated "+childID, "who reads events is told that the child is out")
		}
		assert.Contains(t, news, "guardian.removed "+b.pat)
		assert.Empty(t, b.mails.took(), "nobody is left to be told")

		sam := b.id("sam")
		require.NoError(t, b.grants(sam, b.robin), "somebody else may answer for the child now")
		assert.Equal(t, identity.StatusActive, b.status(b.robin))
	})

	t.Run("a child with another guardian goes on, and they are told", func(t *testing.T) {
		t.Parallel()
		b, sam, lee := secondHome(t)
		b.session(b.robin)
		require.NoError(t, b.closes(sam))
		assert.Equal(t, identity.StatusActive, b.status(b.robin))
		assert.Equal(t, 1, b.live(b.robin))
		assert.ElementsMatch(t, []secondMail{
			secondNews(b.pat, "guardian_removed", "sam", "robin"), secondNews(lee, "guardian_removed", "sam", "robin"),
		}, b.mails.took())
	})

	t.Run("a child who needs no consent, or is off already, keeps the account as it is", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		grown, off := b.account("grown", 20, identity.StatusActive), b.child9("off")
		b.consent(b.pat, grown)
		b.consent(b.pat, off)
		b.turn(off, identity.StatusDeactivated)
		b.session(grown)
		require.NoError(t, b.closes(b.pat))
		assert.Equal(t, identity.StatusActive, b.status(grown))
		assert.Equal(t, 1, b.live(grown))
		assert.Equal(t, identity.StatusDeactivated, b.status(off))
	})

	t.Run("more children than are read at once", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		children := []string{b.robin}
		for n := range ofAGuardian {
			childID := b.child9("child-" + strconv.Itoa(n))
			b.tie(b.pat, childID)
			children = append(children, childID)
		}
		theirs, err := b.ChildrenOf(b.ctx, b.pat)
		require.NoError(t, err)
		assert.ElementsMatch(t, children, theirs)
		require.NoError(t, b.closes(b.pat))
		for _, childID := range children {
			assert.Equal(t, identity.StatusPendingParentalConsent, b.status(childID))
		}
	})

	t.Run("it is the project's own act where no person asked", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		consentID, _ := b.consentBy(b.pat, b.robin)
		b.clear()
		require.NoError(t, b.people.Close(b.ctx, b.pat, guardianClosed))
		_, takenBackBy := b.consentBy(b.pat, b.robin)
		assert.Empty(t, takenBackBy)
		lines := b.took()
		for _, line := range leftBehind("system", b.robin, consentID, 0) {
			assert.Contains(t, lines, line)
		}
	})
}

func TestAGuardianClosesTheirAccountMeanwhile(t *testing.T) {
	t.Parallel()
	// waiting is a family in which Robin waits for a consent that Sam may give.
	waiting := func(t *testing.T) (*secondBench, string) {
		t.Helper()
		b := newSecondBench(t, guardConns)
		b.takesBack(b.pat, b.robin)
		require.Equal(t, identity.StatusPendingParentalConsent, b.status(b.robin))
		return b, b.guardian("sam")
	}
	grants := func(b *secondBench, sam string) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := b.Grant(b.by(ctx, sam), b.robin, "2026-02", guardRight)
			return err
		}
	}
	closes := func(b *secondBench, userID string) func(context.Context) error {
		return func(ctx context.Context) error { return b.people.Close(b.by(ctx, userID), userID, guardianClosed) }
	}

	t.Run("the child they had just taken on is left too", func(t *testing.T) {
		t.Parallel()
		b, sam := waiting(t)
		granted, closed := b.inOrder(grants(b, sam), closes(b, sam))
		require.NoError(t, granted)
		require.NoError(t, closed)
		assert.Nil(t, b.user(sam))
		assert.Equal(t, identity.StatusPendingParentalConsent, b.status(b.robin), "nobody is there to answer for the child")
	})

	t.Run("nobody consents whose account is gone", func(t *testing.T) {
		t.Parallel()
		b, sam := waiting(t)
		closed, granted := b.inOrder(closes(b, sam), grants(b, sam))
		require.NoError(t, closed)
		require.Error(t, granted)
		assert.Equal(t, identity.StatusPendingParentalConsent, b.status(b.robin))
		assert.False(t, b.guards(sam, b.robin))
	})

	t.Run("two who look after the same children", func(t *testing.T) {
		t.Parallel()
		b, sam, lee := secondHome(t)
		require.NoError(t, b.RemoveGuardian(b.as(b.pat), b.robin, lee, guardRight))
		alex := b.child9("alex")
		b.consent(b.pat, alex)
		b.consent(sam, alex)
		one, other := b.inOrder(closes(b, sam), closes(b, b.pat))
		require.NoError(t, one)
		require.NoError(t, other)
		for _, childID := range []string{b.robin, alex} {
			assert.Equal(t, identity.StatusPendingParentalConsent, b.status(childID), "the second one was the last")
		}
	})
}

func TestLeaveChildren(t *testing.T) {
	t.Parallel()
	leaves := func(b *secondBench, guardianID string) error {
		return b.DB.InTx(b.as(guardianID), func(ctx context.Context) error { return b.LeaveChildren(ctx, guardianID) })
	}

	t.Run("somebody who has none", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		stranger := b.guardian("stranger")
		b.settings.fails = errors.New("the rules of ages cannot be read")
		b.clear()
		require.NoError(t, leaves(b, stranger), "whoever has none is asked nothing about ages")
		assert.Empty(t, b.took())
		assert.Empty(t, b.audits.news.took())
	})

	t.Run("the rules of ages cannot be read", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		b.settings.fails = errors.New("the rules of ages cannot be read")
		require.ErrorIs(t, leaves(b, b.pat), b.settings.fails)
		require.ErrorIs(t, b.closes(b.pat), b.settings.fails)
		assert.NotNil(t, b.user(b.pat), "no child is left with nobody in charge")
		assert.True(t, b.guards(b.pat, b.robin))
		assert.Equal(t, identity.StatusActive, b.status(b.robin))
	})

	t.Run("the others cannot be told", func(t *testing.T) {
		t.Parallel()
		b, sam, _ := secondHome(t)
		b.mails.untold = errors.New("news cannot be kept")
		require.ErrorIs(t, b.closes(sam), b.mails.untold)
		assert.NotNil(t, b.user(sam))
		assert.True(t, b.guards(sam, b.robin))
	})
}
