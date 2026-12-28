package family

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/store/storetest"
)

// TestAChangeOfGuardiansIsWholeOrNotThere loses each statement of a change once, on a child of its own. A call that
// failed has left nothing, or has done everything and lost only its answer: that the same call gives when it is made again.
func TestAChangeOfGuardiansIsWholeOrNotThere(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		// ready brings a child to where the call can be made, and returns the call.
		ready func(b *secondBench, sam, childID string) func() error
		// rows is how many rows the call writes at least, each with a statement of its own.
		rows int
	}{
		"somebody is asked": {rows: 2, ready: func(b *secondBench, _, childID string) func() error {
			return func() error {
				_, err := b.InviteGuardian(b.as(b.pat), childID, secondSam, "", guardRight)
				return err
			}
		}},
		"somebody accepts": {rows: 6, ready: func(b *secondBench, sam, childID string) func() error {
			_, link := b.invites(b.pat, childID, secondSam)
			return func() error {
				_, err := b.AcceptInvitation(b.as(sam), link, "2026-02", guardRight)
				return err
			}
		}},
		"an invitation is taken back": {rows: 2, ready: func(b *secondBench, _, childID string) func() error {
			made, _ := b.invites(b.pat, childID, secondSam)
			return func() error { return b.CancelInvitation(b.as(b.pat), childID, made.Invitation.ID) }
		}},
		"somebody is put out": {rows: 6, ready: func(b *secondBench, sam, childID string) func() error {
			_, link := b.invites(b.pat, childID, secondSam)
			b.later(1)
			b.joins(sam, link)
			b.invites(sam, childID, "lee@home.example")
			return func() error { return b.RemoveGuardian(b.as(b.pat), childID, sam, guardRight) }
		}},
		"a guardian's account is closed": {rows: 6, ready: func(b *secondBench, _, childID string) func() error {
			goes := b.guardian("the guardian of " + strings.TrimPrefix(childID, b.project+"/"))
			b.later(1)
			b.consent(goes, childID)
			b.invites(goes, childID, "lee@home.example")
			b.takesBack(b.pat, childID)
			b.session(childID)
			return func() error { return b.closes(goes) }
		}},
		"a child's passkeys go": {rows: 5, ready: func(b *secondBench, _, childID string) func() error {
			b.passkey(childID)
			b.session(childID)
			b.asks(childID)
			return func() error {
				_, _, err := b.ResetPasskeys(b.as(b.pat), childID, guardRight)
				return err
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			breaks := &storetest.Cut{}
			b := newSecondBench(t, breaks.Into, guardConns)
			b.limits.PerInviter, b.limits.PerRecipient = 10_000, 10_000
			sam := b.somebody("sam", secondSam)
			failed := 0
			for nth, through := 1, false; !through; nth++ {
				require.Less(t, nth, 200, "it never came to its end")
				b.later(secondWait)
				childID := b.child9("child-" + strconv.Itoa(nth))
				b.consent(b.pat, childID)
				call := tt.ready(b, sam, childID)
				b.later(secondWait)
				before, left := b.everyRow(), nth
				breaks.When(func(string) storetest.Fate {
					left--
					if left == 0 {
						return storetest.Lost
					}
					return storetest.Answered
				})
				err := call()
				breaks.When(nil)
				through = left > 0
				if through {
					require.NoError(t, err)
				} else if err != nil {
					failed++
					guardFault(t, err)
					if after := b.everyRow(); !slices.Equal(before, after) {
						require.NoError(t, call(), "after statement %d", nth)
						require.Equal(t, after, b.everyRow(), "after statement %d", nth)
					}
				}
				b.sound()
			}
			assert.Greater(t, failed, tt.rows, "it lost what the call reads and what it writes")
		})
	}
}
