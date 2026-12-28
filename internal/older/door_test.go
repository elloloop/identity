package older

import (
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestAtTheDoor(t *testing.T) {
	t.Parallel()

	const (
		sayInHold = "this session changes nothing until its recovery hold ends"
		sayMore   = "prove more, and send the call again"
		holdUntil = int64(1_700_000_000_000)
	)
	inHold := identity.Refuse(connect.CodeFailedPrecondition, refusal.CallerInHold, sayInHold).
		With(&identitypb.RecoveryHoldDetails{HoldUntil: holdUntil})
	missing := identity.Refuse(connect.CodeFailedPrecondition, refusal.MoreProofNeeded, sayMore).
		Until(identity.Missing{{{Way: identity.WayEmailCode}}})
	noToken := identity.Refuse(connect.CodeUnauthenticated, refusal.MissingBearer, "this call takes a token")
	ofChild := identity.Refuse(connect.CodePermissionDenied, refusal.CallerIsChild, "a guardian of this account decides this")

	t.Run("an older call is told in its own words", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string]struct {
			call string
			err  error
			code connect.Code
			say  string
		}{
			"a hold":                                  {"UnlinkIdentity", inHold, connect.CodeFailedPrecondition, sayHold},
			"a hold, for a recovery address":          {"RemoveRecoveryEmail", inHold, connect.CodeFailedPrecondition, sayHold},
			"a hold, wrapped by whoever asked":        {"RemovePhone", fmt.Errorf("asking the gate: %w", inHold), connect.CodeFailedPrecondition, sayHold},
			"signed in long ago, asking for one":      {"RequestRecoveryEmail", missing, connect.CodeFailedPrecondition, sayAgain},
			"signed in long ago, taking one off":      {"RemoveRecoveryEmail", missing, connect.CodeFailedPrecondition, sayAgain},
			"signed in long ago, linking an account":  {"LinkIdentity", missing, connect.CodeFailedPrecondition, sayAgain},
			"a session that opens only companies":     {"UnlinkIdentity", missing, connect.CodeUnauthenticated, saySessionOver},
			"the same, wrapped by whoever asked":      {"RemovePhone", fmt.Errorf("asking the gate: %w", missing), connect.CodeUnauthenticated, saySessionOver},
			"the same, for the list of linked logins": {"ListLinkedIdentities", missing, connect.CodeUnauthenticated, saySessionOver},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var no, before *identity.Refusal
				require.ErrorAs(t, AtTheDoor(c.call, c.err), &no)
				require.ErrorAs(t, c.err, &before)
				assert.Equal(t, c.code, no.Code)
				assert.Equal(t, c.say, no.Say)
				assert.Equal(t, before.Reason, no.Reason, "the log has the reason of the gate")
				assert.Empty(t, no.Missing, "an older app has no page for a missing step")
			})
		}
	})

	t.Run("the end of a hold stays beside it", func(t *testing.T) {
		t.Parallel()
		var no *identity.Refusal
		require.ErrorAs(t, AtTheDoor("LinkIdentity", inHold), &no)
		beside, ok := no.Detail.(*identitypb.RecoveryHoldDetails)
		require.True(t, ok, "it is %T", no.Detail)
		assert.Equal(t, holdUntil, beside.GetHoldUntil())
	})

	t.Run("what the gate said is not changed", func(t *testing.T) {
		t.Parallel()
		require.Error(t, AtTheDoor("LinkIdentity", inHold))
		require.Error(t, AtTheDoor("LinkIdentity", missing))
		assert.Equal(t, sayInHold, inHold.Say)
		assert.Equal(t, sayMore, missing.Say)
		assert.Len(t, missing.Missing, 1)
	})

	t.Run("the rest goes back as it is", func(t *testing.T) {
		t.Parallel()
		fault := errors.New("the database is away")
		for name, c := range map[string]struct {
			call string
			err  error
		}{
			"no token":                           {"LinkIdentity", noToken},
			"a child":                            {"LinkIdentity", ofChild},
			"a fault":                            {"LinkIdentity", fault},
			"a newer call in a hold":             {"AddIdentifier", inHold},
			"a newer call that lacks a step":     {"AddIdentifier", missing},
			"a call that nobody has heard of":    {"NoSuchCall", inHold},
			"no error":                           {"LinkIdentity", nil},
			"no error, for a call that is newer": {"AddIdentifier", nil},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, c.err, AtTheDoor(c.call, c.err))
			})
		}
	})
}

func TestEveryOlderCallHasWordsAtTheDoor(t *testing.T) {
	t.Parallel()
	inHold := identity.Refuse(connect.CodeFailedPrecondition, refusal.CallerInHold, "not yet")
	missing := identity.Refuse(connect.CodeFailedPrecondition, refusal.MoreProofNeeded, "prove more").
		Until(identity.Missing{{{Way: identity.WayEmailCode}}})
	calls := 0
	for call, rule := range identity.Asks {
		if rule.Goes == "" {
			continue
		}
		calls++
		var held, lacks *identity.Refusal
		require.ErrorAs(t, AtTheDoor(call, inHold), &held, call)
		assert.Equal(t, sayHold, held.Say, call)
		require.ErrorAs(t, AtTheDoor(call, missing), &lacks, call)
		assert.Contains(t, []string{sayAgain, saySessionOver}, lacks.Say, call)
	}
	assert.Positive(t, calls)
}
