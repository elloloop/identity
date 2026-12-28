package identity

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/elloloop/identity/internal/refusal"
)

// A refusal may be kept once and given to many callers, so what is said to one of them is never seen by the next.
func TestRefusalIsNotChangedByWhatIsAddedToIt(t *testing.T) {
	t.Parallel()
	refused := Refuse(connect.CodeFailedPrecondition, refusal.MoreProofNeeded, "prove more")
	before := *refused
	missing := Missing{{{Way: WayPasskey}}}

	with := refused.With(&emptypb.Empty{})
	assert.NotNil(t, with.Detail)
	assert.Equal(t, missing, refused.Until(missing).Missing)
	assert.Equal(t, "other", refused.UntilFor("other", missing).OfUserID)
	assert.Equal(t, []string{"one", "two"}, refused.OnAccounts("one", "two").Tried)
	assert.Equal(t, Whom{UserID: "other"}, refused.Of(Whom{UserID: "other"}).Whom)

	assert.Equal(t, before, *refused)
}

func TestRefusalSaysWhoseStepsAreMissing(t *testing.T) {
	t.Parallel()
	refused := Refuse(connect.CodeFailedPrecondition, refusal.MoreProofNeeded, "prove more")
	missing := Missing{{{Way: WayPasskey}}}

	others := refused.UntilFor("other", missing)
	assert.Equal(t, "other", others.OfUserID)
	assert.Equal(t, missing, others.Missing)

	own := others.Until(missing)
	assert.Empty(t, own.OfUserID, "the steps of the caller are not said to be another account's")
}

func TestRefusalSaysNothingOfTheAccountsAPasswordWasTriedOn(t *testing.T) {
	t.Parallel()
	refused := Refuse(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, "the answer is wrong").OnAccounts("account-1")
	assert.Equal(t, "the answer is wrong", refused.Error())
}
