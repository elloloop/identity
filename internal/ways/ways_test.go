package ways

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/refusal"
)

func TestRefuseSaysOneSentence(t *testing.T) {
	t.Parallel()

	for _, reason := range []refusal.Reason{
		refusal.CodeWrong, refusal.PasswordAnswerWrong, refusal.PasskeyWrong, refusal.ProviderAnswerInvalid,
	} {
		refused := codesRefusal(t, refuse(reason))

		assert.Equal(t, reason, refused.Reason, "the log learns which it was")
		assert.Equal(t, connect.CodeUnauthenticated, refused.Code)
		assert.Equal(t, "That did not work. Check it, or start again.", refused.Say)
		assert.Zero(t, refused.Missing)
		assert.Nil(t, refused.Detail)
	}
}
