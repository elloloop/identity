package identity

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
)

func TestControllerNoSignUp(t *testing.T) {
	t.Parallel()
	var nobody *Controller
	require.NoError(t, nobody.NoSignUp(), "nobody's domain")
	require.NoError(t, (&Controller{TenantID: "acme"}).NoSignUp(), "its mail is elsewhere")

	var no *Refusal
	require.ErrorAs(t, (&Controller{TenantID: "acme", MailboxesHere: true}).NoSignUp(), &no)
	assert.Equal(t, connect.CodeFailedPrecondition, no.Code)
	assert.Equal(t, refusal.MailboxBehindLogin, no.Reason)
}
