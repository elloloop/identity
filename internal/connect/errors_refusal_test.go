package connect

import (
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestToConnectErrorOfARefusal(t *testing.T) {
	t.Parallel()
	refused := identity.Refuse(connect.CodeFailedPrecondition, refusal.DomainInUse, "people belong by an address on this domain")
	details := &identitypb.DomainInUseDetails{Members: 3, Guests: 1}

	t.Run("with its detail, also from inside another error", func(t *testing.T) {
		t.Parallel()
		answer := toConnectError(fmt.Errorf("giving a domain up: %w", refused.With(details)))
		assert.Equal(t, connect.CodeFailedPrecondition, answer.Code())
		assert.Equal(t, "people belong by an address on this domain", answer.Message())
		require.Len(t, answer.Details(), 1)
		said, err := answer.Details()[0].Value()
		require.NoError(t, err)
		assert.True(t, proto.Equal(details, said))
	})
	t.Run("the steps it waits for are not shown", func(t *testing.T) {
		t.Parallel()
		answer := toConnectError(refused.Until(identity.Missing{{}}))
		assert.Equal(t, connect.CodeFailedPrecondition, answer.Code())
		assert.Empty(t, answer.Details(), "an empty list of steps would say that nothing helps")
	})
	t.Run("another error is no refusal", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, connect.CodeInternal, toConnectError(errors.New("the database went away")).Code())
	})
}
