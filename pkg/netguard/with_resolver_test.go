package netguard

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A dialer with another resolver is a copy, and what that resolver answers is checked as any other address is.
func TestWithResolver(t *testing.T) {
	t.Parallel()
	var policy *Policy
	first := policy.NewDialer(time.Second)
	before := first.resolver
	inside := &scriptedResolver{
		script: map[string][][]string{"api.acme.example": {{"127.0.0.1"}}}, calls: map[string]int{},
	}

	second := first.WithResolver(inside)
	assert.Equal(t, before, first.resolver)

	conn, err := second.DialContext(t.Context(), "tcp", "api.acme.example:443")
	require.Error(t, err)
	assert.Nil(t, conn)
	assert.Equal(t, 1, inside.calls["api.acme.example"])
}
