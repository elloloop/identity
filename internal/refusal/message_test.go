package refusal

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Every reason of the catalog is logged under a message that a sampler by message leaves alone.
func TestMessageOfAReason(t *testing.T) {
	t.Parallel()
	for _, entry := range Catalog() {
		assert.Equal(t, entry.Message, Message(entry.Reason), "%s", entry.Reason)
		assert.True(t, IsRefusalMessage(Message(entry.Reason)), "%s", entry.Reason)
	}
	assert.Empty(t, Message("made_up"))
	assert.False(t, IsRefusalMessage(""))
	assert.False(t, IsRefusalMessage("request_error"))
}
