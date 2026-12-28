package identity

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFirstLanguage(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "fr", ProjectLook{DefaultLanguage: "fr"}.FirstLanguage(), "the one the project chose")
	assert.Equal(t, English, ProjectLook{}.FirstLanguage(), "a project that chose none")
}
