package app

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/attach"
	"github.com/elloloop/identity/internal/store"
)

func TestMakeAttach(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "attach", makeAttach)
	})

	t.Run("a mail provider that the host added is known as one", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil), func(deps *Deps) { deps.Config.PublicEmailDomains = "mail.example" })
		providers := peopleNeeds[attach.Deps](t, peopleAreas(t, h).attach.Service).MailProviders
		assert.True(t, providers.IsPublicEmailDomain("mail.example"))
		assert.False(t, providers.IsPublicEmailDomain("acme.example"))
	})
}
