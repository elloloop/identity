package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/email"
)

// The host's own projects, the default one, the developer one whose accounts
// are the console's, and the staff one, send email through the host's relay
// where their config says nothing about a source: the server's environment
// configures them (sourceForProject). Every other project that says nothing
// sends nothing, and one that chose a source, or switched email off, keeps
// its choice.
func TestEmailSource_TheHostsOwnProjectsSendThroughTheRelayUnlessTheyChoseOtherwise(t *testing.T) {
	cfg := &config.Config{DefaultProjectID: "default", DeveloperProjectID: "developers", StaffProjectID: "staff"}
	f := newEmailFixture(t, true)
	f.transport.(*projectMailTransport).deps.Config = cfg

	for _, id := range []string{"default", "developers", "staff"} {
		f.project(id, ProjectEmailDeliveryConfig{})
		before := len(f.host.Sent())
		require.NoError(t, f.send(id), id)
		assert.Len(t, f.host.Sent(), before+1, "%s sends through the relay with no source", id)
	}

	f.project("acme", ProjectEmailDeliveryConfig{})
	require.ErrorIs(t, f.send("acme"), ErrEmailDeliveryDisabled, "another project says nothing and shares nothing")

	f.project("developers", ProjectEmailDeliveryConfig{Source: IntegrationSourceNone})
	require.ErrorIs(t, f.send("developers"), ErrEmailDeliveryDisabled, "a source the project chose wins")
	f.project("developers", ProjectEmailDeliveryConfig{Disabled: true})
	require.ErrorIs(t, f.send("developers"), ErrEmailDeliveryDisabled, "so does switching email off")
	own := f.ownSMTP(t, "developers", "smtp.developers-mail.example.com")
	f.project("developers", own)
	before := len(f.host.Sent())
	require.NoError(t, f.send("developers"))
	assert.Len(t, f.host.Sent(), before, "its own server, not the relay")
	require.Len(t, f.factory.built, 1)

	// A server whose configuration names no project as the host's gives none
	// the relay unasked.
	f.transport.(*projectMailTransport).deps.Config = nil
	f.project("default", ProjectEmailDeliveryConfig{})
	require.ErrorIs(t, f.send("default"), ErrEmailDeliveryDisabled)
}

// A request that carries no project is the default project's, whatever its id.
func TestEmailSource_ARequestWithNoProjectIsTheDefaultProjects(t *testing.T) {
	f := newEmailFixture(t, true)
	transport := f.transport.(*projectMailTransport)
	transport.deps.Config = &config.Config{DefaultProjectID: "default"}
	transport.deps.Projects = nil

	require.NoError(t, transport.Send(context.Background(), email.Message{To: "recipient@example.test", Subject: "Hello", Text: "Hello"}))
	assert.Len(t, f.host.Sent(), 1)
}
