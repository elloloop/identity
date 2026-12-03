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

// A project created as the developer project has no config yet. Its owner
// invitations, which the console mails through it, and its accounts' password
// resets go out through the host's relay with nothing set, and a project that
// is not the host's own gets neither.
func TestEmailSource_AFreshDeveloperProjectMailsInvitationsAndResetsThroughTheHostsRelay(t *testing.T) {
	t.Run("owner invitations", func(t *testing.T) {
		f := newOwnersFixture(t) // its developer project has no email source, as one just created
		require.Empty(t, f.projects.byID[testConsoleProject].EmailDelivery.Source)

		result, err := f.svc.appointOwner(context.Background(), OwnerAppointment{
			ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee,
		})
		require.NoError(t, err)
		assert.True(t, result.EmailSent)
		require.Len(t, f.mail.sent, 1)
		assert.Equal(t, testInvitee, f.mail.sent[0].To)

		// Were it any other project, it would have to choose.
		f.svc.serverConfig = &config.Config{}
		_, err = f.svc.appointOwner(context.Background(), OwnerAppointment{
			ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: "second@example.com",
		})
		require.ErrorIs(t, err, ErrEmailDeliveryDisabled)
	})

	t.Run("password resets", func(t *testing.T) {
		svc, repo, rec := newAuthSvcWithMailer(t)
		svc.cfg.DeveloperProjectID = "developers"
		pwHash := "unused"
		seedUser(repo, "dev@example.com", pwHash, "active")
		developers := WithProjectScope(context.Background(), &ProjectScope{ProjectID: "developers", Access: ProjectAccessConfig{Mode: AccessModeOpen}})

		require.NoError(t, svc.requireEmailDelivery(developers), "a fresh developer project sends")
		require.NoError(t, svc.RequestPasswordReset(developers, "dev@example.com", EmailLinkParams{}))
		require.Len(t, rec.Sent(), 1, "the reset goes through the relay")

		other := WithProjectScope(context.Background(), &ProjectScope{ProjectID: "acme"})
		require.ErrorIs(t, svc.requireEmailDelivery(other), ErrEmailDeliveryDisabled)
	})
}
