package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/pkg/email"
)

func TestProjectMailTransportUsesCurrentPolicy(t *testing.T) {
	project := &AdminProject{ID: "restricted", EmailDelivery: ProjectEmailDeliveryConfig{Source: IntegrationSourceHostDefault}}
	projects := &fakeActiveProjects{active: map[string]*AdminProject{
		project.ID: project,
		"ordinary": {ID: "ordinary", EmailDelivery: ProjectEmailDeliveryConfig{Source: IntegrationSourceHostDefault}},
	}}
	mail := &recordingTransport{}
	transport := NewProjectMailTransport(ProjectMailTransportDeps{Host: mail, HostDelivers: true, DefaultProjectID: "ordinary", Projects: projects})
	ctx, cancel := context.WithCancel(WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{ProjectID: project.ID})))
	defer cancel()
	message := email.Message{To: "recipient@example.test", Subject: "Test"}
	require.NoError(t, transport.Send(ctx, message))

	project.EmailDelivery.Disabled = true
	cancel()
	// A queued send carries the project selector even if the request ended.
	require.ErrorIs(t, transport.Send(context.WithoutCancel(ctx), message), ErrEmailDeliveryDisabled)
	require.ErrorIs(t, transport.Send(WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{ProjectID: "absent"})), message), ErrUnavailable)
	require.NoError(t, transport.Send(context.Background(), message))
	projects.err = errors.New("the database is away")
	require.ErrorIs(t, transport.Send(context.Background(), message), ErrUnavailable)
	require.Len(t, mail.Sent(), 2)
}

// A project's own server takes no mail under the server's address, so what leaves under that goes by the host's relay.
func TestProjectMailTransportSendsTheServersOwnByTheHost(t *testing.T) {
	project := &AdminProject{ID: "own", EmailDelivery: ProjectEmailDeliveryConfig{Source: IntegrationSourceProject}}
	projects := &fakeActiveProjects{active: map[string]*AdminProject{project.ID: project}}
	mail := &recordingTransport{}
	transport := NewProjectMailTransport(ProjectMailTransportDeps{Host: mail, HostDelivers: true, DefaultProjectID: project.ID, Projects: projects})
	msg := email.Message{To: "recipient@example.test", Subject: "Test"}

	require.Error(t, transport.Send(context.Background(), msg), "its own server is not set up")
	require.Empty(t, mail.Sent())
	require.NoError(t, transport.Send(message.FromServer(context.Background()), msg))
	require.Len(t, mail.Sent(), 1)

	project.EmailDelivery.Disabled = true
	require.ErrorIs(t, transport.Send(message.FromServer(context.Background()), msg), ErrEmailDeliveryDisabled)
}

// Where the host has no relay that delivers, nothing leaves under its address: not by the project's own server either.
func TestProjectMailTransportKeepsTheServersOwnFromAProjectsServer(t *testing.T) {
	f := newEmailFixture(t, false)
	f.project("own", f.ownSMTP(t, "own", "smtp.acme-mail.example.com"))
	ctx := WithProjectScope(context.Background(), &ProjectScope{ProjectID: "own"})
	msg := email.Message{To: "recipient@example.test", Subject: "Test"}

	require.ErrorIs(t, f.transport.Send(message.FromServer(ctx), msg), ErrEmailDeliveryDisabled)
	require.Empty(t, f.factory.built, "the project's server")
	require.Empty(t, f.host.Sent(), "the host's, which only logs")
	require.Len(t, f.refusals(), 1)
	require.Contains(t, f.refusals()[0], emailRefusedHostDefaultMissing)

	require.NoError(t, f.transport.Send(ctx, msg), "what leaves under the project's own address goes on")
	require.Len(t, f.factory.built, 1)
}

func TestParseProjectEmailDeliveryConfig(t *testing.T) {
	for _, tc := range []struct {
		raw      string
		disabled bool
	}{
		{`{}`, false},
		{`{"email_delivery":{"disabled":false}}`, false},
		{`{"email_delivery":{"disabled":true}}`, true},
	} {
		cfg, err := ParseProjectConfig(tc.raw)
		require.NoError(t, err)
		require.Equal(t, tc.disabled, cfg.EmailDelivery.Disabled)
	}
	_, err := ParseProjectConfig(`{"email_delivery":{"disabled":"true"}}`)
	require.Error(t, err)
}
