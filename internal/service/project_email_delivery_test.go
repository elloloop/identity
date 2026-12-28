package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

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
