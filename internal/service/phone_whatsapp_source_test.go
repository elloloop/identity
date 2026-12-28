package service

import (
	"context"
	"testing"

	"github.com/elloloop/identity/pkg/templatemsg"
)

// sentFrom is what a project's own WhatsApp sender was built with and sent.
type sentFrom struct {
	config   templatemsg.WhatsAppCloudConfig
	messages []templatemsg.Message
}

// whatsAppFactory records every sender the service builds for a project's own
// number, and the messages each sends, in place of the Graph API.
type whatsAppFactory struct {
	built []*sentFrom
}

type factorySender struct{ from *sentFrom }

func (s factorySender) Send(_ context.Context, m templatemsg.Message) error {
	s.from.messages = append(s.from.messages, m)
	return nil
}

func (f *whatsAppFactory) build(cfg templatemsg.WhatsAppCloudConfig) (templatemsg.Sender, error) {
	from := &sentFrom{config: cfg}
	f.built = append(f.built, from)
	return factorySender{from}, nil
}

// inProject is the request of projectID with the phone policy phone.
func inProject(projectID string, phone ProjectPhoneConfig) context.Context {
	return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: projectID, Phone: phone}))
}

// ownSender is a project's own sender, its token sealed for projectID.
func ownSender(t *testing.T, vault *ProjectSecretVault, projectID, numberID, token string) ProjectPhoneWhatsAppConfig {
	t.Helper()
	sealed := sealForTest(t, vault, projectID, ProjectSecretWhatsAppAccessToken, token, ProjectPhoneConfig{})
	return ProjectPhoneWhatsAppConfig{Source: IntegrationSourceProject, PhoneNumberID: numberID, AccessTokenEnc: sealed}
}

func toText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
