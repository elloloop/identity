package app

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// caughtMails is the mail catcher of a developer's machine.
type caughtMails struct{ sent []email.Message }

func (c *caughtMails) Send(_ context.Context, m email.Message) error {
	c.sent = append(c.sent, m)
	return nil
}

func TestBuildSMSSender(t *testing.T) {
	cases := []struct {
		name    string
		cfg     *config.Config
		wantErr bool
	}{
		{
			name: "disabled returns a usable (log-only) sender",
			cfg:  &config.Config{SMSEnabled: false},
		},
		{
			name: "twilio builds",
			cfg: &config.Config{
				SMSEnabled:          true,
				SMSProvider:         config.SMSProviderTwilio,
				SMSTwilioAccountSID: "AC123",
				SMSTwilioAuthToken:  "tok",
				SMSTwilioFrom:       "+15550000000",
			},
		},
		{
			name: "sns builds",
			cfg: &config.Config{
				SMSEnabled:            true,
				SMSProvider:           config.SMSProviderSNS,
				SMSAWSRegion:          "us-east-1",
				SMSAWSAccessKeyID:     "AKIA",
				SMSAWSSecretAccessKey: "secret",
			},
		},
		{
			name: "azure builds from connection string",
			cfg: &config.Config{
				SMSEnabled:               true,
				SMSProvider:              config.SMSProviderAzure,
				SMSAzureConnectionString: "endpoint=https://acs.example.com;accesskey=YWJjZGVm",
				SMSAzureFrom:             "+15550000000",
			},
		},
		{
			name: "azure with bad connection string errors",
			cfg: &config.Config{
				SMSEnabled:               true,
				SMSProvider:              config.SMSProviderAzure,
				SMSAzureConnectionString: "not-a-valid-conn-string",
				SMSAzureFrom:             "+15550000000",
			},
			wantErr: true,
		},
		{
			name: "local_capture builds",
			cfg: &config.Config{
				SMSEnabled:  true,
				SMSProvider: config.SMSProviderLocalCapture,
			},
		},
		{
			name: "unsupported provider errors",
			cfg: &config.Config{
				SMSEnabled:  true,
				SMSProvider: "carrier-pigeon",
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := buildSMSSender(tc.cfg, &caughtMails{}, zap.NewNop())
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got sender %#v", s)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if s == nil {
				t.Fatal("expected non-nil sender")
			}
		})
	}
}

func TestBuildSMSSender_NilLogger(t *testing.T) {
	s, err := buildSMSSender(&config.Config{SMSEnabled: false}, nil, nil)
	if err != nil || s == nil {
		t.Fatalf("nil logger: err=%v s=%v", err, s)
	}
}

func TestBuildSMSSenderLocalCapture(t *testing.T) {
	cfg := &config.Config{SMSEnabled: true, SMSProvider: config.SMSProviderLocalCapture, SMTPFrom: "codes@example.com"}
	catcher := &caughtMails{}
	sender, err := buildSMSSender(cfg, catcher, zap.NewNop())
	require.NoError(t, err)
	require.NoError(t, sender.Send(t.Context(), sms.Message{To: "+15550100", Body: "Your code is 123456."}))
	require.Len(t, catcher.sent, 1)
	assert.Equal(t, "codes@example.com", catcher.sent[0].From)
	assert.Contains(t, catcher.sent[0].To, "15550100@")
	assert.Equal(t, "Your code is 123456.", catcher.sent[0].Text)

	_, err = buildSMSSender(cfg, nil, zap.NewNop())
	assert.ErrorContains(t, err, "nothing to mail with", "the server does not start and drop every code")
}

// The host's own senders catch both kinds of text, and send them by the host's mail.
func TestOutboundSendersLocalCapture(t *testing.T) {
	catcher := &caughtMails{}
	deps := Deps{EmailTransport: catcher, Config: &config.Config{
		SMSEnabled: true, SMSProvider: config.SMSProviderLocalCapture,
		TemplateMessageProvider: config.TemplateMessageProviderLocalCapture, SMTPFrom: "codes@example.com",
	}}
	senders, err := buildOutboundSenders(deps, audit.NewLogger(nil, "test", nil), zap.NewNop())
	require.NoError(t, err)
	require.NoError(t, senders.sms.Send(t.Context(), sms.Message{To: "+15550100", Body: "Your code is 123456."}))
	require.NoError(t, senders.templates.Send(t.Context(), templatemsg.Message{
		To: "+15550101", Template: "codes", Language: "en", Params: []string{"654321"},
	}))
	require.Len(t, catcher.sent, 2)
	assert.Contains(t, catcher.sent[0].Text, "123456")
	assert.Contains(t, catcher.sent[1].Text, "654321")
}
