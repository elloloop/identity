package app

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/templatemsg"
)

func TestBuildWhatsAppCloudSender(t *testing.T) {
	whatsApp := func(mutate func(*config.Config)) *config.Config {
		c := &config.Config{
			TemplateMessageProvider:              config.TemplateMessageProviderWhatsAppCloud,
			TemplateMessageWhatsAppAccessToken:   "EAAG-test-token",
			TemplateMessageWhatsAppPhoneNumberID: "106540352242922",
			TemplateMessageWhatsAppAPIVersion:    config.DefaultWhatsAppCloudAPIVersion,
			TemplateMessageWhatsAppCodeButton:    true,
		}
		if mutate != nil {
			mutate(c)
		}
		return c
	}
	cases := []struct {
		name    string
		cfg     *config.Config
		wantErr bool
	}{
		{name: "a complete config builds", cfg: whatsApp(nil)},
		{
			name:    "no phone number id errors",
			cfg:     whatsApp(func(c *config.Config) { c.TemplateMessageWhatsAppPhoneNumberID = "" }),
			wantErr: true,
		},
		{
			name:    "no api version errors",
			cfg:     whatsApp(func(c *config.Config) { c.TemplateMessageWhatsAppAPIVersion = "" }),
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := buildTemplateMessageSender(tc.cfg, nil, zap.NewNop())
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want an error, got sender %#v", s)
				}
				return
			}
			if err != nil || s == nil {
				t.Fatalf("err = %v, sender = %#v", err, s)
			}
		})
	}
}

func TestBuildWhatsAppCloudSenderLocalCapture(t *testing.T) {
	cfg := &config.Config{TemplateMessageProvider: config.TemplateMessageProviderLocalCapture, SMTPFrom: "codes@example.com"}
	catcher := &caughtMails{}
	sender, err := buildTemplateMessageSender(cfg, catcher, zap.NewNop())
	require.NoError(t, err)
	require.NoError(t, sender.Send(t.Context(), templatemsg.Message{
		To: "+15550100", Template: "codes", Language: "en", Params: []string{"123456"},
	}))
	require.Len(t, catcher.sent, 1)
	assert.Equal(t, "codes@example.com", catcher.sent[0].From)
	assert.Contains(t, catcher.sent[0].Text, "123456")

	_, err = buildTemplateMessageSender(cfg, nil, zap.NewNop())
	assert.ErrorContains(t, err, "nothing to mail with")
	_, err = buildTemplateMessageSender(&config.Config{TemplateMessageProvider: "carrier-pigeon"}, catcher, zap.NewNop())
	assert.ErrorContains(t, err, "carrier-pigeon")
}
