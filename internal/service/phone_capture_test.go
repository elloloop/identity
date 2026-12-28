package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
)

func TestWarnPhoneCodeCapture(t *testing.T) {
	cases := []struct {
		name         string
		cfg          config.Config
		wantChannels []any
	}{
		{name: "no capture", cfg: config.Config{SMSEnabled: true, SMSProvider: config.SMSProviderTwilio}},
		{name: "a capture name on a switched-off SMS channel", cfg: config.Config{SMSProvider: config.SMSProviderLocalCapture}},
		{
			name:         "SMS",
			cfg:          config.Config{SMSEnabled: true, SMSProvider: config.SMSProviderLocalCapture},
			wantChannels: []any{PhoneChannelSMS},
		},
		{
			name: "both channels",
			cfg: config.Config{
				SMSEnabled: true, SMSProvider: config.SMSProviderLocalCapture,
				TemplateMessageProvider: config.TemplateMessageProviderLocalCapture,
			},
			wantChannels: []any{PhoneChannelSMS, PhoneChannelMessage},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			core, logs := observer.New(zapcore.WarnLevel)
			warnPhoneCodeCapture(&tc.cfg, zap.New(core))
			lines := logs.FilterMessage("phone_codes_captured_to_email").All()
			if tc.wantChannels == nil {
				assert.Empty(t, lines)
				return
			}
			require.Len(t, lines, 1)
			assert.Equal(t, zapcore.WarnLevel, lines[0].Level)
			assert.Equal(t, tc.wantChannels, lines[0].ContextMap()["channels"])
		})
	}
}
