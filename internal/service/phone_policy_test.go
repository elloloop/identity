package service

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/templatemsg"
)

// fakeTemplateSender records each template message. An optional err makes
// Send fail.
type fakeTemplateSender struct {
	mu       sync.Mutex
	messages []templatemsg.Message
	err      error
}

func (f *fakeTemplateSender) Send(_ context.Context, m templatemsg.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.messages = append(f.messages, m)
	return nil
}

func (f *fakeTemplateSender) sent() []templatemsg.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]templatemsg.Message(nil), f.messages...)
}

// phoneFixture is a phone-verifying AuthService in a project with the
// given phone policy.
type phoneFixture struct {
	svc  *AuthService
	repo *fakeRepo
	sms  *fakeSMSSender
	now  time.Time
	ctx  context.Context
}

// newPhoneFixture is a project with policy cfg on a deployment whose SMS
// sender works. A policy that names no SMS source uses the host default, the
// source a project has to choose to send from the deployment's account.
func newPhoneFixture(t *testing.T, cfg ProjectPhoneConfig) *phoneFixture {
	t.Helper()
	if cfg.SMS.Source == "" {
		cfg.SMS.Source = IntegrationSourceHostDefault
	}
	f := &phoneFixture{repo: newFakeRepo(), sms: &fakeSMSSender{}, now: time.Unix(1_800_000_000, 0)}
	f.svc = newTestPhoneService(t, f.repo, f.sms)
	f.svc.nowFunc = func() time.Time { return f.now }
	f.ctx = WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: "project-a", Phone: cfg}))
	return f
}

func TestProjectPhoneConfig_Validate(t *testing.T) {
	valid := []ProjectPhoneConfig{
		{},
		{AllowedCallingCodes: []string{"1", "44", "971"}},
		{Channels: []string{PhoneChannelSMS}},
		{Channels: []string{PhoneChannelMessage, PhoneChannelSMS}, MessageTemplate: "code", MessageLanguage: "en_GB"},
	}
	for _, c := range valid {
		require.NoError(t, ProjectConfig{Phone: c}.Validate(), "%+v", c)
	}
	invalid := map[string]ProjectPhoneConfig{
		"calling code with a plus":   {AllowedCallingCodes: []string{"+91"}},
		"calling code too long":      {AllowedCallingCodes: []string{"1242"}},
		"calling code leading zero":  {AllowedCallingCodes: []string{"044"}},
		"empty calling code":         {AllowedCallingCodes: []string{""}},
		"calling code listed twice":  {AllowedCallingCodes: []string{"91", "91"}},
		"unknown channel":            {Channels: []string{"carrier-pigeon"}},
		"channel listed twice":       {Channels: []string{PhoneChannelSMS, PhoneChannelSMS}},
		"message channel no name":    {Channels: []string{PhoneChannelMessage}},
		"template with a space edge": {MessageTemplate: " code"},
	}
	for name, c := range invalid {
		err := ProjectConfig{Phone: c}.Validate()
		require.ErrorIs(t, err, ErrInvalidArgument, name)
	}

	parsed, err := ParseProjectConfig(`{"phone":{
		"allowed_calling_codes":["91"],"channels":["message","sms"],"message_template":"code","message_language":"en"}}`)
	require.NoError(t, err)
	assert.Equal(t, []string{"message", "sms"}, parsed.Phone.channels())
	assert.Equal(t, []string{PhoneChannelSMS}, ProjectPhoneConfig{}.channels())
}
