package service

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// The SMS channel of phone verification sends from the provider account the
// project's phone.sms.source chooses (ADR-0027): its own Twilio, SNS or Azure
// account, the host's, or none. The project's own account is built for each
// send, with its secret opened for that send alone, and dials through the
// outbound address guard.

// The reasons a project's SMS channel is refused.
const (
	smsRefusedSourceNone          = "source_none"
	smsRefusedHostDefaultMissing  = "host_default_unavailable"
	smsRefusedProjectSecretNotSet = "project_secret_unavailable"
)

// smsIntegration names the SMS channel's sender in the audit trail.
const smsIntegration = "phone.sms"

// projectSMSAccount is what the sender of a project's own provider account is
// built from: the provider chosen and that provider's configuration, secret
// opened and HTTP client set.
type projectSMSAccount struct {
	Provider string
	Twilio   sms.TwilioConfig
	SNS      sms.SNSConfig
	Azure    sms.AzureConfig
}

// newProjectSMSSender builds the sender of a project's own provider account,
// the one place a send leaves the process for the provider.
func newProjectSMSSender(account projectSMSAccount) (sms.Sender, error) {
	switch account.Provider {
	case config.SMSProviderTwilio:
		return sms.NewTwilio(account.Twilio)
	case config.SMSProviderSNS:
		return sms.NewSNS(account.SNS)
	case config.SMSProviderAzure:
		return sms.NewAzure(account.Azure)
	default:
		return nil, fmt.Errorf("%w: unknown provider %q", sms.ErrProviderUnavailable, account.Provider)
	}
}

// ProjectSenders makes what a project's texts leave through: the project's own
// account, the host's, or nothing, as the phone settings of the request's
// project say. It holds what a sender is made of and nothing of an account of
// a person. No source falls back to another one: a project that chose none
// sends nothing whatever the host has, and one whose own secret cannot be
// opened sends nothing either.
type ProjectSenders struct {
	cfg *config.Config
	// hostSMS and hostApp are the host's senders, which only a project that
	// chose them uses. hostApp is nil where the host has none; for texts the
	// configuration says it (config.Config.HasDefaultSMS).
	hostSMS sms.Sender
	hostApp templatemsg.Sender
	// vault opens a project's own secrets, each for one text.
	vault *ProjectSecretVault
	// client is what the provider of a project's own account is called with.
	// It dials only what the outbound address guard lets through.
	client *http.Client
	// newSMS and newApp build the sender of a project's own account.
	newSMS func(projectSMSAccount) (sms.Sender, error)
	newApp func(templatemsg.WhatsAppCloudConfig) (templatemsg.Sender, error)

	audit  *audit.Logger
	logger *zap.Logger
	// refusals paces the lines about a channel that cannot send.
	refusals *keyCooldown
	nowMs    func() int64
}

var _ ways.Senders = (*ProjectSenders)(nil)

// ProjectSenders returns what makes the senders of texts, over the service's
// own configuration, senders and vault.
func (s *AuthService) ProjectSenders() *ProjectSenders {
	return &ProjectSenders{
		cfg: s.cfg, hostSMS: s.smsSender, hostApp: s.templateSender,
		vault: s.secretVault, client: s.outboundClient,
		newSMS: s.newProjectSMSSender, newApp: s.newWhatsAppSender,
		audit: s.audit, logger: s.logger, refusals: s.replayedRefusalAudits, nowMs: s.nowMs,
	}
}

// Channels are those the project can send on now, in its order. One it lists
// that has no sender is left out, and an audit line says why.
func (p *ProjectSenders) Channels(ctx context.Context) ([]ways.Channel, error) {
	cfg := projectPhoneConfig(ctx, p.cfg)
	var usable []ways.Channel
	for _, name := range cfg.channels() {
		channel := ways.Channel{Name: name, Whose: ways.FromHost}
		var source, integration, refusal string
		switch name {
		case PhoneChannelSMS:
			source, integration, refusal = cfg.SMS.source(), smsIntegration, p.smsRefusal(cfg)
			channel.From = p.shownFrom(cfg.SMS)
		case PhoneChannelMessage:
			source, integration, refusal = cfg.WhatsApp.source(), messageIntegration, p.appRefusal(cfg)
		default:
			continue // Settings hold no other name, and one that does has no sender.
		}
		if refusal != "" {
			p.refused(ctx, integration, refusal)
			continue
		}
		if source == IntegrationSourceProject {
			channel.Whose = ways.FromProject
		}
		usable = append(usable, channel)
	}
	return usable, nil
}

// CallingCodes are the countries the project sends texts to, each with one
// "+" in front. None means every country.
func (p *ProjectSenders) CallingCodes(ctx context.Context) ([]string, error) {
	var codes []string
	for _, code := range projectPhoneConfig(ctx, p.cfg).AllowedCallingCodes {
		codes = append(codes, "+"+strings.TrimLeft(code, "+"))
	}
	return codes, nil
}

// SMS returns the sender of the project's texts.
func (p *ProjectSenders) SMS(ctx context.Context) (sms.Sender, error) {
	return p.smsFor(ctx, projectPhoneConfig(ctx, p.cfg))
}

// App returns the sender of the project's messaging app, with the template
// that was approved for codes and the language it was approved in. A project
// that sends through the host's number and names no language gets the host's.
// One with its own number shares nothing with the host, so its language stays
// empty where it named none.
func (p *ProjectSenders) App(ctx context.Context) (sender templatemsg.Sender, template, language string, err error) {
	cfg := projectPhoneConfig(ctx, p.cfg)
	sender, err = p.appFor(ctx, cfg)
	if err != nil {
		return nil, "", "", err
	}
	language = cfg.MessageLanguage
	if language == "" && cfg.WhatsApp.source() == IntegrationSourceHostDefault {
		language = p.cfg.TemplateMessageWhatsAppLanguage
	}
	return sender, cfg.MessageTemplate, language, nil
}

// messagingService is the id of a pool of numbers at Twilio, which can stand
// where a number does.
var messagingService = regexp.MustCompile(`^MG[0-9a-fA-F]{32}$`)

// shownFrom is the number or the name people see a text come from, and empty
// where nobody can say it before the text is sent: a messaging service picks
// one of its numbers for each, and an SNS account without a sender's name
// picks one as well.
func (p *ProjectSenders) shownFrom(c ProjectPhoneSMSConfig) string {
	provider, twilio, sns, azure := c.Provider, c.Twilio.From, c.SNS.SenderID, c.Azure.From
	if c.source() == IntegrationSourceHostDefault {
		provider, twilio, sns, azure = p.cfg.SMSProvider, p.cfg.SMSTwilioFrom, p.cfg.SMSAWSSenderID, p.cfg.SMSAzureFrom
	}
	switch provider {
	case config.SMSProviderTwilio:
		if messagingService.MatchString(twilio) {
			return ""
		}
		return twilio
	case config.SMSProviderSNS:
		return sns
	case config.SMSProviderAzure:
		return azure
	default:
		return ""
	}
}

// smsRefusal says why the SMS channel cannot send for a project whose phone
// policy is cfg, or "" when it can. The project's source decides, and nothing
// else: a project that chose none has no channel whatever the host has
// configured, and one that chose the host default has it only if the host has
// one.
func (p *ProjectSenders) smsRefusal(cfg ProjectPhoneConfig) string {
	switch cfg.SMS.source() {
	case IntegrationSourceProject:
		return ""
	case IntegrationSourceHostDefault:
		if p.cfg.HasDefaultSMS() {
			return ""
		}
		return smsRefusedHostDefaultMissing
	default:
		return smsRefusedSourceNone
	}
}

// smsFor returns the sender of the project's SMS channel, as its source
// chooses. A source that cannot send is refused, and the refusal audited, by
// the same rule that decides the channel is unusable (smsRefusal). A
// project's own account needs its secret, opened fresh for the send; one that
// is not set or cannot be read fails the send closed
// (ErrProjectSecretUnavailable).
func (p *ProjectSenders) smsFor(ctx context.Context, cfg ProjectPhoneConfig) (sms.Sender, error) {
	if reason := p.smsRefusal(cfg); reason != "" {
		p.refused(ctx, smsIntegration, reason)
		return nil, ErrProjectSecretUnavailable
	}
	if cfg.SMS.source() == IntegrationSourceHostDefault {
		return p.hostSMS, nil
	}
	account, err := p.ownSMSAccount(ctx, cfg)
	if err != nil {
		p.refused(ctx, smsIntegration, smsRefusedProjectSecretNotSet)
		return nil, err
	}
	return p.newSMS(account)
}

// ownSMSAccount assembles the project's own account from its config and its
// secret. Both are held to the rules a write holds them to again here, so a
// stored value that no longer passes them sends nothing.
func (p *ProjectSenders) ownSMSAccount(ctx context.Context, phone ProjectPhoneConfig) (projectSMSAccount, error) {
	c := phone.SMS
	if err := c.validate(); err != nil {
		return projectSMSAccount{}, fmt.Errorf("%w: %s", ErrProjectSecretUnavailable, err.Error())
	}
	projectID := ProjectIDFromContext(ctx, p.cfg.DefaultProjectID)
	account := projectSMSAccount{Provider: c.Provider}
	switch c.Provider {
	case config.SMSProviderTwilio:
		token, err := p.vault.Open(projectID, ProjectSecretSMSTwilioAuthToken, c.Twilio.AuthTokenEnc, phone)
		if err != nil {
			return projectSMSAccount{}, err
		}
		account.Twilio = sms.TwilioConfig{AccountSID: c.Twilio.AccountSID, AuthToken: token, From: c.Twilio.From, HTTPClient: p.client}
	case config.SMSProviderSNS:
		secretKey, err := p.vault.Open(projectID, ProjectSecretSMSSNSSecretAccessKey, c.SNS.SecretAccessKeyEnc, phone)
		if err != nil {
			return projectSMSAccount{}, err
		}
		account.SNS = sms.SNSConfig{
			Region: c.SNS.Region, AccessKeyID: c.SNS.AccessKeyID, SecretAccessKey: secretKey, SenderID: c.SNS.SenderID,
			HTTPClient: p.client,
		}
	case config.SMSProviderAzure:
		connectionString, err := p.vault.Open(projectID, ProjectSecretSMSAzureConnectionString, c.Azure.ConnectionStringEnc, phone)
		if err != nil {
			return projectSMSAccount{}, err
		}
		if err := sms.ValidateAzureConnectionString(connectionString); err != nil {
			return projectSMSAccount{}, fmt.Errorf("%w: azure connection string %s", ErrProjectSecretUnavailable, err.Error())
		}
		endpoint, accessKey, err := sms.ParseAzureConnectionString(connectionString)
		if err != nil {
			return projectSMSAccount{}, ErrProjectSecretUnavailable
		}
		account.Azure = sms.AzureConfig{Endpoint: endpoint, AccessKey: accessKey, From: c.Azure.From, HTTPClient: p.client}
	}
	return account, nil
}

// appRefusal says why the message channel cannot send for a project whose
// phone policy is cfg, or "" when it can. The project's source decides, and
// nothing else: a project that chose none has no channel whatever the host
// has configured, and one that chose the host default has it only if the host
// has a sender.
func (p *ProjectSenders) appRefusal(cfg ProjectPhoneConfig) string {
	switch cfg.WhatsApp.source() {
	case IntegrationSourceProject:
		return ""
	case IntegrationSourceHostDefault:
		if p.hostApp != nil {
			return ""
		}
		return messageRefusedHostDefaultMissing
	default:
		return messageRefusedSourceNone
	}
}

// appFor returns the sender of the project's message channel, as its source
// chooses. A project's own sender needs its access token, opened fresh for the
// send; one that is not set or cannot be read fails the send closed
// (ErrProjectSecretUnavailable). A source that is none, or the host default
// where the host has none, has its own error. Each refusal is audited.
func (p *ProjectSenders) appFor(ctx context.Context, cfg ProjectPhoneConfig) (templatemsg.Sender, error) {
	switch reason := p.appRefusal(cfg); reason {
	case "":
	case messageRefusedHostDefaultMissing:
		p.refused(ctx, messageIntegration, reason)
		return nil, errMessageHostDefaultMissing
	default:
		p.refused(ctx, messageIntegration, reason)
		return nil, errMessageSourceNone
	}
	if cfg.WhatsApp.source() == IntegrationSourceHostDefault {
		return p.hostApp, nil
	}
	projectID := ProjectIDFromContext(ctx, p.cfg.DefaultProjectID)
	token, err := p.vault.Open(projectID, ProjectSecretWhatsAppAccessToken, cfg.WhatsApp.AccessTokenEnc, cfg)
	if err != nil {
		p.refused(ctx, messageIntegration, messageRefusedProjectSecretNotSet)
		return nil, err
	}
	return p.newApp(templatemsg.WhatsAppCloudConfig{
		AccessToken:   token,
		PhoneNumberID: cfg.WhatsApp.PhoneNumberID,
		APIVersion:    p.cfg.TemplateMessageWhatsAppAPIVersion,
		CodeButton:    cfg.WhatsApp.CodeButton,
	})
}

// refused records, at most once per project, integration and reason per
// replayedRefusalAuditWindow, a send the project's integration refused
// (project_delivery_refused). Anybody can ask for a code at will, so unpaced
// it would write a row per request.
func (p *ProjectSenders) refused(ctx context.Context, integration, reason string) {
	projectID := ProjectIDFromContext(ctx, p.cfg.DefaultProjectID)
	if !p.refusals.allow(projectID, "delivery\x00"+integration+"\x00"+reason, replayedRefusalAuditWindow, p.nowMs()) {
		return
	}
	// Logged under the same pacing, so an operator reading the log sees the
	// refusal and why, without a line per request.
	p.logger.Warn("project_delivery_refused",
		zap.String("project_id", projectID), zap.String("integration", integration), zap.String("reason", reason))
	p.audit.Log(ctx, audit.EventProjectDeliveryRefused, audit.WithSuccess(false), audit.WithDetails(map[string]any{
		"project_id":  projectID,
		"integration": integration,
		"reason":      reason,
	}))
}
