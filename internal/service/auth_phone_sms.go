package service

import (
	"context"
	"fmt"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/sms"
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

// smsChannelRefusal says why the SMS channel cannot send for a project whose
// phone policy is cfg, or "" when it can. The project's source decides, and
// nothing else: a project that chose none has no channel whatever the host
// has configured, and one that chose the host default has it only if the host
// has one.
func (s *AuthService) smsChannelRefusal(cfg ProjectPhoneConfig) string {
	switch cfg.SMS.source() {
	case IntegrationSourceProject:
		return ""
	case IntegrationSourceHostDefault:
		if s.cfg.HasDefaultSMS() {
			return ""
		}
		return smsRefusedHostDefaultMissing
	default:
		return smsRefusedSourceNone
	}
}

// smsSenderFor returns the sender of the project's SMS channel, as its source
// chooses. A source that cannot send is refused, and the refusal audited, by
// the same rule that decides the channel is unusable (smsChannelRefusal). A
// project's own account needs its secret, opened fresh for the send; one that
// is not set or cannot be read fails the send closed
// (ErrProjectSecretUnavailable).
func (s *AuthService) smsSenderFor(ctx context.Context, cfg ProjectPhoneConfig) (sms.Sender, error) {
	if reason := s.smsChannelRefusal(cfg); reason != "" {
		s.auditDeliveryRefused(ctx, smsIntegration, reason)
		return nil, ErrProjectSecretUnavailable
	}
	if cfg.SMS.source() == IntegrationSourceHostDefault {
		return s.smsSender, nil
	}
	account, err := s.ownSMSAccount(ctx, cfg)
	if err != nil {
		s.auditDeliveryRefused(ctx, smsIntegration, smsRefusedProjectSecretNotSet)
		return nil, err
	}
	return s.newProjectSMSSender(account)
}

// ownSMSAccount assembles the project's own account from its config and its
// secret. Both are held to the rules a write holds them to again here, so a
// stored value that no longer passes them sends nothing.
func (s *AuthService) ownSMSAccount(ctx context.Context, phone ProjectPhoneConfig) (projectSMSAccount, error) {
	c := phone.SMS
	if err := c.validate(); err != nil {
		return projectSMSAccount{}, fmt.Errorf("%w: %s", ErrProjectSecretUnavailable, err.Error())
	}
	projectID := s.projectID(ctx)
	account := projectSMSAccount{Provider: c.Provider}
	switch c.Provider {
	case config.SMSProviderTwilio:
		token, err := s.secretVault.Open(projectID, ProjectSecretSMSTwilioAuthToken, c.Twilio.AuthTokenEnc, phone)
		if err != nil {
			return projectSMSAccount{}, err
		}
		account.Twilio = sms.TwilioConfig{AccountSID: c.Twilio.AccountSID, AuthToken: token, From: c.Twilio.From, HTTPClient: s.outboundClient}
	case config.SMSProviderSNS:
		secretKey, err := s.secretVault.Open(projectID, ProjectSecretSMSSNSSecretAccessKey, c.SNS.SecretAccessKeyEnc, phone)
		if err != nil {
			return projectSMSAccount{}, err
		}
		account.SNS = sms.SNSConfig{
			Region: c.SNS.Region, AccessKeyID: c.SNS.AccessKeyID, SecretAccessKey: secretKey, SenderID: c.SNS.SenderID,
			HTTPClient: s.outboundClient,
		}
	case config.SMSProviderAzure:
		connectionString, err := s.secretVault.Open(projectID, ProjectSecretSMSAzureConnectionString, c.Azure.ConnectionStringEnc, phone)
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
		account.Azure = sms.AzureConfig{Endpoint: endpoint, AccessKey: accessKey, From: c.Azure.From, HTTPClient: s.outboundClient}
	}
	return account, nil
}
