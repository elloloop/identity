package service

import (
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/sms"
)

// ProjectPhoneSMSConfig is where the SMS channel of phone verification sends
// from, and the project's own provider account when it has one (ADR-0027). A
// project shares nothing with the host or other projects unless its Source
// says so: its codes go out through the Twilio, SNS or Azure account it
// names, or through the host's, or not at all.
type ProjectPhoneSMSConfig struct {
	// Source is IntegrationSourceProject (the project's own provider
	// account), IntegrationSourceHostDefault (the host's sender, if the host
	// has one) or IntegrationSourceNone. Empty is none: the SMS channel is
	// refused.
	Source string `json:"source"`
	// Provider is the project's own provider: config.SMSProviderTwilio, SNS
	// or Azure, and only the block of the provider chosen is read. local_capture
	// is the host's alone, since it proves no phone.
	Provider string                 `json:"provider"`
	Twilio   ProjectSMSTwilioConfig `json:"twilio"`
	SNS      ProjectSMSSNSConfig    `json:"sns"`
	Azure    ProjectSMSAzureConfig  `json:"azure"`
}

// ProjectSMSTwilioConfig is a project's own Twilio account.
type ProjectSMSTwilioConfig struct {
	// AccountSID is the account's SID: AC and 32 hexadecimal digits.
	AccountSID string `json:"account_sid"`
	// AuthTokenEnc is the auth token, sealed (ProjectSecretVault). It is set
	// only through AdminSetProjectSecret and SetProjectSecret, and no read of
	// the config returns it.
	AuthTokenEnc string `json:"auth_token_enc"`
	// From is the number or messaging service the texts come from.
	From string `json:"from"`
}

// ProjectSMSSNSConfig is a project's own AWS account for SNS.
type ProjectSMSSNSConfig struct {
	// Region is the AWS region SNS is called in, such as us-east-1.
	Region string `json:"region"`
	// AccessKeyID is the IAM access key id. It names the key and is not a
	// secret; its secret half is SecretAccessKeyEnc.
	AccessKeyID string `json:"access_key_id"`
	// SecretAccessKeyEnc is the IAM secret access key, sealed. It is write-only.
	SecretAccessKeyEnc string `json:"secret_access_key_enc"`
	// SenderID is the optional alphanumeric sender id.
	SenderID string `json:"sender_id"`
}

// ProjectSMSAzureConfig is a project's own Azure Communication Services
// resource.
type ProjectSMSAzureConfig struct {
	// ConnectionStringEnc is the resource's connection string, sealed. It is
	// write-only, and it names the endpoint the server calls, which must be a
	// host under sms.AzureEndpointHostSuffix.
	ConnectionStringEnc string `json:"connection_string_enc"`
	// From is the number or sender id the texts come from.
	From string `json:"from"`
}

// smsProviders are the providers a project may bring its own account for.
var smsProviders = []string{config.SMSProviderTwilio, config.SMSProviderSNS, config.SMSProviderAzure}

// source is the project's source for the SMS sender: none when it chose none.
func (c ProjectPhoneSMSConfig) source() string {
	if c.Source == "" {
		return IntegrationSourceNone
	}
	return c.Source
}

// usesProvider reports whether the project sends from its own account at the
// provider, so that the provider's secret is used.
func (c ProjectPhoneSMSConfig) usesProvider(provider string) bool {
	return c.source() == IntegrationSourceProject && c.Provider == provider
}

// validate holds the project's own sender to what a send needs, so a project
// cannot be left half configured: with source "project" the provider, every
// value its account needs and its secret must be there.
func (c ProjectPhoneSMSConfig) validate() error {
	if err := validateIntegrationSource("phone.sms.source", c.Source); err != nil {
		return err
	}
	if c.Provider != "" && !slices.Contains(smsProviders, c.Provider) {
		return fmt.Errorf("%w: phone.sms.provider must be one of %q, %q or %q, got %q",
			ErrInvalidArgument, config.SMSProviderTwilio, config.SMSProviderSNS, config.SMSProviderAzure, c.Provider)
	}
	if err := c.validateShapes(); err != nil {
		return err
	}
	if c.source() != IntegrationSourceProject {
		return nil
	}
	if c.Provider == "" {
		return fmt.Errorf("%w: phone.sms.source %q needs phone.sms.provider", ErrInvalidArgument, IntegrationSourceProject)
	}
	return c.validateComplete()
}

// validateShapes holds each value present to the shape its provider gives it,
// whether or not the provider is the one chosen: a value that cannot be a
// provider's is refused where it is written, not when it is first used. The
// values go into URLs and signed requests, so none is taken on trust.
func (c ProjectPhoneSMSConfig) validateShapes() error {
	checks := []struct {
		path, value string
		check       func(string) error
	}{
		{"phone.sms.twilio.account_sid", c.Twilio.AccountSID, sms.ValidateTwilioAccountSID},
		{"phone.sms.twilio.from", c.Twilio.From, sms.ValidateSender},
		{"phone.sms.sns.region", c.SNS.Region, sms.ValidateAWSRegion},
		{"phone.sms.sns.access_key_id", c.SNS.AccessKeyID, sms.ValidateAWSAccessKeyID},
		{"phone.sms.sns.sender_id", c.SNS.SenderID, sms.ValidateSNSSenderID},
		{"phone.sms.azure.from", c.Azure.From, sms.ValidateSender},
	}
	for _, check := range checks {
		if check.value == "" {
			continue
		}
		if err := check.check(check.value); err != nil {
			return fmt.Errorf("%w: %s %s", ErrInvalidArgument, check.path, err.Error())
		}
	}
	return nil
}

// validateComplete requires everything the chosen provider's send needs.
func (c ProjectPhoneSMSConfig) validateComplete() error {
	var needs []requiredSetting
	switch c.Provider {
	case config.SMSProviderTwilio:
		needs = []requiredSetting{
			{"phone.sms.twilio.account_sid", c.Twilio.AccountSID, false},
			{"phone.sms.twilio.from", c.Twilio.From, false},
			{ProjectSecretSMSTwilioAuthToken, c.Twilio.AuthTokenEnc, true},
		}
	case config.SMSProviderSNS:
		needs = []requiredSetting{
			{"phone.sms.sns.region", c.SNS.Region, false},
			{"phone.sms.sns.access_key_id", c.SNS.AccessKeyID, false},
			{ProjectSecretSMSSNSSecretAccessKey, c.SNS.SecretAccessKeyEnc, true},
		}
	case config.SMSProviderAzure:
		needs = []requiredSetting{
			{"phone.sms.azure.from", c.Azure.From, false},
			{ProjectSecretSMSAzureConnectionString, c.Azure.ConnectionStringEnc, true},
		}
	}
	return refuseMissing("phone.sms.source", IntegrationSourceProject, needs)
}

// requiredSetting is one value a source needs: a plain setting, or a secret
// set with SetProjectSecret.
type requiredSetting struct {
	name   string
	value  string
	secret bool
}

// refuseMissing refuses a source that lacks a value it needs, naming each
// plain setting and, for a secret, the RPC and the name it is set under.
func refuseMissing(sourcePath, source string, needs []requiredSetting) error {
	for _, need := range needs {
		if need.value != "" {
			continue
		}
		if need.secret {
			return fmt.Errorf("%w: %s %q needs the secret, set with AdminSetProjectSecret or SetProjectSecret as %q",
				ErrInvalidArgument, sourcePath, source, need.name)
		}
		return fmt.Errorf("%w: %s %q needs %s", ErrInvalidArgument, sourcePath, source, need.name)
	}
	return nil
}
