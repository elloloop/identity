package service

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// Delivery channels of a phone verification code, as named in a project's
// phone.channels.
const (
	// PhoneChannelSMS texts the code through the SMS provider account
	// phone.sms.source chooses.
	PhoneChannelSMS = "sms"
	// PhoneChannelMessage sends the code as a messaging-app template
	// message, from the sender phone.whatsapp.source chooses.
	PhoneChannelMessage = "message"
)

// phoneChannels are the delivery channels phone.channels takes.
var phoneChannels = []string{PhoneChannelSMS, PhoneChannelMessage}

// maxPhoneMessageTemplateLen bounds a template's name and language code.
const maxPhoneMessageTemplateLen = 128

// maxPhoneReassignAfterSeconds bounds phone.reassign_after_seconds at ten
// years (of 365 days). A longer wait is never in practice, and the bound
// keeps the reassignment time's arithmetic far inside int64.
const maxPhoneReassignAfterSeconds = 10 * 365 * 24 * 60 * 60

// ProjectPhoneConfig is a project's policy for phone verification. The zero
// value leaves verification on, codes go by SMS, a number may sit on any
// number of accounts, and every calling code is accepted, but no channel has a
// sender until the project chooses where it comes from (phone.sms.source,
// phone.whatsapp.source): a project shares no sender with the host by
// default. A project can only narrow that: it cannot turn on a channel it has
// no sender for.
type ProjectPhoneConfig struct {
	// Enabled, when false, turns phone verification off for this project in
	// a deployment that has it on. Unset follows the deployment. True
	// changes nothing: a project cannot verify phones without a sender.
	Enabled *bool `json:"enabled,omitempty"`
	// Unique keeps a verified number on one account of the project: a
	// number another account holds is refused (ErrPhoneNumberTaken) until
	// that account removes it, or until ReassignAfterSeconds has passed.
	Unique bool `json:"unique"`
	// ReassignAfterSeconds lets a number move to another account that
	// proves it, this long after its holder verified it: carriers hand a
	// number its owner gave up to someone else. 0 (the default) means a
	// number moves only once released; at most 315360000 (ten years). Only
	// valid with Unique.
	ReassignAfterSeconds int64 `json:"reassign_after_seconds"`
	// AllowedCallingCodes limits the numbers a code is sent to and stored
	// for to these country calling codes, as digits without the '+' ("1",
	// "44", "91"; one code can cover several countries). Empty accepts every
	// code.
	AllowedCallingCodes []string `json:"allowed_calling_codes"`
	// Channels is the order in which the delivery channels are tried:
	// PhoneChannelSMS and PhoneChannelMessage. The first one the deployment
	// has a sender for and that accepts the message wins. Empty means SMS
	// only; a channel left out is never used.
	Channels []string `json:"channels"`
	// MessageTemplate and MessageLanguage name the template the message
	// channel sends, as registered with the provider; its one placeholder is
	// the code. MessageTemplate is required when Channels lists the message
	// channel, and MessageLanguage too for a project's own sender: it shares
	// nothing with the host, so the host's language is not its to use.
	MessageTemplate string `json:"message_template"`
	MessageLanguage string `json:"message_language"`
	// WhatsApp says whose WhatsApp number the message channel sends from.
	WhatsApp ProjectPhoneWhatsAppConfig `json:"whatsapp,omitzero"`
	// SMS says whose SMS provider account the sms channel sends from.
	SMS ProjectPhoneSMSConfig `json:"sms,omitzero"`
}

// ProjectPhoneWhatsAppConfig is where the message channel's WhatsApp sender
// comes from, and the project's own sender when it has one. A project shares
// nothing with the host or other projects unless its Source says so.
type ProjectPhoneWhatsAppConfig struct {
	// Source is IntegrationSourceProject (the project's own number and
	// access token), IntegrationSourceHostDefault (the host's sender, if the
	// host has one) or IntegrationSourceNone. Empty is none: the message
	// channel is refused.
	Source string `json:"source"`
	// PhoneNumberID is the id of the project's WhatsApp Business phone
	// number, as WhatsApp Manager shows it (digits), not the number itself.
	// Read only with Source "project".
	PhoneNumberID string `json:"phone_number_id"`
	// CodeButton says the project's template has a one-time-password (copy
	// code) button, so each send gives the button the code too. Read only
	// with Source "project".
	CodeButton bool `json:"code_button"`
	// AccessTokenEnc is the access token, sealed (ProjectSecretVault). It is
	// set only through AdminSetProjectSecret and SetProjectSecret, and no
	// read of the config returns it.
	AccessTokenEnc string `json:"access_token_enc"`
}

// source is the project's source for the sender: none when it chose none.
func (w ProjectPhoneWhatsAppConfig) source() string {
	if w.Source == "" {
		return IntegrationSourceNone
	}
	return w.Source
}

// validate holds the project's own sender to what a send needs, so a
// project cannot be left half configured: with source "project" both the
// number id and the access token must be there.
func (w ProjectPhoneWhatsAppConfig) validate() error {
	if err := validateIntegrationSource("phone.whatsapp.source", w.Source); err != nil {
		return err
	}
	if w.PhoneNumberID != "" && strings.Trim(w.PhoneNumberID, "0123456789") != "" {
		return fmt.Errorf("%w: phone.whatsapp.phone_number_id must be the id WhatsApp Manager shows, digits only, not the number itself",
			ErrInvalidArgument)
	}
	if w.source() != IntegrationSourceProject {
		return nil
	}
	if w.PhoneNumberID == "" {
		return fmt.Errorf("%w: phone.whatsapp.source %q needs phone.whatsapp.phone_number_id", ErrInvalidArgument, IntegrationSourceProject)
	}
	if w.AccessTokenEnc == "" {
		return fmt.Errorf("%w: phone.whatsapp.source %q needs the access token, set with AdminSetProjectSecret or SetProjectSecret as %q",
			ErrInvalidArgument, IntegrationSourceProject, ProjectSecretWhatsAppAccessToken)
	}
	return nil
}

func (c ProjectPhoneConfig) validate() error {
	if c.ReassignAfterSeconds < 0 || c.ReassignAfterSeconds > maxPhoneReassignAfterSeconds {
		return fmt.Errorf("%w: phone.reassign_after_seconds must be between 0 and %d (ten years; 0 never reassigns)",
			ErrInvalidArgument, maxPhoneReassignAfterSeconds)
	}
	if c.ReassignAfterSeconds > 0 && !c.Unique {
		return fmt.Errorf("%w: phone.reassign_after_seconds needs phone.unique", ErrInvalidArgument)
	}
	if err := validateCallingCodes("phone.allowed_calling_codes", c.AllowedCallingCodes); err != nil {
		return err
	}
	seen := map[string]struct{}{}
	for _, ch := range c.Channels {
		if !slices.Contains(phoneChannels, ch) {
			return fmt.Errorf("%w: phone.channels: unknown channel %q (want %q or %q)",
				ErrInvalidArgument, ch, PhoneChannelSMS, PhoneChannelMessage)
		}
		if _, dup := seen[ch]; dup {
			return fmt.Errorf("%w: phone.channels lists %q twice", ErrInvalidArgument, ch)
		}
		seen[ch] = struct{}{}
	}
	for field, v := range map[string]string{"phone.message_template": c.MessageTemplate, "phone.message_language": c.MessageLanguage} {
		if v != strings.TrimSpace(v) || len(v) > maxPhoneMessageTemplateLen {
			return fmt.Errorf("%w: %s must have no surrounding space and be at most %d bytes",
				ErrInvalidArgument, field, maxPhoneMessageTemplateLen)
		}
	}
	if _, message := seen[PhoneChannelMessage]; message && c.MessageTemplate == "" {
		return fmt.Errorf("%w: phone.channels lists %q, which needs phone.message_template", ErrInvalidArgument, PhoneChannelMessage)
	}
	if _, message := seen[PhoneChannelMessage]; message && c.WhatsApp.source() == IntegrationSourceProject && c.MessageLanguage == "" {
		return fmt.Errorf("%w: phone.channels lists %q with phone.whatsapp.source %q, which needs phone.message_language: "+
			"a project's own sender does not use the server's language", ErrInvalidArgument, PhoneChannelMessage, IntegrationSourceProject)
	}
	if err := c.WhatsApp.validate(); err != nil {
		return err
	}
	return c.SMS.validate()
}

// validateCallingCodes checks each entry is a country calling code: one to
// three digits, not starting with 0, with no '+' and no repeats.
func validateCallingCodes(field string, codes []string) error {
	seen := map[string]struct{}{}
	for _, code := range codes {
		if len(code) < 1 || len(code) > 3 || code[0] == '0' || strings.Trim(code, "0123456789") != "" {
			return fmt.Errorf("%w: %s: %q is not a country calling code (1 to 3 digits, no '+')", ErrInvalidArgument, field, code)
		}
		if _, dup := seen[code]; dup {
			return fmt.Errorf("%w: %s lists %q twice", ErrInvalidArgument, field, code)
		}
		seen[code] = struct{}{}
	}
	return nil
}

// hasCallingCode reports whether the E.164 number phone starts with one of
// codes. Calling codes are prefix-free, so a prefix match is the country
// match. An empty list matches every number.
func hasCallingCode(phone string, codes []string) bool {
	if len(codes) == 0 {
		return true
	}
	for _, code := range codes {
		if strings.HasPrefix(phone, "+"+code) {
			return true
		}
	}
	return false
}

// off reports whether the project switched phone verification off.
func (c ProjectPhoneConfig) off() bool { return c.Enabled != nil && !*c.Enabled }

// channels is the delivery order, SMS alone when the project names none.
func (c ProjectPhoneConfig) channels() []string {
	if len(c.Channels) == 0 {
		return []string{PhoneChannelSMS}
	}
	return c.Channels
}

// takeOverBefore is the claim time before which another account's claim on
// a number is old enough to move at nowMs; 0 when no claim ever is. The wait
// is clamped to its bound, so a value validate would refuse can never wrap
// the subtraction into "every claim is old enough".
func (c ProjectPhoneConfig) takeOverBefore(nowMs int64) int64 {
	if c.ReassignAfterSeconds <= 0 {
		return 0
	}
	return nowMs - min(c.ReassignAfterSeconds, maxPhoneReassignAfterSeconds)*1000 + 1
}

// phoneConfig is the request's project's phone policy, the zero policy when
// the request carries no project scope, with the senders resolved for the
// project (sourceForProject): a project of the host's own that uses a sender
// and chose no source for it takes the host's.
func (s *AuthService) phoneConfig(ctx context.Context) ProjectPhoneConfig {
	var policy ProjectPhoneConfig
	if scope := ProjectScopeFromContext(ctx); scope != nil {
		policy = scope.Phone
	}
	projectID := s.projectID(ctx)
	policy.WhatsApp.Source = sourceForProject(s.cfg, projectID, policy.WhatsApp.Source, policy.usesMessageChannel())
	policy.SMS.Source = sourceForProject(s.cfg, projectID, policy.SMS.Source, policy.usesSMS())
	return policy
}

// usesMessageChannel reports whether the project lists the message channel.
func (c ProjectPhoneConfig) usesMessageChannel() bool {
	return slices.Contains(c.Channels, PhoneChannelMessage)
}

// usesSMS reports whether the project texts codes: phone verification is on
// and its channels list SMS, which is where they start.
func (c ProjectPhoneConfig) usesSMS() bool {
	return !c.off() && slices.Contains(c.channels(), PhoneChannelSMS)
}

// phoneSatisfies reports whether user's verified phone meets a login
// policy's phone rule.
func phoneSatisfies(user *User, p *LoginPolicy) bool {
	if !user.PhoneVerified || user.PhoneNumber == "" {
		return false
	}
	return hasCallingCode(user.PhoneNumber, p.PhoneCallingCodes)
}
