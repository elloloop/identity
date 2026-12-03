package service

import (
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/netguard"
)

// The TLS modes of a project's own SMTP server. There is no plain mode: the
// project's credentials and its users' mail do not cross the internet in the
// clear.
const (
	// SMTPTLSModeStartTLS upgrades the connection with STARTTLS (ports 587,
	// 25, 2525). It is the default.
	SMTPTLSModeStartTLS = "starttls"
	// SMTPTLSModeImplicit wraps the connection in TLS from the start (port
	// 465).
	SMTPTLSModeImplicit = "implicit"
)

var smtpTLSModes = []string{SMTPTLSModeStartTLS, SMTPTLSModeImplicit}

// maxSMTPUsernameLen bounds a login name.
const maxSMTPUsernameLen = 256

// ProjectEmailDeliveryConfig says how a project's email leaves the server.
// Like every integration, a project shares nothing with the host by default:
// its Source says whether it sends through its own SMTP server, through the
// host's, or not at all (ADR-0027).
type ProjectEmailDeliveryConfig struct {
	// Disabled stops the project sending any email, whatever its Source.
	Disabled bool `json:"disabled"`
	// Source is IntegrationSourceProject (the project's own SMTP server),
	// IntegrationSourceHostDefault (the host's mail relay, if it has one) or
	// IntegrationSourceNone. Empty is none: a send is refused.
	Source string `json:"source"`
	// SMTP is the project's own server, read with Source "project".
	SMTP ProjectSMTPConfig `json:"smtp,omitzero"`
}

// ProjectSMTPConfig is a project's own outgoing mail server.
type ProjectSMTPConfig struct {
	// Host is the server's DNS name or public IP address, with no port.
	Host string `json:"host"`
	// Port is one of projectSMTPPorts.
	Port int `json:"port"`
	// Username is the login name. Empty sends without authenticating.
	Username string `json:"username"`
	// TLSMode is SMTPTLSModeStartTLS (the default) or SMTPTLSModeImplicit.
	TLSMode string `json:"tls_mode"`
	// From is the address mail is sent from.
	From string `json:"from"`
	// PasswordEnc is the login password, sealed (ProjectSecretVault). It is
	// set only through AdminSetProjectSecret and SetProjectSecret, and no
	// read of the config returns it.
	PasswordEnc string `json:"password_enc"`
}

// source is the project's source for email: none when it chose none.
func (c ProjectEmailDeliveryConfig) source() string {
	if c.Source == "" {
		return IntegrationSourceNone
	}
	return c.Source
}

// tlsMode is the project's TLS mode, with the default applied.
func (s ProjectSMTPConfig) tlsMode() string {
	if s.TLSMode == "" {
		return SMTPTLSModeStartTLS
	}
	return s.TLSMode
}

// validate holds the project's email settings to what a send needs, so a
// project cannot be left half configured: with source "project" the host,
// the port and the from address must be there, and a login name needs its
// password.
func (c ProjectEmailDeliveryConfig) validate() error {
	if err := validateIntegrationSource("email_delivery.source", c.Source); err != nil {
		return err
	}
	if err := c.SMTP.validateShape(); err != nil {
		return err
	}
	if c.source() != IntegrationSourceProject {
		return nil
	}
	smtp := c.SMTP
	switch {
	case smtp.Host == "":
		return fmt.Errorf("%w: email_delivery.source %q needs email_delivery.smtp.host", ErrInvalidArgument, IntegrationSourceProject)
	case smtp.Port == 0:
		return fmt.Errorf("%w: email_delivery.source %q needs email_delivery.smtp.port", ErrInvalidArgument, IntegrationSourceProject)
	case smtp.From == "":
		return fmt.Errorf("%w: email_delivery.source %q needs email_delivery.smtp.from", ErrInvalidArgument, IntegrationSourceProject)
	case smtp.Username != "" && smtp.PasswordEnc == "":
		return fmt.Errorf("%w: email_delivery.smtp.username needs the password, set with AdminSetProjectSecret or SetProjectSecret as %q",
			ErrInvalidArgument, ProjectSecretSMTPPassword)
	case smtp.Username == "" && smtp.PasswordEnc != "":
		return fmt.Errorf("%w: a stored SMTP password needs email_delivery.smtp.username", ErrInvalidArgument)
	}
	return nil
}

// validateShape checks each setting that is present. The host and the port
// are held to the shapes the outbound guard dials (pkg/netguard). It never
// looks at the address behind the host: that belongs to the dial, which sees
// what the name resolves to and applies the operator's allow list.
func (s ProjectSMTPConfig) validateShape() error {
	if s.Host != "" {
		if err := netguard.ValidateHost(s.Host, "email_delivery.smtp.host"); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalidArgument, err.Error())
		}
	}
	if s.Port != 0 {
		if err := netguard.ValidatePort(s.Port, netguard.SMTPPorts, "email_delivery.smtp.port"); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalidArgument, err.Error())
		}
	}
	if s.TLSMode != "" && !slices.Contains(smtpTLSModes, s.TLSMode) {
		return fmt.Errorf("%w: email_delivery.smtp.tls_mode: unknown mode %q (want %q or %q)",
			ErrInvalidArgument, s.TLSMode, SMTPTLSModeStartTLS, SMTPTLSModeImplicit)
	}
	if s.tlsMode() == SMTPTLSModeImplicit && s.Port != 0 && s.Port != 465 {
		return fmt.Errorf("%w: email_delivery.smtp.tls_mode %q is for port 465", ErrInvalidArgument, SMTPTLSModeImplicit)
	}
	if s.Port == 465 && s.tlsMode() != SMTPTLSModeImplicit {
		return fmt.Errorf("%w: email_delivery.smtp.port 465 is implicit TLS: set email_delivery.smtp.tls_mode to %q", ErrInvalidArgument, SMTPTLSModeImplicit)
	}
	if len(s.Username) > maxSMTPUsernameLen || strings.ContainsFunc(s.Username, unicode.IsControl) || s.Username != strings.TrimSpace(s.Username) {
		return fmt.Errorf("%w: email_delivery.smtp.username must be at most %d bytes with no surrounding space or control characters",
			ErrInvalidArgument, maxSMTPUsernameLen)
	}
	if s.From != "" && !validFromAddress(s.From) {
		return fmt.Errorf("%w: email_delivery.smtp.from must be one email address, such as no-reply@example.com", ErrInvalidArgument)
	}
	return nil
}

// validFromAddress reports whether from is a single plain address.
func validFromAddress(from string) bool {
	if strings.ContainsFunc(from, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == '<' || r == '>' || r == ','
	}) {
		return false
	}
	_, ok := emailaddr.Mailbox(from)
	return ok
}
