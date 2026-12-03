package service

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/elloloop/identity/pkg/emailaddr"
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

// projectSMTPPorts are the ports a project's own SMTP server may use: the
// relay, implicit-TLS submission, STARTTLS submission and the alternative
// submission port some providers offer where 25 is blocked.
var projectSMTPPorts = []int{25, 465, 587, 2525}

const (
	// maxSMTPHostLen is the longest DNS name.
	maxSMTPHostLen = 253
	// maxSMTPUsernameLen bounds a login name.
	maxSMTPUsernameLen = 256
)

// ProjectSMTPPolicy says whether this server can let a project name its own
// SMTP server. A host a project names is untrusted: the connection to it
// must go through a dialer that refuses addresses the server must not reach,
// so without one a project's own server is refused, at save time and at send
// time, and only the host's relay sends.
type ProjectSMTPPolicy struct {
	// Guarded says the transport's dialer refuses such addresses.
	Guarded bool
}

// refuse refuses a write that selects, or changes, a project's own SMTP
// server on a server that cannot guard the connection to it. A config that
// does not touch the project's email settings is not refused.
func (p ProjectSMTPPolicy) refuse(current, next ProjectConfig) error {
	if p.Guarded || next.EmailDelivery.source() != IntegrationSourceProject || current.EmailDelivery == next.EmailDelivery {
		return nil
	}
	return fmt.Errorf("%w: email_delivery.source %q is unavailable: this server has no outbound address guard for a project's own SMTP host, "+
		"so only %q can send until the operator configures one", ErrInvalidArgument, IntegrationSourceProject, IntegrationSourceHostDefault)
}

// refuseStored is refuse for the two stored configs a write moves between. A
// current config that does not parse, which an operator's replacement exists
// to repair, counts as one that selects nothing.
func (p ProjectSMTPPolicy) refuseStored(current, next string) error {
	if p.Guarded {
		return nil
	}
	before, err := parseStoredConfig(current)
	if err != nil {
		before = ProjectConfig{}
	}
	after, err := parseStoredConfig(next)
	if err != nil {
		return err
	}
	return p.refuse(before, after)
}

// localNameSuffixes are DNS names that only ever name something on the
// server's own network.
var localNameSuffixes = []string{".localhost", ".local", ".internal", ".lan", ".home.arpa"}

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

// validateShape checks each setting that is present. It never looks at the
// address behind the host: that belongs to the dial, which sees what the name
// resolves to.
func (s ProjectSMTPConfig) validateShape() error {
	if s.Host != "" {
		if err := validateSMTPHost(s.Host); err != nil {
			return err
		}
	}
	if s.Port != 0 && !slices.Contains(projectSMTPPorts, s.Port) {
		return fmt.Errorf("%w: email_delivery.smtp.port must be one of %v", ErrInvalidArgument, projectSMTPPorts)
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

// validateSMTPHost checks that host names a server the project could own: a
// bare DNS name or public IP address, with no scheme, port, path or
// credentials, that is not plainly something on the server's own network.
// The dial repeats the address check on what the name resolves to; this one
// keeps an obviously internal host out of the stored config.
func validateSMTPHost(host string) error {
	const field = "email_delivery.smtp.host"
	if len(host) > maxSMTPHostLen || host != strings.TrimSpace(host) || host != strings.ToLower(host) {
		return fmt.Errorf("%w: %s must be a lower-case host name or IP address of at most %d bytes", ErrInvalidArgument, field, maxSMTPHostLen)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
			return fmt.Errorf("%w: %s must be a public address", ErrInvalidArgument, field)
		}
		return nil
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 || host == "localhost" {
		return fmt.Errorf("%w: %s must be a full host name such as smtp.example.com", ErrInvalidArgument, field)
	}
	for _, label := range labels {
		if !validDNSLabel(label) {
			return fmt.Errorf("%w: %s must be a plain host name such as smtp.example.com, with no scheme, port, path or credentials", ErrInvalidArgument, field)
		}
	}
	for _, suffix := range localNameSuffixes {
		if strings.HasSuffix(host, suffix) {
			return fmt.Errorf("%w: %s must be a public host name", ErrInvalidArgument, field)
		}
	}
	return nil
}

// validDNSLabel reports whether label is a letter-digit-hyphen DNS label of
// at most 63 bytes that does not start or end with a hyphen.
func validDNSLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, r := range label {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}
