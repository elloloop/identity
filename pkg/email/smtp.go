package email

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// SMTPConfig configures an SMTP transport. The zero value is not valid; use
// NewSMTP.
type SMTPConfig struct {
	// Host is the SMTP server hostname (e.g. "smtp.gmail.com").
	Host string

	// Port is the SMTP server port. Common values:
	//   25  - plain (dev / on-prem only).
	//   587 - submission with STARTTLS upgrade.
	//   465 - implicit TLS (a.k.a. SMTPS).
	Port int

	// User and Pass are credentials for PLAIN auth. If User is empty, no auth
	// is attempted.
	User string
	Pass string

	// From is the default From address used when Message.From is empty.
	From string

	// TLS enables implicit TLS on dial (use with port 465).
	TLS bool

	// StartTLS issues a STARTTLS upgrade after EHLO (use with port 587).
	StartTLS bool

	// InsecureSkipVerify disables TLS certificate verification. ONLY use this
	// in tests against self-signed servers; never enable it in production.
	InsecureSkipVerify bool

	// DialTimeout caps how long Dial may block. Defaults to 10s.
	DialTimeout time.Duration

	// Dialer opens the connection. Nil dials the host directly. A transport
	// built for a host a project supplied gets a Dialer that refuses
	// addresses the server must not reach, so no project can aim the
	// server's connections at its own network.
	Dialer Dialer
}

// Dialer opens the connection to an SMTP server. With a non-nil tlsConfig it
// returns the connection already wrapped in TLS (implicit TLS); with nil it
// returns a plain one, for the caller to upgrade with STARTTLS.
type Dialer interface {
	DialSMTP(ctx context.Context, host string, port int, tlsConfig *tls.Config) (net.Conn, error)
}

// netDialer is the Dialer for a host the operator named: a direct dial.
type netDialer struct{ timeout time.Duration }

func (d netDialer) DialSMTP(ctx context.Context, host string, port int, tlsConfig *tls.Config) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: d.timeout}
	if dl, ok := ctx.Deadline(); ok {
		dialer.Deadline = dl
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil || tlsConfig == nil {
		return conn, err
	}
	tlsConn := tls.Client(conn, tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

type smtpTransport struct {
	cfg SMTPConfig
}

// NewSMTP builds an SMTP transport from cfg.
func NewSMTP(cfg SMTPConfig) (Transport, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, fmt.Errorf("%w: smtp host is required", ErrTransport)
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("%w: smtp port %d out of range", ErrTransport, cfg.Port)
	}
	if cfg.TLS && cfg.StartTLS {
		return nil, fmt.Errorf("%w: TLS and StartTLS are mutually exclusive", ErrTransport)
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	return &smtpTransport{cfg: cfg}, nil
}

func (s *smtpTransport) Send(ctx context.Context, m Message) error {
	if m.From == "" {
		m.From = s.cfg.From
	}
	if err := m.Validate(); err != nil {
		return err
	}

	// Run the blocking SMTP exchange in a goroutine so we can honor ctx.
	var taken atomic.Bool
	done := make(chan error, 1)
	go func() {
		done <- s.send(ctx, m, &taken)
	}()

	select {
	case <-ctx.Done():
		if taken.Load() {
			return nil
		}
		return fmt.Errorf("%w: %w", ErrTransport, ctx.Err())
	case err := <-done:
		return err
	}
}

// send is one exchange with the server. It sets taken as soon as the server has
// accepted the message: from then on nothing that goes wrong is an error, as
// the caller would send the message a second time.
func (s *smtpTransport) send(ctx context.Context, m Message, taken *atomic.Bool) error {
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))

	tlsCfg := &tls.Config{
		ServerName:         s.cfg.Host,
		InsecureSkipVerify: s.cfg.InsecureSkipVerify, //nolint:gosec // honored only when explicitly opted in
		MinVersion:         tls.VersionTLS12,
	}
	// Implicit TLS is wrapped by the dialer; STARTTLS is upgraded below.
	var dialTLS *tls.Config
	if s.cfg.TLS {
		dialTLS = tlsCfg
	}
	dialer := s.cfg.Dialer
	if dialer == nil {
		dialer = netDialer{timeout: s.cfg.DialTimeout}
	}
	conn, err := dialer.DialSMTP(ctx, s.cfg.Host, s.cfg.Port, dialTLS)
	if err != nil {
		return fmt.Errorf("%w: dial %s: %w", ErrTransport, addr, err)
	}

	// Apply ctx deadline to the underlying conn so reads/writes don't hang
	// past the caller's deadline.
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	c, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("%w: smtp handshake: %w", ErrTransport, err)
	}
	defer func() { _ = c.Close() }()

	if err := c.Hello(localHostname()); err != nil {
		return fmt.Errorf("%w: EHLO: %w", ErrTransport, err)
	}

	if s.cfg.StartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("%w: server does not advertise STARTTLS", ErrTransport)
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("%w: STARTTLS: %w", ErrTransport, err)
		}
	}

	if s.cfg.User != "" {
		auth, err := selectAuth(c, s.cfg.Host, s.cfg.User, s.cfg.Pass)
		if err != nil {
			return fmt.Errorf("%w: auth: %w", ErrTransport, err)
		}
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("%w: auth: %w", ErrTransport, err)
		}
	}

	from, _ := mailboxOf(m.From)
	if err := c.Mail(from); err != nil {
		return fmt.Errorf("%w: MAIL FROM: %w", ErrTransport, err)
	}
	to, _ := mailboxOf(m.To)
	if err := c.Rcpt(to); err != nil {
		if saysNoMailbox(err) {
			return fmt.Errorf("%w: %w: RCPT TO: %w", ErrTransport, ErrNoMailbox, err)
		}
		return fmt.Errorf("%w: RCPT TO: %w", ErrTransport, err)
	}

	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("%w: DATA: %w", ErrTransport, err)
	}
	if _, err := w.Write(buildBody(m)); err != nil {
		_ = w.Close()
		return fmt.Errorf("%w: write body: %w", ErrTransport, err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("%w: close body: %w", ErrTransport, err)
	}
	taken.Store(true)

	// Many servers close the connection abruptly on QUIT.
	_ = c.Quit()
	return nil
}

// enhancedCode is the status code of RFC 3463 a reply may begin with.
var enhancedCode = regexp.MustCompile(`^[245]\.\d{1,3}\.\d{1,3}`)

// noMailboxCodes are the enhanced codes that say the address itself cannot
// take mail: no such mailbox, no such host, an address that is not one, one
// that moved away, a domain that takes no mail, and a mailbox that is switched
// off.
var noMailboxCodes = []string{"5.1.1", "5.1.2", "5.1.3", "5.1.6", "5.1.10", "5.2.1"}

// saysNoMailbox reports whether err is the server's word that the recipient's
// address does not exist. An enhanced code decides where there is one, as a
// 550 with 5.7.1 and the like refuses the sender and not the address.
func saysNoMailbox(err error) bool {
	var reply *textproto.Error
	if !errors.As(err, &reply) || reply.Code < 500 {
		return false
	}
	if code := enhancedCode.FindString(reply.Msg); code != "" {
		return slices.Contains(noMailboxCodes, code)
	}
	return reply.Code == 550 || reply.Code == 551 || reply.Code == 553
}

// selectAuth picks an smtp.Auth implementation based on the AUTH mechanisms
// the server advertised in its (post-STARTTLS) EHLO response. PLAIN is
// preferred when available — it's atomic (one round trip) and is the Go
// stdlib's well-tested path. LOGIN is used as a fallback for relays like
// Azure Communication Services Email, which advertise only AUTH LOGIN.
func selectAuth(c *smtp.Client, host, user, pass string) (smtp.Auth, error) {
	ok, params := c.Extension("AUTH")
	if !ok {
		return nil, errors.New("server does not advertise AUTH")
	}
	mechs := strings.Fields(strings.ToUpper(params))
	has := func(m string) bool {
		for _, x := range mechs {
			if x == m {
				return true
			}
		}
		return false
	}
	switch {
	case has("PLAIN"):
		return smtp.PlainAuth("", user, pass, host), nil
	case has("LOGIN"):
		return &loginAuth{user: user, pass: pass, host: host}, nil
	default:
		return nil, fmt.Errorf("no supported AUTH mechanism (server offers: %q)", params)
	}
}

// loginAuth implements the SASL LOGIN mechanism, which is not in the Go
// standard library. Some relays (notably Azure Communication Services Email)
// accept only AUTH LOGIN, so we ship our own.
//
// The mechanism is a simple two-step challenge: the server prompts for the
// username, then the password, each base64-encoded. We track state by step
// rather than parsing the prompt text, since servers send different strings
// ("Username:", "User Name", localized variants, …).
type loginAuth struct {
	user, pass, host string
	step             int
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	// Mirror smtp.PlainAuth's safety checks. Don't send credentials over an
	// unencrypted connection unless the server explicitly advertised LOGIN
	// on the plaintext channel (in which case the operator is opting in,
	// e.g. for a localhost dev relay).
	if !server.TLS {
		advertised := false
		for _, m := range server.Auth {
			// SMTP AUTH mechanism names are case-insensitive (RFC 4954),
			// and net/smtp.Client preserves whatever case the server sent.
			// selectAuth itself uppercases before matching; mirror that
			// here so a server advertising `login` (lowercase) on a
			// plaintext channel isn't treated as "not advertised".
			if strings.EqualFold(m, "LOGIN") {
				advertised = true
				break
			}
		}
		if !advertised {
			return "", nil, errors.New("unencrypted connection")
		}
	}
	if server.Name != a.host {
		return "", nil, errors.New("wrong host name")
	}
	a.step = 0
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.user), nil
	case 2:
		return []byte(a.pass), nil
	default:
		return nil, fmt.Errorf("unexpected LOGIN challenge: %q", fromServer)
	}
}

// localHostname is the value sent in EHLO. We default to "localhost" because
// some hosts return a name that fails strict reverse-DNS validation and
// upstream servers may reject the EHLO.
func localHostname() string { return "localhost" }

// partBoundary parts a message that has both a text and an HTML part. Both are
// written as quoted-printable, which never holds "=_", so no part can close
// itself and open one of its own, whatever a person chose as their name.
const partBoundary = "----=_Part_email_pkg_boundary"

// maxEncodedLine is how long a header line that holds an encoded word may be
// (RFC 2047).
const maxEncodedLine = 76

// subjectHeader is subject as the Subject header holds it: as it is where it is
// ASCII, and as encoded words, one to a line, where it is not.
func subjectHeader(subject string) string {
	encoded := mime.QEncoding.Encode("utf-8", subject)
	if encoded == subject {
		return subject
	}
	// An encoded word holds no space, so each space is between two of them.
	first, _, _ := strings.Cut(encoded, " ")
	lines := strings.ReplaceAll(encoded, " ", "\r\n ")
	if len("Subject: ")+len(first) > maxEncodedLine {
		return "\r\n " + lines
	}
	return lines
}

// addressHeader is address as From and Reply-To hold it: as it is where it is
// bare, and with its name quoted or encoded where it has one.
func addressHeader(address string) string {
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Name == "" {
		return address
	}
	return parsed.String()
}

// messageID is the Message-ID header of a message from an address, or "" where
// there is no address to take the domain from.
func messageID(id, from string) string {
	address, ok := mailboxOf(from)
	if !ok {
		return ""
	}
	return "<" + id + address[strings.LastIndex(address, "@"):] + ">"
}

// writeHeader writes one header line, or nothing where the value is empty.
func writeHeader(b *strings.Builder, name, value string) {
	if value == "" {
		return
	}
	b.WriteString(name + ": " + value + "\r\n")
}

// buildBody renders the RFC 5322 message body. If both HTML and Text are
// provided, a multipart/alternative is built; otherwise a single-part body is
// emitted with the matching Content-Type.
func buildBody(m Message) []byte {
	var b strings.Builder
	writeHeader(&b, "From", addressHeader(m.From))
	writeHeader(&b, "To", m.To)
	writeHeader(&b, "Subject", subjectHeader(m.Subject))
	writeHeader(&b, "Date", time.Now().UTC().Format(time.RFC1123Z))
	writeHeader(&b, "Reply-To", addressHeader(strings.TrimSpace(m.ReplyTo)))
	if m.ID != "" {
		writeHeader(&b, "Message-ID", messageID(m.ID, m.From))
		// Some relays write a Message-ID of their own, and hand this one back
		// with their report.
		writeHeader(&b, "X-Message-ID", m.ID)
		// Nobody's holiday answer comes back to a message a machine wrote.
		writeHeader(&b, "Auto-Submitted", "auto-generated")
	}
	writeHeader(&b, "X-Message-Kind", m.Kind)
	writeHeader(&b, "Content-Language", m.Language)
	writeHeader(&b, "MIME-Version", "1.0")

	hasHTML := strings.TrimSpace(m.HTML) != ""
	hasText := strings.TrimSpace(m.Text) != ""

	switch {
	case hasHTML && hasText:
		writeHeader(&b, "Content-Type", `multipart/alternative; boundary="`+partBoundary+`"`)
		b.WriteString("\r\n--" + partBoundary + "\r\n")
		writePart(&b, "text/plain", m.Text)
		b.WriteString("\r\n--" + partBoundary + "\r\n")
		writePart(&b, "text/html", m.HTML)
		b.WriteString("\r\n--" + partBoundary + "--\r\n")
	case hasHTML:
		writePart(&b, "text/html", m.HTML)
	default:
		writePart(&b, "text/plain", m.Text)
	}
	return []byte(b.String())
}

// writePart writes the headers of one body and the body, as quoted-printable:
// it may hold letters outside ASCII and lines longer than a server has to take,
// and a server that changes either on the way breaks the signature.
func writePart(b *strings.Builder, contentType, body string) {
	writeHeader(b, "Content-Type", contentType+"; charset=UTF-8")
	writeHeader(b, "Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(b)
	_, _ = w.Write([]byte(body)) // A strings.Builder takes every write.
	_ = w.Close()
}
