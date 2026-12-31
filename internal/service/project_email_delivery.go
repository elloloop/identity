package service

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
)

var ErrEmailDeliveryDisabled = errors.New("email_delivery_disabled: this project does not send email")

// The reasons a project's email is refused. They are the values of the
// "reason" detail of project_delivery_refused.
const (
	emailRefusedSourceNone         = "source_none"
	emailRefusedHostDefaultMissing = "host_default_unavailable"
	emailRefusedProjectSecret      = "project_secret_unavailable"
	emailRefusedUnguarded          = "smtp_unguarded"
	emailRefusedBusy               = "smtp_busy"
)

const (
	// projectSMTPSendSlots is how many sends one project's own SMTP server may
	// hold at once, so a server that stalls does not take what sends every
	// other project's mail.
	projectSMTPSendSlots = 4
	// projectSMTPSendTimeout caps one send to a project's own server. The
	// operator's relay keeps the longer deadline of the caller: a project's
	// server is not one the operator chose.
	projectSMTPSendTimeout = 10 * time.Second
)

// emailIntegration names the project's email in the audit trail.
const emailIntegration = "email_delivery"

// off reports whether the project sends no email at all: it switched email
// off, or it has no source for it (none, the default). It says nothing of
// whether the source it chose works; the send itself checks that.
func (c ProjectEmailDeliveryConfig) off() bool {
	return c.Disabled || c.source() == IntegrationSourceNone
}

// resolvedFor is the email settings with the source resolved for the project
// (sourceForProject): a project of the host's own that sends email and chose
// no source sends through the host's relay, like the host's other settings;
// every other project's empty source stays none. cfg is the server's
// configuration; nil names no project as the host's.
func (c ProjectEmailDeliveryConfig) resolvedFor(cfg *config.Config, projectID string) ProjectEmailDeliveryConfig {
	c.Source = sourceForProject(cfg, projectID, c.Source, !c.Disabled)
	return c
}

// projectEmailDeliveryConfig is the project's email settings, resolved for the
// project, as the request carries them, or as the store holds them now when it
// is given one.
func projectEmailDeliveryConfig(ctx context.Context, cfg *config.Config, defaultProjectID string, projects ActiveProjectStore) (ProjectEmailDeliveryConfig, error) {
	projectID := requestProjectID(ctx, defaultProjectID)
	var stored ProjectEmailDeliveryConfig
	if projects == nil {
		if scope := ProjectScopeFromContext(ctx); scope != nil {
			stored = scope.EmailDelivery
		}
		return stored.resolvedFor(cfg, projectID), nil
	}
	project, err := projects.ActiveProjectByID(ctx, projectID)
	if err != nil || project == nil || project.ID != projectID {
		return ProjectEmailDeliveryConfig{}, fmt.Errorf("%w: project email policy unavailable", ErrUnavailable)
	}
	return project.EmailDelivery.resolvedFor(cfg, projectID), nil
}

func projectEmailDeliveryDisabled(ctx context.Context, cfg *config.Config, defaultProjectID string, projects ActiveProjectStore) (bool, error) {
	delivery, err := projectEmailDeliveryConfig(ctx, cfg, defaultProjectID, projects)
	if err != nil {
		return false, err
	}
	return delivery.off(), nil
}

func requireProjectEmailDelivery(ctx context.Context, cfg *config.Config, defaultProjectID string, projects ActiveProjectStore) error {
	disabled, err := projectEmailDeliveryDisabled(ctx, cfg, defaultProjectID, projects)
	if err != nil {
		return err
	}
	if disabled {
		return ErrEmailDeliveryDisabled
	}
	return nil
}

func (s *AuthService) ProjectEmailDeliveryDisabled(ctx context.Context) (bool, error) {
	return projectEmailDeliveryDisabled(ctx, s.cfg, s.cfg.DefaultProjectID, s.activeProjects)
}

func (s *AuthService) requireEmailDelivery(ctx context.Context) error {
	scope := ProjectScopeFromContext(ctx)
	if resolved, ok := ctx.Value(resolvedProjectPolicyKey{}).(string); ok && scope != nil && resolved == scope.ProjectID {
		if scope.EmailDelivery.resolvedFor(s.cfg, scope.ProjectID).off() {
			return ErrEmailDeliveryDisabled
		}
		return nil
	}
	return requireProjectEmailDelivery(ctx, s.cfg, s.cfg.DefaultProjectID, s.activeProjects)
}

// ProjectMailTransportDeps is what the transport that sends a project's email
// is built from.
type ProjectMailTransportDeps struct {
	// Config is the server's configuration, which names the projects of the
	// host's own (sourceForProject). Nil names none.
	Config *config.Config
	// Host is the host's mail relay, used by projects whose source is
	// host_default. HostDelivers says it really delivers: a host with no
	// relay has a log-only one, which a project's host default must not
	// count as sending.
	Host         email.Transport
	HostDelivers bool
	// DefaultProjectID names the project of a request that carries none.
	DefaultProjectID string
	// Projects is read at each send for the project's current settings.
	Projects ActiveProjectStore
	// Vault opens a project's own SMTP password.
	Vault *ProjectSecretVault
	// Dialer opens the connection to a project's own SMTP server and must
	// refuse addresses the server must not reach. Nil refuses every project's
	// own server: only the host's relay sends.
	Dialer email.Dialer
	// Audit records each refusal. Nil records none.
	Audit  *audit.Logger
	Logger *zap.Logger
}

type projectMailTransport struct {
	deps     ProjectMailTransportDeps
	refusals *keyCooldown
	nowMs    func() int64
	// newSMTP builds the transport of a project's own server, the one place
	// a send leaves the process for it.
	newSMTP func(email.SMTPConfig) (email.Transport, error)
	// serverSlots gives each project's own server its own share of sends in
	// flight, and sendTimeout bounds each.
	serverSlots *keyedSlots
	sendTimeout time.Duration
}

// NewProjectMailTransport returns the transport every email of the server
// goes out through. The project's source decides where a message is sent,
// and nothing else does: none refuses, host_default sends through the host's
// relay or refuses where it has none, and project sends through the
// project's own SMTP server or refuses where its settings are incomplete or
// its password cannot be read. A refusal never falls back to another source.
// One case leaves a project's own server aside: a message under the server's
// own address (message.FromServer) goes through the host's relay.
// Policy is read at the last handoff so delayed sends cannot use a stale
// request snapshot, and a failed lookup must never fall back to the shared
// relay. Whose server a send would go through can be asked without sending
// (message.Mail.Route).
func NewProjectMailTransport(deps ProjectMailTransportDeps) message.Mail {
	if deps.Logger == nil {
		deps.Logger = zap.NewNop()
	}
	return &projectMailTransport{
		deps:     deps,
		refusals: newKeyCooldown(0),
		nowMs:    func() int64 { return time.Now().UnixMilli() },
		newSMTP:  email.NewSMTP,

		serverSlots: newKeyedSlots(projectSMTPSendSlots),
		sendTimeout: projectSMTPSendTimeout,
	}
}

// Route says whose server carries the project's mail now: its own, the host's,
// or none, where a send would be refused for the project's choice or because
// the host has no relay that delivers. An own server whose settings are
// incomplete is still the project's own, since nothing else may send for it.
// It sends nothing and records nothing, and a send decides again.
func (m *projectMailTransport) Route(ctx context.Context) (string, error) {
	cfg, err := projectEmailDeliveryConfig(ctx, m.deps.Config, m.deps.DefaultProjectID, m.deps.Projects)
	if err != nil {
		return "", fmt.Errorf("reading whose server carries the project's mail: %w", err)
	}
	switch {
	case cfg.off():
		return message.FromNone, nil
	case cfg.source() == IntegrationSourceProject:
		return message.FromProject, nil
	case cfg.source() == IntegrationSourceHostDefault && m.hostDelivers():
		return message.FromHost, nil
	default:
		return message.FromNone, nil
	}
}

// hostDelivers reports whether the host has a relay that hands mail over. A
// relay that only logs is none.
func (m *projectMailTransport) hostDelivers() bool { return m.deps.Host != nil && m.deps.HostDelivers }

func (m *projectMailTransport) Send(ctx context.Context, msg email.Message) error {
	cfg, err := projectEmailDeliveryConfig(ctx, m.deps.Config, m.deps.DefaultProjectID, m.deps.Projects)
	if err != nil {
		return err
	}
	if cfg.Disabled {
		return ErrEmailDeliveryDisabled
	}
	switch cfg.source() {
	case IntegrationSourceHostDefault:
		return m.sendThroughHost(ctx, msg)
	case IntegrationSourceProject:
		// A project's own server takes no mail under the server's address, which
		// is what its mail leaves under while its own sender is not ready.
		if message.IsFromServer(ctx) {
			return m.sendThroughHost(ctx, msg)
		}
		return m.sendThroughProjectServer(ctx, cfg, msg)
	default:
		m.refuse(ctx, emailRefusedSourceNone)
		return ErrEmailDeliveryDisabled
	}
}

// sendThroughHost sends through the host's relay, and refuses where the host
// has none that delivers.
func (m *projectMailTransport) sendThroughHost(ctx context.Context, msg email.Message) error {
	if !m.hostDelivers() {
		m.refuse(ctx, emailRefusedHostDefaultMissing)
		return ErrEmailDeliveryDisabled
	}
	return m.deps.Host.Send(ctx, msg)
}

// sendThroughProjectServer sends through the project's own SMTP server, within
// that server's share of sends in flight and a deadline of its own. A server
// that stalls then holds its few slots for a few seconds, not the shared pool
// for the caller's whole deadline; one with its share taken is refused at once.
func (m *projectMailTransport) sendThroughProjectServer(ctx context.Context, cfg ProjectEmailDeliveryConfig, msg email.Message) error {
	key := requestProjectID(ctx, m.deps.DefaultProjectID) + "\x00" + strings.ToLower(cfg.SMTP.Host) + ":" + strconv.Itoa(cfg.SMTP.Port)
	release, ok := m.serverSlots.acquire(key)
	if !ok {
		m.refuse(ctx, emailRefusedBusy)
		return fmt.Errorf("%w: the project's SMTP server has too many sends in flight", ErrUnavailable)
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, m.sendTimeout)
	defer cancel()
	transport, err := m.projectTransport(ctx, cfg)
	if err != nil {
		return err
	}
	return transport.Send(ctx, msg)
}

// projectTransport builds the transport of the project's own SMTP server. The
// password is opened afresh for the send and never kept. The settings were
// validated when written; they are checked again here because the secret can
// fail to open afterwards (a rotated server key).
func (m *projectMailTransport) projectTransport(ctx context.Context, cfg ProjectEmailDeliveryConfig) (email.Transport, error) {
	// A host the project named is dialed only through a guard. Without one
	// nothing is sent: there is no direct-dial fallback.
	if m.deps.Dialer == nil {
		m.refuse(ctx, emailRefusedUnguarded)
		return nil, fmt.Errorf("%w: this server has no outbound address guard for a project's own SMTP host", ErrEmailDeliveryDisabled)
	}
	if err := cfg.validate(); err != nil {
		m.refuse(ctx, emailRefusedProjectSecret)
		return nil, fmt.Errorf("%w: %w", ErrEmailDeliveryDisabled, err)
	}
	smtp := cfg.SMTP
	password := ""
	// A login needs its password: sending without one would attempt the login
	// with an empty password, or none.
	if smtp.Username != "" && smtp.PasswordEnc == "" {
		m.refuse(ctx, emailRefusedProjectSecret)
		return nil, fmt.Errorf("%w: the SMTP login has no password set", ErrEmailDeliveryDisabled)
	}
	if smtp.PasswordEnc != "" {
		opened, err := m.deps.Vault.Open(requestProjectID(ctx, m.deps.DefaultProjectID), ProjectSecretSMTPPassword, smtp.PasswordEnc, cfg)
		if err != nil {
			m.refuse(ctx, emailRefusedProjectSecret)
			return nil, err
		}
		password = opened
	}
	return m.newSMTP(email.SMTPConfig{
		Host:     smtp.Host,
		Port:     smtp.Port,
		User:     smtp.Username,
		Pass:     password,
		TLS:      smtp.tlsMode() == SMTPTLSModeImplicit,
		StartTLS: smtp.tlsMode() == SMTPTLSModeStartTLS,
		Dialer:   m.deps.Dialer,
	})
}

// refuse records, at most once per project and reason per
// replayedRefusalAuditWindow, a send the project's source refused
// (project_delivery_refused). A signed-in caller can trigger mail at will, so
// unpaced it would write a row per request.
func (m *projectMailTransport) refuse(ctx context.Context, reason string) {
	if m.deps.Audit == nil {
		return
	}
	projectID := requestProjectID(ctx, m.deps.DefaultProjectID)
	if !m.refusals.allow(projectID, reason, replayedRefusalAuditWindow, m.nowMs()) {
		return
	}
	m.deps.Audit.Log(ctx, audit.EventProjectDeliveryRefused, audit.WithSuccess(false), audit.WithDetails(map[string]any{
		"project_id":  projectID,
		"integration": emailIntegration,
		"reason":      reason,
	}))
}
