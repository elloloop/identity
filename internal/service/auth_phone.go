package service

import (
	"context"
	"errors"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// One-time-code phone-ownership verification. The caller is an
// already-authenticated user (proven via JWT, like other authenticated
// RPCs); RequestPhoneVerification sends a 6-digit code to the supplied
// number and VerifyPhoneCode confirms it and marks the user's phone
// verified. This is a standalone ownership proof — NOT a login/MFA
// factor. It reuses the email-OTP code path's shape: crypto/rand 6-digit
// code, sha256 hash at rest, constant-time compare, TTL, max-attempts,
// and a per-user send cooldown.
//
// The deployment decides which senders exist (an SMS provider, and a
// template-message sender); the request's project decides the rest
// (ProjectPhoneConfig): whether it verifies phones at all, the order the
// channels are tried in, the countries it accepts, and whether a number
// belongs to one account. A local deployment may capture a channel instead
// (local_capture): its codes are mailed to the mail catcher there.

// WithTemplateMessages wires the host's default sender of the message
// delivery channel (PhoneChannelMessage) and returns the service for
// chaining. Only a project whose phone.whatsapp.source is "host_default" uses
// it; without one, such a project's channel is refused, unless the
// deployment captures it.
func (s *AuthService) WithTemplateMessages(sender templatemsg.Sender) *AuthService {
	s.templateSender = sender
	return s
}

// WithProjectSecretVault wires the vault a project's own secrets, such as the
// access token of its WhatsApp number, are opened with.
func (s *AuthService) WithProjectSecretVault(vault *ProjectSecretVault) *AuthService {
	s.secretVault = vault
	return s
}

// The reasons a project's message channel is refused.
const (
	messageRefusedSourceNone          = "source_none"
	messageRefusedHostDefaultMissing  = "host_default_unavailable"
	messageRefusedProjectSecretNotSet = "project_secret_unavailable"
)

// The errors a project without a message sender gets, one for each reason: the
// sender is not the project's to use, or it cannot be built. They are logged
// and never returned to a caller (deliverPhoneCode).
var (
	errMessageSourceNone         = errors.New("the project's message channel has source none, so it has no sender")
	errMessageHostDefaultMissing = errors.New("the project's message channel uses the host default, which this server has no sender for")
)

// messageIntegration names the message channel's sender in the audit trail.
const messageIntegration = "phone.whatsapp"

// auditDeliveryRefused records a send that one of the project's integrations
// refused, paced as ProjectSenders paces its own.
func (s *AuthService) auditDeliveryRefused(ctx context.Context, integration, reason string) {
	s.ProjectSenders().refused(ctx, integration, reason)
}

// warnPhoneCodeCapture says at construction, loudly, which channels have
// their codes mailed to a mail catcher instead of sent: a deployment that logs
// it proves no phone.
func warnPhoneCodeCapture(cfg *config.Config, logger *zap.Logger) {
	var channels []string
	if cfg.CapturesSMS() {
		channels = append(channels, PhoneChannelSMS)
	}
	if cfg.CapturesTemplateMessages() {
		channels = append(channels, PhoneChannelMessage)
	}
	if len(channels) == 0 {
		return
	}
	logger.Warn("phone_codes_captured_to_email",
		zap.Strings("channels", channels),
		zap.String("hint", "local development only: each phone verification code on these channels is mailed to "+
			"the mail catcher instead of being sent, so no phone is proved; never use local_capture "+
			"outside a local stack"))
}

// ── RequestPhoneVerification ───────────────────────────────────────────

// ── VerifyPhoneCode ────────────────────────────────────────────────────

// ── RemovePhone ────────────────────────────────────────────────────────
