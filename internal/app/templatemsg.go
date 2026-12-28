package app

import (
	"fmt"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// buildTemplateMessageSender constructs the message channel's sender for
// GATEWAY_TEMPLATEMSG_PROVIDER. Config.Validate has already held its values
// to what a send needs, so a build error here is unexpected; it is still
// surfaced so the boot fails rather than the channel going quiet. mail is the
// server's own transport, which only local_capture uses (see buildSMSSender).
func buildTemplateMessageSender(cfg *config.Config, mail email.Transport, logger *zap.Logger) (templatemsg.Sender, error) {
	switch cfg.TemplateMessageProvider {
	case config.TemplateMessageProviderWhatsAppCloud:
		return buildWhatsAppCloudSender(cfg, logger)
	case config.TemplateMessageProviderLocalCapture:
		caught, err := caughtTexts(cfg, mail)
		if err != nil {
			return nil, err
		}
		return ways.CaughtApp{Caught: caught}, nil
	default:
		return nil, fmt.Errorf("unsupported GATEWAY_TEMPLATEMSG_PROVIDER %q", cfg.TemplateMessageProvider)
	}
}

func buildWhatsAppCloudSender(cfg *config.Config, logger *zap.Logger) (templatemsg.Sender, error) {
	sender, err := templatemsg.NewWhatsAppCloud(cfg.WhatsAppCloud())
	if err != nil {
		return nil, fmt.Errorf("whatsapp cloud: %w", err)
	}
	logger.Info("template_message_provider_configured",
		zap.String("provider", config.TemplateMessageProviderWhatsAppCloud),
		zap.String("api_version", cfg.TemplateMessageWhatsAppAPIVersion),
		zap.Bool("code_button", cfg.TemplateMessageWhatsAppCodeButton))
	return sender, nil
}
