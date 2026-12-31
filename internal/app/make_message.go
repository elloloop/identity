package app

import (
	"errors"
	"fmt"
	"net/mail"

	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/ways"
)

// makeMessage makes mail and texts: what waits to go, what came back, and who may be written to.
func makeMessage(h *host, a *areas) error {
	relay, err := relayOf(h)
	if err != nil {
		return err
	}
	carrier, can := h.senders.mailer.(message.Mail)
	if !can {
		return errors.New("what carries the mail cannot say whose server it goes through (Mail)")
	}
	meters, err := message.NewMeters(h.meters)
	if err != nil {
		return fmt.Errorf("counting messages: %w", err)
	}
	return put("message", &a.message.Service, message.New, message.Deps{
		DB:            h.db,
		Outgoing:      store.NewOutgoingMessages(h.db),
		Recipients:    store.NewRecipients(h.db),
		Undeliverable: store.NewUndeliverableAddresses(h.db),
		Senders:       store.NewSenderDomains(h.db),
		Reports:       store.NewInvitationReports(h.db),
		Helps:         store.NewHelpRequests(h.db),
		Events:        &a.event,
		Rules:         &a.tenant,
		Accounts:      &a.account,
		Projects:      &a.settings,
		Mail:          carrier,
		Phones:        ways.Texts{Senders: h.kept.texts},
		Words:         &a.words,
		Zone:          h.records,
		Domains:       &a.settings,
		Digests:       &a.account,
		PublicMail:    h.cfg,
		Invitations:   &a.member,
		Relay:         relay,
		HelpLimits:    helpLimits(h),
		Key:           h.pepper,
		Meters:        meters,
		Now:           h.now,
		Log:           h.log,
	})
}

// relayOf reads what the host's own relay sends under and signs with. Its address is the one the host's look shows, and
// where the look names none the one of GATEWAY_SMTP_FROM: with two, a project in the host's look would seem to have an
// address of its own.
func relayOf(h *host) (message.Relay, error) {
	keys, err := settings.ReadRelayKeys(h.cfg.EmailRelayDKIM)
	if err != nil {
		return message.Relay{}, err
	}
	relay := message.Relay{From: h.defaults.Look.SenderAddress, Delivers: h.senders.mailDelivers, Include: h.cfg.EmailRelaySPF}
	if relay.From == "" {
		if relay.From, err = bareAddress(h.cfg.SMTPFrom); err != nil {
			return message.Relay{}, fmt.Errorf("GATEWAY_SMTP_FROM: %w", err)
		}
	}
	for _, key := range keys {
		relay.Keys = append(relay.Keys, message.RelayKey(key))
	}
	return relay, nil
}

// bareAddress returns the address in a From line, without the name that may stand before it: each message puts the
// name of its project there. An empty line has none.
func bareAddress(from string) (string, error) {
	if from == "" {
		return "", nil
	}
	parsed, err := mail.ParseAddress(from)
	if err != nil {
		return "", errors.New("it is not an address") // The parser's own words would quote it.
	}
	return parsed.Address, nil
}
