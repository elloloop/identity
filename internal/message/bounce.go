package message

import (
	"cmp"
	"context"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// messageIDBytes is more than any id of a message has.
const messageIDBytes = 128

// Undelivered takes the relay's word that a message came back, or that its reader marked it as unwanted. From then on
// what may wait is not sent to that address. A report of a message this project never sent changes nothing and says
// nothing, and the same report twice counts once: relays repeat theirs.
func (s *Service) Undelivered(ctx context.Context, projectID, messageID, outcome, detail string) error {
	id := messageOf(messageID)
	if id == "" || (outcome != Bounced && outcome != Complained) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.DeliveryReport,
			"A report names a message, and says whether it came back or was not wanted.")
	}
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return err
	}
	return s.DB.InTx(ctx, func(ctx context.Context) error {
		m, err := s.Outgoing.Report(ctx, identity.ProjectOf(ctx).ID, id, outcome)
		if err != nil {
			return fmt.Errorf("writing what became of a message: %w", err)
		}
		if m == nil {
			observability.LoggerFor(ctx, s.Log).Debug("message_report_passed_over", zap.String("message_id", id))
			return nil
		}
		untilMs, err := s.cannotReach(ctx, *m, outcome, detail)
		if err != nil {
			return err
		}
		store.After(ctx, func(ctx context.Context) {
			observability.LoggerFor(ctx, s.Log).Info("message_reported", zap.String("message_id", id),
				zap.String("kind", m.Kind), zap.String("outcome", outcome), zap.Int64("until_ms", untilMs))
		})
		return nil
	})
}

// messageOf reads our id out of what a relay calls the message: the id itself, or the Message-ID header of the mail,
// which is the id, "@" and the sender's domain in angle brackets. It is empty for what is no id of ours, and where two
// are named.
func messageOf(given string) string {
	id := strings.TrimSpace(given)
	if strings.HasPrefix(id, "<") && strings.HasSuffix(id, ">") {
		id = id[1 : len(id)-1]
	}
	id, domain, _ := strings.Cut(id, "@")
	if len(id) > messageIDBytes || strings.ContainsFunc(id, inNoID) || strings.ContainsAny(domain, "<>@ \t\r\n") {
		return ""
	}
	return id
}

// inNoID says whether a character is in no id of a message.
func inNoID(r rune) bool {
	letter := 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z'
	digit := '0' <= r && r <= '9'
	return !letter && !digit && r != '-' && r != '_'
}

// cannotReach keeps that mail to the address of m came back or was unwanted, counts it once that is committed, and
// tells the product's listeners. It returns until when nothing that may wait is sent there. It runs in the caller's
// transaction.
//
// The account stays as it was, as it may still sign in another way. The event names it and not the address, which the
// product reads itself. Of a message to nobody's account nothing is told.
func (s *Service) cannotReach(ctx context.Context, m identity.Outgoing, outcome, detail string) (untilMs int64, err error) {
	digest := m.ToDigest
	if len(digest) == 0 {
		digests, err := s.digestsOf(ctx, m.ToAddress)
		if err != nil {
			return 0, fmt.Errorf("naming an address that mail does not reach: %w", err)
		}
		digest = digests[0]
	}
	project := identity.ProjectOf(ctx).ID
	marked, err := s.Undeliverable.Mark(ctx, identity.Undeliverable{
		ProjectID: project, ToDigest: digest, Domain: cmp.Or(domainOf(m.ToAddress), m.ToDomain),
		Reason: outcome, Detail: scrub(detail), UpdatedAtMs: s.now(),
	})
	if err != nil {
		return 0, fmt.Errorf("keeping that mail does not reach an address: %w", err)
	}
	if m.UserID != "" {
		event := identity.Event{Type: "address.unreachable", UserID: m.UserID, TenantID: m.TenantID}
		if err := s.Events.Write(ctx, event); err != nil {
			return 0, fmt.Errorf("writing the event of an address that mail does not reach: %w", err)
		}
	}
	store.After(ctx, func(ctx context.Context) {
		s.Meters.reports.Add(ctx, 1, metric.WithAttributes(
			attribute.String("project", project), attribute.String("outcome", outcome)))
	})
	return marked.UntilMs, nil
}

// SweepUndeliverable deletes bounces that ran out and count for nothing any more.
func (s *Service) SweepUndeliverable(ctx context.Context) (int, error) {
	now := s.now()
	n, err := s.Undeliverable.DeleteOld(ctx, identity.ProjectOf(ctx).ID, now-store.BouncesCountFor.Milliseconds(), now)
	if err != nil {
		return 0, fmt.Errorf("deleting bounces that are over: %w", err)
	}
	return n, nil
}
