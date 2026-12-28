package message

import (
	"context"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// invitationKind is the kind of message a company's invitation is.
const invitationKind = "invitation"

// What identity_invitation_reports_total counts.
const (
	countReported = "reported"
	countHeld     = "held"
)

// ReportInvitation takes the word of whoever got an invitation that they did not expect it. The invitation ends, that
// company cannot invite that address for 30 days, and with enough of them the company sends none for a while.
//
// The answer is the same for every token, so that a token that was guessed tells nothing. An invitation that was
// accepted, and the link that sets up an account its company made, are nothing to report. One that ran out or was
// withdrawn is, as its mail was sent.
func (s *Service) ReportInvitation(ctx context.Context, token string) error {
	if token == "" {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationTokenNone, "This link names no invitation.")
	}
	inv, err := s.Invitations.Named(ctx, token)
	if err != nil {
		return fmt.Errorf("finding a reported invitation: %w", err)
	}
	if inv == nil || inv.Status == identity.InvitationAccepted || inv.IsManagedSetup() {
		return nil
	}
	digests, err := s.digestsOf(ctx, inv.Email)
	if err != nil {
		return fmt.Errorf("naming the reader of a reported invitation: %w", err)
	}
	return s.DB.InTx(ctx, func(ctx context.Context) error { return s.takeReport(ctx, *inv, digests[0]) })
}

// takeReport writes the first report of an invitation with all that follows from it, and nothing for a second one.
//
// The company's rule is held first, so the reports of one company count one after the other, and each knows whether it
// is the one that crossed the line.
func (s *Service) takeReport(ctx context.Context, inv identity.TenantInvitation, digest []byte) error {
	if _, err := s.Rules.Hold(ctx, inv.TenantID); err != nil {
		return fmt.Errorf("holding the company of a reported invitation: %w", err)
	}
	first, err := s.Reports.Add(ctx, identity.InvitationReport{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: inv.TenantID, InvitationID: inv.ID, ToDigest: digest, ReportedAtMs: s.now(),
	})
	if err != nil {
		return fmt.Errorf("keeping the report of an invitation: %w", err)
	}
	if !first {
		return nil
	}
	if inv.Status == identity.InvitationPending {
		if err := s.Invitations.Withdraw(ctx, inv.ID, "reported"); err != nil {
			return fmt.Errorf("withdrawing a reported invitation: %w", err)
		}
	}
	if err := s.tellOfReport(ctx, inv); err != nil {
		return err
	}
	if err := s.holdIfMany(ctx, inv.TenantID); err != nil {
		return err
	}
	store.After(ctx, func(ctx context.Context) {
		s.countUnwanted(ctx, countReported)
		observability.LoggerFor(ctx, s.Log).Info("invitation_reported",
			zap.String("tenant_id", inv.TenantID), zap.String("invitation_id", inv.ID))
	})
	return nil
}

// tellOfReport writes that an invitation was reported to the audit list and to the product's listeners, and tells the
// company's admins. The audit line names nobody as the one who did it, as nobody is signed in.
func (s *Service) tellOfReport(ctx context.Context, inv identity.TenantInvitation) error {
	line := identity.AuditEvent{EventType: "invitation_reported", TenantID: inv.TenantID, Target: inv.ID, Success: true}
	if err := s.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing the audit line of a reported invitation: %w", err)
	}
	event := identity.Event{ID: identity.NewID(), Type: "invitation.reported", TenantID: inv.TenantID, Address: inv.Email}
	if err := s.Events.Write(ctx, event); err != nil {
		return fmt.Errorf("writing the event of a reported invitation: %w", err)
	}
	about := identity.Told{EventID: event.ID, TenantID: inv.TenantID, Fields: map[string]string{"address": inv.Email}}
	if err := s.Tell(ctx, "invitation_reported", about); err != nil {
		return fmt.Errorf("telling the admins of a reported invitation: %w", err)
	}
	return nil
}

// holdIfMany tells a company's admins and the product's staff when this report was the one that stops its invitations.
// Nothing is written to hold it: held says so each time from what was reported and sent, so it also ends by itself.
func (s *Service) holdIfMany(ctx context.Context, tenantID string) error {
	reported, sent, err := s.counts(ctx, tenantID)
	if err != nil {
		return err
	}
	look := identity.ProjectOf(ctx).Look
	if !held(look, reported, sent) || held(look, reported-1, sent) {
		return nil
	}
	event := identity.Event{ID: identity.NewID(), Type: "invitations.held", TenantID: tenantID, Count: reported}
	if err := s.Events.Write(ctx, event); err != nil {
		return fmt.Errorf("writing the event of a held company: %w", err)
	}
	if err := s.Tell(ctx, "invitations_held", identity.Told{EventID: event.ID, TenantID: tenantID}); err != nil {
		return fmt.Errorf("telling the admins of a held company: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		s.countUnwanted(ctx, countHeld)
		observability.LoggerFor(ctx, s.Log).Warn("invitations_held",
			zap.String("tenant_id", tenantID), zap.Int("reported", reported), zap.Int("sent", sent))
	})
	return nil
}

func (s *Service) countUnwanted(ctx context.Context, what string) {
	s.Meters.unwanted.Add(ctx, 1, metric.WithAttributes(
		attribute.String("project", identity.ProjectOf(ctx).ID), attribute.String("what", what)))
}

// counts says how many invitations of a company were reported, and how many it sent, in the days the project counts.
func (s *Service) counts(ctx context.Context, tenantID string) (reported, sent int, err error) {
	project := identity.ProjectOf(ctx)
	since := s.now() - (time.Duration(project.Look.ReportDays) * 24 * time.Hour).Milliseconds()
	reported, err = s.Reports.CountSince(ctx, project.ID, tenantID, since)
	if err != nil {
		return 0, 0, fmt.Errorf("counting the reported invitations of a company: %w", err)
	}
	sent, err = s.Outgoing.CountSent(ctx, project.ID, tenantID, invitationKind, since)
	if err != nil {
		return 0, 0, fmt.Errorf("counting the invitations a company sent: %w", err)
	}
	return reported, sent, nil
}

// held says whether a company sends no invitations for now: at least as many were reported as the project says, and
// more than its share of what the company sent. The number alone would hold a large company for a handful, and the
// share alone a small one for its first.
func held(look identity.ProjectLook, reported, sent int) bool {
	return reported >= look.ReportsBeforeHold && reported*100 > look.ReportsPerHundred*sent
}

// MayInvite says whether a company may invite an address now. Whoever writes an invitation asks it in the same
// transaction, after Rules.Hold of the company, so that a report never crosses with it.
func (s *Service) MayInvite(ctx context.Context, tenantID, address string) error {
	project := identity.ProjectOf(ctx)
	digests, err := s.digestsOf(ctx, address)
	if err != nil {
		return fmt.Errorf("naming an address that is invited: %w", err)
	}
	unwanted, err := s.Reports.ReportedBy(ctx, project.ID, tenantID, digests, s.now()-unwantedFor.Milliseconds())
	if err != nil {
		return fmt.Errorf("reading whether an address reported a company: %w", err)
	}
	if unwanted {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationUnwanted,
			"Whoever reads this address wants no invitation from this company.")
	}
	reported, sent, err := s.counts(ctx, tenantID)
	if err != nil {
		return err
	}
	if held(project.Look, reported, sent) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationsHeld,
			"Too many people did not expect an invitation from this company. It can send none for now.")
	}
	return nil
}

// SweepReports deletes reports nothing counts any more. A project counts those of 30 days at most, which is as long as
// one keeps the company from inviting its address, and as what was sent is kept.
func (s *Service) SweepReports(ctx context.Context) (int, error) {
	n, err := s.Reports.DeleteBefore(ctx, identity.ProjectOf(ctx).ID, s.now()-unwantedFor.Milliseconds())
	if err != nil {
		return 0, fmt.Errorf("deleting old reports of invitations: %w", err)
	}
	return n, nil
}
