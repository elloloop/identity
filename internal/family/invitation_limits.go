package family

import (
	"context"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// InvitationLimits is how many invitations to look after a child go out. The host sets them, and a project its own
// within those, for these as for the invitations of a company. A limit of 0 is none.
type InvitationLimits struct {
	// WindowMs is the time the two limits count over.
	WindowMs int64
	// PerInviter and PerRecipient are how many one guardian sends for all their children, and one mailbox gets.
	PerInviter   int
	PerRecipient int
	// AgainMs is how long until a guardian can have the same mailbox written to once more.
	AgainMs int64
}

// Limiter counts tries under a key, at most so many in a window of time, and says whether one more fits. A most or a
// windowMs of 0 is no limit.
type Limiter interface {
	Allow(ctx context.Context, key string, most int, windowMs int64) (bool, error)
}

// notTooSoon refuses an invitation of the caller's to a mailbox that they had written to a moment ago, for whichever
// child, and says how long to wait. One that was taken back counts too: its mail went out. It runs in the transaction
// that has the caller's account locked, so of two at once the second finds the first.
func (s *Service) notTooSoon(ctx context.Context, address string, limits InvitationLimits, nowMs int64) error {
	sent, err := s.Invitations.SentBy(ctx, identity.CallerOf(ctx).UserID, nowMs-limits.AgainMs)
	if err != nil {
		return fmt.Errorf("reading whom a guardian invited a moment ago: %w", err)
	}
	for _, before := range sent {
		if emailaddr.Canonicalize(before.Email) == emailaddr.Canonicalize(address) {
			return identity.Refuse(connect.CodeResourceExhausted, refusal.InvitationTooSoon,
				"This address was invited a moment ago. Wait a little before you do it again.").
				With(waitMs(before.CreatedAtMs + limits.AgainMs - nowMs))
		}
	}
	return nil
}

// notTooMany counts one more invitation of the caller's to a mailbox, and refuses it where either has had as many as go
// out in the time. Which of the two it was is not said, as the count of a mailbox tells of other guardians.
//
// The rows are not asked, as they go with a child: whoever makes one, invites somebody and deletes it again would never
// reach a limit.
func (s *Service) notTooMany(ctx context.Context, address string, limits InvitationLimits) error {
	for _, count := range []struct {
		key  string
		most int
	}{
		{"from:" + identity.CallerOf(ctx).UserID, limits.PerInviter},
		{"to:" + emailaddr.Canonicalize(address), limits.PerRecipient},
	} {
		allowed, err := s.Limiter.Allow(ctx, "guardian_invitations:"+count.key, count.most, limits.WindowMs)
		if err != nil {
			return fmt.Errorf("counting the invitations to look after a child: %w", err)
		}
		if !allowed {
			return identity.Refuse(connect.CodeResourceExhausted, refusal.InvitationTooMany,
				"Too many invitations went out. Try again later.").With(waitMs(limits.WindowMs))
		}
	}
	return nil
}

// waitMs says how long to wait before the same call may be tried again.
func waitMs(ms int64) *errdetails.RetryInfo {
	return &errdetails.RetryInfo{RetryDelay: durationpb.New(time.Duration(ms) * time.Millisecond)}
}
