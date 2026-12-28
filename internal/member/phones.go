package member

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	// phonesAtOnce is how many numbers one call may ask about: a long list of contacts.
	phonesAtOnce = 3000
	// phoneMatch is the type of the audit line that a service asked about numbers.
	phoneMatch = "directory_phone_match"
)

// companyID is what an id of a company looks like.
var companyID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// phoneLine is what the audit list keeps of a question about numbers: how many there were, and never which.
type phoneLine struct {
	Requested int    `json:"requested"`
	Matched   int    `json:"matched"`
	Reason    string `json:"reason,omitempty"`
}

// MatchPhones returns the people of a company whose number is among the ones a service asks about. Only a number its
// owner made findable is matched, and nothing is said of the others.
func (s *Service) MatchPhones(ctx context.Context, tenantID string, digests [][]byte) ([]string, error) {
	wanted, err := digestsWanted(digests)
	if err != nil {
		return nil, err
	}
	if !companyID.MatchString(tenantID) {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.PhoneDigestsInvalid, "This is no id of an organization.")
	}
	// It is counted before the company is read, so that whether there is one costs as much to learn as who is in it.
	allowed, err := s.d.Phones.Allow(ctx, "phones:"+identity.CallerOf(ctx).Credential+"|"+tenantID, 1)
	if err != nil {
		return nil, fmt.Errorf("counting the questions about numbers: %w", err)
	}
	if !allowed {
		return nil, identity.Refuse(connect.CodeResourceExhausted, refusal.RateLimited,
			"You asked about this organization too often. Try again later.")
	}
	company, err := s.d.Companies.ByID(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading a company: %w", err)
	}
	if company == nil {
		line := identity.AuditEvent{EventType: phoneMatch, Target: tenantID}
		if err := s.auditPhones(ctx, line, phoneLine{Requested: len(wanted), Reason: "tenant"}); err != nil {
			return nil, err
		}
		return nil, identity.Refuse(connect.CodePermissionDenied, refusal.PhoneTenantUnread,
			"This credential may not read this organization.")
	}
	matched, err := s.matchOpen(ctx, tenantID, wanted)
	if err != nil {
		return nil, err
	}
	line := identity.AuditEvent{EventType: phoneMatch, TenantID: tenantID, Success: true}
	if err := s.auditPhones(ctx, line, phoneLine{Requested: len(wanted), Matched: len(matched)}); err != nil {
		return nil, err
	}
	return matched, nil
}

// matchOpen returns whoever has one of the numbers and is in the company now. A place counts as active in its table
// until the sweep comes round, so one that reached its end is left out here.
func (s *Service) matchOpen(ctx context.Context, tenantID string, wanted [][]byte) ([]string, error) {
	matched, err := s.d.Memberships.MatchPhones(ctx, identity.ProjectOf(ctx).ID, tenantID, wanted)
	if err != nil {
		return nil, fmt.Errorf("matching the numbers of a company's people: %w", err)
	}
	in := make([]string, 0, len(matched))
	for _, userID := range matched {
		place, err := s.Place(ctx, tenantID, userID)
		if err != nil {
			return nil, fmt.Errorf("reading a place: %w", err)
		}
		if s.isOpen(place) {
			in = append(in, userID)
		}
	}
	return in, nil
}

func (s *Service) auditPhones(ctx context.Context, line identity.AuditEvent, said phoneLine) error {
	details, err := json.Marshal(said)
	if err != nil {
		return fmt.Errorf("writing how many numbers were asked about: %w", err)
	}
	line.Details = details
	if err := s.d.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing down a question about numbers: %w", err)
	}
	return nil
}

// digestsWanted returns the digests to look for, each once, in the order they came. They are counted before doubles are
// left out.
func digestsWanted(digests [][]byte) ([][]byte, error) {
	if len(digests) == 0 || len(digests) > phonesAtOnce {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.PhoneDigestsInvalid,
			fmt.Sprintf("Ask about 1 to %d numbers at once.", phonesAtOnce))
	}
	seen := make(map[string]bool, len(digests))
	wanted := make([][]byte, 0, len(digests))
	for _, digest := range digests {
		if len(digest) != sha256.Size {
			return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.PhoneDigestsInvalid,
				"Send each number as the SHA-256 digest of its international form.")
		}
		if !seen[string(digest)] {
			seen[string(digest)] = true
			wanted = append(wanted, digest)
		}
	}
	return wanted, nil
}
