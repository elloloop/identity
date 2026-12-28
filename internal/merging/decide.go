package merging

import (
	"context"
	"fmt"
	"time"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// facts is everything that decides whether two accounts may be merged. It is read while both are locked.
type facts struct {
	survivor      identity.User
	other         identity.User
	survivorNames []identity.Identifier
	otherNames    []identity.Identifier
	// survivorHeldBy and otherHeldBy are the company whose ways are all an account has, or empty.
	survivorHeldBy string
	otherHeldBy    string
	survivorChild  bool
	otherChild     bool
	// guarded says that one is a guardian of the other, and twoInDirectory that a company's directory knows both.
	guarded        bool
	twoInDirectory bool
	ways           identity.ProjectWays
	nowMs          int64
}

// facts reads what decides, each in a statement of its own after the locks.
func (s *Service) facts(ctx context.Context, survivor, other identity.User) (facts, error) {
	project := identity.ProjectOf(ctx)
	f := facts{survivor: survivor, other: other, ways: project.Ways, nowMs: s.now()}
	names, err := s.d.Identifiers.Of(ctx, survivor.ID, other.ID)
	if err != nil {
		return facts{}, fmt.Errorf("reading the names of two accounts: %w", err)
	}
	for _, name := range names {
		if name.UserID == survivor.ID {
			f.survivorNames = append(f.survivorNames, name)
		} else {
			f.otherNames = append(f.otherNames, name)
		}
	}
	if f.survivorHeldBy, f.survivorChild, err = s.heldOrManaged(ctx, survivor.ID); err != nil {
		return facts{}, err
	}
	if f.otherHeldBy, f.otherChild, err = s.heldOrManaged(ctx, other.ID); err != nil {
		return facts{}, err
	}
	if f.guarded, err = s.d.Merges.Guarded(ctx, project.ID, other.ID, survivor.ID); err != nil {
		return facts{}, fmt.Errorf("reading whether one is a guardian of the other: %w", err)
	}
	knows, err := s.d.Directory.KnowsBoth(ctx, survivor.ID, other.ID)
	if err != nil {
		return facts{}, fmt.Errorf("reading whether a directory knows both accounts: %w", err)
	}
	f.twoInDirectory = knows != ""
	return f, nil
}

// heldOrManaged returns the company whose ways are all an account has, or nothing, and whether a guardian manages it.
func (s *Service) heldOrManaged(ctx context.Context, userID string) (heldBy string, managed bool, err error) {
	if _, _, heldBy, err = s.d.Reach.Would(ctx, userID, nil, ""); err != nil {
		return "", false, fmt.Errorf("reading whose ways an account has: %w", err)
	}
	if managed, err = s.d.Children.Managed(ctx, userID); err != nil {
		return "", false, fmt.Errorf("reading whether a guardian manages an account: %w", err)
	}
	return heldBy, managed, nil
}

// mayMerge refuses two accounts that must not become one. It is a decision over facts alone. Of two reasons the first is
// given, and each says plainly what stands in the way and, where the person can do something about it, what.
func mayMerge(f facts) error {
	no := func(reason refusal.Reason, say string) error {
		return identity.Refuse(connect.CodeFailedPrecondition, reason, say)
	}
	either := func(is func(u identity.User) bool) bool { return is(f.survivor) || is(f.other) }
	switch {
	case either(func(u identity.User) bool { return u.Kind == identity.UserKindNonHuman }):
		return no(refusal.MergeNonHuman, "A non-human identity is not merged with another account.")
	case either(func(u identity.User) bool { return u.IsAnonymous }):
		return no(refusal.MergeAnonymous, "An account with no name is upgraded, not merged.")
	case either(notActive):
		// One that waits to be deleted is among them: signing in to it is what calls the deletion off, not a merge.
		return no(refusal.MergeNotActive, "One of the two accounts is not active.")
	case either(func(u identity.User) bool { return u.ManagedByTenantID != "" }):
		return no(refusal.MergeTenantsOwn, "An account a tenant made stays that tenant's.")
	case f.survivorHeldBy != "" || f.otherHeldBy != "":
		return heldByTenant()
	case either(func(u identity.User) bool { return u.ExternalID != "" }):
		return no(refusal.MergeKeptElsewhere, "Another system keeps one of the two accounts and goes on changing it.")
	case f.survivorChild || f.otherChild:
		return no(refusal.MergeChild, "A guardian manages one of the two accounts.")
	case f.guarded:
		return no(refusal.MergeGuardianAndChild, "One of the two is a guardian of the other, so they are two people.")
	case f.other.PasswordChangeRequired:
		// Somebody else still knows the password it was proved with.
		return no(refusal.MergePasswordToChange, "The other account has to choose a new password first.")
	}
	if until := f.heldUntil(); until > f.nowMs {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MergeInRecoveryHold,
			"One of the two accounts was recovered lately. Try again when its hold is over.").
			With(&identitypb.RecoveryHoldDetails{HoldUntil: until})
	}
	if f.twoInDirectory {
		// It names no company: the caller may be in it by one of the two accounts only.
		return no(refusal.MergeTwoInDirectory, "A tenant's directory knows these as two people. Its admin puts that right first.")
	}
	switch tooMany(f) {
	case identity.KindEmail:
		return no(refusal.MergeTooManyNames, "Remove an email address first.")
	case identity.KindPhone:
		return no(refusal.MergeTooManyNames, "Remove a phone number first.")
	case identity.KindProvider:
		return no(refusal.MergeTooManyNames, "Remove a sign-in account first.")
	}
	return nil
}

// notActive says whether an account was merged before, or is in any state but the active one.
func notActive(u identity.User) bool {
	return u.MergedIntoUserID != "" || !identity.IsActiveStatus(u.Status)
}

// heldByTenant refuses an account that one company's ways alone open: whoever runs that company's mail would otherwise
// carry off what the other account holds.
func heldByTenant() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.MergeHeldByTenant,
		"One tenant's ways are the only ones of this account. It lets the account go first.")
}

// heldUntil is when the later hold of the two accounts ends, or 0.
func (f facts) heldUntil() int64 {
	days := f.ways.Times.RecoveryHoldDays
	return max(holdUntil(f.survivorNames, days), holdUntil(f.otherNames, days))
}

// tooMany says which kind of name the merged account would have too many of, or is empty. Every live name counts,
// whatever its state, as adding one counts them. A sign-in through a company is in no count, and neither is a username.
//
// A kind the other brings none of stops nothing, also where the project lowered its limit under what the survivor has.
func tooMany(f facts) string {
	count := func(names []identity.Identifier, kind string) (n int) {
		for _, name := range names {
			if name.Kind == kind {
				n++
			}
		}
		return n
	}
	limits := []struct {
		kind string
		most int
	}{
		{identity.KindEmail, f.ways.MaxEmails},
		{identity.KindPhone, f.ways.MaxPhones},
		{identity.KindProvider, f.ways.MaxProviders},
	}
	for _, limit := range limits {
		brought := count(f.otherNames, limit.kind)
		if brought > 0 && brought+count(f.survivorNames, limit.kind) > limit.most {
			return limit.kind
		}
	}
	return ""
}

// holdUntil is when the last hold of some names ends, or 0 where none has one. With 0 days the project holds no
// account.
func holdUntil(names []identity.Identifier, days int) int64 {
	var started int64
	for _, name := range names {
		started = max(started, name.HoldStartedAtMs)
	}
	if days == 0 || started == 0 {
		return 0
	}
	return started + int64(days)*24*time.Hour.Milliseconds()
}
