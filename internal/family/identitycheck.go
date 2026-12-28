package family

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/idv"
)

// Begun is an identity check that was begun: its id here, the provider, and what the provider's kit on the person's
// device takes up. SessionToken is given out once and kept nowhere.
type Begun struct {
	ID           string
	Provider     string
	SessionToken string
	ExpiresAtMs  int64
}

// BeginCheck begins a check of the caller's identity at the project's provider. Each costs money and takes a picture of
// a document, so it is refused where it could serve nobody.
//
// The provider is asked before anything is written. Where the row cannot be written the person begins again, and the
// check at the provider runs out by itself.
func (s *Service) BeginCheck(ctx context.Context) (Begun, error) {
	u, err := s.Users.Get(ctx, identity.CallerOf(ctx).UserID)
	if err != nil {
		return Begun{}, fmt.Errorf("reading whose identity is to be checked: %w", err)
	}
	if u == nil || u.IsNonHumanIdentity() {
		return Begun{}, errAccountInactive
	}
	if u.IsAnonymous {
		return Begun{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.IdentityCheckAnonymous,
			"an anonymous account has nobody whose identity could be checked")
	}
	less, err := s.KeepsLess(ctx, u)
	if err != nil {
		return Begun{}, err
	}
	if less {
		observability.LoggerFor(ctx, s.Log).Info("idv_begin_blocked_minor", zap.String("user_id", u.ID))
		return Begun{}, identity.Refuse(connect.CodePermissionDenied, refusal.MinorDataMinimized,
			"identity documents are not taken from a child")
	}

	provider, err := s.checker(ctx)
	if err != nil {
		return Begun{}, err
	}
	projectID := identity.ProjectOf(ctx).ID
	begun, err := provider.BeginVerification(ctx, idv.Request{
		UserID: u.ID, TenantID: projectID, Email: u.Email, DisplayName: u.Name,
	})
	if err != nil {
		observability.LoggerFor(ctx, s.Log).Error("idv_begin_provider_failed",
			zap.String("provider", provider.Name()), zap.String("user_id", u.ID), zap.Error(err))
		return Begun{}, fmt.Errorf("beginning an identity check at %s: %w", provider.Name(), err)
	}

	now := s.now()
	v := store.IdentityVerification{
		ID:                identity.NewID(),
		ProjectID:         projectID,
		VerificationID:    "idv_" + identity.NewID(),
		UserID:            u.ID,
		Provider:          provider.Name(),
		ProviderSessionID: begun.ProviderSessionID,
		Status:            idv.StatusPending,
		CreatedAtMs:       now,
		UpdatedAtMs:       now,
	}
	if err := s.Checks.Insert(ctx, v); err != nil {
		return Begun{}, fmt.Errorf("keeping an identity check that was begun: %w", err)
	}
	return Begun{
		ID: v.VerificationID, Provider: v.Provider,
		SessionToken: begun.SessionToken, ExpiresAtMs: begun.ExpiresAt.UnixMilli(),
	}, nil
}

// CheckStatus returns one of the caller's identity checks, or the newest where id is empty. One that is not decided
// yet is asked about at the provider first, and what it says is kept. Where the provider cannot be asked the check is
// shown as it was, as the person can ask again.
//
// Somebody else's check is refused as one that never was, so nobody learns which ids there are.
func (s *Service) CheckStatus(ctx context.Context, id string) (store.IdentityVerification, error) {
	none := store.IdentityVerification{}
	id = strings.TrimSpace(id)
	if id != "" && !canBeID(id) {
		return none, checkNotFound()
	}
	v, err := s.Checks.OfUser(ctx, identity.CallerOf(ctx).UserID, id)
	if err != nil {
		return none, fmt.Errorf("reading an identity check: %w", err)
	}
	if v == nil {
		return none, checkNotFound()
	}
	if decided(v.Status) {
		return *v, nil
	}
	said, changed, err := s.askProvider(ctx, *v)
	if err != nil {
		observability.LoggerFor(ctx, s.Log).Error("idv_status_provider_failed",
			zap.String("provider", v.Provider), zap.String("verification_id", v.VerificationID),
			zap.String("error", withoutSession(err, v.ProviderSessionID)))
		return *v, nil
	}
	if !changed {
		return *v, nil
	}
	return s.keepCheck(ctx, said)
}

// askProvider asks how far a check is, and says whether that is news. Only the provider it was begun at is asked: once
// the project has left that one nobody can decide the check any more, and it has run out.
func (s *Service) askProvider(ctx context.Context, v store.IdentityVerification) (store.IdentityVerification, bool, error) {
	provider, err := s.checker(ctx)
	if err != nil {
		return v, false, err
	}
	if provider.Name() != v.Provider {
		return answered(v, idv.StatusResult{Status: idv.StatusExpired}, s.now())
	}
	said, err := provider.GetVerification(ctx, v.ProviderSessionID)
	if errors.Is(err, idv.ErrSessionNotFound) {
		return answered(v, idv.StatusResult{Status: idv.StatusExpired}, s.now())
	}
	if err != nil {
		return v, false, err
	}
	return answered(v, *said, s.now())
}

// withoutSession is what went wrong at a provider, without its own id for the check: an error of the network names the
// address that was asked, and the id may be part of it.
func withoutSession(err error, providerSessionID string) string {
	if providerSessionID == "" {
		return err.Error()
	}
	const unnamed = "(the check)"
	return strings.NewReplacer(providerSessionID, unnamed, url.PathEscape(providerSessionID), unnamed).Replace(err.Error())
}

// keepCheck writes what the provider said, and for a check that was passed the same on the account, both or neither.
// Where another call kept a decision first, that one is the answer and the account is not touched.
func (s *Service) keepCheck(ctx context.Context, v store.IdentityVerification) (store.IdentityVerification, error) {
	passed, answer := v.Status == idv.StatusApproved, v
	err := s.DB.InTx(ctx, func(ctx context.Context) error {
		answer = v
		if passed {
			// The account comes first, as everywhere: two that hold a row each would wait for one another.
			if _, err := s.Users.Lock(ctx, v.UserID); err != nil {
				return fmt.Errorf("holding the account whose identity was checked: %w", err)
			}
		}
		kept, err := s.Checks.Keep(ctx, v)
		if err != nil {
			return fmt.Errorf("keeping what was said of an identity check: %w", err)
		}
		if !kept {
			first, err := s.Checks.OfUser(ctx, v.UserID, v.VerificationID)
			if err != nil {
				return fmt.Errorf("reading what was decided of an identity check: %w", err)
			}
			if first == nil {
				return checkNotFound()
			}
			answer = *first
			return nil
		}
		if !passed {
			return nil
		}
		if err := s.Users.SetChecked(ctx, v.UserID, v.CompletedAtMs); err != nil {
			return fmt.Errorf("keeping that an identity was checked: %w", err)
		}
		return nil
	})
	if err != nil {
		return store.IdentityVerification{}, err
	}
	return answer, nil
}

// checker returns the provider of the project, or refuses where it has none. One whose key cannot be opened is an
// error: another provider is never asked in its place.
func (s *Service) checker(ctx context.Context) (idv.Provider, error) {
	provider, err := s.Checkers.Checker(ctx)
	if err != nil {
		return nil, fmt.Errorf("finding who checks identities: %w", err)
	}
	if provider == nil {
		return nil, identity.Refuse(connect.CodeUnavailable, refusal.IdentityCheckUnavailable, "identity verification is not available")
	}
	return provider, nil
}

func checkNotFound() error {
	return identity.Refuse(connect.CodeNotFound, refusal.IdentityCheckNotFound, "you have no such identity check")
}

// decided says whether a provider has nothing more to say about a check. A status nobody knows is asked about again,
// and never taken for a yes.
func decided(status string) bool {
	switch status {
	case idv.StatusApproved, idv.StatusRejected, idv.StatusExpired:
		return true
	default:
		return false
	}
}

// answered puts what a provider said into a check, and says whether that changes it. A decision without a time was
// made now. A status that is none of pkg/idv is an error, and nothing of it is kept.
func answered(v store.IdentityVerification, said idv.StatusResult, nowMs int64) (store.IdentityVerification, bool, error) {
	if !decided(said.Status) && said.Status != idv.StatusPending && said.Status != idv.StatusInReview {
		return v, false, fmt.Errorf("%s answered with an unknown status %q", v.Provider, said.Status)
	}
	if said.Status == v.Status {
		return v, false, nil
	}
	v.Status, v.UpdatedAtMs = said.Status, nowMs
	v.RejectionReason, v.CompletedAtMs = "", 0
	if said.Status == idv.StatusRejected {
		v.RejectionReason = said.RejectionReason
	}
	if decided(said.Status) {
		v.CompletedAtMs = nowMs
		if !said.CompletedAt.IsZero() {
			v.CompletedAtMs = said.CompletedAt.UnixMilli()
		}
	}
	return v, true, nil
}
