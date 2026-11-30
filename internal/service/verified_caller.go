package service

import (
	"context"
	"errors"
	"fmt"
)

var (
	errCallerUnknown        = fmt.Errorf("%w: the caller's account does not exist in this project", ErrUnauthenticated)
	errTokenProjectMismatch = fmt.Errorf("%w: the access token was issued for a different project", ErrPermissionDenied)
)

// VerifiedCaller is the kind and effective role of the account a verified
// access token names, read from the project the request runs in. It is for a
// transport whose host verifies the token and passes on only its subject and
// project claim (the native gRPC bridge), so the caller's kind and role come
// from the account, as the HTTP surface takes them from a token minted for
// it.
//
// tokenProject is the token's project claim, "" for a token that has none. A
// claim that names a project other than the one the request runs in is
// refused with ErrPermissionDenied, as the HTTP project-scope guard refuses a
// token replayed across projects. An id that names no account in the project
// is refused with ErrUnauthenticated: a valid token whose account is gone is
// never answered as a human.
func (s *AuthService) VerifiedCaller(ctx context.Context, userID, tokenProject string) (kind, role string, err error) {
	if tokenProject != "" && tokenProject != s.projectID(ctx) {
		return "", "", errTokenProjectMismatch
	}
	u, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", "", fmt.Errorf("fetch caller: %w", err)
	}
	if u == nil {
		return "", "", errCallerUnknown
	}
	kind = UserKindHuman
	if u.IsNonHumanIdentity() {
		kind = UserKindNonHuman
	}
	return kind, effectiveRole(ctx, u), nil
}
