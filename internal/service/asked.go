package service

import (
	"context"
	"fmt"
)

// This file is what this package answers and counts for the parts that keep accounts, invitations and proofs. Each
// function reads the project of the context, as the request found it.

// Tally counts what a key spends in a window of time, in the memory of this server. Another server counts for itself.
type Tally struct{ spent *probeBudget }

// NewTally returns a tally of windows of that length.
func NewTally(windowMs int64) Tally { return Tally{spent: newProbeBudget(windowMs, 0)} }

// Take takes n of the most a key has in one window, all or none, and says whether they were there. A most of 0 is no
// limit.
func (t Tally) Take(key string, n, most int, nowMs int64) bool {
	return t.spent.reserveUnitsWithin(key, n, most, nowMs)
}

// GiveBack returns one that a key took in the window that runs.
func (t Tally) GiveBack(key string, nowMs int64) { t.spent.refund(key, nowMs) }

// OwnerActions are what the console lets the owners of projects do with a project's people, and with its non-human
// identities. They are the settings of the console's own project, whatever project the context has.
func (s *ProjectConsoleService) OwnerActions(ctx context.Context) (onPeople, onNonHumans []string, err error) {
	settings, err := s.consoleSettings(ctx)
	if err != nil {
		return nil, nil, err
	}
	return settings.allowedUserActions(), settings.allowedNonHumanIdentityActions(), nil
}

// Assured refuses a request that needs the app's word that a person is there and came without it. endpoint is the name
// the project, or the host for all projects, asks for that word by.
func (s *AuthService) Assured(ctx context.Context, endpoint AssuranceEndpoint, token string) error {
	if !s.AssuranceEnforced(ctx, endpoint) {
		return nil
	}
	if _, err := s.VerifyAssuranceToken(ctx, token); err != nil {
		s.NoteAssuranceRefused(ctx)
		return err
	}
	return nil
}

// InvitedOwner says whether an invitation was sent to make its reader the owner of a project, and refuses one that is
// on that list no more.
func (s *ProjectConsoleService) InvitedOwner(ctx context.Context, inv *InvitationRecord, user *User) (bool, error) {
	if inv.InvitedBy != OwnerAdmissionInviter {
		return false, nil
	}
	return true, s.CheckOwnerInvitation(ctx, inv, user)
}

// ProjectOfProduct returns the project that has claimed the product an app on a phone names, or "" where none has.
func (s *AuthService) ProjectOfProduct(ctx context.Context, product string) (string, error) {
	if s.nativeProducts == nil {
		return "", nil // Without a control plane no project claims a product.
	}
	projectID, claimed, err := s.nativeProducts.ProjectIDForNativeProduct(ctx, normalizeProductSlug(product))
	if err != nil {
		return "", fmt.Errorf("reading which project has claimed a product: %w", err)
	}
	if !claimed {
		return "", nil
	}
	return projectID, nil
}
