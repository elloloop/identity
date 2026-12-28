package service

import (
	"context"
	"errors"
	"fmt"
)

// ErrStaffLockout is returned when an operator's change to the staff project
// would end their own sign-in to it: settings that no longer let them in, or
// that leave them too few ways to prove who they are. Mapped to
// CodeFailedPrecondition.
var ErrStaffLockout = errors.New("this change would end your own sign-in to the staff project; another platform admin has to make it")

// refuseStaffLockout refuses, with ErrStaffLockout, an operator's
// configuration of the staff project that would end their own sign-in to it.
func (s *ControlPlaneAdminService) refuseStaffLockout(ctx context.Context, op operatorPrincipal, next ProjectConfig) error {
	stays, err := s.staff.StaysIn(ctx, op.actor, next)
	if err != nil {
		return fmt.Errorf("asking whether the operator could still sign in: %w", err)
	}
	if !stays {
		return ErrStaffLockout
	}
	return nil
}
