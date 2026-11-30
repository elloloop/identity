package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/elloloop/identity/pkg/audit"
)

// ErrUseNonHumanIdentityControls is returned when an admin RPC that acts on
// accounts at large is asked to act on a non-human identity. Such an identity
// has its own RPCs (suspend, key, role and session controls) that carry its
// validation and its audit trail; the generic ones would bypass them. Mapped
// to CodeFailedPrecondition.
var ErrUseNonHumanIdentityControls = errors.New("a non-human identity is managed through the non-human identity RPCs, not the generic admin ones")

// Why an admin call is refused for what its caller is, as recorded in
// EventTenantAdminRefused's `reason`.
const (
	// refusalNonHumanTarget: a non-human identity acting on another one.
	refusalNonHumanTarget = "non_human_target"
	// refusalNonHumanCredential: a non-human identity asking for a password,
	// a reset token or a link another account could sign in with.
	refusalNonHumanCredential = "non_human_credential"
)

// humanAdminOnIdentity is what a human admin may do to a non-human identity
// through a generic admin call.
type humanAdminOnIdentity int

const (
	// humansUseIdentityControls refuses the call with
	// ErrUseNonHumanIdentityControls: the identity's own RPCs do it.
	humansUseIdentityControls humanAdminOnIdentity = iota
	// humansMayAct lets the call through: the call changes nothing the
	// identity's own controls guard (a group membership, say).
	humansMayAct
)

// refuseNonHumanTarget is the one rule for a generic admin call that names
// an account: a non-human identity never acts on another (ADR-0025), however
// it came by its role, and the refusal is audited; a human admin is pointed
// to the identity RPCs unless humans says the call is theirs. A human target
// is never refused here.
func refuseNonHumanTarget(ctx context.Context, log *audit.Logger, by accountActor, target *User, action string, humans humanAdminOnIdentity) error {
	if !target.IsAgent() {
		return nil
	}
	if by.nonHuman {
		return refuseNonHumanAdminCall(ctx, log, by.id, target.ID, action, refusalNonHumanTarget)
	}
	if humans == humansUseIdentityControls {
		return fmt.Errorf("%w: %s", ErrUseNonHumanIdentityControls, action)
	}
	return nil
}

// refuseNonHumanCredentialCall refuses admin, when it is a non-human
// identity, a call that makes a credential, a link or an account for
// someone else: such an identity stands behind no person, and what the call
// hands back would let one sign in as another.
func refuseNonHumanCredentialCall(ctx context.Context, log *audit.Logger, admin *User, action string) error {
	if !admin.IsAgent() {
		return nil
	}
	return refuseNonHumanAdminCall(ctx, log, admin.ID, "", action, refusalNonHumanCredential)
}

// refuseNonHumanAdminCall audits and returns ErrPermissionDenied for an admin
// call refused for what its caller is.
func refuseNonHumanAdminCall(ctx context.Context, log *audit.Logger, actorID, targetID, action, reason string) error {
	opts := []audit.Option{
		audit.WithActor(actorID), audit.WithSuccess(false),
		audit.WithDetails(map[string]any{"reason": reason, "action": action}),
	}
	if targetID != "" {
		opts = append(opts, audit.WithTarget(targetID))
	}
	log.Log(ctx, audit.EventTenantAdminRefused, opts...)
	return ErrPermissionDenied
}

// refuseRoleAboveCaller refuses an account given a role that outranks the
// role admin acts with (effectiveRole), so a call that creates an account
// never hands out more authority than its caller holds.
func refuseRoleAboveCaller(ctx context.Context, admin *User, role string) error {
	if roleRank(role) > roleRank(effectiveRole(ctx, admin)) {
		return fmt.Errorf("%w: a role above your own cannot be given", ErrPermissionDenied)
	}
	return nil
}
