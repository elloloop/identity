package service

import (
	"context"
	"errors"
)

// A platform admin is an account of the staff project
// (GATEWAY_STAFF_PROJECT_ID) that the host has granted the right to act as
// the operator: every operator RPC accepts its access token as it accepts the
// admin secret (ADR-0023). The grant, not anything in the account or its
// token, is what confers the right, so it can be revoked on its own and takes
// effect on the next call.

// ErrLastPlatformAdmin is returned when a platform admin would revoke the
// staff project's last grant, which would leave nobody but the admin secret
// able to act as the operator. Only the admin secret may do that. Mapped to
// CodeFailedPrecondition.
var ErrLastPlatformAdmin = errors.New("this is the last platform admin; only the admin secret may revoke it")

// ErrStaffProjectNotConfigured is returned by the platform-admin RPCs when
// GATEWAY_STAFF_PROJECT_ID is not set, so there is no project whose accounts
// could be granted. Mapped to CodeFailedPrecondition.
var ErrStaffProjectNotConfigured = errors.New("no staff project is configured: set GATEWAY_STAFF_PROJECT_ID")

// PlatformAdminGrant is one account's platform-admin grant.
type PlatformAdminGrant struct {
	// ProjectID is the staff project the account belongs to. A grant names
	// it so that pointing GATEWAY_STAFF_PROJECT_ID at another project leaves
	// the old project's grants without effect.
	ProjectID string
	UserID    string
	// GrantedBy is who granted it: a platform admin's user id, or empty for
	// the admin secret, which names nobody.
	GrantedBy   string
	CreatedAtMs int64
}

// PlatformAdminStore persists platform-admin grants. It exists only on the
// postgres control-plane driver.
type PlatformAdminStore interface {
	// GrantPlatformAdmin records g. The account must be an account of
	// g.ProjectID, else ErrNotFound. With firstOnly it grants only while the
	// project has no grant at all, else ErrPlatformAdminExists; the check and
	// the insert are one serialized decision, so concurrent first grants make
	// exactly one. Granting an account that already holds a grant changes
	// nothing and returns created=false.
	GrantPlatformAdmin(ctx context.Context, g PlatformAdminGrant, firstOnly bool) (created bool, err error)
	// RevokePlatformAdmin removes userID's grant in staffProjectID. Unless
	// allowLast it refuses, with ErrLastPlatformAdmin, to remove the
	// project's last grant; the check and the delete are one serialized
	// decision. revoked=false when userID held no grant.
	RevokePlatformAdmin(ctx context.Context, staffProjectID, userID string, allowLast bool) (revoked bool, err error)
	// IsPlatformAdmin reports whether userID holds a grant in
	// staffProjectID. It reads the store on every call.
	IsPlatformAdmin(ctx context.Context, staffProjectID, userID string) (bool, error)
	// ListPlatformAdmins returns staffProjectID's grants, oldest first.
	ListPlatformAdmins(ctx context.Context, staffProjectID string) ([]*PlatformAdminGrant, error)
}
