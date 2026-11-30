package service

import "time"

// Admits reports whether k admits u's kind.
func (k UserKinds) Admits(u *User) bool {
	switch k {
	case UserKindsNonHuman:
		return u.IsNonHumanIdentity()
	case UserKindsAll:
		return true
	default:
		return !u.IsNonHumanIdentity()
	}
}

func (f UserListFilter) Matches(u *User) bool {
	return u != nil &&
		(f.Email == "" || FoldEmail(u.Email) == FoldEmail(f.Email)) &&
		(f.ExternalID == "" || u.ExternalID == f.ExternalID) &&
		(f.IncludeAnonymous || !u.IsAnonymous) &&
		f.Kinds.Admits(u) &&
		(f.OwnerUserID == "" || u.OwnerUserID == f.OwnerUserID) &&
		(f.PendingOwnerUserID == "" || u.PendingOwnerUserID == f.PendingOwnerUserID)
}

func (u *User) SettleNonHumanIdentityTransfer(pendingOwnerID string, accept bool, atMs int64) bool {
	if !u.IsNonHumanIdentity() || pendingOwnerID == "" || u.PendingOwnerUserID != pendingOwnerID {
		return false
	}
	if accept {
		u.OwnerUserID = pendingOwnerID
	}
	u.PendingOwnerUserID = ""
	u.UpdatedAt = time.UnixMilli(atMs)
	return true
}

func (u *User) SetNonHumanIdentityOwnership(expectedOwnerID, ownerID, pendingOwnerID string, atMs int64) bool {
	if !u.IsNonHumanIdentity() || expectedOwnerID == "" || ownerID == "" || u.OwnerUserID != expectedOwnerID {
		return false
	}
	u.OwnerUserID, u.PendingOwnerUserID = ownerID, pendingOwnerID
	u.UpdatedAt = time.UnixMilli(atMs)
	return true
}
