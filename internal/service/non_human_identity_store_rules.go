package service

// IsActiveNonHumanIdentity reports whether u is what
// NonHumanIdentityRepository calls an active non-human identity: an account
// of that kind whose status is active. A store that judges in Go judges by
// it; one that judges in SQL writes the same rule there.
func (u *User) IsActiveNonHumanIdentity() bool {
	return u.IsAgent() && isActiveStatus(u.Status)
}
