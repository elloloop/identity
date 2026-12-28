package service

import "context"

// fakeUserDirectory resolves users by project and id, as accounts are
// partitioned: a user put in one project is not found in another.
type fakeUserDirectory struct {
	byID   map[string]*User
	getErr error
}

func newFakeUserDirectory() *fakeUserDirectory {
	return &fakeUserDirectory{byID: map[string]*User{}}
}

func (d *fakeUserDirectory) key(projectID, userID string) string { return projectID + "/" + userID }

func (d *fakeUserDirectory) set(projectID string, u *User) { d.byID[d.key(projectID, u.ID)] = u }

// put adds a user whose email is verified, as every action on an
// invitation requires.
func (d *fakeUserDirectory) put(projectID, id, emailAddr string) {
	d.set(projectID, &User{ID: id, Email: emailAddr, EmailVerified: true})
}

func (d *fakeUserDirectory) GetUserInProject(_ context.Context, projectID, userID string) (*User, error) {
	if d.getErr != nil {
		return nil, d.getErr
	}
	u, ok := d.byID[d.key(projectID, userID)]
	if !ok {
		return nil, nil
	}
	out := *u
	return &out, nil
}

var _ UserDirectory = (*fakeUserDirectory)(nil)

// ── Harness ──────────────────────────────────────────────────────────────

// ── CreateTenantInvitation ───────────────────────────────────────────────

// ── AcceptTenantInvitation ───────────────────────────────────────────────

// ── ListTenantInvitations / ListTenantMembers ────────────────────────────

// ── RemoveTenantMember ───────────────────────────────────────────────────

// ── Constructor defaults ─────────────────────────────────────────────────
