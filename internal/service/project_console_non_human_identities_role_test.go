package service

import "testing"

// An identity that holds an admin role acts as a member while the project does
// not allow admin roles; every read and change the console answers with an
// identity says which role it acts with, beside the one it holds.
func TestProjectNonHumanIdentities_ReportsTheRoleItActsWith(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	f.setConsole(`{"owner_non_human_identity_actions": ["update","set_role"]}`)
	ctx := consoleCtx()
	f.target.mu.Lock()
	f.target.users[f.identity.ID].Role = RoleAdmin
	f.target.mu.Unlock()
	// The listing reads the project's accounts as the admin service does.
	const listedID = "identity-listed"
	people := f.dbs.of(testUsersProject)
	people.addUser(listedID, "", "Helper "+listedID, RoleAdmin, StatusActive)
	people.nodes[listedID].Payload[ufKind] = UserKindNonHuman

	actsAs := map[bool]string{false: RoleMember, true: RoleAdmin}
	check := func(allowed bool, where string, got *User) {
		t.Helper()
		if got == nil || got.Role != RoleAdmin {
			t.Fatalf("admin roles allowed %v, %s: %+v, want the stored admin role kept", allowed, where, got)
		}
		if got.EffectiveRole != actsAs[allowed] {
			t.Errorf("admin roles allowed %v, %s: effective role %q, want %q", allowed, where, got.EffectiveRole, actsAs[allowed])
		}
	}
	for _, allowed := range []bool{false, true} {
		f.projects.byID[testUsersProject].NonHumanIdentities = ProjectNonHumanIdentitiesConfig{AllowAdminRoles: allowed}

		got, err := f.svc.GetProjectNonHumanIdentity(ctx, f.call(), f.identity.ID)
		if err != nil {
			t.Fatalf("allowed %v: get: %v", allowed, err)
		}
		check(allowed, "get", got)

		page, err := f.svc.ListProjectNonHumanIdentities(ctx, f.call(), "", "", consoleUsersMaxPage)
		if err != nil {
			t.Fatalf("allowed %v: list: %v", allowed, err)
		}
		listedIt := false
		for _, listed := range page.Identities {
			if listed.ID == listedID {
				listedIt = true
				check(allowed, "list", listed)
			}
		}
		if !listedIt {
			t.Fatalf("allowed %v: the list leaves out %s", allowed, listedID)
		}

		updated, err := f.svc.UpdateProjectNonHumanIdentity(ctx, f.call(), f.identity.ID, "Renamed", "")
		if err != nil {
			t.Fatalf("allowed %v: update: %v", allowed, err)
		}
		check(allowed, "update", updated)
	}
}
