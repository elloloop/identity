package conformance

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
)

// roleGuest is the project role below member; the service keeps it private.
const roleGuest = "guest"

// acceptedAtMs is the time the cases below accept their invitations at.
const acceptedAtMs int64 = 1_700_000_000_000

// inviterRule is the rule a store is handed in these cases: the inviter must
// be active and hold the admin role, and no invitation gives more than the
// inviter holds. The service decides the real rule; what a driver owes is to
// apply whatever it is given to the inviter as the acceptance reads them.
func inviterRule(invites string) service.InviterAuthority {
	rank := map[string]int{roleGuest: -1, service.RoleMember: 0, service.RoleAdmin: 1}
	return service.InviterAuthority{
		ActingRole: func(inviter *service.User) string {
			if inviter.Status != service.StatusActive {
				return ""
			}
			return inviter.Role
		},
		MayInvite: func(role string) bool {
			held, ok := rank[role]
			return ok && held >= rank[service.RoleAdmin] && held >= rank[invites]
		},
	}
}

// invitationCase is one invitation to accept, and the standing of its inviter
// when it is.
type invitationCase struct {
	name string
	// role is the role the invitation gives.
	role string
	// inviter prepares the inviter, an account of the project holding admin,
	// and returns the id the invitation names (any id for one that names no
	// account of the project).
	inviter func(t *testing.T, r service.Repository, inviterID string) string
	// accepted is whether the acceptance is admitted.
	accepted bool
}

func keepInviter(*testing.T, service.Repository, string) string { return "" }

// runInvitationAcceptanceConformance pins Repository.AcceptInvitation: the
// inviter is judged as the acceptance reads them, the invitee is activated and
// the invitation marked accepted together or not at all, and an invitation is
// taken once. A driver that cannot make the check and the grant one unit
// fails here, not in a race.
func runInvitationAcceptanceConformance(t *testing.T, driver Driver) {
	t.Helper()
	if driver.SeedInvitation == nil {
		t.Fatalf("driver %q: runInvitationAcceptanceConformance needs SeedInvitation", driver.Name)
	}
	t.Run(driver.Name+"/InvitationAcceptance", func(t *testing.T) {
		t.Run("InviterAuthority", func(t *testing.T) { runInviterAuthority(t, driver) })
		t.Run("TakenOnce", func(t *testing.T) { runInvitationTakenOnce(t, driver) })
	})
}

func runInviterAuthority(t *testing.T, driver Driver) {
	t.Helper()
	setRole := func(role string) func(*testing.T, service.Repository, string) string {
		return func(t *testing.T, r service.Repository, inviterID string) string {
			t.Helper()
			if err := r.UpdateUser(context.Background(), inviterID, map[string]any{"role": role}); err != nil {
				t.Fatalf("set inviter role: %v", err)
			}
			return inviterID
		}
	}
	for _, c := range []invitationCase{
		{"an admin gives the admin role", service.RoleAdmin, keepInviter, true},
		{"an admin gives the member role", service.RoleMember, keepInviter, true},
		{"a demoted admin's admin invitation", service.RoleAdmin, setRole(service.RoleMember), false},
		{"a demoted admin's member invitation", service.RoleMember, setRole(service.RoleMember), false},
		{"a demoted guest's invitation", service.RoleMember, setRole(roleGuest), false},
		{
			"a deactivated inviter's invitation", service.RoleMember,
			func(t *testing.T, r service.Repository, id string) string {
				t.Helper()
				if err := r.UpdateUser(context.Background(), id, map[string]any{"status": service.StatusDeactivated}); err != nil {
					t.Fatalf("deactivate inviter: %v", err)
				}
				return id
			}, false,
		},
		{
			"a deleted inviter's invitation", service.RoleMember,
			func(t *testing.T, r service.Repository, id string) string {
				t.Helper()
				if err := r.DeleteUser(context.Background(), id); err != nil {
					t.Fatalf("delete inviter: %v", err)
				}
				return id
			}, false,
		},
		{
			"an inviter that is no account of the project", service.RoleMember,
			func(*testing.T, service.Repository, string) string { return "console-account-that-is-no-user" }, false,
		},
		{
			"an invitation that names no inviter", service.RoleMember,
			func(*testing.T, service.Repository, string) string { return "" }, false,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			r := driver.NewRepo(t)
			inviterID := createInviter(t, r)
			named := c.inviter(t, r, inviterID)
			if named == "" && c.name != "an invitation that names no inviter" {
				named = inviterID
			}
			invitee := createInvitee(t, r)
			invID := driver.SeedInvitation(t, r, service.InvitationRecord{
				TokenHash: "token-" + c.name, Email: "invitee@example.com", UserID: invitee,
				InvitedBy: named, Role: c.role,
				ExpiresAt: acceptedAtMs + int64(time.Hour/time.Millisecond), CreatedAt: acceptedAtMs - 1,
			})

			err := r.AcceptInvitation(ctx, service.InvitationAcceptance{
				Invitation:   &service.InvitationRecord{NodeID: invID, InvitedBy: named, Role: c.role},
				UserID:       invitee,
				Activation:   map[string]any{"password_hash": "chosen-hash", "status": service.StatusActive},
				AcceptedAtMs: acceptedAtMs,
				Inviter:      inviterRule(c.role),
			})

			got, getErr := r.GetUser(ctx, invitee)
			if getErr != nil || got == nil {
				t.Fatalf("GetUser(invitee) = %v, %v", got, getErr)
			}
			inv, findErr := r.FindInvitationByHash(ctx, "token-"+c.name)
			if findErr != nil || inv == nil {
				t.Fatalf("FindInvitationByHash = %v, %v", inv, findErr)
			}
			if c.accepted {
				if err != nil {
					t.Fatalf("AcceptInvitation: %v", err)
				}
				if got.Status != service.StatusActive || got.PasswordHash != "chosen-hash" {
					t.Fatalf("invitee after acceptance = status %q, hash %q", got.Status, got.PasswordHash)
				}
				if inv.AcceptedAt != acceptedAtMs {
					t.Fatalf("invitation AcceptedAt = %d, want %d", inv.AcceptedAt, acceptedAtMs)
				}
				return
			}
			if !errors.Is(err, service.ErrInviterMayNoLongerInvite) {
				t.Fatalf("AcceptInvitation = %v, want ErrInviterMayNoLongerInvite", err)
			}
			if got.Status != service.StatusInvited || got.PasswordHash != "" {
				t.Fatalf("a refused acceptance wrote the invitee: status %q, hash %q", got.Status, got.PasswordHash)
			}
			if inv.AcceptedAt != 0 {
				t.Fatalf("a refused acceptance spent the invitation: AcceptedAt = %d", inv.AcceptedAt)
			}
		})
	}
}

func runInvitationTakenOnce(t *testing.T, driver Driver) {
	t.Helper()
	ctx := context.Background()
	r := driver.NewRepo(t)
	inviterID := createInviter(t, r)
	invitee := createInvitee(t, r)
	invID := driver.SeedInvitation(t, r, service.InvitationRecord{
		TokenHash: "token-once", Email: "invitee@example.com", UserID: invitee,
		InvitedBy: inviterID, Role: service.RoleMember,
		ExpiresAt: acceptedAtMs + int64(time.Hour/time.Millisecond), CreatedAt: acceptedAtMs - 1,
	})
	accept := func(hash string, at int64) error {
		return r.AcceptInvitation(ctx, service.InvitationAcceptance{
			Invitation:   &service.InvitationRecord{NodeID: invID, InvitedBy: inviterID, Role: service.RoleMember},
			UserID:       invitee,
			Activation:   map[string]any{"password_hash": hash, "status": service.StatusActive},
			AcceptedAtMs: at,
			Inviter:      inviterRule(service.RoleMember),
		})
	}
	if err := accept("first-hash", acceptedAtMs); err != nil {
		t.Fatalf("first AcceptInvitation: %v", err)
	}
	if err := accept("second-hash", acceptedAtMs+1); !errors.Is(err, service.ErrInvitationUsed) {
		t.Fatalf("second AcceptInvitation = %v, want ErrInvitationUsed", err)
	}
	got, err := r.GetUser(ctx, invitee)
	if err != nil || got == nil {
		t.Fatalf("GetUser(invitee) = %v, %v", got, err)
	}
	if got.PasswordHash != "first-hash" {
		t.Fatalf("a second acceptance overwrote the invitee: hash %q", got.PasswordHash)
	}
	inv, err := r.FindInvitationByHash(ctx, "token-once")
	if err != nil || inv == nil || inv.AcceptedAt != acceptedAtMs {
		t.Fatalf("invitation after a second acceptance = %v, %v, want AcceptedAt %d", inv, err, acceptedAtMs)
	}
}

// runAcceptVsDemotion races the acceptance of an invitation against the
// demotion of its inviter, round after round. The demotion always lands. The
// acceptance either is admitted, leaving the invitee set up and the invitation
// accepted, or is refused, leaving neither; it never fails with an error of the
// store's own, such as a lock the driver did not wait for.
func runAcceptVsDemotion(t *testing.T, driver Driver) {
	t.Helper()
	if driver.SeedInvitation == nil {
		t.Fatalf("driver %q: the acceptance race needs SeedInvitation", driver.Name)
	}
	const rounds = 25
	ctx := context.Background()
	r := driver.NewRepo(t)
	for round := range rounds {
		inviterID, err := r.CreateUser(ctx, &service.User{
			Email: fmt.Sprintf("race-inviter-%d@example.com", round), Status: service.StatusActive, Role: service.RoleAdmin,
		})
		if err != nil {
			t.Fatalf("round %d: create inviter: %v", round, err)
		}
		inviteeEmail := fmt.Sprintf("race-invitee-%d@example.com", round)
		invitee, err := r.CreateUser(ctx, &service.User{
			Email: inviteeEmail, Status: service.StatusInvited, Role: service.RoleMember,
		})
		if err != nil {
			t.Fatalf("round %d: create invitee: %v", round, err)
		}
		hash := fmt.Sprintf("race-token-%d", round)
		invID := driver.SeedInvitation(t, r, service.InvitationRecord{
			TokenHash: hash, Email: inviteeEmail, UserID: invitee, InvitedBy: inviterID, Role: service.RoleAdmin,
			ExpiresAt: acceptedAtMs + int64(time.Hour/time.Millisecond), CreatedAt: acceptedAtMs - 1,
		})

		start := make(chan struct{})
		var wg sync.WaitGroup
		var acceptErr, demoteErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			acceptErr = r.AcceptInvitation(ctx, service.InvitationAcceptance{
				Invitation:   &service.InvitationRecord{NodeID: invID, InvitedBy: inviterID, Role: service.RoleAdmin},
				UserID:       invitee,
				Activation:   map[string]any{"status": service.StatusActive},
				AcceptedAtMs: acceptedAtMs,
				Inviter:      inviterRule(service.RoleAdmin),
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			demoteErr = r.UpdateUser(ctx, inviterID, map[string]any{"role": service.RoleMember})
		}()
		close(start)
		wg.Wait()

		if demoteErr != nil {
			t.Fatalf("round %d: the demotion failed: %v", round, demoteErr)
		}
		got, err := r.GetUser(ctx, invitee)
		if err != nil || got == nil {
			t.Fatalf("round %d: GetUser(invitee) = %v, %v", round, got, err)
		}
		inv, err := r.FindInvitationByHash(ctx, hash)
		if err != nil || inv == nil {
			t.Fatalf("round %d: FindInvitationByHash = %v, %v", round, inv, err)
		}
		switch {
		case acceptErr == nil:
			if got.Status != service.StatusActive || inv.AcceptedAt != acceptedAtMs {
				t.Fatalf("round %d: an admitted acceptance left the invitee %q and the invitation accepted at %d",
					round, got.Status, inv.AcceptedAt)
			}
		case errors.Is(acceptErr, service.ErrInviterMayNoLongerInvite):
			if got.Status != service.StatusInvited || inv.AcceptedAt != 0 {
				t.Fatalf("round %d: a refused acceptance left the invitee %q and the invitation accepted at %d",
					round, got.Status, inv.AcceptedAt)
			}
		default:
			t.Fatalf("round %d: AcceptInvitation = %v, want success or ErrInviterMayNoLongerInvite", round, acceptErr)
		}
	}
}

// createInviter makes the admin account an invitation is sent by.
func createInviter(t *testing.T, r service.Repository) string {
	t.Helper()
	id, err := r.CreateUser(context.Background(), &service.User{
		Email: "inviter@example.com", Status: service.StatusActive, Role: service.RoleAdmin,
	})
	if err != nil {
		t.Fatalf("create inviter: %v", err)
	}
	return id
}

// createInvitee makes the account an invitation is for, waiting to be set up.
func createInvitee(t *testing.T, r service.Repository) string {
	t.Helper()
	id, err := r.CreateUser(context.Background(), &service.User{
		Email: "invitee@example.com", Status: service.StatusInvited, Role: service.RoleMember,
	})
	if err != nil {
		t.Fatalf("create invitee: %v", err)
	}
	return id
}
