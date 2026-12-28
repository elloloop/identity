package gate

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// platformAdminGranted and platformAdminRevoked are the types of the lines about who may make the host's calls.
const (
	platformAdminGranted = "platform_admin_granted"
	platformAdminRevoked = "platform_admin_revoked"
)

// FirstAdmin is the first platform admin, just made.
type FirstAdmin struct {
	UserID string
	Email  string
	// Password is one made here, and is shown this once. It is empty where the caller chose it.
	Password string
	// MachineID and KeyID are the non-human identity that was made beside the person, and its key. Both are empty where
	// none was asked for.
	MachineID string
	KeyID     string
}

// FirstMachine is the non-human identity a script asks for beside the first platform admin, so that it goes on under a
// name of its own.
type FirstMachine struct {
	// PublicKey is the key it signs in with, as it is kept. It tells a call that is sent again from another one.
	PublicKey []byte
	// Make makes the identity for its owner, with that key, in the transaction of the context.
	Make func(ctx context.Context, ownerUserID string) (identityID, keyID string, err error)
}

// PlatformAdmin is one person, or one non-human identity, that may make the host's calls.
type PlatformAdmin struct {
	UserID string
	// Email is the main address of the account, or empty where it has none that can be read.
	Email string
	// GrantedBy is the account that gave the role, or empty where the server's secret made the first.
	GrantedBy   string
	GrantedAtMs int64
}

// MakeFirstAdmin makes an account in the staff project and gives it the platform admin role, once in the life of a
// server. The account is an admin of the staff project too, so that it can ask the rest of the staff in.
func (s *Service) MakeFirstAdmin(ctx context.Context, email, password string) (FirstAdmin, error) {
	return s.makeFirst(ctx, email, password, nil)
}

// MakeFirstAdminAndMachine is MakeFirstAdmin with a non-human identity beside the person, which is theirs and has the
// role too. Sent again with the same address and the same key it changes nothing, and answers the same ids and no
// password.
func (s *Service) MakeFirstAdminAndMachine(ctx context.Context, email, password string, machine FirstMachine) (FirstAdmin, error) {
	return s.makeFirst(ctx, email, password, &machine)
}

func (s *Service) makeFirst(ctx context.Context, email, password string, machine *FirstMachine) (FirstAdmin, error) {
	ctx, err := s.staffProject(ctx)
	if err != nil {
		return FirstAdmin{}, err
	}
	name, err := mailName(email)
	if err != nil {
		return FirstAdmin{}, err
	}
	shown := ""
	if password == "" {
		shown = newPassword()
		password = shown
	} else if err := s.passwords.Fit(ctx, password, name); err != nil {
		return FirstAdmin{}, err
	}
	hash, err := s.passwords.Hash(ctx, password)
	if err != nil {
		return FirstAdmin{}, err
	}

	var first FirstAdmin
	err = s.db.InTx(ctx, func(ctx context.Context) (err error) {
		// Of two at once the second waits here, and then sees everything the first one wrote.
		if err := s.admins.Hold(ctx); err != nil {
			return fmt.Errorf("waiting for whoever else makes the first platform admin: %w", err)
		}
		holder, err := s.accounts.Holder(ctx, name)
		if err != nil {
			return fmt.Errorf("reading who has the address of the first platform admin: %w", err)
		}
		if holder != nil {
			first, err = s.madeBefore(ctx, holder.UserID, name, machine)
			return err
		}
		first, err = s.makeFirstWith(ctx, name, hash, machine)
		first.Password = shown
		return err
	})
	if err == nil {
		return first, nil
	}
	// The server's secret opened this call, so the gate let it through. That it made nobody is written here, after the
	// transaction that made nobody, as whoever sent it had the secret.
	if refused, is := errors.AsType[*identity.Refusal](err); is {
		s.auditRefusal(ctx, firstPlatformAdmin, "", refused.Reason)
	}
	return FirstAdmin{}, err
}

// makeFirstWith makes the account of the first platform admin, and the non-human identity where one is asked for. It
// refuses, and its caller's transaction leaves nothing of it, where there is a platform admin already.
func (s *Service) makeFirstWith(ctx context.Context, name identity.Name, hash string, machine *FirstMachine) (FirstAdmin, error) {
	now := s.now()
	// Nobody signs up here, so a staff project that lets nobody sign up can still be set up.
	user, err := s.accounts.Make(ctx, identity.NewAccount{Names: []identity.Name{name}, ByAdmin: true})
	if err != nil {
		return FirstAdmin{}, fmt.Errorf("making the account of the first platform admin: %w", err)
	}
	// It says so before anything else is made: this is the refusal of every call but one.
	alone, err := s.admins.GrantFirst(ctx, user.ID, now)
	if err != nil {
		return FirstAdmin{}, fmt.Errorf("giving the first platform admin the role: %w", err)
	}
	if !alone {
		return FirstAdmin{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.FirstAdminExists, "a platform admin exists already")
	}
	if err := s.settleFirst(ctx, user.ID, name, now); err != nil {
		return FirstAdmin{}, err
	}
	if err := s.passwords.Keep(ctx, user.ID, hash); err != nil {
		return FirstAdmin{}, fmt.Errorf("keeping the password of the first platform admin: %w", err)
	}
	made := FirstAdmin{UserID: user.ID, Email: name.Address}
	if err := s.auditFirst(ctx, user.ID); err != nil {
		return FirstAdmin{}, err
	}
	if machine == nil {
		return made, nil
	}

	made.MachineID, made.KeyID, err = machine.Make(ctx, user.ID)
	if err != nil {
		return FirstAdmin{}, fmt.Errorf("making the non-human identity of the first platform admin: %w", err)
	}
	if _, err := s.admins.Grant(ctx, made.MachineID, "", now); err != nil {
		return FirstAdmin{}, fmt.Errorf("giving the first non-human identity the role: %w", err)
	}
	if err := s.auditFirst(ctx, made.MachineID); err != nil {
		return FirstAdmin{}, err
	}
	return made, nil
}

// settleFirst makes the address of the first platform admin a proved one, as whoever has the server's secret answers
// for it, and makes the account an admin of the staff project.
func (s *Service) settleFirst(ctx context.Context, userID string, name identity.Name, nowMs int64) error {
	held, err := s.accounts.Holder(ctx, name)
	if err != nil {
		return fmt.Errorf("reading the address of the first platform admin: %w", err)
	}
	if held == nil || held.UserID != userID {
		return errors.New("the account of the first platform admin was made without its address")
	}
	proved, err := store.NewIdentifiers(s.db).Prove(ctx, held.ID, nowMs, 0)
	if err != nil {
		return fmt.Errorf("keeping the address of the first platform admin as proved: %w", err)
	}
	role := identity.RoleAdmin
	changed, err := store.NewUsers(s.db).Change(ctx, userID, store.UserChange{Role: &role}, nowMs)
	if err != nil {
		return fmt.Errorf("making the first platform admin an admin of the staff project: %w", err)
	}
	if !proved || !changed {
		return errors.New("the account of the first platform admin is gone in the transaction that made it")
	}
	return nil
}

// madeBefore answers a call that finds its address taken. It is the same call sent again where the account has the role
// and owns a non-human identity that has it too, with the key this call names. Anything else is an address somebody
// has.
func (s *Service) madeBefore(ctx context.Context, userID string, name identity.Name, machine *FirstMachine) (FirstAdmin, error) {
	held := identity.Refuse(connect.CodeAlreadyExists, refusal.FirstAdminHeld, "an account of the staff project has this email")
	if machine == nil {
		return FirstAdmin{}, held
	}
	projectID := identity.ProjectOf(ctx).ID
	key, retired, err := store.NewNonHumanKeys(s.db).ByPublicKey(ctx, projectID, machine.PublicKey)
	if err != nil {
		return FirstAdmin{}, fmt.Errorf("reading the key of the first non-human identity: %w", err)
	}
	if key == nil || retired {
		return FirstAdmin{}, held
	}
	owner, err := store.NewNonHumanAccounts(s.db).Get(ctx, projectID, key.IdentityID)
	if err != nil {
		return FirstAdmin{}, fmt.Errorf("reading the first non-human identity: %w", err)
	}
	if owner == nil || owner.OwnerUserID != userID {
		return FirstAdmin{}, held
	}
	for _, id := range []string{userID, key.IdentityID} {
		has, err := s.admins.Has(ctx, id)
		if err != nil {
			return FirstAdmin{}, fmt.Errorf("reading whether an account is a platform admin: %w", err)
		}
		if !has {
			return FirstAdmin{}, held
		}
	}
	return FirstAdmin{UserID: userID, Email: name.Address, MachineID: key.IdentityID, KeyID: key.ID}, nil
}

// GrantPlatformAdmin gives an account of the staff project the platform admin role, and says whether it was new.
func (s *Service) GrantPlatformAdmin(ctx context.Context, userID string) (bool, error) {
	ctx, err := s.staffProject(ctx)
	if err != nil {
		return false, err
	}
	added := false
	err = s.db.InTx(ctx, func(ctx context.Context) error {
		candidate, err := s.admins.Candidate(ctx, userID)
		if err != nil {
			return fmt.Errorf("reading the account that is to be a platform admin: %w", err)
		}
		if candidate == nil {
			return identity.Refuse(connect.CodeNotFound, refusal.PlatformAdminUnknown, "no account in the staff project has this id")
		}
		if err := suits(*candidate); err != nil {
			return err
		}
		if candidate.Kind == identity.UserKindNonHuman {
			if err := s.ownerHasRole(ctx, candidate.OwnerUserID); err != nil {
				return err
			}
		}
		added, err = s.admins.Grant(ctx, userID, identity.CallerOf(ctx).UserID, s.now())
		if err != nil {
			return fmt.Errorf("giving an account the platform admin role: %w", err)
		}
		if !added {
			return nil
		}
		return s.auditRole(ctx, identity.AuditEvent{EventType: platformAdminGranted, Target: userID, Success: true})
	})
	return added && err == nil, err
}

// ownerHasRole refuses a non-human identity whose owner is no platform admin. They hold its keys, so the role would be
// theirs too, and the gate counts it for nothing while they have none.
func (s *Service) ownerHasRole(ctx context.Context, ownerUserID string) error {
	has, err := s.admins.Has(ctx, ownerUserID)
	if err != nil {
		return fmt.Errorf("reading whether the owner of a non-human identity is a platform admin: %w", err)
	}
	if !has {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PlatformAdminUnsuited,
			"whoever owns the non-human identity is no platform admin")
	}
	return nil
}

// RevokePlatformAdmin takes the role away, and says whether the account had it. The last person who has it keeps it,
// whoever asks. A non-human identity counts for none, as nobody could sign in as it to give the role again.
func (s *Service) RevokePlatformAdmin(ctx context.Context, userID string) (bool, error) {
	ctx, err := s.staffProject(ctx)
	if err != nil {
		return false, err
	}
	had := false
	err = s.db.InTx(ctx, func(ctx context.Context) error {
		var last bool
		var err error
		had, last, err = s.admins.Revoke(ctx, userID)
		if err != nil {
			return fmt.Errorf("taking the platform admin role from an account: %w", err)
		}
		if last {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.PlatformAdminLast,
				"the last person who is a platform admin keeps the role; give it to another person first")
		}
		if !had {
			return nil
		}
		return s.auditRole(ctx, identity.AuditEvent{EventType: platformAdminRevoked, Target: userID, Success: true})
	})
	return had && err == nil, err
}

// PlatformAdmins lists everybody with the role, the first given first.
func (s *Service) PlatformAdmins(ctx context.Context) ([]PlatformAdmin, error) {
	ctx, err := s.staffProject(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.admins.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the platform admins: %w", err)
	}
	admins := make([]PlatformAdmin, len(rows))
	for i, row := range rows {
		admins[i] = PlatformAdmin{UserID: row.UserID, Email: row.Address, GrantedBy: row.GrantedBy, GrantedAtMs: row.CreatedAtMs}
	}
	return admins, nil
}

// staffProject puts the host's staff project in the context, whichever project the call came in by.
func (s *Service) staffProject(ctx context.Context) (context.Context, error) {
	inStaff, err := s.projects.With(ctx, s.host.StaffProjectID)
	if err != nil {
		return nil, fmt.Errorf("reading the staff project: %w", err)
	}
	return inStaff, nil
}

// auditFirst writes that the server's own secret gave an account the role.
func (s *Service) auditFirst(ctx context.Context, userID string) error {
	return s.auditRole(ctx, identity.AuditEvent{
		EventType: platformAdminGranted, Target: userID, Success: true, Details: json.RawMessage(`{"first":"true"}`),
	})
}

func (s *Service) auditRole(ctx context.Context, line identity.AuditEvent) error {
	if err := s.events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing down who may make the host's calls: %w", err)
	}
	return nil
}

// mailName reads the address the first platform admin is to have. Its value is the form in which two spellings of one
// mailbox are the same, and its address is the mailbox as typed.
func mailName(typed string) (identity.Name, error) {
	value, ok := emailaddr.Mailbox(typed)
	if !ok {
		return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.FirstAdminInvalid, "email: is not an address")
	}
	typed = strings.ToLower(strings.TrimSpace(typed))
	at := strings.LastIndexByte(typed, '@')
	domain := emailaddr.CanonicalizeDomain(typed[at+1:])
	return identity.Name{Kind: identity.KindEmail, Value: value, Address: typed[:at] + "@" + domain, Domain: domain}, nil
}

// suits says whether an account may be a platform admin. A person's is their own, with an address they proved, so that
// nobody else gets into it: no tenant, no parent, and nobody who reads a mailbox that was never theirs. A non-human
// identity is a person's, not a tenant's, whose admins may not be staff at all.
func suits(c store.AdminCandidate) error {
	why := ""
	switch {
	case !identity.IsActiveStatus(c.Status):
		why = "the account is not active"
	case c.Kind == identity.UserKindNonHuman && c.OwnerTenantID != "":
		why = "the non-human identity is a tenant's own"
	case c.Kind == identity.UserKindNonHuman:
	case c.Anonymous:
		why = "the account is a visitor's, with nothing to sign in by"
	case c.ManagedBy != "":
		why = "the account is one a tenant made and manages"
	case c.Child:
		why = "the account is a child's, which a guardian manages"
	case !c.Proved:
		why = "the account has no email address that was proved"
	}
	if why != "" {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PlatformAdminUnsuited, why)
	}
	return nil
}

// newPassword makes a password nobody chose. Its two random halves are over 200 bits. The rest of it is there for the
// rule for passwords alone, which asks for a small letter, a digit and a sign, whatever the halves happen to hold.
func newPassword() string {
	return rand.Text() + "-" + strings.ToLower(rand.Text()) + "7"
}
