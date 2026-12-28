package account

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const (
	// ticketEnrolment is what the ticket is for that a guardian is given with a child's account, so the child adds the
	// first passkey. Whoever makes the account mints it.
	ticketEnrolment = "passkey_enrolment"
	// credentialIDMost is how many bytes an id of a device's credential may have.
	credentialIDMost = 4096
)

// Registered is a passkey that was added, and the first session of an account that was opened with a ticket.
type Registered struct {
	Passkey ListedPasskey
	// SignedIn is nil for somebody who had a session already.
	SignedIn *identity.SignedIn
}

// BeginPasskey makes the options a device answers with a new passkey. ticket stands for the account where nobody is
// signed in.
func (s *Service) BeginPasskey(ctx context.Context, ticket string) (optionsJSON, challengeID string, err error) {
	u, _, _, err := s.forPasskey(ctx, ticket)
	if err != nil {
		return "", "", err
	}
	// The device lists the passkey under both, so two children on one tablet can tell theirs apart.
	label := cmp.Or(u.Email, u.Username, u.PhoneNumber, u.ID)
	return s.d.Ceremonies.BeginAdd(ctx, u.ID, label, cmp.Or(u.Name, label))
}

// CompletePasskey keeps the passkey a device made. With a ticket it signs the account in for the first time as well.
//
// A passkey that was made with a ticket signs in and approves nothing, as nobody was there who had proved anything.
// An answer is good for one passkey: sent again it is refused as wrong.
func (s *Service) CompletePasskey(ctx context.Context, challengeID, credentialJSON, device, ticket string) (Registered, error) {
	if challengeID == "" || credentialJSON == "" {
		return Registered{}, identity.Refuse(connect.CodeInvalidArgument, refusal.PasskeyRequestInvalid,
			"The challenge and the answer of the device are needed.")
	}
	u, carried, byTicket, err := s.forPasskey(ctx, ticket)
	if err != nil {
		return Registered{}, err
	}
	proven, err := s.d.Ceremonies.CheckAdd(ctx, challengeID, credentialJSON, u.ID, device, !byTicket)
	if err != nil {
		return Registered{}, err
	}
	var added Registered
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		added = Registered{}
		// It may have been switched off since it was read.
		locked, err := s.Lock(ctx, u.ID)
		if err != nil {
			return err
		}
		if len(locked) == 0 {
			return accountUnknown()
		}
		if err := mayPasskey(locked[0]); err != nil {
			return err
		}
		// So may the ticket: the passkeys were reset, or whoever got the ticket is no guardian any more.
		if byTicket {
			if err := s.enrols(ctx, u.ID, carried); err != nil {
				return err
			}
		}
		if err := proven.Spend(ctx); err != nil {
			return err
		}
		if byTicket {
			signedIn, err := s.d.Sessions.Open(ctx, identity.NewSession{
				UserID: u.ID,
				Proved: []identity.SessionProof{{
					CredentialID: proven.CredentialID, Way: identity.WayPasskey, TwoSteps: proven.TwoSteps, ProvedAtMs: s.now(),
				}},
			})
			if err != nil {
				return err
			}
			added.SignedIn = &signedIn
		}
		added.Passkey, err = s.listedPasskey(ctx, u.ID, proven.CredentialID)
		return err
	})
	if err != nil {
		return Registered{}, err
	}
	observability.LoggerFor(ctx, s.d.Log).Info("passkey_added",
		zap.String("user_id", u.ID), zap.Bool("by_ticket", byTicket))
	return added, nil
}

// forPasskey returns the account a passkey is to be added to: the caller's, or the one a ticket stands for, with what
// that ticket carries.
func (s *Service) forPasskey(ctx context.Context, ticket string) (u identity.User, carried json.RawMessage, byTicket bool, err error) {
	if ticket == "" {
		u, err = s.callerForPasskey(ctx)
		return u, nil, false, err
	}
	if identity.CallerOf(ctx).SID != "" {
		return identity.User{}, nil, false, identity.Refuse(connect.CodeInvalidArgument, refusal.PasskeyTicketInvalid,
			"A ticket is for somebody who is not signed in.")
	}
	userID, carried, ok, err := s.d.Tickets.Read(ctx, ticketEnrolment, ticket)
	if err != nil {
		return identity.User{}, nil, false, fmt.Errorf("reading a ticket to add a passkey: %w", err)
	}
	if !ok {
		return identity.User{}, nil, false, noPasskeyTicket()
	}
	theirs, err := s.User(ctx, userID)
	if err != nil {
		return identity.User{}, nil, false, err
	}
	if theirs == nil {
		return identity.User{}, nil, false, noPasskeyTicket()
	}
	if err := s.enrols(ctx, userID, carried); err != nil {
		return identity.User{}, nil, false, err
	}
	if err := mayPasskey(*theirs); err != nil {
		return identity.User{}, nil, false, err
	}
	return *theirs, carried, true, nil
}

// enrols refuses a ticket that was good when it was signed and puts no passkey on the account any more. The refusal is
// the one for a ticket that is wrong or too old.
func (s *Service) enrols(ctx context.Context, userID string, carried json.RawMessage) error {
	still, err := s.d.Family.Enrols(ctx, userID, carried)
	if err != nil {
		return fmt.Errorf("reading whether a ticket still adds a passkey: %w", err)
	}
	if !still {
		return noPasskeyTicket()
	}
	return nil
}

// callerForPasskey returns the caller's own account where it may have passkeys.
func (s *Service) callerForPasskey(ctx context.Context) (identity.User, error) {
	var u identity.User
	err := s.d.DB.InTx(ctx, func(ctx context.Context) (err error) {
		if u, err = s.callersAccount(ctx); err != nil {
			return err
		}
		return mayPasskey(u)
	})
	if err != nil {
		return identity.User{}, err
	}
	return u, nil
}

// mayPasskey refuses an account that takes no passkey. One without a name has to get a name first.
func mayPasskey(u identity.User) error {
	if u.IsNonHumanIdentity() || u.IsAnonymous {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.PasskeyNotForCaller,
			"A passkey is for the account of a person with a name to sign in by.")
	}
	if !identity.StatusCanSignIn(u.Status) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
			"The state of the account allows no passkey.")
	}
	return nil
}

// AddPasskey keeps a new passkey and does what goes with a way being added. It is false when the project has the
// credential already. It runs in the caller's transaction, with the account locked.
func (s *Service) AddPasskey(ctx context.Context, p identity.PasskeyCredRecord) (bool, error) {
	// Whose way it counts as is decided by what the account had before. An account that was made in this transaction
	// had nothing, so its first passkey is its own.
	v, err := s.visitor(ctx, p.UserID)
	if err != nil {
		return false, err
	}
	added, err := s.d.Passkeys.Insert(ctx, passkeyRowOf(identity.ProjectOf(ctx).ID, p))
	if err != nil {
		return false, fmt.Errorf("writing a passkey: %w", err)
	}
	if !added {
		return false, nil
	}
	if err := s.mark(ctx, p.UserID, door.HeldPasskey, p.CredentialID, door.HeldBy(v.Visitor)); err != nil {
		return false, err
	}
	u, err := s.User(ctx, p.UserID)
	if err != nil {
		return false, err
	}
	// An account nobody signed in to yet is made with this passkey, and there is nobody to warn.
	if u != nil && u.LastLoginAtMs > 0 {
		if err := s.tellPasskey(ctx, tellWayAdded, p); err != nil {
			return false, err
		}
	}
	if err := s.auditPasskey(ctx, auditPasskeyAdded, p.UserID, p.CredentialID); err != nil {
		return false, err
	}
	return true, nil
}

// tellPasskey tells the holder of an account that a passkey was added to it, or taken off.
func (s *Service) tellPasskey(ctx context.Context, kind string, p identity.PasskeyCredRecord) error {
	err := s.d.Teller.Tell(ctx, kind, identity.Told{
		ProjectID: identity.ProjectOf(ctx).ID, EventID: p.NodeID, UserID: p.UserID,
		Fields: map[string]string{"what": whatPasskey},
	})
	if err != nil {
		return fmt.Errorf("telling the holder of an account of a passkey: %w", err)
	}
	return nil
}

// auditPasskey writes a line about a passkey to the audit list.
func (s *Service) auditPasskey(ctx context.Context, eventType, userID, credentialID string) error {
	details, err := json.Marshal(map[string]string{"credential_id": credentialID})
	if err != nil {
		return fmt.Errorf("writing which passkey it was: %w", err)
	}
	err = s.d.Events.Audit(ctx, identity.AuditEvent{EventType: eventType, Target: userID, Success: true, Details: details})
	if err != nil {
		return fmt.Errorf("writing the audit line of a passkey: %w", err)
	}
	return nil
}

// Passkey returns a passkey by the id its device gave it, or nil.
func (s *Service) Passkey(ctx context.Context, credentialID string) (*identity.PasskeyCredRecord, error) {
	row, err := s.d.Passkeys.ByCredential(ctx, credentialID)
	if err != nil {
		return nil, fmt.Errorf("reading a passkey: %w", err)
	}
	if row == nil {
		return nil, nil //nolint:nilnil // A credential the project does not have is no error.
	}
	record := recordOf(*row)
	return &record, nil
}

// PasskeysOf returns the passkeys of an account, the newest first.
func (s *Service) PasskeysOf(ctx context.Context, userID string) ([]identity.PasskeyCredRecord, error) {
	rows, err := s.d.Passkeys.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the passkeys of an account: %w", err)
	}
	records := make([]identity.PasskeyCredRecord, 0, len(rows))
	for _, row := range slices.Backward(rows) {
		records = append(records, recordOf(row))
	}
	return records, nil
}

// recordOf is a passkey as other parts read it.
func recordOf(p store.Passkey) identity.PasskeyCredRecord {
	return identity.PasskeyCredRecord{
		NodeID: p.ID, CredentialID: p.CredentialID, UserID: p.UserID, PublicKey: p.PublicKey,
		ReauthenticationEligible: p.Eligible, SignCount: p.SignCount, DeviceName: p.DeviceName, AAGUID: p.AAGUID,
		Transports: p.Transports, BackupEligible: p.BackupEligible, BackupState: p.BackupState,
		CreatedAt: p.CreatedAtMs, LastUsedAt: p.LastUsedAtMs,
	}
}

// passkeyRowOf is a passkey as its table has it.
func passkeyRowOf(projectID string, p identity.PasskeyCredRecord) store.Passkey {
	return store.Passkey{
		ID: p.NodeID, ProjectID: projectID, CredentialID: p.CredentialID, UserID: p.UserID, PublicKey: p.PublicKey,
		Eligible: p.ReauthenticationEligible, SignCount: p.SignCount, DeviceName: p.DeviceName, AAGUID: p.AAGUID,
		Transports: p.Transports, BackupEligible: p.BackupEligible, BackupState: p.BackupState,
		CreatedAtMs: p.CreatedAt, LastUsedAtMs: p.LastUsedAt,
	}
}

// PasskeyUsed writes a passkey's new counter, whether it is in a backup now, and when it was used. It is false when
// the counter is not below the new one, unless both are 0.
func (s *Service) PasskeyUsed(ctx context.Context, credentialID string, signCount int64, backedUp bool) (bool, error) {
	used, err := s.d.Passkeys.Used(ctx, credentialID, signCount, backedUp, s.now())
	if err != nil {
		return false, fmt.Errorf("writing that a passkey was used: %w", err)
	}
	return used, nil
}

// HasPasskey says whether an account has a passkey that may approve things.
func (s *Service) HasPasskey(ctx context.Context, userID string) (bool, error) {
	have, err := s.PasskeysOf(ctx, userID)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(have, func(p identity.PasskeyCredRecord) bool { return p.ReauthenticationEligible }), nil
}

// ListedPasskey is a passkey of the caller's, and the company whose way it counts as, if any.
type ListedPasskey struct {
	identity.PasskeyCredRecord
	UnderTenantID string
}

// Passkeys returns the caller's passkeys.
func (s *Service) Passkeys(ctx context.Context) ([]ListedPasskey, error) {
	return s.listedPasskeys(ctx, identity.CallerOf(ctx).UserID)
}

// listedPasskeys returns the passkeys of an account, the newest first, each with the company it counts as a way of.
func (s *Service) listedPasskeys(ctx context.Context, userID string) ([]ListedPasskey, error) {
	have, err := s.PasskeysOf(ctx, userID)
	if err != nil {
		return nil, err
	}
	marks, err := s.d.Marks.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading what counts as a company's way: %w", err)
	}
	under := make(map[string]string, len(marks))
	for _, mark := range marks {
		if mark.Kind == door.HeldPasskey {
			under[mark.CredentialID] = mark.TenantID
		}
	}
	listed := make([]ListedPasskey, len(have))
	for i, p := range have {
		listed[i] = ListedPasskey{PasskeyCredRecord: p, UnderTenantID: under[p.CredentialID]}
	}
	return listed, nil
}

// listedPasskey reads one passkey back that this transaction wrote.
func (s *Service) listedPasskey(ctx context.Context, userID, credentialID string) (ListedPasskey, error) {
	listed, err := s.listedPasskeys(ctx, userID)
	if err != nil {
		return ListedPasskey{}, err
	}
	for _, p := range listed {
		if p.CredentialID == credentialID {
			return p, nil
		}
	}
	return ListedPasskey{}, errors.New("a passkey that was just written is not there")
}

// DeletePasskey removes a passkey of the caller's. What only this passkey proved is proved no more, so a session it
// opened alone is over. The last thing that opens the account stays, and one of two passkeys may always go.
func (s *Service) DeletePasskey(ctx context.Context, credentialID string) error {
	if err := checkCredentialID(credentialID); err != nil {
		return err
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.callersAccount(ctx)
		if err != nil {
			return err
		}
		have, err := s.PasskeysOf(ctx, u.ID)
		if err != nil {
			return err
		}
		// The answer for somebody else's says nothing about whose it is.
		at := slices.IndexFunc(have, func(p identity.PasskeyCredRecord) bool { return p.CredentialID == credentialID })
		if at < 0 {
			return passkeyUnknown(connect.CodeNotFound)
		}
		if len(have) == 1 {
			if err := s.notLastWay(ctx, u.ID, identity.WayPasskey); err != nil {
				return err
			}
		}
		if _, err := s.d.Passkeys.Delete(ctx, u.ID, credentialID); err != nil {
			return fmt.Errorf("deleting a passkey: %w", err)
		}
		if err := s.d.Marks.ClearGone(ctx, u.ID); err != nil {
			return fmt.Errorf("clearing the mark of a passkey that is gone: %w", err)
		}
		if err := s.voidProofsOf(ctx, u.ID); err != nil {
			return err
		}
		_, err = s.d.Ending.Unproved(ctx, identity.ProjectOf(ctx).ID, []string{credentialID},
			identity.End{Why: whyWaysChanged, By: identity.CallerOf(ctx).By()})
		if err != nil {
			return fmt.Errorf("ending the sessions of a passkey: %w", err)
		}
		if err := s.tellPasskey(ctx, tellWayRemoved, have[at]); err != nil {
			return err
		}
		if err := s.auditPasskey(ctx, auditPasskeyRemoved, u.ID, credentialID); err != nil {
			return err
		}
		store.After(ctx, func(ctx context.Context) {
			observability.LoggerFor(ctx, s.d.Log).Info("passkey_removed", zap.String("user_id", u.ID))
		})
		return nil
	})
}

// notLastWay refuses to take an answer off an account that nothing else opens.
func (s *Service) notLastWay(ctx context.Context, userID, leaving string) error {
	rows, err := s.Of(ctx, userID)
	if err != nil {
		return err
	}
	answers, err := s.Answers(ctx, userID)
	if err != nil {
		return err
	}
	return lastWay(rows, answers, "", leaving)
}

// BeginApproving asks a device for one passkey of the caller's, so that it may approve things from then on.
func (s *Service) BeginApproving(ctx context.Context, credentialID string) (optionsJSON, challengeID string, err error) {
	u, err := s.approver(ctx, credentialID)
	if err != nil {
		return "", "", err
	}
	p, err := s.Passkey(ctx, credentialID)
	if err != nil {
		return "", "", err
	}
	if p == nil || p.UserID != u.ID {
		return "", "", passkeyUnknown(connect.CodePermissionDenied)
	}
	return s.d.Ceremonies.BeginNamed(ctx, u.ID, credentialID)
}

// CompleteApproving lets a passkey of the caller's approve things, once it answered with a check of who holds it. It
// adds no way, so nobody is told and no session ends.
func (s *Service) CompleteApproving(ctx context.Context, credentialID, challengeID, credentialJSON string) (ListedPasskey, error) {
	u, err := s.approver(ctx, credentialID)
	if err != nil {
		return ListedPasskey{}, err
	}
	proven, err := s.d.Ceremonies.CheckNamed(ctx, challengeID, credentialJSON, u.ID, credentialID)
	if err != nil {
		return ListedPasskey{}, err
	}
	var approves ListedPasskey
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.callersAccount(ctx); err != nil {
			return err
		}
		// It may have been removed since it answered. That is asked before the answer is used up: a passkey that is gone
		// has no counter to move, and its answer would be called wrong.
		theirs, err := s.d.Passkeys.MakeEligible(ctx, u.ID, credentialID)
		if err != nil {
			return fmt.Errorf("letting a passkey approve things: %w", err)
		}
		if !theirs {
			return passkeyUnknown(connect.CodePermissionDenied)
		}
		if err := proven.Spend(ctx); err != nil {
			return err
		}
		if err := s.auditPasskey(ctx, auditPasskeyApproves, u.ID, credentialID); err != nil {
			return err
		}
		approves, err = s.listedPasskey(ctx, u.ID, credentialID)
		return err
	})
	if err != nil {
		return ListedPasskey{}, err
	}
	observability.LoggerFor(ctx, s.d.Log).Info("passkey_approves", zap.String("user_id", u.ID))
	return approves, nil
}

// approver returns the caller's account where its session may let the passkey approve things. Whether the account has
// that passkey is not asked here.
func (s *Service) approver(ctx context.Context, credentialID string) (identity.User, error) {
	if err := checkCredentialID(credentialID); err != nil {
		return identity.User{}, err
	}
	if err := s.vouched(ctx); err != nil {
		return identity.User{}, err
	}
	return s.callerForPasskey(ctx)
}

// vouched refuses a session in which nothing but passkeys was proved a short while ago: a passkey cannot vouch for
// another. What a company opened vouches for nothing either, as only the holder's own ways do.
func (s *Service) vouched(ctx context.Context) error {
	caller := identity.CallerOf(ctx)
	v, err := s.visitor(ctx, caller.UserID)
	if err != nil {
		return err
	}
	v.Proofs, err = s.d.Proved.Of(ctx, caller.SID)
	if err != nil {
		return fmt.Errorf("reading what a session proved: %w", err)
	}
	// Without a way of the holder's own, the proofs that count are the company's.
	if door.OwnWays(v.Visitor) > 0 {
		for _, p := range door.CountedOwn(v.Visitor) {
			if p.Way != identity.WayPasskey && door.Recent(p, v.Project.Times.RecentSeconds, v.NowMs) {
				return nil
			}
		}
	}
	return identity.Refuse(connect.CodePermissionDenied, refusal.PasskeyNeedsAnotherProof,
		"Another way of your own than a passkey has to be proved a short while ago.")
}

// checkCredentialID refuses what cannot be the id of a device's credential.
func checkCredentialID(credentialID string) error {
	if credentialID == "" || len(credentialID) > credentialIDMost {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PasskeyRequestInvalid, "This is no id of a passkey.")
	}
	return nil
}

// passkeyUnknown refuses a passkey that is not the caller's, whether it is somebody else's or nobody's.
func passkeyUnknown(code connect.Code) error {
	return identity.Refuse(code, refusal.PasskeyUnknown, "You have no such passkey.")
}

func noPasskeyTicket() error {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.PasskeyTicketInvalid,
		"This ticket is not good, or it ran out.")
}
