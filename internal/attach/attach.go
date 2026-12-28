package attach

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// Attach attaches the phone or the address that a finished proof proved to userID, an account a company made. The
// account and then the company's rule are locked first, so it never crosses with a reset of the account or with the
// company turning this off: whichever comes second sees what the first one did.
//
// It asks for a recent proof of the company's own way, and an attached login never counts as one. So a stolen phone
// that is attached cannot attach another. The person is told at the company's address. The same proof sent again
// answers as the first time. A refusal does not use the proof up.
func (s *Service) Attach(ctx context.Context, userID, proofID string) (identity.AttachedLogin, error) {
	var login identity.AttachedLogin
	err := s.db.InTx(ctx, func(ctx context.Context) error {
		account, err := s.attachable(ctx, userID)
		if err != nil {
			return err
		}
		rule, err := s.rules.Hold(ctx, account.TenantID)
		if err != nil {
			return fmt.Errorf("holding a company's rule: %w", err)
		}
		before, err := s.again(ctx, account, proofID)
		if err != nil {
			return err
		}
		if before != nil {
			login = *before
			return nil
		}
		name, err := s.prove(ctx, proofID)
		if err != nil {
			return err
		}
		if err := s.allowed(ctx, rule, name); err != nil {
			return err
		}
		var added bool
		if login, added, err = s.put(ctx, account, name); err != nil || !added {
			return err
		}
		return s.wasAttached(ctx, login)
	})
	if err != nil {
		return identity.AttachedLogin{}, err
	}
	return login, nil
}

// attachable locks an account and refuses one that takes no attached login: one that may not be used, and one a person
// made, which takes ways of its own.
func (s *Service) attachable(ctx context.Context, userID string) (*store.AttachedAccount, error) {
	account, err := s.attached.LockAccount(ctx, identity.ProjectOf(ctx).ID, userID)
	if err != nil {
		return nil, fmt.Errorf("locking an account: %w", err)
	}
	if account == nil || !identity.IsActiveStatus(account.Status) {
		return nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountNotActive, "The account is not active.")
	}
	if account.TenantID == "" {
		return nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedToOwnAccount,
			"This account is your own. Add the phone or the address to it as a way of yours.")
	}
	return account, nil
}

// prove asks the session for the company's own way, proved recently, and then uses the proof up. The gate asks the
// same of the call that adds an identifier, and other calls that come here ask for less.
func (s *Service) prove(ctx context.Context, proofID string) (identity.Name, error) {
	missing, err := s.sessions.Own(ctx, identity.CallerOf(ctx).SID, true)
	if err != nil {
		return identity.Name{}, fmt.Errorf("reading what a session has proved: %w", err)
	}
	if len(missing) > 0 {
		return identity.Name{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedNeedsCompanysWay,
			"Prove again how your company signs you in. A phone or an address of your own does not count for this.").Until(missing)
	}
	proven, err := s.proofs.Take(ctx, proofID)
	if err != nil {
		return identity.Name{}, err
	}
	return provedByCode(proven)
}

// allowed reads what mayAttach asks about a name and refuses one it does not let in.
func (s *Service) allowed(ctx context.Context, rule identity.TenantRule, name identity.Name) error {
	controlled, personal := false, true
	if name.Kind == identity.KindEmail {
		controller, err := s.rules.Controller(ctx, name.Domain)
		if err != nil {
			return fmt.Errorf("reading which company controls a domain: %w", err)
		}
		controlled = controller != nil
		personal = s.ownAddress(identity.ProjectOf(ctx).Ways, name.Domain)
	}
	return mayAttach(rule, name.Kind, controlled, personal)
}

// wasAttached writes the line in the company's audit list and tells the person.
func (s *Service) wasAttached(ctx context.Context, login identity.AttachedLogin) error {
	line, err := auditLine(auditAttached, login, "")
	if err != nil {
		return err
	}
	if err := s.events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing that a login was attached: %w", err)
	}
	return s.tell(ctx, toldAdded, login)
}

// again returns the login that proofID attached to the account before, or nil when it attached none. A lost answer
// is so asked for again without a second code. A login that was taken off since is not put back by its old proof, and
// one that went unused too long is not said to be there: it signs nothing in.
func (s *Service) again(ctx context.Context, account *store.AttachedAccount, proofID string) (*identity.AttachedLogin, error) {
	proven, err := s.proofs.Taken(ctx, proofID)
	if err != nil {
		return nil, fmt.Errorf("reading a proof that was used: %w", err)
	}
	if proven == nil {
		return nil, nil //nolint:nilnil // Nil is "it attached none", and the proof is then taken or refused.
	}
	name, err := provedByCode(*proven)
	var other *identity.Refusal
	if errors.As(err, &other) { // The proof served something else. Taking it says that it was used.
		return nil, nil //nolint:nilnil // As above.
	}
	if err != nil {
		return nil, err
	}
	project := identity.ProjectOf(ctx)
	login, err := s.attached.ByValue(ctx, project.ID, account.TenantID, name.Kind, name.Value)
	if err != nil {
		return nil, fmt.Errorf("reading what a company has under a phone or an address: %w", err)
	}
	if login == nil || login.UserID != account.ID || login.LastUsedAtMs <= liveAfter(s.now(), project.Ways.AttachedUnusedDays) {
		return nil, nil //nolint:nilnil // As above.
	}
	return login, nil
}

// put writes the login, or finds it there already, and says whether it was added now. One that the company has on
// another account and that went unused too long does not stand in the way: the number may be this person's by now, so
// the old one is deleted with what it had opened.
func (s *Service) put(ctx context.Context, account *store.AttachedAccount, name identity.Name) (login identity.AttachedLogin, added bool, err error) {
	project, now := identity.ProjectOf(ctx), s.now()
	live := liveAfter(now, project.Ways.AttachedUnusedDays)
	held, err := s.attached.ByValue(ctx, project.ID, account.TenantID, name.Kind, name.Value)
	if err != nil {
		return login, false, fmt.Errorf("reading what a company has under a phone or an address: %w", err)
	}
	switch {
	case held == nil:
	case held.LastUsedAtMs <= live:
		if err := s.giveWay(ctx, *held); err != nil {
			return login, false, err
		}
	case held.UserID == account.ID:
		stamped, err := s.attached.Stamp(ctx, project.ID, held.ID, account.ID, live, now)
		if err != nil {
			return login, false, fmt.Errorf("noting that an attached login was proved again: %w", err)
		}
		if stamped == nil {
			return login, false, errors.New("noting that an attached login was proved again: it went although its row is held")
		}
		return *stamped, false, nil
	default:
		return login, false, attachedElsewhere()
	}

	if err := s.roomFor(ctx, account.ID, name.Kind, live); err != nil {
		return login, false, err
	}
	login = identity.AttachedLogin{
		ID: identity.NewID(), ProjectID: project.ID, TenantID: account.TenantID, UserID: account.ID,
		Kind: name.Kind, Value: name.Value, AddedAtMs: now, LastUsedAtMs: now,
	}
	added, err = s.attached.Insert(ctx, login)
	if err != nil {
		return identity.AttachedLogin{}, false, fmt.Errorf("attaching a login: %w", err)
	}
	if !added { // Somebody attached it who did not hold the company's rule.
		return identity.AttachedLogin{}, false, attachedElsewhere()
	}
	return login, true, nil
}

// giveWay deletes a login that went unused too long, so that somebody who proved the same phone or address now can
// have it.
func (s *Service) giveWay(ctx context.Context, quiet identity.AttachedLogin) error {
	gone, err := s.attached.DeleteOne(ctx, quiet.ProjectID, quiet.TenantID, quiet.UserID, quiet.ID)
	if err != nil {
		return fmt.Errorf("deleting an attached login that went unused: %w", err)
	}
	if gone == nil {
		return errors.New("deleting an attached login that went unused: it went although its row is held")
	}
	return s.end(ctx, []identity.AttachedLogin{*gone}, whyUnused, bySystem)
}

// roomFor refuses one more login of a kind on an account that has as many as the project lets it. Phones and addresses
// are counted apart, and those that went unused too long are not counted.
func (s *Service) roomFor(ctx context.Context, userID, kind string, liveAfterMs int64) error {
	project := identity.ProjectOf(ctx)
	mine, err := s.attached.OfAccounts(ctx, project.ID, []string{userID}, liveAfterMs)
	if err != nil {
		return fmt.Errorf("reading what is attached to an account: %w", err)
	}
	most := project.Ways.MaxEmails
	if kind == identity.KindPhone {
		most = project.Ways.MaxPhones
	}
	has := 0
	for _, login := range mine {
		if login.Kind == kind {
			has++
		}
	}
	if has >= most {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedTooMany,
			"This account has as many of these as it may have. Take one off first.")
	}
	return nil
}

// attachedElsewhere names no account: whoever asks is not told which colleague has it.
func attachedElsewhere() error {
	return identity.Refuse(connect.CodeAlreadyExists, refusal.AttachedElsewhere,
		"Another account of this company has it. One of its admins can take it off there.")
}

// provedByCode returns the one phone or address that a code proved, and refuses every other proof. A provider's word
// for an address is not taken here: only what reached the person's own mailbox or phone is attached.
func provedByCode(p identity.Proven) (identity.Name, error) {
	kinds := map[string]string{identity.WayPhoneCode: identity.KindPhone, identity.WayEmailCode: identity.KindEmail}
	if kind, byCode := kinds[p.Way]; byCode && len(p.Names) == 1 && p.Names[0].Kind == kind {
		return p.Names[0], nil
	}
	return identity.Name{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedNotByCode,
		"Prove the phone or the address with a code that is sent to it.")
}

// mayAttach decides whether a company's rule lets its people attach something of kind. controlled says that a company
// verified the address's domain, and personal that the project takes the address as a person's own.
//
// The rule is asked first, so somebody at a company that has this off learns nothing about a domain.
func mayAttach(rule identity.TenantRule, kind string, controlled, personal bool) error {
	switch {
	case !allows(rule, kind):
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedKindNotAllowed,
			"Your company does not let its people attach this to their account.")
	case controlled:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedOnCompanyDomain,
			"This address belongs to a company. Use one of your own.")
	case !personal:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedNotPersonal,
			"This address does not count as your own here. Use one at a public mail provider.")
	}
	return nil
}
