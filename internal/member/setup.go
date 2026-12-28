package member

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// How a set-up code is made and guessed at. The letters leave out those that are read wrong on paper.
const (
	codeLetters   = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	codeLength    = 12
	codeWrongEnds = 5
	// codeDraws is how many values of a random byte stand for a letter. The rest would make some letters likelier.
	codeDraws = 256 - 256%len(codeLetters)
)

// accountSetUp is the line of the audit list that says that an account was set up, and byLink, byCode and byProof are the
// ways it can be.
const (
	accountSetUp = "managed_account_set_up"
	byLink       = "by_link"
	byCode       = "by_code"
	byProof      = "by_proof"
)

// setUpLine is what that line says. InvitationID is empty where nothing was open to set the account up with.
type setUpLine struct {
	Way              string `json:"way"`
	FirstSetUp       bool   `json:"first_set_up"`
	InvitationID     string `json:"invitation_id,omitempty"`
	MembershipStatus string `json:"membership_status,omitempty"`
}

// setUpByLink sets a password on an account a company made, for whoever got the link by mail.
func (s *Service) setUpByLink(ctx context.Context, inv identity.TenantInvitation, p ToSignUp) (Entered, error) {
	if !inv.TokenOnlyInEmail {
		// Somebody beside the reader of the mailbox has seen this link.
		return Entered{}, setUpNotOpen()
	}
	// It is asked again under the locks. Here it saves the work of a password for a link that opens nothing.
	if _, err := s.openSetUp(ctx, inv); err != nil {
		return Entered{}, err
	}
	return s.finishSetUp(ctx, inv, p)
}

// setUpByCode sets a password on an account a company made, for whoever was handed a code. The name is asked for with
// it, so a code alone opens nothing, and guesses count against the name like wrong passwords.
//
// A name nobody has, the name of an account a person made, one without a code and one that is locked are answered in
// the words of a wrong code, and go the same way through the database.
func (s *Service) setUpByCode(ctx context.Context, p ToSignUp) (Entered, error) {
	userID, err := s.codeHolder(ctx, p.AccountName)
	if err != nil {
		return Entered{}, err
	}
	var refused *identity.Refusal
	if err := s.d.People.Locked(ctx, userID); errors.As(err, &refused) {
		return Entered{}, setUpCodeWrong()
	} else if err != nil {
		return Entered{}, fmt.Errorf("asking whether an account to set up is locked: %w", err)
	}
	inv, err := s.guessCode(ctx, userID, p.Token)
	if err != nil {
		return Entered{}, err
	}
	if inv == nil {
		if err := s.d.People.Wrong(ctx, userID); err != nil {
			return Entered{}, fmt.Errorf("counting a wrong set-up code against an account: %w", err)
		}
		return Entered{}, setUpCodeWrong()
	}
	return s.finishSetUp(ctx, *inv, p)
}

// SetUpByProof opens an account that was made for somebody and never set up, whose holder has just proved name, and
// says whether it did. No password is set and none is asked for. What is still open to set the account up ends, and
// a place that never began begins. It joins the transaction of the sign-in, which has the account locked.
//
// It changes nothing and says false where the account does not wait, where it does not sign in by name now, and where
// whoever made it would not have it opened now. An account that was started again stays shut too: its company did not
// trust any more what opened it, so only the link or the code it gave out since does.
func (s *Service) SetUpByProof(ctx context.Context, userID string, name identity.Name) (bool, error) {
	var opened bool
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		opened = false
		users, err := s.d.People.Lock(ctx, givenIDs(userID)...)
		if err != nil {
			return fmt.Errorf("holding an account that waits: %w", err)
		}
		u := userAmong(users, userID)
		if u == nil || u.Status != identity.StatusInvited || u.SetUpAtMs != 0 {
			return nil
		}
		held, err := s.d.Accounts.Holder(ctx, name)
		if err != nil {
			return fmt.Errorf("reading who has a name that was proved: %w", err)
		}
		if held == nil || held.UserID != u.ID || held.Use != identity.ForSignIn ||
			held.State != identity.IdentifierActive && held.State != identity.IdentifierUnproved {
			return nil
		}
		if u.ManagedByTenantID == "" {
			opened, err = s.openWelcomed(ctx, *u, name)
		} else {
			opened, err = s.openMade(ctx, *u, *held, name)
		}
		return err
	})
	if err != nil {
		return false, err
	}
	return opened, nil
}

// openMade is SetUpByProof for an account a company made. The company vouches for it with the domain of the address and
// with the place, so nobody asks whether the admin who made it is still one.
func (s *Service) openMade(ctx context.Context, u identity.User, held identity.Identifier, name identity.Name) (bool, error) {
	projectID, tenantID := identity.ProjectOf(ctx).ID, u.ManagedByTenantID
	companies, err := s.d.Companies.Lock(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("holding the company of an account that waits: %w", err)
	}
	places, err := s.d.Memberships.Lock(ctx, projectID, identity.Places{TenantID: tenantID, UserID: u.ID})
	if err != nil {
		return false, fmt.Errorf("holding the place of an account that waits: %w", err)
	}
	if len(companies) == 0 || len(places) == 0 {
		return false, nil
	}
	domains, err := s.d.Domains.Of(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("reading the domains of a company: %w", err)
	}
	if !opensByProof(companies[0], places[0], domains, held.Domain, s.now()) {
		return false, nil
	}
	var refused *identity.Refusal
	if err := s.admits(ctx, companies[0]); errors.As(err, &refused) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	first, err := s.d.People.SetUp(ctx, u.ID, "", "")
	if err != nil {
		return false, fmt.Errorf("setting up an account by a proof: %w", err)
	}
	invitationID, err := s.d.TenantInvitations.AcceptSetup(ctx, projectID, u.ID, s.now())
	if err != nil {
		return false, fmt.Errorf("ending the set-up link of an account: %w", err)
	}
	place, err := s.beginPlace(ctx, places[0], name)
	if err != nil {
		return false, err
	}
	return true, s.wasSetUp(ctx, u.ID, tenantID, setUpLine{
		Way: byProof, FirstSetUp: first, InvitationID: invitationID, MembershipStatus: place.Status,
	})
}

// opensByProof says whether a company still lets the holder of an address of its own open the account it made for them.
// A place that is suspended or paused, or that reached its end, says that the company stopped them before they came.
func opensByProof(company identity.Tenant, place identity.TenantMembership, domains []identity.Domain, domain string, nowMs int64) bool {
	opens := place.Status == identity.PlaceActive || place.Status == identity.PlacePending || place.Status == identity.PlaceInactive
	ours, _ := ourDomain(domains, "@"+domain)
	return opens && !pastEnd(place, nowMs) && ours != "" && (company.Status == companyClaimed || company.Status == companyLatent)
}

// wasSetUp ends a set-up, whichever way it came: it forgets the wrong codes typed before, which must not lock out
// whoever set the account up, and writes down that the account is open. The holder did it, also where no session says
// so yet.
func (s *Service) wasSetUp(ctx context.Context, userID, tenantID string, line setUpLine) error {
	if err := s.d.People.Right(ctx, userID); err != nil {
		return fmt.Errorf("forgetting the wrong codes of an account: %w", err)
	}
	details, err := json.Marshal(line)
	if err != nil {
		return fmt.Errorf("writing how an account was set up: %w", err)
	}
	if err := s.d.Events.Audit(ctx, identity.AuditEvent{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, EventType: accountSetUp, Actor: userID, Target: userID,
		Success: true, Details: details,
	}); err != nil {
		return fmt.Errorf("writing down that an account was set up: %w", err)
	}
	return nil
}

// codeHolder returns the account a company made that has this name, or an empty id.
func (s *Service) codeHolder(ctx context.Context, typed string) (userID string, err error) {
	kind := identity.KindUsername
	if strings.Contains(typed, "@") {
		kind = identity.KindEmail
	}
	n, ok, err := s.typedOrNot(ctx, kind, typed)
	if err != nil || !ok {
		return "", err
	}
	held, err := s.d.Accounts.Holder(ctx, n)
	if err != nil {
		return "", fmt.Errorf("reading who has the name of an account to set up: %w", err)
	}
	if held == nil {
		return "", nil
	}
	u, err := s.d.People.User(ctx, held.UserID)
	if err != nil {
		return "", fmt.Errorf("reading an account to set up: %w", err)
	}
	if u == nil || u.ManagedByTenantID == "" {
		return "", nil
	}
	return u.ID, nil
}

// guessCode compares a typed code with the open one of an account, and returns its invitation where it is right. A
// wrong one is counted, and the last one allowed ends the code. The row of the code is locked meanwhile, so guesses at
// the same moment come one after the other.
func (s *Service) guessCode(ctx context.Context, userID, typed string) (*identity.TenantInvitation, error) {
	projectID := identity.ProjectOf(ctx).ID
	hash := tokenHash(codeTyped(typed))
	var right *identity.TenantInvitation
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		right = nil
		inv, err := s.d.TenantInvitations.OpenCode(ctx, projectID, userID, s.now())
		if err != nil {
			return fmt.Errorf("reading the set-up code of an account: %w", err)
		}
		var id, kept string
		if inv != nil {
			id, kept = inv.ID, inv.TokenHash
		}
		if subtle.ConstantTimeCompare([]byte(hash), []byte(kept)) == 1 {
			right = inv
			return nil
		}
		// The caller refuses once this has committed, so the count of a wrong code stays.
		if _, err := s.d.TenantInvitations.WrongCode(ctx, projectID, id, codeWrongEnds); err != nil {
			return fmt.Errorf("counting a wrong set-up code: %w", err)
		}
		return nil
	})
	return right, err
}

// finishSetUp writes the password of an account that waits, uses up its invitation, and signs its holder in. The holder
// of a place that is not open keeps the password and gets no session.
func (s *Service) finishSetUp(ctx context.Context, inv identity.TenantInvitation, p ToSignUp) (Entered, error) {
	var name string // Empty keeps the one it was made with.
	if p.Name != "" {
		typed, err := nameLine(p.Name)
		if err != nil {
			return Entered{}, err
		}
		name = typed
	}
	address, err := s.d.People.Typed(ctx, identity.KindEmail, inv.Email)
	if err != nil {
		return Entered{}, fmt.Errorf("reading the address of an account to set up: %w", err)
	}
	if err := s.d.Passwords.Fit(ctx, p.Password, address); err != nil {
		return Entered{}, err
	}
	hash, err := s.d.Passwords.Hash(ctx, p.Password)
	if err != nil {
		return Entered{}, fmt.Errorf("hashing the password of an account to set up: %w", err)
	}
	var in Entered
	var open bool
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		in = Entered{}
		place, err := s.lockSetUp(ctx, inv)
		if err != nil {
			return err
		}
		first, err := s.useSetUp(ctx, inv, name, hash)
		if err != nil {
			return err
		}
		if place, err = s.beginPlace(ctx, place, address); err != nil {
			return err
		}
		way := byLink
		if inv.HandedOver {
			way = byCode
		}
		if err := s.wasSetUp(ctx, inv.UserID, inv.TenantID, setUpLine{
			Way: way, FirstSetUp: first, InvitationID: inv.ID, MembershipStatus: place.Status,
		}); err != nil {
			return err
		}
		u, err := s.d.People.User(ctx, inv.UserID)
		if err != nil {
			return fmt.Errorf("reading an account that was set up: %w", err)
		}
		if u == nil {
			return errors.New("an account that was locked and set up is gone")
		}
		in.User = *u
		if open = place.Status == identity.PlaceActive; !open {
			return nil
		}
		in.Session, err = s.d.Sessions.Open(ctx, identity.NewSession{
			UserID: u.ID, TenantID: inv.TenantID, NewAccount: first,
			Proved: []identity.SessionProof{{ProjectID: inv.ProjectID, Way: identity.WayPassword, ProvedAtMs: s.now()}},
		})
		return err
	})
	if err != nil {
		return Entered{}, err
	}
	if !open {
		return Entered{}, identity.Refuse(connect.CodePermissionDenied, refusal.MemberSuspended,
			"Your password is set, but your organization has stopped your access. Ask an admin there.")
	}
	return in, nil
}

// lockSetUp locks what a set-up changes, and returns the place of the account where it may still be set up.
func (s *Service) lockSetUp(ctx context.Context, inv identity.TenantInvitation) (identity.TenantMembership, error) {
	if _, err := s.d.People.Lock(ctx, inv.UserID); err != nil {
		return identity.TenantMembership{}, fmt.Errorf("holding an account to set up: %w", err)
	}
	if _, err := s.d.Companies.Lock(ctx, inv.TenantID); err != nil {
		return identity.TenantMembership{}, fmt.Errorf("holding the company of an account to set up: %w", err)
	}
	where := identity.Places{TenantID: inv.TenantID, UserID: inv.UserID}
	if _, err := s.d.Memberships.Lock(ctx, inv.ProjectID, where); err != nil {
		return identity.TenantMembership{}, fmt.Errorf("holding the place of an account to set up: %w", err)
	}
	locked, err := s.d.TenantInvitations.Lock(ctx, inv.ProjectID, inv.ID)
	if err != nil {
		return identity.TenantMembership{}, fmt.Errorf("holding the invitation of an account to set up: %w", err)
	}
	if locked == nil {
		return identity.TenantMembership{}, setUpNotOpen()
	}
	return s.openSetUp(ctx, *locked)
}

// openSetUp returns the place of the account an invitation sets up. It refuses, in one sentence for all, where the
// account may not be set up with it any more, or whoever sent it may not send one now.
func (s *Service) openSetUp(ctx context.Context, inv identity.TenantInvitation) (identity.TenantMembership, error) {
	u, err := s.d.People.User(ctx, inv.UserID)
	if err != nil {
		return identity.TenantMembership{}, fmt.Errorf("reading an account to set up: %w", err)
	}
	place, err := s.d.Memberships.Get(ctx, inv.ProjectID, inv.TenantID, inv.UserID)
	if err != nil {
		return identity.TenantMembership{}, fmt.Errorf("reading the place of an account to set up: %w", err)
	}
	company, err := s.d.Companies.ByID(ctx, inv.TenantID)
	if err != nil {
		return identity.TenantMembership{}, fmt.Errorf("reading the company of an account to set up: %w", err)
	}
	domains, err := s.d.Domains.Of(ctx, inv.TenantID)
	if err != nil {
		return identity.TenantMembership{}, fmt.Errorf("reading the domains of a company: %w", err)
	}
	if company == nil || !canSetUp(inv, u, place, *company, domains, s.now()) {
		return identity.TenantMembership{}, setUpNotOpen()
	}
	var refused *identity.Refusal
	if err := s.admits(ctx, *company); errors.As(err, &refused) {
		return identity.TenantMembership{}, setUpNotOpen()
	} else if err != nil {
		return identity.TenantMembership{}, err
	}
	inviter, err := s.d.People.User(ctx, inv.InvitedBy)
	if err != nil {
		return identity.TenantMembership{}, fmt.Errorf("reading who sent a set-up link: %w", err)
	}
	theirs, err := s.d.Memberships.Get(ctx, inv.ProjectID, inv.TenantID, inv.InvitedBy)
	if err != nil {
		return identity.TenantMembership{}, fmt.Errorf("reading the place of who sent a set-up link: %w", err)
	}
	if !stillStands(inv, theirs, inviter, s.now()) {
		return identity.TenantMembership{}, setUpNotOpen()
	}
	return *place, nil
}

// useSetUp makes the account active with its password and uses up the invitation. It says whether the account was
// never set up before.
func (s *Service) useSetUp(ctx context.Context, inv identity.TenantInvitation, name, hash string) (first bool, err error) {
	first, err = s.d.People.SetUp(ctx, inv.UserID, name, hash)
	if err != nil {
		return false, fmt.Errorf("setting up an account: %w", err)
	}
	done, err := s.d.TenantInvitations.Finish(ctx, inv.ProjectID, inv.ID, identity.InvitationAccepted, s.now())
	if err != nil {
		return false, fmt.Errorf("using up a set-up link: %w", err)
	}
	if !done {
		return false, errors.New("a set-up link that was locked and open could not be used up")
	}
	return first, nil
}

// beginPlace opens a place that never began, with the role it has. Any other place stays as it is.
func (s *Service) beginPlace(ctx context.Context, place identity.TenantMembership, address identity.Name) (identity.TenantMembership, error) {
	if place.Status != identity.PlacePending && place.Status != identity.PlaceInactive {
		return place, nil
	}
	held, err := s.d.Accounts.Holder(ctx, address)
	if err != nil {
		return identity.TenantMembership{}, fmt.Errorf("reading the address of an account that was set up: %w", err)
	}
	if held == nil || held.UserID != place.UserID {
		return identity.TenantMembership{}, errors.New("an account that was set up does not hold the address it was made with")
	}
	return s.Join(ctx, identity.NewPlace{
		TenantID: place.TenantID, UserID: place.UserID, IdentifierID: held.ID, Source: place.Source,
		Role: place.Role, Duties: place.Duties, EndsAtMs: place.EndsAtMs,
	})
}

// canSetUp says whether a set-up link or code may still be used.
func canSetUp(inv identity.TenantInvitation, u *identity.User, place *identity.TenantMembership, company identity.Tenant, domains []identity.Domain, nowMs int64) bool {
	if inv.UserID == "" || u == nil || place == nil || statusAt(inv, nowMs) != identity.InvitationPending {
		return false
	}
	waits := u.ID == inv.UserID && u.Status == identity.StatusInvited &&
		u.ManagedByTenantID == company.ID && u.SetupEpoch == inv.SetupEpoch
	domain, _ := ourDomain(domains, inv.Email)
	return waits && domain != "" && (company.Status == companyClaimed || company.Status == companyLatent)
}

// setUpNotOpen is the one refusal of every link or code that sets nothing up any more.
func setUpNotOpen() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.SetupNotOpen,
		"This does not set up an account any more. Ask your organization for a new link.")
}

// setUpCodeWrong is the one refusal of a name and a code that do not belong together.
func setUpCodeWrong() error {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.SetupCodeWrong,
		"The name and the code do not belong together. Check both, or ask your organization for a new code.")
}

// newCode makes a set-up code, and what is kept of it. Its letters are 59 bits, for an hour and five guesses.
func newCode() (code, hash string) {
	letters := make([]byte, 0, codeLength)
	var drawn [codeLength]byte
	for len(letters) < codeLength {
		_, _ = rand.Read(drawn[:]) // It never returns an error: a machine without randomness stops the program.
		for _, b := range drawn {
			if int(b) < codeDraws && len(letters) < codeLength {
				letters = append(letters, codeLetters[int(b)%len(codeLetters)])
			}
		}
	}
	code = string(letters)
	return code, tokenHash(code)
}

// codeTyped reads a code as a person types it off a piece of paper: in small letters, or in groups. A letter that is in
// no code makes it a wrong one.
func codeTyped(typed string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToUpper(r)
	}, typed)
}
