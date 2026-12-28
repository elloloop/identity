package member

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// Wanted is a name on one of a company's domains.
type Wanted struct {
	Username string
	Domain   string
}

// What a company may learn of a name it wants to give out.
const (
	NameFree        = "free"
	NameOurs        = "managed_by_this_tenant"
	NameUnavailable = "address_unavailable"
	NameUnverified  = "domain_unverified"
	NameInvalid     = "invalid"
)

// Checked is one name that was asked about. Address is empty where the name makes none.
type Checked struct {
	Address string
	Status  string
}

const (
	// setUpMail is the kind of message that carries a set-up link.
	setUpMail = "set_up_account"
	// checkedMost is how many names one call asks about.
	checkedMost = 100
	// wantedMost is how long a name in front of the "@" may be.
	wantedMost = 64
	// makeTries is how often an account is looked at anew where another call took its name meanwhile.
	makeTries = 3
)

// wantedShape is a name in front of the "@": no dot is first, last or beside another.
var wantedShape = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)*$`)

// errNameMoved says that a name was found with an account that this call has not locked. An account is locked before the
// company, so the call lets go of both and starts again.
var errNameMoved = errors.New("the name went to another account meanwhile")

// making is what one call that makes an account asks for, read and checked.
type making struct {
	offer identity.TenantInvitation
	name  string
	// address and username are the two names of the account. Only the first is ever written to.
	address  identity.Name
	username identity.Name
}

// makeAccount makes an account at one of the company's names for somebody, with a place there, and mails them the link
// that sets it up, or gives the caller the code that does. Asked again while nobody used it, it makes a new link or code
// and changes neither the account nor its name.
func (s *Service) makeAccount(ctx context.Context, p ToInvite) (Invited, error) {
	m, err := s.readMaking(ctx, p)
	if err != nil {
		return Invited{}, err
	}
	if !p.HandOver {
		// No answer holds the link, so without mail nobody would ever get it.
		if err := s.d.Relay.Ready(ctx, setUpMail); err != nil {
			return Invited{}, err
		}
	}
	if _, err := s.makerOf(ctx, p.TenantID); err != nil {
		return Invited{}, err
	}
	for range makeTries {
		made, err := s.makeOnce(ctx, p, m)
		if !errors.Is(err, errNameMoved) {
			return made, err
		}
	}
	return Invited{}, identity.Refuse(connect.CodeAborted, refusal.TenantConcurrentChange,
		"Somebody else is changing this account. Try again.")
}

// readMaking checks what was asked for, before anything is locked.
func (s *Service) readMaking(ctx context.Context, p ToInvite) (making, error) {
	offer, err := offered(p, identity.CallerOf(ctx), s.now())
	if err != nil {
		return making{}, err
	}
	if offer.EndsAtMs != 0 {
		return making{}, identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationEndInvalid,
			"An account your organization makes has no day on which its place ends.")
	}
	name, err := nameLine(p.DisplayName)
	if err != nil {
		return making{}, readAs(err, refusal.MadeAccountInvalid)
	}
	address, username, ok, err := s.madeNames(ctx, Wanted{Username: p.Username, Domain: p.Domain})
	if err != nil {
		return making{}, err
	}
	if !ok {
		return making{}, identity.Refuse(connect.CodeInvalidArgument, refusal.MadeAccountInvalid,
			"This username and domain make no address an account can have.")
	}
	project := identity.ProjectOf(ctx)
	offer.ProjectID, offer.HandedOver, offer.TokenOnlyInEmail = project.ID, p.HandOver, !p.HandOver
	if p.HandOver {
		offer.ExpiresAtMs = offer.CreatedAtMs + project.Ways.Times.SetupCodeSeconds*1000
	} else {
		delivery, err := s.d.People.Typed(ctx, identity.KindEmail, p.Email)
		if err != nil {
			return making{}, readAs(err, refusal.InvitationAddressInvalid)
		}
		if err := s.notKept(ctx, offer.TenantID, delivery); err != nil {
			return making{}, err
		}
		if err := s.linkReaches(ctx, delivery); err != nil {
			return making{}, err
		}
		offer.DeliveryEmail = delivery.Address
	}
	return making{offer: offer, name: name, address: address, username: username}, nil
}

// linkReaches refuses an address for a link that sets an account up where the mailbox opens with this login: nobody is in
// the account yet, so nobody could read it there.
func (s *Service) linkReaches(ctx context.Context, to identity.Name) error {
	company, err := s.controller(ctx, to.Domain)
	if err != nil {
		return err
	}
	if company == nil || !company.MailboxesHere {
		return nil
	}
	return identity.Refuse(connect.CodeInvalidArgument, refusal.MailboxBehindLogin,
		"The mailbox of this address opens with this login, so nobody can read the link there before the account is set up.")
}

// readAs gives a refusal of something that was typed the reason of the call it was typed for. Any other error stays.
func readAs(err error, reason refusal.Reason) error {
	var refused *identity.Refusal
	if !errors.As(err, &refused) {
		return err
	}
	return identity.Refuse(refused.Code, reason, refused.Say)
}

// refusedFor says whether an error is a refusal for this one reason.
func refusedFor(err error, reason refusal.Reason) bool {
	var refused *identity.Refusal
	return errors.As(err, &refused) && refused.Reason == reason
}

// makeOnce makes the account, or the new link or code for one that waits, and sends the mail of a link. A repeat of a
// call that was answered finds what that call made. It sends nothing and has no code, as only a digest of that is kept.
func (s *Service) makeOnce(ctx context.Context, p ToInvite, m making) (Invited, error) {
	secret, hash := newToken()
	if p.HandOver {
		secret, hash = newCode()
	}
	m.offer.TokenHash = hash
	var invitationID string
	var made *identity.TenantInvitation
	err := s.d.Events.Once(ctx, p.RequestID, p.Request, &invitationID, func(ctx context.Context) error {
		inv, err := s.makeIn(ctx, m)
		if err != nil {
			return err
		}
		invitationID, made = inv.ID, &inv
		return nil
	})
	if err != nil {
		return Invited{}, err
	}
	if made != nil && p.HandOver {
		return Invited{Invitation: *made, Code: secret}, nil
	}
	if made != nil {
		return Invited{Invitation: *made, Mail: s.deliver(ctx, setUpMail, *made, secret)}, nil
	}
	kept, err := s.d.TenantInvitations.Get(ctx, m.offer.ProjectID, invitationID)
	if err != nil {
		return Invited{}, fmt.Errorf("reading the set-up link a repeated call made: %w", err)
	}
	if kept == nil {
		return Invited{}, identity.Refuse(connect.CodeNotFound, refusal.InvitationNotFound, "This invitation is gone.")
	}
	return Invited{Invitation: s.asRead(*kept)}, nil
}

// makeIn is makeOnce inside its transaction. What the name is to the company is read again there, under the locks.
func (s *Service) makeIn(ctx context.Context, m making) (identity.TenantInvitation, error) {
	tenantID := m.offer.TenantID
	before, err := s.d.Accounts.Holder(ctx, m.address)
	if err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("reading who holds the name of an account to make: %w", err)
	}
	lockedID := ""
	if before != nil {
		lockedID = before.UserID
	}
	if _, err := s.d.People.Lock(ctx, givenIDs(identity.CallerOf(ctx).UserID, lockedID)...); err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("holding the accounts of a name to give: %w", err)
	}
	if _, err := s.holdInviting(ctx, m.offer); err != nil {
		return identity.TenantInvitation{}, err
	}
	if !m.offer.HandedOver { // A code goes to no mailbox, so nobody who reported the company reads of it.
		if err := s.d.Reports.MayInvite(ctx, tenantID, m.offer.DeliveryEmail); err != nil {
			return identity.TenantInvitation{}, err
		}
	}
	domains, err := s.d.Domains.Of(ctx, tenantID)
	if err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("reading the domains of a company: %w", err)
	}
	state, holder, err := s.nameState(ctx, tenantID, domains, m.address.Address)
	switch {
	case err != nil:
		return identity.TenantInvitation{}, err
	case state == NameFree:
		return s.makeNew(ctx, m)
	case state == NameUnverified:
		return identity.TenantInvitation{}, madeRefused(identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED)
	case state != NameOurs:
		return identity.TenantInvitation{}, madeRefused(identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_ADDRESS_UNAVAILABLE)
	case holder.ID != lockedID:
		return identity.TenantInvitation{}, errNameMoved
	default:
		return s.linkAgain(ctx, m, *holder)
	}
}

// givenIDs leaves out the empty ids: a caller that is a program has no account.
func givenIDs(ids ...string) []string {
	given := make([]string, 0, len(ids))
	for _, id := range ids {
		if id != "" {
			given = append(given, id)
		}
	}
	return given
}

// makeNew makes the account, which waits to be set up, and its place. Nobody is told of the account until then.
func (s *Service) makeNew(ctx context.Context, m making) (identity.TenantInvitation, error) {
	u, err := s.d.Accounts.Make(ctx, identity.NewAccount{
		Names: []identity.Name{m.address, m.username}, Profile: identity.Profile{Name: m.name},
		TenantID: m.offer.TenantID, Language: m.offer.Language, Status: identity.StatusInvited,
	})
	if refusedFor(err, refusal.IdentifierHeld) {
		// A person signed up by the name after it was looked at.
		return identity.TenantInvitation{}, madeRefused(identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_ADDRESS_UNAVAILABLE)
	}
	if err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("making an account for a company: %w", err)
	}
	if err := s.placeMade(ctx, m, u.ID); err != nil {
		return identity.TenantInvitation{}, err
	}
	return s.inviteMade(ctx, m, *u, map[string]string{"again": strconv.FormatBool(false)})
}

// placeMade gives an account the company made its place there, by the address the company gave it.
func (s *Service) placeMade(ctx context.Context, m making, userID string) error {
	address, err := s.d.Accounts.Holder(ctx, m.address)
	if err != nil {
		return fmt.Errorf("reading the address of an account a company made: %w", err)
	}
	if address == nil || address.UserID != userID {
		return errors.New("an account a company made does not hold the address it was made with")
	}
	_, err = s.Join(ctx, identity.NewPlace{
		TenantID: m.offer.TenantID, UserID: userID, IdentifierID: address.ID, Source: identity.ByAdding, Role: m.offer.Role,
	})
	return err
}

// linkAgain makes a new link for an account that nobody set up yet. The account keeps its name and its role: what the
// call says of them is for a new account. Somebody who was removed before they set it up is let in again, as the name
// could be given to nobody else.
func (s *Service) linkAgain(ctx context.Context, m making, u identity.User) (identity.TenantInvitation, error) {
	ours := madeRefused(identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_MANAGED_BY_THIS_TENANT)
	if u.Status != identity.StatusInvited || u.SetUpAtMs != 0 {
		return identity.TenantInvitation{}, ours
	}
	place, err := s.d.Memberships.Get(ctx, m.offer.ProjectID, m.offer.TenantID, u.ID)
	if err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("reading the place of an account a company made: %w", err)
	}
	if place == nil || place.Status == identity.PlacePending || place.Status == identity.PlaceInactive {
		if err := s.placeMade(ctx, m, u.ID); err != nil {
			return identity.TenantInvitation{}, err
		}
	} else {
		m.offer.Role = place.Role
	}
	stands, err := s.offerStands(ctx, m.offer)
	if err != nil {
		return identity.TenantInvitation{}, err
	}
	owns, err := s.callerOwns(ctx, m.offer.TenantID)
	if err != nil {
		return identity.TenantInvitation{}, err
	}
	if !stands || m.offer.Role == identity.RoleOwner && !owns {
		// The link goes where the caller says, and the code to the caller, so either would give them what the account may
		// do. The link its holder has would end by it too.
		return identity.TenantInvitation{}, ours
	}
	said := map[string]string{"again": strconv.FormatBool(true)}
	if !m.offer.HandedOver {
		before, err := s.lastSetUpWent(ctx, m.offer.TenantID, u.ID)
		if err != nil {
			return identity.TenantInvitation{}, err
		}
		said["delivery_changed"] = strconv.FormatBool(!emailaddr.SameMailbox(before, m.offer.DeliveryEmail))
	}
	return s.inviteMade(ctx, m, u, said)
}

// callerOwns says whether the caller is an owner of a company.
func (s *Service) callerOwns(ctx context.Context, tenantID string) (bool, error) {
	callerID := identity.CallerOf(ctx).UserID
	if callerID == "" {
		return false, nil
	}
	place, err := s.d.Memberships.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, callerID)
	if err != nil {
		return false, fmt.Errorf("reading the place of who makes an account: %w", err)
	}
	return place != nil && place.Status == identity.PlaceActive && place.Role == identity.RoleOwner, nil
}

// lastSetUpWent returns where the last set-up link of an account was sent, or nothing.
func (s *Service) lastSetUpWent(ctx context.Context, tenantID, userID string) (string, error) {
	sent, err := s.d.TenantInvitations.List(ctx, identity.ProjectOf(ctx).ID, tenantID)
	if err != nil {
		return "", fmt.Errorf("reading the invitations of a company: %w", err)
	}
	for _, inv := range sent {
		if inv.UserID == userID {
			return inv.DeliveryEmail, nil
		}
	}
	return "", nil
}

// inviteMade stores the set-up link or code of an account and writes that it was made, and of a code that it was handed
// over. It ends every link and code the account had.
func (s *Service) inviteMade(ctx context.Context, m making, u identity.User, details map[string]string) (identity.TenantInvitation, error) {
	inv := m.offer
	inv.Email, inv.UserID = m.address.Address, u.ID
	epoch, err := s.d.People.NextSetup(ctx, u.ID)
	if err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("numbering the set-up of an account: %w", err)
	}
	inv.SetupEpoch = epoch
	if err := s.keep(ctx, &inv); err != nil {
		return identity.TenantInvitation{}, err
	}
	details["change"], details["account"], details["handed_over"] = changeInvited, u.ID, strconv.FormatBool(inv.HandedOver)
	written, err := json.Marshal(details)
	if err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("writing what became of an account a company made: %w", err)
	}
	err = s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: "member_changed", TenantID: inv.TenantID, Target: inv.ID, Success: true, Details: written,
	})
	if err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("writing that a company made an account: %w", err)
	}
	return inv, nil
}

// makerOf returns a company that may make accounts now, and refuses any other.
func (s *Service) makerOf(ctx context.Context, tenantID string) (identity.Tenant, error) {
	company, err := s.d.Companies.ByID(ctx, tenantID)
	if err != nil {
		return identity.Tenant{}, fmt.Errorf("reading a company: %w", err)
	}
	if company == nil {
		return identity.Tenant{}, identity.Refuse(connect.CodePermissionDenied, refusal.TenantNotMember,
			"You are not a member of this organization.")
	}
	return *company, s.admits(ctx, *company)
}

// admits refuses a company that the project does not let make accounts. It is asked wherever such an account is made,
// set up, reset or asked about, so switching it off stops all four.
func (s *Service) admits(ctx context.Context, company identity.Tenant) error {
	admitted, err := s.d.Access.MadeAccounts(ctx, company)
	if err != nil {
		return fmt.Errorf("reading whether a company may make accounts: %w", err)
	}
	if !admitted {
		return madeRefused(identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_POLICY)
	}
	return nil
}

// DirectoryMakes says whether the project lets the directory of a company make accounts for its people. Where it does not,
// the directory invites them as anybody else.
func (s *Service) DirectoryMakes(ctx context.Context, tenantID string) (bool, error) {
	company, err := s.d.Companies.ByID(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("reading a company: %w", err)
	}
	if company == nil {
		return false, nil
	}
	makes, err := s.d.Access.DirectoryAccounts(ctx, *company)
	if err != nil {
		return false, fmt.Errorf("reading whether a directory may make accounts: %w", err)
	}
	return makes, nil
}

// CheckAddresses says which names on a company's domains are free, taken by an account of its own, or not to be had,
// in the order they were asked. It never says whose a name is.
func (s *Service) CheckAddresses(ctx context.Context, tenantID string, wanted []Wanted) ([]Checked, error) {
	if len(wanted) == 0 || len(wanted) > checkedMost {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.MadeAccountInvalid,
			"Ask about 1 to "+strconv.Itoa(checkedMost)+" addresses at a time.")
	}
	if _, err := s.makerOf(ctx, tenantID); err != nil {
		return nil, err
	}
	// It is spent before anything is read, so a refusal costs as much as an answer.
	allowed, err := s.d.Checks.Allow(ctx, "names:"+tenantID, len(wanted))
	if err != nil {
		return nil, fmt.Errorf("counting the names a company asks about: %w", err)
	}
	if !allowed {
		return nil, identity.Refuse(connect.CodeResourceExhausted, refusal.RateLimited,
			"Your organization asked about too many addresses. Try again later.")
	}
	domains, err := s.d.Domains.Of(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the domains of a company: %w", err)
	}
	checked := make([]Checked, len(wanted))
	for i, w := range wanted {
		address, _, ok, err := s.madeNames(ctx, w)
		if err != nil {
			return nil, err
		}
		if !ok {
			checked[i] = Checked{Address: address.Address, Status: NameInvalid}
			continue
		}
		state, _, err := s.nameState(ctx, tenantID, domains, address.Address)
		if err != nil {
			return nil, err
		}
		checked[i] = Checked{Address: address.Address, Status: state}
	}
	return checked, nil
}

// madeNames returns the two names an account at a wanted address would have: the address, and the same as the username
// the company gives. ok is false where the name makes no address, or is no username a person may have.
func (s *Service) madeNames(ctx context.Context, w Wanted) (address, username identity.Name, ok bool, err error) {
	joined, ok := wantedAddress(w)
	if !ok {
		return identity.Name{}, identity.Name{}, false, nil
	}
	address, ok, err = s.typedOrNot(ctx, identity.KindEmail, joined)
	if err != nil || !ok {
		return identity.Name{}, identity.Name{}, false, err
	}
	username, ok, err = s.typedOrNot(ctx, identity.KindUsername, joined)
	return address, username, ok, err
}

// typedOrNot reads a name, and says with ok whether it is one.
func (s *Service) typedOrNot(ctx context.Context, kind, typed string) (n identity.Name, ok bool, err error) {
	n, err = s.d.People.Typed(ctx, kind, typed)
	var refused *identity.Refusal
	switch {
	case errors.As(err, &refused):
		return identity.Name{}, false, nil
	case err != nil:
		return identity.Name{}, false, fmt.Errorf("reading a name a company wants to give: %w", err)
	}
	return n, true, nil
}

// nameState says what a name is to a company, and returns the account where it is one the company made.
//
// Of an address that is on none of the company's domains nothing is looked up, so a company learns nothing of it. All
// that keeps a name on its own domains from it answers alike, and so does an address somebody only recovers by.
func (s *Service) nameState(ctx context.Context, tenantID string, domains []identity.Domain, address string) (state string, holder *identity.User, err error) {
	if domain, _ := ourDomain(domains, address); domain == "" {
		return NameUnverified, nil, nil
	}
	n, err := s.d.People.Typed(ctx, identity.KindEmail, address)
	if err != nil {
		return "", nil, err
	}
	var refused *identity.Refusal
	if err := s.d.Access.Given(ctx, n); errors.As(err, &refused) {
		return NameUnavailable, nil, nil
	} else if err != nil {
		return "", nil, fmt.Errorf("asking whether the project takes an address: %w", err)
	}
	held, err := s.d.Accounts.Holder(ctx, n)
	if err != nil {
		return "", nil, fmt.Errorf("reading who holds a name: %w", err)
	}
	if held == nil {
		return NameFree, nil, nil
	}
	if held.Use != identity.ForSignIn {
		return NameUnavailable, nil, nil
	}
	u, err := s.d.People.User(ctx, held.UserID)
	if err != nil {
		return "", nil, fmt.Errorf("reading the account that holds a name: %w", err)
	}
	if u == nil || u.ManagedByTenantID != tenantID {
		return NameUnavailable, nil, nil
	}
	return NameOurs, u, nil
}

// wantedAddress makes the address a name stands for, in the form it is kept in. ok is false where it makes none. A name
// with a "+" is none: its mail would go to the mailbox of the name in front of it.
func wantedAddress(w Wanted) (address string, ok bool) {
	name := strings.ToLower(strings.TrimSpace(w.Username))
	domain := emailaddr.CanonicalizeDomain(w.Domain)
	if len(name) > wantedMost || !wantedShape.MatchString(name) || strings.Contains(domain, "@") {
		return "", false
	}
	address = name + "@" + domain
	if mailbox, ok := emailaddr.Mailbox(address); !ok || mailbox != address {
		return "", false
	}
	return address, true
}

// madeRefused is the refusal of an account to make, with the contract's word for why.
func madeRefused(why identitypb.ManagedAccountRefusal) *identity.Refusal {
	code, reason := connect.CodeAlreadyExists, refusal.MadeAccountRefused
	var say string
	switch why {
	case identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_MANAGED_BY_THIS_TENANT:
		say = "Your organization already has an account at this address."
	case identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED:
		code, say = connect.CodeFailedPrecondition, "Your organization has not verified this domain."
	case identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_POLICY:
		code, reason = connect.CodeFailedPrecondition, refusal.MadeAccountsNotAdmitted
		say = "Your organization cannot make accounts here."
	default:
		say = "This address is taken."
	}
	return identity.Refuse(code, reason, say).With(&identitypb.ManagedAccountRefusedDetails{Reason: why})
}
