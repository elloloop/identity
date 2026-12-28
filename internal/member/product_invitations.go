package member

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// productInvitation is the kind of mail that brings the link of an invitation to the project itself.
const productInvitation = "product_invitation"

// ToWelcome is somebody an admin of the project invites to the project itself. Again lets the invitation go out once
// more to somebody whose account still waits.
type ToWelcome struct {
	Email         string
	Name          string
	Role          string
	RecoveryEmail string
	QuotaBytes    int64
	Handed        bool
	Again         bool
}

// Welcomed is an account that waits for its holder, and what became of the mail.
type Welcomed struct {
	User identity.User
	Mail string
}

// InviteUser makes an account that waits for its holder, and mails them the link that sets it up. The admin gets
// neither a password nor the link, so nobody but the reader of the mailbox can open it.
//
// Where the mail did not go out the account stands, and the same call sends another.
func (s *Service) InviteUser(ctx context.Context, p ToWelcome) (Welcomed, error) {
	p, to, err := s.readWelcome(ctx, p)
	if err != nil {
		return Welcomed{}, err
	}
	// Without mail the account could never be opened.
	if err := s.d.Relay.Ready(ctx, productInvitation); err != nil {
		return Welcomed{}, err
	}
	u, inv, token, err := s.putWelcome(ctx, p, to, sentBy(identity.CallerOf(ctx), identity.ProjectOf(ctx).ID))
	if err != nil {
		return Welcomed{}, err
	}
	return Welcomed{User: u, Mail: s.welcome(ctx, inv, to.Address, "", token)}, nil
}

// WelcomedOwner is an account that waits for somebody who is to own a project, with the invitation they have to be
// mailed. Address is in the form the invitation is kept under. Typed is the address as it was typed, and where the mail
// goes: the other may be another mailbox.
type WelcomedOwner struct {
	User         identity.User
	Address      string
	Typed        string
	InvitationID string
	Token        string
	ExpiresAtMs  int64
}

// InviteOwner makes an account that waits for whoever reads an address, for the console, whose list says what they are
// to own. It has the link mailed with MailOwner once that is written down. by is the name the invitation is kept under,
// by which the console knows it as its own.
func (s *Service) InviteOwner(ctx context.Context, by, address string) (WelcomedOwner, error) {
	p, to, err := s.readWelcome(ctx, ToWelcome{Email: address, Again: true})
	if err != nil {
		return WelcomedOwner{}, err
	}
	// Without mail the account could never be opened.
	if err := s.d.Relay.Ready(ctx, productInvitation); err != nil {
		return WelcomedOwner{}, err
	}
	u, inv, token, err := s.putWelcome(ctx, p, to, by)
	if err != nil {
		return WelcomedOwner{}, err
	}
	return WelcomedOwner{
		User: u, Address: inv.Email, Typed: to.Address, InvitationID: inv.ID, Token: token, ExpiresAtMs: inv.ExpiresAtMs,
	}, nil
}

// MailOwner mails the link of InviteOwner, in words that name the project they are to own, and says what became of it.
func (s *Service) MailOwner(ctx context.Context, w WelcomedOwner, project string) string {
	inv := store.UserInvitation{
		ID: w.InvitationID, ProjectID: identity.ProjectOf(ctx).ID, UserID: w.User.ID, ExpiresAtMs: w.ExpiresAtMs,
	}
	return s.welcome(ctx, inv, w.Typed, project, w.Token)
}

// putWelcome keeps an invitation, with the account that waits for whoever is invited, and returns the token of its link.
func (s *Service) putWelcome(
	ctx context.Context, p ToWelcome, to identity.Name, by string,
) (identity.User, store.UserInvitation, string, error) {
	limits, err := s.d.Limits(ctx)
	if err != nil {
		return identity.User{}, store.UserInvitation{}, "", fmt.Errorf("reading the limits of invitations: %w", err)
	}
	now := s.now()
	token, hash := newToken()
	inv := store.UserInvitation{
		// One mailbox has one open invitation, however its address is typed.
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TokenHash: hash, Email: emailaddr.Canonicalize(to.Address),
		InvitedBy: by, ExpiresAtMs: now + limits.LastsMs, CreatedAtMs: now,
	}
	var u identity.User
	put := func(ctx context.Context) error {
		if u, err = s.waiting(ctx, p, to); err != nil {
			return err
		}
		inv.UserID, inv.Role = u.ID, u.Role
		return s.keepWelcome(ctx, inv)
	}
	err = s.d.DB.InTx(ctx, put)
	if errors.Is(err, errAddressTakenJustNow) {
		err = s.d.DB.InTx(ctx, put) // It is there now, and may be the account of the same invitation sent twice.
	}
	if errors.Is(err, errAddressTakenJustNow) {
		err = addressTaken()
	}
	return u, inv, token, err
}

// errAddressTakenJustNow says that an address nobody had got an account while one was made for it.
var errAddressTakenJustNow = errors.New("somebody took the address of an invitation a moment ago")

// InviteProjectUser is InviteUser for the owner of a project who invites from the console. An address that is held is
// refused in the same words whoever holds it.
func (s *Service) InviteProjectUser(ctx context.Context, p ToWelcome) (Welcomed, error) {
	if err := s.d.Access.OwnersInvite(ctx); err != nil {
		return Welcomed{}, err
	}
	p.Again = true
	return s.InviteUser(ctx, p)
}

// readWelcome checks what an admin typed, and returns it as it is kept, with the address that is invited.
func (s *Service) readWelcome(ctx context.Context, p ToWelcome) (ToWelcome, identity.Name, error) {
	if p.Handed || p.RecoveryEmail != "" {
		return p, identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationHandsOver,
			"The person sets their own password and their own address to recover the account by. Both would be a way into it for you.")
	}
	to, err := s.d.People.Typed(ctx, identity.KindEmail, p.Email)
	if err != nil {
		return p, identity.Name{}, readAs(err, refusal.InvitationAddressInvalid)
	}
	has, err := s.d.Access.EmailAccounts(ctx)
	if err != nil {
		return p, identity.Name{}, fmt.Errorf("reading whether the project has accounts with an address: %w", err)
	}
	if !has {
		return p, identity.Name{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationNoSignUp,
			"This project has no accounts that are known by an email address.")
	}
	if err := s.d.Access.SignUp(ctx, to, true); err != nil {
		return p, identity.Name{}, err
	}
	if err := s.linkReaches(ctx, to); err != nil {
		return p, identity.Name{}, err
	}
	if p.Role == "" {
		p.Role = identity.RoleMember
	}
	if !slices.Contains([]string{identity.RoleAdmin, identity.RoleMember, identity.RoleGuest}, p.Role) {
		return p, identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationRoleInvalid,
			"Somebody is invited as an admin, a member or a guest.")
	}
	if p.Name != "" { // Without a name the account has none until its holder gives one.
		if p.Name, err = nameLine(p.Name); err != nil {
			return p, identity.Name{}, err
		}
	}
	return p, to, nil
}

// waiting returns the account that waits for whoever is invited: a new one, or the one an invitation before this made.
// That one keeps its name and its role, whatever the call says of them.
func (s *Service) waiting(ctx context.Context, p ToWelcome, to identity.Name) (identity.User, error) {
	held, err := s.d.Accounts.Holder(ctx, to)
	if err != nil {
		return identity.User{}, fmt.Errorf("reading who has an invited address: %w", err)
	}
	if held == nil {
		u, err := s.d.People.MakeInvited(ctx, identity.NewAccount{
			Names: []identity.Name{to}, Profile: identity.Profile{Name: p.Name}, Language: identity.CallerOf(ctx).Language,
		}, p.Role, p.QuotaBytes)
		if refusedFor(err, refusal.IdentifierHeld) {
			return identity.User{}, errAddressTakenJustNow
		}
		if err != nil {
			return identity.User{}, fmt.Errorf("making the account of somebody invited: %w", err)
		}
		return u, nil
	}
	users, err := s.d.People.Lock(ctx, held.UserID)
	if err != nil {
		return identity.User{}, fmt.Errorf("holding the account of somebody invited: %w", err)
	}
	if len(users) == 0 {
		return identity.User{}, addressTaken()
	}
	has, err := s.holds(ctx, users[0].ID, to)
	if err != nil {
		return identity.User{}, err
	}
	waits := users[0].Status == identity.StatusInvited && users[0].ManagedByTenantID == ""
	sameAgain := p.Again || users[0].Role == p.Role
	if !has || !waits || !sameAgain {
		return identity.User{}, addressTaken()
	}
	return users[0], nil
}

// holds says whether an account signs in by an address now. The caller has the account locked, so it stays so.
func (s *Service) holds(ctx context.Context, userID string, address identity.Name) (bool, error) {
	held, err := s.d.Accounts.Holder(ctx, address)
	if err != nil {
		return false, fmt.Errorf("reading who has an invited address: %w", err)
	}
	return held != nil && held.UserID == userID && held.Use == identity.ForSignIn, nil
}

// keepWelcome stores an invitation in place of the open one before it, whose link ends with that, and writes it down.
func (s *Service) keepWelcome(ctx context.Context, inv store.UserInvitation) error {
	kept, err := s.d.ProductInvitations.Put(ctx, inv)
	if err != nil {
		return fmt.Errorf("adding an invitation to the project: %w", err)
	}
	if !kept {
		return addressTaken()
	}
	details, err := json.Marshal(map[string]string{"role": inv.Role})
	if err != nil {
		return fmt.Errorf("writing what somebody was invited as: %w", err)
	}
	if err := s.d.Events.Audit(ctx, identity.AuditEvent{
		ProjectID: inv.ProjectID, EventType: "user_invited", Target: inv.UserID, Success: true, Details: details,
	}); err != nil {
		return fmt.Errorf("writing down that somebody was invited: %w", err)
	}
	return nil
}

// welcome mails the link of an invitation to an address, and says what became of it. owns names the project they are to
// own, if any.
func (s *Service) welcome(ctx context.Context, inv store.UserInvitation, to, owns, token string) string {
	if err := s.mailWelcome(ctx, inv, to, owns, token); err != nil {
		observability.LoggerFor(ctx, s.d.Log).Warn("invitation_not_sent", zap.String("kind", productInvitation),
			zap.String("user_id", inv.UserID), zap.String("invitation_id", inv.ID), zap.Error(err))
		return MailFailed
	}
	return MailSent
}

func (s *Service) mailWelcome(ctx context.Context, inv store.UserInvitation, to, owns, token string) error {
	fields := map[string]string{"expires_in": strconv.FormatInt((inv.ExpiresAtMs-s.now())/1000, 10)}
	if owns != "" {
		fields["project"] = owns
	}
	inviter, err := s.nameOf(ctx, projectInviter(inv))
	if err != nil {
		return err
	}
	if inviter != "" {
		fields["inviter"] = inviter
	}
	_, err = s.d.Teller.Now(ctx, productInvitation, identity.Told{
		ProjectID: inv.ProjectID, UserID: inv.UserID, Typed: to, Language: identity.CallerOf(ctx).Language, Fields: fields,
	}, map[string]string{"link": token})
	return err
}

// nameOf returns the name of an account as a mail may show it, or nothing.
func (s *Service) nameOf(ctx context.Context, userID string) (string, error) {
	if userID == "" {
		return "", nil
	}
	u, err := s.d.People.User(ctx, userID)
	if err != nil {
		return "", fmt.Errorf("reading the name of an inviter: %w", err)
	}
	if u == nil {
		return "", nil
	}
	name, err := identity.HumanName(u.Name)
	if err != nil {
		return "", nil //nolint:nilerr // A name kept before names were checked could pass for a second line of the mail.
	}
	return name, nil
}

// AcceptInvitation sets up an account that the product invited somebody to, with the password they choose, and signs
// them in. The link proves nothing, as mail gets forwarded: where the project wants an address proved first there is no
// session yet, and the mail that proves it goes out.
func (s *Service) AcceptInvitation(ctx context.Context, token, password, name string) (Entered, error) {
	if token == "" || password == "" {
		return Entered{}, identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationNotFound,
			"Open the link of your invitation, and choose a password.")
	}
	inv, err := s.openWelcome(ctx, token)
	if err != nil {
		return Entered{}, err
	}
	owner, err := s.d.Owners.Invited(ctx, inv)
	if err != nil {
		return Entered{}, err
	}
	u, err := s.d.People.User(ctx, inv.UserID)
	if err != nil {
		return Entered{}, fmt.Errorf("reading the account of an invitation: %w", err)
	}
	if u == nil || !identity.IsActiveStatus(u.Status) {
		return s.setUpWelcomed(ctx, inv, owner, password, name)
	}
	if !owner {
		return Entered{}, welcomeOver()
	}
	return s.ownOnly(ctx, inv)
}

// openWelcome returns the invitation of a token, which can still be accepted.
func (s *Service) openWelcome(ctx context.Context, token string) (store.UserInvitation, error) {
	inv, err := s.d.ProductInvitations.ByToken(ctx, identity.ProjectOf(ctx).ID, tokenHash(token))
	switch {
	case err != nil:
		return store.UserInvitation{}, fmt.Errorf("reading an invitation to the project: %w", err)
	case inv == nil:
		return store.UserInvitation{}, identity.Refuse(connect.CodeUnauthenticated, refusal.InvitationNotFound,
			"There is no such invitation. A newer one may have taken its place.")
	case inv.AcceptedAtMs != 0:
		return store.UserInvitation{}, welcomeOver()
	case inv.ExpiresAtMs <= s.now():
		return store.UserInvitation{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationExpired,
			"This invitation has expired. Ask whoever sent it for a new one.")
	}
	return *inv, nil
}

// setUpWelcomed gives an account that waits the password its holder chose. owner says that the invitation was to own a
// project too.
func (s *Service) setUpWelcomed(ctx context.Context, inv store.UserInvitation, owner bool, password, name string) (Entered, error) {
	var err error
	if name != "" { // Empty keeps the one the account was made with.
		if name, err = nameLine(name); err != nil {
			return Entered{}, err
		}
	}
	address, err := s.d.People.Typed(ctx, identity.KindEmail, inv.Email)
	if err != nil {
		return Entered{}, fmt.Errorf("reading the address of an invitation: %w", err)
	}
	// The project may have stopped taking the address since.
	if err := s.d.Access.SignUp(ctx, address, true); err != nil {
		return Entered{}, err
	}
	if err := s.d.Passwords.Fit(ctx, password, address); err != nil {
		return Entered{}, err
	}
	hash, err := s.d.Passwords.Hash(ctx, password)
	if err != nil {
		return Entered{}, fmt.Errorf("hashing the password of an invited account: %w", err)
	}
	provedFirst, err := s.d.Access.ProvedFirst(ctx)
	if err != nil {
		return Entered{}, fmt.Errorf("reading whether an address is proved before a session: %w", err)
	}
	var in Entered
	if err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		in = Entered{}
		if err := s.holdWelcomed(ctx, inv, address, owner); err != nil {
			return err
		}
		if err := s.useWelcome(ctx, inv, owner); err != nil {
			return err
		}
		if _, err := s.d.People.SetUp(ctx, inv.UserID, name, hash); err != nil {
			return fmt.Errorf("setting up an invited account: %w", err)
		}
		if in.User, err = s.setUpUser(ctx, inv.UserID); err != nil {
			return err
		}
		if provedFirst {
			return nil
		}
		in.Session, err = s.d.Sessions.Open(ctx, identity.NewSession{
			UserID: inv.UserID, NewAccount: true,
			Proved: []identity.SessionProof{{ProjectID: inv.ProjectID, Way: identity.WayPassword, ProvedAtMs: s.now()}},
		})
		return err
	}); err != nil {
		return Entered{}, err
	}
	if provedFirst {
		// The account stands whether the mail goes out or not, and the person can ask for another one.
		if err := s.d.Verifier.Verify(ctx, in.User.ID, "", ""); err != nil {
			observability.LoggerFor(ctx, s.d.Log).Warn("sign_up_mail_failed",
				zap.String("user_id", in.User.ID), zap.Error(err))
		}
	}
	return in, nil
}

// holdWelcomed locks the account an invitation is for and the one that sent it. It refuses an account that does not
// wait any more or lost the address, and an inviter who could not invite now.
func (s *Service) holdWelcomed(ctx context.Context, inv store.UserInvitation, address identity.Name, owner bool) error {
	inviter := projectInviter(inv)
	if owner { // The console's list says whether that invitation stands.
		inviter = ""
	}
	users, err := s.d.People.Lock(ctx, givenIDs(inv.UserID, inviter)...)
	if err != nil {
		return fmt.Errorf("holding the account of an invitation: %w", err)
	}
	u := userAmong(users, inv.UserID)
	switch {
	case u != nil && identity.IsActiveStatus(u.Status): // It was set up a moment ago.
		return welcomeOver()
	case u == nil || u.Status != identity.StatusInvited || u.ManagedByTenantID != "":
		return welcomeOff()
	}
	has, err := s.holds(ctx, u.ID, address)
	if err != nil {
		return err
	}
	if !has { // It was taken back, and whoever reads it now is somebody else.
		return welcomeOff()
	}
	if inviter == "" {
		return nil
	}
	if !mayInviteUsers(userAmong(users, inviter)) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationInviterGone,
			"Whoever sent this invitation cannot invite any more. Ask for a new one.")
	}
	return nil
}

// mayInviteUsers says whether an account may still invite people to the project.
func mayInviteUsers(inviter *identity.User) bool {
	return inviter != nil && identity.IsActiveStatus(inviter.Status) && inviter.Role == identity.RoleAdmin
}

// openWelcomed is SetUpByProof for an account the product's staff made. Nothing vouches for it but the word of who
// invited its holder, so it stays shut where that person may not invite any more, as their link does.
//
// The link that offers projects to own gives those still, to whoever reads the mailbox. It sets nothing up from then
// on, and signs nobody in.
func (s *Service) openWelcomed(ctx context.Context, u identity.User, name identity.Name) (bool, error) {
	var refused *identity.Refusal
	if err := s.d.Access.SignUp(ctx, name, true); errors.As(err, &refused) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("reading whether the project takes an address: %w", err)
	}
	projectID := identity.ProjectOf(ctx).ID
	inv, err := s.d.ProductInvitations.To(ctx, projectID, emailaddr.Canonicalize(name.Address))
	if err != nil {
		return false, fmt.Errorf("reading the invitation of an account that waits: %w", err)
	}
	line := setUpLine{Way: byProof}
	if inv != nil && inv.UserID == u.ID {
		owner, err := s.d.Owners.Invited(ctx, *inv)
		if errors.As(err, &refused) {
			owner = true // It was one of the console's list, which only its own link asks.
		} else if err != nil {
			return false, err
		}
		if !owner {
			stands, err := s.usesUpWelcome(ctx, *inv)
			if err != nil || !stands {
				return false, err
			}
			line.InvitationID = inv.ID
		}
	}
	if line.FirstSetUp, err = s.d.People.SetUp(ctx, u.ID, "", ""); err != nil {
		return false, fmt.Errorf("setting up an invited account by a proof: %w", err)
	}
	return true, s.wasSetUp(ctx, u.ID, "", line)
}

// usesUpWelcome ends the link of an invitation whose account opens another way, and says whether whoever sent it may
// still invite. One that ran out has ended already.
func (s *Service) usesUpWelcome(ctx context.Context, inv store.UserInvitation) (bool, error) {
	if inviterID := projectInviter(inv); inviterID != "" {
		inviter, err := s.d.People.User(ctx, inviterID)
		if err != nil {
			return false, fmt.Errorf("reading who sent an invitation: %w", err)
		}
		if !mayInviteUsers(inviter) {
			return false, nil
		}
	}
	if _, err := s.d.ProductInvitations.Accept(ctx, inv.ProjectID, inv.ID, inv.TokenHash, s.now()); err != nil {
		return false, fmt.Errorf("ending the link of an invitation to the project: %w", err)
	}
	return true, nil
}

// useWelcome accepts an invitation, which one call alone can do, and gives its reader the projects they were invited to
// own.
func (s *Service) useWelcome(ctx context.Context, inv store.UserInvitation, owner bool) error {
	accepted, err := s.d.ProductInvitations.Accept(ctx, inv.ProjectID, inv.ID, inv.TokenHash, s.now())
	if err != nil {
		return fmt.Errorf("accepting an invitation to the project: %w", err)
	}
	if !accepted {
		return welcomeOver()
	}
	if !owner {
		return nil
	}
	return s.d.Owners.Redeem(ctx, inv.UserID)
}

// ownOnly gives somebody who has an account already the projects they were invited to own. Their password stays, and
// no session opens, so the link is no way past the account's own sign-in.
func (s *Service) ownOnly(ctx context.Context, inv store.UserInvitation) (Entered, error) {
	var in Entered
	if err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		in = Entered{}
		users, err := s.d.People.Lock(ctx, givenIDs(inv.UserID)...)
		if err != nil {
			return fmt.Errorf("holding the account of an invitation: %w", err)
		}
		if len(users) == 0 || !identity.IsActiveStatus(users[0].Status) {
			return welcomeOff()
		}
		if err := s.useWelcome(ctx, inv, true); err != nil {
			return err
		}
		in.User, err = s.setUpUser(ctx, inv.UserID)
		return err
	}); err != nil {
		return Entered{}, err
	}
	return in, nil
}

// setUpUser reads an account that is locked and there.
func (s *Service) setUpUser(ctx context.Context, userID string) (identity.User, error) {
	u, err := s.d.People.User(ctx, userID)
	if err != nil {
		return identity.User{}, fmt.Errorf("reading an account that accepted an invitation: %w", err)
	}
	if u == nil {
		return identity.User{}, errors.New("an account that accepted an invitation is gone while it is held")
	}
	return *u, nil
}

// sentBy is who sent an invitation to a project, as it is kept. The console serves people of another project, who are
// kept with theirs: they have no account here that could be asked whether they may invite.
func sentBy(by identity.Caller, projectID string) string {
	if by.UserID == "" || by.ProjectID == projectID {
		return by.By()
	}
	return by.ProjectID + "/" + by.UserID
}

// projectInviter returns the account of the project that sent an invitation, or nothing where none of its own did.
func projectInviter(inv store.UserInvitation) string {
	if speaksForCompany(inv.InvitedBy) || strings.Contains(inv.InvitedBy, "/") {
		return ""
	}
	return inv.InvitedBy
}

// userAmong returns one of some accounts, or nil.
func userAmong(users []identity.User, userID string) *identity.User {
	at := slices.IndexFunc(users, func(u identity.User) bool { return u.ID == userID })
	if at < 0 {
		return nil
	}
	return &users[at]
}

// addressTaken refuses to invite to an address that somebody has. It does not say whose it is.
func addressTaken() error {
	return identity.Refuse(connect.CodeAlreadyExists, refusal.InvitationAddressHeld,
		"There is an account with this address already, or it waits with another role.")
}

func welcomeOver() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationNotOpen,
		"This invitation was used or replaced. Sign in, or ask whoever sent it for a new one.")
}

func welcomeOff() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationAccountOff,
		"The account of this invitation cannot be used any more. Ask whoever sent it for a new one.")
}
