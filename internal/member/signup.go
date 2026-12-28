package member

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// signUpAssured is the name by which a project switches on that a sign-up with a password brings its app's word.
const signUpAssured = "password_signup"

// ToSignUp is what somebody without an account types on the page of an invitation, or of a set-up. AccountName goes
// with a code that was handed over, which is then the Token.
type ToSignUp struct {
	Token       string
	Name        string
	Password    string
	AccountName string
	// Assured is the app's word that a person is there, where the project asks for it.
	Assured string
}

// Entered is an account somebody has now, and the session they got. The session is empty where the project gives none
// before an address is proved.
type Entered struct {
	User    identity.User
	Session identity.SignedIn
}

// SignUp makes an account for somebody an invitation asked for, or sets up one a company made for them.
func (s *Service) SignUp(ctx context.Context, p ToSignUp) (Entered, error) {
	if err := s.d.Assurance.Assured(ctx, signUpAssured, p.Assured); err != nil {
		return Entered{}, err
	}
	if p.AccountName != "" {
		return s.setUpByCode(ctx, p)
	}
	inv, err := s.Named(ctx, p.Token)
	if err != nil {
		return Entered{}, err
	}
	if inv == nil {
		return Entered{}, invitationUnknown()
	}
	if inv.IsManagedSetup() {
		return s.setUpByLink(ctx, *inv, p)
	}
	return s.signUpInvited(ctx, *inv, p)
}

// signUpInvited makes the account of somebody who has none, with the invited address and a password. The link proves
// nothing, as mail gets forwarded: the address is not proved, the invitation stays open, and the place begins when a
// code to the address is given.
//
// Where the project gives no session before an address is proved, that code is mailed at once.
func (s *Service) signUpInvited(ctx context.Context, inv identity.TenantInvitation, p ToSignUp) (Entered, error) {
	if err := s.maySignUp(ctx, inv); err != nil {
		return Entered{}, err
	}
	name, err := nameLine(p.Name)
	if err != nil {
		return Entered{}, err
	}
	to, err := s.d.People.Typed(ctx, identity.KindEmail, inv.Email)
	if err != nil {
		return Entered{}, fmt.Errorf("reading the address of an invitation: %w", err)
	}
	if err := s.d.Access.SignUp(ctx, to, true); err != nil {
		return Entered{}, err
	}
	company, err := s.controller(ctx, to.Domain)
	if err != nil {
		return Entered{}, err
	}
	if err := company.NoSignUp(); err != nil {
		return Entered{}, err
	}
	// Nobody is asked for a birthday here, so a project that must know it lets nobody sign up this way.
	if _, err := s.d.Ages.Age(ctx, nil, ""); err != nil {
		return Entered{}, err
	}
	if err := s.d.Passwords.Fit(ctx, p.Password, to); err != nil {
		return Entered{}, err
	}
	hash, err := s.d.Passwords.Hash(ctx, p.Password)
	if err != nil {
		return Entered{}, fmt.Errorf("hashing the password of a new account: %w", err)
	}
	provedFirst, err := s.d.Access.ProvedFirst(ctx)
	if err != nil {
		return Entered{}, fmt.Errorf("reading whether an address is proved before a session: %w", err)
	}
	var in Entered
	if err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		in = Entered{}
		u, err := s.makeInvited(ctx, identity.NewAccount{
			Names: []identity.Name{to}, Profile: identity.Profile{Name: name}, PasswordHash: hash,
			Language: inv.Language, InvitationID: inv.ID, Unproved: true,
		})
		if err != nil {
			return err
		}
		in.User = *u
		if provedFirst {
			return nil
		}
		in.Session, err = s.d.Sessions.Open(ctx, identity.NewSession{
			UserID: u.ID, NewAccount: true,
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

// maySignUp refuses an invitation that makes no account: where the project does not let one, where its link was in
// other hands than those of the mailbox, and where it would not let its reader in.
func (s *Service) maySignUp(ctx context.Context, inv identity.TenantInvitation) error {
	lets, err := s.d.Access.InvitedSignUp(ctx)
	if err != nil {
		return fmt.Errorf("reading whether an invitation makes an account: %w", err)
	}
	if lets {
		if lets, err = s.d.Relay.Sends(ctx); err != nil {
			return fmt.Errorf("reading whether the project sends mail: %w", err)
		}
	}
	// Without mail, its inviter was given the token.
	if !lets || !inv.TokenOnlyInEmail {
		return noSignUp(connect.CodeFailedPrecondition)
	}
	if status := statusAt(inv, s.now()); status != identity.InvitationPending {
		return invitationOver(status)
	}
	company, err := s.d.Companies.ByID(ctx, inv.TenantID)
	if err != nil {
		return fmt.Errorf("reading the company of an invitation: %w", err)
	}
	if company != nil && company.CreatedBy != "" {
		// Anybody can make a company like this one, and would so let in whom the project keeps out.
		return noSignUp(connect.CodePermissionDenied)
	}
	stands, err := s.offerStands(ctx, inv)
	if err != nil {
		return err
	}
	if company == nil || company.Status == companySuspended || !stands {
		return identity.Refuse(connect.CodePermissionDenied, refusal.InvitationInviterGone,
			"Whoever sent this invitation can no longer give this place. Ask the organization for a new invitation.")
	}
	return nil
}

// makeInvited makes the account of an invited address that nobody has. The reader of the mailbox was told by
// ShowInvitation whether somebody does, so the refusal says nothing new to them.
func (s *Service) makeInvited(ctx context.Context, n identity.NewAccount) (*identity.User, error) {
	held, err := s.d.Accounts.Holder(ctx, n.Names[0])
	if err != nil {
		return nil, fmt.Errorf("reading who has an invited address: %w", err)
	}
	if held != nil {
		return nil, addressHeld()
	}
	u, err := s.d.Accounts.Make(ctx, n)
	var refused *identity.Refusal
	if errors.As(err, &refused) && refused.Reason == refusal.IdentifierHeld {
		return nil, addressHeld() // Somebody took it since.
	}
	return u, err
}

// nameLine returns the name of a person as it is kept. Somebody who is asked for a name gives one.
func nameLine(name string) (string, error) {
	kept, err := identity.HumanName(name)
	if err != nil || kept == "" {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationNameInvalid,
			"Give your name on one line, with at most "+strconv.Itoa(identity.MostHumanName)+" characters.")
	}
	return kept, nil
}

// noSignUp refuses an invitation that makes no account, whoever has it.
func noSignUp(code connect.Code) error {
	return identity.Refuse(code, refusal.InvitationNoSignUp,
		"This invitation does not make an account. Sign up or sign in first, and open its link again.")
}

// addressHeld refuses to make a second account for an address.
func addressHeld() error {
	return identity.Refuse(connect.CodeAlreadyExists, refusal.InvitationAddressHeld,
		"There is an account with this address already. Sign in with it, and open the link again.")
}
