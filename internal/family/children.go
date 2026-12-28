package family

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/agegate"
	"github.com/elloloop/identity/pkg/audit"
)

// NewChild is what a guardian gives to make a child's account. The child signs in with Username and either Password,
// which the guardian chose, or a passkey the guardian puts on the child's device. TenantID is a company, such as a
// family, the child gets a place in at once, or empty.
type NewChild struct {
	Username         string
	DisplayName      string
	DateOfBirthMs    *int64
	Market           string
	PictureURL       string
	Password         string
	PasskeyEnrolment bool
	PolicyVersion    string
	TenantID         string
	StepUp           StepUp
}

// Made is a child's account as it was made, the consent it rests on, and the ticket that lets passkeys be put on
// the child's devices, empty for a child with a password.
type Made struct {
	Child           identity.User
	Consent         store.ParentalConsent
	EnrolmentTicket string
}

// madeChild is what the project remembers of a request that made a child, to answer the same one again.
type madeChild struct {
	ChildUserID string `json:"child_user_id"`
}

// refusedAtBand is the step at which a date of birth is refused that is an adult's.
const refusedAtBand = "band"

// CreateChild makes an account for a child who may have no address and no number, with the caller as its guardian and
// their consent on record. The account works at once: no mail is sent and nobody waits. The same request again answers
// with the child it made, and, for a passkey, with a new ticket; it carries a step-up of its own, as the first did.
//
// What is wrong in the request itself is refused before the step-up, so that a mistake uses up no passkey's answer.
func (s *Service) CreateChild(ctx context.Context, requestID string, request proto.Message, c NewChild) (Made, error) {
	rules, err := s.ageRules(ctx)
	if err != nil {
		return Made{}, err
	}
	child, err := s.childAsked(ctx, rules, c)
	if err != nil {
		return Made{}, err
	}
	guardian, proved, err := s.guardianFor(ctx, rules, createChild, "", c.StepUp)
	if err != nil {
		return Made{}, err
	}
	child.SteppedUp = proved
	if child.Factors, err = s.factors(ctx, guardian); err != nil {
		return Made{}, s.refused(ctx, createChild, "", refusedAtFactor, err)
	}
	if err := s.settleAge(ctx, rules, &child); err != nil {
		return Made{}, s.refused(ctx, createChild, "", refusedAtBand, err)
	}
	if child.Password != "" {
		if child.PasswordHash, err = s.Credentials.Hash(ctx, child.Password); err != nil {
			return Made{}, fmt.Errorf("hashing the password of a new child: %w", err)
		}
	}
	// The key may be kept by another service. Where it cannot sign, nothing is made: a child with neither a password
	// nor a ticket could never sign in.
	child.ID = identity.NewID()
	var ticket string
	if child.PasskeyEnrolment {
		if ticket, err = s.enrolmentTicket(ctx, child.ID, 0); err != nil {
			return Made{}, err
		}
	}
	var made madeChild
	err = s.Events.Once(ctx, requestID, request, &made, func(ctx context.Context) (err error) {
		made, err = s.makeChild(ctx, rules, guardian.ID, child)
		return err
	})
	if err != nil {
		return Made{}, s.undone(ctx, createChild, "", err)
	}
	if made.ChildUserID != child.ID {
		return s.again(ctx, rules, guardian.ID, made.ChildUserID, child.PasskeyEnrolment)
	}
	observability.LoggerFor(ctx, s.Log).Info("child_made", refusal.UserID(child.ID), zap.String("guardian_user_id", guardian.ID))
	account, consent, err := s.childShown(ctx, guardian.ID, child.ID)
	if err != nil {
		return Made{}, s.refused(ctx, createChild, child.ID, refusedAtTie, err)
	}
	return Made{Child: account, Consent: consent, EnrolmentTicket: ticket}, nil
}

// childAsked reads a request to make a child, and refuses what is wrong in it. A password is held to the project's
// rule here too.
func (s *Service) childAsked(ctx context.Context, rules AgeRules, c NewChild) (childToMake, error) {
	c, err := checkNewChild(c, s.now())
	if err != nil {
		return childToMake{}, err
	}
	name, err := s.newUsername(ctx, c.Username)
	if err != nil {
		return childToMake{}, err
	}
	if c.DisplayName, err = displayName(c.DisplayName); err != nil {
		return childToMake{}, err
	}
	if c.Market, err = rules.market(c.Market); err != nil {
		return childToMake{}, err
	}
	if c.Password != "" {
		if err := s.Credentials.Fit(ctx, c.Password, name); err != nil {
			return childToMake{}, err
		}
	}
	return childToMake{NewChild: c, Name: name, ConsentUnder: rules.recordedMarket(c.Market)}, nil
}

// settleAge works out the age of a new child in its market, and refuses one that is no minor's. Where ages are not told
// apart the date is kept and nothing is said of it. A picture is left out where the project keeps less about a child.
func (s *Service) settleAge(ctx context.Context, rules AgeRules, child *childToMake) error {
	band, err := rules.band(child.DateOfBirthMs, child.Market, s.now())
	if err != nil {
		return fmt.Errorf("working out the age of a new child: %w", err)
	}
	if rules.Bands && !isMinor(band) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ChildNotMinor, "the date of birth is an adult's in this market")
	}
	child.Band = string(band)
	if child.PictureURL != "" && rules.KeepLess && band == agegate.BandChild {
		observability.LoggerFor(ctx, s.Log).Info("child_picture_dropped",
			zap.String("guardian_user_id", identity.CallerOf(ctx).UserID))
		child.PictureURL = ""
	}
	return nil
}

// checkNewChild refuses a request that lacks something or says two things at once, before anything is read. A date of
// birth is asked for whether ages are told apart or not, as it is what makes the account a child's.
func checkNewChild(c NewChild, nowMs int64) (NewChild, error) {
	var err error
	if c.PolicyVersion, err = noticeShown(c.PolicyVersion); err != nil {
		return NewChild{}, err
	}
	c.TenantID = strings.TrimSpace(c.TenantID)
	if (c.Password != "") == c.PasskeyEnrolment {
		return NewChild{}, childRequestInvalid("exactly one of password / passkey_enrolment must be set")
	}
	if err := checkDateOfBirth(c.DateOfBirthMs, nowMs); err != nil {
		return NewChild{}, err
	}
	if c.PictureURL, err = pictureAddress(c.PictureURL); err != nil {
		return NewChild{}, err
	}
	return c, nil
}

// pictureMost is how many bytes the address of a child's picture has at most.
const pictureMost = 2048

// pictureAddress reads the address of a child's picture, by the rule for a person's own. It may be left out. Every app
// that shows the child opens the address, so it is one of the web and nothing that a browser would run.
func pictureAddress(typed string) (string, error) {
	address := strings.TrimSpace(typed)
	if address == "" {
		return "", nil
	}
	at, err := url.Parse(address)
	if err != nil || at.Scheme != "https" || at.Hostname() == "" || len(address) > pictureMost {
		return "", childRequestInvalid("avatar_url must be an https address of at most " + strconv.Itoa(pictureMost) + " bytes")
	}
	return address, nil
}

func childRequestInvalid(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ChildRequestInvalid, say)
}

// newUsername reads the name a child is to sign in with, as the project keeps names. One with a company's domain in it
// is refused, as only the company gives such names out.
func (s *Service) newUsername(ctx context.Context, typed string) (identity.Name, error) {
	name, err := s.Names.Typed(ctx, identity.KindUsername, typed)
	if err != nil {
		return identity.Name{}, err
	}
	if name.Domain != "" {
		return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.UsernameInvalid,
			"username: a name with a domain is given out by its company alone")
	}
	return name, nil
}

// displayName reads the name a child's account shows, by the one rule for a person's name. It may be left out. It is
// mailed to nobody but shown to the other members of a family.
func displayName(typed string) (string, error) {
	name, err := identity.HumanName(typed)
	if err != nil {
		return "", childRequestInvalid("display_name must be one line of at most " + strconv.Itoa(identity.MostHumanName) +
			" characters, with no invisible ones")
	}
	return name, nil
}

// childToMake is a request that passed every check, with what the checks found. Band is empty where ages are not told
// apart, and ConsentUnder is the market whose ages the consent is given under.
type childToMake struct {
	NewChild
	ID           string
	Name         identity.Name
	PasswordHash string
	Factors      []string
	SteppedUp    bool
	Band         string
	ConsentUnder string
}

// makeChild writes a child's account, its guardian, the consent, and the place in the family, in the transaction of
// the context. Nothing is there unless all of it is.
//
// The account is active from the start, and how people sign up to the project is not asked: the guardian's word is what
// makes it. Whether the guardian may still decide is asked again, now with their account locked.
func (s *Service) makeChild(ctx context.Context, rules AgeRules, guardianID string, c childToMake) (madeChild, error) {
	held, err := s.Users.Lock(ctx, guardianID)
	if err != nil {
		return madeChild{}, fmt.Errorf("locking a guardian: %w", err)
	}
	now := s.now()
	if err := rules.guardianMayAct(accountIn(held, guardianID), now); err != nil {
		return madeChild{}, err
	}
	_, err = s.Accounts.Make(ctx, identity.NewAccount{
		UserID: c.ID, Names: []identity.Name{c.Name},
		Profile:       identity.Profile{Name: c.DisplayName, PictureURL: c.PictureURL},
		DateOfBirthMs: c.DateOfBirthMs, Market: c.Market, PasswordHash: c.PasswordHash, ByAdmin: true,
	})
	if err != nil {
		return madeChild{}, usernameTaken(err)
	}
	if _, err := s.Guardians.Add(ctx, guardianID, c.ID, now); err != nil {
		return madeChild{}, fmt.Errorf("making somebody a child's guardian: %w", err)
	}
	consent := consentOf(ctx, c.ID, guardianID, c.PolicyVersion, c.ConsentUnder, c.Factors, c.SteppedUp, now)
	if err := s.Consents.Insert(ctx, consent); err != nil {
		return madeChild{}, fmt.Errorf("keeping a parental consent: %w", err)
	}
	if c.TenantID != "" {
		if err := s.placeChild(ctx, c); err != nil {
			return madeChild{}, err
		}
	}
	return madeChild{ChildUserID: c.ID}, s.auditMade(ctx, c, consent)
}

// usernameTaken is what a guardian is told where another account has the username they chose, whether they make a child
// or rename one. Any other error comes back as it is.
func usernameTaken(err error) error {
	var r *identity.Refusal
	if errors.As(err, &r) && r.Reason == refusal.IdentifierHeld {
		return identity.Refuse(connect.CodeAlreadyExists, refusal.UsernameTaken, "This username is taken.")
	}
	return err
}

// placeChild gives a new child a place in the company its guardian named, by the username. That the guardian may add
// people there is checked before the call. No mail goes out, as the child has no address.
func (s *Service) placeChild(ctx context.Context, c childToMake) error {
	username, err := s.Accounts.Holder(ctx, c.Name)
	if err != nil {
		return fmt.Errorf("reading the username of a new child: %w", err)
	}
	if username == nil || username.UserID != c.ID {
		return errors.New("a new child does not hold the username it was made with")
	}
	_, err = s.Members.Join(ctx, identity.NewPlace{
		TenantID: c.TenantID, UserID: c.ID, IdentifierID: username.ID, Source: identity.ByAdding, Role: identity.RoleMember,
	})
	return err
}

// auditMade writes the three lines of a new child: the account, the guardian and the consent.
func (s *Service) auditMade(ctx context.Context, c childToMake, consent store.ParentalConsent) error {
	signsInWith := "password"
	if c.PasskeyEnrolment {
		signsInWith = "passkey_enrolment"
	}
	err := s.auditAbout(ctx, createChild.audit, c.ID, true, map[string]any{
		"username": c.Name.Value, "market": c.Market, "age_band": c.Band, "credential": signsInWith, "stepped_up": c.SteppedUp,
	})
	if err != nil {
		return err
	}
	err = s.auditAbout(ctx, audit.EventGuardianEdgeCreated, c.ID, true, map[string]any{"consent_id": consent.ID})
	if err != nil {
		return err
	}
	return s.auditAbout(ctx, audit.EventParentalConsentGranted, c.ID, true, map[string]any{
		"consent_id": consent.ID, "policy_version": consent.PolicyVersion, "factors": c.Factors, "stepped_up": c.SteppedUp,
	})
}

// again answers a request that made its child before. A guardian who is none any more, or a child who was deleted, is
// refused as for any other account, and so is a child who is an adult by now: the answer shows the whole account.
//
// A ticket from before ends by its own time, and a passkey that was added with it stays: both are for the same child,
// made by the same guardian.
func (s *Service) again(ctx context.Context, rules AgeRules, guardianID, childID string, enrol bool) (Made, error) {
	child, consent, err := s.childShown(ctx, guardianID, childID)
	if err != nil {
		return Made{}, s.refused(ctx, createChild, childID, refusedAtTie, err)
	}
	over, err := grownUp(rules, &child, s.now())
	if err != nil {
		return Made{}, err
	}
	if over {
		return Made{}, s.refused(ctx, createChild, childID, refusedAtAge, errRightsOver)
	}
	made := Made{Child: child, Consent: consent}
	if enrol {
		if made.EnrolmentTicket, err = s.enrolmentTicket(ctx, childID, child.SetupEpoch); err != nil {
			return Made{}, err
		}
	}
	if err := s.auditAbout(ctx, createChild.audit, childID, true, map[string]any{"repeated": true}); err != nil {
		return Made{}, err
	}
	return made, nil
}

// childShown returns a child's account as it is now, with its age band, and the newest consent this guardian gave for it.
// Where either is gone the guardian is none any more: their tie rests on the consent, and a consent counts only while
// its giver has the tie.
func (s *Service) childShown(ctx context.Context, guardianID, childID string) (identity.User, store.ParentalConsent, error) {
	child, err := s.Users.Get(ctx, childID)
	if err != nil {
		return identity.User{}, store.ParentalConsent{}, fmt.Errorf("reading a child: %w", err)
	}
	if child == nil {
		return identity.User{}, store.ParentalConsent{}, errNotGuardian
	}
	consents, err := s.Consents.Active(ctx, childID)
	if err != nil {
		return identity.User{}, store.ParentalConsent{}, fmt.Errorf("reading the consents for a child: %w", err)
	}
	theirs := slices.IndexFunc(consents, func(c store.ParentalConsent) bool { return c.ConsentingUserID == guardianID })
	if theirs < 0 {
		return identity.User{}, store.ParentalConsent{}, errNotGuardian
	}
	if err := s.Fill(ctx, child); err != nil {
		return identity.User{}, store.ParentalConsent{}, err
	}
	return *child, consents[theirs], nil
}
