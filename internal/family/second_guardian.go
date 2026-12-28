package family

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"golang.org/x/text/language"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	// guardiansMost is how many guardians a child has at most, with those who were asked and have not answered.
	guardiansMost = 5
	// guardianInvitationLasts is how long the link of an invitation works.
	guardianInvitationLasts = 7 * 24 * time.Hour
	// guardianTokenBytes is how much randomness the link of an invitation has.
	guardianTokenBytes = 32
	// sweptInvitations is how many invitations one statement deletes, so that none holds many rows for long.
	sweptInvitations = 500
	// digestsOfWork is the project's word for keeping of an address on a company's domain a digest and nothing else.
	digestsOfWork = "digest_of_work"
)

// refusedAtInvitation and refusedAtNumber are the steps at which an invitation is refused that nobody may accept, or
// that is one too many.
const (
	refusedAtInvitation = "invitation"
	refusedAtNumber     = "too_many"
)

// errInvitationUnknown is the one answer to whoever may not accept an invitation, whatever the reason is. So a link
// that got into other hands says nothing, not even that there is a child.
var (
	errInvitationUnknown = identity.Refuse(connect.CodeNotFound, refusal.GuardianInvitationUnknown,
		"there is no invitation the caller may accept")
	errTooManyGuardians = identity.Refuse(connect.CodeFailedPrecondition, refusal.GuardianTooMany,
		"a child has at most "+strconv.Itoa(guardiansMost)+" guardians, open invitations counted")
)

// InvitedGuardian is an invitation as it was made, and whether its mail went out.
type InvitedGuardian struct {
	Invitation identity.GuardianInvitation
	Sent       bool
}

// InviteGuardian asks another adult to look after a child beside its guardians, with a link that goes to an address by
// mail and nowhere else. One to an address that was asked before takes the place of the one before, whose link ends.
//
// That the mail could not be sent does not fail the call: the invitation is there, and the same call sends another once
// the wait for the address is over. No answer says whether anybody has the address, or is a guardian already.
func (s *Service) InviteGuardian(ctx context.Context, childID, email, inLanguage string, given StepUp) (InvitedGuardian, error) {
	childID, err := childNamed(childID)
	if err != nil {
		return InvitedGuardian{}, err
	}
	if inLanguage, err = languageAsked(inLanguage); err != nil {
		return InvitedGuardian{}, err
	}
	to, err := s.invitee(ctx, email)
	if err != nil {
		return InvitedGuardian{}, err
	}
	child, err := s.mayAct(ctx, inviteGuardian, childID, given)
	if err != nil {
		return InvitedGuardian{}, err
	}
	limits, err := s.Limits(ctx)
	if err != nil {
		return InvitedGuardian{}, fmt.Errorf("reading the limits of invitations: %w", err)
	}
	token, digest := newGuardianToken()
	var made identity.GuardianInvitation
	err = s.within(ctx, inviteGuardian, childID, func(ctx context.Context, _ *identity.User) (_ map[string]any, err error) {
		made, err = s.writeInvitation(ctx, limits, identity.GuardianInvitation{
			ChildUserID: childID, Email: to.Address, TokenSHA256: digest, Language: inLanguage,
		})
		return map[string]any{"invitation_id": made.ID}, err
	})
	if err != nil {
		return InvitedGuardian{}, err
	}
	s.changed(ctx, "guardian_invited", childID)
	return InvitedGuardian{Invitation: made, Sent: s.mailInvitation(ctx, child, to, made, token)}, nil
}

// languageMost is how many characters a language tag has at most, as RFC 5646 advises whoever keeps one.
const languageMost = 35

// languageAsked reads the language an invitation is asked to go out in, which may be left out. One the project has no
// words in is no mistake here: the mail then goes out in the project's own.
func languageAsked(typed string) (string, error) {
	tag := strings.TrimSpace(typed)
	if tag == "" {
		return "", nil
	}
	if len(tag) <= languageMost {
		if parsed, err := language.Parse(tag); err == nil {
			return parsed.String(), nil
		}
	}
	return "", identity.Refuse(connect.CodeInvalidArgument, refusal.LanguageUnknown,
		"The language is not a language tag, such as en or pt-BR.")
}

// invitee reads the address an invitation is to go to, and refuses one no invitation can go to. It asks before
// anything is written, and before a passkey's answer is used up, whether the project can send the mail.
func (s *Service) invitee(ctx context.Context, email string) (identity.Name, error) {
	to, err := s.Names.Typed(ctx, identity.KindEmail, email)
	if err != nil {
		return identity.Name{}, err
	}
	// The address would be on record here in full, which is what the project does not want.
	if identity.ProjectOf(ctx).Ways.AddressesKept == digestsOfWork {
		company, err := s.Domains.Controller(ctx, to.Domain)
		if err != nil {
			return identity.Name{}, fmt.Errorf("reading whose domain an address is on: %w", err)
		}
		if company != nil {
			return identity.Name{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationAddressUnkept,
				"Nobody is invited at an address of an organization here.")
		}
	}
	held, err := s.Accounts.Holder(ctx, to)
	if err != nil {
		return identity.Name{}, fmt.Errorf("reading who has an address: %w", err)
	}
	if held != nil && held.UserID == identity.CallerOf(ctx).UserID {
		return identity.Name{}, childRequestInvalid("email is the caller's own address")
	}
	return to, s.Teller.Ready(ctx, "guardian_invitation")
}

// newGuardianToken makes the secret of a link, and the digest that is kept of it. A token is long and random, so one
// plain digest keeps it from whoever reads the table.
func newGuardianToken() (token string, digest []byte) {
	secret := make([]byte, guardianTokenBytes)
	_, _ = rand.Read(secret) // It never returns an error: without randomness the program ends.
	sum := sha256.Sum256(secret)
	return base64.RawURLEncoding.EncodeToString(secret), sum[:]
}

// writeInvitation keeps an invitation of the caller's in the transaction that has the child's account locked, so of two
// at once the second counts the first. The limits are asked last, so that one that is refused for something else counts
// for nothing.
func (s *Service) writeInvitation(ctx context.Context, limits InvitationLimits, inv identity.GuardianInvitation) (identity.GuardianInvitation, error) {
	now := s.now()
	if err := s.notTooSoon(ctx, inv.Email, limits, now); err != nil {
		return identity.GuardianInvitation{}, err
	}
	if _, err := s.Invitations.CancelTo(ctx, inv.ChildUserID, inv.Email, now); err != nil {
		return identity.GuardianInvitation{}, fmt.Errorf("ending the invitation before this one: %w", err)
	}
	guardians, err := s.Guardians.AsTheyCame(ctx, inv.ChildUserID)
	if err != nil {
		return identity.GuardianInvitation{}, fmt.Errorf("reading the guardians of a child: %w", err)
	}
	open, err := s.Invitations.Open(ctx, inv.ChildUserID, now)
	if err != nil {
		return identity.GuardianInvitation{}, fmt.Errorf("reading the open invitations for a child: %w", err)
	}
	if len(guardians)+len(open) >= guardiansMost {
		return identity.GuardianInvitation{}, errTooManyGuardians
	}
	if err := s.notTooMany(ctx, inv.Email, limits); err != nil {
		return identity.GuardianInvitation{}, err
	}
	inv.ID, inv.ProjectID = identity.NewID(), identity.ProjectOf(ctx).ID
	inv.InvitedByUserID = identity.CallerOf(ctx).UserID
	inv.Status = store.GuardianInvitationOpen
	inv.CreatedAtMs, inv.ExpiresAtMs = now, now+guardianInvitationLasts.Milliseconds()
	if err := s.Invitations.Insert(ctx, inv); err != nil {
		return identity.GuardianInvitation{}, fmt.Errorf("keeping an invitation to look after a child: %w", err)
	}
	return inv, nil
}

// mailInvitation sends the link of an invitation, and says whether the mail went out. It is called outside any
// transaction, as it waits for the relay.
func (s *Service) mailInvitation(ctx context.Context, child *identity.User, to identity.Name, inv identity.GuardianInvitation, token string) bool {
	err := s.sendInvitation(ctx, child, to, inv, token)
	if err != nil {
		observability.LoggerFor(ctx, s.Log).Warn("guardian_invitation_not_sent", refusal.UserID(child.ID),
			zap.String("invitation_id", inv.ID), zap.Error(err))
	}
	return err == nil
}

// sendInvitation is mailInvitation with what went wrong. The token goes along as the link: the page behind it is the
// project's, and whoever draws the mail makes its address.
func (s *Service) sendInvitation(ctx context.Context, child *identity.User, to identity.Name, inv identity.GuardianInvitation, token string) error {
	inviter, err := s.Users.Get(ctx, inv.InvitedByUserID)
	if err != nil {
		return fmt.Errorf("reading who invites: %w", err)
	}
	if inviter == nil {
		return errAccountInactive
	}
	readIn, err := s.readIn(ctx, to, inv.Language)
	if err != nil {
		return err
	}
	_, err = s.Teller.Now(ctx, "guardian_invitation", identity.Told{
		Typed: to.Address, Language: readIn, Fields: map[string]string{
			"inviter": shownAs(inviter), "child": shownAs(child),
			"expires_in": strconv.FormatInt((inv.ExpiresAtMs-s.now())/1000, 10),
		},
	}, map[string]string{"link": token})
	return err
}

// readIn returns the language the mail of an invitation is written in: the one its reader uses, where the account that
// has the address names one, and else the one the request named. Whoever invites is not told which it was.
func (s *Service) readIn(ctx context.Context, to identity.Name, asked string) (string, error) {
	held, err := s.Accounts.Holder(ctx, to)
	if err != nil {
		return "", fmt.Errorf("reading who has an invited address: %w", err)
	}
	if held == nil || held.State != identity.IdentifierActive {
		return asked, nil
	}
	theirs, err := s.Languages.Of(ctx, held.UserID)
	if err != nil {
		return "", fmt.Errorf("reading the language of an invited address: %w", err)
	}
	return cmp.Or(theirs, asked), nil
}

// OpenInvitations returns the invitations for a child that can be accepted now, the oldest first, to a guardian of the
// child. Anybody else who may read who the guardians are, such as an admin of the project, reads none: the addresses
// are of people who have agreed to nothing yet.
func (s *Service) OpenInvitations(ctx context.Context, childID string) ([]identity.GuardianInvitation, error) {
	childID, err := childNamed(childID)
	if err != nil {
		return nil, err
	}
	is, err := s.Guardians.Is(ctx, identity.CallerOf(ctx).UserID, childID)
	if err != nil {
		return nil, fmt.Errorf("reading whether somebody is a child's guardian: %w", err)
	}
	if !is {
		return nil, nil
	}
	open, err := s.Invitations.Open(ctx, childID, s.now())
	if err != nil {
		return nil, fmt.Errorf("reading the open invitations for a child: %w", err)
	}
	return open, nil
}

// CancelInvitation takes back an invitation for a child, whichever of its guardians sent it. One that is not open any
// more, or never was, is answered the same, and nothing is written for it.
//
// It asks for no step-up: it opens nothing, and a parent who wants to stop something should not be stopped.
func (s *Service) CancelInvitation(ctx context.Context, childID, invitationID string) error {
	childID, err := childNamed(childID)
	if err != nil {
		return err
	}
	if !canBeID(invitationID) {
		return childRequestInvalid("invitation_id is not the id of an invitation")
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return err
	}
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		_, child, err := s.holdTheirs(ctx, childID)
		if err != nil {
			return err
		}
		now := s.now()
		over, err := grownUp(rules, child, now)
		if err != nil {
			return err
		}
		if over {
			return errRightsOver
		}
		was, err := s.Invitations.Cancel(ctx, childID, invitationID, now)
		if err != nil {
			return fmt.Errorf("taking back an invitation to look after a child: %w", err)
		}
		if !was {
			return nil
		}
		return s.auditAbout(ctx, cancelInvitation.audit, childID, true,
			cancelInvitation.details(map[string]any{"invitation_id": invitationID}))
	})
	if err != nil {
		return s.undone(ctx, cancelInvitation, childID, err)
	}
	return nil
}

// AskedToGuard is what somebody who was invited reads before they answer: who asks, for which child, and until when.
type AskedToGuard struct {
	Child       string
	InvitedBy   string
	ExpiresAtMs int64
}

// Invitation says what an invitation is about, to somebody who may accept it now. Anybody else is told that there is
// none.
func (s *Service) Invitation(ctx context.Context, token string) (AskedToGuard, error) {
	inv, err := s.invitationOf(ctx, token)
	if err != nil {
		return AskedToGuard{}, err
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return AskedToGuard{}, err
	}
	child, inviter, err := s.standing(ctx, rules, inv)
	if err != nil {
		return AskedToGuard{}, err
	}
	return AskedToGuard{Child: shownAs(child), InvitedBy: shownAs(inviter), ExpiresAtMs: inv.ExpiresAtMs}, nil
}

// invitationOf returns the invitation of a link, whatever became of it, and refuses a link that never was one.
func (s *Service) invitationOf(ctx context.Context, token string) (*identity.GuardianInvitation, error) {
	secret, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil {
		return nil, errInvitationUnknown
	}
	digest := sha256.Sum256(secret)
	inv, err := s.Invitations.ByToken(ctx, digest[:])
	if err != nil {
		return nil, fmt.Errorf("reading an invitation by its link: %w", err)
	}
	if inv == nil {
		return nil, errInvitationUnknown
	}
	return inv, nil
}

// standing returns the child and the inviter of an invitation the caller may accept now. Every reason why they may not
// is the same refusal: it is over, the child is or has an account nobody looks after, whoever sent it could not look
// after the child themself, or it went to an address the caller has not proved.
func (s *Service) standing(ctx context.Context, rules AgeRules, inv *identity.GuardianInvitation) (child, inviter *identity.User, err error) {
	now, callerID := s.now(), identity.CallerOf(ctx).UserID
	if inv.Status != store.GuardianInvitationOpen || inv.ExpiresAtMs <= now || inv.ChildUserID == callerID {
		return nil, nil, errInvitationUnknown
	}
	accounts, err := s.Users.Some(ctx, []string{inv.ChildUserID, inv.InvitedByUserID})
	if err != nil {
		return nil, nil, fmt.Errorf("reading whom an invitation is about: %w", err)
	}
	child, inviter = accountIn(accounts, inv.ChildUserID), accountIn(accounts, inv.InvitedByUserID)
	if !lastingHuman(child) || !takesGuardian(child.Status) || inviter == nil || !activeHuman(inviter) {
		return nil, nil, errInvitationUnknown
	}
	over, err := grownUp(rules, child, now)
	if err != nil {
		return nil, nil, err
	}
	if over {
		return nil, nil, errInvitationUnknown
	}
	still, err := s.Guardians.Is(ctx, inviter.ID, child.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("reading whether somebody is a child's guardian: %w", err)
	}
	if !still {
		return nil, nil, errInvitationUnknown
	}
	proved, err := s.hasProved(ctx, callerID, inv.Email)
	if err != nil {
		return nil, nil, err
	}
	if !proved {
		return nil, nil, errInvitationUnknown
	}
	return child, inviter, nil
}

// takesGuardian says whether a child's account is in a state in which somebody more may come to look after it: on, off,
// or waiting for a parent's consent.
func takesGuardian(status string) bool {
	return identity.IsActiveStatus(status) || strings.EqualFold(status, identity.StatusDeactivated) ||
		strings.EqualFold(status, identity.StatusPendingParentalConsent)
}

// hasProved says whether an account holds exactly this address and it stands: its holder has shown that they read it, or
// the organization that controls its domain gave it to them. Whoever controls a domain reads what comes there anyway.
//
// The project counts an address with a "+tag" as the same name as the one without, so an account may hold the name by
// another address than the invited one. Each tag may be read by somebody else, so the tags must be the same.
func (s *Service) hasProved(ctx context.Context, userID, address string) (bool, error) {
	name, err := s.Names.Typed(ctx, identity.KindEmail, address)
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return false, nil // The project takes no such address any more, and saying so would say that there is an invitation.
	}
	if err != nil {
		return false, fmt.Errorf("reading an invited address: %w", err)
	}
	held, err := s.Accounts.Holder(ctx, name)
	if err != nil {
		return false, fmt.Errorf("reading who has an invited address: %w", err)
	}
	if held == nil || held.UserID != userID || tagOf(held.Address) != tagOf(name.Address) {
		return false, nil
	}
	company, err := s.Domains.Controller(ctx, name.Domain)
	if err != nil {
		return false, fmt.Errorf("reading whose domain an invited address is on: %w", err)
	}
	return held.Stands(controllerID(company)), nil
}

// controllerID is the id of the company that controls a domain, or nothing where none does.
func controllerID(company *identity.Controller) string {
	if company == nil {
		return ""
	}
	return company.TenantID
}

// tagOf returns what is after the first "+" before the "@" of an address, with the "+", or nothing. An address of which
// a digest is kept counts as one without: the invitation was to somebody who had it in full.
func tagOf(address string) string {
	mailbox, _, _ := strings.Cut(address, "@")
	if at := strings.IndexByte(mailbox, '+'); at >= 0 {
		return mailbox[at:]
	}
	return ""
}

// Guarding is what somebody has after they accepted: their own consent for the child, and the child as a list shows it.
type Guarding struct {
	Consent store.ParentalConsent
	Child   identity.User
}

// AcceptInvitation makes the caller a guardian of the child an invitation is about, with a consent of their own. It asks
// of them what Grant asks: to be there now, and to have shown before who they are. From then on they may do what the
// others may. The others are told.
//
// Whoever accepted already is answered the same again, for as long as they are the child's guardian.
func (s *Service) AcceptInvitation(ctx context.Context, token, policyVersion string, given StepUp) (Guarding, error) {
	policyVersion, err := noticeShown(policyVersion)
	if err != nil {
		return Guarding{}, err
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return Guarding{}, err
	}
	inv, err := s.invitationOf(ctx, token)
	if err != nil {
		return Guarding{}, s.refused(ctx, acceptInvitation, "", refusedAtInvitation, err)
	}
	if acceptedBy(inv, identity.CallerOf(ctx).UserID) {
		return s.guarding(ctx, rules, inv.ChildUserID)
	}
	// The line names no child: the audit list is read by more people than may know that there is one.
	if _, _, err := s.standing(ctx, rules, inv); err != nil {
		return Guarding{}, s.refused(ctx, acceptInvitation, "", refusedAtInvitation, err)
	}
	guardian, proved, err := s.guardianFor(ctx, rules, acceptInvitation, inv.ChildUserID, given)
	if err != nil {
		return Guarding{}, err
	}
	factors, err := s.factors(ctx, guardian)
	if err != nil {
		return Guarding{}, s.refused(ctx, acceptInvitation, inv.ChildUserID, refusedAtFactor, err)
	}
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		return s.writeAccepted(ctx, rules, inv, policyVersion, factors, proved)
	})
	if err != nil {
		return Guarding{}, s.undone(ctx, acceptInvitation, inv.ChildUserID, err)
	}
	s.changed(ctx, "guardian_added", inv.ChildUserID)
	return s.guarding(ctx, rules, inv.ChildUserID)
}

func acceptedBy(inv *identity.GuardianInvitation, userID string) bool {
	return inv.Status == store.GuardianInvitationAccepted && inv.AcceptedByUserID == userID
}

// guarding returns what the caller has who accepted an invitation for a child. One who is no guardian of it any more
// has nothing, and their invitation is used up. Neither has the guardian of a child who is an adult by now, whom no list
// shows them any more.
func (s *Service) guarding(ctx context.Context, rules AgeRules, childID string) (Guarding, error) {
	child, consent, err := s.childShown(ctx, identity.CallerOf(ctx).UserID, childID)
	over := false
	if err == nil {
		over, err = grownUp(rules, &child, s.now())
	}
	if over || errors.Is(err, errNotGuardian) {
		err = errInvitationUnknown
	}
	if err != nil {
		return Guarding{}, s.refused(ctx, acceptInvitation, "", refusedAtInvitation, err)
	}
	return Guarding{Consent: consent, Child: summaryOf(child)}, nil
}

// writeAccepted makes the caller a guardian in the transaction of the context. Everything the invitation rests on is
// asked again, now with the accounts of the caller, the child and the inviter locked: whoever was removed, switched off
// or taken back a moment ago counts. An invitation the caller accepted meanwhile, in another call, is left as it is.
//
// Where the child waits for a consent, this is one, and opens the account.
func (s *Service) writeAccepted(ctx context.Context, rules AgeRules, inv *identity.GuardianInvitation, policyVersion string,
	factors []string, proved bool,
) error {
	callerID, childID, now := identity.CallerOf(ctx).UserID, inv.ChildUserID, s.now()
	held, err := s.Users.Lock(ctx, callerID, childID, inv.InvitedByUserID)
	if err != nil {
		return fmt.Errorf("locking a guardian and a child: %w", err)
	}
	if err := rules.guardianMayAct(accountIn(held, callerID), now); err != nil {
		return err
	}
	inv, err = s.Invitations.Hold(ctx, inv.ID)
	switch {
	case err != nil:
		return fmt.Errorf("holding an invitation to look after a child: %w", err)
	case inv == nil:
		return errInvitationUnknown
	case acceptedBy(inv, callerID):
		return nil
	}
	child, _, err := s.standing(ctx, rules, inv)
	if err != nil {
		return err
	}
	others, err := s.Guardians.AsTheyCame(ctx, childID)
	if err != nil {
		return fmt.Errorf("reading the guardians of a child: %w", err)
	}
	others = slices.DeleteFunc(others, func(id string) bool { return id == callerID })
	if len(others) >= guardiansMost {
		return errTooManyGuardians
	}
	used, err := s.Invitations.Accept(ctx, inv.ID, callerID, now)
	if err != nil {
		return fmt.Errorf("using up an invitation to look after a child: %w", err)
	}
	if !used {
		return errInvitationUnknown
	}
	consent := consentOf(ctx, childID, callerID, policyVersion, rules.recordedMarket(child.Market), factors, proved, now)
	if err := s.Consents.Insert(ctx, consent); err != nil {
		return fmt.Errorf("keeping a parental consent: %w", err)
	}
	tied, err := s.Guardians.Add(ctx, callerID, childID, now)
	if err != nil {
		return fmt.Errorf("making somebody a child's guardian: %w", err)
	}
	if strings.EqualFold(child.Status, identity.StatusPendingParentalConsent) {
		if err := s.moveHeld(ctx, child, identity.StatusActive, now); err != nil {
			return err
		}
	}
	return s.tellAccepted(ctx, inv, consent, factors, tied, others)
}

// tellAccepted writes the audit lines of an accepted invitation, and where it made a new guardian, the news of it.
func (s *Service) tellAccepted(ctx context.Context, inv *identity.GuardianInvitation, consent store.ParentalConsent,
	factors []string, tied bool, others []string,
) error {
	childID := inv.ChildUserID
	err := s.auditAbout(ctx, audit.EventParentalConsentGranted, childID, true, map[string]any{
		"consent_id": consent.ID, "policy_version": consent.PolicyVersion, "factors": factors, "stepped_up": consent.SteppedUp,
	})
	if err != nil {
		return err
	}
	details := map[string]any{"invitation_id": inv.ID}
	if !tied {
		details["unchanged"] = true
		return s.auditAbout(ctx, acceptInvitation.audit, childID, true, acceptInvitation.details(details))
	}
	if err := s.auditAbout(ctx, audit.EventGuardianEdgeCreated, childID, true, map[string]any{"consent_id": consent.ID}); err != nil {
		return err
	}
	if err := s.auditAbout(ctx, acceptInvitation.audit, childID, true, acceptInvitation.details(details)); err != nil {
		return err
	}
	return s.tellGuardians(ctx, "guardian.added", "guardian_added", childID, identity.CallerOf(ctx).UserID, others)
}

// SweepInvitations deletes the invitations of the project whose time ran out, whatever became of them, and says how
// many. Who came and went stays in the audit list.
func (s *Service) SweepInvitations(ctx context.Context) (int, error) {
	project, now := identity.ProjectOf(ctx).ID, s.now()
	for swept := 0; ; {
		n, err := s.Invitations.DeleteExpired(ctx, project, now, sweptInvitations)
		swept += n
		if err != nil {
			return swept, fmt.Errorf("deleting the invitations to look after a child that ran out: %w", err)
		}
		if n < sweptInvitations {
			return swept, nil
		}
	}
}
