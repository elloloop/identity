package member

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

const (
	// invitationMail is the kind of message that carries the link of an ordinary invitation.
	invitationMail = "invitation"
	// invitationExpired is what an invitation that ran out is read as.
	invitationExpired = "expired"
	// longestNote is how many characters the inviter's own line may have.
	longestNote = 280
	// workAddressesDigested is the project's word for keeping a digest, and nothing else, of an address on a company's
	// domain.
	workAddressesDigested = "digest_of_work"
)

// ToInvite is an invitation somebody wants to send. With Username, Domain or DisplayName it is an account made for the
// company, and Email is where its set-up link goes. With HandOver that link goes nowhere, and the caller gets a code to
// give to the person. With ChildID it is a child the caller manages, and nothing is sent.
type ToInvite struct {
	TenantID    string
	Email       string
	Role        string
	Note        string
	EndsAtMs    int64
	Language    string
	ChildID     string
	Username    string
	Domain      string
	DisplayName string
	HandOver    bool
	// RequestID and Request make the call safe to repeat.
	RequestID string
	Request   proto.Message
}

// Invited is an invitation that was made. Token is set only where the project sends no mail, so that the caller can
// hand the link over, and only in the first answer. Mail is one of the words for what its mail came to, and empty where
// none was to be sent. Code is set only for HandOver, and only in the first answer too.
type Invited struct {
	Invitation identity.TenantInvitation
	Token      string
	Mail       string
	Code       string
}

// Shown is what a page may show whoever holds an invitation's link. Tenant, inviter and note are plain text somebody
// typed.
type Shown struct {
	TenantID       string
	TenantName     string
	InviterName    string
	InviterAddress string
	Address        string
	Role           string
	Status         string
	ExpiresAtMs    int64
	Note           string
	AccountExists  bool
	// IsSetUp says the link sets up an account the company made. AccountAddress and DisplayName are that account's.
	IsSetUp        bool
	AccountAddress string
	DisplayName    string
}

// SendInvitation offers a place in a company, and sends the mail that says so. Sent again with the same id it answers
// with the invitation it made, and sends no second mail.
//
// An address whose own company lets it go nowhere else is no reason to refuse here: the caller would learn that the
// person has such a company. It is refused when they accept.
func (s *Service) SendInvitation(ctx context.Context, p ToInvite) (Invited, error) {
	made := p.Username != "" || p.Domain != "" || p.DisplayName != ""
	switch {
	case p.HandOver && (p.Username == "" || p.ChildID != ""):
		return Invited{}, identity.Refuse(connect.CodeInvalidArgument, refusal.MadeAccountInvalid,
			"A code to hand over sets up an account your organization makes. Give the username it is to have.")
	case p.HandOver && p.Email != "":
		return Invited{}, linkOrCode()
	case made && p.ChildID != "":
		return Invited{}, identity.Refuse(connect.CodeInvalidArgument, refusal.MadeAccountInvalid,
			"Make an account or bring in a child you manage, and not both at once.")
	case (made || p.ChildID != "") && strings.TrimSpace(p.Note) != "":
		return Invited{}, identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationNoteInvalid,
			"A note goes with an invitation to an address only.")
	case made:
		invited, err := s.makeAccount(ctx, p)
		invited.Invitation.TokenHash = ""
		return invited, err
	case p.ChildID != "":
		return s.bringChild(ctx, p)
	}
	offer, to, err := s.readOffer(ctx, p)
	if err != nil {
		return Invited{}, err
	}
	token, hash := newToken()
	offer.TokenHash = hash
	inv, first, err := s.inviteOnce(ctx, p, func(ctx context.Context) (identity.TenantInvitation, error) {
		return s.inviteIn(ctx, offer, to)
	})
	switch {
	case err != nil:
		return Invited{}, err
	case !first:
		return Invited{Invitation: inv}, nil
	case !inv.TokenOnlyInEmail:
		return Invited{Invitation: inv, Token: token, Mail: MailNone}, nil
	}
	return Invited{Invitation: inv, Mail: s.deliver(ctx, invitationMail, inv, token)}, nil
}

// readOffer checks what an invitation to an address asks for, before anything is locked. It makes sure first that the
// project can send the mail, so that nothing is made that no mail could carry.
func (s *Service) readOffer(ctx context.Context, p ToInvite) (identity.TenantInvitation, identity.Name, error) {
	to, err := s.d.People.Typed(ctx, identity.KindEmail, p.Email)
	if err != nil {
		return identity.TenantInvitation{}, identity.Name{}, readAs(err, refusal.InvitationAddressInvalid)
	}
	offer, err := offered(p, identity.CallerOf(ctx), s.now())
	if err != nil {
		return identity.TenantInvitation{}, identity.Name{}, err
	}
	offer.ProjectID, offer.Email = identity.ProjectOf(ctx).ID, to.Address
	if offer.TokenOnlyInEmail, err = s.d.Relay.Sends(ctx); err != nil {
		return identity.TenantInvitation{}, identity.Name{}, fmt.Errorf("reading whether the project sends mail: %w", err)
	}
	if offer.TokenOnlyInEmail {
		if err := s.d.Relay.Ready(ctx, invitationMail); err != nil {
			return identity.TenantInvitation{}, identity.Name{}, err
		}
	}
	return offer, to, s.addressKept(ctx, to)
}

// addressKept refuses an address of which the project keeps a digest and nothing else, as no mail could be written to
// it. It is asked of every invitation, whoever controls the domain, so the refusal tells nothing of the person.
func (s *Service) addressKept(ctx context.Context, to identity.Name) error {
	unkept := to.Address == ""
	if !unkept && identity.ProjectOf(ctx).Ways.AddressesKept == workAddressesDigested {
		company, err := s.controller(ctx, to.Domain)
		if err != nil {
			return err
		}
		unkept = company != nil
	}
	if unkept {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationAddressUnkept,
			"Nobody is invited at an address of an organization here. People join by proving it.")
	}
	return nil
}

// inviteOnce runs do once for the id of a request, and returns the invitation it made. first is false for a repeat,
// which gets the invitation the first call made, as it is now. Neither has the digest of the token.
func (s *Service) inviteOnce(ctx context.Context, p ToInvite,
	do func(ctx context.Context) (identity.TenantInvitation, error),
) (inv identity.TenantInvitation, first bool, err error) {
	var invitationID string
	err = s.d.Events.Once(ctx, p.RequestID, p.Request, &invitationID, func(ctx context.Context) error {
		made, err := do(ctx)
		if err != nil {
			return err
		}
		inv, invitationID, first = made, made.ID, true
		return nil
	})
	if err != nil {
		return identity.TenantInvitation{}, false, err
	}
	if first {
		return s.asRead(inv), true, nil
	}
	kept, err := s.d.TenantInvitations.Get(ctx, identity.ProjectOf(ctx).ID, invitationID)
	if err != nil {
		return identity.TenantInvitation{}, false, fmt.Errorf("reading the invitation a repeated call made: %w", err)
	}
	if kept == nil {
		return identity.TenantInvitation{}, false, invitationUnknown()
	}
	return s.asRead(*kept), false, nil
}

// asRead is an invitation as it leaves the service: with what it is now, and without the digest of its token.
func (s *Service) asRead(inv identity.TenantInvitation) identity.TenantInvitation {
	inv.Status, inv.TokenHash = statusAt(inv, s.now()), ""
	return inv
}

// inviteIn is SendInvitation inside its transaction. What the caller and the company may do is read again there, under
// the locks.
func (s *Service) inviteIn(ctx context.Context, offer identity.TenantInvitation, to identity.Name) (identity.TenantInvitation, error) {
	if _, err := s.d.People.Lock(ctx, givenIDs(identity.CallerOf(ctx).UserID)...); err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("holding the account of an inviter: %w", err)
	}
	h, err := s.holdInviting(ctx, offer)
	if err != nil {
		return identity.TenantInvitation{}, err
	}
	if offer.Note != "" && h.company.CreatedBy != "" {
		// Anybody can make such a company, and would write to strangers in the product's name.
		return identity.TenantInvitation{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationNoteInvalid,
			"An invitation of this organization takes no note.")
	}
	if err := s.d.Reports.MayInvite(ctx, offer.TenantID, offer.Email); err != nil {
		return identity.TenantInvitation{}, err
	}
	if err := s.notMadeHere(ctx, offer.TenantID, to); err != nil {
		return identity.TenantInvitation{}, err
	}
	if err := s.notKept(ctx, offer.TenantID, to); err != nil {
		return identity.TenantInvitation{}, err
	}
	if err := s.keep(ctx, &offer); err != nil {
		return identity.TenantInvitation{}, err
	}
	return offer, s.auditInvitation(ctx, offer, map[string]string{"change": changeInvited})
}

// holdInviting holds a company for an invitation. It refuses where whoever invites lost the right to offer this since
// the call was let in, and a guest where the company takes none.
func (s *Service) holdInviting(ctx context.Context, offer identity.TenantInvitation) (held, error) {
	h, err := s.hold(ctx, offer.TenantID, "")
	if err != nil {
		return held{}, err
	}
	stands, err := s.offerStands(ctx, offer)
	if err != nil {
		return held{}, err
	}
	if !stands {
		return held{}, identity.Refuse(connect.CodePermissionDenied, refusal.InvitationInviterGone,
			"You can no longer invite people to this organization with this role.")
	}
	if offer.Role == identity.RoleGuest && !h.rule.GuestsAllowed {
		return held{}, guestsNotTaken()
	}
	return h, nil
}

// offerStands says whether whoever invited may still give what the invitation offers.
func (s *Service) offerStands(ctx context.Context, inv identity.TenantInvitation) (bool, error) {
	place, err := s.d.Memberships.Get(ctx, inv.ProjectID, inv.TenantID, inv.InvitedBy)
	if err != nil {
		return false, fmt.Errorf("reading the place of an inviter: %w", err)
	}
	account, err := s.d.People.User(ctx, inv.InvitedBy)
	if err != nil {
		return false, fmt.Errorf("reading the account of an inviter: %w", err)
	}
	return stillStands(inv, place, account, s.now()), nil
}

// notMadeHere refuses an address that signs in to an account the company made itself: whoever has that one is in the
// company already, or an admin lets them in again.
func (s *Service) notMadeHere(ctx context.Context, tenantID string, to identity.Name) error {
	holder, err := s.d.Accounts.Holder(ctx, to)
	if err != nil {
		return fmt.Errorf("reading who holds an address to invite: %w", err)
	}
	if holder == nil || holder.Use != identity.ForSignIn {
		return nil
	}
	account, err := s.d.People.User(ctx, holder.UserID)
	if err != nil {
		return fmt.Errorf("reading the account that holds an address to invite: %w", err)
	}
	if account != nil && account.ManagedByTenantID == tenantID {
		return madeRefused(identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_MANAGED_BY_THIS_TENANT)
	}
	return nil
}

// notKept refuses an address that a company itself keeps for nobody. Of one that another company keeps nothing is said:
// the mail goes there, and nobody can accept with it.
func (s *Service) notKept(ctx context.Context, tenantID string, n identity.Name) error {
	kept, err := s.d.People.KeptForNobody(ctx, n)
	if err != nil {
		return fmt.Errorf("reading whether an address is kept for nobody: %w", err)
	}
	if kept != nil && kept.TenantID == tenantID {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AddressKept,
			"Your organization keeps this address for nobody.")
	}
	return nil
}

// auditInvitation writes what became of an invitation to the company's audit list. The line names it by its id, and
// has no address and no name.
func (s *Service) auditInvitation(ctx context.Context, inv identity.TenantInvitation, details map[string]string) error {
	said := map[string]string{"role": inv.Role}
	maps.Copy(said, details)
	written, err := json.Marshal(said)
	if err != nil {
		return fmt.Errorf("writing what became of an invitation: %w", err)
	}
	err = s.d.Events.Audit(ctx, identity.AuditEvent{
		ProjectID: inv.ProjectID, TenantID: inv.TenantID, EventType: "member_changed", Target: inv.ID,
		Success: true, Details: written,
	})
	if err != nil {
		return fmt.Errorf("writing the audit line of an invitation: %w", err)
	}
	return nil
}

// offered checks what an invitation offers against who offers it, and returns it without its token, its id and its
// project. That the role is not above the caller's own was asked before, by the call's row of identity.Asks.
func offered(p ToInvite, by identity.Caller, nowMs int64) (identity.TenantInvitation, error) {
	role := cmp.Or(strings.ToLower(strings.TrimSpace(p.Role)), identity.RoleMember)
	program := by.Credential != "" || by.Claims.Kind == identity.ClaimNonHuman
	switch {
	case !slices.Contains([]string{identity.RoleGuest, identity.RoleMember, identity.RoleAdmin}, role):
		return identity.TenantInvitation{}, identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationRoleInvalid,
			"Invite somebody as a guest, a member or an admin.")
	case role == identity.RoleAdmin && program:
		return identity.TenantInvitation{}, identity.Refuse(connect.CodePermissionDenied, refusal.NonHumanGrant,
			"Only a person invites an admin.")
	case role == identity.RoleAdmin && len(by.Claims.TenantDuties) > 0:
		// The duties are named only where some are missing, and nobody gives one they do not have.
		return identity.TenantInvitation{}, identity.Refuse(connect.CodePermissionDenied, refusal.InvitationRoleInvalid,
			"Only an admin with every duty invites another admin.")
	}
	note, err := noteLine(p.Note)
	if err != nil {
		return identity.TenantInvitation{}, err
	}
	if note != "" && program {
		return identity.TenantInvitation{}, identity.Refuse(connect.CodePermissionDenied, refusal.NonHumanNote,
			"Only a person writes a note.")
	}
	if p.EndsAtMs != 0 && (role != identity.RoleGuest || p.EndsAtMs <= nowMs) {
		return identity.TenantInvitation{}, identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationEndInvalid,
			"Only a guest's place has an end, and it lies ahead.")
	}
	return identity.TenantInvitation{
		TenantID: p.TenantID, Email: strings.TrimSpace(p.Email), Role: role, Note: note, EndsAtMs: p.EndsAtMs,
		Language: p.Language, InvitedBy: by.By(), Status: identity.InvitationPending, CreatedAtMs: nowMs,
	}, nil
}

// noteLine returns a note as it is kept: one line of plain text, or none. Whoever draws the mail escapes it and makes
// no link of it.
//
// The two joiners that some scripts and emoji are written with are kept where they follow a letter, a mark or a symbol,
// as in a person's name.
func noteLine(note string) (string, error) {
	const say = "A note is one line of plain text, of at most 280 characters."
	note = strings.TrimSpace(note)
	if !utf8.ValidString(note) || utf8.RuneCountInString(note) > longestNote {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationNoteInvalid, say)
	}
	before := ' '
	for _, r := range note {
		joins := (r == '\u200c' || r == '\u200d') && unicode.In(before, unicode.L, unicode.M, unicode.S)
		hidden := unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point)
		if hidden && !joins {
			return "", identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationNoteInvalid, say)
		}
		before = r
	}
	return note, nil
}

// keep stores an invitation in place of the open one it follows, where the limits let it go out. It fills in its id and,
// where it has none yet, its end. The caller holds the company and the inviter's account.
//
// Addresses are kept in the form in which one mailbox is one address, so that however often it is typed another way it
// is invited once and counted as one.
func (s *Service) keep(ctx context.Context, inv *identity.TenantInvitation) error {
	limits, err := s.d.Limits(ctx)
	if err != nil {
		return fmt.Errorf("reading the limits of invitations: %w", err)
	}
	now := s.now()
	inv.Email, inv.DeliveryEmail = emailaddr.Canonicalize(inv.Email), emailaddr.Canonicalize(inv.DeliveryEmail)
	mailbox := ""
	if !inv.HandedOver { // A code that is handed over goes to no mailbox.
		mailbox = cmp.Or(inv.DeliveryEmail, inv.Email)
	}
	if mailbox != "" {
		if err := s.d.TenantInvitations.HoldMailbox(ctx, inv.ProjectID, mailbox); err != nil {
			return fmt.Errorf("holding a mailbox to invite: %w", err)
		}
	}
	counts, err := s.d.TenantInvitations.Counts(ctx, inv.ProjectID, inv.TenantID, inv.InvitedBy, mailbox, now-limits.WindowMs)
	if err != nil {
		return fmt.Errorf("counting the invitations that went out: %w", err)
	}
	if err := withinLimits(counts, limits, now); err != nil {
		return err
	}
	if inv.UserID != "" {
		_, err = s.d.TenantInvitations.RevokeSetups(ctx, inv.ProjectID, inv.UserID)
	} else {
		_, err = s.d.TenantInvitations.RevokeOpen(ctx, inv.ProjectID, inv.TenantID, inv.Email)
	}
	if err != nil {
		return fmt.Errorf("ending the invitation before this one: %w", err)
	}
	inv.ID = identity.NewID()
	if inv.ExpiresAtMs == 0 {
		inv.ExpiresAtMs = now + limits.LastsMs
	}
	if err := s.d.TenantInvitations.Insert(ctx, *inv); err != nil {
		return fmt.Errorf("adding an invitation: %w", err)
	}
	return nil
}

// withinLimits refuses one more invitation where a limit is reached, and says how long to wait. Which of the limits it
// was is not said, as the count of a mailbox tells of other companies. A limit of 0 is none.
func withinLimits(c store.InvitationCounts, l Limits, nowMs int64) error {
	reached := func(sent, limit int) bool { return limit > 0 && sent >= limit }
	if again := c.LastToSame + l.AgainMs; c.LastToSame > 0 && again > nowMs {
		return identity.Refuse(connect.CodeResourceExhausted, refusal.InvitationTooSoon,
			"This address was invited a moment ago. Wait a little before you do it again.").With(waitMs(again - nowMs))
	}
	if reached(c.OfTenant, l.PerTenant) || reached(c.OfInviter, l.PerInviter) || reached(c.ToMailbox, l.PerRecipient) {
		return identity.Refuse(connect.CodeResourceExhausted, refusal.InvitationTooMany,
			"Too many invitations went out. Try again later.").With(waitMs(l.WindowMs))
	}
	return nil
}

// waitMs says how long to wait before the same call may be tried again.
func waitMs(ms int64) *errdetails.RetryInfo {
	return &errdetails.RetryInfo{RetryDelay: durationpb.New(time.Duration(ms) * time.Millisecond)}
}

// deliver sends the mail of an invitation, and says what it came to. That it could not be sent does not fail the call,
// as the invitation is there and can be sent again. It is called outside any transaction, as it waits for the relay.
func (s *Service) deliver(ctx context.Context, kind string, inv identity.TenantInvitation, token string) string {
	if err := s.mail(ctx, kind, inv, token); err != nil {
		observability.LoggerFor(ctx, s.d.Log).Warn("invitation_not_sent", zap.String("kind", kind),
			zap.String("tenant_id", inv.TenantID), zap.String("invitation_id", inv.ID), zap.Error(err))
		return MailFailed
	}
	return MailSent
}

// mail is deliver with what went wrong. The token goes along as the link, and in an invitation as the link to report it
// too: the pages behind them are the project's, and whoever draws the mail makes both addresses.
func (s *Service) mail(ctx context.Context, kind string, inv identity.TenantInvitation, token string) error {
	fields := map[string]string{"expires_in": strconv.FormatInt((inv.ExpiresAtMs-s.now())/1000, 10)}
	secret := map[string]string{"link": token}
	if kind == invitationMail {
		name, address, err := s.inviter(ctx, inv)
		if err != nil {
			return err
		}
		fields["role"], fields["note"], fields["inviter"], fields["inviter_address"] = inv.Role, inv.Note, name, address
		secret["report_link"] = token
	} else {
		fields["account"] = inv.Email
	}
	language, err := s.readIn(ctx, inv)
	if err != nil {
		return err
	}
	_, err = s.d.Teller.Now(ctx, kind, identity.Told{
		ProjectID: inv.ProjectID, TenantID: inv.TenantID, Typed: cmp.Or(inv.DeliveryEmail, inv.Email),
		Language: language, Fields: fields,
	}, secret)
	return err
}

// readIn returns the language the mail of an invitation is written in: the one its reader uses, where the account that
// has the address names one, and else the one the request named. An account whose holder never proved the address says
// nothing of who reads the mailbox. Whoever invites is not told which it was.
func (s *Service) readIn(ctx context.Context, inv identity.TenantInvitation) (string, error) {
	userID := inv.UserID
	if userID == "" {
		to, err := s.d.People.Typed(ctx, identity.KindEmail, inv.Email)
		if err != nil {
			return "", fmt.Errorf("reading the address of an invitation: %w", err)
		}
		held, err := s.d.Accounts.Holder(ctx, to)
		if err != nil {
			return "", fmt.Errorf("reading who has an invited address: %w", err)
		}
		if held == nil || held.State != identity.IdentifierActive {
			return inv.Language, nil
		}
		userID = held.UserID
	}
	language, err := s.d.Languages.Of(ctx, userID)
	if err != nil {
		return "", err
	}
	return cmp.Or(language, inv.Language), nil
}

// inviter returns how whoever invited is named to a stranger: their name, and the address they are in that company by,
// never another one of theirs. Both are empty where they are no longer in the company.
//
// The company's main domain stands for an inviter without an address: a directory, a credential, a non-human identity,
// and somebody of whose address the project keeps a digest.
func (s *Service) inviter(ctx context.Context, inv identity.TenantInvitation) (name, address string, err error) {
	if speaksForCompany(inv.InvitedBy) {
		address, err = s.mainDomain(ctx, inv.TenantID)
		return "", address, err
	}
	if inv.InvitedBy == "" { // Nobody is named, and the list would be of everybody.
		return "", "", nil
	}
	places, err := s.d.Memberships.List(ctx, inv.ProjectID, inv.TenantID, inv.InvitedBy)
	if err != nil {
		return "", "", fmt.Errorf("reading the address of an inviter: %w", err)
	}
	if len(places) == 0 || places[0].Status != identity.PlaceActive || pastEnd(places[0].TenantMembership, s.now()) {
		return "", "", nil
	}
	account, err := s.d.People.User(ctx, inv.InvitedBy)
	if err != nil {
		return "", "", fmt.Errorf("reading the name of an inviter: %w", err)
	}
	if account != nil {
		// A name kept before names were checked could pass for a second line of the mail. The mail goes without it.
		if name, err = identity.HumanName(account.Name); err != nil {
			name = ""
		}
	}
	if places[0].Through != "" {
		return name, places[0].Through, nil
	}
	address, err = s.mainDomain(ctx, inv.TenantID)
	return name, address, err
}

// speaksForCompany says whether an invitation came from no account: from the company's directory, from a credential, or
// from work nobody asked for.
func speaksForCompany(invitedBy string) bool {
	return invitedBy == invitedByDirectory || invitedBy == identity.Caller{}.By() || strings.HasPrefix(invitedBy, "credential:")
}

// mainDomain returns the domain a company is known by, or nothing where it has none.
func (s *Service) mainDomain(ctx context.Context, tenantID string) (string, error) {
	company, err := s.d.Companies.ByID(ctx, tenantID)
	if err != nil {
		return "", fmt.Errorf("reading the domain of a company: %w", err)
	}
	if company == nil {
		return "", nil
	}
	return company.PrimaryDomain, nil
}

// bringChild gives a child the caller manages a place in the company, at once and without a mail. The company knows the
// child by their username. The invitation that is kept for it was accepted from the start, so that the answer and a
// repeat have one.
func (s *Service) bringChild(ctx context.Context, p ToInvite) (Invited, error) {
	if strings.TrimSpace(p.Email) != "" {
		return Invited{}, identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationAddressInvalid,
			"Name an address or a child you manage, and not both.")
	}
	offer, err := offered(p, identity.CallerOf(ctx), s.now())
	if err != nil {
		return Invited{}, err
	}
	if offer.Role == identity.RoleAdmin {
		return Invited{}, identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationRoleInvalid,
			"A child is a member or a guest, and no admin.")
	}
	offer.ProjectID, offer.UserID = identity.ProjectOf(ctx).ID, p.ChildID
	inv, _, err := s.inviteOnce(ctx, p, func(ctx context.Context) (identity.TenantInvitation, error) {
		return s.bringIn(ctx, offer)
	})
	if err != nil {
		return Invited{}, err
	}
	return Invited{Invitation: inv}, nil
}

// bringIn is bringChild inside its transaction.
func (s *Service) bringIn(ctx context.Context, offer identity.TenantInvitation) (identity.TenantInvitation, error) {
	parentID, childID := identity.CallerOf(ctx).UserID, offer.UserID
	if _, err := s.d.People.Lock(ctx, givenIDs(parentID, childID)...); err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("holding the accounts of a child and who manages it: %w", err)
	}
	manages, err := s.d.Children.Manages(ctx, parentID, childID)
	if err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("reading who manages a child: %w", err)
	}
	if !manages {
		// The same as for an account that is not there, so nobody learns of one by its id.
		return identity.TenantInvitation{}, identity.Refuse(connect.CodeNotFound, refusal.InvitationNotFound,
			"You manage no such child.")
	}
	if _, err := s.holdInviting(ctx, offer); err != nil {
		return identity.TenantInvitation{}, err
	}
	names, err := s.d.People.Of(ctx, childID)
	if err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("reading the names of a child: %w", err)
	}
	at := slices.IndexFunc(names, func(i identity.Identifier) bool {
		return i.Kind == identity.KindUsername && i.State == identity.IdentifierActive
	})
	if at < 0 {
		return identity.TenantInvitation{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.PlaceAddressNotOwn,
			"This child has no username to belong by.")
	}
	place, err := s.Join(ctx, identity.NewPlace{
		TenantID: offer.TenantID, UserID: childID, IdentifierID: names[at].ID, Source: sourceAdded,
		Role: offer.Role, EndsAtMs: offer.EndsAtMs,
	})
	if err != nil {
		return identity.TenantInvitation{}, err
	}
	// Nobody ever gets the token: the row needs a digest that no other has.
	_, offer.TokenHash = newToken()
	offer.ID, offer.Role, offer.Status = identity.NewID(), place.Role, identity.InvitationAccepted
	offer.AcceptedAtMs, offer.ExpiresAtMs = offer.CreatedAtMs, offer.CreatedAtMs
	if err := s.d.TenantInvitations.Insert(ctx, offer); err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("adding the invitation of a child: %w", err)
	}
	return offer, nil
}

// Invite invites a joiner of a company's directory to be a member, at an address the company does not give out. One
// that is open for the address stays, and no second mail goes.
//
// It joins the transaction of its caller. The mail leaves once that has committed, and what it came to is only logged.
func (s *Service) Invite(ctx context.Context, tenantID string, address identity.Name) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.hold(ctx, tenantID, ""); err != nil {
			return err
		}
		if err := s.addressKept(ctx, address); err != nil {
			return err
		}
		projectID, now := identity.ProjectOf(ctx).ID, s.now()
		open, err := s.d.TenantInvitations.Open(ctx, projectID, tenantID, emailaddr.Canonicalize(address.Address), now)
		if err != nil {
			return fmt.Errorf("reading the open invitation of a joiner: %w", err)
		}
		if open != nil {
			return nil
		}
		if err := s.d.Relay.Ready(ctx, invitationMail); err != nil {
			return err
		}
		if err := s.d.Reports.MayInvite(ctx, tenantID, address.Address); err != nil {
			return err
		}
		token, hash := newToken()
		inv := identity.TenantInvitation{
			ProjectID: projectID, TenantID: tenantID, TokenHash: hash, Email: address.Address, InvitedBy: invitedByDirectory,
			Role: identity.RoleMember, Status: identity.InvitationPending, CreatedAtMs: now, TokenOnlyInEmail: true,
		}
		if err := s.keep(ctx, &inv); err != nil {
			return err
		}
		if err := s.auditInvitation(ctx, inv, map[string]string{"change": changeInvited}); err != nil {
			return err
		}
		store.After(ctx, func(ctx context.Context) { s.deliver(ctx, invitationMail, inv, token) })
		return nil
	})
}

// Uninvite revokes a company's open invitation to an address, where there is one.
func (s *Service) Uninvite(ctx context.Context, tenantID string, address identity.Name) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.d.Companies.Lock(ctx, tenantID); err != nil {
			return fmt.Errorf("locking a company: %w", err)
		}
		open, err := s.d.TenantInvitations.Open(ctx, identity.ProjectOf(ctx).ID, tenantID,
			emailaddr.Canonicalize(address.Address), s.now())
		if err != nil {
			return fmt.Errorf("reading the open invitation to an address: %w", err)
		}
		if open == nil {
			return nil
		}
		return s.endOpen(ctx, *open, nil)
	})
}

// endOpen revokes an invitation that was open when it was read, and writes that to the audit list with details. One
// that somebody accepted or revoked meanwhile stays as it is, and nothing is written.
func (s *Service) endOpen(ctx context.Context, inv identity.TenantInvitation, details map[string]string) error {
	ended, err := s.d.TenantInvitations.Finish(ctx, inv.ProjectID, inv.ID, identity.InvitationRevoked, s.now())
	if err != nil {
		return fmt.Errorf("revoking an invitation: %w", err)
	}
	if !ended {
		return nil
	}
	said := map[string]string{"change": changeRevoked}
	maps.Copy(said, details)
	return s.auditInvitation(ctx, inv, said)
}

// RevokeInvitation ends an open invitation of a company. Where it was to set up an account the company made and that
// nobody used yet, the account goes with it.
//
// One that was revoked before or ran out is returned as it is, and nothing is written.
func (s *Service) RevokeInvitation(ctx context.Context, tenantID, invitationID string) (identity.TenantInvitation, error) {
	var inv identity.TenantInvitation
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		var err error
		inv, err = s.revokeIn(ctx, tenantID, invitationID)
		return err
	})
	if err != nil {
		return identity.TenantInvitation{}, err
	}
	return s.asRead(inv), nil
}

// revokeIn is RevokeInvitation inside its transaction.
func (s *Service) revokeIn(ctx context.Context, tenantID, invitationID string) (identity.TenantInvitation, error) {
	projectID := identity.ProjectOf(ctx).ID
	known, err := s.d.TenantInvitations.Get(ctx, projectID, invitationID)
	if err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("reading an invitation: %w", err)
	}
	if known == nil || known.TenantID != tenantID {
		return identity.TenantInvitation{}, invitationUnknown()
	}
	// Whose account it is and which company's never change, so they are locked before the invitation, as everywhere.
	var account *identity.User
	if known.UserID != "" {
		if account, err = s.lockAccount(ctx, known.UserID); err != nil {
			return identity.TenantInvitation{}, err
		}
	}
	if _, err := s.d.Companies.Lock(ctx, tenantID); err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("locking a company: %w", err)
	}
	if err := s.stillOver(ctx, tenantID, known.Role, givenIDs(known.UserID)...); err != nil {
		return identity.TenantInvitation{}, err
	}
	inv, err := s.d.TenantInvitations.Lock(ctx, projectID, invitationID)
	if err != nil {
		return identity.TenantInvitation{}, fmt.Errorf("locking an invitation: %w", err)
	}
	if inv == nil {
		return identity.TenantInvitation{}, invitationUnknown()
	}
	switch statusAt(*inv, s.now()) {
	case identity.InvitationPending:
	case identity.InvitationAccepted:
		return identity.TenantInvitation{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationNotOpen,
			"This invitation was accepted. Remove the member instead.")
	default:
		return *inv, nil
	}
	if account == nil {
		if err := s.endOpen(ctx, *inv, nil); err != nil {
			return identity.TenantInvitation{}, err
		}
	} else if err := s.endSetUp(ctx, *inv, *account); err != nil {
		return identity.TenantInvitation{}, err
	}
	inv.Status = identity.InvitationRevoked
	return *inv, nil
}

// endSetUp ends the link or the code that sets up an account the company made, and deletes the account where nobody
// ever set it up. One that was in use before and was started again stays, waiting for another link.
//
// An owner's set-up is ended by an owner only: whoever ends it may delete the owner's account.
func (s *Service) endSetUp(ctx context.Context, inv identity.TenantInvitation, account identity.User) error {
	place, err := s.d.Memberships.Get(ctx, inv.ProjectID, inv.TenantID, account.ID)
	if err != nil {
		return fmt.Errorf("reading the place of an account to set up: %w", err)
	}
	if inv.Role == identity.RoleOwner || place != nil && place.Role == identity.RoleOwner {
		owns, err := s.callerOwns(ctx, inv.TenantID)
		if err != nil {
			return err
		}
		if !owns {
			return identity.Refuse(connect.CodePermissionDenied, refusal.InvitationNotOpen,
				"Only an owner can end the set-up of an owner's account.")
		}
	}
	unused := account.ManagedByTenantID == inv.TenantID && account.Status == identity.StatusInvited && account.SetUpAtMs == 0
	details := map[string]string{"account": account.ID, "account_deleted": strconv.FormatBool(unused)}
	if err := s.endOpen(ctx, inv, details); err != nil || !unused {
		return err
	}
	if err := s.d.People.Unmake(ctx, account.ID); err != nil {
		return fmt.Errorf("deleting an account nobody set up: %w", err)
	}
	return nil
}

// ShowInvitation says what an invitation is, to whoever holds its link and is not signed in. Nothing is written.
//
// One whose inviter can no longer give what it offers is shown as revoked, as it would not let anybody in.
func (s *Service) ShowInvitation(ctx context.Context, token string) (Shown, error) {
	if strings.TrimSpace(token) == "" {
		return Shown{}, identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationNotFound, "This link names no invitation.")
	}
	inv, err := s.Named(ctx, token)
	if err != nil {
		return Shown{}, err
	}
	if inv == nil {
		return Shown{}, invitationUnknown()
	}
	company, err := s.d.Companies.ByID(ctx, inv.TenantID)
	if err != nil {
		return Shown{}, fmt.Errorf("reading the company of an invitation: %w", err)
	}
	if company == nil {
		return Shown{}, invitationUnknown()
	}
	name, address, err := s.inviter(ctx, *inv)
	if err != nil {
		return Shown{}, err
	}
	shown := Shown{
		TenantID: inv.TenantID, TenantName: cmp.Or(company.Name, company.PrimaryDomain),
		InviterName: name, InviterAddress: address,
		Role: inv.Role, Status: statusAt(*inv, s.now()), ExpiresAtMs: inv.ExpiresAtMs, Note: inv.Note,
	}
	if inv.IsManagedSetup() {
		shown.IsSetUp = true
		return s.showSetUp(ctx, shown, *inv, *company)
	}
	shown.Address = inv.Email
	return s.showOffer(ctx, shown, *inv)
}

// showSetUp adds the account a set-up link is for, while the link is open and the newest of that account. Where the link
// was sent is never said. The account's name is left out where anybody could have made the company and typed it.
func (s *Service) showSetUp(ctx context.Context, shown Shown, inv identity.TenantInvitation, company identity.Tenant) (Shown, error) {
	if shown.Status != identity.InvitationPending {
		return shown, nil
	}
	account, err := s.d.People.User(ctx, inv.UserID)
	if err != nil {
		return Shown{}, fmt.Errorf("reading the account a link sets up: %w", err)
	}
	if account == nil || account.ManagedByTenantID != inv.TenantID || account.Status != identity.StatusInvited ||
		account.SetupEpoch != inv.SetupEpoch {
		return shown, nil
	}
	shown.AccountAddress = inv.Email
	if company.CreatedBy == "" {
		shown.DisplayName = account.Name
	}
	return shown, nil
}

// showOffer adds what an ordinary invitation is worth now, and whether its address has an account. That is said only
// where the token went into the mail and nowhere else, so nobody but the reader of that mailbox learns it.
func (s *Service) showOffer(ctx context.Context, shown Shown, inv identity.TenantInvitation) (Shown, error) {
	if shown.Status == identity.InvitationPending {
		stands, err := s.offerStands(ctx, inv)
		if err != nil {
			return Shown{}, err
		}
		if !stands {
			shown.Status = identity.InvitationRevoked
		}
	}
	if !inv.TokenOnlyInEmail {
		return shown, nil
	}
	to, ok, err := s.typedOrNot(ctx, identity.KindEmail, inv.Email)
	if err != nil || !ok {
		return shown, err
	}
	holder, err := s.d.Accounts.Holder(ctx, to)
	if err != nil {
		return Shown{}, fmt.Errorf("reading whether an invited address has an account: %w", err)
	}
	shown.AccountExists = holder != nil
	return shown, nil
}

// Waits says whether an open invitation of a company waits for the reader of an address, from somebody who may still
// invite. Brings says whether that lets them into a project that makes accounts only for whoever was asked for.
//
// An address on another name of a company's domain is looked for on the main one too, as it is the same person's.
func (s *Service) Waits(ctx context.Context, address identity.Name) (bool, error) {
	for _, mailbox := range invitedAt(address) {
		waits, err := s.d.TenantInvitations.Waits(ctx, identity.ProjectOf(ctx).ID, mailbox, s.now())
		if err != nil {
			return false, fmt.Errorf("reading whether an invitation waits for an address: %w", err)
		}
		if waits {
			return true, nil
		}
	}
	return false, nil
}

// invitedAt returns the mailboxes an invitation to the holder of a name may have gone to, and none where the name is no
// address. What a provider calls its own account is never taken for one, whatever it looks like.
func invitedAt(n identity.Name) []string {
	if n.Kind == identity.KindUsername {
		return nil
	}
	var mailboxes []string
	if mailbox, ok := emailaddr.Mailbox(n.Address); ok {
		mailboxes = append(mailboxes, mailbox)
	}
	if n.Kind != identity.KindEmail || n.KeyVersion != 0 {
		return mailboxes
	}
	if mailbox, ok := emailaddr.Mailbox(n.Value); ok && !slices.Contains(mailboxes, mailbox) {
		mailboxes = append(mailboxes, mailbox)
	}
	return mailboxes
}

// ByToken returns the open invitation a token names, or nil. One that sets up an account is none, as only setting it up
// uses that.
func (s *Service) ByToken(ctx context.Context, token string) (*identity.TenantInvitation, error) {
	inv, err := s.Named(ctx, token)
	if err != nil {
		return nil, err
	}
	if inv == nil || inv.IsManagedSetup() || statusAt(*inv, s.now()) != identity.InvitationPending {
		return nil, nil //nolint:nilnil // No open invitation is an answer, and no failure.
	}
	return inv, nil
}

// Named returns the invitation a token names whatever became of it, or nil. A code that was handed over is none.
func (s *Service) Named(ctx context.Context, token string) (*identity.TenantInvitation, error) {
	token = strings.TrimSpace(token) // Who copies a link by hand may take a space along.
	if token == "" {
		return nil, nil //nolint:nilnil // No token names no invitation.
	}
	inv, err := s.d.TenantInvitations.ByToken(ctx, identity.ProjectOf(ctx).ID, tokenHash(token))
	if err != nil {
		return nil, fmt.Errorf("reading the invitation of a link: %w", err)
	}
	return inv, nil
}

// Withdraw ends one open invitation, as whoever got it said that they did not expect it. why goes to the audit list. One
// that was accepted or revoked before stays as it is.
func (s *Service) Withdraw(ctx context.Context, invitationID, why string) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		inv, err := s.d.TenantInvitations.Get(ctx, identity.ProjectOf(ctx).ID, invitationID)
		if err != nil {
			return fmt.Errorf("reading an invitation to withdraw: %w", err)
		}
		if inv == nil {
			return nil
		}
		if _, err := s.d.Companies.Lock(ctx, inv.TenantID); err != nil {
			return fmt.Errorf("locking a company: %w", err)
		}
		return s.endOpen(ctx, *inv, map[string]string{"why": why})
	})
}

// statusAt returns what an invitation is now. One that ran out is only read as such; no row is written for it.
func statusAt(inv identity.TenantInvitation, nowMs int64) string {
	if inv.Status == identity.InvitationPending && inv.ExpiresAtMs <= nowMs {
		return invitationExpired
	}
	return inv.Status
}

// invitationUnknown answers for an invitation that is not there, and for one that is another company's.
func invitationUnknown() error {
	return identity.NoSuchInvitation()
}
