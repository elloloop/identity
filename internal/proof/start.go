package proof

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// mostSteps is how many proofs may follow one another. The first proves an address or an account, the second what a
// company asks beside it, and the third the account that the first two are merged into.
const mostSteps = 3

// Why nothing is sent although the answer looks as if something was. They are for the log alone.
const (
	silentNotTheirs = "not_theirs"
	silentKeptOut   = "kept_out"
	silentNonHuman  = "non_human"
	silentNoSignUp  = "no_sign_up"
	silentShared    = "address_kept"
)

// step is one proof of a chain with what it proved.
type step struct {
	attempt identity.ProofAttempt
	proven  identity.Proven
	kept    kept
}

// about is what a proof is begun for: the name, and what the caller has to do with it.
type about struct {
	// name is the name asked for, kept the same as the project keeps it now, and oldest the same under the oldest digest
	// key that lives. All are empty for a way that says itself whose it is, such as a passkey or a provider. typed is
	// what the way's prover reads the name from.
	name   identity.Name
	kept   identity.Name
	oldest identity.Name
	typed  string
	// userID is the account whose way is asked for. It is empty while only the answer will say whose it is.
	userID string
	// own is that account's identifier for the name, or nil. It stands for an attached phone or address too.
	own *identity.Identifier
	// after is the finished step this one follows, and invitation the one a token named.
	after      *step
	invitation *identity.TenantInvitation
	// domain is the one the way is judged by, controller the company on it, and returnTo where the answer comes back to.
	domain     string
	controller *identity.Controller
	returnTo   string
	// keeper is the company that keeps the address for nobody, or empty.
	keeper string
	// signsUp says that the code proves the address of a new account that is made another way, by a passkey.
	signsUp bool
	// closed says that whoever the project knows nothing of gets no code under this name, and is told that one went.
	closed bool
}

// notTheirs says that a session asks for a proof of a name that is not the caller's, and that nobody invited.
func (ab about) notTheirs(use string) bool {
	return use == identity.ProofSession && ab.name.Value != "" && ab.own == nil && ab.invitation == nil
}

// StartProof begins a proof: it sends a code, or makes what a passkey or a provider needs. What it answers does not
// tell somebody who has proved nothing whether anybody holds the address. Where nothing may be sent, it answers as if
// it had been, and the proof it began can never be finished.
//
// The relay and the providers are asked once the proof is written, outside any transaction.
func (s *Service) StartProof(ctx context.Context, st identity.Start) (identity.Asked, error) {
	return s.start(ctx, st, false)
}

// start is StartProof. signsUp says that the code proves the address of a new account that is made another way: then it
// goes out also where a mailed code by itself makes no account.
func (s *Service) start(ctx context.Context, st identity.Start, signsUp bool) (identity.Asked, error) {
	began := s.now()
	if err := checkStart(st, identity.ProjectOf(ctx).Ways, identity.CallerOf(ctx).SID != ""); err != nil {
		return identity.Asked{}, err
	}
	ab, err := s.subject(ctx, st)
	if err != nil {
		return identity.Asked{}, err
	}
	ab.signsUp = signsUp
	st.UserID, st.Address = ab.userID, ab.typed
	if err := s.mayStart(ctx, st, ab); err != nil {
		return identity.Asked{}, err
	}
	if err := s.mayUse(ctx, st, ab); err != nil {
		return identity.Asked{}, err
	}
	if err := s.arrives(ctx, st, ab); err != nil {
		return identity.Asked{}, err
	}
	limits, err := s.Limits(ctx)
	if err != nil {
		return identity.Asked{}, fmt.Errorf("reading how much guessing the project takes: %w", err)
	}
	if ab.keeper, err = s.keeperOf(ctx, st.Way, ab.name); err != nil {
		return identity.Asked{}, err
	}
	why, closed, err := s.silent(ctx, st, ab, limits)
	if err != nil {
		return identity.Asked{}, err
	}
	ab.closed = closed

	a := attemptOf(ctx, st, ab, began)
	if err := s.begin(ctx, a, ab, limits); err != nil {
		return identity.Asked{}, err
	}
	answer := s.ask
	switch why {
	case "":
	case silentShared:
		answer = s.sayShared
	default:
		answer = s.decoy
	}
	asked, err := answer(ctx, a, st, ab, limits)
	if err != nil {
		return identity.Asked{}, err
	}
	s.logStarted(ctx, a, why)
	return asked, nil
}

// attemptOf is the proof as it is written before anything is asked. A name is in it only in the form the project keeps
// it in. What a provider will say is not known yet, so of that it has the provider alone. A second step has no name, and
// stands under its account: wrong answers add up there over every sign-in, or whoever has the password would try the
// few digits of an authenticator without end, one sign-in after another.
func attemptOf(ctx context.Context, st identity.Start, ab about, beganMs int64) identity.ProofAttempt {
	project := identity.ProjectOf(ctx)
	a := identity.ProofAttempt{
		ID:             identity.NewID(),
		ProjectID:      project.ID,
		Use:            st.Use,
		Way:            st.Way,
		TenantID:       st.TenantID,
		Kind:           ab.kept.Kind,
		Value:          ab.kept.Value,
		Source:         ab.kept.Source,
		AfterAttemptID: st.AfterProofID,
		Challenge:      json.RawMessage("{}"),
		Language:       st.Language,
		CreatedAtMs:    beganMs,
		ExpiresAtMs:    beganMs + project.Ways.Times.ProofSeconds*1000,
	}
	switch st.Way {
	case identity.WayProvider:
		a.Kind, a.Source = identity.KindProvider, st.Provider
	case identity.WayCompany:
		a.Kind, a.Source = identity.KindCompany, st.ConnectionID
	case identity.WayAuthenticator, identity.WayRecoveryCode:
		a.Value = ab.userID
	}
	if st.Use != identity.ProofSignIn {
		caller := identity.CallerOf(ctx)
		a.UserID, a.SID = caller.UserID, caller.SID
	}
	return a
}

// begin writes the proof, unless its name got a code a moment ago or took too many wrong answers. The name is held
// first, so of two starts at once the second sees the first. Every caller holds it under the oldest key that lives, or
// two servers that disagree about the newest would each go on. A second step is counted under its account's id.
//
// A code that seems to be sent counts for the caller's network as one that is.
func (s *Service) begin(ctx context.Context, a identity.ProofAttempt, ab about, limits Limits) error {
	if s.Sends != nil && sendsCode(a.Way) {
		if err := s.Sends(ctx); err != nil {
			return err
		}
	}
	return s.DB.InTx(ctx, func(ctx context.Context) error {
		if a.Value != "" {
			held, asked := ab.oldest, ab.name
			if a.Way == identity.WayAuthenticator || a.Way == identity.WayRecoveryCode {
				held = identity.Name{Value: a.Value}
				asked = held
			}
			if err := s.Attempts.HoldName(ctx, a.ProjectID, held); err != nil {
				return fmt.Errorf("holding the name of a proof: %w", err)
			}
			if err := s.mayAsk(ctx, a.Way, asked, limits); err != nil {
				return err
			}
		}
		if err := s.Attempts.Insert(ctx, a); err != nil {
			return fmt.Errorf("writing a proof that was begun: %w", err)
		}
		return nil
	})
}

// logStarted writes the one line of a proof that was begun. A password is begun and answered in one call, whose line
// says both.
func (s *Service) logStarted(ctx context.Context, a identity.ProofAttempt, why string) {
	if a.Way == identity.WayPassword {
		return
	}
	line := []zap.Field{zap.String("way", a.Way), zap.String("use", a.Use), zap.String("attempt_id", a.ID)}
	if why != "" {
		line = append(line, zap.String("nothing_sent", why))
	}
	observability.LoggerFor(ctx, s.Log).Info("proof_started", line...)
}

// subject reads what a proof is begun for.
func (s *Service) subject(ctx context.Context, st identity.Start) (about, error) {
	ab := about{returnTo: st.RedirectURI}
	var err error
	if st.AfterProofID != "" {
		if ab.after, err = s.earlier(ctx, st.AfterProofID, st.Use); err != nil {
			return about{}, err
		}
	}
	if ab.userID, err = s.accountAsked(ctx, st, ab.after); err != nil {
		return about{}, err
	}
	if st.IdentifierID != "" {
		if ab.own, err = s.picked(ctx, ab.userID, st.IdentifierID); err != nil {
			return about{}, err
		}
	}
	switch st.Way {
	case identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword:
		if err = s.nameAsked(ctx, st, &ab); err != nil {
			return about{}, err
		}
		if ab.name.Kind == identity.KindEmail {
			ab.domain = ab.name.Domain
		}
	case identity.WayProvider, identity.WayCompany:
		// The address is a hint for the provider's page here: only the answer says which account there it was.
		ab.typed = strings.TrimSpace(st.Address)
		if ab.domain, err = s.domainHinted(ctx, ab); err != nil {
			return about{}, err
		}
	}
	if st.InvitationToken != "" {
		if ab.invitation, err = s.invited(ctx, st, ab.name); err != nil {
			return about{}, err
		}
	}
	if ab.domain != "" {
		if ab.controller, err = s.Rules.Controller(ctx, ab.domain); err != nil {
			return about{}, fmt.Errorf("reading whose a domain is: %w", err)
		}
	}
	return ab, nil
}

// accountAsked says whose way a proof asks for. In a session it is the caller's. A step that follows another one asks
// for the account that one proved, which in a merge is not the caller's. Before a sign-in proved anything only the
// answer will say, unless a caller who is signed in picks one of their own names, or answers with their password alone.
func (s *Service) accountAsked(ctx context.Context, st identity.Start, after *step) (string, error) {
	callerID := identity.CallerOf(ctx).UserID
	signIn := st.Use == identity.ProofSignIn
	if after == nil {
		if signIn && st.IdentifierID == "" && (st.Way != identity.WayPassword || strings.TrimSpace(st.Address) != "") {
			return "", nil
		}
		return callerID, nil
	}
	switch {
	case st.Use == identity.ProofSession:
		return callerID, nil
	case after.proven.UserID != "":
		return after.proven.UserID, nil
	case signIn && after.attempt.UserID != "":
		return after.attempt.UserID, nil
	}
	for _, n := range after.proven.Names {
		holder, err := s.Accounts.Holder(ctx, n)
		if err != nil {
			return "", fmt.Errorf("finding the account of the step before: %w", err)
		}
		if holder != nil {
			return holder.UserID, nil
		}
	}
	if signIn {
		return "", nil
	}
	return callerID, nil
}

// nameAsked reads the name of a way that needs one, and finds the account's own identifier for it. A password alone is
// enough where the account is known.
func (s *Service) nameAsked(ctx context.Context, st identity.Start, ab *about) error {
	typed := strings.TrimSpace(st.Address)
	if ab.own != nil {
		return s.namePicked(ctx, st.Way, typed, ab)
	}
	if typed == "" {
		if st.Way == identity.WayPassword && ab.userID != "" {
			return nil
		}
		return invalid("Say which address, number or username this is for.")
	}
	kind := kindOf(st.Way)
	if kind == "" {
		kind = kindTyped(typed)
	}
	forms, err := s.readName(ctx, kind, typed, ab)
	if err != nil {
		return err
	}
	own, err := s.namesOf(ctx, ab.userID)
	if err != nil {
		return err
	}
	for i := range own {
		if holds(own[i], forms) {
			ab.own = &own[i]
			return nil
		}
	}
	return nil
}

// namePicked reads the name of the identifier that was picked.
//
// Where the project keeps only a digest of an address, a code cannot be sent to the identifier alone. The address is
// typed too, and must give the same digest. A password needs no address: it is the account's.
func (s *Service) namePicked(ctx context.Context, way, typed string, ab *about) error {
	own := *ab.own
	if !answersFor(way, own.Kind) {
		return invalid("This identifier cannot be proved by this way.")
	}
	if typed != "" {
		forms, err := s.readName(ctx, own.Kind, typed, ab)
		if err != nil {
			return err
		}
		if !holds(own, forms) {
			return invalid("The address is not the one of this identifier.")
		}
		return nil
	}
	switch {
	case own.Address != "":
		typed = own.Address
	case own.Kind != identity.KindEmail:
		typed = own.Value
	case way == identity.WayPassword:
		ab.name = own.Name()
		ab.kept, ab.oldest = ab.name, ab.name
		return nil
	default:
		return invalid("Only a digest of this address is kept. Send the address too.")
	}
	_, err := s.readName(ctx, own.Kind, typed, ab)
	return err
}

// readName fills in the name that was typed, and returns the forms the project keeps it in.
func (s *Service) readName(ctx context.Context, kind, typed string, ab *about) ([]identity.Name, error) {
	n, err := s.Names.Typed(ctx, kind, typed)
	if err != nil {
		return nil, err
	}
	forms, err := s.Names.Kept(ctx, n)
	if err != nil {
		return nil, fmt.Errorf("finding the forms a name is kept in: %w", err)
	}
	if len(forms) == 0 {
		return nil, errors.New("a name is kept in no form")
	}
	ab.name, ab.kept, ab.oldest, ab.typed = n, forms[0], forms[len(forms)-1], typed
	return forms, nil
}

// domainHinted is the domain that a proof at a provider is likely about: the picked identifier's, or the typed
// address's. Without either it is empty, and the company on the domain has its say once the provider has answered.
func (s *Service) domainHinted(ctx context.Context, ab about) (string, error) {
	if ab.own != nil {
		return ab.own.Domain, nil
	}
	if ab.typed == "" || kindTyped(ab.typed) != identity.KindEmail {
		return "", nil
	}
	n, err := s.Names.Typed(ctx, identity.KindEmail, ab.typed)
	return n.Domain, err
}

// picked is the identifier or the attached login of the caller's account that they chose by its id. An id that is
// unknown, one of another account, and one of a name this session may not know get the same answer, as what a proof
// answers shows the two ends of the address.
func (s *Service) picked(ctx context.Context, userID, id string) (*identity.Identifier, error) {
	unknown := identity.Refuse(connect.CodeNotFound, refusal.ProofIdentifierUnknown, "There is no such address, number or name on this account.")
	if userID != identity.CallerOf(ctx).UserID {
		return nil, unknown
	}
	own, err := s.namesOf(ctx, userID)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(own, func(name identity.Identifier) bool { return name.ID == id })
	if i < 0 {
		return nil, unknown
	}
	may, err := s.mayKnow(ctx, userID, own[i])
	if err != nil {
		return nil, err
	}
	if !may {
		return nil, unknown
	}
	return &own[i], nil
}

// mayKnow says whether the caller's session may know one of its account's names. The options of a step name only those
// it may, so one is made for this name and read.
func (s *Service) mayKnow(ctx context.Context, userID string, own identity.Identifier) (bool, error) {
	need := identity.Need{Way: wayOfKind(own.Kind), Source: own.Source, IdentifierID: own.ID}
	steps, err := s.Offers.Steps(ctx, userID, identity.Missing{{need}})
	if err != nil {
		return false, fmt.Errorf("reading which names a session may know: %w", err)
	}
	return slices.ContainsFunc(slices.Concat(steps...), func(o identity.Option) bool {
		return o.IdentifierID == own.ID || o.Shown != ""
	}), nil
}

// namesOf lists what an account can be proved by: its own identifiers, and the phones and addresses attached to it.
// Nobody has none.
func (s *Service) namesOf(ctx context.Context, userID string) ([]identity.Identifier, error) {
	if userID == "" {
		return nil, nil
	}
	own, err := s.Names.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the names of an account: %w", err)
	}
	attached, err := s.Attached.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading what is attached to an account: %w", err)
	}
	for _, login := range attached {
		name := identity.Identifier{
			ID: login.ID, ProjectID: login.ProjectID, UserID: login.UserID, Kind: login.Kind, Value: login.Value,
			Address: login.Value, Use: identity.ForSignIn, State: identity.IdentifierActive,
		}
		if login.Kind == identity.KindEmail && !strings.Contains(login.Value, "@") {
			// Only a digest of it is kept, and no code goes to that.
			name.Address = ""
		}
		own = append(own, name)
	}
	return own, nil
}

// answersFor says whether a way can prove an identifier of a kind.
func answersFor(way, kind string) bool {
	if way == identity.WayPassword {
		return kind == identity.KindEmail || kind == identity.KindPhone || kind == identity.KindUsername
	}
	return kindOf(way) == kind
}

// holds says whether an identifier is for a name, in any of the forms the name is kept in.
func holds(i identity.Identifier, forms []identity.Name) bool {
	for _, form := range forms {
		if i.Kind == form.Kind && i.Value == form.Value {
			return true
		}
	}
	return false
}

// invited is the invitation a token names. For a code by mail it must be for the same address, and a token that is for
// another one is answered like a token that is none: it proves nothing of whoever has it.
func (s *Service) invited(ctx context.Context, st identity.Start, n identity.Name) (*identity.TenantInvitation, error) {
	invitation, err := s.Invitations.ByToken(ctx, st.InvitationToken)
	if err != nil {
		return nil, fmt.Errorf("reading an invitation: %w", err)
	}
	none := identity.Refuse(connect.CodeNotFound, refusal.InvitationNotFound, "There is no such invitation, or not for this address.")
	if invitation == nil {
		return nil, none
	}
	if st.Way != identity.WayEmailCode {
		return invitation, nil
	}
	to, err := s.Names.Typed(ctx, identity.KindEmail, invitation.Email)
	if err != nil {
		return nil, fmt.Errorf("reading the address of an invitation: %w", err)
	}
	if to.Value != n.Value {
		return nil, none
	}
	return invitation, nil
}

// earlier reads the finished proof that a further one follows. One that is unknown, open, used, over, for another use
// or another session's, or the last a chain may have, is refused alike, as knowing an id proves nothing.
func (s *Service) earlier(ctx context.Context, id, use string) (*step, error) {
	projectID, sid := identity.ProjectOf(ctx).ID, identity.CallerOf(ctx).SID
	a, err := s.Attempts.Get(ctx, projectID, id)
	if err != nil {
		return nil, fmt.Errorf("reading the step before: %w", err)
	}
	if a == nil || a.Use != use || a.ProvedAtMs == 0 || a.UsedAtMs != 0 || a.ExpiresAtMs <= s.now() {
		return nil, refused(refusal.ProofNotFound)
	}
	if use != identity.ProofSignIn && (a.SID == "" || a.SID != sid) {
		return nil, refused(refusal.ProofNotFound)
	}
	steps := 1
	for before := a.AfterAttemptID; before != ""; steps++ {
		if steps+1 >= mostSteps {
			return nil, refused(refusal.ProofNotFound)
		}
		b, err := s.Attempts.Get(ctx, projectID, before)
		if err != nil {
			return nil, fmt.Errorf("reading the steps before: %w", err)
		}
		if b == nil {
			return nil, refused(refusal.ProofNotFound)
		}
		before = b.AfterAttemptID
	}
	k, err := read(*a)
	if err != nil {
		return nil, err
	}
	return &step{attempt: *a, proven: provenOf(*a, k), kept: k}, nil
}

// mayStart refuses a caller who can have no use for the proof, before anything is sent for them.
//
// A session that got its account back may still prove a password, a passkey or a second step: one more way of the
// account is what ends its hold. A session that opens companies only is not told here that a name is not its own.
// silent answers it as if it were.
func (s *Service) mayStart(ctx context.Context, st identity.Start, ab about) error {
	caller := identity.CallerOf(ctx)
	switch {
	case caller.Claims.Kind == identity.ClaimNonHuman:
		return identity.Refuse(connect.CodePermissionDenied, refusal.NonHumanIdentitySignIn, "A non-human identity signs in by its key alone.")
	case caller.Claims.Kind == identity.ClaimAnonymous && st.Use != identity.ProofOneCall:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofAnonymousFirst, "This account has no name yet. Give it one first.")
	case caller.Claims.Kind == identity.ClaimChild && st.Way == identity.WayPhoneCode:
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProofPhoneOfChild, "A child's phone number is not asked for.")
	case st.Use == identity.ProofSignIn:
		return nil
	}
	if kindOf(st.Way) != "" {
		held, err := s.Reach.Held(ctx, caller.SID)
		if err != nil {
			return fmt.Errorf("reading whether a session is held: %w", err)
		}
		if held {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofSessionHeld, "This session got the account back and changes nothing yet.")
		}
	}
	if ab.notTheirs(st.Use) && !caller.Claims.OpensCompaniesOnly() {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofNotYours, "This is not on your account. Add it first.")
	}
	return nil
}

// mayUse refuses a way that the company on the address's domain does not take for its addresses, and names those it
// does. It is about the domain, which anybody can see, and not about the address.
//
// A password is let through. Saying here that the company takes none would say that this account has one, so
// FinishProof says it, after the right one. A passkey and the second steps prove no address, and are not asked.
func (s *Service) mayUse(ctx context.Context, st identity.Start, ab about) error {
	if kindOf(st.Way) == "" {
		return nil
	}
	if ab.controller == nil {
		if door.OfProduct(identity.ProjectOf(ctx).Ways.MailDomains, ab.name.Domain) {
			return identity.Refuse(connect.CodePermissionDenied, refusal.DomainOfTheProduct,
				"This is one of the product's own domains, and no company has this name there. An address on it proves nothing.")
		}
		alone := st.Way == identity.WayEmailCode && st.Use == identity.ProofSignIn && ab.after == nil && ab.invitation == nil
		if alone && identity.ProjectOf(ctx).Ways.OwnAddresses == ownPublicMail && !s.PublicMail.IsPublicEmailDomain(ab.name.Domain) {
			return notOwn()
		}
		return nil
	}
	source := ""
	switch st.Way {
	case identity.WayProvider:
		source = st.Provider
	case identity.WayCompany:
		source = st.ConnectionID
	}
	return s.companyTakes(ctx, *ab.controller, st.Way, source)
}

// companyTakes refuses a way that a company does not take for the addresses on its domain, and names those it does.
// source is the provider, or the company's own sign-in.
func (s *Service) companyTakes(ctx context.Context, controller identity.Controller, way, source string) error {
	connections, err := s.Connections.Of(ctx, controller.TenantID)
	if err != nil {
		return fmt.Errorf("reading the sign-ins of a company: %w", err)
	}
	on := turnedOn(connections)
	among := on
	if way == identity.WayCompany {
		// A draft is the company's own too. Whether it may be tried is for its prover.
		among = connections
	}
	if _, ok := taken(controller.Rule, among, way, source); ok {
		return nil
	}
	instead, _ := taken(controller.Rule, on, way, source)
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofWayNotTaken, "The company on this domain has its addresses proved another way.").
		Until(instead)
}

// arrives refuses a code that nobody can be sent: in a project with no name to put in a message, in one that sends no
// mail, and to an address that mail came back from. It is said of every name alike, whoever's it is: only some names are
// sent a code, so a refusal by the sending itself would tell that somebody has an account. A bounce tells of a mailbox
// and not of an account here.
func (s *Service) arrives(ctx context.Context, st identity.Start, ab about) error {
	if st.Way != identity.WayEmailCode && st.Way != identity.WayPhoneCode {
		return nil
	}
	if identity.ProjectOf(ctx).Look.Name == "" {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.LookNameMissing,
			"The project has no name to show in its messages.")
	}
	if st.Way == identity.WayPhoneCode {
		return nil
	}
	sends, err := s.Relay.Sends(ctx)
	if err != nil {
		return fmt.Errorf("reading whether the project sends mail: %w", err)
	}
	if !sends {
		return identity.Refuse(connect.CodeUnavailable, refusal.ProofMailNotSetUp, "No mail can be sent here.")
	}
	untilMs, err := s.Relay.Unreachable(ctx, ab.name.Address)
	if err != nil {
		return fmt.Errorf("reading whether mail to an address comes back: %w", err)
	}
	if untilMs == 0 {
		return nil
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofAddressUnreachable, "Mail to this address came back. Try again later, or use another way.").
		With(&identitypb.AddressUnreachableDetails{TryAgainAt: timestamppb.New(time.UnixMilli(untilMs))})
}

// keeperOf returns the company that keeps an address for nobody, or nothing. It asks for every name a code goes to.
func (s *Service) keeperOf(ctx context.Context, way string, n identity.Name) (string, error) {
	if !sendsCode(way) {
		return "", nil
	}
	kept, err := s.Names.KeptForNobody(ctx, n)
	if err != nil {
		return "", fmt.Errorf("reading whether an address is kept for nobody: %w", err)
	}
	if kept == nil {
		return "", nil
	}
	return kept.TenantID, nil
}

// silent says why no code may be sent while the answer looks as if one was, or an empty reason. The reason goes
// into the log and nowhere else. closed says that somebody of whom the project knows nothing gets nothing under this
// name: whoever does get something must not learn it from a relay that is down.
//
// For a sign-in every read is made for every name, in one order, also where an earlier one has decided: the time the
// answer takes must not differ. An account that waits for its holder gets its code, as that is what opens it, and so does
// one that is locked, which a wrong password is no reason to shut. A closed one gets it too: FinishProof says what is
// wrong to whoever proved the address.
func (s *Service) silent(ctx context.Context, st identity.Start, ab about, limits Limits) (why string, closed bool, err error) {
	switch {
	case !sendsCode(st.Way):
		return "", false, nil
	case ab.notTheirs(st.Use):
		return silentNotTheirs, true, nil
	case st.Use != identity.ProofSignIn:
		closed = st.Use == identity.ProofSession && identity.CallerOf(ctx).Claims.OpensCompaniesOnly()
		if ab.keeper != "" {
			return silentShared, closed, nil
		}
		return "", closed, nil
	}

	holder, err := s.Accounts.Holder(ctx, ab.name)
	if err != nil {
		return "", false, fmt.Errorf("finding who holds a name: %w", err)
	}
	holderID := ""
	if holder != nil {
		holderID = holder.UserID
	}
	user, err := s.Names.User(ctx, holderID)
	if err != nil {
		return "", false, fmt.Errorf("reading the holder of a name: %w", err)
	}
	attached, err := s.attachedTo(ctx, ab.kept)
	if err != nil {
		return "", false, err
	}
	waits, brought, err := s.expected(ctx, ab.name)
	if err != nil {
		return "", false, err
	}
	// Whoever has the token of an open invitation was told of it. FinishProof says why where it lets nobody in.
	waits, brought = waits || ab.invitation != nil, brought || ab.invitation != nil
	keptOut, err := keeps(s.Access.SignIn(ctx, ab.name))
	if err != nil {
		return "", false, fmt.Errorf("asking who may sign in: %w", err)
	}
	noSignUp, err := keeps(s.Access.SignUp(ctx, ab.name, brought))
	if err != nil {
		return "", false, fmt.Errorf("asking who may sign up: %w", err)
	}
	closed = noSignUp || st.Way == identity.WayEmailCode && !ab.signsUp && !limits.codeMakes(waits)

	switch {
	case ab.keeper != "":
		return silentShared, closed, nil
	case holder == nil && len(attached) == 0 && closed:
		return silentNoSignUp, closed, nil
	case holder == nil:
		return "", closed, nil
	case user.IsNonHumanIdentity():
		return silentNonHuman, closed, nil
	case keptOut:
		return silentKeptOut, closed, nil
	default:
		return "", closed, nil
	}
}

// expected says whether a company waits for the holder of a name: by an open invitation, or by a joiner of its directory.
// brought says whether one brings them into a project that makes accounts only for whoever was asked for, which an
// invitation does only where the project's owner lets it. All of it is read for every name, so the time it takes says
// nothing.
func (s *Service) expected(ctx context.Context, n identity.Name) (waits, brought bool, err error) {
	invited, err := s.Invitations.Waits(ctx, n)
	if err != nil {
		return false, false, fmt.Errorf("reading whether an invitation waits: %w", err)
	}
	joins, err := s.Waiting.Waits(ctx, n)
	if err != nil {
		return false, false, fmt.Errorf("reading whether a joiner waits: %w", err)
	}
	brings, err := s.Invitations.Brings(ctx, n)
	if err != nil {
		return false, false, fmt.Errorf("reading whether a company brings somebody: %w", err)
	}
	return invited || joins, brings || joins, nil
}

// keeps tells a project's word that it does not take somebody from a fault while asking for it.
func keeps(err error) (bool, error) {
	var no *identity.Refusal
	if errors.As(err, &no) {
		return true, nil
	}
	return false, err
}

// ask lets the way's prover send its code or make its challenge, and keeps what the answer must match. The prover picks
// the message from the use, the invitation and the step before, so the text says what the code is for.
//
// A relay that is down is told to whoever asks, unless the name gets a code only because the project knows it. Anybody
// else is told there that a code went, so the fault would say that the name is known. The log has it.
func (s *Service) ask(ctx context.Context, a identity.ProofAttempt, st identity.Start, ab about, limits Limits) (identity.Asked, error) {
	asked, err := s.provers[a.Way].Ask(ctx, a, st)
	if asked.Sent != nil || sendsCode(a.Way) && isDown(err) {
		s.pace.saw(a.ProjectID, a.Way, s.now()-a.CreatedAtMs)
	}
	if ab.closed && isDown(err) {
		return s.unsent(ctx, a, st, ab, limits)
	}
	if err != nil {
		s.forget(ctx, a)
		return identity.Asked{}, err
	}
	if asked.Attempt, err = s.keepAsked(ctx, asked.Attempt, ab); err != nil {
		return identity.Asked{}, err
	}
	if asked.Sent != nil {
		asked.Sent.SendAgainAtMs = nextCodeAt(a, limits)
	}
	return asked, nil
}

// sendsCode says whether a way sends a code to somebody.
func sendsCode(way string) bool {
	return way == identity.WayEmailCode || way == identity.WayPhoneCode
}

// isDown says whether an error is that of a relay or a provider that does not answer just now.
func isDown(err error) bool {
	var no *identity.Refusal
	return errors.As(err, &no) && no.Code == connect.CodeUnavailable
}

// sayShared answers for an address that a company keeps for nobody as ask does for any other, and what is sent there is
// the word that the address is shared, with no code. Where the relay is down, it says so where ask would.
func (s *Service) sayShared(ctx context.Context, a identity.ProofAttempt, st identity.Start, ab about, limits Limits) (identity.Asked, error) {
	_, err := s.Teller.Now(ctx, "address_kept",
		identity.Told{ProjectID: a.ProjectID, TenantID: ab.keeper, Typed: ab.name.Address, Language: st.Language}, nil)
	if err != nil && (!ab.closed || !isDown(err)) {
		s.forget(ctx, a)
		return identity.Asked{}, err
	}
	return s.unsent(ctx, a, st, ab, limits)
}

// decoy answers like ask and sends nothing, and takes as long as a send of this project by this way.
func (s *Service) decoy(ctx context.Context, a identity.ProofAttempt, st identity.Start, ab about, limits Limits) (identity.Asked, error) {
	asked, err := s.unsent(ctx, a, st, ab, limits)
	if err != nil {
		return identity.Asked{}, err
	}
	if err := s.pace.wait(ctx, a.ProjectID, a.Way, a.CreatedAtMs, s.now()); err != nil {
		return identity.Asked{}, err
	}
	return asked, nil
}

// unsent answers like ask where no code went out. The secret it keeps is of random bytes nobody has seen, so no answer
// can be right, and wrong ones are counted as for any other. What it answers comes from the function a real send answers
// from. It does not wait: whoever asked the relay before took a send's time with that.
func (s *Service) unsent(ctx context.Context, a identity.ProofAttempt, st identity.Start, ab about, limits Limits) (identity.Asked, error) {
	sent, err := s.Codes.Would(ctx, st, ab.name)
	if err != nil {
		s.forget(ctx, a)
		return identity.Asked{}, err
	}
	var secret [sha256.Size]byte
	_, _ = rand.Read(secret[:]) // It never fails: it ends the process when the system has no randomness.
	digest := sha256.Sum256(secret[:])
	a.SecretSHA256 = digest[:]
	if a, err = s.keepAsked(ctx, a, ab); err != nil {
		return identity.Asked{}, err
	}
	sent.SendAgainAtMs = nextCodeAt(a, limits)
	return identity.Asked{Attempt: a, Sent: &sent}, nil
}

// keepAsked writes what the answer must match, with the invitation the proof is for and what it was begun by. The proof
// is refused where its name was taken from it while the code was on its way.
func (s *Service) keepAsked(ctx context.Context, a identity.ProofAttempt, ab about) (identity.ProofAttempt, error) {
	k := kept{Asked: a.Challenge, ReturnTo: ab.returnTo}
	if kindOf(a.Way) != "" {
		k.Domain = ab.domain
	}
	if ab.invitation != nil {
		k.InvitationID = ab.invitation.ID
	}
	challenge, err := json.Marshal(k)
	if err != nil {
		return a, fmt.Errorf("writing what an answer must match: %w", err)
	}
	a.Challenge = challenge
	open, err := s.Attempts.Asked(ctx, a, s.now())
	if err != nil {
		return a, fmt.Errorf("keeping what an answer must match: %w", err)
	}
	if !open {
		return a, refused(refusal.ProofNotFound)
	}
	return a, nil
}

// forget deletes a proof whose code never went, so nobody waits for one, nor for the next. It is done although the
// caller has left. What went wrong before is what the caller is told, so a failure here is only logged.
func (s *Service) forget(ctx context.Context, a identity.ProofAttempt) {
	if err := s.Attempts.Delete(context.WithoutCancel(ctx), a.ProjectID, a.ID); err != nil {
		observability.LoggerFor(ctx, s.Log).Error("proof_not_forgotten", zap.String("attempt_id", a.ID), zap.Error(err))
	}
}

// nextCodeAt is when the next code may go to the name of a proof that was just begun, which is when the next start is
// let through.
func nextCodeAt(a identity.ProofAttempt, limits Limits) int64 {
	return againAt(store.RecentProofs{LastAskedAtMs: a.CreatedAtMs}, kindOf(a.Way), limits, a.CreatedAtMs)
}
