package proof

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// freedForJoiner is why an address leaves an account that held it before its company came.
const freedForJoiner = "holder_from_before"

// errHeldNow says that a name was taken, or an account came into this, after both were looked up.
var errHeldNow = errors.New("who holds the name changed since it was looked up")

// signIn opens an account with what was proved, or says what is asked before it can. It runs in the transaction that
// holds the attempt, for a first answer and for every choice after it. Where somebody takes the name on the way,
// everything it wrote is undone and it looks once more, and so opens the account that holds the name now.
//
// Where the project makes no account for what was proved, the proof ends with the refusal: it opens nothing later either,
// should sign-up be open again a moment from now.
func (s *Service) signIn(ctx context.Context, chain []step, f Finish) (Result, error) {
	var r Result
	once := func(ctx context.Context) error {
		now, err := s.asNow(ctx, chain)
		if err != nil {
			return err
		}
		r, err = s.signInOnce(ctx, now, f)
		return err
	}
	err := s.DB.InTx(ctx, once)
	if errors.Is(err, errHeldNow) {
		err = s.DB.InTx(ctx, once)
	}
	if errors.Is(err, errHeldNow) {
		return Result{}, identity.Refuse(connect.CodeAborted, refusal.ProofNameHeld,
			"Somebody else changed this at the same moment. Try again.")
	}
	var closed *offError
	if errors.As(err, &closed) {
		if err := s.end(ctx, chain); err != nil {
			return Result{}, err
		}
		return Result{refused: closed.refusal}, nil
	}
	if err != nil {
		return Result{}, err
	}
	return r, nil
}

// signInOnce is signIn for the accounts as they are now.
func (s *Service) signInOnce(ctx context.Context, chain []step, f Finish) (Result, error) {
	last := chain[len(chain)-1]
	fd, err := s.lookUp(ctx, chain, f)
	if err != nil {
		return Result{}, err
	}
	v, err := whose(fd)
	if err != nil {
		return Result{}, err
	}
	switch v.ask {
	case outcomeUnheld:
		return s.unheld(ctx, last, fd, v)
	case outcomePick:
		return s.askWhich(ctx, last, v, fd.attached)
	}
	if err := s.passwordRight(ctx, last); err != nil {
		return Result{}, err
	}

	userID, made := v.userID, false
	switch {
	case v.takeBack:
		userID, err = s.joiner(ctx, last, *fd.controller)
		if err != nil {
			return Result{}, err
		}
	case len(v.create) > 0:
		u, err := s.newAccount(ctx, last, fd, v, last.attempt.Language)
		if err != nil {
			return Result{}, err
		}
		userID, made = u.ID, true
	}
	if !made {
		opened, asked, err := s.beforeOpening(ctx, chain, userID, v)
		if err != nil {
			return Result{}, err
		}
		if asked != nil {
			return *asked, nil
		}
		// An account that waited is new to whoever it was made for.
		made = opened
	}

	held, recovers, err := s.bindAll(ctx, userID, chain, v)
	if err != nil {
		return Result{}, err
	}
	v.recovers = recovers
	return s.openSession(ctx, chain, held, v, identity.NewSession{UserID: userID, NewAccount: made})
}

// beforeOpening refuses an account that may not be opened, and asks for the step a sign-in to it still needs. It is
// asked before anything is linked, and asked is nil when the account can be opened. One that waited for its holder is set
// up first, which opened says.
func (s *Service) beforeOpening(ctx context.Context, chain []step, userID string, v verdict) (opened bool, asked *Result, err error) {
	last := chain[len(chain)-1]
	// The invitation counts from any step: it is accepted at the end whoever the step that names it speaks for.
	invitationID, _, err := invitedAs(chain)
	if err != nil {
		return false, nil, err
	}
	if chain, err = s.withoutNewcomer(ctx, chain, userID); err != nil {
		return false, nil, err
	}
	if len(chain) == 0 || chain[len(chain)-1].attempt.ID != last.attempt.ID {
		return false, nil, refused(refusal.ProofOpensNothing)
	}
	u, err := s.Names.User(ctx, userID)
	if err != nil {
		return false, nil, fmt.Errorf("reading the account to open: %w", err)
	}
	if u, opened, err = s.setUp(ctx, chain, u); err != nil {
		return false, nil, err
	}
	if err := s.maySignIn(ctx, u, last); err != nil {
		return false, nil, err
	}
	missing, held, err := s.stillOwed(ctx, chain, userID, v)
	if err != nil {
		return false, nil, err
	}
	if len(missing) == 0 && invitationID != "" {
		// An invitation gives the account a place, so whoever takes it for an account that has ways of its own shows
		// one of them. The mailbox alone would let whoever runs it in.
		own, _, heldBy, err := s.Reach.Would(ctx, userID, proofsOf(chain, held, nil), "")
		if err != nil {
			return false, nil, fmt.Errorf("reading what an account asks: %w", err)
		}
		if heldBy == "" {
			missing = own
		}
	}
	if len(missing) == 0 {
		return opened, nil, nil
	}
	r, err := s.askNext(ctx, last, userID, missing)
	if err != nil {
		return false, nil, err
	}
	return opened, &r, nil
}

// setUp opens an account that was made for somebody and waits for them, where they have just proved a name it was made
// with. It returns the account as it is then, and whether it opened it. Any other account comes back as it was.
func (s *Service) setUp(ctx context.Context, chain []step, u *identity.User) (*identity.User, bool, error) {
	if u == nil || u.Status != identity.StatusInvited {
		return u, false, nil
	}
	held, err := s.Names.Of(ctx, u.ID)
	if err != nil {
		return nil, false, fmt.Errorf("reading the names of an account: %w", err)
	}
	for _, n := range firstNames(chain, held) {
		opened, err := s.SetUp.SetUpByProof(ctx, u.ID, n)
		if err != nil {
			return nil, false, fmt.Errorf("setting up an account that waits: %w", err)
		}
		if !opened {
			continue
		}
		if u, err = s.Names.User(ctx, u.ID); err != nil {
			return nil, false, fmt.Errorf("reading an account that was just set up: %w", err)
		}
		return u, true, nil
	}
	return u, false, nil
}

// firstNames returns the names of an account that a chain proved by a way which opens an account that waits: a code, the
// company's own sign-in, or a provider that runs the address. An address comes before any other name, as a company
// speaks for its people by the domain. A typed password proves no name.
func firstNames(chain []step, held []identity.Identifier) []identity.Name {
	var addresses, others []identity.Name
	for _, st := range chain {
		runs := st.attempt.Way == identity.WayCompany || st.attempt.Way == identity.WayProvider && st.proven.ProviderRunsAccount
		if !sendsCode(st.attempt.Way) && !runs {
			continue
		}
		for _, n := range st.proven.Names {
			switch {
			case rowOf(held, n) == nil:
			case n.Kind == identity.KindEmail:
				addresses = append(addresses, n)
			default:
				others = append(others, n)
			}
		}
	}
	return append(addresses, others...)
}

// stillOwed returns the second step a sign-in to an account needs yet, and the names the account holds.
func (s *Service) stillOwed(ctx context.Context, chain []step, userID string, v verdict) (identity.Missing, []identity.Identifier, error) {
	limits, err := s.Limits(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the limits on proofs: %w", err)
	}
	ways, err := s.Names.Answers(ctx, userID)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the ways of an account: %w", err)
	}
	held, err := s.Names.Of(ctx, userID)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the names of an account: %w", err)
	}
	controls, err := s.controlsOf(ctx, held)
	if err != nil {
		return nil, nil, err
	}
	return owes(owed{
		project:  identity.ProjectOf(ctx).Ways,
		limits:   limits,
		proven:   chain[len(chain)-1].proven,
		first:    firstOf(chain),
		recovers: v.recovers,
		attached: v.attachedTo != "",
		answers:  ways,
		names:    held,
		controls: controls,
		nowMs:    s.now(),
	}), held, nil
}

// controlsOf returns which company has the domain of an address now, by the address's id, for the addresses that a
// company gave an account and nobody proved.
func (s *Service) controlsOf(ctx context.Context, held []identity.Identifier) (map[string]string, error) {
	controls := map[string]string{}
	for _, row := range held {
		if row.ProvedAtMs != 0 || row.OfferedByTenantID == "" || row.Domain == "" {
			continue
		}
		controller, err := s.Rules.Controller(ctx, row.Domain)
		if err != nil {
			return nil, fmt.Errorf("reading whose a domain is: %w", err)
		}
		if controller != nil {
			controls[row.ID] = controller.TenantID
		}
	}
	return controls, nil
}

// lookUp reads what whose decides by, all in the transaction and with every account it finds locked.
func (s *Service) lookUp(ctx context.Context, chain []step, f Finish) (found, error) {
	last := chain[len(chain)-1]
	limits, err := s.Limits(ctx)
	if err != nil {
		return found{}, fmt.Errorf("reading the limits on proofs: %w", err)
	}
	locked, err := s.hold(ctx, chain)
	if err != nil {
		return found{}, err
	}
	fd := found{
		project:  identity.ProjectOf(ctx).Ways,
		proven:   last.proven,
		first:    firstOf(chain),
		wantsNew: f.MakeAccount,
		pick:     f.PickUserID,
		recovery: limits.RecoveryAddresses,
	}

	// Both are read again under the locks. An account that was not there the first time is not locked, and taking it
	// now would lock accounts out of order.
	if fd.holders, err = s.holdersOf(ctx, last.proven.Names); err != nil {
		return found{}, err
	}
	for _, h := range fd.holders {
		if h == nil {
			continue
		}
		if _, ok := locked[h.UserID]; !ok {
			return found{}, errHeldNow
		}
	}
	if owner := claimsOf(fd).owner; owner != nil {
		fd.managedBy = locked[owner.UserID].ManagedByTenantID
		if fd.newcomer, err = s.isNewcomer(ctx, chain, len(chain)-1, owner.UserID); err != nil {
			return found{}, err
		}
		if _, _, fd.heldBy, err = s.Reach.Would(ctx, owner.UserID, nil, ""); err != nil {
			return found{}, fmt.Errorf("reading what an account asks: %w", err)
		}
	}
	logins, err := s.loginsFor(ctx, last)
	if err != nil {
		return found{}, err
	}
	for _, login := range logins {
		u, ok := locked[login.UserID]
		if !ok {
			return found{}, errHeldNow
		}
		if identity.StatusCanSignIn(u.Status) {
			fd.attached = append(fd.attached, login)
		}
	}

	// The company and whoever waits are those of the address this answer proved, not of one a step before it did: they
	// say what becomes of the names of this answer.
	address := addressOf([]step{last})
	if address == nil {
		return fd, nil
	}
	fd.notPublic = !s.PublicMail.IsPublicEmailDomain(address.Domain)
	if address.Domain != "" {
		if fd.controller, err = s.Rules.Controller(ctx, address.Domain); err != nil {
			return found{}, fmt.Errorf("reading whose a domain is: %w", err)
		}
	}
	runs := last.attempt.Way == identity.WayCompany || last.proven.ProviderRunsAccount
	if fd.controller != nil && runs {
		if fd.elsewhere, err = s.Rules.PeopleElsewhere(ctx, fd.controller.TenantID); err != nil {
			return found{}, fmt.Errorf("reading whether a company has people elsewhere: %w", err)
		}
	}
	if fd.waiting, err = s.Waiting.Waits(ctx, *address); err != nil {
		return found{}, fmt.Errorf("reading whether a joiner waits: %w", err)
	}
	// The token of an invitation lets nobody into the project: it may be for another address than the one a provider
	// proved. That somebody came with one is reason enough to ask whether they have an account.
	if fd.invited, err = s.Invitations.Waits(ctx, *address); err != nil {
		return found{}, fmt.Errorf("reading whether an invitation waits: %w", err)
	}
	if fd.brought, err = s.Invitations.Brings(ctx, *address); err != nil {
		return found{}, fmt.Errorf("reading whether a company brings somebody: %w", err)
	}
	invitationID, _, err := invitedAs([]step{last})
	if err != nil {
		return found{}, err
	}
	fd.withInvitation = invitationID != ""
	fd.codeMakes = limits.codeMakes(fd.invited || fd.waiting)
	return fd, nil
}

// hold locks every account a chain of proofs may touch, and the ones given beside, all in one call: accounts are locked
// in the order of their ids, and nobody waits for one while holding a later one.
func (s *Service) hold(ctx context.Context, chain []step, beside ...string) (map[string]identity.User, error) {
	ids := slices.Clone(beside)
	for _, st := range chain {
		ids = append(ids, st.proven.UserID)
		holders, err := s.holdersOf(ctx, st.proven.Names)
		if err != nil {
			return nil, err
		}
		for _, h := range holders {
			if h != nil {
				ids = append(ids, h.UserID)
			}
		}
		logins, err := s.loginsFor(ctx, st)
		if err != nil {
			return nil, err
		}
		for _, login := range logins {
			ids = append(ids, login.UserID)
		}
	}
	slices.Sort(ids)
	ids = slices.DeleteFunc(slices.Compact(ids), func(id string) bool { return id == "" })
	if len(ids) == 0 {
		return map[string]identity.User{}, nil
	}
	users, err := s.Names.Lock(ctx, ids...)
	if err != nil {
		return nil, fmt.Errorf("locking the accounts of a proof: %w", err)
	}
	locked := make(map[string]identity.User, len(users))
	for _, u := range users {
		locked[u.ID] = u
	}
	return locked, nil
}

// holdersOf returns who holds each name, in the same order, and nil where nobody does.
func (s *Service) holdersOf(ctx context.Context, names []identity.Name) ([]*identity.Identifier, error) {
	holders := make([]*identity.Identifier, 0, len(names))
	for _, n := range names {
		h, err := s.Accounts.Holder(ctx, n)
		if err != nil {
			return nil, fmt.Errorf("looking up who holds a name: %w", err)
		}
		holders = append(holders, h)
	}
	return holders, nil
}

// loginsFor returns the accounts companies made that the phone or address of a step signs in to. Only a code proves
// one for that: what a provider says of an address opens nobody's work account.
func (s *Service) loginsFor(ctx context.Context, st step) ([]identity.AttachedLogin, error) {
	if st.attempt.Way != identity.WayEmailCode && st.attempt.Way != identity.WayPhoneCode {
		return nil, nil
	}
	var logins []identity.AttachedLogin
	for _, n := range st.proven.Names {
		of, err := s.attachedTo(ctx, n)
		if err != nil {
			return nil, err
		}
		logins = append(logins, of...)
	}
	return logins, nil
}

// attachedTo returns the logins a phone or an address stands for that companies let their people attach. The name is as
// the project keeps it, which is how they are kept. One that still stands under the digest key from before is found too.
func (s *Service) attachedTo(ctx context.Context, n identity.Name) ([]identity.AttachedLogin, error) {
	values := []string{n.Value}
	if n.Before != "" {
		values = append(values, n.Before)
	}
	var logins []identity.AttachedLogin
	for _, value := range values {
		of, err := s.Attached.Accounts(ctx, identity.ProjectOf(ctx).ID, n.Kind, value)
		if err != nil {
			return nil, fmt.Errorf("reading what a phone or address is attached to: %w", err)
		}
		logins = append(logins, of...)
	}
	return logins, nil
}

// loginOf returns the attached login a chain signs in to an account with, or nil where the account holds the names
// itself or was proved another way.
func (s *Service) loginOf(ctx context.Context, chain []step, held []identity.Identifier, userID string) (*identity.AttachedLogin, error) {
	for _, st := range chain {
		if slices.ContainsFunc(st.proven.Names, func(n identity.Name) bool { return rowOf(held, n) != nil }) {
			continue
		}
		logins, err := s.loginsFor(ctx, st)
		if err != nil {
			return nil, err
		}
		for _, login := range logins {
			if login.UserID == userID {
				return &login, nil
			}
		}
	}
	return nil, nil //nolint:nilnil // Nil is "by no attached login", which most sign-ins are.
}

// passwordRight clears the wrong passwords counted against an account once the right one was given. The account is
// locked by then.
func (s *Service) passwordRight(ctx context.Context, last step) error {
	if last.attempt.Way != identity.WayPassword {
		return nil
	}
	if err := s.Names.Right(ctx, last.proven.UserID); err != nil {
		return fmt.Errorf("clearing the wrong passwords of an account: %w", err)
	}
	return nil
}

// maySignIn refuses an account that may not be opened, whatever was proved. It is said plainly: whoever is told has
// proved that the account is theirs.
//
// A lock after wrong passwords is not asked here. The way of the password asks it, as nothing else can be guessed: whoever
// types wrong passwords must not keep somebody out who has a passkey or reads their mail.
func (s *Service) maySignIn(ctx context.Context, u *identity.User, last step) error {
	if u == nil {
		return refused(refusal.ProofOpensNothing)
	}
	if u.IsNonHumanIdentity() {
		return identity.Refuse(connect.CodePermissionDenied, refusal.NonHumanIdentitySignIn,
			"This identity is not a person's. It signs in with its key only.")
	}
	if u.MergedIntoUserID != "" || !identity.StatusCanSignIn(u.Status) {
		return notActive()
	}
	guarded, err := s.Guardians.HasGuardian(ctx, u.ID)
	if err != nil {
		return fmt.Errorf("reading whether an account has a guardian: %w", err)
	}
	if !guarded {
		n, err := s.nameUsed(ctx, u.ID, last)
		if err != nil {
			return err
		}
		if err := s.Access.SignIn(ctx, n); err != nil {
			return err
		}
	}
	if u.PasswordChangeRequired && last.attempt.Way == identity.WayPassword {
		return s.passwordToChange(ctx, u, last)
	}
	return nil
}

// notActive refuses an account that is closed, switched off or joined to another one.
func notActive() error {
	return identity.Refuse(connect.CodePermissionDenied, refusal.AccountNotActive, "This account is not active.")
}

// nameUsed returns the name a project's lists are asked about: the one that was proved or typed, and for a way that
// proves the account alone, the account's main address. It is empty for an account without any name.
func (s *Service) nameUsed(ctx context.Context, userID string, last step) (identity.Name, error) {
	if len(last.proven.Names) > 0 {
		if address := addressOf([]step{last}); address != nil {
			return *address, nil
		}
		return last.proven.Names[0], nil
	}
	held, err := s.Names.Of(ctx, userID)
	if err != nil {
		return identity.Name{}, fmt.Errorf("reading the names of an account: %w", err)
	}
	if len(held) == 0 {
		return identity.Name{}, nil
	}
	typed := identity.Name{Kind: last.attempt.Kind, Value: last.attempt.Value, Source: last.attempt.Source}
	row := rowOf(held, typed)
	if row == nil {
		main := slices.MinFunc(held, func(a, b identity.Identifier) int { return rankOf(a) - rankOf(b) })
		row = &main
	}
	return row.Name(), nil
}

// rankOf orders an account's names by how well each stands for the account: its main address, another, any name.
func rankOf(row identity.Identifier) int {
	switch {
	case row.Kind == identity.KindEmail && row.IsMain:
		return 0
	case row.Kind == identity.KindEmail:
		return 1
	default:
		return 2
	}
}

// passwordToChange refuses a password that was right and has to be changed first, with what the change is made with.
func (s *Service) passwordToChange(ctx context.Context, u *identity.User, last step) error {
	chain := []step{last}
	missing, held, err := s.stillOwed(ctx, chain, u.ID, verdict{userID: u.ID})
	if err != nil {
		return err
	}
	ticket, err := s.Names.ChangeTicket(ctx, u, proofsOf(chain, held, nil), len(missing) > 0)
	if err != nil {
		return fmt.Errorf("making a ticket to change a password: %w", err)
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofPasswordToChange,
		"Choose a new password before you go on.").With(&identitypb.PasswordChangeRequiredDetails{
		CompletionToken:      ticket,
		SecondFactorRequired: len(missing) > 0,
	})
}

// askNext asks for one more step.
func (s *Service) askNext(ctx context.Context, last step, userID string, missing identity.Missing) (Result, error) {
	steps, err := s.Offers.Steps(ctx, userID, missing[:1])
	if err != nil {
		return Result{}, fmt.Errorf("making the options of a step: %w", err)
	}
	if len(steps) == 0 || len(steps[0]) == 0 {
		return Result{}, errors.New("a step is needed that no way of the account takes")
	}
	return Result{Next: &Next{ProofID: last.attempt.ID, AnyOf: steps[0]}}, nil
}

// unheld says that the name is proved and asks what the person wants, before an account is made or taken. The proof
// may serve a call instead from here on: the person may have an account the name goes to.
func (s *Service) unheld(ctx context.Context, last step, fd found, v verdict) (Result, error) {
	if err := s.serveCall(ctx, last.attempt, true); err != nil {
		return Result{}, err
	}
	u := &Unheld{
		ProofID:        last.attempt.ID,
		UseBeforeMs:    last.attempt.ExpiresAtMs,
		HeldFromBefore: v.before,
		Invited:        fd.invited || fd.withInvitation,
		JoinerWaits:    fd.waiting,
	}
	if fd.newcomer {
		if err := s.noteNewcomer(ctx, last.attempt, fd.controller, claimsOf(fd).owner.UserID); err != nil {
			return Result{}, err
		}
	}
	if v.before {
		steps, err := s.waysOfHolder(ctx, fd)
		if err != nil {
			return Result{}, err
		}
		u.OwnSteps = steps
	}
	return Result{Unheld: u}, nil
}

// waysOfHolder returns the ways of the account that held an address before its company came, without the address: that
// one is proved, and does not say whose mailbox it is by now. A step that only the address would do becomes one that
// nothing does, so the page says that nothing else proves whose account it is.
func (s *Service) waysOfHolder(ctx context.Context, fd found) ([]identity.Step, error) {
	i := slices.IndexFunc(fd.proven.Names, func(n identity.Name) bool { return n.Kind == identity.KindEmail })
	if i < 0 || fd.holders[i] == nil {
		return nil, errors.New("an address is said to be held from before, and nobody holds it")
	}
	holder := fd.holders[i]
	own, _, _, err := s.Reach.Would(ctx, holder.UserID, nil, "")
	if err != nil {
		return nil, fmt.Errorf("reading what an account asks: %w", err)
	}
	missing := make(identity.Missing, 0, len(own))
	for _, needs := range own {
		others := slices.DeleteFunc(slices.Clone(needs), func(n identity.Need) bool { return n.IdentifierID == holder.ID })
		missing = append(missing, others)
	}
	if len(missing) == 0 || door.IsNever(missing) {
		// No steps at all would say that the account is open.
		missing = door.Never()
	}
	steps, err := s.Offers.Steps(ctx, holder.UserID, missing)
	if err != nil {
		return nil, fmt.Errorf("making the options of a step: %w", err)
	}
	return steps, nil
}

// serveCall keeps whether a proof made for a sign-in or a session may serve one call instead.
func (s *Service) serveCall(ctx context.Context, a identity.ProofAttempt, may bool) error {
	k, err := read(a)
	if err != nil {
		return err
	}
	if k.ServesCall == may {
		return nil
	}
	k.ServesCall = may
	challenge, err := json.Marshal(k)
	if err != nil {
		return fmt.Errorf("writing what is kept beside a proof: %w", err)
	}
	ok, err := s.Attempts.Keep(ctx, a.ProjectID, a.ID, challenge)
	if err != nil {
		return fmt.Errorf("keeping what a proof may serve: %w", err)
	}
	if !ok {
		return errors.New("a proof that is locked and waits was used")
	}
	return nil
}

// askWhich lists the accounts one proof can open, to whoever proved it: the person's own first, then the ones companies
// made, by the company's name.
func (s *Service) askWhich(ctx context.Context, last step, v verdict, attached []identity.AttachedLogin) (Result, error) {
	companyOf := make(map[string]string, len(attached))
	var tenantIDs []string
	for _, login := range attached {
		companyOf[login.UserID] = login.TenantID
		tenantIDs = append(tenantIDs, login.TenantID)
	}
	slices.Sort(tenantIDs)
	shown, err := s.Looks.Shown(ctx, slices.Compact(tenantIDs)...)
	if err != nil {
		return Result{}, fmt.Errorf("reading how companies are shown: %w", err)
	}

	list := make([]Choice, 0, len(v.accounts))
	for _, id := range v.accounts {
		u, err := s.Names.User(ctx, id)
		if err != nil {
			return Result{}, fmt.Errorf("reading an account to pick: %w", err)
		}
		if u == nil {
			return Result{}, errors.New("an account to pick is not there, though it is locked")
		}
		company := shown[companyOf[id]]
		list = append(list, Choice{
			UserID: id, Name: u.Name, PictureURL: u.AvatarURL,
			TenantID: companyOf[id], TenantName: company.Name, LogoURL: company.LogoURL,
		})
	}
	slices.SortFunc(list, func(a, b Choice) int {
		if (a.TenantID == "") != (b.TenantID == "") {
			return strings.Compare(a.TenantID, b.TenantID)
		}
		return cmp.Or(strings.Compare(a.TenantName, b.TenantName), strings.Compare(a.UserID, b.UserID))
	})
	return Result{Pick: &Pick{ProofID: last.attempt.ID, UseBeforeMs: last.attempt.ExpiresAtMs, Accounts: list}}, nil
}

// newAccount makes an account for names nobody holds. One that a company's own sign-in makes gets its place there too.
func (s *Service) newAccount(ctx context.Context, last step, fd found, v verdict, language string) (*identity.User, error) {
	address := addressOf([]step{last})
	listed := v.create[0]
	if address != nil {
		listed = *address
	}
	if last.attempt.Way == identity.WayEmailCode && !fd.codeMakes {
		return nil, off(identity.Refuse(connect.CodePermissionDenied, refusal.SignUpByCodeOff,
			"This project makes no accounts with a code sent by mail. Sign up another way."))
	}
	if err := s.Access.SignUp(ctx, listed, fd.brought || fd.waiting); err != nil {
		return nil, off(err)
	}
	invitationID, _, err := invitedAs([]step{last})
	if err != nil {
		return nil, err
	}
	na := identity.NewAccount{
		Names:        v.create,
		Profile:      last.proven.Profile,
		Language:     language,
		InvitationID: invitationID,
	}
	byCompany := last.attempt.Way == identity.WayCompany
	if byCompany {
		if na.TenantID, err = s.companyThatMakes(ctx, last, fd.controller); err != nil {
			return nil, err
		}
	}
	u, err := s.Accounts.Make(ctx, na)
	if err != nil {
		return nil, takenMeanwhile(err)
	}
	if !byCompany {
		return u, nil
	}
	held, err := s.Names.Of(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("reading the names of an account: %w", err)
	}
	place := identity.NewPlace{
		TenantID: na.TenantID, UserID: u.ID, Source: identity.BySignIn, Role: identity.RoleMember,
	}
	for _, n := range []identity.Name{listed, v.create[0]} {
		if row := rowOf(held, n); row != nil {
			place.IdentifierID = row.ID
			break
		}
	}
	if _, err := s.Members.Join(ctx, place); err != nil {
		return nil, err
	}
	return u, nil
}

// companyThatMakes returns the company whose own sign-in proved an address on its domain, where that sign-in makes
// accounts.
func (s *Service) companyThatMakes(ctx context.Context, last step, controller *identity.Controller) (string, error) {
	if controller != nil {
		connections, err := s.Connections.Of(ctx, controller.TenantID)
		if err != nil {
			return "", fmt.Errorf("reading a company's sign-in: %w", err)
		}
		if slices.ContainsFunc(connections, func(c identity.SignInConnection) bool {
			return c.ID == last.proven.Source && c.MakesAccounts
		}) {
			return controller.TenantID, nil
		}
	}
	return "", off(identity.Refuse(connect.CodePermissionDenied, refusal.ProofNoAccountsMade,
		"This company's sign-in is for people who have an account already. Ask an admin of the company for one."))
}

// takenMeanwhile tells a name that somebody took since it was looked up from any other reason an account did not get it.
func takenMeanwhile(err error) error {
	var r *identity.Refusal
	if errors.As(err, &r) && r.Reason == refusal.IdentifierHeld {
		return errHeldNow
	}
	return err
}

// joiner takes an address from whoever held it since before its company came, and returns the account the company's
// directory had waiting for it.
func (s *Service) joiner(ctx context.Context, last step, controller identity.Controller) (string, error) {
	address := addressOf([]step{last})
	if address == nil {
		return "", errors.New("an address is to go to a joiner, and none was proved")
	}
	// This ends the unused proofs of the address, and so this one. It is locked and proved already, and using it up
	// does not ask whether it ran out.
	if _, err := s.Leaving.Names(ctx, controller.TenantID, freedForJoiner, identity.CallerOf(ctx).By(), *address); err != nil {
		return "", err
	}
	holder, err := s.Accounts.Holder(ctx, *address)
	if err != nil {
		return "", fmt.Errorf("looking up who holds a name: %w", err)
	}
	if holder == nil {
		return "", identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofNoJoiner,
			"The company has no account waiting for this address any more. Ask an admin of the company.")
	}
	return holder.UserID, nil
}

// bindAll makes the account hold what every step proved that opens it, and says whether it was only got back: by a name
// that is for that alone, with no way beside it that signs in to the account.
func (s *Service) bindAll(ctx context.Context, userID string, chain []step, v verdict) (held []identity.Identifier, recovers bool, err error) {
	opened := false
	for i, st := range chain {
		of := v
		if i < len(chain)-1 {
			if of, err = s.linkedBy(ctx, chain[:i+1], userID); err != nil {
				return nil, false, err
			}
		}
		if held, err = s.bind(ctx, userID, st, of); err != nil {
			return nil, false, err
		}
		second := st.attempt.Way == identity.WayAuthenticator || st.attempt.Way == identity.WayRecoveryCode
		switch {
		case of.recovers:
			recovers = true
		case of.userID == userID && !second:
			opened = true
		}
	}
	if len(chain) == 1 {
		return held, recovers && !opened, nil
	}
	for i := range chain[:len(chain)-1] {
		if err := s.nowKnown(ctx, userID, chain, i); err != nil {
			return nil, false, err
		}
	}
	if held, err = s.Names.Of(ctx, userID); err != nil {
		return nil, false, fmt.Errorf("reading the names of an account: %w", err)
	}
	return held, recovers && !opened, nil
}

// linkedBy returns what an earlier step gives an account, now that the step asked after it is there. It is empty for a
// step that does not open this account by itself.
func (s *Service) linkedBy(ctx context.Context, chain []step, userID string) (verdict, error) {
	fd, err := s.lookUp(ctx, chain, Finish{})
	if err != nil {
		return verdict{}, err
	}
	v, err := whose(fd)
	if err != nil {
		return verdict{}, err
	}
	if v.ask != "" || v.userID != userID {
		return verdict{}, nil
	}
	return v, nil
}

// bind makes the account hold what was proved: the names it gains, and as proved now the ones it had. A name that
// somebody else typed once and never proved leaves them as it is added. One that is only attached to the account is not
// touched: the session notes that it was used.
func (s *Service) bind(ctx context.Context, userID string, last step, v verdict) ([]identity.Identifier, error) {
	for _, n := range v.link {
		if _, err := s.Accounts.Add(ctx, userID, n, identity.ForSignIn); err != nil {
			return nil, takenMeanwhile(err)
		}
	}
	held, err := s.Names.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the names of an account: %w", err)
	}
	for _, n := range last.proven.Names {
		row := rowOf(held, n)
		if row == nil || slices.Contains(v.link, n) {
			continue
		}
		if err := s.confirm(ctx, *row, n, last.attempt.ProvedAtMs); err != nil {
			return nil, err
		}
	}
	held, err = s.Names.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the names of an account: %w", err)
	}
	return held, nil
}

// confirm says that a name of an account was proved at a time. An address that was held since before its company came
// is settled by that, so a joiner who waited for it is told.
func (s *Service) confirm(ctx context.Context, row identity.Identifier, n identity.Name, atMs int64) error {
	controller, err := s.beforeCompany(ctx, row)
	if err != nil {
		return err
	}
	if row.Value == n.Value {
		err = s.Names.Proved(ctx, row.ID, atMs)
	} else {
		// It stands under the digest key from before. This marks it proved too, and moves it to the newest.
		_, err = s.Accounts.Add(ctx, row.UserID, n, row.Use)
	}
	if err != nil {
		return err
	}
	if controller == nil {
		return nil
	}
	return s.Waiting.Arrived(ctx, controller.TenantID, n)
}

// beforeCompany returns the company that has the domain of an address, where the account has the address since before
// that company came: nobody proved it since, and the company did not give it. It is nil otherwise.
func (s *Service) beforeCompany(ctx context.Context, row identity.Identifier) (*identity.Controller, error) {
	if row.Kind != identity.KindEmail || row.Domain == "" || row.State == identity.IdentifierUnproved {
		return nil, nil //nolint:nilnil // Nil is "no company came after it".
	}
	controller, err := s.Rules.Controller(ctx, row.Domain)
	if err != nil {
		return nil, fmt.Errorf("reading whose a domain is: %w", err)
	}
	if controller == nil || row.GivenBy(controller.TenantID) || controller.VerifiedAtMs <= row.ProvedAtMs {
		return nil, nil //nolint:nilnil // Nil is "no company came after it".
	}
	return controller, nil
}

// openSession opens the session and uses the proofs up.
func (s *Service) openSession(ctx context.Context, chain []step, held []identity.Identifier, v verdict, n identity.NewSession) (Result, error) {
	login, err := s.loginOf(ctx, chain, held, n.UserID)
	if err != nil {
		return Result{}, err
	}
	known, err := s.withoutNewcomer(ctx, chain, n.UserID)
	if err != nil {
		return Result{}, err
	}
	n.Proved = proofsOf(known, held, login)
	n.Recovers = v.recovers
	if n.TenantID, err = s.enters(ctx, chain, held, n.UserID); err != nil {
		return Result{}, err
	}
	if n.TenantID == "" && login != nil {
		n.TenantID = login.TenantID
	}
	for _, st := range chain {
		// It opens a session now, and so serves no call beside that.
		if err := s.serveCall(ctx, st.attempt, false); err != nil {
			return Result{}, err
		}
	}
	if language := chain[len(chain)-1].attempt.Language; language != "" {
		if err := s.Languages.Heard(ctx, n.UserID, language); err != nil {
			return Result{}, fmt.Errorf("noting the language of an account: %w", err)
		}
	}
	var in identity.SignedIn
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		var err error
		in, err = s.Sessions.Open(ctx, n)
		return err
	})
	var waits *identity.Refusal
	if owesFirst(err) && errors.As(err, &waits) {
		// The account waits for a date of birth, a parent or a check of who it is, and what was proved is its own
		// already. Undoing that would ask for it all again once they are there. What the session wrote is undone, so
		// nothing changed the account after the ticket in the refusal was made.
		if err := s.use(ctx, chain, n.UserID, ""); err != nil {
			return Result{}, err
		}
		return Result{refused: waits}, nil
	}
	if err != nil {
		return Result{}, err
	}
	if err := s.use(ctx, chain, n.UserID, in.SID); err != nil {
		return Result{}, err
	}
	u, err := s.Reach.User(ctx, in.SID)
	if err != nil {
		return Result{}, fmt.Errorf("reading the account of a session: %w", err)
	}
	return Result{SignedIn: &in, User: u}, nil
}

// enters takes the invitation a chain carries, once its address is the account's, and returns the company to enter: the
// one that invited, or the one asked for. Taking an invitation a second time changes nothing.
func (s *Service) enters(ctx context.Context, chain []step, held []identity.Identifier, userID string) (string, error) {
	id, address, err := invitedAs(chain)
	if err != nil {
		return "", err
	}
	if id == "" {
		return askedTenant(chain), nil
	}
	row := rowOf(held, *address)
	if row == nil {
		return askedTenant(chain), nil
	}
	place, err := s.Invitations.Accept(ctx, id, userID, row.ID)
	if err != nil {
		return "", err
	}
	return place.TenantID, nil
}

// firstOf returns what the step before the last one proved, or nil for a chain of one.
func firstOf(chain []step) *identity.Proven {
	if len(chain) < 2 {
		return nil
	}
	return &chain[len(chain)-2].proven
}

// addressOf returns the address a chain proved, the latest first, or nil.
func addressOf(chain []step) *identity.Name {
	for _, st := range slices.Backward(chain) {
		for _, n := range st.proven.Names {
			if n.Kind == identity.KindEmail {
				return &n
			}
		}
	}
	return nil
}

// rowOf returns the identifier among an account's that is a name, or nil. One that still stands under the digest key from
// before is found too, where none stands under the newest.
func rowOf(held []identity.Identifier, n identity.Name) *identity.Identifier {
	var before *identity.Identifier
	for i := range held {
		row := &held[i]
		if row.Kind != n.Kind || row.Source != n.Source || !n.Names(row.Value) {
			continue
		}
		if row.Value == n.Value {
			return row
		}
		before = row
	}
	return before
}

// askedTenant returns the company a chain was begun to enter, or an empty id.
func askedTenant(chain []step) string {
	for _, st := range slices.Backward(chain) {
		if st.attempt.TenantID != "" {
			return st.attempt.TenantID
		}
	}
	return ""
}

// invitedAs returns the invitation a chain carries, with the address that the step naming it proved: the other steps
// may prove another address, which nobody invited. The id is empty where no step that names one proved an address.
//
// Where more than one names one, a code by mail counts before what a provider said, as it went to no address but the
// invited one.
func invitedAs(chain []step) (id string, address *identity.Name, err error) {
	for _, st := range chain {
		k, err := read(st.attempt)
		if err != nil {
			return "", nil, err
		}
		proved := addressOf([]step{st})
		if k.InvitationID == "" || proved == nil {
			continue
		}
		if st.attempt.Way == identity.WayEmailCode {
			return k.InvitationID, proved, nil
		}
		if id == "" {
			id, address = k.InvitationID, proved
		}
	}
	return id, address, nil
}
