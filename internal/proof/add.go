package proof

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// addTo gives the caller's session what was just proved, in the transaction that holds the attempt. A session never
// gets a name that is not its account's, except through an invitation, which adds it.
func (s *Service) addTo(ctx context.Context, chain []step, _ Finish) (Result, error) {
	chain, err := s.asNow(ctx, chain)
	if err != nil {
		return Result{}, err
	}
	caller, last := identity.CallerOf(ctx), chain[len(chain)-1]
	for _, st := range chain {
		if st.proven.UserID != "" && st.proven.UserID != caller.UserID {
			return Result{}, refused(refusal.ProofOfAnotherAccount)
		}
	}
	if err := s.holdCaller(ctx, chain); err != nil {
		return Result{}, err
	}
	if err := s.passwordRight(ctx, last); err != nil {
		return Result{}, err
	}
	for i := range chain {
		isNew, err := s.isNewcomer(ctx, chain, i, caller.UserID)
		if err != nil {
			return Result{}, err
		}
		if isNew {
			return Result{}, notYours()
		}
	}

	tenantID := askedTenant(chain)
	invitationID, invited, err := invitedAs(chain)
	if err != nil {
		return Result{}, err
	}
	if invitationID != "" {
		place, instead, err := s.accept(ctx, chain, invitationID, *invited)
		if err != nil {
			return Result{}, err
		}
		if place == nil {
			return instead, nil
		}
		tenantID = place.TenantID
	}
	login, err := s.confirmOwn(ctx, chain, caller)
	if err != nil {
		return Result{}, err
	}

	if last.attempt.Language != "" {
		if err := s.Languages.Heard(ctx, caller.UserID, last.attempt.Language); err != nil {
			return Result{}, fmt.Errorf("noting the language of an account: %w", err)
		}
	}
	for _, st := range chain {
		// What a session has serves no call by itself.
		if err := s.serveCall(ctx, st.attempt, false); err != nil {
			return Result{}, err
		}
	}
	held, err := s.Names.Of(ctx, caller.UserID)
	if err != nil {
		return Result{}, fmt.Errorf("reading the names of an account: %w", err)
	}
	token, err := s.Sessions.Add(ctx, caller.SID, proofsOf(chain, held, login), tenantID)
	if err != nil {
		return Result{}, err
	}
	if err := s.use(ctx, chain, caller.UserID, caller.SID); err != nil {
		return Result{}, err
	}
	return Result{Proved: &Proved{Token: token}}, nil
}

// holdCaller locks the accounts a chain may touch and the caller's own, and refuses where that one was closed, joined to
// another or switched off since the call came in.
func (s *Service) holdCaller(ctx context.Context, chain []step) error {
	callerID := identity.CallerOf(ctx).UserID
	locked, err := s.hold(ctx, chain, callerID)
	if err != nil {
		return err
	}
	u, ok := locked[callerID]
	if !ok || u.MergedIntoUserID != "" || !identity.StatusCanSignIn(u.Status) {
		return notActive()
	}
	return nil
}

// confirmOwn says of every name a chain proved that the caller's account has it, as proved now, and refuses one that
// is not the caller's. It returns the attached login a phone or an address signs in with, where it is only that.
func (s *Service) confirmOwn(ctx context.Context, chain []step, caller identity.Caller) (*identity.AttachedLogin, error) {
	held, err := s.Names.Of(ctx, caller.UserID)
	if err != nil {
		return nil, fmt.Errorf("reading the names of an account: %w", err)
	}
	login, err := s.loginOf(ctx, chain, held, caller.UserID)
	if err != nil {
		return nil, err
	}
	for _, st := range chain {
		theirs := false
		for _, n := range st.proven.Names {
			row := rowOf(held, n)
			if row == nil {
				continue
			}
			theirs = true
			if err := s.confirmFor(ctx, caller, *row, n, st.attempt.ProvedAtMs); err != nil {
				return nil, err
			}
		}
		if len(st.proven.Names) > 0 && !theirs && !opensBy(login, st) {
			return nil, notYours()
		}
	}
	return login, nil
}

// confirmFor says that one of the caller's names was proved, where it may be used.
func (s *Service) confirmFor(ctx context.Context, caller identity.Caller, row identity.Identifier, n identity.Name, atMs int64) error {
	switch row.State {
	case identity.IdentifierOffered:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofAddressOffered,
			"This address was offered to you. Take it before you use it.")
	case identity.IdentifierSuspended:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountNotActive,
			"The company this address belongs to has paused it.")
	}
	controller, err := s.beforeCompany(ctx, row)
	if err != nil {
		return err
	}
	if controller != nil {
		own, err := s.Sessions.Own(ctx, caller.SID, false)
		if err != nil {
			return fmt.Errorf("reading what a session asks: %w", err)
		}
		if len(own) > 0 {
			// Whoever runs the mailbox by now can prove the address. Only with a way of the account's own beside it is
			// the address settled as the account's.
			return nil
		}
	}
	err = s.confirm(ctx, row, n, atMs)
	var r *identity.Refusal
	if errors.As(err, &r) && (r.Reason == refusal.IdentifierHeld || r.Reason == refusal.IdentifierUnknown) {
		return notYours()
	}
	return err
}

// opensBy says whether an attached login is one of the names a step proved.
func opensBy(login *identity.AttachedLogin, st step) bool {
	if login == nil {
		return false
	}
	for _, n := range st.proven.Names {
		if n.Kind == login.Kind && n.Names(login.Value) {
			return true
		}
	}
	return false
}

// notYours refuses a name that is not one of the caller's. It does not say whether somebody else holds it.
func notYours() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofNotYours,
		"This is not one of your addresses, numbers or accounts. Add it to your account first.")
}

// accept takes an invitation for somebody who is signed in and has just proved address, the invited one: it becomes
// theirs and the place begins, both or neither. Without a place, the result says what is asked or refused instead.
func (s *Service) accept(ctx context.Context, chain []step, invitationID string, address identity.Name) (*identity.TenantMembership, Result, error) {
	caller, last := identity.CallerOf(ctx), chain[len(chain)-1]
	held, err := s.Names.Of(ctx, caller.UserID)
	if err != nil {
		return nil, Result{}, fmt.Errorf("reading the names of an account: %w", err)
	}
	row := rowOf(held, address)
	if row == nil {
		u, err := s.Names.User(ctx, caller.UserID)
		if err != nil {
			return nil, Result{}, fmt.Errorf("reading the caller's account: %w", err)
		}
		if u == nil {
			return nil, Result{}, errors.New("a session is open and its account is not there")
		}
		if u.ManagedByTenantID != "" {
			return nil, Result{}, identity.Refuse(connect.CodePermissionDenied, refusal.ProofAccountOfCompany,
				"This account belongs to a company and takes no address of your own. Sign in with your own account.")
		}
		holder, err := s.Accounts.Holder(ctx, address)
		if err != nil {
			return nil, Result{}, fmt.Errorf("looking up who holds a name: %w", err)
		}
		if holder != nil && holder.State != identity.IdentifierUnproved {
			r, err := s.heldByAnother(ctx, chain, holder.UserID)
			return nil, r, err
		}
	}

	own, _, heldBy, err := s.Reach.Would(ctx, caller.UserID, proofsOf(chain, held, nil), "")
	if err != nil {
		return nil, Result{}, fmt.Errorf("reading what an account asks: %w", err)
	}
	if len(own) > 0 && heldBy == "" {
		recent, err := s.Sessions.Own(ctx, caller.SID, true)
		if err != nil {
			return nil, Result{}, fmt.Errorf("reading what a session asks: %w", err)
		}
		if len(recent) > 0 {
			r, err := s.askNext(ctx, last, caller.UserID, recent)
			return nil, r, err
		}
	}

	if row == nil {
		added, err := s.Accounts.Add(ctx, caller.UserID, address, identity.ForSignIn)
		if err != nil {
			return nil, Result{}, err
		}
		row = &added
	} else if err := s.confirmFor(ctx, caller, *row, address, provedAt(chain, address)); err != nil {
		return nil, Result{}, err
	}
	place, err := s.Invitations.Accept(ctx, invitationID, caller.UserID, row.ID)
	if err != nil {
		return nil, Result{}, err
	}
	return &place, Result{}, nil
}

// provedAt returns when a chain proved a name.
func provedAt(chain []step, n identity.Name) int64 {
	for _, st := range chain {
		if slices.Contains(st.proven.Names, n) {
			return st.attempt.ProvedAtMs
		}
	}
	return 0
}

// heldByAnother refuses an address that another account holds, and lets the same proof serve the call that merges the
// two accounts. The refusal is said once that is kept, with what that call would ask first.
func (s *Service) heldByAnother(ctx context.Context, chain []step, holderID string) (Result, error) {
	last := chain[len(chain)-1]
	if err := s.serveCall(ctx, last.attempt, true); err != nil {
		return Result{}, err
	}
	missing, err := s.toMerge(ctx, chain, holderID)
	if err != nil {
		return Result{}, err
	}
	return Result{refused: identity.Refuse(connect.CodeAlreadyExists, refusal.ProofNameHeld,
		"Another account has this address. If it is yours too, you can bring the two together.").
		With(&identitypb.IdentifierHeldDetails{ProofId: last.attempt.ID}).
		UntilFor(holderID, missing)}, nil
}

// toMerge returns what a chain has yet to show of another account before the caller may take that account over: what its
// own space asks, and then its authenticator, as signing in to it does. It names nothing for an account that a company
// made or that one company's ways alone open: that one is never merged, so no step helps, and MergeAccounts says so.
//
// A name that only gets the account back counts for nothing here. What it opens can change nothing for days, in which the
// holder is told, and a merge is never undone.
func (s *Service) toMerge(ctx context.Context, chain []step, otherID string) (identity.Missing, error) {
	u, err := s.Names.User(ctx, otherID)
	if err != nil {
		return nil, fmt.Errorf("reading an account to merge: %w", err)
	}
	if u == nil || u.ManagedByTenantID != "" {
		return nil, nil
	}
	held, err := s.Names.Of(ctx, otherID)
	if err != nil {
		return nil, fmt.Errorf("reading the names of an account: %w", err)
	}
	signsIn := slices.DeleteFunc(slices.Clone(held), func(row identity.Identifier) bool { return row.Use != identity.ForSignIn })
	known, err := s.withoutNewcomer(ctx, chain, otherID)
	if err != nil {
		return nil, err
	}
	proved := proofsOf(known, signsIn, nil)
	own, _, heldBy, err := s.Reach.Would(ctx, otherID, proved, "")
	switch {
	case err != nil:
		return nil, fmt.Errorf("reading what an account asks: %w", err)
	case heldBy != "":
		return nil, nil
	case len(own) > 0:
		return own, nil
	}
	shown := slices.ContainsFunc(chain, func(st step) bool { return isTwo(st.proven) })
	if shown || !slices.Contains(identity.ProjectOf(ctx).Ways.Allowed, identity.WayAuthenticator) {
		return nil, nil
	}
	answers, err := s.Names.Answers(ctx, otherID)
	if err != nil {
		return nil, fmt.Errorf("reading the ways of an account: %w", err)
	}
	if !slices.Contains(answers, identity.WayAuthenticator) {
		return nil, nil
	}
	return identity.Missing{authenticatorStep(answers)}, nil
}

// oneCall finishes a proof that one call of the caller's will use. It says nothing of who else holds the name: the call
// that takes it does, and only then. A proof that follows another one is towards one other account, and is done once
// that account could be merged.
func (s *Service) oneCall(ctx context.Context, chain []step) (Result, error) {
	last := chain[len(chain)-1]
	proved := Result{Proved: &Proved{UseBeforeMs: last.attempt.ExpiresAtMs}}
	if err := s.holdCaller(ctx, chain); err != nil {
		return Result{}, err
	}
	if len(chain) == 1 {
		if err := s.passwordRight(ctx, last); err != nil {
			return Result{}, err
		}
		return proved, nil
	}
	other := ""
	for _, st := range chain {
		id, err := s.accountOf(ctx, st)
		if err != nil {
			return Result{}, err
		}
		if id != "" && other != "" && id != other {
			return Result{}, refused(refusal.ProofOfAnotherAccount)
		}
		if id != "" {
			other = id
		}
	}
	if err := s.passwordRight(ctx, last); err != nil {
		return Result{}, err
	}
	if other == "" || other == identity.CallerOf(ctx).UserID {
		return proved, nil
	}
	missing, err := s.toMerge(ctx, chain, other)
	if err != nil {
		return Result{}, err
	}
	if len(missing) > 0 {
		return s.askNext(ctx, last, other, missing)
	}
	return proved, nil
}

// accountOf returns the account a step proved, by itself or by a name the account holds, or an empty id. Nobody holds
// a name that was typed once and never proved.
func (s *Service) accountOf(ctx context.Context, st step) (string, error) {
	if st.proven.UserID != "" {
		return st.proven.UserID, nil
	}
	holders, err := s.holdersOf(ctx, st.proven.Names)
	if err != nil {
		return "", err
	}
	for _, h := range holders {
		if h != nil && h.State != identity.IdentifierUnproved {
			return h.UserID, nil
		}
	}
	return "", nil
}
