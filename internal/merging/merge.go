package merging

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

var (
	errNotTwo = errors.New("a merge takes two different accounts")
	errNobody = errors.New("an account that takes part in a merge is not there")
	// errOnlyLooked undoes a transaction that was made to look at something.
	errOnlyLooked = errors.New("the transaction only looked")
	// errOneMoreCame undoes a transaction that holds too few rows, so that it can begin again with all of them.
	errOneMoreCame = errors.New("an account got one more non-human identity before it was locked")
)

// MergeAccounts merges another account of the caller into theirs, and returns theirs. proofID is a finished proof of
// the other account, made in the caller's session and strong enough to open that account's own space. Sent again, it
// answers as the first time.
//
// A proof that is refused stays usable, so the step that is missing can follow it. The names the proof proved are
// added to the caller's session, so companies that ask for an address of the other account open at once.
func (s *Service) MergeAccounts(ctx context.Context, proofID string, takeAddress bool) (*identity.User, error) {
	switch {
	case !identity.ProjectOf(ctx).Ways.MergeAccounts:
		return nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.MergeOff, "This project does not merge accounts.")
	case proofID == "":
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.MergeProofNotNamed, "proof_id is missing.")
	}
	err := s.mergeProved(ctx, proofID, takeAddress)
	var refused *identity.Refusal
	if errors.As(err, &refused) && refused.Reason == refusal.ProofNotFound {
		// The same request may have come before, or be the one that held the proof until a moment ago.
		err = s.repeated(ctx, proofID, err)
	}
	if err != nil {
		return nil, err
	}
	me, err := s.d.Users.Get(ctx, identity.CallerOf(ctx).UserID)
	if err != nil {
		return nil, fmt.Errorf("reading an account that was merged into: %w", err)
	}
	if me == nil {
		return nil, errNobody
	}
	if err := s.d.Children.Fill(ctx, me); err != nil {
		return nil, fmt.Errorf("working out the age on an account: %w", err)
	}
	return me, nil
}

// mergeProved uses up a proof and merges the account it is of into the caller's.
//
// Accounts are locked before a proof, here as everywhere. So the proof is looked at first to learn whose it is, and
// used only once both accounts are held.
func (s *Service) mergeProved(ctx context.Context, proofID string, takeAddress bool) error {
	caller := identity.CallerOf(ctx)
	otherID, err := s.ofWhom(ctx, proofID)
	if err != nil {
		return err
	}
	if otherID == caller.UserID {
		return sameAccount()
	}
	return s.locked(ctx, caller.UserID, otherID, func(ctx context.Context, _, _ identity.User) error {
		proved, err := s.d.Proofs.Take(ctx, proofID)
		if err != nil {
			return err
		}
		holderID, err := s.whose(ctx, proved)
		switch {
		case err != nil:
			return err
		case holderID == caller.UserID:
			return sameAccount()
		case holderID != otherID:
			return identity.Refuse(connect.CodeAborted, refusal.MergeChangedHands,
				"This went from one account to another at the same moment. Try again.")
		}
		rows, err := s.d.Proofs.Rows(ctx, proofID, otherID)
		if err != nil {
			return fmt.Errorf("reading the steps of a proof: %w", err)
		}
		if err := s.opens(ctx, otherID, rows); err != nil {
			return err
		}
		if err := s.Merge(ctx, caller.UserID, otherID, takeAddress); err != nil {
			return err
		}
		return s.addNames(ctx, caller.SID, rows)
	})
}

// ofWhom returns the account a proof is of, and leaves the proof as it was.
func (s *Service) ofWhom(ctx context.Context, proofID string) (string, error) {
	var otherID string
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		proved, err := s.d.Proofs.Take(ctx, proofID)
		if err != nil {
			return err
		}
		if otherID, err = s.whose(ctx, proved); err != nil {
			return err
		}
		return errOnlyLooked
	})
	if !errors.Is(err, errOnlyLooked) {
		return "", err
	}
	return otherID, nil
}

// addNames gives a session the steps that proved a name. One that proved a password or a passkey is left out, as that
// went with the account, and so is an authenticator's, which may have: whoever is asked for a second step answers it
// with the one the joined account has.
//
// The answer has no field for a token, so the one the session gets now is not sent: its next renewal carries the same.
func (s *Service) addNames(ctx context.Context, sid string, rows []identity.SessionProof) error {
	var named []identity.SessionProof
	for _, row := range rows {
		if row.IdentifierID != "" {
			named = append(named, row)
		}
	}
	if len(named) == 0 {
		return nil
	}
	if _, err := s.d.Sessions.Add(ctx, sid, named, ""); err != nil {
		return fmt.Errorf("adding what was proved to a session: %w", err)
	}
	return nil
}

// repeated answers a call whose proof was used before as the call that used it was answered, where that one merged
// what the proof proved. For any other the refusal it was given stays.
func (s *Service) repeated(ctx context.Context, proofID string, refused error) error {
	proved, err := s.d.Proofs.Taken(ctx, proofID)
	if err != nil {
		return fmt.Errorf("reading a proof that was used: %w", err)
	}
	if proved == nil {
		return refused
	}
	merged, err := s.already(ctx, *proved)
	if err != nil {
		return err
	}
	if !merged {
		return refused
	}
	return nil
}

// already says whether what a proof proved is the caller's by an earlier merge.
func (s *Service) already(ctx context.Context, p identity.Proven) (bool, error) {
	callerID := identity.CallerOf(ctx).UserID
	if p.UserID != "" {
		proved, err := s.d.Users.Get(ctx, p.UserID)
		if err != nil {
			return false, fmt.Errorf("reading an account that was proved: %w", err)
		}
		return proved != nil && proved.MergedIntoUserID == callerID, nil
	}
	holderID, err := s.holderOf(ctx, p.Names)
	if err != nil {
		return false, err
	}
	return holderID == callerID, nil
}

// whose returns the account a proof proved.
func (s *Service) whose(ctx context.Context, p identity.Proven) (string, error) {
	if p.UserID != "" {
		return p.UserID, nil
	}
	holderID, err := s.holderOf(ctx, p.Names)
	if err != nil {
		return "", err
	}
	if holderID == "" {
		// The caller proved the name, so this tells them nothing they could not learn.
		return "", identity.Refuse(connect.CodeFailedPrecondition, refusal.MergeNobodyHasIt,
			"No account has this. Add it to yours instead.")
	}
	return holderID, nil
}

// holderOf returns the account that has the names of a proof, or an empty id where none has. Only a name that is active
// says so: one that was typed and never proved, was only offered, or is suspended is no proof of the account that shows
// it.
//
// Where the names have two holders it is that of the first. The steps of one proof are all of one account, so that is
// an account at a provider beside an address it proves too, and signing in with it opens the account that has it.
func (s *Service) holderOf(ctx context.Context, names []identity.Name) (string, error) {
	for _, name := range names {
		holder, err := s.d.Accounts.Holder(ctx, name)
		if err != nil {
			return "", fmt.Errorf("reading who holds a name that was proved: %w", err)
		}
		if holder != nil && holder.State == identity.IdentifierActive {
			return holder.UserID, nil
		}
	}
	return "", nil
}

// sameAccount refuses a proof of the caller's own account.
func sameAccount() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.MergeSameAccount, "Both ways open this account already.")
}

// opens refuses a proof that would not open the own space of the account it is of: joining it to another account gives
// away as much as opening it. So whoever runs a tenant's mail does not carry off an account that has a way of its own,
// and nobody carries off one with an authenticator without it.
func (s *Service) opens(ctx context.Context, otherID string, rows []identity.SessionProof) error {
	rows, err := s.signsIn(ctx, otherID, rows)
	if err != nil {
		return err
	}
	own, _, heldBy, err := s.d.Reach.Would(ctx, otherID, rows, "")
	switch {
	case err != nil:
		return fmt.Errorf("asking what a proof would open: %w", err)
	case heldBy != "":
		// This comes first, so that no step is offered that does not help.
		return heldByTenant()
	case len(own) == 0:
		if own, err = s.secondStep(ctx, otherID, rows); err != nil {
			return err
		}
	}
	if len(own) > 0 {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MergeNeedsMoreProof,
			"The other account needs more proof.").UntilFor(otherID, own)
	}
	return nil
}

// signsIn leaves out the proofs of a name that nobody signs in with. One that is kept only to get the account back opens
// it too, and what it opened then changes nothing for days, in which the holder is told and can object. A merge has no
// such wait and is never undone.
func (s *Service) signsIn(ctx context.Context, otherID string, rows []identity.SessionProof) ([]identity.SessionProof, error) {
	names, err := s.d.Identifiers.Of(ctx, otherID)
	if err != nil {
		return nil, fmt.Errorf("reading the names of an account that was proved: %w", err)
	}
	return slices.DeleteFunc(slices.Clone(rows), func(row identity.SessionProof) bool {
		return slices.ContainsFunc(names, func(name identity.Identifier) bool {
			return name.ID == row.IdentifierID && name.Use != identity.ForSignIn
		})
	}), nil
}

// secondStep asks for the authenticator of an account that has one, or a recovery code in its place, as signing in to
// it does. It asks nothing where one of the steps was that already, or was two steps by itself.
func (s *Service) secondStep(ctx context.Context, otherID string, rows []identity.SessionProof) (identity.Missing, error) {
	shown := slices.ContainsFunc(rows, func(row identity.SessionProof) bool {
		return row.TwoSteps || row.Way == identity.WayAuthenticator || row.Way == identity.WayRecoveryCode
	})
	if shown || !slices.Contains(identity.ProjectOf(ctx).Ways.Allowed, identity.WayAuthenticator) {
		return nil, nil
	}
	authenticator, err := s.d.Totp.Of(ctx, otherID, true)
	if err != nil {
		return nil, fmt.Errorf("reading the authenticator of an account: %w", err)
	}
	if authenticator == nil {
		return nil, nil
	}
	left, err := s.d.RecoveryCodes.Left(ctx, otherID)
	if err != nil {
		return nil, fmt.Errorf("counting the recovery codes of an account: %w", err)
	}
	step := []identity.Need{{Way: identity.WayAuthenticator}}
	if left > 0 {
		step = append(step, identity.Need{Way: identity.WayRecoveryCode})
	}
	return identity.Missing{step}, nil
}

// Merge retires otherID and gives what it had to survivorID, in one transaction. Whoever calls it has made sure that
// one person holds both. Merging what is merged already into the same account changes nothing.
func (s *Service) Merge(ctx context.Context, survivorID, otherID string, takeAddress bool) error {
	if survivorID == "" || otherID == "" || survivorID == otherID {
		return errNotTwo
	}
	return s.locked(ctx, survivorID, otherID, func(ctx context.Context, survivor, other identity.User) error {
		if other.MergedIntoUserID == survivorID {
			return nil
		}
		mine, theirs, err := s.lockPlaces(ctx, survivorID, otherID)
		if err != nil {
			return err
		}
		f, err := s.facts(ctx, survivor, other)
		if err != nil {
			return err
		}
		if err := mayMerge(f); err != nil {
			return err
		}
		// Retiring it comes first: that frees the address the project issued, and from then on nothing else gives the
		// account anything.
		if err := s.d.Users.SetMerged(ctx, otherID, survivorID, s.now()); err != nil {
			return fmt.Errorf("retiring an account: %w", err)
		}
		m, err := s.move(ctx, f, mine, theirs, takeAddress && other.AccountAddress != "")
		if err != nil {
			return err
		}
		if err := s.end(ctx, survivorID, otherID); err != nil {
			return err
		}
		return s.say(ctx, survivorID, otherID, m)
	})
}

// locked runs do in a transaction that holds two accounts and every non-human identity that would move with the second.
//
// It begins again where the account got one more before it was held. Every time it holds what was missing the time
// before, and once the account is held no identity is made for it, given to it or offered to it.
func (s *Service) locked(ctx context.Context, survivorID, otherID string, do func(ctx context.Context, survivor, other identity.User) error) error {
	for {
		err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
			survivor, other, err := s.lock(ctx, survivorID, otherID)
			if err != nil {
				return err
			}
			return do(ctx, survivor, other)
		})
		if !errors.Is(err, errOneMoreCame) {
			return err
		}
	}
}

// lock locks two accounts and the non-human identities of the second, and returns the accounts.
//
// All are locked by one statement in the order of their ids, as a transfer locks an identity and its people. Locked one
// after the other, a merge and a transfer at the same moment would each wait for what the other holds.
func (s *Service) lock(ctx context.Context, survivorID, otherID string) (survivor, other identity.User, err error) {
	found, err := s.nonHumansOf(ctx, otherID)
	if err != nil {
		return identity.User{}, identity.User{}, err
	}
	held, err := s.d.Users.Lock(ctx, append([]string{survivorID, otherID}, found...)...)
	if err != nil {
		return identity.User{}, identity.User{}, fmt.Errorf("locking two accounts and what moves with one: %w", err)
	}
	now, err := s.nonHumansOf(ctx, otherID)
	if err != nil {
		return identity.User{}, identity.User{}, err
	}
	if slices.ContainsFunc(now, func(id string) bool { return !slices.Contains(found, id) }) {
		return identity.User{}, identity.User{}, errOneMoreCame
	}
	for _, account := range held {
		switch account.ID {
		case survivorID:
			survivor = account
		case otherID:
			other = account
		}
	}
	if survivor.ID == "" || other.ID == "" {
		return identity.User{}, identity.User{}, errNobody
	}
	return survivor, other, nil
}

// nonHumansOf returns the ids of the non-human identities a merge of an account changes: those it owns and those that
// were offered to it.
func (s *Service) nonHumansOf(ctx context.Context, userID string) ([]string, error) {
	project := identity.ProjectOf(ctx).ID
	owned, err := s.d.NonHumans.ByOwner(ctx, project, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the non-human identities of an account: %w", err)
	}
	offered, err := s.d.NonHumans.Offered(ctx, project, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the non-human identities offered to an account: %w", err)
	}
	ids := make([]string, 0, len(owned)+len(offered))
	for _, one := range slices.Concat(owned, offered) {
		ids = append(ids, one.ID)
	}
	return ids, nil
}

// lockPlaces locks every company the other account is in and every one that lets either in again only by an
// admin's word, then the places of both accounts, and returns the places. Any other company only the survivor is in is
// not locked, as nothing changes there.
func (s *Service) lockPlaces(ctx context.Context, survivorID, otherID string) (mine, theirs []identity.TenantMembership, err error) {
	project := identity.ProjectOf(ctx).ID
	tenantIDs, err := s.d.Memberships.TenantIDs(ctx, project, identity.Places{UserID: otherID})
	if err != nil {
		return nil, nil, fmt.Errorf("reading the tenants of an account: %w", err)
	}
	shut, err := s.d.Merges.NeedingAdmin(ctx, project, survivorID, otherID)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the tenants that only an admin lets somebody in again: %w", err)
	}
	if _, err := s.d.Tenants.Lock(ctx, append(tenantIDs, shut...)...); err != nil {
		return nil, nil, fmt.Errorf("locking the tenants of an account: %w", err)
	}
	if mine, err = s.d.Memberships.Lock(ctx, project, identity.Places{UserID: survivorID}); err != nil {
		return nil, nil, fmt.Errorf("locking the places of an account: %w", err)
	}
	if theirs, err = s.d.Memberships.Lock(ctx, project, identity.Places{UserID: otherID}); err != nil {
		return nil, nil, fmt.Errorf("locking the places of an account: %w", err)
	}
	return mine, theirs, nil
}

// move gives the survivor everything the other had, and counts it. takeAddress says that the other has an address the
// project issued and that the survivor takes it.
func (s *Service) move(ctx context.Context, f facts, mine, theirs []identity.TenantMembership, takeAddress bool) (m moved, err error) {
	survivorID, otherID := f.survivor.ID, f.other.ID
	if err := s.moveNames(ctx, survivorID, otherID, f.survivorNames, f.otherNames); err != nil {
		return moved{}, err
	}
	if m.appPasswords, err = s.moveAppPasswords(ctx, survivorID, otherID, takeAddress); err != nil {
		return moved{}, err
	}
	if err := s.keepProfile(ctx, f.survivor, f.other, takeAddress); err != nil {
		return moved{}, err
	}
	// It comes after the profile, where a check writes its own time as that of the last change.
	if err := s.moveSecondStep(ctx, survivorID, otherID); err != nil {
		return moved{}, err
	}
	if m.passkeys, err = s.dropWays(ctx, otherID); err != nil {
		return moved{}, err
	}
	if m.places, m.nonHumans, err = s.moveWhatHangs(ctx, survivorID, otherID, mine, theirs); err != nil {
		return moved{}, err
	}
	if err := s.keepLanguage(ctx, survivorID, otherID); err != nil {
		return moved{}, err
	}
	return m, nil
}

// end ends what was open for the other account, and whatever no longer opens for the survivor. The survivor's own
// sessions stay.
func (s *Service) end(ctx context.Context, survivorID, otherID string) error {
	project := identity.ProjectOf(ctx).ID
	// It passes over what another transaction holds at this moment and does not wait for it, and that is meant: waiting
	// would leave the two waiting for each other. Whoever holds such a row locks the account next, finds it merged, and
	// refuses.
	if err := s.d.Merges.EndOpen(ctx, project, otherID, s.now()); err != nil {
		return fmt.Errorf("ending what an account had begun: %w", err)
	}
	end := identity.End{Why: whyMerged, By: identity.CallerOf(ctx).By()}
	if _, err := s.d.Ending.Sessions(ctx, project, otherID, end); err != nil {
		return fmt.Errorf("ending the sessions of an account: %w", err)
	}
	if _, err := s.d.Apps.End(ctx, identity.Which{ProjectID: project, UserID: otherID}, whyMerged); err != nil {
		return fmt.Errorf("ending the app sessions of an account: %w", err)
	}
	// Their groups, their role and the lines that name them may be others now.
	if _, err := s.d.Apps.Recheck(ctx, project, survivorID, accessChanged); err != nil {
		return fmt.Errorf("checking the app sessions of an account again: %w", err)
	}
	return nil
}

// say writes what a merge did: the event products move their own data by, and the lines an admin and the person can
// read later. The person is told with the event, at every address they have now. None of the three is given an address,
// so nobody reads here which one the other account had.
func (s *Service) say(ctx context.Context, survivorID, otherID string, m moved) error {
	project := identity.ProjectOf(ctx).ID
	event := identity.Event{Type: "user.merged", UserID: otherID, MergedIntoUserID: survivorID}
	if err := s.d.Events.Write(ctx, event); err != nil {
		return fmt.Errorf("telling the project that two accounts were merged: %w", err)
	}
	details, err := json.Marshal(struct {
		Merged       string `json:"merged"`
		AppPasswords int    `json:"app_passwords"`
		NonHuman     int    `json:"non_human"`
		Passkeys     int    `json:"passkeys"`
	}{otherID, m.appPasswords, m.nonHumans, m.passkeys})
	if err != nil {
		return fmt.Errorf("writing what a merge moved: %w", err)
	}
	lines := []identity.AuditEvent{{
		ProjectID: project, EventType: "account_merged", Target: survivorID, Success: true, Details: details,
	}}
	for _, place := range m.places {
		// Without this line an admin could not read why a name in their list became another.
		details, err := json.Marshal(struct {
			Merged string `json:"merged"`
			Role   string `json:"role"`
			Status string `json:"status"`
		}{otherID, place.Role, place.Status})
		if err != nil {
			return fmt.Errorf("writing whose place a merge moved: %w", err)
		}
		lines = append(lines, identity.AuditEvent{
			ProjectID: project, TenantID: place.TenantID, EventType: "member_changed", Target: survivorID, Success: true,
			Details: details,
		})
	}
	if err := s.d.Events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing the audit lines of a merge: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("account_merged",
			zap.String("user_id", survivorID), zap.String("merged_user_id", otherID), zap.Int("places", len(m.places)),
			zap.Int("app_passwords", m.appPasswords), zap.Int("non_human", m.nonHumans), zap.Int("passkeys", m.passkeys))
	})
	return nil
}

// moved is what a merge counted on its way, for the lines it writes.
type moved struct {
	places       []identity.TenantMembership
	appPasswords int
	nonHumans    int
	passkeys     int
}
