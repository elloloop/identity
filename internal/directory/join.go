package directory

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// eventWaits tells the holder of an address that somebody of the company waits for it.
const eventWaits = "directory.waits"

// takenForJoiner is why an address was taken back from somebody who had typed it in and never proved it, as its row
// keeps it.
const takenForJoiner = "address"

// arrival is what happens to somebody a company's directory sends.
type arrival string

const (
	arrivesKnown   arrival = "known"
	arrivesNew     arrival = "new"
	arrivesByOwn   arrival = "by_own"
	arrivesWaiting arrival = "waiting"
	arrivesInvited arrival = "invited"
	arrivesTwice   arrival = "twice"
)

// joiner is what decides how somebody a directory sends comes in. Holder is the live identifier with their address,
// nil where nobody has it. VerifiedAtMs is when the company verified the address's domain, and 0 where it is not the
// company's. HolderPlaced says that the holder has a place in the company, HolderHere that this place hangs on that very
// address, and HolderKnown that the directory already knows the holder as somebody else.
type joiner struct {
	Holder       *identity.Identifier
	VerifiedAtMs int64
	HolderPlaced bool
	HolderHere   bool
	HolderKnown  bool
}

// arriving decides how somebody a directory sends comes in. Nobody is ever handed an account that somebody else had
// before the company came: the joiner waits.
//
// Whoever only typed the address in and never proved it is no holder. Whoever proved it is one, and so is whoever a
// company gave it to, by an offer or with the account it made for them, also before they first use it. Where such a
// holder is in the company already they are the joiner, whatever address their place hangs on.
//
// On a domain that is not the company's the joiner is invited: whoever holds an address elsewhere proves it before
// they come in. That is so too where the holder is in the company by another address, or a directory could learn which
// of its people an address elsewhere belongs to. On a domain of the company's, an address nobody proved goes to an
// account of the company's, one proved after the domain was verified brings its holder in, and one proved before, or in
// the same moment, is waited for.
func arriving(j joiner) arrival {
	holds := j.Holder != nil && (j.Holder.ProvedAtMs > 0 || j.Holder.State != identity.IdentifierUnproved)
	seen := holds && (j.VerifiedAtMs > 0 || j.HolderHere)
	switch {
	case seen && j.HolderKnown:
		return arrivesTwice
	case seen && j.HolderPlaced:
		return arrivesKnown
	case j.VerifiedAtMs == 0:
		return arrivesInvited
	case j.Holder == nil || j.Holder.ProvedAtMs == 0:
		return arrivesNew
	case j.Holder.ProvedAtMs > j.VerifiedAtMs:
		return arrivesByOwn
	}
	return arrivesWaiting
}

// takeIn brings in somebody a company's directory sent, or says why they wait. It does the same again when it is
// asked again, so whoever waited is taken in by the next message, or by Arrived, whichever comes first.
//
// row is as the database has it, and is returned as it is there afterwards. It says nothing of a holder who is waited
// for: it only has no account.
func (s *Service) takeIn(ctx context.Context, row identity.DirectoryHuman, name identity.Name) (identity.DirectoryHuman, error) {
	return s.bringIn(ctx, row, row, name)
}

// bringIn is takeIn for somebody whose words a message changes as well: was is the row as the database has it, and row
// has the new words. Whoever comes in this way is in the groups their directory named them in, from then on.
//
// A directory makes accounts only for a company that may make them by hand as well. For any other it invites.
//
// The row is written once and last, after everything it waits for: whoever settles an address holds the account that
// had it, and only then comes to the row. The other way round the two would wait for each other.
func (s *Service) bringIn(ctx context.Context, was, row identity.DirectoryHuman, name identity.Name) (identity.DirectoryHuman, error) {
	j, place, err := s.meet(ctx, row, name)
	if err != nil {
		return was, err
	}
	way := arriving(j)
	if way == arrivesNew {
		makes, err := s.inviter.DirectoryMakes(ctx, row.TenantID)
		if err != nil {
			return was, err
		}
		if !makes {
			way = arrivesInvited
		}
	}
	now := row
	now.UserID, now.IdentifierID, now.Waiting = "", "", ""
	switch way {
	case arrivesTwice:
		return was, identity.Refuse(connect.CodeAlreadyExists, refusal.DirectoryHumanTwice,
			"Somebody in your directory already has this account.")
	case arrivesKnown:
		now.UserID, now.IdentifierID = place.UserID, place.IdentifierID
	case arrivesNew:
		now, err = s.makeTheirs(ctx, now, name, j.Holder != nil)
	case arrivesByOwn:
		now, err = s.letIn(ctx, now, j.Holder.UserID, j.Holder.ID)
	case arrivesInvited:
		if err := s.inviter.Invite(ctx, row.TenantID, name); err != nil {
			return was, fmt.Errorf("inviting a joiner: %w", err)
		}
	case arrivesWaiting:
		now.Waiting = waitsForHolder
		err = s.tellHolder(ctx, row, j.Holder.UserID, name)
	}
	if err != nil {
		return was, err
	}
	now.Active, now.AskedAddress, now.AskedDomain, now.AskedAtMs = true, "", "", 0
	if now, err = s.rewrite(ctx, was, now); err != nil {
		return was, err
	}
	return now, s.joinsGroups(ctx, now)
}

// meet reads who has the address of a joiner and what they are to the company, with the holder's place there, which is
// nil where they have none. A domain that another company verified is as one that nobody did. The holder's account is
// locked from then on, so that what was decided about them stays true.
func (s *Service) meet(ctx context.Context, row identity.DirectoryHuman, name identity.Name) (joiner, *identity.TenantMembership, error) {
	var j joiner
	company, err := s.rules.Controller(ctx, name.Domain)
	if err != nil {
		return j, nil, fmt.Errorf("reading whose domain a joiner's address is on: %w", err)
	}
	if company != nil && company.TenantID == row.TenantID {
		j.VerifiedAtMs = company.VerifiedAtMs
	}
	if j.Holder, err = s.holderHeld(ctx, name); err != nil || j.Holder == nil {
		return j, nil, err
	}
	place, err := s.placeOf(ctx, row.TenantID, j.Holder.UserID)
	if err != nil {
		return j, nil, err
	}
	other, err := s.people.ByUser(ctx, row.TenantID, j.Holder.UserID)
	if err != nil {
		return j, nil, fmt.Errorf("reading whom a directory knows by an account: %w", err)
	}
	j.HolderPlaced = place != nil
	j.HolderHere = place != nil && place.IdentifierID == j.Holder.ID
	j.HolderKnown = other != nil && other.ID != row.ID
	return j, place, nil
}

// holderHeld returns the live identifier that is an address, with the account that has it locked, or nil where nobody
// has it. Whoever proves an address again, gives it up or has it taken back holds that account as well, so it is read
// again once the account is locked. An address that is nobody's then, or somebody else's, is errChanged.
func (s *Service) holderHeld(ctx context.Context, name identity.Name) (*identity.Identifier, error) {
	before, err := s.accounts.Holder(ctx, name)
	switch {
	case err != nil:
		return nil, fmt.Errorf("reading who has a joiner's address: %w", err)
	case before == nil:
		return nil, nil //nolint:nilnil // Nil is "nobody", which is an answer.
	}
	if err := s.groups.HoldAccounts(ctx, []string{before.UserID}); err != nil {
		return nil, fmt.Errorf("holding the account that has a joiner's address: %w", err)
	}
	now, err := s.accounts.Holder(ctx, name)
	switch {
	case err != nil:
		return nil, fmt.Errorf("reading who has a joiner's address: %w", err)
	case now == nil || now.UserID != before.UserID:
		return nil, errChanged
	}
	return now, nil
}

// tellHolder tells whoever holds an address that somebody of the company waits for it, once for as long as they wait.
func (s *Service) tellHolder(ctx context.Context, row identity.DirectoryHuman, holderID string, name identity.Name) error {
	if row.Waiting == waitsForHolder {
		return nil
	}
	err := s.events.Write(ctx, identity.Event{Type: eventWaits, TenantID: row.TenantID, UserID: holderID, Address: name.Address})
	if err != nil {
		return fmt.Errorf("telling the holder of an address that it is waited for: %w", err)
	}
	return nil
}

// makeTheirs makes the company's own account for a joiner, and gives it its place. Somebody who typed the address in
// and never proved it loses it, and keeps their account.
//
// The account has no password yet. An address that is a mailbox proves itself; for one that is not, an admin hands a
// set-up code over. An address that somebody got since it was asked for is errChanged, so the whole message is decided
// again.
func (s *Service) makeTheirs(ctx context.Context, row identity.DirectoryHuman, name identity.Name, unproved bool) (identity.DirectoryHuman, error) {
	profile, err := nameSaid(row.GivenName, row.FamilyName)
	if err != nil {
		return row, err
	}
	if unproved {
		if err := s.free(ctx, row.TenantID, name); err != nil {
			return row, err
		}
	}
	user, err := s.accounts.Make(ctx, identity.NewAccount{
		Names: []identity.Name{name}, Profile: profile, TenantID: row.TenantID, Status: identity.StatusInvited,
	})
	var refused *identity.Refusal
	switch {
	case errors.As(err, &refused) && refused.Code == connect.CodeAlreadyExists:
		return row, errChanged
	case err != nil:
		return row, fmt.Errorf("making an account for a joiner: %w", err)
	}
	theirs, err := s.accounts.Holder(ctx, name)
	switch {
	case err != nil:
		return row, fmt.Errorf("reading the address of an account that was made: %w", err)
	case theirs == nil || theirs.UserID != user.ID:
		return row, errors.New("the account made for a joiner does not have their address")
	}
	return s.letIn(ctx, row, user.ID, theirs.ID)
}

// free takes an address back from whoever has it without having proved it. No proof of it from before opens anything
// after, and every place that hung on it is paused, as the person no longer has it. The places at other companies are
// paused by themselves: those are not told whose directory it was.
func (s *Service) free(ctx context.Context, tenantID string, name identity.Name) error {
	gone, err := s.accounts.TakeBack(ctx, name, tenantID, takenForJoiner)
	if err != nil {
		return fmt.Errorf("taking back an address that was never proved: %w", err)
	}
	if _, err := s.proofs.Void(ctx, name); err != nil {
		return fmt.Errorf("ending the proofs of an address that was taken back: %w", err)
	}
	for _, i := range gone {
		here := identity.Places{TenantID: tenantID, IdentifierID: i.ID}
		elsewhere := identity.Places{IdentifierID: i.ID, NotTenantID: tenantID}
		for _, places := range []identity.Places{here, elsewhere} {
			if _, err := s.members.Pause(ctx, places, identity.PausedTakenBack); err != nil {
				return fmt.Errorf("pausing the places by an address that was taken back: %w", err)
			}
		}
	}
	return nil
}

// letIn gives an account its place in the company, as a member, by the address the directory named. A place that was
// there stays as it is, with its role. The row it returns has the account, and is for the caller to write.
//
// Join locks the account and then the company's row, so neither the company nor the domain is locked here before it:
// that would be the wrong way round. With the name of the domain held as well it stays whose it is, so that is asked
// again then. Where it is no longer the company's that is errChanged, which undoes the place, and the next try invites
// them.
func (s *Service) letIn(ctx context.Context, row identity.DirectoryHuman, userID, identifierID string) (identity.DirectoryHuman, error) {
	place, err := s.members.Join(ctx, identity.NewPlace{
		TenantID: row.TenantID, UserID: userID, IdentifierID: identifierID,
		Source: identity.ByDirectory, Role: identity.RoleMember,
	})
	if err != nil {
		return row, fmt.Errorf("giving a joiner a place: %w", err)
	}
	if err := store.NewDomains(s.db).HoldName(ctx, row.Domain); err != nil {
		return row, fmt.Errorf("holding the name of a joiner's domain: %w", err)
	}
	company, err := s.rules.Controller(ctx, row.Domain)
	switch {
	case err != nil:
		return row, fmt.Errorf("reading whose domain a joiner's address is on: %w", err)
	case company == nil || company.TenantID != row.TenantID:
		return row, errChanged
	}
	row.UserID, row.IdentifierID = userID, place.IdentifierID
	return row, nil
}

// rewrite writes a person as they are to be, where that differs from what the database has, and returns them as they
// are there then. It is errChanged where somebody else changed them since they were read.
func (s *Service) rewrite(ctx context.Context, was, now identity.DirectoryHuman) (identity.DirectoryHuman, error) {
	if now == was {
		return was, nil
	}
	now.UpdatedAtMs = s.now()
	changed, err := s.people.Change(ctx, was, now)
	switch {
	case err != nil:
		return was, fmt.Errorf("writing a person of a directory: %w", err)
	case !changed:
		return was, errChanged
	}
	return now, nil
}

// Waits says whether a joiner of any company waits for an address.
func (s *Service) Waits(ctx context.Context, address identity.Name) (bool, error) {
	forms, err := s.names.Values(ctx, address)
	if err != nil {
		return false, fmt.Errorf("reading the forms an address is kept in: %w", err)
	}
	waits, err := s.people.Awaits(ctx, forms)
	if err != nil {
		return false, fmt.Errorf("reading whether a joiner waits for an address: %w", err)
	}
	return waits, nil
}

// Arrived gives a joiner who waited for an address their place, in the transaction that settled it: the address was
// taken back, its holder proved it again, or somebody accepted the invitation sent to it. It does nothing where the
// directory knows nobody by the address, so whoever settles one always asks it.
//
// Which of the ways it was settled does not matter: takeIn reads how things are now, inside the transaction. Somebody
// whose own address was just taken back is never made a new account by it, as their row has an account or is gone, and
// cameBack makes none.
//
// It takes no turn of the directory, as the caller holds accounts already. A message of the directory about the same
// person meets it at the account of the holder or at the row: one of the two waits, and starts again with what the
// other wrote. The transaction is somebody else's and cannot be started again here, so what changed meanwhile is a
// refusal.
//
// A holder whom the directory already has as somebody else is no fault of whoever settled the address. They go on, and
// the joiner stays as they were: the directory hears of it when it sends the joiner again.
func (s *Service) Arrived(ctx context.Context, tenantID string, address identity.Name) error {
	forms, err := s.names.Values(ctx, address)
	if err != nil {
		return fmt.Errorf("reading the forms an address is kept in: %w", err)
	}
	kept, err := store.NewKeptAddresses(s.db).Find(ctx, forms...)
	if err != nil {
		return fmt.Errorf("reading whether an address is kept for nobody: %w", err)
	}
	if kept != nil {
		return nil // It was taken back to be nobody's, so it is no joiner's either.
	}
	row, err := s.people.Joiner(ctx, tenantID, forms)
	if err != nil {
		return fmt.Errorf("reading who waits for an address: %w", err)
	}
	if row == nil {
		err = s.cameBack(ctx, tenantID, forms, address)
	} else {
		err = s.settled(ctx, *row, address)
	}
	if errors.Is(err, errChanged) {
		return identity.Refuse(connect.CodeAborted, refusal.DirectoryHumanChangedSince,
			"This person was changed at the same time. Please send it again.")
	}
	return err
}

// settled takes in a joiner whose address was settled. One whose holder is somebody else to the directory stays out,
// with a line in the log that names no address.
func (s *Service) settled(ctx context.Context, row identity.DirectoryHuman, address identity.Name) error {
	_, err := s.takeIn(ctx, row, address)
	var refused *identity.Refusal
	if !errors.As(err, &refused) || refused.Reason != refusal.DirectoryHumanTwice {
		return err
	}
	observability.LoggerFor(ctx, s.logger).Info("directory_joiner_stays_out",
		zap.String("tenant_id", row.TenantID), zap.String("directory_human_id", row.ID), zap.String("reason", string(refused.Reason)))
	return nil
}

// cameBack is Arrived for somebody who had an account already: an admin took them out of the company and invited them
// back. With their place they are in their groups again. Where they came back with another account, as the one before
// went with their place, that is the one the directory knows them by from now on, or it could never switch them off.
//
// Whoever is out by the directory's own word stays so to it, and whoever has no place gets none here.
func (s *Service) cameBack(ctx context.Context, tenantID string, forms []string, address identity.Name) error {
	row, err := s.people.ByAddress(ctx, tenantID, forms)
	switch {
	case err != nil:
		return fmt.Errorf("reading whom a directory has under an address: %w", err)
	case row == nil:
		return nil
	}
	isPlaced, err := s.placed(ctx, *row)
	switch {
	case err != nil:
		return err
	case isPlaced:
		return s.joinsGroups(ctx, *row)
	case !row.Active:
		return nil
	}
	j, _, err := s.meet(ctx, *row, address)
	if err != nil || arriving(j) != arrivesKnown {
		return err
	}
	_, err = s.takeIn(ctx, *row, address)
	return err
}
