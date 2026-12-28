package directory

import (
	"context"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
)

// takenByDirectory is why the addresses of somebody a directory deleted were taken back.
const takenByDirectory = "directory"

// switchOff takes somebody out for now: their place is suspended and their addresses on the company's domains stop
// signing in. Nothing is freed. Somebody who has no place only stops being waited for or invited, and whoever holds
// the address from before hears and loses nothing.
//
// A move that waits stays in the row beside it, and is carried out before the person is switched off. The last active
// owner is refused, with nothing written.
func (s *Service) switchOff(ctx context.Context, row identity.DirectoryHuman, placed bool) (identity.DirectoryHuman, error) {
	if !placed {
		if err := s.uninvite(ctx, row); err != nil {
			return row, err
		}
		next := waitingForNothing(row)
		next.Active = false
		return s.rewrite(ctx, row, next)
	}
	was := row
	waits, err := s.hold(ctx, &row, waitsForOff)
	if err != nil || waits {
		return row, err
	}
	if err := s.suspend(ctx, row); err != nil {
		return was, err
	}
	row.Active = false
	return s.rewrite(ctx, was, row)
}

// switchOn lets somebody back in as they were. Where switching them off still waits for an admin, it only stops
// waiting: they never left. It does the same for somebody who is sent as new while their delete waits. Whether those
// were switched off before is not known, so they are let back in too, which changes nothing for whoever is in.
//
// A move that waited beside it goes on waiting, from when it was asked for.
func (s *Service) switchOn(ctx context.Context, row identity.DirectoryHuman) (identity.DirectoryHuman, error) {
	next := row
	next.Active = true
	if weight(row.Waiting) > weight(waitsForAddress) {
		next.Waiting = waitsForAddress
		if row.AskedAddress == "" {
			next.Waiting, next.AskedAtMs = "", 0
		}
	}
	if row.Waiting != waitsForOff {
		if err := s.leaving.Resume(ctx, row.TenantID, row.UserID); err != nil {
			return row, fmt.Errorf("letting somebody back in for a directory: %w", err)
		}
	}
	return s.rewrite(ctx, row, next)
}

// leaveNow takes somebody out for good, as an admin's removal does: the place ends, and every address they had on the
// company's domains is taken back. An account the company made goes with it. The last active owner is refused, with
// nothing written.
//
// The row goes last. Whoever merges the account into another one, or settles its address, holds the account and only
// then comes to the row; the other way round the two would wait for each other. Where they were first, the row is not
// as it was read, which is errChanged and undoes the removal.
func (s *Service) leaveNow(ctx context.Context, row identity.DirectoryHuman) error {
	_, err := s.leaving.Person(ctx, row.TenantID, row.UserID, takenByDirectory, identity.CallerOf(ctx).By())
	if err != nil {
		return fmt.Errorf("removing somebody for a directory: %w", err)
	}
	return s.strike(ctx, row)
}

// carryOut does now what waited for an admin's yes. When they were asked for stays: they still count for the limit of
// what the directory asks next. Somebody an admin removed meanwhile only stops waiting.
func (s *Service) carryOut(ctx context.Context, row identity.DirectoryHuman) error {
	isPlaced, err := s.placed(ctx, row)
	if err != nil {
		return err
	}
	switch {
	case row.Waiting == waitsForDelete && isPlaced:
		return s.leaveNow(ctx, row) // Without a move that waits beside it, which is for nothing now.
	case row.Waiting == waitsForDelete:
		return s.strike(ctx, row)
	case !isPlaced:
		_, err := s.rewrite(ctx, row, waitingForNothing(row))
		return err
	}
	if row.AskedAddress != "" {
		to, err := s.addressKept(ctx, row)
		if err != nil {
			return err
		}
		if row, err = s.moveNow(ctx, row, to); err != nil {
			return err
		}
	}
	if row.Waiting != waitsForOff {
		return nil
	}
	if err := s.suspend(ctx, row); err != nil {
		return err
	}
	_, err = s.rewrite(ctx, row, waitingForNothing(row))
	return err
}

// waitingForNothing is a person for whom nothing the directory asked for is still to be done. When it last asked stays.
func waitingForNothing(row identity.DirectoryHuman) identity.DirectoryHuman {
	row.Waiting, row.AskedAddress, row.AskedDomain = "", "", ""
	return row
}

// suspend switches the account of a person off in their company.
func (s *Service) suspend(ctx context.Context, row identity.DirectoryHuman) error {
	if err := s.leaving.Suspend(ctx, row.TenantID, row.UserID, identity.CallerOf(ctx).By()); err != nil {
		return fmt.Errorf("switching somebody off for a directory: %w", err)
	}
	return nil
}

// strike takes a person out of what the directory has, and out of the groups it names them in. What stays of the row
// says only when they were asked for.
func (s *Service) strike(ctx context.Context, row identity.DirectoryHuman) error {
	removed, err := s.people.Remove(ctx, row, s.now())
	switch {
	case err != nil:
		return fmt.Errorf("taking somebody out of a directory: %w", err)
	case !removed:
		return errChanged
	}
	return s.leavesGroups(ctx, row.ID)
}
