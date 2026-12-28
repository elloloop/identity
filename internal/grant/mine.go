package grant

import (
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// endedByHuman is why a grant ended that its own person ended: one of identity.ProgramEndReasons.
const endedByHuman = "ended_by_person"

// Mine lists the programs that act for the person who is signed in, a page of them. A session that opens only companies
// is told only of what acts in those.
func (s *Service) Mine(ctx context.Context, cursor string, limit int) (grants []ShownGrant, next string, err error) {
	opened, err := s.placesOpened(ctx)
	if err != nil {
		return nil, "", err
	}
	return s.pageOfGrants(ctx, Which{UserID: identity.CallerOf(ctx).UserID}, opened, cursor, limit)
}

// placesOpened are the places whose programs the caller's session may be told of, in the order of their ids. Where it
// opens the person's own space, that is an empty text for it and each of their companies. Else it is the companies that
// it opens itself. It is never nil, as that would be every place.
func (s *Service) placesOpened(ctx context.Context) ([]string, error) {
	places, own, err := s.d.Sessions.Places(ctx, identity.CallerOf(ctx).SID)
	if err != nil {
		return nil, fmt.Errorf("reading the places of somebody whose programs are asked for: %w", err)
	}
	opened, whole := make([]string, 0, len(places)+1), len(own) == 0
	if whole {
		opened = append(opened, "")
	}
	for _, place := range places {
		if whole || isOpen(place) {
			opened = append(opened, place.TenantID)
		}
	}
	slices.Sort(opened)
	return opened, nil
}

// isOpen says whether a session may enter a place now.
func isOpen(place identity.Place) bool {
	return !place.Suspended && !place.Paused && len(place.Missing) == 0
}

// EndMine ends what the person who is signed in lets act for them: one grant, all of one program, or all. It says how
// many. It asks for no fresh proof, as whoever wants a program to stop must not be kept from it.
//
// A session that opens only companies ends only what acts in those, and a grant anywhere else is unknown to it.
func (s *Service) EndMine(ctx context.Context, which Which) (int, error) {
	if !isOneOfMine(which) {
		return 0, identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramWhichMissing,
			"name one of grant_id, client_id and all")
	}
	opened, err := s.placesOpened(ctx)
	if err != nil {
		return 0, err
	}
	caller, ended := identity.CallerOf(ctx), 0
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		ended = 0
		// Its answer is not asked for: a program is stopped for an account that may not be signed in to any more, too.
		if _, err := s.d.Holds.HoldAccount(ctx, caller.UserID); err != nil {
			return fmt.Errorf("holding the account whose programs are ended: %w", err)
		}
		named, err := s.mineToEnd(ctx, which, opened)
		if err != nil {
			return err
		}
		for _, of := range named {
			gone, err := s.endThese(ctx, of, identity.End{Why: endedByHuman, By: caller.By()}, "")
			if err != nil {
				return err
			}
			ended += len(gone)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return ended, nil
}

// isOneOfMine says whether exactly one thing is named that a person may end of their own. An account is none: it is
// always the caller's.
func isOneOfMine(which Which) bool {
	named := 0
	for _, is := range []bool{which.GrantID != "", which.ClientID != "", which.All} {
		if is {
			named++
		}
	}
	return named == 1 && which.UserID == ""
}

// mineToEnd names the grants that the caller ends: once for all places where their own space is open, and else once for
// each company of the session.
func (s *Service) mineToEnd(ctx context.Context, which Which, opened []string) ([]store.ProgramGrantsOf, error) {
	of := store.ProgramGrantsOf{ID: which.GrantID, UserID: identity.CallerOf(ctx).UserID, ClientID: which.ClientID}
	whole := slices.Contains(opened, "")
	if which.GrantID != "" {
		var g *identity.ProgramGrant
		if isText(which.GrantID) {
			var err error
			if g, err = s.d.Grants.Get(ctx, which.GrantID); err != nil {
				return nil, fmt.Errorf("reading a grant that its person ends: %w", err)
			}
		}
		if g == nil || g.UserID != of.UserID || (!whole && !slices.Contains(opened, g.TenantID)) {
			return nil, identity.Refuse(connect.CodeNotFound, refusal.ProgramGrantUnknown, "there is no such program of yours")
		}
		return []store.ProgramGrantsOf{of}, nil
	}
	if !isText(which.ClientID) {
		return nil, nil
	}
	if whole {
		return []store.ProgramGrantsOf{of}, nil
	}
	named := make([]store.ProgramGrantsOf, 0, len(opened))
	for _, tenantID := range opened {
		of.TenantID = tenantID
		named = append(named, of)
	}
	return named, nil
}

// Offered lists what the person who is signed in may make a token by hand for. A service with no scopes takes no
// program, and is left out.
func (s *Service) Offered(ctx context.Context) (Offered, error) {
	services, err := s.services(ctx)
	if err != nil {
		return Offered{}, err
	}
	project, language := identity.ProjectOf(ctx), identity.CallerOf(ctx).Language
	offered := Offered{
		ByHand: project.Ways.Programs.On && project.Ways.Programs.TokensByHand,
		Days:   project.Ways.Programs.ByHandDays,
	}
	for _, svc := range services {
		if len(svc.Scopes) == 0 {
			continue
		}
		scopes := scopesOf(svc)
		offered.Services = append(offered.Services, inWords(svc, scopes, language, project.Look.FirstLanguage()))
	}
	return offered, nil
}

// scopesOf are the names of all that a service has.
func scopesOf(svc service) []string {
	scopes := make([]string, 0, len(svc.Scopes))
	for _, has := range svc.Scopes {
		scopes = append(scopes, has.Scope)
	}
	return scopes
}
