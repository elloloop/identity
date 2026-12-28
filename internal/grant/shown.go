package grant

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// byHuman is ShownProgram.KnownBy of a token that a person made by hand: no program made itself known.
const byHuman = "person"

// showGrants says grants in the words people read, for whoever may see them. A program, a service or an identity that is
// gone is shown by what the grant itself says of it. A grant that is past its end is left out, as the sweep may not have
// come to it yet.
func (s *Service) showGrants(ctx context.Context, grants []identity.ProgramGrant, language string) ([]ShownGrant, error) {
	now := s.now()
	live := make([]identity.ProgramGrant, 0, len(grants))
	for _, g := range grants {
		if g.EndsAtMs == 0 || g.EndsAtMs > now {
			live = append(live, g)
		}
	}
	return s.showEach(ctx, live, language)
}

// showEach is showGrants for each of them, also for one that is past its end. The programs, the staff's words, the
// services and the identities of all of them are read once.
func (s *Service) showEach(ctx context.Context, grants []identity.ProgramGrant, language string) ([]ShownGrant, error) {
	if len(grants) == 0 {
		return nil, nil
	}
	programs, err := s.programsOf(ctx, grants)
	if err != nil {
		return nil, err
	}
	services, err := s.services(ctx)
	if err != nil {
		return nil, err
	}
	names, err := s.namesOf(ctx, grants)
	if err != nil {
		return nil, err
	}
	first := identity.ProjectOf(ctx).Look.FirstLanguage()
	shownGrants := make([]ShownGrant, 0, len(grants))
	for _, g := range grants {
		one := ShownGrant{Grant: g, Program: ShownProgram{Name: g.Name, KnownBy: byHuman}}
		if g.ClientID != "" {
			one.Program = programs[g.ClientID]
		}
		one.Service = ShownService{Resource: g.Resource, Name: g.Resource}
		if at := slices.IndexFunc(services, func(svc service) bool { return svc.Resource == g.Resource }); at >= 0 {
			one.Service = inWords(services[at], g.Scopes, language, first)
		}
		if g.ActsAsUserID != "" {
			one.ActsAs = &Actor{UserID: g.ActsAsUserID, Name: cmp.Or(names[g.ActsAsUserID], g.ActsAsUserID)}
		}
		shownGrants = append(shownGrants, one)
	}
	return shownGrants, nil
}

// programsOf returns the programs of grants as people are shown them, by client id. One that is gone is its client id.
func (s *Service) programsOf(ctx context.Context, grants []identity.ProgramGrant) (map[string]ShownProgram, error) {
	ids := eachOnce(grants, func(g identity.ProgramGrant) string { return g.ClientID })
	if len(ids) == 0 {
		return map[string]ShownProgram{}, nil
	}
	there, err := s.programs(ctx, ids)
	if err != nil {
		return nil, err
	}
	said, err := s.d.Words.Some(ctx, "", ids)
	if err != nil {
		return nil, fmt.Errorf("reading what the project says of programs: %w", err)
	}
	programs := make(map[string]ShownProgram, len(ids))
	for _, id := range ids {
		p, ok := there[id]
		if !ok {
			p = known{ClientID: id}
		}
		programs[id] = shown(p, said[id])
	}
	return programs, nil
}

// namesOf returns the names of the non-human identities that grants act as, by their ids. An identity acts only for whoever
// owns it, so one that has another owner now, or none, is not there.
func (s *Service) namesOf(ctx context.Context, grants []identity.ProgramGrant) (map[string]string, error) {
	owners := eachOnce(grants, func(g identity.ProgramGrant) string {
		if g.ActsAsUserID == "" {
			return ""
		}
		return g.UserID
	})
	names := map[string]string{}
	for _, owner := range owners {
		owned, err := s.d.NonHumans.ByOwner(ctx, identity.ProjectOf(ctx).ID, owner)
		if err != nil {
			return nil, fmt.Errorf("reading the identities of a person: %w", err)
		}
		for _, account := range owned {
			names[account.ID] = account.Name
		}
	}
	return names, nil
}

// eachOnce returns what of says of the grants, each word once and in their order, without the empty one.
func eachOnce(grants []identity.ProgramGrant, of func(g identity.ProgramGrant) string) []string {
	var words []string
	there := map[string]bool{"": true}
	for _, g := range grants {
		if word := of(g); !there[word] {
			there[word] = true
			words = append(words, word)
		}
	}
	return words
}

// onlyTheirs takes out of grants what only their own person may see: the network the yes came from, what was proved, and
// the id that they sent the request with.
func onlyTheirs(grants []ShownGrant) {
	for i := range grants {
		g := &grants[i].Grant
		g.MadeFrom, g.Proofs, g.ClientRequestID = "", nil, ""
	}
}

// pageOfGrants is a page of the live grants that these name, the newest first. With tenantIDs it is only those in these
// places, where an empty text is the own space of a person.
//
// A page may have fewer than limit, or none, and still lead on, as those that are past their end are left out of it.
func (s *Service) pageOfGrants(ctx context.Context, of Which, tenantIDs []string, cursor string, limit int) (grants []ShownGrant, next string, err error) {
	beforeMs, beforeID, err := readCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	limit = pageOf(limit)
	named := store.ProgramGrantsOf{ID: of.GrantID, UserID: of.UserID, ClientID: of.ClientID}
	rows, err := s.d.Grants.Page(ctx, named, tenantIDs, beforeMs, beforeID, limit+1)
	if err != nil {
		return nil, "", fmt.Errorf("reading a page of what programs were given: %w", err)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		next = writeCursor(rows[limit-1].MadeAtMs, rows[limit-1].ID)
	}
	grants, err = s.showGrants(ctx, rows, identity.CallerOf(ctx).Language)
	if err != nil {
		return nil, "", err
	}
	return grants, next, nil
}
