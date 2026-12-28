package grant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// mostAsksShown is how many of those who asked a company for one program its admins are shown.
const mostAsksShown = 20

// errNoCompany is a call for a company that names none. Where a table takes an empty one, it means the project's staff,
// or a person's own space, which no company may see.
var errNoCompany = errors.New("grant: no company is named")

// OfCompany lists the programs a company has to do with: those that act there, those it said something of, and those
// somebody asked for. With waiting it is only the last ones. In the order of their client ids.
func (s *Service) OfCompany(ctx context.Context, tenantID string, waiting bool, cursor string, limit int) (programs []CompanyProgram, next string, err error) {
	if tenantID == "" {
		return nil, "", errNoCompany
	}
	after, err := afterID(cursor)
	if err != nil {
		return nil, "", err
	}
	limit = pageOf(limit)
	ids, err := s.d.Words.Page(ctx, tenantID, waiting, after, limit+1)
	if err != nil {
		return nil, "", fmt.Errorf("reading a page of the programs of a company: %w", err)
	}
	if len(ids) > limit {
		ids = ids[:limit]
		next = writeCursor(0, ids[limit-1])
	}
	programs, err = s.companyPrograms(ctx, tenantID, ids)
	if err != nil {
		return nil, "", err
	}
	return programs, next, nil
}

// companyPrograms reads everything a company is shown of some programs, in the order they are given in. One that is
// gone, and has a grant or a word left, is shown by its client id.
//
// Where the staff refuse a program, the word shown is a refusal whatever the company said, with no company named in it,
// nothing of who said it, and the revision of the company's own word, which is what it writes over.
func (s *Service) companyPrograms(ctx context.Context, tenantID string, clientIDs []string) ([]CompanyProgram, error) {
	programs, err := s.programs(ctx, clientIDs)
	if err != nil {
		return nil, err
	}
	theirs, err := s.d.Words.Some(ctx, tenantID, clientIDs)
	if err != nil {
		return nil, fmt.Errorf("reading what a company said of programs: %w", err)
	}
	staffs, err := s.d.Words.Some(ctx, "", clientIDs)
	if err != nil {
		return nil, fmt.Errorf("reading what the staff said of programs: %w", err)
	}
	counts, err := s.d.Grants.Counts(ctx, tenantID, clientIDs)
	if err != nil {
		return nil, fmt.Errorf("counting what programs were given in a company: %w", err)
	}
	asks, waiting, err := s.d.Asks.Newest(ctx, tenantID, clientIDs, mostAsksShown)
	if err != nil {
		return nil, fmt.Errorf("reading who asked for programs: %w", err)
	}
	asked := map[string][]identity.ProgramAsk{}
	for _, ask := range asks {
		asked[ask.ClientID] = append(asked[ask.ClientID], ask)
	}
	seen := make([]CompanyProgram, 0, len(clientIDs))
	for _, id := range clientIDs {
		p, there := programs[id]
		if !there {
			p = known{ClientID: id}
		}
		one := CompanyProgram{
			Program: shown(p, staffs[id]), People: counts[id].People, LastUsedAtMs: counts[id].LastUsedAtMs,
			Asks: asked[id], Waiting: waiting[id],
		}
		word, said := theirs[id]
		if said {
			one.Said = &word
			if one.Reach, err = readReach(word.Reach); err != nil {
				return nil, err
			}
		}
		if staffs[id].Word == identity.ProgramRefused && word.Word != identity.ProgramRefused {
			one.Said = &identity.ProgramWord{
				ProjectID: identity.ProjectOf(ctx).ID, ClientID: id, Word: identity.ProgramRefused, Revision: word.Revision,
			}
			one.Reach = nil
		}
		seen = append(seen, one)
	}
	return seen, nil
}

// SetForCompany writes, or takes back, what a company says of one program. A refusal ends what the program has there at
// once, and tells its people the reason. An allowed one may be left only some scopes; what it had beyond them is gone at
// its next use.
//
// A program may be allowed before anybody asked for it: one with an address is read there first. A word that already
// stands is written no second time, and what a refusal has left live is ended.
func (s *Service) SetForCompany(ctx context.Context, said SaidByCompany) (CompanyProgram, error) {
	var none CompanyProgram
	if said.TenantID == "" {
		return none, errNoCompany
	}
	if err := goodReason(said.Note); err != nil {
		return none, err
	}
	switch said.Word {
	case "", identity.ProgramAllowed, identity.ProgramRefused:
	default:
		return none, wordRefused("the word is to allow the program, to refuse it, or empty to take a word back")
	}
	if len(said.Reach) > 0 && said.Word != identity.ProgramAllowed {
		return none, wordRefused("only an allowed program is left some scopes")
	}
	services, err := s.services(ctx)
	if err != nil {
		return none, err
	}
	if err := goodReach(said.Reach, services); err != nil {
		return none, err
	}
	var reach json.RawMessage
	if len(said.Reach) > 0 {
		if reach, err = json.Marshal(said.Reach); err != nil {
			return none, fmt.Errorf("writing what a program is left: %w", err)
		}
	}
	if _, err := s.spokenOf(ctx, said.ClientID, said.Word == identity.ProgramAllowed); err != nil {
		return none, err
	}
	var rest [][]string
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.d.Rules.Hold(ctx, said.TenantID); err != nil {
			return fmt.Errorf("holding the rule of a company: %w", err)
		}
		p, err := s.holdProgram(ctx, said.ClientID)
		if err != nil {
			return err
		}
		words, err := s.d.Words.Of(ctx, said.ClientID, said.TenantID)
		if err != nil {
			return fmt.Errorf("reading what was said of a program: %w", err)
		}
		was, had := words[said.TenantID]
		if p == nil {
			// A word on a program that is gone can still be taken back.
			if said.Word != "" || !had {
				return noProgram()
			}
			p = &known{ClientID: said.ClientID}
		}
		if p.KnownBy == identity.ProgramByRegistration {
			return notByName()
		}
		if p.TenantID != "" && p.TenantID != said.TenantID {
			return noProgram()
		}
		row := identity.ProgramWord{
			ProjectID: identity.ProjectOf(ctx).ID, TenantID: said.TenantID, ClientID: said.ClientID, Word: said.Word,
			Reach: reach, Note: said.Note, SetBy: byWhom(ctx), SetAtMs: s.now(),
		}
		rest, err = s.writeWord(ctx, row, was, said.ExpectedRevision, shown(*p, words[""]))
		return err
	})
	if err != nil {
		return none, err
	}
	if _, err := s.endRest(ctx, rest, identity.End{Why: endedProgramRefused, By: byWhom(ctx)}, said.Note); err != nil {
		return none, err
	}
	seen, err := s.companyPrograms(ctx, said.TenantID, []string{said.ClientID})
	if err != nil {
		return none, err
	}
	return seen[0], nil
}

// goodReach refuses a reach that names what is not there: a service of no such resource, or a scope the service has not.
// Each is named once. A service with no scopes named is left every scope it has. What the refusal repeats is only what
// the project itself has written.
func goodReach(reach []identity.ProgramReach, services []service) error {
	named := map[string]bool{}
	for _, one := range reach {
		at := slices.IndexFunc(services, func(s service) bool { return s.Resource == one.Resource })
		if at < 0 {
			return wordRefused("reach: it names a service that is not there")
		}
		if named[one.Resource] {
			return wordRefused("reach: the service " + one.Resource + " is named twice")
		}
		named[one.Resource] = true
		for i, scope := range one.Scopes {
			if !slices.ContainsFunc(services[at].Scopes, func(has identity.ServiceScope) bool { return has.Scope == scope }) {
				return wordRefused("reach: the service " + one.Resource + " has no such scope")
			}
			if slices.Contains(one.Scopes[:i], scope) {
				return wordRefused("reach: a scope of the service " + one.Resource + " is named twice")
			}
		}
	}
	return nil
}

// GrantsOfCompany lists what may act in a company, of one program or of one person, a page of it. What only the person
// may see is left out.
func (s *Service) GrantsOfCompany(ctx context.Context, tenantID string, of Which, cursor string, limit int) (grants []ShownGrant, next string, err error) {
	if tenantID == "" {
		return nil, "", errNoCompany
	}
	grants, next, err = s.pageOfGrants(ctx, of, []string{tenantID}, cursor, limit)
	if err != nil {
		return nil, "", err
	}
	onlyTheirs(grants)
	return grants, next, nil
}

// EndForCompany ends what may act in a company, for its admins or the staff: one grant, all of a program, all of a
// person, or all there is. It says how many. The people are told, with the reason, which the staff must give.
//
// More than five hundred are ended lot by lot, each in a transaction of its own: a call that is cut short has ended
// some, and ends the rest when it is sent again.
func (s *Service) EndForCompany(ctx context.Context, tenantID string, which Which, reason string) (int, error) {
	if tenantID == "" {
		return 0, errNoCompany
	}
	if thingsNamed(which) != 1 {
		return 0, whichMissing("name one grant, one program, one person, or all")
	}
	if reason == "" && identity.CallerOf(ctx).Staff {
		return 0, reasonMissing()
	}
	if err := goodReason(reason); err != nil {
		return 0, err
	}
	of := store.ProgramGrantsOf{ID: which.GrantID, TenantID: tenantID, ClientID: which.ClientID, UserID: which.UserID}
	return s.endNamed(ctx, of, identity.End{Why: endedByCompany, By: byWhom(ctx)}, reason)
}
