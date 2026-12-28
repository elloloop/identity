package grant

import (
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// mostInALot is how many grants one transaction ends where there is no telling how many there are.
const mostInALot = 500

// in returns the context of the project that a call of the console or of the staff names. Empty is the one it has.
func (s *Service) in(ctx context.Context, projectID string) (context.Context, error) {
	if projectID == "" || projectID == identity.ProjectOf(ctx).ID {
		return ctx, nil
	}
	turned, err := s.d.Projects.With(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("turning to a project: %w", err)
	}
	return turned, nil
}

// OfProject lists the programs of a project: those that made themselves known, its apps that act somewhere, and those
// the staff said something of. search is a part of the name, the host or the client id. In the order of the client ids.
func (s *Service) OfProject(ctx context.Context, projectID, search, cursor string, limit int) (programs []ProjectProgram, next string, err error) {
	ctx, err = s.in(ctx, projectID)
	if err != nil {
		return nil, "", err
	}
	after, err := afterID(cursor)
	if err != nil {
		return nil, "", err
	}
	if !isText(search) {
		return nil, "", nil
	}
	limit = pageOf(limit)
	ids, err := s.d.Programs.Page(ctx, search, after, limit+1)
	if err != nil {
		return nil, "", fmt.Errorf("reading a page of programs: %w", err)
	}
	if len(ids) > limit {
		ids = ids[:limit]
		next = writeCursor(0, ids[limit-1])
	}
	programs, err = s.projectPrograms(ctx, ids)
	if err != nil {
		return nil, "", err
	}
	return programs, next, nil
}

// afterID reads the cursor of a list of programs, which is in the order of their ids and of nothing else.
func afterID(cursor string) (string, error) {
	atMs, id, err := readCursor(cursor)
	if err != nil {
		return "", err
	}
	if atMs != 0 {
		return "", cursorRefused()
	}
	return id, nil
}

// projectPrograms reads everything the staff are shown of some programs, in the order they are given in.
func (s *Service) projectPrograms(ctx context.Context, clientIDs []string) ([]ProjectProgram, error) {
	programs, err := s.programs(ctx, clientIDs)
	if err != nil {
		return nil, err
	}
	rows, err := s.d.Programs.Some(ctx, clientIDs)
	if err != nil {
		return nil, fmt.Errorf("reading programs: %w", err)
	}
	words, err := s.d.Words.Some(ctx, "", clientIDs)
	if err != nil {
		return nil, fmt.Errorf("reading what the staff said of programs: %w", err)
	}
	counts, err := s.d.Grants.Counts(ctx, "", clientIDs)
	if err != nil {
		return nil, fmt.Errorf("counting what programs were given: %w", err)
	}
	seen := make([]ProjectProgram, 0, len(clientIDs))
	for _, id := range clientIDs {
		p, there := programs[id]
		if !there {
			p = known{ClientID: id}
		}
		count := counts[id]
		one := ProjectProgram{
			Program: shown(p, words[id]), People: count.People, Tenants: count.Tenants,
			FirstSeenAtMs: rows[id].FirstSeenAtMs, LastUsedAtMs: max(rows[id].LastUsedAtMs, count.LastUsedAtMs),
		}
		if word, said := words[id]; said {
			one.Said = &word
		}
		if one.Program.Vouched && p.Name != "" && p.Name != one.Program.Name {
			one.CallsItself = p.Name
		}
		seen = append(seen, one)
	}
	return seen, nil
}

// SetForProject writes, or takes back, what the staff of a project say of one program. Vouched, people are shown the
// name and the mark that the staff give it, without the warning that its name is its own word. Refused, it acts for
// nobody from that moment, and its people are told why.
//
// A word that already stands is written no second time, and what a refusal has left live is ended.
func (s *Service) SetForProject(ctx context.Context, projectID string, said SaidByProject) (ProjectProgram, error) {
	var none ProjectProgram
	switch said.Word {
	case "", identity.ProgramVouched:
	case identity.ProgramRefused:
		if said.Reason == "" {
			return none, reasonMissing()
		}
	default:
		return none, wordRefused("the word is to vouch for the program, to refuse it, or empty to take a word back")
	}
	if (said.Name != "" || said.LogoURL != "") && said.Word != identity.ProgramVouched {
		return none, wordRefused("a name and a mark go only with vouching for a program")
	}
	if said.Name != "" && !plainText(said.Name, mostNameRunes, false) {
		return none, wordRefused("the name is not one that can be shown")
	}
	if err := goodReason(said.Reason); err != nil {
		return none, err
	}
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return none, err
	}
	if said.LogoURL != "" && markOf(said.LogoURL, identity.ProjectOf(ctx).Look.LogoHosts) == "" {
		return none, identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramMarkInvalid,
			"the mark is not an https address on a host that the project takes marks from")
	}
	if _, err := s.spokenOf(ctx, said.ClientID, said.Word == identity.ProgramVouched); err != nil {
		return none, err
	}
	var rest [][]string
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if err := s.lockProgram(ctx, said.ClientID); err != nil {
			return err
		}
		p, err := s.program(ctx, said.ClientID)
		if err != nil {
			return err
		}
		words, err := s.d.Words.Of(ctx, said.ClientID)
		if err != nil {
			return fmt.Errorf("reading what was said of a program: %w", err)
		}
		was, had := words[""]
		if p == nil {
			// A word on a program that is gone can still be taken back.
			if said.Word != "" || !had {
				return noProgram()
			}
			p = &known{ClientID: said.ClientID}
		}
		if said.Word == identity.ProgramVouched && p.KnownBy == identity.ProgramByRegistration {
			return notByName()
		}
		row := identity.ProgramWord{
			ProjectID: identity.ProjectOf(ctx).ID, ClientID: said.ClientID, Word: said.Word, Name: said.Name,
			LogoURL: said.LogoURL, Note: said.Reason, SetBy: byWhom(ctx), SetAtMs: s.now(),
		}
		rest, err = s.writeWord(ctx, row, was, said.ExpectedRevision, shown(*p, row))
		return err
	})
	if err != nil {
		return none, err
	}
	if _, err := s.endRest(ctx, rest, identity.End{Why: endedProgramRefused, By: byWhom(ctx)}, said.Reason); err != nil {
		return none, err
	}
	seen, err := s.projectPrograms(ctx, []string{said.ClientID})
	if err != nil {
		return none, err
	}
	return seen[0], nil
}

// spokenOf returns the program that a word is to be said of, or nil where there is none. One with an address is read
// there first where it is not known yet or the word lets it in, if programs are on and known that way. Refusing one that
// is known needs no answer from its host.
func (s *Service) spokenOf(ctx context.Context, clientID string, letsIn bool) (*known, error) {
	if !canBeID(clientID) {
		return nil, noProgram()
	}
	p, err := s.program(ctx, clientID)
	if err != nil {
		return nil, err
	}
	ways := identity.ProjectOf(ctx).Ways.Programs
	if !document.IsAddress(clientID) || (p != nil && !letsIn) ||
		!ways.On || !slices.Contains(ways.KnownBy, identity.ProgramByAddress) {
		return p, nil
	}
	return s.meet(ctx, clientID, identity.CallerOf(ctx).Network)
}

// writeWord writes a word over the one that was read, in the caller's transaction, and tells who asked. A refusal ends
// the first lot of what it shuts out there, and returns the lots that are left. was is the zero word where there is none,
// and read the revision that whoever writes has read.
func (s *Service) writeWord(ctx context.Context, row, was identity.ProgramWord, read int64, p ShownProgram) ([][]string, error) {
	same, err := sameWord(row, was)
	if err != nil {
		return nil, err
	}
	if !same {
		if read != was.Revision {
			return nil, wordStale()
		}
		var written bool
		if row.Word == "" {
			written, err = s.d.Words.Delete(ctx, row.TenantID, row.ClientID, read)
		} else {
			written, err = s.d.Words.Put(ctx, row, read)
		}
		if err != nil {
			return nil, fmt.Errorf("writing what is said of a program: %w", err)
		}
		if !written {
			return nil, wordStale()
		}
		// The staff's vouching answers nobody: whoever asked, asked their company.
		var asked []identity.ProgramAsk
		if row.Word == identity.ProgramRefused || row.Word == identity.ProgramAllowed {
			if asked, err = s.d.Asks.Answer(ctx, row.TenantID, row.ClientID); err != nil {
				return nil, fmt.Errorf("answering who asked for a program: %w", err)
			}
		}
		if err := s.noteWord(ctx, row, was.Word, p, asked); err != nil {
			return nil, err
		}
	}
	if row.Word != identity.ProgramRefused {
		return nil, nil
	}
	of := store.ProgramGrantsOf{TenantID: row.TenantID, ClientID: row.ClientID}
	_, rest, err := s.endFirst(ctx, of, identity.End{Why: endedProgramRefused, By: row.SetBy}, row.Note)
	return rest, err
}

// sameWord says whether a word says what the one that stands says, whoever wrote it and whenever.
func sameWord(a, b identity.ProgramWord) (bool, error) {
	if a.Word != b.Word || a.Word == "" {
		return a.Word == b.Word, nil
	}
	ofA, err := readReach(a.Reach)
	if err != nil {
		return false, err
	}
	ofB, err := readReach(b.Reach)
	if err != nil {
		return false, err
	}
	reach := slices.EqualFunc(ofA, ofB, func(x, y identity.ProgramReach) bool {
		return x.Resource == y.Resource && slices.Equal(x.Scopes, y.Scopes)
	})
	return reach && a.Note == b.Note && a.Name == b.Name && a.LogoURL == b.LogoURL, nil
}

// lockProgram keeps everybody who writes a yes for a program waiting until the transaction ends.
func (s *Service) lockProgram(ctx context.Context, clientID string) error {
	var err error
	switch {
	case !canBeID(clientID):
	case hasRow(clientID):
		_, err = s.d.Programs.Lock(ctx, clientID)
	default:
		_, err = s.d.Clients.Lock(ctx, clientID)
	}
	if err != nil {
		return fmt.Errorf("locking a program: %w", err)
	}
	return nil
}

// EndForProject ends what programs may do anywhere in a project, for its staff: one grant, all of a program, or all of
// a person. It says how many. The people are told, with the reason.
func (s *Service) EndForProject(ctx context.Context, projectID string, which Which, reason string) (int, error) {
	if which.All || thingsNamed(which) != 1 {
		return 0, whichMissing("name one grant, one program or one person")
	}
	if reason == "" {
		return 0, reasonMissing()
	}
	if err := goodReason(reason); err != nil {
		return 0, err
	}
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return 0, err
	}
	of := store.ProgramGrantsOf{ID: which.GrantID, ClientID: which.ClientID, UserID: which.UserID}
	return s.endNamed(ctx, of, identity.End{Why: endedByProject, By: byWhom(ctx)}, reason)
}

// thingsNamed is how many of the ways to say which grants are meant were used.
func thingsNamed(which Which) int {
	named := 0
	for _, is := range []bool{which.GrantID != "", which.ClientID != "", which.UserID != "", which.All} {
		if is {
			named++
		}
	}
	return named
}

// endNamed ends what of names, for whoever runs a company or the project, and says how many. With one grant named it is
// refused where there is no such grant there. More than one lot is ended lot by lot, so a call that is cut short has
// ended some, and ends the rest when it is sent again.
func (s *Service) endNamed(ctx context.Context, of store.ProgramGrantsOf, end identity.End, reason string) (int, error) {
	if !isText(of.ID) || !isText(of.UserID) || !isText(of.ClientID) {
		return 0, grantUnknown()
	}
	var ended int
	var rest [][]string
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		rest = nil
		if of.UserID != "" {
			if _, err := s.d.Holds.HoldAccount(ctx, of.UserID); err != nil {
				return fmt.Errorf("holding the account whose programs are ended: %w", err)
			}
		}
		if of.TenantID != "" {
			if _, err := s.d.Rules.Hold(ctx, of.TenantID); err != nil {
				return fmt.Errorf("holding the rule of a company: %w", err)
			}
		}
		if of.ID == "" {
			var err error
			ended, rest, err = s.endFirst(ctx, of, end, reason)
			return err
		}
		one, err := s.endThese(ctx, of, end, reason)
		if err != nil {
			return err
		}
		if len(one) == 0 {
			return grantUnknown()
		}
		ended = len(one)
		return nil
	})
	if err != nil {
		return 0, err
	}
	more, err := s.endRest(ctx, rest, end, reason)
	return ended + more, err
}

// endFirst ends, in the caller's transaction, what was asked for and the first lot of the grants that of names. It says
// how many grants it ended, and returns the lots that are left.
func (s *Service) endFirst(ctx context.Context, of store.ProgramGrantsOf, end identity.End, reason string) (int, [][]string, error) {
	if _, err := s.d.Requests.End(ctx, of, s.now()); err != nil {
		return 0, nil, fmt.Errorf("ending what programs asked for: %w", err)
	}
	lots, err := s.lotsOf(ctx, of)
	if err != nil || len(lots) == 0 {
		return 0, nil, err
	}
	ended, err := s.endEach(ctx, lots[0], end, reason)
	if err != nil {
		return 0, nil, err
	}
	return len(ended), lots[1:], nil
}

// endRest ends the lots one after another, each in a transaction of its own, and says how many grants it ended.
func (s *Service) endRest(ctx context.Context, lots [][]string, end identity.End, reason string) (int, error) {
	count := 0
	for _, lot := range lots {
		ended, err := s.endEach(ctx, lot, end, reason)
		if err != nil {
			return count, fmt.Errorf("ending a further lot of what programs were given: %w", err)
		}
		count += len(ended)
	}
	return count, nil
}

// lotsOf returns the ids of the live grants that of names, in lots of mostInALot. What one person gave one program is in
// one lot, so that they are told of it once, even where that makes a lot larger.
func (s *Service) lotsOf(ctx context.Context, of store.ProgramGrantsOf) ([][]string, error) {
	type holder struct{ userID, clientID string }
	var holders []holder
	held := map[holder][]string{}
	var beforeMs int64
	var beforeID string
	for {
		rows, err := s.d.Grants.Page(ctx, of, nil, beforeMs, beforeID, mostInALot)
		if err != nil {
			return nil, fmt.Errorf("reading what programs were given: %w", err)
		}
		for _, row := range rows {
			by := holder{row.UserID, row.ClientID}
			if _, seen := held[by]; !seen {
				holders = append(holders, by)
			}
			held[by] = append(held[by], row.ID)
		}
		if len(rows) < mostInALot {
			break
		}
		last := rows[len(rows)-1]
		beforeMs, beforeID = last.MadeAtMs, last.ID
	}
	var lots [][]string
	var lot []string
	for _, by := range holders {
		if len(lot) > 0 && len(lot)+len(held[by]) > mostInALot {
			lots, lot = append(lots, lot), nil
		}
		lot = append(lot, held[by]...)
	}
	if len(lot) > 0 {
		lots = append(lots, lot)
	}
	return lots, nil
}

// goodReason refuses a reason that a page or a mail could not show. None at all is for the caller to judge.
func goodReason(reason string) error {
	if reason != "" && !plainText(reason, mostNoteRunes, true) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramNoteInvalid,
			"a reason is plain text of at most 500 characters")
	}
	return nil
}

func reasonMissing() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramReasonMissing, "say why")
}

func whichMissing(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramWhichMissing, say)
}

func wordRefused(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramWordInvalid, say)
}

func wordStale() error {
	return identity.Refuse(connect.CodeAborted, refusal.ProgramWordStale,
		"somebody else has said something of this program since it was read")
}

func noProgram() error {
	return identity.Refuse(connect.CodeNotFound, refusal.ProgramUnknown, "there is no such program")
}

func notByName() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramWordNotByName,
		"a program that registered itself has another id every time, so no word on it would last")
}

func grantUnknown() error {
	return identity.Refuse(connect.CodeNotFound, refusal.ProgramGrantUnknown, "there is no such grant here")
}
