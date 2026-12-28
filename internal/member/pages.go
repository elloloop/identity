package member

import (
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

const (
	// pageMost is how many lines one page of a list has at most.
	pageMost = 500
	// wholeMost is how many lines a list has at most for whoever asks for no page of it.
	wholeMost = 1000
	// cursorMost is how long a cursor is at most. No list writes one as long.
	cursorMost = 200
)

// MembersAsked says which members of a company are asked for. Whatever is empty leaves out nobody.
type MembersAsked struct {
	TenantID string
	// Query is what their name begins with, or the address they belong by.
	Query  string
	Role   string
	Status string
	// Cursor is where the page before ended, and Limit how many to answer with. Without a limit it is everybody.
	Cursor string
	Limit  int
}

// InvitationsAsked says which invitations of a company are asked for. Whatever is empty leaves out none.
type InvitationsAsked struct {
	TenantID string
	// Query is what the address begins with.
	Query string
	// Status is what an invitation is now, so one that ran out is "expired" and not "pending".
	Status string
	// Cursor is where the page before ended, and Limit how many to answer with. Without a limit it is all of them.
	Cursor string
	Limit  int
}

// ListMembers returns who is in a company, the longest there first, with the one address each belongs by and nothing
// else of theirs, and the cursor of the next page, empty at the end.
//
// Where the project shows nobody's address, none is searched either: whoever tries one beginning after another would
// read it from who is found.
func (s *Service) ListMembers(ctx context.Context, p MembersAsked) (members []store.ListedMember, next string, err error) {
	afterMs, afterID, err := readCursor(p.Cursor)
	if err != nil {
		return nil, "", err
	}
	if !storable(p.Query, p.Role, p.Status) { // Nobody has such a name, role or status.
		return nil, "", nil
	}
	project := identity.ProjectOf(ctx)
	members, err = s.d.Memberships.Page(ctx, project.ID, p.TenantID, store.MemberFilter{
		Query: strings.TrimSpace(p.Query), ByAddress: project.Ways.AddressesListed, Role: p.Role, Status: p.Status,
		AfterMs: afterMs, AfterID: afterID, Limit: toRead(p.Limit),
	})
	if err != nil {
		return nil, "", fmt.Errorf("listing the members of a company: %w", err)
	}
	members, more, err := cutPage(members, p.Limit)
	if err != nil {
		return nil, "", err
	}
	for i := range members {
		members[i].Member = asListed(members[i].Member, project.Ways.AddressesListed)
	}
	if more {
		last := members[len(members)-1]
		next = writeCursor(last.CreatedAtMs, last.ID)
	}
	return members, next, nil
}

// ListInvitations returns a company's invitations, the newest first, and the cursor of the next page, empty at the
// end. One that ran out says so. No token and no digest of one is among them.
func (s *Service) ListInvitations(ctx context.Context, p InvitationsAsked) (invitations []identity.TenantInvitation, next string, err error) {
	beforeMs, beforeID, err := readCursor(p.Cursor)
	if err != nil {
		return nil, "", err
	}
	if !storable(p.Query, p.Status) { // No invitation has such an address or status.
		return nil, "", nil
	}
	now, query := s.now(), strings.TrimSpace(p.Query)
	if strings.Contains(query, "@") {
		query = emailaddr.Canonicalize(query) // As invitations keep theirs, so an address is found however it is typed.
	}
	invitations, err = s.d.TenantInvitations.Page(ctx, identity.ProjectOf(ctx).ID, p.TenantID, store.InvitationFilter{
		Query: query, Status: p.Status, NowMs: now,
		BeforeMs: beforeMs, BeforeID: beforeID, Limit: toRead(p.Limit),
	})
	if err != nil {
		return nil, "", fmt.Errorf("reading the invitations of a company: %w", err)
	}
	invitations, more, err := cutPage(invitations, p.Limit)
	if err != nil {
		return nil, "", err
	}
	for i, inv := range invitations {
		// By the clock the filter went by, so nothing that was asked for as pending is shown as expired.
		invitations[i].Status, invitations[i].TokenHash = statusAt(inv, now), ""
	}
	if more {
		last := invitations[len(invitations)-1]
		next = writeCursor(last.CreatedAtMs, last.ID)
	}
	return invitations, next, nil
}

// toRead is how many rows a list reads for a limit: one more than it answers with, which says whether there are more.
func toRead(limit int) int {
	if limit <= 0 {
		return wholeMost + 1
	}
	return min(limit, pageMost) + 1
}

// cutPage leaves of the rows that were read for a limit those that are answered, and says whether there are more.
// Whoever asked for no page is refused where there are, as they would take a part for the whole.
func cutPage[T any](rows []T, limit int) (page []T, more bool, err error) {
	most := toRead(limit) - 1
	switch {
	case len(rows) <= most:
		return rows, false, nil
	case limit <= 0:
		return nil, false, identity.Refuse(connect.CodeFailedPrecondition, refusal.AskForPages,
			"This list is too long for one answer. Ask for it in pages, with limit and cursor.")
	}
	return rows[:most], true, nil
}

// writeCursor keeps the place in a list that is ordered by a time and an id. A cursor grants nothing: it says where to
// go on, and the list it is used in decides what is read.
func writeCursor(atMs int64, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(atMs, 10) + "." + id))
}

// readCursor reads what writeCursor wrote, and refuses everything else. An empty one is the beginning.
func readCursor(cursor string) (atMs int64, id string, err error) {
	if cursor == "" {
		return 0, "", nil
	}
	refused := identity.Refuse(connect.CodeInvalidArgument, refusal.TenantCursorInvalid, "cursor is not one this list gave")
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(cursor) > cursorMost {
		return 0, "", refused
	}
	at, id, _ := strings.Cut(string(raw), ".")
	atMs, err = strconv.ParseInt(at, 10, 64)
	if err != nil || atMs < 0 || id == "" || !storable(id) || writeCursor(atMs, id) != cursor {
		return 0, "", refused
	}
	return atMs, id, nil
}

// storable says whether the database takes texts as arguments. It refuses one that is not UTF-8 or holds a NUL.
func storable(texts ...string) bool {
	for _, text := range texts {
		if !utf8.ValidString(text) || strings.Contains(text, "\x00") {
			return false
		}
	}
	return true
}
