package directory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/scim"
)

// resource is a person as their directory is answered: in its own words, as it last said them. It never shows what
// the account holds, so a directory does not learn that a person goes by another name or address here. Only that a
// person suspended them it is told beside its own word (allShown).
//
// The id is the one the directory was given when it first sent the person, never the account's, and it stays when the
// person's account changes. What waits for an admin is answered as done, as a directory that hears otherwise sends the
// same again and again.
//
// digests says that the project keeps only a digest of work addresses. Then no address is answered, and never the
// digest: it would be a name for a person outside this service. The user name is the external id instead, or the id
// where there is none.
func resource(p identity.DirectoryHuman, digests bool) scim.User {
	u := scim.User{
		ID: p.ID, ExternalID: p.ExternalID, UserName: p.UserName, Email: lastAddress(p),
		GivenName: p.GivenName, FamilyName: p.FamilyName, Active: p.Active, UpdatedAt: time.UnixMilli(p.UpdatedAtMs),
	}
	if digests {
		u.Email, u.UserName = "", cmp.Or(p.ExternalID, p.ID)
	}
	return u
}

// one answers one person of a directory. An id of another directory's is answered as one that never was, and so is
// somebody whose delete waits for an admin.
func (s *Service) one(ctx context.Context, tenantID, id string) (scim.User, error) {
	row, err := s.there(ctx, tenantID, id)
	if err != nil {
		return scim.User{}, err
	}
	return s.shown(ctx, row)
}

// shown is one person as their directory is answered.
func (s *Service) shown(ctx context.Context, row identity.DirectoryHuman) (scim.User, error) {
	people, err := s.allShown(ctx, row.TenantID, []identity.DirectoryHuman{row})
	if err != nil {
		return scim.User{}, err
	}
	return people[0], nil
}

// allShown is people of one directory as it is answered. Whom a person suspended is not active, whatever the directory
// said: only a person lets them back in, so its own word about them does not hold, and the company sees that where it
// keeps its people. In the row that word stays, and holds again once somebody lets them back in.
func (s *Service) allShown(ctx context.Context, tenantID string, rows []identity.DirectoryHuman) ([]scim.User, error) {
	kept, err := s.people.KeptOut(ctx, tenantID, rows)
	if err != nil {
		return nil, fmt.Errorf("reading whom a person suspended: %w", err)
	}
	digests, people := digestsOf(ctx), make([]scim.User, len(rows))
	for i, row := range rows {
		people[i] = resource(row, digests)
		people[i].Active = row.Active && !slices.Contains(kept, row.UserID)
	}
	return people, nil
}

// list answers the people of one directory, oldest id first, or those that match what it looks for, and how many
// there are of them. A directory looks somebody up by their name before it sends them, and an empty answer is what
// makes it send them.
func (s *Service) list(ctx context.Context, tenantID string, f scim.ListFilter) ([]scim.User, int, error) {
	match, err := s.matchOf(ctx, f)
	if err != nil {
		return nil, 0, err
	}
	total, err := s.people.Count(ctx, tenantID, match)
	if err != nil {
		return nil, 0, fmt.Errorf("counting the people of a directory: %w", err)
	}
	if f.Count == 0 {
		return nil, total, nil
	}
	rows, err := s.people.List(ctx, tenantID, match, f.StartIndex-1, f.Count)
	if err != nil {
		return nil, 0, fmt.Errorf("reading the people of a directory: %w", err)
	}
	people, err := s.allShown(ctx, tenantID, rows)
	return people, total, err
}

// matchOf turns what a directory looks for into what its rows are compared with. It is nil, which is everybody, where
// it looks for nothing in particular, and empty, which is nobody, where it looks for an empty value.
//
// A user name is looked for as an address too: a directory whose user name is not the mail address looks people up by
// either. One that is no address is no error, as directories test a connection with a name that nobody can have.
func (s *Service) matchOf(ctx context.Context, f scim.ListFilter) (*store.PeopleMatch, error) {
	if !f.Filtered {
		return nil, nil //nolint:nilnil // Nil is "everybody", which is an answer.
	}
	if !allStorable([]string{f.UserName, f.ExternalID}) {
		return &store.PeopleMatch{}, nil
	}
	match := &store.PeopleMatch{UserName: f.UserName, ExternalID: f.ExternalID}
	typed := cmp.Or(f.Email, f.UserName)
	if typed == "" {
		return match, nil
	}
	_, forms, err := s.addressTyped(ctx, typed)
	var refused *identity.Refusal
	switch {
	case errors.As(err, &refused):
		return match, nil
	case err != nil:
		return nil, err
	}
	match.Addresses = forms
	return match, nil
}

// mostWord is how many characters the id has at most that a directory knows a person by, and their user name. The
// longest address is as long.
const mostWord = 320

// usable refuses the words of a person that are kept as they were sent, where a row cannot keep them. A directory that
// is told so shows it to its admin; one that is answered with a fault of ours would send them for ever.
func (m said) usable() error {
	for _, word := range []*string{m.externalID, m.userName} {
		if word != nil && !oneLine(*word, mostWord) {
			return identity.Refuse(connect.CodeInvalidArgument, refusal.DirectoryNameUnusable,
				"The id or the user name of this person is too long or holds characters that cannot be shown.")
		}
	}
	return nil
}

// oneLine says whether a word is one line of text with at most so many characters.
func oneLine(word string, most int) bool {
	return utf8.ValidString(word) && utf8.RuneCountInString(word) <= most && !strings.ContainsFunc(word, func(r rune) bool {
		return unicode.In(r, unicode.Cc, unicode.Zl, unicode.Zp)
	})
}

// storable says whether the database can hold a text at all. What it cannot hold is the id of nobody and nothing.
func storable(text string) bool { return utf8.ValidString(text) && !strings.ContainsRune(text, 0) }

func allStorable(texts []string) bool {
	return !slices.ContainsFunc(texts, func(text string) bool { return !storable(text) })
}

// digestsOf says whether the project of the context keeps only a digest of work addresses.
func digestsOf(ctx context.Context) bool {
	return identity.ProjectOf(ctx).Ways.AddressesKept == "digest_of_work"
}

// answered turns why a message was refused into what SCIM says for it, and keeps the reason in the log. The directory
// is shown the refusal's own sentence, which its admin reads in the directory's list of failures. Of an address that
// somebody has it is told in the provider's words alone.
//
// Anything that is no refusal is a fault of ours: it is logged here once, the provider answers it with 500 and says
// nothing of it, and the directory sends the message again.
func (s *Service) answered(ctx context.Context, tenantID string, err error) error {
	if err == nil {
		return nil
	}
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		if says := saidInSCIM(refused.Code); says != nil {
			refusal.Log(ctx, s.logger, refusal.MsgRPC, refused.Reason,
				refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.TenantID(tenantID))
			return fmt.Errorf("%w: %s", says, refused.Say)
		}
	}
	observability.LoggerFor(ctx, s.logger).Error("directory_message_failed",
		refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.TenantID(tenantID), zap.Error(err))
	observability.MarkFaultLogged(ctx, "internal", err)
	return err
}

// saidInSCIM is what SCIM says for a refusal with this code, or nil where a directory's message is never refused with
// it, which makes it a fault.
func saidInSCIM(code connect.Code) error {
	switch code {
	case connect.CodeUnauthenticated:
		return scim.ErrUnauthenticated
	case connect.CodeNotFound:
		return scim.ErrNotFound
	case connect.CodeAlreadyExists:
		return scim.ErrConflict
	case connect.CodeInvalidArgument:
		return scim.ErrInvalidValue
	case connect.CodePermissionDenied, connect.CodeFailedPrecondition:
		return scim.ErrForbidden
	case connect.CodeAborted:
		return scim.ErrChanged
	case connect.CodeResourceExhausted:
		return scim.ErrTooMany
	}
	return nil
}
