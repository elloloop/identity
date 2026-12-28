package grant

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// mostIDRunes is the most characters a client id has, whichever way its program is known.
const mostIDRunes = 512

// Why there is no program that acts for people behind a client id, for the log. Whoever sent it learns none of them.
const (
	whyNoProgram   = "program_unknown"
	whyAppOff      = "app_turned_off"
	whyActsNowhere = "app_acts_nowhere"
)

// program returns a program by its client id, as it is known already, or nil where there is none that may act for
// people. It asks nobody outside: a program known by its address is what was read of it last. Only authorize and meet
// have an address read again.
//
// The empty id is that of a token made by hand, and gives the zero value. Whoever takes an id from a program refuses an
// empty one before.
func (s *Service) program(ctx context.Context, clientID string) (*known, error) {
	p, _, err := s.programOrWhy(ctx, clientID)
	return p, err
}

// programOrWhy is program that says why there is none, for whoever writes that into the log.
func (s *Service) programOrWhy(ctx context.Context, clientID string) (p *known, why string, err error) {
	return s.readKnown(ctx, clientID, s.d.Programs.Get, s.d.Clients.Get)
}

// holdProgram is program with its row kept from changing until the transaction ends, so that nobody is let in by what a
// program was before it was refused or removed.
func (s *Service) holdProgram(ctx context.Context, clientID string) (*known, error) {
	p, _, err := s.readKnown(ctx, clientID, s.d.Programs.Hold, s.d.Clients.Hold)
	return p, err
}

// readKnown is programOrWhy with the two readings it is made of. An app's own row is read after its client's, as whoever
// changes an app locks the client first.
func (s *Service) readKnown(
	ctx context.Context, clientID string,
	program func(ctx context.Context, clientID string) (*identity.Program, error),
	client func(ctx context.Context, id string) (*store.OIDCClient, error),
) (p *known, why string, err error) {
	switch {
	case clientID == "":
		return &known{}, "", nil
	case !canBeID(clientID):
		return nil, whyNoProgram, nil
	case hasRow(clientID):
		row, err := program(ctx, clientID)
		if err != nil {
			return nil, "", fmt.Errorf("reading a program: %w", err)
		}
		if row == nil {
			return nil, whyNoProgram, nil
		}
		found := ofProgram(*row)
		return &found, "", nil
	}
	row, err := client(ctx, clientID)
	if err != nil {
		return nil, "", fmt.Errorf("reading the client of an app: %w", err)
	}
	if row == nil {
		return nil, whyNoProgram, nil
	}
	if row.Disabled {
		return nil, whyAppOff, nil
	}
	app, err := s.d.Apps.Get(ctx, clientID)
	if err != nil {
		return nil, "", fmt.Errorf("reading an app: %w", err)
	}
	if app == nil {
		return nil, whyNoProgram, nil
	}
	found, err := ofApp(*row, *app, identity.ProjectOf(ctx).Look.LogoHosts)
	if err != nil {
		return nil, "", err
	}
	if len(found.ActsAt) == 0 {
		return nil, whyActsNowhere, nil
	}
	return &found, "", nil
}

// canBeID says whether a text can be the id of a program at all. Anybody may send one, so any other is not looked up.
func canBeID(clientID string) bool {
	return clientID != "" && isText(clientID) && utf8.RuneCountInString(clientID) <= mostIDRunes
}

// isText says whether a table can hold what a stranger sent. One that cannot would be read as a fault of ours there.
func isText(sent string) bool { return utf8.ValidString(sent) && !strings.ContainsRune(sent, 0) }

// hasRow says whether a client id is one of a program with a row of its own, and not an app's.
func hasRow(clientID string) bool {
	return document.IsAddress(clientID) || strings.HasPrefix(clientID, identity.RegisteredProgramPrefix)
}

// programs is program for several at once, by client id. Those there are none of are left out.
func (s *Service) programs(ctx context.Context, clientIDs []string) (map[string]known, error) {
	var rows, apps []string
	for _, id := range clientIDs {
		switch {
		case !canBeID(id):
		case hasRow(id):
			rows = append(rows, id)
		default:
			apps = append(apps, id)
		}
	}
	found := make(map[string]known, len(clientIDs))
	if len(rows) > 0 {
		there, err := s.d.Programs.Some(ctx, rows)
		if err != nil {
			return nil, fmt.Errorf("reading programs: %w", err)
		}
		for id, row := range there {
			found[id] = ofProgram(row)
		}
	}
	if len(apps) == 0 {
		return found, nil
	}
	clients, err := s.d.Clients.Some(ctx, apps)
	if err != nil {
		return nil, fmt.Errorf("reading the clients of apps: %w", err)
	}
	owned, err := s.d.Apps.Some(ctx, apps)
	if err != nil {
		return nil, fmt.Errorf("reading apps: %w", err)
	}
	marks := identity.ProjectOf(ctx).Look.LogoHosts
	for _, client := range clients {
		at := slices.IndexFunc(owned, func(app identity.App) bool { return app.ClientID == client.ID })
		if client.Disabled || at < 0 {
			continue
		}
		p, err := ofApp(client, owned[at], marks)
		if err != nil {
			return nil, err
		}
		if len(p.ActsAt) > 0 {
			found[client.ID] = p
		}
	}
	return found, nil
}

// ofProgram reads a row of programs.
func ofProgram(p identity.Program) known {
	return known{
		ClientID: p.ClientID, KnownBy: p.KnownBy, Name: p.Name, Host: p.Host, RedirectURIs: p.RedirectURIs,
		AuthMethod: p.AuthMethod, Keys: p.Keys, KeysURL: p.KeysURL, ShowsCodes: p.ShowsCodes,
	}
}

// ofApp reads an app as a program. It keeps a secret, or proves nothing, and never signs a word of its own; the page
// says whose app it is. An app has a browser, so it shows no code.
//
// marks are the hosts that the project takes marks from now: one it took off its list since is not shown.
func ofApp(client store.OIDCClient, app identity.App, marks []string) (known, error) {
	reach, err := readReach(app.ActsAt)
	if err != nil {
		return known{}, fmt.Errorf("reading an app that acts for people: %w", err)
	}
	p := known{
		ClientID: client.ID, KnownBy: identity.ProgramByApp, Name: client.Name, LogoURL: markOf(app.LogoURL, marks),
		TenantID: app.TenantID, ActsAt: reach, RedirectURIs: client.RedirectURIs, AuthMethod: AuthNone,
	}
	if client.Confidential() {
		p.AuthMethod, p.SecretHash = AuthSecret, client.SecretHash
	}
	return p, nil
}

// markOf is the address of a mark where it is https and on one of the hosts, and empty otherwise.
func markOf(address string, hosts []string) string {
	at, err := url.Parse(address)
	if err != nil || at.Scheme != "https" || !slices.Contains(hosts, strings.ToLower(at.Host)) {
		return ""
	}
	return address
}

// meet returns a program that asks for something now. One that comes with an address is read there first where that is
// due, and is kept from then on. The host is asked before any transaction begins.
//
// While its host does not answer, what was read last counts for a day more, and the host is asked again every five
// minutes. An answer that is no document any more ends that at once: a program that was taken down is taken down.
//
// The caller has seen before that programs are on and that this way to be known is taken, so that nobody has this
// service call an address for nothing.
func (s *Service) meet(ctx context.Context, clientID, network string) (*known, error) {
	if !document.IsAddress(clientID) {
		return s.program(ctx, clientID)
	}
	address, err := document.ReadAddress(clientID)
	if err != nil {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramAddressInvalid,
			"The client id is an address that no program can be known by.")
	}
	row, err := s.d.Programs.Get(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("reading a program: %w", err)
	}
	if row != nil && s.now() < row.GoodUntilMs {
		p := ofProgram(*row)
		return &p, nil
	}
	says, goodMs, err := s.d.Documents.Document(ctx, address)
	switch {
	case err == nil:
	case ctx.Err() != nil:
		// Whoever asked went away, which says nothing of the program.
		return nil, fmt.Errorf("reading the document of a program: %w", err)
	case errors.Is(err, document.ErrSilent):
		return s.whileSilent(ctx, row)
	default:
		if row != nil {
			if err := s.putOutOfTime(ctx, *row); err != nil {
				return nil, err
			}
		}
		return nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramDocumentInvalid,
			"The program's own address does not say who the program is.").Of(identity.Whom{Why: err.Error()})
	}
	now := s.now()
	met := identity.Program{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: clientID, KnownBy: identity.ProgramByAddress,
		Name: says.Name, Host: says.Host, RedirectURIs: append([]string{}, says.RedirectURIs...), AuthMethod: says.AuthMethod,
		Keys: says.Keys, KeysURL: says.KeysURL, ShowsCodes: says.ShowsCodes,
		ReadAtMs: now, GoodUntilMs: now + goodMs, FirstSeenAtMs: now, FirstSeenFrom: network,
	}
	if err := s.d.Programs.Put(ctx, met); err != nil {
		return nil, fmt.Errorf("writing down a program: %w", err)
	}
	p := ofProgram(met)
	return &p, nil
}

// whileSilent returns what was read of a program last, for as long as that counts while its host gives no answer.
//
// What putOutOfTime put aside does not come back by it: the last thing that host said was that there is no such program.
func (s *Service) whileSilent(ctx context.Context, row *identity.Program) (*known, error) {
	silent := identity.Refuse(connect.CodeUnavailable, refusal.ProgramSilent,
		"The program's own address does not answer at the moment. Try again in a few minutes.")
	if row == nil || row.GoodUntilMs == 0 {
		return nil, silent
	}
	now := s.now()
	until, err := s.d.Programs.Silent(ctx, row.ClientID, now, silentAgainMs, silentMostMs)
	if err != nil {
		return nil, fmt.Errorf("noting that the host of a program is silent: %w", err)
	}
	if until <= now {
		return nil, silent
	}
	p := ofProgram(*row)
	return &p, nil
}

// putOutOfTime puts what a host said out of its time, so that the next request reads it again. The row stays, for the
// grants and the lists that name the program.
func (s *Service) putOutOfTime(ctx context.Context, row identity.Program) error {
	row.GoodUntilMs, row.ReadAtMs = 0, s.now()
	if err := s.d.Programs.Put(ctx, row); err != nil {
		return fmt.Errorf("putting a program out of its time: %w", err)
	}
	return nil
}

// shown says a program to people: the staff's name and mark where they vouched for it, and how it is known, always. One
// with no name is said by its client id.
func shown(p known, byStaff identity.ProgramWord) ShownProgram {
	says := ShownProgram{
		ClientID: p.ClientID, Name: p.Name, KnownBy: p.KnownBy, Host: p.Host, LogoURL: p.LogoURL, TenantID: p.TenantID,
	}
	if byStaff.Word == identity.ProgramVouched {
		says.Vouched = true
		says.Name = cmp.Or(byStaff.Name, says.Name)
		says.LogoURL = cmp.Or(byStaff.LogoURL, says.LogoURL)
	}
	says.Name = cmp.Or(says.Name, says.ClientID)
	return says
}
