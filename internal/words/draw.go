package words

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/mail"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Draw makes one message as it leaves: the best words there are in the reader's language, every value in its place,
// laid out in the project's look and the company's.
//
// m.Language is the language the asking app is in, or empty for news. The one it was drawn in is in the result, and
// belongs in the message's row. secret holds the code and the tokens of links under the names of their values. They
// are in what is returned, and nowhere else.
//
// It refuses to draw what would leave with a hole: a project with no name, a link with no address to open on, a value
// its kind requires and the caller forgot.
//
// A mail comes from m.SentFrom where that is set, so that it leaves under the address it was counted under.
func (s *Service) Draw(ctx context.Context, m identity.Outgoing, secret map[string]string) (identity.Drawn, error) {
	fields, err := fieldsOf(m.Fields)
	if err == nil {
		err = CheckFields(m.Kind, fields, secret)
	}
	if err != nil {
		return identity.Drawn{}, fmt.Errorf("drawing a message: %w", err)
	}
	t, err := s.shown(ctx, m.TenantID)
	if err != nil {
		return identity.Drawn{}, err
	}
	var spoken string
	if t != nil {
		spoken = t.Language
	}
	w, err := s.wordsFor(ctx, m.Kind, m.UserID, m.Language, spoken)
	if err != nil {
		return identity.Drawn{}, err
	}
	look := identity.ProjectOf(ctx).Look
	sh, err := s.library.sheetOf(m.Kind, w, fields, secret, look, t, false)
	if err != nil {
		return identity.Drawn{}, fmt.Errorf("drawing a message: %w", err)
	}
	if identity.Kinds[m.Kind].Channel == "mail" && m.SentFrom != "" {
		return asMail(sh, look, m.SentFrom)
	}
	return s.drawn(ctx, m.Kind, sh, secret["code"])
}

// fieldsOf reads what is kept with a message. The reader's own error is not passed on, as it may quote a value.
func fieldsOf(kept json.RawMessage) (map[string]string, error) {
	if len(kept) == 0 {
		return nil, nil //nolint:nilnil // A message with no values of its own has none.
	}
	var fields map[string]string
	if json.Unmarshal(kept, &fields) != nil {
		return nil, errors.New("the values kept with it are not a list of texts")
	}
	return fields, nil
}

// sheetOf puts one message together from its words and values. It reads nothing, so every case of it is a test on
// values.
func (l *Library) sheetOf(kind string, w identity.Words, fields, secret map[string]string, look identity.ProjectLook, t *identity.ShownTenant, test bool) (sheet, error) {
	if look.Name == "" {
		return sheet{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.LookNameMissing,
			"The project has no name to show in its messages.")
	}
	links, err := linksOf(kind, look, fields, secret)
	if err != nil {
		return sheet{}, err
	}
	vals, err := l.valuesFor(kind, fields, secret, look, w.Language)
	if err != nil {
		return sheet{}, err
	}
	button, err := putWhole(kind, "button", w.Button, vals)
	if err != nil {
		return sheet{}, err
	}
	sh := sheet{Language: w.Language, RightToLeft: rightToLeft(w.Language), Product: look.Name}
	if sh.Lines, err = fill(kind, w.Body, button, vals, links); err != nil {
		return sheet{}, err
	}
	if sh.Notices, err = l.noticesOf(kind, w.Language, vals); err != nil {
		return sheet{}, err
	}
	if identity.Kinds[kind].Channel == "text" { // A text has room for no more, not even to say that it is a test.
		return sh, nil
	}

	if sh.Heading, err = l.subjectOf(w, vals, false, false); err != nil {
		return sheet{}, err
	}
	if sh.Subject, err = l.subjectOf(w, vals, look.CodeInSubject, test); err != nil {
		return sheet{}, err
	}
	sh.Preview = previewOf(sh.Lines, vals["code"])
	if sh.Box, err = l.boxOf(kind, w.Language, vals, t); err != nil {
		return sheet{}, err
	}
	if link := links["report_link"]; link != "" {
		text, err := l.phrase(w.Language, "report", nil)
		if err != nil {
			return sheet{}, err
		}
		sh.Report = &anchor{Text: text, Href: link}
	}
	if test {
		if sh.Test, err = l.phrase(w.Language, "test.mark", nil); err != nil {
			return sheet{}, err
		}
	}
	if sh.Paint, err = paintFor(look.Color); err != nil {
		return sheet{}, err
	}
	if markAllowed(look.LogoHosts, look.LogoURL) {
		sh.LogoURL = look.LogoURL
	}
	if sh.Foot, err = l.footOf(w.Language, look); err != nil {
		return sheet{}, err
	}
	return sh, nil
}

// drawn lays a sheet out for the channel of its kind and says who it is from.
//
// An empty From is not refused here. A mail without one means that nothing is set to send from: a preview shows it,
// and whoever sends refuses. A text without one leaves under the number of the account that sends it.
func (s *Service) drawn(ctx context.Context, kind string, sh sheet, code string) (identity.Drawn, error) {
	look := identity.ProjectOf(ctx).Look
	if identity.Kinds[kind].Channel == "text" {
		return identity.Drawn{From: look.TextName, Text: asPhone(sh, look.TextDomain, code), Language: sh.Language}, nil
	}
	address, err := s.mailAddress(ctx)
	if err != nil {
		return identity.Drawn{}, err
	}
	return asMail(sh, look, address)
}

// asMail lays a sheet out as a mail that leaves under an address.
func asMail(sh sheet, look identity.ProjectLook, address string) (identity.Drawn, error) {
	html, err := asHTML(sh)
	if err != nil {
		return identity.Drawn{}, err
	}
	return identity.Drawn{
		From: fromLine(look, address), ReplyTo: look.ReplyTo, Subject: sh.Subject, Text: asPlain(sh), HTML: html,
		Language: sh.Language,
	}, nil
}

// From returns who a message of a channel comes from as the reader sees it, without drawing one, so an app can say
// which sender to look for. It is empty where nothing is set to send from. A text with no name of its own begins with
// the product's.
func (s *Service) From(ctx context.Context, channel string) (string, error) {
	look := identity.ProjectOf(ctx).Look
	switch channel {
	case "mail":
		address, err := s.mailAddress(ctx)
		if err != nil {
			return "", err
		}
		return shownFrom(look, address), nil
	case "text":
		return nameOnTexts(look), nil
	}
	return "", fmt.Errorf("no message goes out by %q", channel)
}

// mailAddress returns the address mail leaves under now. It is empty where there is none.
func (s *Service) mailAddress(ctx context.Context) (string, error) {
	address, _, err := s.mail.InUse(ctx)
	if err != nil {
		return "", fmt.Errorf("reading the address mail leaves under: %w", err)
	}
	return address, nil
}

// fromLine writes the From line in the head of a mail: the name people know, and the address it leaves under. It quotes
// and encodes the name, so that none can change the line. Without an address there is no line.
func fromLine(look identity.ProjectLook, address string) string {
	if address == "" {
		return ""
	}
	return (&mail.Address{Name: cmp.Or(look.SenderName, look.Name), Address: address}).String()
}

// shownFrom is that line as a mail program shows it: the name in its own letters. It is for a person to read, and never
// for the head of a mail.
func shownFrom(look identity.ProjectLook, address string) string {
	name := plain(cmp.Or(look.SenderName, look.Name), math.MaxInt, false)
	if address == "" || name == "" {
		return address
	}
	return name + " <" + address + ">"
}
