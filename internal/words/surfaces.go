package words

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// States of a surface.
const (
	stateOK      = "ok"
	stateHost    = "host"
	stateMissing = "missing"
)

// seen is everything the list of surfaces is worked out from, read once. Own is what the project itself set, and
// Shown what people see.
type seen struct {
	Own         identity.ProjectLook
	Shown       identity.ProjectLook
	Ways        identity.ProjectWays
	Mail        string // the address mail leaves under now, and whose it is
	MailFrom    string
	TextsFrom   string
	Passkey     string // the name a passkey's prompt shows, and whose it is
	PasskeyFrom string
	Clients     map[string]string
	Words       []identity.Words
	Library     *Library
}

// List says what a person sees at each place where a name is shown, whose value that is, and which setting changes
// it. A project is ready for people only when no row says "host" or "missing".
func (s *Service) List(ctx context.Context, projectID string) ([]identity.Surface, error) {
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return nil, err
	}
	p, err := s.lookAround(ctx)
	if err != nil {
		return nil, err
	}
	return slices.Concat(
		mailSurfaces(p), nameSurfaces(p), pageSurfaces(p), []identity.Surface{languageSurface(p)}, providerSurfaces(p),
	), nil
}

// lookAround reads what the list is made from. An error of any read is one of the whole list: a row left out would
// read as nothing wrong.
func (s *Service) lookAround(ctx context.Context) (seen, error) {
	project := identity.ProjectOf(ctx)
	p := seen{Shown: project.Look, Ways: project.Ways, Library: s.library}
	var err error
	if p.Own, err = s.settings.OwnLook(ctx); err != nil {
		return seen{}, fmt.Errorf("reading the look a project set itself: %w", err)
	}
	if p.Passkey, p.PasskeyFrom, err = s.settings.RelyingParty(ctx); err != nil {
		return seen{}, fmt.Errorf("reading the name a passkey's prompt shows: %w", err)
	}
	if p.Clients, err = s.settings.Clients(ctx); err != nil {
		return seen{}, fmt.Errorf("reading the sign-in providers of a project: %w", err)
	}
	if p.Mail, p.MailFrom, err = s.mail.InUse(ctx); err != nil {
		return seen{}, fmt.Errorf("reading the address mail leaves under: %w", err)
	}
	if p.TextsFrom, err = s.mail.TextsFrom(ctx); err != nil {
		return seen{}, fmt.Errorf("reading whose account texts leave from: %w", err)
	}
	if p.Words, err = s.words.All(ctx, project.ID); err != nil {
		return seen{}, fmt.Errorf("reading the words of a project: %w", err)
	}
	return p, nil
}

// row makes one surface out of the project's own value and the one people see. An own value that is not in use yet
// reads as the one that is.
func row(id, own, shown, setting string) identity.Surface {
	whose := FromHost
	switch shown {
	case "":
		whose = FromNone
	case own:
		whose = FromProject
	}
	return rowOf(id, shown, whose, setting)
}

// rowOf makes one surface where it is known whose value people see.
func rowOf(id, shown, whose, setting string) identity.Surface {
	state := stateMissing
	switch whose {
	case FromProject:
		state = stateOK
	case FromHost:
		state = stateHost
	}
	return identity.Surface{ID: id, Shows: shown, From: whose, State: state, Setting: setting}
}

// rowOff is a surface nobody gets to see in this project, so there is nothing to put right.
func rowOff(id, setting string) identity.Surface {
	return identity.Surface{ID: id, From: FromNone, State: stateOK, Setting: setting}
}

// mailSurfaces are the From line, where an answer goes, and where links open.
func mailSurfaces(p seen) []identity.Surface {
	line := shownFrom(p.Shown, p.Mail)
	from := rowOf("mail_from", line, p.MailFrom, "look.sender_address")
	if p.MailFrom == FromProject {
		// The address is the project's, and the name in front of it may still be the server's.
		if named := row("mail_from", shownFrom(p.Own, p.Mail), line, "look.sender_name"); named.State != stateOK {
			from = named
		}
	}
	reply := row("mail_reply_to", p.Own.ReplyTo, p.Shown.ReplyTo, "look.reply_to")
	if p.Shown.ReplyTo == "" { // An answer goes to the address the mail came from, so nothing is missing.
		reply = rowOf("mail_reply_to", p.Mail, p.MailFrom, "look.reply_to")
	}
	return []identity.Surface{from, reply, row("mail_links", p.Own.LinkBase, p.Shown.LinkBase, "look.link_base")}
}

// nameSurfaces are the names outside a mail: a text, an authenticator and a passkey's prompt. One whose way is off in
// the project is shown to nobody.
func nameSurfaces(p seen) []identity.Surface {
	text := row("text_from", nameOnTexts(p.Own), nameOnTexts(p.Shown), "look.text_name")
	if p.TextsFrom != FromProject {
		// In many countries the account a text leaves from decides the name, whatever the project calls itself.
		text = rowOf("text_from", nameOnTexts(p.Shown), p.TextsFrom, "phone.sms.source")
	}
	list := []struct {
		way     string
		surface identity.Surface
	}{
		{identity.WayPhoneCode, text},
		{identity.WayAuthenticator, row("authenticator", AuthenticatorName(p.Own), AuthenticatorName(p.Shown), "look.authenticator_name")},
		{identity.WayPasskey, rowOf("passkey_prompt", p.Passkey, p.PasskeyFrom, "passkey.rp_id")},
	}
	surfaces := make([]identity.Surface, len(list))
	for i, l := range list {
		surfaces[i] = l.surface
		if !slices.Contains(p.Ways.Allowed, l.way) {
			surfaces[i] = rowOff(l.surface.ID, l.surface.Setting)
		}
	}
	return surfaces
}

// nameOnTexts is the name a text comes under, or the one its words begin with where the project set none.
func nameOnTexts(look identity.ProjectLook) string { return cmp.Or(look.TextName, look.Name) }

// pageSurfaces are the pages: those this service draws itself, the one an invitation opens, and the legal ones.
func pageSurfaces(p seen) []identity.Surface {
	// The pages of this service take their name and mark from the look.
	own := row("own_pages", p.Own.Name, p.Shown.Name, "look.name")

	invitation := row("invitation_page", invitationPage(p.Own.LinkBase), invitationPage(p.Shown.LinkBase), "look.link_base")
	if p.Ways.Companies == "none" {
		invitation = rowOff(invitation.ID, invitation.Setting)
	}

	// One row stands for both legal pages, and names the one that is worse off.
	legal := row("legal_links", p.Own.TermsURL, p.Shown.TermsURL, "look.terms_url")
	privacy := row("legal_links", p.Own.PrivacyURL, p.Shown.PrivacyURL, "look.privacy_url")
	if legal.State == stateOK && privacy.State != stateOK || legal.State == stateHost && privacy.State == stateMissing {
		legal = privacy
	}
	legal.Shows = strings.TrimSpace(p.Shown.TermsURL + " " + p.Shown.PrivacyURL)

	return []identity.Surface{own, invitation, legal}
}

// invitationPage is the page an invitation opens. It is empty where the project's links have no address to open on.
func invitationPage(base string) string {
	if base == "" {
		return ""
	}
	return pageAt(base, pages["invitation"])
}

// languageSurface says which languages people are written to in, and whether the default one has every message.
func languageSurface(p seen) identity.Surface {
	wrote := make([]string, len(p.Words))
	for i, w := range p.Words {
		wrote[i] = w.Language
	}
	def := p.Shown.DefaultLanguage
	surface := row("languages", p.Own.DefaultLanguage, def, "look.default_language")
	surface.Shows = strings.Join(spokenOf(def, wrote, p.Library.Languages()), ", ")
	if def == "" {
		return surface
	}
	if without, sent := kindsWithout(p, def); without > 0 {
		surface.State = stateMissing
		surface.Shows += fmt.Sprintf(" (%s: %d of %d kinds have no words)", def, without, sent)
	}
	return surface
}

// kindsWithout counts the kinds of message a project sends, and those of them that a reader of one language would get
// in another. A kind it stopped is not sent, and neither is a text while phones are off. Words of its own that break
// a rule since they were saved count as none, as no message is drawn from them.
func kindsWithout(p seen, language string) (without, sent int) {
	wrote := map[string][]string{} // the languages the project wrote each kind in
	for _, w := range p.Words {
		if Check(w.Kind, w) == nil {
			wrote[w.Kind] = append(wrote[w.Kind], w.Language)
		}
	}
	texts := slices.Contains(p.Ways.Allowed, identity.WayPhoneCode)
	for id, kind := range identity.Kinds {
		if slices.Contains(p.Shown.Stopped, id) || kind.Channel == "text" && !texts {
			continue
		}
		sent++
		if !slices.ContainsFunc([]string{language, baseOf(language)}, func(l string) bool {
			_, shipped := p.Library.builtIn(id, l)
			return shipped || slices.Contains(wrote[id], l)
		}) {
			without++
		}
	}
	return without, sent
}

// providerSurfaces has one row for each provider that is on: its own screen names whoever registered the client. This
// service cannot read what stands there, so the row says whose name it is.
func providerSurfaces(p seen) []identity.Surface {
	surfaces := make([]identity.Surface, 0, len(p.Clients))
	for _, name := range slices.Sorted(maps.Keys(p.Clients)) {
		shows := "the name registered with " + name
		if p.Clients[name] == FromHost {
			shows = "the server's name, as registered with " + name
		}
		surfaces = append(surfaces, rowOf("provider:"+name, shows, p.Clients[name], "oauth."+name+".client_id"))
	}
	return surfaces
}
