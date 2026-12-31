package words

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// surfacesOwn is what a project sets that sets everything a list of surfaces names.
func surfacesOwn() map[string]string {
	return map[string]string{
		"look.name":               "Acme Shop",
		"look.sender_address":     "hello@mail.example.com",
		"look.sender_name":        "Acme Shop",
		"look.reply_to":           "help@example.com",
		"look.link_base":          "https://example.com",
		"look.text_name":          "AcmeShop",
		"look.authenticator_name": "Acme Codes",
		"look.terms_url":          "https://example.com/terms",
		"look.privacy_url":        "https://example.com/privacy",
		"look.default_language":   English,
		"phone.sms.source":        "project",
		"passkey.rp_id":           "example.com",
		"oauth.github.client_id":  "a client of the project",
		"oauth.google.client_id":  "a client of the project",
	}
}

// surfacesHost is what the server these projects are on has of its own.
func surfacesHost() map[string]string {
	return map[string]string{
		"look.name":               "Example Host",
		"look.sender_address":     "mail@host.example",
		"look.sender_name":        "Example Host",
		"look.reply_to":           "help@host.example",
		"look.link_base":          "https://host.example",
		"look.text_name":          "HOST",
		"look.authenticator_name": "Example Host",
		"look.terms_url":          "https://host.example/terms",
		"look.privacy_url":        "https://host.example/privacy",
		"look.default_language":   English,
		"phone.sms.source":        "server",
		"passkey.rp_id":           "host.example",
	}
}

// surfacesLook is the look that a table of settings makes.
func surfacesLook(set map[string]string) identity.ProjectLook {
	return identity.ProjectLook{
		Name: set["look.name"], SenderAddress: set["look.sender_address"], SenderName: set["look.sender_name"],
		ReplyTo: set["look.reply_to"], LinkBase: set["look.link_base"], TextName: set["look.text_name"],
		AuthenticatorName: set["look.authenticator_name"], TermsURL: set["look.terms_url"],
		PrivacyURL: set["look.privacy_url"], DefaultLanguage: set["look.default_language"],
	}
}

// surfacesWays has every way with a surface of its own switched on.
func surfacesWays() identity.ProjectWays {
	return identity.ProjectWays{
		Allowed:   []string{identity.WayEmailCode, identity.WayPhoneCode, identity.WayAuthenticator, identity.WayPasskey},
		Companies: "people",
	}
}

var errSurfaces = errors.New("nobody answers")

// surfacesTable answers as the settings and the mail of one project do, from the table of what the project set and the
// one of what its server has. The read that fails names is an error.
type surfacesTable struct {
	Mail
	own, host map[string]string
	showsHost bool
	notReady  bool // The records of the project's own sender are not there yet.
	fails     string
}

// shown is what people see of the look: the project's own, and what the server has in the place of what is not set
// where the project shows that.
func (s *surfacesTable) shown() identity.ProjectLook {
	set := map[string]string{}
	if s.showsHost {
		maps.Copy(set, s.host)
	}
	maps.Copy(set, s.own)
	return surfacesLook(set)
}

func (s *surfacesTable) answer(read, setting string) (value, whose string, err error) {
	switch {
	case s.fails == read:
		return "", "", errSurfaces
	case s.own[setting] != "":
		return s.own[setting], FromProject, nil
	case s.showsHost && s.host[setting] != "":
		return s.host[setting], FromHost, nil
	}
	return "", FromNone, nil
}

func (s *surfacesTable) OwnLook(context.Context) (identity.ProjectLook, error) {
	if s.fails == "look" {
		return identity.ProjectLook{}, errSurfaces
	}
	return surfacesLook(s.own), nil
}

func (s *surfacesTable) RelyingParty(context.Context) (name, whose string, err error) {
	return s.answer("passkey", "passkey.rp_id")
}

func (s *surfacesTable) Clients(context.Context) (map[string]string, error) {
	if s.fails == "clients" {
		return nil, errSurfaces
	}
	clients := map[string]string{"github": FromHost, "google": FromHost}
	for name := range clients {
		if s.own["oauth."+name+".client_id"] != "" {
			clients[name] = FromProject
		}
	}
	return clients, nil
}

func (s *surfacesTable) InUse(context.Context) (address, whose string, err error) {
	if s.notReady {
		return s.host["look.sender_address"], FromHost, nil
	}
	return s.answer("mail", "look.sender_address")
}

func (s *surfacesTable) TextsFrom(context.Context) (string, error) {
	_, whose, err := s.answer("texts", "phone.sms.source")
	return whose, err
}

// surfacesList lists the surfaces of Home as a table of settings has them.
func surfacesList(w projectWordsWorld, table *surfacesTable, ways identity.ProjectWays) ([]identity.Surface, error) {
	w.settings, w.mail = table, table
	return w.List(identity.WithProject(w.ctx, identity.Project{ID: w.home, Look: table.shown(), Ways: ways}), "")
}

// surfacesStates is the state of each row by its id.
func surfacesStates(rows []identity.Surface) map[string]string {
	states := make(map[string]string, len(rows))
	for _, row := range rows {
		states[row.ID] = row.State
	}
	return states
}

// surfacesAll is one state for each surface that is always listed, and one for each of two providers.
func surfacesAll(listed, providers string) map[string]string {
	states := map[string]string{"provider:github": providers, "provider:google": providers}
	for _, id := range identity.SurfaceIDs {
		states[id] = listed
	}
	return states
}

func TestListSurfaces(t *testing.T) {
	t.Parallel()
	w := projectWordsIn(t)

	t.Run("each once and in order, then the providers by their names", func(t *testing.T) {
		rows, err := surfacesList(w, &surfacesTable{own: surfacesOwn()}, surfacesWays())
		require.NoError(t, err)
		ids := make([]string, len(rows))
		for i, row := range rows {
			ids[i] = row.ID
			assert.NotEmpty(t, row.Setting, row.ID)
			assert.NotEmpty(t, row.Shows, row.ID)
			assert.Equal(t, FromProject, row.From, row.ID)
		}
		assert.Equal(t, slices.Concat(identity.SurfaceIDs, []string{"provider:github", "provider:google"}), ids)
		assert.Equal(t, surfacesAll(stateOK, stateOK), surfacesStates(rows))
	})
	t.Run("a project that set nothing and shows the server's values", func(t *testing.T) {
		rows, err := surfacesList(w, &surfacesTable{host: surfacesHost(), showsHost: true}, surfacesWays())
		require.NoError(t, err)
		assert.Equal(t, surfacesAll(stateHost, stateHost), surfacesStates(rows))
	})
	t.Run("one that set nothing and shows none", func(t *testing.T) {
		rows, err := surfacesList(w, &surfacesTable{host: surfacesHost()}, surfacesWays())
		require.NoError(t, err)
		assert.Equal(t, surfacesAll(stateMissing, stateHost), surfacesStates(rows))
		for _, row := range rows {
			assert.NotContains(t, row.Shows, "host.example", row.ID)
			assert.NotContains(t, row.Shows, "Example Host", row.ID)
		}
	})
	t.Run("a row that cannot be read is not left out", func(t *testing.T) {
		for _, read := range []string{"look", "passkey", "clients", "mail", "texts"} {
			rows, err := surfacesList(w, &surfacesTable{own: surfacesOwn(), fails: read}, surfacesWays())
			require.ErrorIs(t, err, errSurfaces, read)
			assert.Nil(t, rows, read)
		}
		gone := w
		ctx, cancel := context.WithCancel(w.ctx)
		cancel()
		gone.ctx = ctx
		_, err := surfacesList(gone, &surfacesTable{own: surfacesOwn()}, surfacesWays())
		require.ErrorIs(t, err, context.Canceled)
	})
	t.Run("a project that is not there", func(t *testing.T) {
		_, err := w.List(w.ctx, "none")
		projectWordsRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
	})
}

func TestRow(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		own, shown string
		want       identity.Surface
	}{
		"the project's own": {"Acme", "Acme", identity.Surface{Shows: "Acme", From: FromProject, State: stateOK}},
		"the server's":      {"", "Host", identity.Surface{Shows: "Host", From: FromHost, State: stateHost}},
		"none":              {"", "", identity.Surface{From: FromNone, State: stateMissing}},
		"an own one that is not in use yet": {
			"Acme", "Host", identity.Surface{Shows: "Host", From: FromHost, State: stateHost},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.want.ID, c.want.Setting = "own_pages", "look.name"
			assert.Equal(t, c.want, row("own_pages", c.own, c.shown, "look.name"))
		})
	}
}

// surfacesSeen is what the list is worked out from in a project that set everything.
func surfacesSeen(t *testing.T) seen {
	t.Helper()
	look := surfacesLook(surfacesOwn())
	return seen{
		Own: look, Shown: look, Ways: surfacesWays(), Library: testLibrary(t),
		Mail: "hello@mail.example.com", MailFrom: FromProject, TextsFrom: FromProject,
		Passkey: "example.com", PasskeyFrom: FromProject,
	}
}

// surfacesBoth changes the look a project set and the one people see in the same way.
func surfacesBoth(p *seen, change func(*identity.ProjectLook)) {
	change(&p.Own)
	change(&p.Shown)
}

// surfacesCase is a project that set everything but for one change, and the rows that are otherwise than there.
type surfacesCase struct {
	change func(*seen)
	want   []identity.Surface
}

// surfacesHold runs cases against the rows of a project that set everything.
func surfacesHold(t *testing.T, rows func(seen) []identity.Surface, whole []identity.Surface, cases map[string]surfacesCase) {
	t.Helper()
	assert.Equal(t, whole, rows(surfacesSeen(t)))
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := surfacesSeen(t)
			c.change(&p)
			want := slices.Clone(whole)
			for _, other := range c.want {
				at := slices.IndexFunc(want, func(row identity.Surface) bool { return row.ID == other.ID })
				require.GreaterOrEqual(t, at, 0, other.ID)
				want[at] = other
			}
			assert.Equal(t, want, rows(p))
		})
	}
}

func TestMailSurfaces(t *testing.T) {
	t.Parallel()
	whole := []identity.Surface{
		{ID: "mail_from", Shows: "Acme Shop <hello@mail.example.com>", From: FromProject, State: stateOK, Setting: "look.sender_address"},
		{ID: "mail_reply_to", Shows: "help@example.com", From: FromProject, State: stateOK, Setting: "look.reply_to"},
		{ID: "mail_links", Shows: "https://example.com", From: FromProject, State: stateOK, Setting: "look.link_base"},
	}
	noReply := func(l *identity.ProjectLook) { l.ReplyTo = "" }
	surfacesHold(t, mailSurfaces, whole, map[string]surfacesCase{
		"the own address is not ready and the server's is in use": {
			func(p *seen) { p.Mail, p.MailFrom = "mail@host.example", FromHost },
			[]identity.Surface{{
				ID: "mail_from", Shows: "Acme Shop <mail@host.example>", From: FromHost, State: stateHost,
				Setting: "look.sender_address",
			}},
		},
		"none is in use": {
			func(p *seen) { p.Mail, p.MailFrom = "", FromNone },
			[]identity.Surface{{ID: "mail_from", From: FromNone, State: stateMissing, Setting: "look.sender_address"}},
		},
		"the own address stands under the server's name": {
			func(p *seen) {
				p.Own.Name, p.Own.SenderName, p.Shown.Name, p.Shown.SenderName = "", "", "Example Host", "Example Host"
			},
			[]identity.Surface{{
				ID: "mail_from", Shows: "Example Host <hello@mail.example.com>", From: FromHost, State: stateHost,
				Setting: "look.sender_name",
			}},
		},
		"an answer goes where the mail came from": {
			func(p *seen) { surfacesBoth(p, noReply) },
			[]identity.Surface{{
				ID: "mail_reply_to", Shows: "hello@mail.example.com", From: FromProject, State: stateOK, Setting: "look.reply_to",
			}},
		},
		"which is the server's": {
			func(p *seen) {
				surfacesBoth(p, noReply)
				p.Mail, p.MailFrom = "mail@host.example", FromHost
			},
			[]identity.Surface{
				{
					ID: "mail_from", Shows: "Acme Shop <mail@host.example>", From: FromHost, State: stateHost,
					Setting: "look.sender_address",
				},
				{ID: "mail_reply_to", Shows: "mail@host.example", From: FromHost, State: stateHost, Setting: "look.reply_to"},
			},
		},
		"which is nowhere": {
			func(p *seen) {
				surfacesBoth(p, noReply)
				p.Mail, p.MailFrom = "", FromNone
			},
			[]identity.Surface{
				{ID: "mail_from", From: FromNone, State: stateMissing, Setting: "look.sender_address"},
				{ID: "mail_reply_to", From: FromNone, State: stateMissing, Setting: "look.reply_to"},
			},
		},
		"links open on the server's address": {
			func(p *seen) { p.Own.LinkBase, p.Shown.LinkBase = "", "https://host.example" },
			[]identity.Surface{{
				ID: "mail_links", Shows: "https://host.example", From: FromHost, State: stateHost, Setting: "look.link_base",
			}},
		},
	})
}

func TestNameSurfaces(t *testing.T) {
	t.Parallel()
	whole := []identity.Surface{
		{ID: "text_from", Shows: "AcmeShop", From: FromProject, State: stateOK, Setting: "look.text_name"},
		{ID: "authenticator", Shows: "Acme Codes", From: FromProject, State: stateOK, Setting: "look.authenticator_name"},
		{ID: "passkey_prompt", Shows: "example.com", From: FromProject, State: stateOK, Setting: "passkey.rp_id"},
	}
	without := func(way string) func(*seen) {
		return func(p *seen) {
			p.Ways.Allowed = slices.DeleteFunc(p.Ways.Allowed, func(allowed string) bool { return allowed == way })
		}
	}
	surfacesHold(t, nameSurfaces, whole, map[string]surfacesCase{
		"phones are off": {
			without(identity.WayPhoneCode),
			[]identity.Surface{{ID: "text_from", From: FromNone, State: stateOK, Setting: "look.text_name"}},
		},
		"passkeys are off, and there is no domain for them": {
			func(p *seen) {
				without(identity.WayPasskey)(p)
				p.Passkey, p.PasskeyFrom = "", FromNone
			},
			[]identity.Surface{{ID: "passkey_prompt", From: FromNone, State: stateOK, Setting: "passkey.rp_id"}},
		},
		"texts leave from the server's account under the project's name": {
			func(p *seen) { p.TextsFrom = FromHost },
			[]identity.Surface{{
				ID: "text_from", Shows: "AcmeShop", From: FromHost, State: stateHost, Setting: "phone.sms.source",
			}},
		},
		"texts leave from nowhere": {
			func(p *seen) { p.TextsFrom = FromNone },
			[]identity.Surface{{
				ID: "text_from", Shows: "AcmeShop", From: FromNone, State: stateMissing, Setting: "phone.sms.source",
			}},
		},
		"texts leave from the own account under the server's name": {
			func(p *seen) { p.Own.Name, p.Own.TextName, p.Shown.TextName = "", "", "HOST" },
			[]identity.Surface{{ID: "text_from", Shows: "HOST", From: FromHost, State: stateHost, Setting: "look.text_name"}},
		},
		"a text and an authenticator are named after the project": {
			func(p *seen) {
				surfacesBoth(p, func(l *identity.ProjectLook) { l.TextName, l.AuthenticatorName = "", "" })
			},
			[]identity.Surface{
				{ID: "text_from", Shows: "Acme Shop", From: FromProject, State: stateOK, Setting: "look.text_name"},
				{ID: "authenticator", Shows: "Acme Shop", From: FromProject, State: stateOK, Setting: "look.authenticator_name"},
			},
		},
		"passkeys on the server's domain": {
			func(p *seen) { p.Passkey, p.PasskeyFrom = "host.example", FromHost },
			[]identity.Surface{{
				ID: "passkey_prompt", Shows: "host.example", From: FromHost, State: stateHost, Setting: "passkey.rp_id",
			}},
		},
		"passkeys with no domain": {
			func(p *seen) { p.Passkey, p.PasskeyFrom = "", FromNone },
			[]identity.Surface{{ID: "passkey_prompt", From: FromNone, State: stateMissing, Setting: "passkey.rp_id"}},
		},
	})
}

func TestPageSurfaces(t *testing.T) {
	t.Parallel()
	whole := []identity.Surface{
		{ID: "own_pages", Shows: "Acme Shop", From: FromProject, State: stateOK, Setting: "look.name"},
		{
			ID: "invitation_page", Shows: "https://example.com/tenant-invitation", From: FromProject, State: stateOK,
			Setting: "look.link_base",
		},
		{
			ID: "legal_links", Shows: "https://example.com/terms https://example.com/privacy", From: FromProject,
			State: stateOK, Setting: "look.terms_url",
		},
	}
	surfacesHold(t, pageSurfaces, whole, map[string]surfacesCase{
		"no name": {
			func(p *seen) { surfacesBoth(p, func(l *identity.ProjectLook) { l.Name = "" }) },
			[]identity.Surface{{ID: "own_pages", From: FromNone, State: stateMissing, Setting: "look.name"}},
		},
		"links open below a path": {
			func(p *seen) {
				surfacesBoth(p, func(l *identity.ProjectLook) { l.LinkBase = "https://example.com/shop/" })
			},
			[]identity.Surface{{
				ID: "invitation_page", Shows: "https://example.com/shop/tenant-invitation", From: FromProject, State: stateOK,
				Setting: "look.link_base",
			}},
		},
		"no address for links": {
			func(p *seen) { surfacesBoth(p, func(l *identity.ProjectLook) { l.LinkBase = "" }) },
			[]identity.Surface{{ID: "invitation_page", From: FromNone, State: stateMissing, Setting: "look.link_base"}},
		},
		"nobody is invited where there are no companies": {
			func(p *seen) { p.Ways.Companies = "none" },
			[]identity.Surface{{ID: "invitation_page", From: FromNone, State: stateOK, Setting: "look.link_base"}},
		},
		"terms and no privacy page": {
			func(p *seen) { surfacesBoth(p, func(l *identity.ProjectLook) { l.PrivacyURL = "" }) },
			[]identity.Surface{{
				ID: "legal_links", Shows: "https://example.com/terms", From: FromNone, State: stateMissing,
				Setting: "look.privacy_url",
			}},
		},
		"a privacy page and no terms": {
			func(p *seen) { surfacesBoth(p, func(l *identity.ProjectLook) { l.TermsURL = "" }) },
			[]identity.Surface{{
				ID: "legal_links", Shows: "https://example.com/privacy", From: FromNone, State: stateMissing,
				Setting: "look.terms_url",
			}},
		},
		"own terms and the server's privacy page": {
			func(p *seen) { p.Own.PrivacyURL, p.Shown.PrivacyURL = "", "https://host.example/privacy" },
			[]identity.Surface{{
				ID: "legal_links", Shows: "https://example.com/terms https://host.example/privacy", From: FromHost,
				State: stateHost, Setting: "look.privacy_url",
			}},
		},
		"the server's terms and no privacy page": {
			func(p *seen) {
				p.Own.TermsURL, p.Shown.TermsURL = "", "https://host.example/terms"
				p.Own.PrivacyURL, p.Shown.PrivacyURL = "", ""
			},
			[]identity.Surface{{
				ID: "legal_links", Shows: "https://host.example/terms", From: FromNone, State: stateMissing,
				Setting: "look.privacy_url",
			}},
		},
	})
}

func TestLanguageSurface(t *testing.T) {
	t.Parallel()
	every := slices.Sorted(maps.Keys(identity.Kinds))
	// Four kinds a project may stop, and the texts.
	four := []string{"member_left", "place_ended", "place_paused", "place_restored"}
	texts := slices.DeleteFunc(slices.Clone(every), func(kind string) bool { return identity.Kinds[kind].Channel != "text" })
	but := func(left []string) []string {
		return slices.DeleteFunc(slices.Clone(every), func(kind string) bool { return slices.Contains(left, kind) })
	}
	portuguese := func(p *seen, kinds []string) {
		p.Library = projectWordsAlso(p.Library, "pt", kinds...)
		surfacesBoth(p, func(l *identity.ProjectLook) { l.DefaultLanguage = "pt" })
	}
	lacks := func(without, sent int) string {
		return "pt, en (pt: " + strconv.Itoa(without) + " of " + strconv.Itoa(sent) + " kinds have no words)"
	}
	own := func(kind, body string) identity.Words {
		return identity.Words{Kind: kind, Language: "pt", Subject: "S", Body: body}
	}
	for name, c := range map[string]struct {
		change func(*seen)
		want   identity.Surface
	}{
		"English": {func(*seen) {}, identity.Surface{Shows: "en", From: FromProject, State: stateOK}},
		"a default with every kind": {
			func(p *seen) { portuguese(p, every) }, identity.Surface{Shows: "pt, en", From: FromProject, State: stateOK},
		},
		"a default with a region, and words without it": {
			func(p *seen) {
				portuguese(p, every)
				surfacesBoth(p, func(l *identity.ProjectLook) { l.DefaultLanguage = "pt-BR" })
			},
			identity.Surface{Shows: "pt-BR, en, pt", From: FromProject, State: stateOK},
		},
		"four kinds have no words": {
			func(p *seen) { portuguese(p, but(four)) },
			identity.Surface{Shows: lacks(4, len(every)), From: FromProject, State: stateMissing},
		},
		"the project wrote one of the four itself": {
			func(p *seen) {
				portuguese(p, but(four))
				p.Words = []identity.Words{own("place_ended", "{tenant}")}
			},
			identity.Surface{Shows: lacks(3, len(every)), From: FromProject, State: stateMissing},
		},
		"its own words of one lack what they must name": {
			func(p *seen) {
				portuguese(p, but(four))
				p.Words = []identity.Words{own("place_ended", "Nobody is named")}
			},
			identity.Surface{Shows: lacks(4, len(every)), From: FromProject, State: stateMissing},
		},
		"the four are stopped": {
			func(p *seen) {
				portuguese(p, but(four))
				surfacesBoth(p, func(l *identity.ProjectLook) { l.Stopped = four })
			},
			identity.Surface{Shows: "pt, en", From: FromProject, State: stateOK},
		},
		"texts have no words": {
			func(p *seen) { portuguese(p, but(texts)) },
			identity.Surface{Shows: lacks(len(texts), len(every)), From: FromProject, State: stateMissing},
		},
		"texts have no words, and phones are off": {
			func(p *seen) {
				portuguese(p, but(texts))
				p.Ways.Allowed = []string{identity.WayEmailCode}
			},
			identity.Surface{Shows: "pt, en", From: FromProject, State: stateOK},
		},
		"no default": {
			func(p *seen) { surfacesBoth(p, func(l *identity.ProjectLook) { l.DefaultLanguage = "" }) },
			identity.Surface{Shows: "en", From: FromNone, State: stateMissing},
		},
		"the server's default": {
			func(p *seen) { p.Own.DefaultLanguage = "" },
			identity.Surface{Shows: "en", From: FromHost, State: stateHost},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := surfacesSeen(t)
			c.change(&p)
			c.want.ID, c.want.Setting = "languages", "look.default_language"
			assert.Equal(t, c.want, languageSurface(p))
		})
	}
}

func TestProviderSurfaces(t *testing.T) {
	t.Parallel()
	assert.Empty(t, providerSurfaces(seen{}))
	p := seen{Clients: map[string]string{"google": FromHost, "github": FromProject}}
	want := []identity.Surface{
		{
			ID: "provider:github", Shows: "the name registered with github", From: FromProject, State: stateOK,
			Setting: "oauth.github.client_id",
		},
		{
			ID: "provider:google", Shows: "the server's name, as registered with google", From: FromHost, State: stateHost,
			Setting: "oauth.google.client_id",
		},
	}
	for range 20 { // A map gives its keys in another order each time.
		require.Equal(t, want, providerSurfaces(p))
	}
}
