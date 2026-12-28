package words

import (
	"context"
	"encoding/json"
	"errors"
	"net/mail"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// drawMail says which address mail leaves under now.
type drawMail struct {
	Mail
	address string
	fails   error
}

func (m *drawMail) InUse(context.Context) (address, whose string, err error) {
	if m.fails != nil {
		return "", "", m.fails
	}
	return m.address, FromProject, nil
}

const (
	drawAddress     = "hello@mail.example.com"
	drawMark        = "https://cdn.example.com/beta.png"
	drawCompanyMark = "https://cdn.example.com/acme.png"
)

// drawLook is the look of a project that set everything a message shows.
func drawLook() identity.ProjectLook {
	return identity.ProjectLook{
		Name: "Beta", LogoURL: drawMark, LogoHosts: []string{"cdn.example.com"}, Color: "#1a3c8c",
		Support: "help@example.com", TermsURL: "https://example.com/terms", PrivacyURL: "https://example.com/privacy",
		ReplyTo: "answers@example.com", TextName: "BetaApp", TextDomain: "app.example.com",
		LinkBase: "https://app.example.com", CodeInSubject: true,
	}
}

// drawBench is a Service on the real database that draws with the words of testLibrary in English, German and
// Portuguese.
type drawBench struct{ *Service }

// newDrawBench makes one, in a project with drawLook. change is what a test needs of the connections, as storetest.New
// takes it.
func newDrawBench(t *testing.T, change ...func(*pgxpool.Config)) (*drawBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	b := &drawBench{New(Deps{
		DB: db, Looks: store.NewTenantLooks(db), Words: store.NewMessageWords(db), Languages: store.NewAccountLanguages(db),
		Library: testLibrary(t, "de", "pt"), Mail: &drawMail{address: drawAddress},
	})}
	return b, lookFor(ctx, drawLook())
}

// write keeps words of the project's own.
func (b *drawBench) write(ctx context.Context, t *testing.T, w identity.Words) {
	t.Helper()
	require.NoError(t, Check(w.Kind, w))
	w.ProjectID, w.UpdatedBy, w.UpdatedAtMs = identity.ProjectOf(ctx).ID, "alice", 1
	saved, err := b.words.Save(ctx, w)
	require.NoError(t, err)
	require.NotNil(t, saved)
}

// company adds a company with a domain it verified and a look, and returns its id.
func (b *drawBench) company(ctx context.Context, t *testing.T, name, domain string, l identity.TenantLook) string {
	t.Helper()
	id, project := identity.NewID(), identity.ProjectOf(ctx).ID
	_, err := b.db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'claimed', 1, 1)`,
		id, project, name)
	require.NoError(t, err)
	_, err = b.db.Exec(ctx, `
		INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'dns_txt', 'verified', 1, 1, 1)`,
		identity.NewID(), project, id, domain)
	require.NoError(t, err)
	l.ProjectID, l.TenantID, l.UpdatedBy, l.UpdatedAtMs = project, id, "alice", 1
	saved, err := b.looks.Save(ctx, l)
	require.NoError(t, err)
	require.NotNil(t, saved)
	return id
}

// drawOf is a message as its row keeps it.
func drawOf(t *testing.T, kind string, fields map[string]string) identity.Outgoing {
	t.Helper()
	kept, err := json.Marshal(fields)
	require.NoError(t, err)
	return identity.Outgoing{ID: identity.NewID(), Kind: kind, Channel: identity.Kinds[kind].Channel, Fields: kept}
}

// drawSheet is the sheet of a kind in English, with the example of each value.
func drawSheet(t *testing.T, l *Library, kind string, look identity.ProjectLook, company *identity.ShownTenant) sheet {
	t.Helper()
	fields, secret := exampleOf(kind, "Acme", valuesNow)
	w, ok := l.builtIn(kind, English)
	require.True(t, ok)
	sh, err := l.sheetOf(kind, w, fields, secret, look, company, false)
	require.NoError(t, err)
	return sh
}

// drawCompany is a company that shows everything it may.
func drawCompany() *identity.ShownTenant {
	return &identity.ShownTenant{Name: "Acme", Domain: "acme.example", LogoURL: drawCompanyMark, Help: "The front desk", Live: true}
}

// drawRefused holds an error to be a refusal with that code and reason.
func drawRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	assert.NotEmpty(t, refused.Say)
}

func TestDrawAMessage(t *testing.T) {
	t.Parallel()
	b, ctx := newDrawBench(t)
	storetest.Accounts(ctx, t, b.db, 1)
	alice := storetest.AccountID(ctx, 1)
	require.NoError(t, b.languages.Choose(ctx, identity.ProjectOf(ctx).ID, alice, "de", 1))
	b.write(ctx, t, identity.Words{
		Kind: "sign_in_code", Language: English, Subject: "Come in to {product}", Body: "Here it is:\n\n{code}",
	})
	acme := b.company(ctx, t, "Acme", "acme.example", identity.TenantLook{LogoURL: drawCompanyMark, Help: "The front desk", Language: "pt"})
	code := map[string]string{"code": "908172"}

	t.Run("a code in the project's own words", func(t *testing.T) {
		t.Parallel()
		got, err := b.Draw(ctx, drawOf(t, "sign_in_code", nil), code)
		require.NoError(t, err)
		assert.Contains(t, got.HTML, "908172")
		got.HTML = ""
		assert.Equal(t, identity.Drawn{
			From: `"Beta" <hello@mail.example.com>`, ReplyTo: "answers@example.com", Subject: "908172 Come in to Beta", Language: English,
			Text: strings.Join([]string{
				"Here it is:", "", "908172", "",
				"notice sign in code Beta", "notice never pass on", "notice not you", "",
				"-- ", "Beta", "foot help help@example.com", "foot terms: https://example.com/terms",
				"foot privacy: https://example.com/privacy", "",
			}, "\n"),
		}, got)
	})

	t.Run("in the language of the app that asks", func(t *testing.T) {
		t.Parallel()
		m := drawOf(t, "sign_in_code", nil)
		m.Language = "pt-BR"
		got, err := b.Draw(ctx, m, code)
		require.NoError(t, err)
		assert.Equal(t, "pt", got.Language)
		assert.Equal(t, "pt 908172 pt sign in code in Beta", got.Subject)
		assert.Contains(t, got.Text, "pt notice sign in code Beta")
	})

	t.Run("news in the language the person chose", func(t *testing.T) {
		t.Parallel()
		m := drawOf(t, "place_ended", map[string]string{"tenant": "Acme"})
		m.UserID, m.TenantID = alice, acme
		got, err := b.Draw(ctx, m, nil)
		require.NoError(t, err)
		assert.Equal(t, "de", got.Language, "and not in the company's")
		assert.Equal(t, "de place ended in Beta", got.Subject)
		assert.Contains(t, got.Text, "Acme")
		assert.Contains(t, got.HTML, drawCompanyMark)
	})

	t.Run("an invitation of a company that shows itself", func(t *testing.T) {
		t.Parallel()
		m := drawOf(t, "invitation", map[string]string{
			"tenant": "Acme", "inviter": "Dana Jones", "inviter_address": "dana@beta.example", "note": "Welcome\nto the team",
		})
		m.TenantID = acme
		got, err := b.Draw(ctx, m, map[string]string{"link": "one", "report_link": "two"})
		require.NoError(t, err)
		assert.Equal(t, "pt", got.Language, "nobody chose a language, so it is the company's")
		assert.Contains(t, got.Text, "box company pt “Acme”\npt box verified acme\u2060.\u2060example\n\n"+
			"pt box note Dana Jones\n> Welcome\n> to the team\n\npt box help pt “Acme” The front desk\n")
		assert.Contains(t, got.Text, "https://app.example.com/tenant-invitation?token=one\n")
		assert.Contains(t, got.Text, "https://app.example.com/report-invitation?token=two\n")
		assert.Contains(t, got.HTML, drawCompanyMark)
	})

	t.Run("a company that is gone is named as the message has it", func(t *testing.T) {
		t.Parallel()
		m := drawOf(t, "place_ended", map[string]string{"tenant": "Acme"})
		m.TenantID = "gone"
		got, err := b.Draw(ctx, m, nil)
		require.NoError(t, err)
		assert.Contains(t, got.Text, "box company “Acme”\n\n")
		assert.NotContains(t, got.HTML, drawCompanyMark)
	})

	t.Run("under the address it was counted under", func(t *testing.T) {
		t.Parallel()
		m := drawOf(t, "sign_in_code", nil)
		first, err := b.Draw(ctx, m, code)
		require.NoError(t, err)
		m.SentFrom = "other@mail.example.com"
		then, err := b.Draw(ctx, m, code)
		require.NoError(t, err)
		assert.Equal(t, `"Beta" <other@mail.example.com>`, then.From)
		then.From = first.From
		assert.Equal(t, first, then)
	})

	t.Run("a text", func(t *testing.T) {
		t.Parallel()
		m := drawOf(t, "sign_in_code_text", map[string]string{"expires_in": "600"})
		m.SentFrom = drawAddress
		got, err := b.Draw(ctx, m, code)
		require.NoError(t, err)
		assert.Equal(t, "BetaApp", got.From)
		assert.True(t, strings.HasPrefix(got.Text, "908172 is your code for Beta."), got.Text)
		assert.Empty(t, got.Subject+got.HTML+got.ReplyTo)
	})

	for name, c := range map[string]struct {
		kind, fields string
		secret       map[string]string
		says         string
	}{
		"a value the caller forgot":       {"way_added", `{}`, nil, "what"},
		"no values at all":                {"place_ended", ``, nil, "tenant"},
		"the values are none":             {"place_ended", `null`, nil, "tenant"},
		"a code the caller forgot":        {"sign_in_code", `{}`, nil, "code"},
		"a kind that is not one":          {"smoke_signal", `{}`, nil, "smoke_signal"},
		"values that cannot be read":      {"add_address_code", `{"account": 5550123}`, code, "values"},
		"a code among what is kept":       {"sign_in_code", `{"code": "5550123"}`, code, "code"},
		"a value that is not in its form": {"place_given", `{"tenant": "Acme", "role": "5550123"}`, nil, "role"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := b.Draw(ctx, identity.Outgoing{ID: identity.NewID(), Kind: c.kind, Fields: json.RawMessage(c.fields)}, c.secret)
			require.ErrorContains(t, err, c.says)
			assert.NotContains(t, err.Error(), "5550123", "an error holds no value")
			assert.NotContains(t, err.Error(), "908172", "an error holds no code")
			assert.Empty(t, got)
		})
	}

	t.Run("the database fails", func(t *testing.T) {
		t.Parallel()
		stopped, stop := context.WithCancel(ctx)
		stop()
		m := drawOf(t, "place_ended", map[string]string{"tenant": "Acme"})
		_, err := b.Draw(stopped, m, nil)
		require.ErrorIs(t, err, context.Canceled, "the words")
		m.TenantID = acme
		_, err = b.Draw(stopped, m, nil)
		require.ErrorIs(t, err, context.Canceled, "the company")
	})
}

func TestDrawTellsNothingOfTheServer(t *testing.T) {
	t.Parallel()
	b, ctx := newDrawBench(t)
	drawExample := func(ctx context.Context, t *testing.T, kind string) (identity.Drawn, error) {
		t.Helper()
		fields, secret := exampleOf(kind, "Acme", valuesNow)
		return b.Draw(ctx, drawOf(t, kind, fields), secret)
	}

	for kind, k := range identity.Kinds {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			_, err := drawExample(lookFor(ctx, identity.ProjectLook{}), t, kind)
			drawRefused(t, err, connect.CodeFailedPrecondition, refusal.LookNameMissing)

			got, err := drawExample(lookFor(ctx, identity.ProjectLook{Name: "Beta"}), t, kind)
			if slices.Contains(k.Required, "link") {
				drawRefused(t, err, connect.CodeFailedPrecondition, refusal.LinkBaseMissing)
				return
			}
			require.NoError(t, err)
			assert.NotContains(t, got.Text+got.HTML, "http", "a project that names no page shows none")
			assert.NotContains(t, got.Text+got.HTML, "mailto:")
			assert.NotContains(t, got.HTML, "<img")
			assert.Empty(t, got.ReplyTo)
			if k.Channel == "text" {
				assert.Empty(t, got.From)
				return
			}
			assert.Equal(t, `"Beta" <hello@mail.example.com>`, got.From)
			assert.True(t, strings.HasSuffix(got.Text, "\n\n-- \nBeta\n"), "the foot is the name alone")
		})
	}

	t.Run("a mark on a host the project does not name", func(t *testing.T) {
		t.Parallel()
		look := drawLook()
		look.LogoHosts = []string{"img.example.com"}
		m := drawOf(t, "place_ended", map[string]string{"tenant": "Acme"})
		m.TenantID = b.company(ctx, t, "Acme", "acme.example", identity.TenantLook{LogoURL: drawCompanyMark})
		got, err := b.Draw(lookFor(ctx, look), m, nil)
		require.NoError(t, err)
		assert.NotContains(t, got.HTML, "cdn.example.com")
		assert.NotContains(t, got.HTML, "<img")
	})
}

func TestSheetOfEveryKind(t *testing.T) {
	t.Parallel()
	l := testLibrary(t)
	look := drawLook()

	for kind, k := range identity.Kinds {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			sh := drawSheet(t, l, kind, look, drawCompany())

			var said []string
			places := make(map[lineIs]int)
			for _, row := range sh.Lines {
				said = append(said, row.Text)
				places[row.Is]++
			}
			body := strings.Join(said, "\n")
			assert.NotContains(t, sh.Subject+body+strings.Join(sh.Notices, ""), "{")
			assert.NotContains(t, sh.Subject+body+strings.Join(sh.Notices, ""), "}")

			fields, secret := exampleOf(kind, "Acme", valuesNow)
			vals, err := l.valuesFor(kind, fields, secret, look, English)
			require.NoError(t, err)
			for _, name := range k.Required {
				switch name {
				case "link":
					assert.Equal(t, 1, places[lineButton])
				case "report_link":
					require.NotNil(t, sh.Report)
					assert.Equal(t, "https://app.example.com/report-invitation?token=example", sh.Report.Href)
				default:
					assert.Contains(t, body, vals[name], name)
				}
			}
			assert.Equal(t, slices.Contains(k.Required, "report_link"), sh.Report != nil)

			hasCode := slices.Contains(k.Required, "code")
			opens := hasCode || slices.Contains([]string{"set_up_account", "reset_password"}, kind)
			assert.Equal(t, opens, len(sh.Notices) > 0, "a code or a link says what it is for")
			assert.Equal(t, "Beta", sh.Product)
			assert.False(t, sh.RightToLeft)
			assert.Empty(t, sh.Test)
			if k.Channel == "text" {
				assert.Empty(t, sh.Subject)
				assert.Empty(t, sh.Foot)
				assert.Nil(t, sh.Box)
				return
			}

			assert.Equal(t, hasCode, strings.HasPrefix(sh.Subject, "123456 "), sh.Subject)
			assert.NotContains(t, sh.Heading+sh.Preview, "123456")
			assert.NotEmpty(t, sh.Heading)
			assert.Equal(t, hasCode, places[lineCode] == 1)
			assert.Equal(t, drawMark, sh.LogoURL)
			assert.Equal(t, "#1a3c8c", sh.Paint.Button)
			assert.Len(t, sh.Foot, 4)
			if showsCompany(kind) {
				require.NotNil(t, sh.Box)
				assert.Equal(t, drawCompanyMark, sh.Box.LogoURL)
				assert.Equal(t, kind == "invitation", len(sh.Box.Note) > 0)
			} else {
				assert.Nil(t, sh.Box)
			}

			w, _ := l.builtIn(kind, English)
			tested, err := l.sheetOf(kind, w, fields, secret, look, drawCompany(), true)
			require.NoError(t, err)
			assert.Equal(t, "Test: "+sh.Subject, tested.Subject)
			assert.Equal(t, "test mark", tested.Test)
			tested.Subject, tested.Test = sh.Subject, ""
			assert.Equal(t, sh, tested, "a test is the same message but for its mark")
		})
	}

	code, _ := l.builtIn("sign_in_code", English)
	secret := map[string]string{"code": "123456"}
	t.Run("a project with no mark, and one whose host it does not name", func(t *testing.T) {
		t.Parallel()
		for _, change := range []func(*identity.ProjectLook){
			func(l *identity.ProjectLook) { l.LogoURL = "" },
			func(l *identity.ProjectLook) { l.LogoHosts = nil },
		} {
			other := drawLook()
			change(&other)
			sh, err := l.sheetOf("sign_in_code", code, nil, secret, other, nil, false)
			require.NoError(t, err)
			assert.Empty(t, sh.LogoURL)
		}
	})

	t.Run("a language that is written from right to left", func(t *testing.T) {
		t.Parallel()
		w := code
		w.Language = "ar"
		sh, err := l.sheetOf("sign_in_code", w, nil, secret, look, nil, false)
		require.NoError(t, err)
		assert.True(t, sh.RightToLeft)
		assert.Equal(t, "ar", sh.Language)
	})

	t.Run("a colour that is none", func(t *testing.T) {
		t.Parallel()
		other := drawLook()
		other.Color = "red"
		_, err := l.sheetOf("sign_in_code", code, nil, secret, other, nil, false)
		require.Error(t, err)
	})
}

func TestDrawnByChannel(t *testing.T) {
	t.Parallel()
	l := testLibrary(t)
	drawn := func(t *testing.T, kind string, look identity.ProjectLook, outbox *drawMail) (identity.Drawn, error) {
		t.Helper()
		ctx := identity.WithProject(t.Context(), identity.Project{ID: "beta", Look: look})
		return New(Deps{Library: l, Mail: outbox}).drawn(ctx, kind, drawSheet(t, l, kind, look, nil), "123456")
	}
	inUse := &drawMail{address: drawAddress}
	broken := errors.New("the connection is gone")

	t.Run("a mail has every part", func(t *testing.T) {
		t.Parallel()
		got, err := drawn(t, "sign_in_code", drawLook(), inUse)
		require.NoError(t, err)
		assert.Equal(t, `"Beta" <hello@mail.example.com>`, got.From)
		assert.Equal(t, "answers@example.com", got.ReplyTo)
		assert.Equal(t, "123456 sign in code in Beta", got.Subject)
		assert.Contains(t, got.Text, "\n123456\n")
		assert.True(t, strings.HasPrefix(got.HTML, "<!DOCTYPE html>"))
		assert.Equal(t, English, got.Language)
	})

	t.Run("a text has its words and a sender alone", func(t *testing.T) {
		t.Parallel()
		got, err := drawn(t, "sign_in_code_text", drawLook(), &drawMail{fails: broken})
		require.NoError(t, err, "no mail is asked for")
		assert.Equal(t, identity.Drawn{
			From: "BetaApp", Language: English,
			Text: "123456 is your code for Beta. It works for 10 minutes. text sign in code text Beta\n@app.example.com #123456",
		}, got)

		look := drawLook()
		look.TextName = ""
		got, err = drawn(t, "sign_in_code_text", look, inUse)
		require.NoError(t, err)
		assert.Empty(t, got.From, "it leaves under a number")
	})

	t.Run("nothing to send from, and no address for answers", func(t *testing.T) {
		t.Parallel()
		look := drawLook()
		look.ReplyTo = ""
		got, err := drawn(t, "sign_in_code", look, &drawMail{})
		require.NoError(t, err, "a preview shows it")
		assert.Empty(t, got.From)
		assert.Empty(t, got.ReplyTo)
		assert.NotEmpty(t, got.HTML)
	})

	t.Run("the address cannot be read", func(t *testing.T) {
		t.Parallel()
		got, err := drawn(t, "sign_in_code", drawLook(), &drawMail{fails: broken})
		require.ErrorIs(t, err, broken)
		assert.Empty(t, got)
	})
}

func TestFromOfAChannel(t *testing.T) {
	t.Parallel()
	broken := errors.New("the connection is gone")
	named := identity.ProjectLook{Name: "Beta", TextName: "BetaApp"}

	for name, c := range map[string]struct {
		channel string
		look    identity.ProjectLook
		outbox  drawMail
		want    string
	}{
		"mail":                        {"mail", named, drawMail{address: drawAddress}, "Beta <hello@mail.example.com>"},
		"mail in letters of its own":  {"mail", identity.ProjectLook{Name: "Bäcker"}, drawMail{address: drawAddress}, "Bäcker <hello@mail.example.com>"},
		"mail with a name for it":     {"mail", identity.ProjectLook{Name: "Beta", SenderName: "Beta News"}, drawMail{address: drawAddress}, "Beta News <hello@mail.example.com>"},
		"mail of a project unnamed":   {"mail", identity.ProjectLook{}, drawMail{address: drawAddress}, "hello@mail.example.com"},
		"mail with nothing to send":   {"mail", named, drawMail{}, ""},
		"a text with a name":          {"text", named, drawMail{fails: broken}, "BetaApp"},
		"a text with none of its own": {"text", identity.ProjectLook{Name: "Beta"}, drawMail{fails: broken}, "Beta"},
		"a text of a project unnamed": {"text", identity.ProjectLook{}, drawMail{fails: broken}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := identity.WithProject(t.Context(), identity.Project{ID: "beta", Look: c.look})
			got, err := New(Deps{Mail: &c.outbox}).From(ctx, c.channel)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	s := New(Deps{Mail: &drawMail{fails: broken}})
	_, err := s.From(t.Context(), "mail")
	require.ErrorIs(t, err, broken)
	_, err = s.From(t.Context(), "smoke")
	require.ErrorContains(t, err, "smoke")
}

func TestFromLine(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		look identity.ProjectLook
		want string
		read string
	}{
		"the product's name": {identity.ProjectLook{Name: "Beta"}, `"Beta" <hello@mail.example.com>`, "Beta"},
		"a name for senders": {identity.ProjectLook{Name: "Beta", SenderName: "Beta News"}, `"Beta News" <hello@mail.example.com>`, "Beta News"},
		"no name":            {identity.ProjectLook{}, `<hello@mail.example.com>`, ""},
		"signs of the line itself": {
			identity.ProjectLook{Name: `Beta, "Inc" <bob@acme.example>`},
			`"Beta, \"Inc\" <bob@acme.example>" <hello@mail.example.com>`, `Beta, "Inc" <bob@acme.example>`,
		},
		"letters outside ASCII": {
			identity.ProjectLook{Name: "Bäcker"}, `=?utf-8?q?B=C3=A4cker?= <hello@mail.example.com>`, "Bäcker",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := fromLine(c.look, drawAddress)
			assert.Equal(t, c.want, got)

			// A mail program reads back the name and the address, and nothing else.
			read, err := mail.ParseAddress(got)
			require.NoError(t, err)
			assert.Equal(t, mail.Address{Name: c.read, Address: drawAddress}, *read)
		})
	}
	assert.Empty(t, fromLine(identity.ProjectLook{Name: "Beta"}, ""), "nothing to send from")
}
