package words

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

var (
	// drawWrites finds a statement that changes what is kept, or locks it to do so.
	drawWrites = regexp.MustCompile(`(?i)\b(insert|update|delete)\b`)
	// drawAddresses finds the address of a page as it stands in a text.
	drawAddresses = regexp.MustCompile(`https?://\S+`)
)

// TestAMessageIsDrawnFromWhatIsKept draws from what a project, a company and a person saved, as whoever sends a
// message does.
func TestAMessageIsDrawnFromWhatIsKept(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b, ctx := newDrawBench(t, cut.Into)
	storetest.Accounts(ctx, t, b.db, 1)
	alice := storetest.AccountID(ctx, 1)
	require.NoError(t, b.languages.Choose(ctx, identity.ProjectOf(ctx).ID, alice, "pt", 1))
	b.write(ctx, t, identity.Words{
		Kind: "sign_in_code", Language: "pt", Subject: "Entre em {product}",
		Body: "Seu código:\n\n{code}\n\nVale por {expires_in}.",
	})
	acme := b.company(ctx, t, "Acme", "acme.example",
		identity.TenantLook{LogoURL: drawCompanyMark, Help: "The front desk", Language: "de"})

	var ran []string
	draw := func(ctx context.Context, t *testing.T, m identity.Outgoing, secret map[string]string) identity.Drawn {
		t.Helper()
		cut.When(func(sql string) storetest.Fate {
			ran = append(ran, sql)
			return storetest.Answered
		})
		defer cut.When(nil)
		drawn, err := b.Draw(ctx, m, secret)
		require.NoError(t, err)
		return drawn
	}
	ended := drawOf(t, "place_ended", map[string]string{"tenant": "Acme"})
	ended.UserID, ended.TenantID = alice, acme

	t.Run("a code for an app in Portuguese, before anybody is known", func(t *testing.T) {
		m := drawOf(t, "sign_in_code", map[string]string{
			"asked_from": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "asked_at": "1767276000000",
			"expires_in": "600",
		})
		m.Language = "pt-BR"
		got := draw(ctx, t, m, map[string]string{"code": "908172"})
		assert.Equal(t, "pt", got.Language)
		assert.Equal(t, "pt 908172 Entre em Beta", got.Subject)
		assert.Contains(t, got.Text, "Seu código:\n\n908172\n\nVale por pt 10 minutes.\n\npt notice sign in code Beta\npt notice asked ")
		assert.Contains(t, got.Text, "\npt notice never pass on\npt notice not you\n\n-- \nBeta\n")
		page := drawRead(t, got.HTML)
		assert.Contains(t, page.texts, "908172")
		assert.Contains(t, page.texts, "pt notice sign in code Beta")
		assert.Equal(t, []string{drawMark}, page.marks)
	})

	t.Run("news for somebody who chose a language", func(t *testing.T) {
		got := draw(ctx, t, ended, nil)
		assert.Equal(t, "pt", got.Language)
		assert.Equal(t, "pt place ended in Beta", got.Subject)
		assert.Contains(t, got.Text, "pt box company pt “Acme”\npt box verified acme\u2060.\u2060example\n")
		assert.Equal(t, []string{drawMark, drawCompanyMark}, drawRead(t, got.HTML).marks)
	})

	t.Run("an invitation in the company's language", func(t *testing.T) {
		m := drawOf(t, "invitation", map[string]string{
			"tenant": "Acme", "inviter": "Dana Jones", "inviter_address": "dana@beta.example", "note": "Welcome\nMore at evil.example",
		})
		m.TenantID = acme
		got := draw(ctx, t, m, map[string]string{"link": "one", "report_link": "two"})
		assert.Equal(t, "de", got.Language)
		assert.Contains(t, got.Text, "The tenant is de “Acme”\n")
		assert.Contains(t, got.Text, "The inviter address is dana@beta.example\n")
		assert.Contains(t, got.Text, "de box note Dana Jones\n> Welcome\n> More at evil\u2060.\u2060example\n")

		const accept, report = "https://app.example.com/tenant-invitation?token=one", "https://app.example.com/report-invitation?token=two"
		assert.Equal(t, []string{accept, report, "https://example.com/terms", "https://example.com/privacy"},
			drawAddresses.FindAllString(got.Text, -1))
		page := drawRead(t, got.HTML)
		assert.Equal(t, []string{
			accept, accept, report, "mailto:help@example.com", "https://example.com/terms", "https://example.com/privacy",
		}, page.links)
		assert.Equal(t, []string{drawMark, drawCompanyMark}, page.marks)
	})

	t.Run("a company that is suspended, and marks from a host that is named no longer", func(t *testing.T) {
		_, err := b.db.Exec(ctx, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, acme)
		require.NoError(t, err)
		look := drawLook()
		look.LogoHosts = nil
		page := drawRead(t, draw(lookFor(ctx, look), t, ended, nil).HTML)
		assert.Empty(t, page.marks)
		assert.Contains(t, page.texts, "Beta", "the name stands where the mark was")
		assert.Contains(t, page.texts, "pt box company pt “Acme”")
	})

	assert.NotEmpty(t, ran)
	for _, sql := range ran {
		assert.NotRegexp(t, drawWrites, sql, "drawing keeps nothing")
	}
}

// drawMails says which address the mail of each project leaves under.
type drawMails struct {
	Mail
	of map[string]string
}

func (m drawMails) InUse(ctx context.Context) (address, whose string, err error) {
	return m.of[identity.ProjectOf(ctx).ID], FromProject, nil
}

// TestTwoProjectsShareNothing draws every message for two products of one server. A person who has both never learns
// from a message of one that the other is there.
func TestTwoProjectsShareNothing(t *testing.T) {
	t.Parallel()
	b, base := newDrawBench(t)
	shop := lookFor(base, identity.ProjectLook{
		Name: "Acme Shop", LogoURL: "https://cdn.shop.example/mark.png", LogoHosts: []string{"cdn.shop.example"}, Color: "#7a1f1f",
		Support: "help@shop.example", TermsURL: "https://shop.example/terms", PrivacyURL: "https://shop.example/privacy",
		SenderName: "Acme Orders", ReplyTo: "answers@shop.example", TextName: "AcmeShop", TextDomain: "shop.example",
		LinkBase: "https://go.shop.example", CodeInSubject: true,
	})
	mailer := lookFor(storetest.Project(t, b.db), identity.ProjectLook{Name: "Beta Mail", LinkBase: "https://go.mailer.example"})
	nameless := storetest.Project(t, b.db)
	b.mail = drawMails{of: map[string]string{
		identity.ProjectOf(shop).ID:   "hello@shop.example",
		identity.ProjectOf(mailer).ID: "hello@mailer.example",
	}}
	b.write(shop, t, identity.Words{
		Kind: "sign_in_code", Language: English, Subject: "Come to the counter", Body: "At the counter, say {code}",
	})
	company := b.company(shop, t, "Gamma", "gamma.example", identity.TenantLook{LogoURL: "https://cdn.shop.example/gamma.png"})

	shops := []string{"Acme Shop", "Acme Orders", "AcmeShop", "shop.example", "#7a1f1f", "counter", "gamma"}
	mailers := []string{"Beta Mail", "mailer.example"}

	for kind, k := range identity.Kinds {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			fields, secret := exampleOf(kind, "Gamma", valuesNow)
			m := drawOf(t, kind, fields)
			m.TenantID = company
			all := func(d identity.Drawn) string {
				return strings.Join([]string{d.From, d.ReplyTo, d.Subject, d.Text, d.HTML}, "\n")
			}

			ofShop, err := b.Draw(shop, m, secret)
			require.NoError(t, err)
			assert.Contains(t, all(ofShop), "Acme Shop")
			assert.Equal(t, kind == "sign_in_code", strings.Contains(ofShop.Text, "counter"))
			for _, theirs := range mailers {
				assert.NotContains(t, all(ofShop), theirs)
			}

			// The company is one of the shop's, so the other product knows nothing of it but what the message says.
			ofMailer, err := b.Draw(mailer, m, secret)
			require.NoError(t, err)
			assert.Contains(t, all(ofMailer), "Beta Mail")
			for _, theirs := range shops {
				assert.NotContains(t, all(ofMailer), theirs)
			}
			if k.Channel == "mail" {
				assert.Equal(t, `"Acme Orders" <hello@shop.example>`, ofShop.From)
				assert.Equal(t, `"Beta Mail" <hello@mailer.example>`, ofMailer.From)
				assert.True(t, strings.HasSuffix(ofMailer.Text, "\n\n-- \nBeta Mail\n"), "what it did not set is not there")
				assert.Empty(t, drawRead(t, ofMailer.HTML).marks)
			}

			got, err := b.Draw(nameless, m, secret)
			drawRefused(t, err, connect.CodeFailedPrecondition, refusal.LookNameMissing)
			assert.Empty(t, got)
		})
	}
}
