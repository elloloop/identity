package settings

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// mailListing are the default ways with these domains for companies to get names under.
func mailListing(names ...string) identity.ProjectWays {
	return waysWith(func(w *identity.ProjectWays) { w.MailDomains = names })
}

// mailDomain gives a company a verified domain, by the method it was verified with.
func mailDomain(ctx context.Context, db *store.DB, companyID, name, method string) error {
	_, err := db.Exec(ctx, `
		INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'verified', 1, 1, 1)`,
		identity.NewID(), identity.ProjectOf(ctx).ID, companyID, name, method)
	return err
}

func TestCheckMailDomains(t *testing.T) {
	t.Parallel()
	most := make([]string, 20)
	for i := range most {
		most[i] = fmt.Sprintf("mail-%d.example", i)
	}
	for name, listed := range map[string][]string{
		"none": {}, "one": {"mail.example"}, "one under another": {"mail.example", "eu.mail.example"},
		"another script as DNS has it": {"xn--mller-kva.example"}, "digits": {"365.mail.example"}, "as many as there may be": most,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, CheckWays(mailListing(listed...)))
		})
	}
	for name, listed := range map[string][]string{
		"capitals":                       {"Mail.example"},
		"a dot at its end":               {"mail.example."},
		"a dot in front":                 {".mail.example"},
		"any name under it":              {"*.mail.example"},
		"two dots":                       {"mail..example"},
		"another script as it is read":   {"m\u00fcller.example"},
		"a letter that looks alike":      {"m\u0430il.example"},
		"an address":                     {"alice@mail.example"},
		"a page":                         {"https://mail.example"},
		"a port":                         {"mail.example:25"},
		"a space":                        {"mail .example"},
		"a line":                         {"mail.example\n"},
		"an underscore":                  {"mail_1.example"},
		"a part that ends in a dash":     {"mail-.example"},
		"no dot":                         {"localhost"},
		"nothing":                        {""},
		"a number of a computer":         {"192.0.2.1"},
		"what everybody registers under": {"co.uk"},
		"a part too long":                {strings.Repeat("a", 64) + ".example"},
		"too long":                       {strings.Repeat("a.", 124) + "example"},
		"one twice":                      {"mail.example", "mail.example"},
		"one good and one not":           {"acme.example", "Post.example"},
		"too many":                       append([]string{"post.example"}, most...),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			refused := requireWaysRefusal(t, CheckWays(mailListing(listed...)), refusal.SettingInvalid, "ways.mail_domains")
			assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
			if listed[0] != "" {
				assert.NotContains(t, refused.Say, listed[0], "it repeats no value")
			}
		})
	}
}

func TestChangeMailDomains(t *testing.T) {
	t.Parallel()
	const product, record = "product", "dns_txt"
	db, _ := storetest.New(t)
	for name, tc := range map[string]struct {
		before, after []string
		has           map[string]string // the domains of a company, and how each was verified
		reason        refusal.Reason
		say           string
	}{
		"a first one": {after: []string{"mail.example"}, has: map[string]string{"acme.example": record, "notmail.example": record}},
		"a public mail provider's": {
			after: []string{"mail.example", contextPublicMail}, reason: refusal.SettingInvalid, say: "public mail provider's",
		},
		"one a company verified": {
			after: []string{"acme.example"}, has: map[string]string{"acme.example": record}, reason: refusal.SettingInUse, say: "a domain",
		},
		"one above what the staff verified": {
			after: []string{"mail.example", "example.org"}, has: map[string]string{"shop.acme.example.org": "staff", "beta.example.org": record},
			reason: refusal.SettingInUse, say: "2 domains",
		},
		"one that a company got from the product": {
			before: []string{"mail.example"}, after: []string{"mail.example", "acme.mail.example"},
			has: map[string]string{"acme.mail.example": product}, reason: refusal.SettingInUse, say: "a domain",
		},
		"another beside one that is in use": {
			before: []string{"mail.example"}, after: []string{"post.example", "mail.example"}, has: map[string]string{"acme.mail.example": product},
		},
		"one less that nobody uses": {
			before: []string{"mail.example", "post.example"}, after: []string{"mail.example"}, has: map[string]string{"acme.mail.example": product},
		},
		"one less that companies use": {
			before: []string{"mail.example"}, after: []string{},
			has: map[string]string{"acme.mail.example": product, "acme-two.mail.example": product}, reason: refusal.SettingInUse, say: "2 domains",
		},
		"another in its place": {
			before: []string{"mail.example"}, after: []string{"post.example"},
			has: map[string]string{"acme.mail.example": product}, reason: refusal.SettingInUse, say: "a domain",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newContextWorld(db)
			ctx, _ := w.project(t, `{}`)
			company := waysCompany(ctx, t, db, "claimed")
			for domain, method := range tc.has {
				require.NoError(t, mailDomain(ctx, db, company, domain, method))
			}
			// What another product's companies have is not this one's to know.
			beside, _ := w.project(t, `{}`)
			for _, domain := range []string{"beside.mail.example", "beside.post.example"} {
				require.NoError(t, mailDomain(beside, db, waysCompany(beside, t, db, "claimed"), domain, record))
			}

			err := w.checkWithRows(ctx, mailListing(tc.before...), mailListing(tc.after...))
			if tc.reason == "" {
				require.NoError(t, err)
				return
			}
			refused := requireWaysRefusal(t, err, tc.reason, tc.say)
			for domain := range tc.has {
				assert.NotContains(t, refused.Say, domain, "whose it is stays with whoever has it")
			}
		})
	}

	t.Run("a database that does not answer", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, _ := w.project(t, `{}`)
		ended, cancel := context.WithCancel(ctx)
		cancel()
		require.ErrorIs(t, w.changeMailDomains(ended, nil, []string{"mail.example"}), context.Canceled)
		require.ErrorIs(t, w.changeMailDomains(ended, []string{"mail.example"}, nil), context.Canceled)
		require.NoError(t, w.changeMailDomains(ended, []string{"mail.example", "post.example"}, []string{"post.example", "mail.example"}), "nothing changed")
	})
}

// TestAListedDomainAndACompanysAtTheSameMoment lists a domain while a company verifies one under it, each as its own
// service does it. Whoever is second sees the first.
func TestAListedDomainAndACompanysAtTheSameMoment(t *testing.T) {
	t.Parallel()
	const rounds, listing = 30, `{"ways":{"mail_domains":["mail.example"]}}`
	db, _ := storetest.New(t, func(config *pgxpool.Config) { config.MaxConns = 8 })
	w := newContextWorld(db)
	errOfProduct := errors.New("the product's own")

	for round := range rounds {
		ctx, id := w.project(t, `{}`)
		company := waysCompany(ctx, t, db, "claimed")
		failed := waysAtOnce(func() error {
			_, err := w.Save(ctx, id, 1, listing)
			return err
		}, func() error {
			return db.InTx(ctx, func(ctx context.Context) error {
				ctx, err := w.Hold(ctx)
				if err != nil {
					return err
				}
				if door.OfProduct(identity.ProjectOf(ctx).Ways.MailDomains, "acme.mail.example") {
					return errOfProduct
				}
				return mailDomain(ctx, db, company, "acme.mail.example", "dns_txt")
			})
		})
		if failed[0] == nil {
			require.ErrorIs(t, failed[1], errOfProduct, "round %d: the domain is listed, so nobody verifies one under it", round)
			continue
		}
		requireWaysRefusal(t, failed[0], refusal.SettingInUse, "ways.mail_domains")
		require.NoError(t, failed[1], "round %d: the company has the domain, so nothing above it is listed", round)
	}
}
