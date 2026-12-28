package words

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
)

// languageMail stands for the area that sends mail: there is an address to send from.
type languageMail struct{ Mail }

func (languageMail) InUse(context.Context) (address, whose string, err error) {
	return "hello@example.com", FromProject, nil
}

// TestTheLanguageFallsBackStepByStep draws one code for one person again and again, and before each time takes away
// the words it was drawn in the time before. The person chose Brazilian Portuguese, their app is in French, their
// company in German and the project in Spanish.
func TestTheLanguageFallsBackStepByStep(t *testing.T) {
	t.Parallel()
	b, ctx := newLookBench(t)
	ctx = lookFor(ctx, identity.ProjectLook{Name: "Example", DefaultLanguage: "es"})
	b.mail, b.library = languageMail{}, testLibrary(t, "pt")
	storetest.Accounts(ctx, t, b.db, 2)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	acme := b.company(ctx, t, "Acme", "claimed")
	b.keep(ctx, t, acme, "", "", "de")
	require.NoError(t, b.Choose(ctx, alice, "pt-BR"))
	require.NoError(t, b.Heard(ctx, bob, "pt-BR"))

	own := map[string]identity.Words{}
	for _, tag := range []string{"pt-BR", "pt", "fr", "de", "es"} {
		w := languageWords(tag, "the product in "+tag)
		w.ProjectID, w.UpdatedBy, w.UpdatedAtMs = b.project, "alice", 1
		saved, err := b.words.Save(ctx, w)
		require.NoError(t, err)
		require.NotNil(t, saved)
		own[tag] = *saved
	}
	draw := func(t *testing.T, userID, tenantID, asked string) identity.Drawn {
		t.Helper()
		fields, secret := exampleOf("sign_in_code", "", 1000)
		raw, err := json.Marshal(fields)
		require.NoError(t, err)
		drawn, err := b.Draw(ctx, identity.Outgoing{
			ID: identity.NewID(), ProjectID: b.project, Kind: "sign_in_code", Channel: "mail", UserID: userID, TenantID: tenantID,
			ToAddress: "alice@acme.example", Language: asked, Fields: raw,
		}, secret)
		require.NoError(t, err)
		return drawn
	}

	assert.Equal(t, "fr", draw(t, bob, acme, "fr").Language, "the app that asks comes before one they used earlier")
	assert.Equal(t, "pt-BR", draw(t, bob, acme, "").Language, "and that one before the company")
	assert.Equal(t, "de", draw(t, "", acme, "").Language)
	assert.Equal(t, "es", draw(t, "", "", "").Language)

	const never = "notice never pass on"
	for _, step := range []struct {
		name string
		// gone is the language whose own words are taken away first.
		gone string
		// ships is what the service has words in beside English.
		ships    []string
		language string
		says     string
		notice   string
	}{
		{"what they chose", "", []string{"pt"}, "pt-BR", "the product in pt-BR:", "pt " + never},
		{"their language without its region", "pt-BR", []string{"pt"}, "pt", "the product in pt:", "pt " + never},
		{"the words that ship in it", "pt", []string{"pt"}, "pt", "pt It works for pt 10 minutes.", "pt " + never},
		{"the app's, where theirs does not ship", "", nil, "fr", "the product in fr:", never},
		{"the company's", "fr", nil, "de", "the product in de:", never},
		{"the project's default", "de", nil, "es", "the product in es:", never},
		{"English", "es", nil, "en", "It works for 10 minutes.", never},
	} {
		t.Run(step.name, func(t *testing.T) {
			if step.gone != "" {
				done, err := b.words.Delete(ctx, b.project, "sign_in_code", step.gone, own[step.gone].Version)
				require.NoError(t, err)
				require.True(t, done)
			}
			b.library = testLibrary(t, step.ships...)
			drawn := draw(t, alice, acme, "fr")
			assert.Equal(t, step.language, drawn.Language)
			assert.Contains(t, drawn.Text, "123456")
			for part, text := range map[string]string{"the text": drawn.Text, "the HTML": drawn.HTML} {
				assert.Contains(t, text, step.says, part)
				assert.Contains(t, text, step.notice, part)
				if len(step.ships) == 0 {
					assert.NotContains(t, text, "pt "+never, part)
				}
			}
		})
	}
}
