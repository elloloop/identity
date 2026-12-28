package grantweb

import (
	"encoding/base64"
	"errors"
	"net/http"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// webBasic writes a name and a secret into the header as they are.
func webBasic(name, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(name+":"+secret))
}

// It serves uc.kept and s.secret.
func TestCredentials(t *testing.T) {
	t.Parallel()
	const signed = "eyJ.a.word"
	for name, tt := range map[string]struct {
		header, form string
		want         grant.Credentials
		proof        bool
		wrong        bool
	}{
		"by its name alone": {
			form: webForm("client_id", "app1"), want: grant.Credentials{ClientID: "app1"},
		},
		"by a secret in the header": {
			header: webBasic("app1", "s3cret"), want: grant.Credentials{ClientID: "app1", Secret: "s3cret"}, proof: true,
		},
		"by a secret in the header, and its name in the form too": {
			header: webBasic("app1", "s3cret"), form: webForm("client_id", "app1"),
			want: grant.Credentials{ClientID: "app1", Secret: "s3cret"}, proof: true,
		},
		"by a secret in the form": {
			form: webForm("client_id", "app1", "client_secret", "s3cret"),
			want: grant.Credentials{ClientID: "app1", Secret: "s3cret"}, proof: true,
		},
		"by a word it signed": {
			form: webForm("client_id", "app1", "client_assertion", signed, "client_assertion_type", assertionType),
			want: grant.Credentials{ClientID: "app1", Assertion: signed}, proof: true,
		},
		"by a word it signed, which has its name": {
			form: webForm("client_assertion", signed, "client_assertion_type", assertionType),
			want: grant.Credentials{Assertion: signed}, proof: true,
		},
		"by a header with an empty secret, as one that has none": {
			header: webBasic("app1", ""), want: grant.Credentials{ClientID: "app1"}, proof: true,
		},
		"by a form with an empty secret, as one that has none": {
			form: webForm("client_id", "app1", "client_secret", ""), want: grant.Credentials{ClientID: "app1"},
		},
		"not at all": {want: grant.Credentials{}},
		"in the header and in the form": {
			header: webBasic("app1", "s3cret"), form: webForm("client_secret", "s3cret"), proof: true, wrong: true,
		},
		"in the header and by a word": {
			header: webBasic("app1", ""), form: webForm("client_assertion", signed, "client_assertion_type", assertionType),
			proof: true, wrong: true,
		},
		"in the form and by a word": {
			form:  webForm("client_secret", "s3cret", "client_assertion", signed, "client_assertion_type", assertionType),
			proof: true, wrong: true,
		},
		"as one in the header and another in the form": {
			header: webBasic("app1", "s3cret"), form: webForm("client_id", "app2"), proof: true, wrong: true,
		},
		"by a word of another type": {
			form:  webForm("client_assertion", signed, "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:saml2-bearer"),
			proof: true, wrong: true,
		},
		"by a word of no type":       {form: webForm("client_assertion", signed), proof: true, wrong: true},
		"by a type without its word": {form: webForm("client_assertion_type", assertionType), proof: true, wrong: true},
		"by a header that cannot be read": {
			header: "Basic !", form: webForm("client_id", "app1"), proof: true, wrong: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := webAsk(http.MethodPost, grant.TokenPath, tt.form)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			require.NoError(t, r.ParseForm())
			got, proof, err := credentials(r)
			assert.Equal(t, tt.proof, proof)
			if tt.wrong {
				refused, ok := errors.AsType[*identity.Refusal](err)
				require.True(t, ok, "%v", err)
				assert.Equal(t, connect.CodeUnauthenticated, refused.Code)
				assert.Equal(t, refusal.ProgramProofWrong, refused.Reason)
				assert.Zero(t, got)
				for _, never := range []string{"app1", "app2", "s3cret", signed} {
					assert.NotContains(t, refused.Say, never)
				}
				return
			}
			require.NoError(t, err)
			tt.want.Network = webNetwork
			assert.Equal(t, tt.want, got)
		})
	}
}

// It serves uc.kept and s.secret.
func TestBasic(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		header       string
		name, secret string
		sent, broken bool
	}{
		"none":                           {},
		"a plain one":                    {header: webBasic("app1", "s3cret"), name: "app1", secret: "s3cret", sent: true},
		"its kind in small letters":      {header: "basic" + webBasic("app1", "s3cret")[len("Basic"):], name: "app1", secret: "s3cret", sent: true},
		"an address for a name":          {header: webBasic("https%3A%2F%2Feditor.example.com%2Fclient.json", ""), name: "https://editor.example.com/client.json", sent: true},
		"a secret with % and + in it":    {header: webBasic("app1", "a%25b%2Bc+d"), name: "app1", secret: "a%b+c d", sent: true},
		"a colon in the secret":          {header: webBasic("app1", "a:b"), name: "app1", secret: "a:b", sent: true},
		"broken base64":                  {header: "Basic a*b", sent: true, broken: true},
		"no colon":                       {header: "Basic " + base64.StdEncoding.EncodeToString([]byte("app1")), sent: true, broken: true},
		"nothing after its kind":         {header: "Basic", sent: true, broken: true},
		"a name that is badly escaped":   {header: webBasic("%zz", "s"), sent: true, broken: true},
		"a secret that is badly escaped": {header: webBasic("app1", "s3%zzcret"), sent: true, broken: true},
		"another scheme":                 {header: "Bearer s3cret"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := webAsk(http.MethodPost, grant.TokenPath, "")
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			gotName, gotSecret, sent, err := basic(r)
			assert.Equal(t, tt.sent, sent)
			assert.Equal(t, tt.name, gotName)
			assert.Equal(t, tt.secret, gotSecret)
			if tt.broken {
				require.ErrorIs(t, err, errHeader)
				assert.NotContains(t, err.Error(), "%zz", "no part of a secret is in an error")
				return
			}
			require.NoError(t, err)
		})
	}
}
