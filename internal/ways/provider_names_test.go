package ways

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/oauth"
)

// providerAcme is a company with two domains, as the controller of one of them.
func providerAcme(domain string, rule identity.TenantRule) *identity.Controller {
	return &identity.Controller{TenantID: "tenant-acme", DomainID: "domain of " + domain, Domain: domain, Rule: rule}
}

func TestProvenBy(t *testing.T) {
	t.Parallel()
	ruled := identity.TenantRule{AddressWays: []string{identity.WayProvider}, AddressProviders: []string{"google"}}
	account := func(address, domain string) identity.Name {
		return identity.Name{Kind: identity.KindProvider, Value: providerAccount, Source: "google", Address: address, Domain: domain}
	}
	mail := func(address, value, domain string) identity.Name {
		return identity.Name{Kind: identity.KindEmail, Value: value, Address: address, Domain: domain}
	}

	for name, c := range map[string]struct {
		id    oauth.Identity
		names []identity.Name
		runs  bool
		// leftOut is what the log says of an address that was not proved, and of the company on its domain.
		leftOut, company string
	}{
		"public mail": {
			id:    oauth.Identity{Email: "Alice@example.com", EmailVerified: true},
			names: []identity.Name{account("alice@example.com", "example.com"), mail("alice@example.com", "alice@example.com", "example.com")},
		},
		"an address in another way of writing it": {
			id:    oauth.Identity{Email: "a.lice+news@gmail.com", EmailVerified: true},
			names: []identity.Name{account("a.lice+news@gmail.com", "gmail.com"), mail("a.lice+news@gmail.com", "alice@gmail.com", "gmail.com")},
		},
		"a company's address, from the account it runs": {
			id:    oauth.Identity{Email: "alice@acme.example", EmailVerified: true, OrganisationDomain: "acme.example"},
			names: []identity.Name{account("alice@acme.example", "acme.example"), mail("alice@acme.example", "alice@acme.example", "acme.example")},
			runs:  true,
		},
		"a company's second domain": {
			id:    oauth.Identity{Email: "alice@acme-labs.example", EmailVerified: true, OrganisationDomain: "acme.example"},
			names: []identity.Name{account("alice@acme-labs.example", "acme-labs.example"), mail("alice@acme-labs.example", "alice@acme-labs.example", "acme-labs.example")},
			runs:  true,
		},
		"an account of another company": {
			id:      oauth.Identity{Email: "alice@acme.example", EmailVerified: true, OrganisationDomain: "beta.example"},
			names:   []identity.Name{account("alice@acme.example", "acme.example")},
			leftOut: addressNotCompanys, company: "tenant-acme",
		},
		"an account of an organisation nobody here knows": {
			id:      oauth.Identity{Email: "alice@acme.example", EmailVerified: true, OrganisationDomain: "elsewhere.example"},
			names:   []identity.Name{account("alice@acme.example", "acme.example")},
			leftOut: addressNotCompanys, company: "tenant-acme",
		},
		"a private account with a company's address": {
			id:      oauth.Identity{Email: "alice@acme.example", EmailVerified: true},
			names:   []identity.Name{account("alice@acme.example", "acme.example")},
			leftOut: addressNotCompanys, company: "tenant-acme",
		},
		"a company that takes another provider": {
			id:      oauth.Identity{Email: "alice@beta.example", EmailVerified: true, OrganisationDomain: "beta.example"},
			names:   []identity.Name{account("alice@beta.example", "beta.example")},
			runs:    true,
			leftOut: addressOtherWayOnly, company: "tenant-beta",
		},
		"an organisation on a domain that no company here has": {
			id:    oauth.Identity{Email: "alice@elsewhere.example", EmailVerified: true, OrganisationDomain: "elsewhere.example"},
			names: []identity.Name{account("alice@elsewhere.example", "elsewhere.example"), mail("alice@elsewhere.example", "alice@elsewhere.example", "elsewhere.example")},
			runs:  true,
		},
		"no address": {
			names: []identity.Name{account("", "")},
		},
		"not verified": {
			id:      oauth.Identity{Email: "alice@example.com"},
			names:   []identity.Name{account("alice@example.com", "example.com")},
			leftOut: addressNotVerified,
		},
		"a relay address": {
			id:    oauth.Identity{Email: "x7k2@relay.example.net", EmailVerified: true},
			names: []identity.Name{account("x7k2@relay.example.net", "relay.example.net"), mail("x7k2@relay.example.net", "x7k2@relay.example.net", "relay.example.net")},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newProviderWorld()
			w.rules.companies = map[string]*identity.Controller{
				"acme.example":      providerAcme("acme.example", ruled),
				"acme-labs.example": providerAcme("acme-labs.example", ruled),
				"beta.example": {TenantID: "tenant-beta", Domain: "beta.example", Rule: identity.TenantRule{
					AddressWays: []string{identity.WayProvider}, AddressProviders: []string{"microsoft"},
				}},
			}
			c.id.ProviderUserID, c.id.Name = providerAccount, "Alice Example"
			proven, err := w.provenBy(codesContext(t, identity.Caller{}), "google", c.id)
			require.NoError(t, err)
			assert.Equal(t, identity.Proven{
				Way: identity.WayProvider, Source: "google", Names: c.names, ProviderRunsAccount: c.runs,
				Profile: identity.Profile{Name: "Alice Example"},
			}, proven)

			lines := w.logs.FilterMessage("provider_address_not_proved").All()
			if c.leftOut == "" {
				assert.Empty(t, lines)
				return
			}
			require.Len(t, lines, 1)
			said := lines[0].ContextMap()
			assert.Equal(t, c.leftOut, said["why"])
			assert.Equal(t, "google", said["provider"])
			if c.company != "" {
				assert.Equal(t, c.company, said["tenant_id"])
			}
			for field, value := range said {
				assert.NotContains(t, value, "alice", "%s names the address", field)
			}
		})
	}

	t.Run("no account", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		proven, err := w.provenBy(codesContext(t, identity.Caller{}), "google", oauth.Identity{Email: "alice@example.com", EmailVerified: true})
		authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)
		assert.Empty(t, proven.Names)
	})

	t.Run("an address that is none", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		w.names.err = identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid, "That is not an address.")
		proven, err := w.provenBy(codesContext(t, identity.Caller{}), "google",
			oauth.Identity{ProviderUserID: providerAccount, Email: "alice", EmailVerified: true, OrganisationDomain: "acme.example"})
		require.NoError(t, err)
		assert.Equal(t, []identity.Name{account("", "")}, proven.Names)
		assert.False(t, proven.ProviderRunsAccount)
		lines := w.logs.FilterMessage("provider_address_not_proved").All()
		require.Len(t, lines, 1)
		assert.Equal(t, addressIsNone, lines[0].ContextMap()["why"])
	})

	// The account still opens what it opened before. With the address on it, the company would have it, and so would
	// whoever reads the mailbox.
	t.Run("an address that its company keeps for nobody", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		w.names.shared = []string{"info@acme.example"}
		w.rules.companies = map[string]*identity.Controller{"acme.example": providerAcme("acme.example", identity.TenantRule{
			AddressWays: []string{identity.WayProvider}, AddressProviders: []string{"google"},
		})}
		proven, err := w.provenBy(codesContext(t, identity.Caller{}), "google", oauth.Identity{
			ProviderUserID: providerAccount, Email: "Info+Alice@acme.example", EmailVerified: true, OrganisationDomain: "acme.example",
		})
		require.NoError(t, err)
		assert.Equal(t, []identity.Name{account("", "")}, proven.Names)
		lines := w.logs.FilterMessage("provider_address_not_proved").All()
		require.Len(t, lines, 1)
		assert.Equal(t, addressShared, lines[0].ContextMap()["why"])
	})

	for name, broken := range map[string]func(w *providerWorld){
		"the address cannot be read":  func(w *providerWorld) { w.names.err = errCodesDown },
		"what is kept cannot be read": func(w *providerWorld) { w.names.sharedErr = errCodesDown },
		"the company cannot be read":  func(w *providerWorld) { w.rules.err = errCodesDown },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newProviderWorld()
			broken(w)
			_, err := w.provenBy(codesContext(t, identity.Caller{}), "google",
				oauth.Identity{ProviderUserID: providerAccount, Email: "alice@acme.example", EmailVerified: true})
			authenticatorFault(t, err)
			require.ErrorIs(t, err, errCodesDown)
			assert.NotContains(t, err.Error(), "alice")
		})
	}
}

func TestAddressProved(t *testing.T) {
	t.Parallel()
	silent := identity.TenantRule{}
	google := identity.TenantRule{AddressWays: []string{identity.WayEmailCode, identity.WayProvider}, AddressProviders: []string{"google"}}
	codes := identity.TenantRule{AddressWays: []string{identity.WayEmailCode}}
	unnamed := identity.TenantRule{AddressWays: []string{identity.WayEmailCode, identity.WayProvider}}
	noWay := identity.TenantRule{AddressProviders: []string{"google"}}
	for name, c := range map[string]struct {
		provider string
		id       oauth.Identity
		company  *identity.Controller
		same     bool
		want     bool
	}{
		"public mail":               {id: oauth.Identity{Email: "alice@example.com", EmailVerified: true}, want: true},
		"not verified":              {id: oauth.Identity{Email: "alice@example.com"}},
		"no address":                {id: oauth.Identity{EmailVerified: true}},
		"tagged":                    {id: oauth.Identity{Email: "alice+news@example.com", EmailVerified: true}},
		"tagged at Gmail":           {id: oauth.Identity{Email: "alice+news@gmail.com", EmailVerified: true}, want: true},
		"an account of the company": {company: providerAcme("acme.example", google), same: true, want: true},
		"a rule that says nothing":  {company: providerAcme("acme.example", silent), same: true},
		"a private account":         {company: providerAcme("acme.example", silent)},
		"a private account, where the company takes the provider": {company: providerAcme("acme.example", google)},
		"a company that takes no provider":                        {company: providerAcme("acme.example", codes), same: true},
		"a company that takes providers and names none":           {company: providerAcme("acme.example", unnamed), same: true},
		"a company that names a provider for no way":              {company: providerAcme("acme.example", noWay), same: true},
		"a company that takes another":                            {provider: "microsoft", company: providerAcme("acme.example", google), same: true},
		"not verified, of the company": {
			id: oauth.Identity{Email: "alice@acme.example"}, company: providerAcme("acme.example", google), same: true,
		},
		"tagged, of the company": {
			id:      oauth.Identity{Email: "alice+news@acme.example", EmailVerified: true},
			company: providerAcme("acme.example", google), same: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if c.provider == "" {
				c.provider = "google"
			}
			if c.id == (oauth.Identity{}) {
				c.id = oauth.Identity{Email: "alice@acme.example", EmailVerified: true}
			}
			assert.Equal(t, c.want, addressProved(c.provider, c.id, c.company, c.same))
		})
	}
}

func TestProfileOf(t *testing.T) {
	t.Parallel()
	const picture = "https://pictures.example.com/alice.png"
	atMost := "https://pictures.example.com/" + strings.Repeat("a", mostPicture-len("https://pictures.example.com/"))
	for name, c := range map[string]struct {
		given oauth.Identity
		want  identity.Profile
	}{
		"plain": {
			oauth.Identity{Name: "Alice Example", AvatarURL: picture}, identity.Profile{Name: "Alice Example", PictureURL: picture},
		},
		"none":                        {},
		"a line end":                  {oauth.Identity{Name: "Alice\r\nExample"}, identity.Profile{Name: "Alice Example"}},
		"a line separator":            {oauth.Identity{Name: "Alice\u2028Example"}, identity.Profile{Name: "Alice Example"}},
		"spaces":                      {oauth.Identity{Name: "  Alice \t  Example "}, identity.Profile{Name: "Alice Example"}},
		"only spaces":                 {oauth.Identity{Name: " \n "}, identity.Profile{}},
		"control characters":          {oauth.Identity{Name: "Al\x00ice\x1b Example"}, identity.Profile{Name: "Alice Example"}},
		"a mark that turns the line":  {oauth.Identity{Name: "Alice\u202e Example"}, identity.Profile{Name: "Alice Example"}},
		"a joiner inside a word":      {oauth.Identity{Name: "\u0645\u06cc\u200c\u062e"}, identity.Profile{Name: "\u0645\u06cc\u200c\u062e"}},
		"a joiner that joins nothing": {oauth.Identity{Name: "\u200dAlice"}, identity.Profile{}},
		"not valid UTF-8":             {oauth.Identity{Name: "Ali\xffce"}, identity.Profile{Name: "Alice"}},
		"too long": {
			oauth.Identity{Name: strings.Repeat("é", identity.MostHumanName+1)},
			identity.Profile{Name: strings.Repeat("é", identity.MostHumanName)},
		},
		"too long, with a space at the cut": {
			oauth.Identity{Name: strings.Repeat("a", identity.MostHumanName-1) + " b"},
			identity.Profile{Name: strings.Repeat("a", identity.MostHumanName-1)},
		},
		"an address as the name":       {oauth.Identity{Name: "alice@example.com"}, identity.Profile{}},
		"a link as the name":           {oauth.Identity{Name: "Look at https://example.com"}, identity.Profile{}},
		"a picture over http":          {oauth.Identity{AvatarURL: "http://pictures.example.com/alice.png"}, identity.Profile{}},
		"a picture in the address":     {oauth.Identity{AvatarURL: "data:image/png;base64,AAAA"}, identity.Profile{}},
		"a picture without a host":     {oauth.Identity{AvatarURL: "https:///alice.png"}, identity.Profile{}},
		"a picture on our own page":    {oauth.Identity{AvatarURL: "/alice.png"}, identity.Profile{}},
		"a picture that is no link":    {oauth.Identity{AvatarURL: "https://pictures.example.com:port/"}, identity.Profile{}},
		"a picture's longest address":  {oauth.Identity{AvatarURL: atMost}, identity.Profile{PictureURL: atMost}},
		"a picture's address too long": {oauth.Identity{AvatarURL: atMost + "a"}, identity.Profile{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := profileOf(c.given)
			assert.Equal(t, c.want, got)
			again, err := identity.HumanName(got.Name)
			require.NoError(t, err, "it is a name an account may have")
			assert.Equal(t, got.Name, again)
		})
	}
}
