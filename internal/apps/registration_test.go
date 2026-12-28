package apps

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// registrationMost is the longest an access token may last in these tests.
const registrationMost = int64(7200)

var registrationMarkHosts = []string{"marks.example.com"}

// registrationGood is a registration of a company's app with every field set, with nothing left for filled to do.
func registrationGood(kind string) Registration {
	r := Registration{
		Name: "Wiki", Kind: kind,
		RedirectURIs:           []string{"https://wiki.example.com/back", "https://wiki.example.com/again"},
		PostLogoutRedirectURIs: []string{"https://wiki.example.com/bye"},
		Scopes:                 []string{ScopeOpenID, ScopeEmail, ScopeGroups},
		RequirePKCE:            true, RequireConsent: true, AccessTokenSeconds: 600, IDTokenSeconds: 120, Disabled: true,
		Lines: []identity.AppAccess{
			{WhoKind: WhoHuman, Who: "alice", AppRole: "Editor"},
			{WhoKind: WhoGroup, Who: "crew", AppRole: "Viewer"},
			{WhoKind: WhoRole, Who: identity.RoleAdmin, AppRole: "Admin"},
			{WhoKind: WhoRole, Who: identity.RoleMember},
			{WhoKind: WhoRole, Who: identity.RoleGuest},
			{WhoKind: WhoEveryone, AppRole: "Reader"},
		},
		LaunchURL: "https://wiki.example.com/start", LogoURL: "https://marks.example.com/wiki.png",
		SignOutURL: "https://wiki.example.com/ended", TwoSteps: true, FreshSeconds: 900, SessionSeconds: 1200,
		ActsAt: []identity.ProgramReach{
			{Resource: "https://files.example.com", Scopes: []string{"read", "write"}}, {Resource: "https://mail.example.com"},
		},
	}
	if kind == KindSAML {
		r.RedirectURIs, r.Scopes, r.RequirePKCE, r.ActsAt = []string{}, []string{ScopeOpenID}, false, []identity.ProgramReach{}
		r.AccessTokenSeconds, r.IDTokenSeconds = defaultAccessSeconds, defaultIDTokenSeconds
		r.SAML = registrationSAML()
	}
	return r
}

func registrationSAML() *SAMLSettings {
	return &SAMLSettings{
		EntityID: "https://wiki.example.com/saml", ACSURLs: []string{"https://wiki.example.com/acs", "https://wiki.example.com/acs2"},
		NameID: NameIDAddress,
	}
}

// registrationBack is the registration that these rows are of. It wants its lines to stand in their order.
func registrationBack(t *testing.T, rows Registered) Registration {
	t.Helper()
	c, a := rows.Client, rows.App
	r := Registration{
		Name: c.Name, RedirectURIs: c.RedirectURIs, PostLogoutRedirectURIs: c.PostLogoutRedirectURIs, Scopes: c.Scopes,
		RequirePKCE: c.RequirePKCE, RequireConsent: c.RequireConsent, AccessTokenSeconds: c.AccessTokenSeconds,
		IDTokenSeconds: c.IDTokenSeconds, Disabled: c.Disabled,
		Kind: a.Kind, LaunchURL: a.LaunchURL, LogoURL: a.LogoURL, SignOutURL: a.SignOutURL, TwoSteps: a.TwoSteps,
		FreshSeconds: a.FreshSeconds, SessionSeconds: a.SessionSeconds,
	}
	for i, line := range rows.Lines {
		assert.Equal(t, i, int(line.Position))
		r.Lines = append(r.Lines, identity.AppAccess{WhoKind: line.WhoKind, Who: line.Who, AppRole: line.AppRole})
	}
	if string(a.SAML) != "{}" {
		r.SAML = new(SAMLSettings)
		require.NoError(t, json.Unmarshal(a.SAML, r.SAML))
	}
	require.NoError(t, json.Unmarshal(a.ActsAt, &r.ActsAt))
	return r
}

// registrationRefused wants a refusal of what was sent that begins with the name of the field.
func registrationRefused(t *testing.T, err error, reason refusal.Reason, field string) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
	assert.Equal(t, reason, refused.Reason, refused.Say)
	assert.True(t, strings.HasPrefix(refused.Say, field), "%q is about %s", refused.Say, field)
}

// registrationAddresses are so many addresses, each another.
func registrationAddresses(n int) []string {
	addresses := make([]string, n)
	for i := range addresses {
		addresses[i] = "https://wiki.example.com/" + strconv.Itoa(i)
	}
	return addresses
}

// registrationReach is so many services, each another, with all they have.
func registrationReach(n int) []identity.ProgramReach {
	reach := make([]identity.ProgramReach, n)
	for i, address := range registrationAddresses(n) {
		reach[i].Resource = address
	}
	return reach
}

// registrationCertificate is a certificate for a key, whose time was over long ago.
func registrationCertificate(t *testing.T, key crypto.Signer) string {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wiki.example.com"},
		NotBefore: time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2002, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func registrationRSA(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	return key
}

func registrationECDSA(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return key
}

func TestFilled(t *testing.T) {
	t.Parallel()
	sent := registrationGood(KindSAML)
	sent.Scopes, sent.RequirePKCE, sent.AccessTokenSeconds, sent.IDTokenSeconds = []string{ScopeProfile}, true, 1, 1
	plain := Registration{Name: "Wiki", Kind: KindOIDC, AccessTokenSeconds: 3600, IDTokenSeconds: 300, SessionSeconds: 3600}
	short := plain
	short.AccessTokenSeconds = 900

	for name, test := range map[string]struct {
		sent Registration
		most int64
		want Registration
	}{
		"nothing set":                        {sent: Registration{Name: " Wiki\n"}, most: registrationMost, want: plain},
		"everything set stays":               {sent: registrationGood(KindOIDC), most: 60, want: registrationGood(KindOIDC)},
		"a gate stays one":                   {sent: registrationGood(KindGate), most: registrationMost, want: registrationGood(KindGate)},
		"a ceiling under the default":        {sent: Registration{Name: "Wiki"}, most: 900, want: short},
		"a SAML app keeps nothing of tokens": {sent: sent, most: registrationMost, want: registrationGood(KindSAML)},
	} {
		assert.Equal(t, test.want, filled(test.sent, test.most), name)
	}
	assert.Equal(t, []string{ScopeProfile}, sent.Scopes, "what was sent is not written to")
}

func TestCheckRegistration(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{KindOIDC, KindSAML, KindGate} {
		require.NoError(t, check(registrationGood(kind), store.ClientConfidential, "acme", registrationMost, registrationMarkHosts), kind)
	}
	for _, kind := range []string{KindOIDC, KindSAML} {
		require.NoError(t, check(registrationGood(kind), store.ClientPublic, "acme", registrationMost, registrationMarkHosts), "public "+kind)
	}
	for name, change := range map[string]func(r *Registration){
		"no proof need be fresh":     func(r *Registration) { r.FreshSeconds = 0 },
		"a proof of a year":          func(r *Registration) { r.FreshSeconds = maxFreshSeconds },
		"the shortest session":       func(r *Registration) { r.SessionSeconds = 300 },
		"the longest session":        func(r *Registration) { r.SessionSeconds = 43_200 },
		"as many services as it may": func(r *Registration) { r.ActsAt = registrationReach(20) },
		"it acts for nobody":         func(r *Registration) { r.ActsAt = nil },
		"no line and no addresses":   func(r *Registration) { r.Lines, r.LaunchURL, r.SignOutURL, r.LogoURL = nil, "", "", "" },
	} {
		r := registrationGood(KindOIDC)
		change(&r)
		require.NoError(t, check(r, store.ClientConfidential, "acme", registrationMost, registrationMarkHosts), name)
	}

	for name, test := range map[string]struct {
		kind, clientType, tenantID string
		change                     func(r *Registration)
		reason                     refusal.Reason
		field                      string
	}{
		"no kind":              {change: func(r *Registration) { r.Kind = "" }, field: "kind"},
		"an unknown kind":      {change: func(r *Registration) { r.Kind = "ldap" }, field: "kind"},
		"no name":              {change: func(r *Registration) { r.Name = "" }, field: "name"},
		"a public gate":        {kind: KindGate, clientType: store.ClientPublic, field: "type"},
		"a proof from before":  {change: func(r *Registration) { r.FreshSeconds = -1 }, field: "fresh_seconds"},
		"a proof past a year":  {change: func(r *Registration) { r.FreshSeconds = maxFreshSeconds + 1 }, field: "fresh_seconds"},
		"a short session":      {change: func(r *Registration) { r.SessionSeconds = 299 }, field: "session_seconds"},
		"a long session":       {change: func(r *Registration) { r.SessionSeconds = 43_201 }, field: "session_seconds"},
		"SAML for an OIDC app": {change: func(r *Registration) { r.SAML = registrationSAML() }, field: "saml"},
		"SAML for a gate":      {kind: KindGate, change: func(r *Registration) { r.SAML = registrationSAML() }, field: "saml"},
		"a SAML app without":   {kind: KindSAML, change: func(r *Registration) { r.SAML = nil }, field: "saml"},
		"a SAML app by nobody": {kind: KindSAML, change: func(r *Registration) { r.SAML.EntityID = "" }, field: "saml.entity_id"},
		"a SAML app that acts for people": {
			kind: KindSAML, change: func(r *Registration) { r.ActsAt = registrationGood(KindOIDC).ActsAt }, field: "acts_at",
		},
		"one service more than it may": {change: func(r *Registration) { r.ActsAt = registrationReach(21) }, field: "acts_at"},
		"a service twice": {
			change: func(r *Registration) { r.ActsAt[1].Resource = r.ActsAt[0].Resource }, field: "acts_at",
		},
		"a scope of a service twice": {
			change: func(r *Registration) { r.ActsAt[1].Scopes = []string{"send", "send"} }, field: "acts_at, service 2",
		},
		"a line for nobody": {
			change: func(r *Registration) { r.Lines[1].Who = "" }, reason: refusal.AppLineInvalid, field: "access, line 2",
		},
		"a role the project has not": {tenantID: "none", reason: refusal.AppLineInvalid, field: "access, line 4"},
		"a start elsewhere": {
			change: func(r *Registration) { r.LaunchURL = "https://else.example.com" }, reason: refusal.AppHostInvalid, field: "launch_url",
		},
		"a mark elsewhere": {
			change: func(r *Registration) { r.LogoURL = "https://wiki.example.com/a.png" }, reason: refusal.AppMarkInvalid, field: "logo_url",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			kind, clientType, tenantID, reason := KindOIDC, store.ClientConfidential, "acme", refusal.AppSettingsInvalid
			if test.kind != "" {
				kind = test.kind
			}
			if test.clientType != "" {
				clientType = test.clientType
			}
			if test.tenantID != "" {
				tenantID = "" // The project's own.
			}
			if test.reason != "" {
				reason = test.reason
			}
			r := registrationGood(kind)
			if test.change != nil {
				test.change(&r)
			}
			registrationRefused(t, check(r, clientType, tenantID, registrationMost, registrationMarkHosts), reason, test.field)
		})
	}
}

func TestCheckClient(t *testing.T) {
	t.Parallel()
	const good = "" // No field is refused.
	name := func(name string) func(r *Registration) { return func(r *Registration) { r.Name = name } }
	returns := func(addresses ...string) func(r *Registration) {
		return func(r *Registration) { r.RedirectURIs = addresses }
	}
	after := func(addresses ...string) func(r *Registration) {
		return func(r *Registration) { r.PostLogoutRedirectURIs = addresses }
	}
	scopes := func(scopes ...string) func(r *Registration) { return func(r *Registration) { r.Scopes = scopes } }
	access := func(seconds int64) func(r *Registration) {
		return func(r *Registration) { r.AccessTokenSeconds = seconds }
	}
	id := func(seconds int64) func(r *Registration) { return func(r *Registration) { r.IDTokenSeconds = seconds } }
	noPKCE := func(r *Registration) { r.RequirePKCE = false }
	noScope := func(idle bool) func(r *Registration) {
		return func(r *Registration) { r.Scopes, r.ActsAt, r.idle = nil, nil, idle }
	}

	for title, test := range map[string]struct {
		kind, clientType string
		change           func(r *Registration)
		field            string
	}{
		"a public one": {clientType: store.ClientPublic, field: good},
		"no type":      {clientType: "none", field: "type"},
		"a gate":       {kind: KindGate, field: good},
		"a SAML app":   {kind: KindSAML, field: good},
		"a SAML app with a return address": {
			kind: KindSAML, change: returns("https://wiki.example.com/back"), field: "redirect_uris",
		},

		"a name of one":                    {change: name("W"), field: good},
		"a name of 200":                    {change: name(strings.Repeat("ß", 200)), field: good},
		"a name of 201":                    {change: name(strings.Repeat("ß", 201)), field: "name"},
		"no name":                          {change: name(""), field: "name"},
		"a name with an at sign before it": {change: name("@Wiki"), field: good},
		"a name with a joiner in a word":   {change: name("नमस्\u200dते"), field: good},
		"a name that begins with a joiner": {change: name("\u200dWiki"), field: "name"},
		"a name that changes direction":    {change: name("Wiki \u202egnp.exe"), field: "name"},
		"a name with a space of no width":  {change: name("Wi\u200bki"), field: "name"},
		"a name with a letter not drawn":   {change: name("Wiki\u3164"), field: "name"},
		"a name of two lines":              {change: name("Wiki\nSign in here"), field: "name"},
		"a name of two lines by a mark":    {change: name("Wiki\u2028Sign in here"), field: "name"},
		"a name that is no text":           {change: name("Wiki\xff"), field: "name"},
		"a name that is a mailbox":         {change: name("security@bank.example"), field: "name"},
		"a name with a mailbox in it":      {change: name("Bank security @ bank.example"), field: "name"},
		"a mailbox with a wide at sign":    {change: name("security\uff20bank.example"), field: "name"},
		"a mailbox with a small at sign":   {change: name("security\ufe6bbank.example"), field: "name"},

		"no return address":             {change: returns(), field: "redirect_uris"},
		"16 return addresses":           {change: returns(registrationAddresses(16)...), field: good},
		"17 return addresses":           {change: returns(registrationAddresses(17)...), field: "redirect_uris"},
		"the same address twice":        {change: returns("https://a.example.com", "https://a.example.com"), field: "redirect_uris"},
		"a second address that is bad":  {change: returns("https://a.example.com", "http://a.example.com"), field: "redirect_uris"},
		"none for after a sign-out":     {change: after(), field: good},
		"16 for after a sign-out":       {change: after(registrationAddresses(16)...), field: good},
		"17 for after a sign-out":       {change: after(registrationAddresses(17)...), field: "post_logout_redirect_uris"},
		"one twice for after it":        {change: after("https://a.example.com", "https://a.example.com"), field: "post_logout_redirect_uris"},
		"a bad one for after it":        {change: after("wiki://bye"), field: "post_logout_redirect_uris"},
		"all five scopes":               {change: scopes(ScopeRoles, ScopeGroups, ScopeEmail, ScopeProfile, ScopeOpenID), field: good},
		"an unknown scope":              {change: scopes(ScopeOpenID, "phone"), field: "scopes"},
		"no openid":                     {change: scopes(ScopeEmail), field: "scopes"},
		"no scope, and it acts nowhere": {change: noScope(false), field: "scopes"},
		"no scope, as it had none":      {change: noScope(true), field: good},
		"no scope, and it acts for people": {
			change: func(r *Registration) { r.Scopes = nil }, field: good,
		},
		"a scope twice":                 {change: scopes(ScopeOpenID, ScopeOpenID), field: "scopes"},
		"no PKCE":                       {change: noPKCE, field: good},
		"no PKCE for a public one":      {clientType: store.ClientPublic, change: noPKCE, field: "require_pkce"},
		"no PKCE for a public SAML app": {kind: KindSAML, clientType: store.ClientPublic, change: noPKCE, field: good},

		"an access token of 59 seconds":    {change: access(59), field: "access_token_seconds"},
		"an access token of 60 seconds":    {change: access(60), field: good},
		"an access token at the ceiling":   {change: access(registrationMost), field: good},
		"an access token past the ceiling": {change: access(registrationMost + 1), field: "access_token_seconds"},
		"an id token of 59 seconds":        {change: id(59), field: "id_token_seconds"},
		"an id token of 60 seconds":        {change: id(60), field: good},
		"an id token of an hour":           {change: id(3600), field: good},
		"an id token of more than an hour": {change: id(3601), field: "id_token_seconds"},
		"an id token of less than no time": {change: id(-1), field: "id_token_seconds"},
	} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			kind, clientType := KindOIDC, store.ClientConfidential
			if test.kind != "" {
				kind = test.kind
			}
			if test.clientType != "" {
				clientType = test.clientType
			}
			r := registrationGood(kind)
			if test.change != nil {
				test.change(&r)
			}
			err := checkClient(r, clientType, registrationMost)
			if test.field == good {
				require.NoError(t, err)
				return
			}
			registrationRefused(t, err, refusal.AppSettingsInvalid, test.field)
		})
	}
}

func TestGoodReturn(t *testing.T) {
	t.Parallel()
	long := "https://wiki.example.com/" + strings.Repeat("a", maxURIBytes-len("https://wiki.example.com/"))
	for address, want := range map[string]bool{
		"https://wiki.example.com":                 true,
		"https://wiki.example.com/back?to=a%2Fb&c": true,
		"https://wiki.example.com:8443/back":       true,
		"https://Wiki.example.com:65535/a%2Fb":     true,
		"https://[2001:db8::1]:8443/back":          true,
		"http://127.0.0.1:49152/back":              true,
		"http://[::1]:49152/back":                  true,
		"http://127.0.0.1/back":                    true,
		long:                                       true,

		"http://localhost:3000/back":                      false,
		"http://wiki.example.com/back":                    false,
		"http://127.0.0.1.example.com/back":               false,
		"http://127.1/back":                               false,
		"http://10.0.0.1/back":                            false,
		"https://wiki.example.com/back#part":              false,
		"https://wiki.example.com/back#":                  false,
		"https://alice@wiki.example.com/back":             false,
		"https://wiki.example.com@else.example.com/back":  false,
		"https://*.example.com/back":                      false,
		"https://wiki.example.com/*":                      false,
		"com.example.wiki:/back":                          false,
		"wiki://back":                                     false,
		"javascript:alert(1)":                             false,
		"https:///back":                                   false,
		"https://:8443/back":                              false,
		"https:wiki.example.com/back":                     false,
		"//wiki.example.com/back":                         false,
		"/back":                                           false,
		"":                                                false,
		`https://wiki.example.com\@else.example.com/back`: false,
		`https://wiki.example.com/a\b`:                    false,
		"https://wiki.example.com:/back":                  false,
		"https://wiki.example.com:0/back":                 false,
		"https://wiki.example.com:65536/back":             false,
		"https://wiki.example.com:back/":                  false,
		"https://wiki.example.com,else.example.com/back":  false,
		"https://[fe80::1%25eth0]/back":                   false,
		"https://wiki.example.com/a b":                    false,
		" https://wiki.example.com/back":                  false,
		"https://wiki.example.com/back\n":                 false,
		"https://wiki.example.com/ä":                      false,
		"https://wíki.example.com/back":                   false,
		`https://wiki.example.com/"back"`:                 false,
		"https://wiki.example.com/%zz":                    false,
		"HTTPS://wiki.example.com/back":                   false,
		long + "a":                                        false,
	} {
		assert.Equal(t, want, goodReturn(address), "%q", address)
	}
}

func TestCheckAddresses(t *testing.T) {
	t.Parallel()
	const good = refusal.Reason("")
	for name, test := range map[string]struct {
		launch, signOut, logo string
		saml                  bool
		hosts                 []string
		reason                refusal.Reason
		field                 string
	}{
		"none":                    {reason: good},
		"on a return host":        {launch: "https://wiki.example.com/start", signOut: "https://wiki.example.com/ended", reason: good},
		"on a return host's port": {launch: "https://board.example.com:8443/", signOut: "https://board.example.com:8443/ended", reason: good},
		"in capital letters":      {launch: "https://WIKI.example.com/start", reason: good},
		"a start with a fragment": {launch: "https://wiki.example.com/#/start", reason: good},
		"on an acs host":          {launch: "https://saml.example.com/", signOut: "https://saml.example.com/ended", saml: true, reason: good},
		"on no acs host":          {launch: "https://saml.example.com/", reason: refusal.AppHostInvalid, field: "launch_url"},
		"on a loopback address":   {launch: "http://127.0.0.1:3000/", reason: refusal.AppHostInvalid, field: "launch_url"},

		"a start at another port":    {launch: "https://wiki.example.com:8443/", reason: refusal.AppHostInvalid, field: "launch_url"},
		"a start without the port":   {launch: "https://board.example.com/", reason: refusal.AppHostInvalid, field: "launch_url"},
		"a start on a host under it": {launch: "https://a.wiki.example.com/", reason: refusal.AppHostInvalid, field: "launch_url"},
		"a start that is no address": {launch: "javascript:alert(1)", reason: refusal.AppHostInvalid, field: "launch_url"},
		"a start by http":            {launch: "http://wiki.example.com/", reason: refusal.AppHostInvalid, field: "launch_url"},
		"told at another port":       {signOut: "https://wiki.example.com:8443/", reason: refusal.AppHostInvalid, field: "sign_out_url"},
		"told on a host under it":    {signOut: "https://a.wiki.example.com/", reason: refusal.AppHostInvalid, field: "sign_out_url"},
		"told by http":               {signOut: "http://wiki.example.com/", reason: refusal.AppHostInvalid, field: "sign_out_url"},
		"told on this machine":       {signOut: "http://127.0.0.1:3000/", reason: refusal.AppHostInvalid, field: "sign_out_url"},
		"told at a fragment":         {signOut: "https://wiki.example.com/#ended", reason: refusal.AppHostInvalid, field: "sign_out_url"},

		"a mark on a named host":    {logo: "https://marks.example.com/a.png", reason: good},
		"a mark elsewhere":          {logo: "https://wiki.example.com/a.png", reason: refusal.AppMarkInvalid, field: "logo_url"},
		"a mark at another port":    {logo: "https://marks.example.com:8443/a.png", reason: refusal.AppMarkInvalid, field: "logo_url"},
		"a mark on a host under it": {logo: "https://a.marks.example.com/a.png", reason: refusal.AppMarkInvalid, field: "logo_url"},
		"a mark by http":            {logo: "http://marks.example.com/a.png", reason: refusal.AppMarkInvalid, field: "logo_url"},
		"a mark where no host is named": {
			logo: "https://marks.example.com/a.png", hosts: []string{}, reason: refusal.AppMarkInvalid, field: "logo_url",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := Registration{
				RedirectURIs: []string{"http://127.0.0.1:3000/back", "https://wiki.example.com/back", "https://Board.example.com:8443/back"},
				LaunchURL:    test.launch, SignOutURL: test.signOut, LogoURL: test.logo,
			}
			if test.saml {
				r.SAML = &SAMLSettings{ACSURLs: []string{"https://saml.example.com/acs"}}
			}
			hosts := registrationMarkHosts
			if test.hosts != nil {
				hosts = test.hosts
			}
			err := checkAddresses(r, hosts)
			if test.reason == good {
				require.NoError(t, err)
				return
			}
			registrationRefused(t, err, test.reason, test.field)
		})
	}
}

func TestCheckLinesShape(t *testing.T) {
	t.Parallel()
	const good = "" // No line is refused.
	person := identity.AppAccess{WhoKind: WhoHuman, Who: "alice"}
	role := func(who string) []identity.AppAccess { return []identity.AppAccess{{WhoKind: WhoRole, Who: who}} }
	as := func(appRole string) []identity.AppAccess {
		return []identity.AppAccess{person, {WhoKind: WhoEveryone, AppRole: appRole}}
	}
	for name, test := range map[string]struct {
		lines    []identity.AppAccess
		tenantID string
		field    string
	}{
		"none":                         {field: good},
		"each kind":                    {lines: registrationGood(KindOIDC).Lines, tenantID: "acme", field: good},
		"32":                           {lines: slices.Repeat([]identity.AppAccess{person}, 32), field: good},
		"33":                           {lines: slices.Repeat([]identity.AppAccess{person}, 33), field: "access: at most 32"},
		"a person with no id":          {lines: []identity.AppAccess{person, {WhoKind: WhoHuman}}, field: "access, line 2"},
		"a group with no id":           {lines: []identity.AppAccess{{WhoKind: WhoGroup}}, field: "access, line 1"},
		"everyone, and somebody":       {lines: []identity.AppAccess{{WhoKind: WhoEveryone, Who: "alice"}}, field: "access, line 1"},
		"no kind":                      {lines: []identity.AppAccess{{}}, field: "access, line 1"},
		"an unknown kind":              {lines: []identity.AppAccess{{WhoKind: "tenant", Who: "acme"}}, field: "access, line 1"},
		"owner for a company's app":    {lines: role("owner"), tenantID: "acme", field: good},
		"owner for a project's app":    {lines: role("owner"), field: good},
		"admin for a project's app":    {lines: role("admin"), field: good},
		"member for a project's app":   {lines: role("member"), field: "access, line 1"},
		"guest for a project's app":    {lines: role("guest"), field: "access, line 1"},
		"no role":                      {lines: role(""), tenantID: "acme", field: "access, line 1"},
		"a role there is none of":      {lines: role("Admin"), tenantID: "acme", field: "access, line 1"},
		"an app role of every sign":    {lines: as("Read-Only_2.b"), field: good},
		"an app role with a space":     {lines: as("Read Only"), field: "access, line 2: app_role"},
		"an app role of other letters": {lines: as("Prüfer"), field: "access, line 2: app_role"},
		"an app role of 64":            {lines: as(strings.Repeat("a", 64)), field: good},
		"an app role of 65":            {lines: as(strings.Repeat("a", 65)), field: "access, line 2: app_role"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := checkLinesShape(test.lines, test.tenantID)
			if test.field == good {
				require.NoError(t, err)
				return
			}
			registrationRefused(t, err, refusal.AppLineInvalid, test.field)
		})
	}
}

func TestCheckSAML(t *testing.T) {
	t.Parallel()
	const good = "" // No field is refused.
	key := registrationRSA(t, 2048)
	right := registrationCertificate(t, key)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	private := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	broken := strings.Replace(private, "-----END", "END", 1)

	entity := func(id string) func(s *SAMLSettings) { return func(s *SAMLSettings) { s.EntityID = id } }
	acs := func(addresses ...string) func(s *SAMLSettings) {
		return func(s *SAMLSettings) { s.ACSURLs = addresses }
	}
	certificate := func(text string) func(s *SAMLSettings) {
		return func(s *SAMLSettings) { s.CertificatePEM = text }
	}
	for name, test := range map[string]struct {
		change func(s *SAMLSettings)
		field  string
	}{
		"right":                                 {change: func(*SAMLSettings) {}, field: good},
		"a name that is no address":             {change: entity("urn:example:wiki"), field: good},
		"a name of 1024":                        {change: entity(strings.Repeat("a", 1024)), field: good},
		"a name of 1025":                        {change: entity(strings.Repeat("a", 1025)), field: "saml.entity_id"},
		"no name":                               {change: entity(""), field: "saml.entity_id"},
		"a name with a space":                   {change: entity("the wiki"), field: "saml.entity_id"},
		"a name with a letter that is not seen": {change: entity("wiki\u200b"), field: "saml.entity_id"},
		"a name that is no text":                {change: entity("wiki\xff"), field: "saml.entity_id"},
		"a private key as name":                 {change: entity(private), field: "saml.entity_id"},

		"no address":           {change: acs(), field: "saml.acs_urls"},
		"eight addresses":      {change: acs(registrationAddresses(8)...), field: good},
		"a ninth":              {change: acs(registrationAddresses(9)...), field: "saml.acs_urls"},
		"one address twice":    {change: acs("https://a.example.com", "https://a.example.com"), field: "saml.acs_urls"},
		"a loopback address":   {change: acs("http://127.0.0.1:3000/acs"), field: "saml.acs_urls"},
		"an address by http":   {change: acs("http://wiki.example.com/acs"), field: "saml.acs_urls"},
		"an address of a part": {change: acs("https://wiki.example.com/acs#a"), field: "saml.acs_urls"},

		"known by the account": {change: func(s *SAMLSettings) { s.NameID = NameIDAccount }, field: good},
		"known by nothing":     {change: func(s *SAMLSettings) { s.NameID = "" }, field: "saml.name_id"},
		"known by an unknown":  {change: func(s *SAMLSettings) { s.NameID = "phone" }, field: "saml.name_id"},

		"an RSA key":                      {change: certificate(right), field: good},
		"space around it":                 {change: certificate("\n  " + right + "\n"), field: good},
		"a P-256 key":                     {change: certificate(registrationCertificate(t, registrationECDSA(t, elliptic.P256()))), field: good},
		"a P-384 key":                     {change: certificate(registrationCertificate(t, registrationECDSA(t, elliptic.P384()))), field: good},
		"another curve":                   {change: certificate(registrationCertificate(t, registrationECDSA(t, elliptic.P521()))), field: "saml.certificate_pem"},
		"a short key":                     {change: certificate(registrationCertificate(t, registrationRSA(t, 1024))), field: "saml.certificate_pem"},
		"two certificates":                {change: certificate(right + right), field: "saml.certificate_pem"},
		"a private key":                   {change: certificate(private), field: "saml.certificate_pem"},
		"a private key behind it":         {change: certificate(right + private), field: "saml.certificate_pem"},
		"a private key before it":         {change: certificate(private + right), field: "saml.certificate_pem"},
		"half of a private key behind it": {change: certificate(right + broken), field: "saml.certificate_pem"},
		"words behind it":                 {change: certificate(right + "the wiki's"), field: "saml.certificate_pem"},
		"not a certificate":               {change: certificate("wiki"), field: "saml.certificate_pem"},
		"a certificate of nothing": {
			change: certificate(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("wiki")}))), field: "saml.certificate_pem",
		},
		"one with more said of it": {
			change: certificate(strings.Replace(right, "CERTIFICATE-----\n", "CERTIFICATE-----\nOf: wiki\n\n", 1)), field: "saml.certificate_pem",
		},
		"one far too long": {change: certificate(right + strings.Repeat(" ", maxCertificateBytes) + "."), field: "saml.certificate_pem"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			settings := registrationSAML()
			test.change(settings)
			err := checkSAML(settings)
			if test.field == good {
				require.NoError(t, err)
				return
			}
			registrationRefused(t, err, refusal.AppSettingsInvalid, test.field)
			for _, line := range strings.Split(strings.TrimSpace(private), "\n")[1:] {
				assert.NotContains(t, err.Error(), line, "a key that was pasted is not repeated")
			}
		})
	}
	registrationRefused(t, checkSAML(nil), refusal.AppSettingsInvalid, "saml")
}

func TestRows(t *testing.T) {
	t.Parallel()
	before := Registered{
		Client: store.OIDCClient{
			ProjectID: "p-1", ID: "wiki", Name: "Old", Type: store.ClientConfidential, SecretHash: "a digest", Revision: 4,
			CreatedAtMs: 1000, UpdatedAtMs: 2000, SecretRotatedAtMs: 1500, RedirectURIs: []string{"https://old.example.com/back"},
		},
		App: identity.App{
			LaunchURL: "https://old.example.com", LastAskedAtMs: 11, LastRenewedAtMs: 12, LastToldAtMs: 13, TellingFailsSinceMs: 14,
			UpdatedBy: "bob", UpdatedAtMs: 2000,
		},
		Lines: []identity.AppAccess{{ProjectID: "p-1", ClientID: "wiki", WhoKind: WhoEveryone}},
	}

	r := registrationGood(KindOIDC)
	got := rows(before, r, "acme", "alice", 3000)
	assert.Equal(t, store.OIDCClient{
		ProjectID: "p-1", ID: "wiki", Name: "Wiki", Type: store.ClientConfidential, SecretHash: "a digest",
		RedirectURIs: r.RedirectURIs, PostLogoutRedirectURIs: r.PostLogoutRedirectURIs, Scopes: r.Scopes,
		RequirePKCE: true, RequireConsent: true, AccessTokenSeconds: 600, IDTokenSeconds: 120, Disabled: true, Revision: 4,
		CreatedAtMs: 1000, UpdatedAtMs: 3000, SecretRotatedAtMs: 1500,
	}, got.Client)
	assert.Equal(t, identity.App{
		ProjectID: "p-1", ClientID: "wiki", TenantID: "acme", Kind: KindOIDC, LaunchURL: r.LaunchURL, LogoURL: r.LogoURL,
		SignOutURL: r.SignOutURL, TwoSteps: true, FreshSeconds: 900, SessionSeconds: 1200, SAML: json.RawMessage(`{}`),
		ActsAt:        json.RawMessage(`[{"resource":"https://files.example.com","scopes":["read","write"]},{"resource":"https://mail.example.com"}]`),
		LastAskedAtMs: 11, LastRenewedAtMs: 12, LastToldAtMs: 13, TellingFailsSinceMs: 14, UpdatedBy: "alice", UpdatedAtMs: 3000,
	}, got.App)
	require.Len(t, got.Lines, len(r.Lines))
	for i, line := range got.Lines {
		assert.Equal(t, i, int(line.Position))
		assert.Equal(t, "p-1", line.ProjectID)
		assert.Equal(t, "wiki", line.ClientID)
	}
	assert.Equal(t, registrationGood(KindOIDC), r, "what was given is not written to")

	t.Run("a SAML app", func(t *testing.T) {
		t.Parallel()
		got := rows(before, registrationGood(KindSAML), "", "alice", 3000)
		assert.Empty(t, got.App.TenantID)
		assert.JSONEq(t, `{
			"entity_id": "https://wiki.example.com/saml", "name_id": "address",
			"acs_urls": ["https://wiki.example.com/acs", "https://wiki.example.com/acs2"]
		}`, string(got.App.SAML))
	})

	t.Run("a registration gives the same back", func(t *testing.T) {
		t.Parallel()
		for _, kind := range []string{KindOIDC, KindSAML, KindGate} {
			r := registrationGood(kind)
			assert.Equal(t, r, registrationBack(t, rows(before, r, "acme", "alice", 3000)), kind)
		}
	})

	t.Run("nothing set is empty and never null", func(t *testing.T) {
		t.Parallel()
		got := rows(before, Registration{}, "", "alice", 3000)
		assert.Equal(t, []string{}, got.Client.RedirectURIs)
		assert.Equal(t, []string{}, got.Client.PostLogoutRedirectURIs)
		assert.Equal(t, []string{}, got.Client.Scopes)
		assert.Equal(t, []identity.AppAccess{}, got.Lines)
		assert.JSONEq(t, `[]`, string(got.App.ActsAt))
	})
}
