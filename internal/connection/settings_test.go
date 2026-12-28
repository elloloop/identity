package connection

import (
	"encoding/json"
	"maps"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	savingIssuer    = "https://signin.acme.example"
	savingDirectory = "11111111-2222-3333-4444-555555555555"
	savingSecret    = "a-secret-of-acme"
)

// savingRefused requires a refusal with this code and reason.
func savingRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code, refused.Say)
	assert.Equal(t, reason, refused.Reason, refused.Say)
}

// savingOIDC is what a company sets of a provider that speaks OpenID Connect.
func savingOIDC(with ...func(*OIDCSettings)) Settings {
	o := OIDCSettings{Issuer: savingIssuer, ClientID: "acme-client"}
	for _, change := range with {
		change(&o)
	}
	return Settings{OIDC: &o}
}

// savingSAML is what a company sets of a provider that speaks SAML.
func savingSAML(xml, address string) Settings {
	return Settings{SAML: &SAMLSettings{MetadataXML: xml, MetadataURL: address}}
}

// savingNew is a new connection of Acme, as its owner sends it.
func savingNew(with ...func(*Saving)) Saving {
	in := Saving{
		TenantID: "acme", Name: "Acme sign-in", Protocol: ProtocolOIDC, Settings: savingOIDC(), Secret: savingSecret,
	}
	for _, change := range with {
		change(&in)
	}
	return in
}

// savingWithSAML makes a saving one of a provider that speaks SAML.
func savingWithSAML(xml, address string) func(*Saving) {
	return func(in *Saving) {
		in.Protocol, in.Settings, in.Secret = ProtocolSAML, savingSAML(xml, address), ""
	}
}

func TestReadSettings(t *testing.T) {
	t.Parallel()
	healthy := `"health":{}`
	oidc := `"oidc":{"issuer":"https://signin.acme.example","client_id":"acme-client"}`
	saml := `"saml":{"metadata_xml":"<xml/>","read_at_ms":5}`
	for _, tc := range []struct {
		name, protocol, settings string
		want                     Settings // the zero one is a fault
	}{
		{"OIDC", ProtocolOIDC, "{" + oidc + "," + healthy + "}", savingOIDC()},
		{
			"SAML", ProtocolSAML, "{" + saml + "," + healthy + "}",
			Settings{SAML: &SAMLSettings{MetadataXML: "<xml/>", ReadAtMs: 5}},
		},
		{"no health is working", ProtocolOIDC, "{" + oidc + "}", savingOIDC()},
		{"the half of the other protocol", ProtocolSAML, "{" + oidc + "}", Settings{}},
		{"both halves as OIDC", ProtocolOIDC, "{" + oidc + "," + saml + "}", Settings{}},
		{"both halves as SAML", ProtocolSAML, "{" + oidc + "," + saml + "}", Settings{}},
		{"neither half", ProtocolOIDC, "{" + healthy + "}", Settings{}},
		{"a protocol nobody knows", "ldap", "{" + oidc + "}", Settings{}},
		{"not JSON", ProtocolOIDC, "issuer", Settings{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := readSettings(identity.SignInConnection{
				ID: "connection-1", Protocol: tc.protocol, Settings: json.RawMessage(tc.settings),
			})
			assert.Equal(t, tc.want, got)
			if tc.want != (Settings{}) {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, "connection-1")
			var refused *identity.Refusal
			assert.NotErrorAs(t, err, &refused, "it is a fault of ours")
		})
	}

	t.Run("what is written is read back", func(t *testing.T) {
		t.Parallel()
		want := savingOIDC(func(o *OIDCSettings) {
			o.AddressClaim, o.MustMatch = "upn", map[string]string{"organisation": "acme"}
		})
		want.Health = Health{Why: whyUnreachable, SinceMs: 1, ToldAtMs: 2, CertDays: 7}
		row, err := want.row()
		require.NoError(t, err)
		got, err := readSettings(identity.SignInConnection{Protocol: ProtocolOIDC, Settings: row})
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})
}

func TestCheckSaving(t *testing.T) {
	t.Parallel()

	t.Run("a good one of each protocol", func(t *testing.T) {
		t.Parallel()
		sent := savingNew(func(in *Saving) {
			in.Name, in.Secret = "  Acme sign-in ", savingSecret+"\n"
			in.Settings.OIDC.Issuer, in.Settings.OIDC.ClientID = " "+savingIssuer+" ", "acme-client "
		})
		got, err := checkSaving(sent)
		require.NoError(t, err)
		assert.Equal(t, "Acme sign-in", got.Name)
		assert.Equal(t, savingSecret, got.Secret)
		assert.Equal(t, savingIssuer, got.Settings.OIDC.Issuer)
		assert.Equal(t, "acme-client", got.Settings.OIDC.ClientID)
		assert.Equal(t, " "+savingIssuer+" ", sent.Settings.OIDC.Issuer, "what was sent stays as it was")

		got, err = checkSaving(savingNew(savingWithSAML(" <xml/>\n", "")))
		require.NoError(t, err)
		assert.Equal(t, savingSAML("<xml/>", ""), got.Settings)
	})

	t.Run("an address and pasted XML keeps only the address", func(t *testing.T) {
		t.Parallel()
		got, err := checkSaving(savingNew(savingWithSAML("<xml/>", "https://signin.acme.example/metadata")))
		require.NoError(t, err)
		assert.Equal(t, savingSAML("", "https://signin.acme.example/metadata"), got.Settings)
	})

	for _, tc := range []struct {
		name string
		with func(*Saving)
	}{
		{"a name of 100 characters", func(in *Saving) { in.Name = strings.Repeat("é", 100) }},
		{"a draft", func(in *Saving) { in.State = StateDraft }},
		{"a change of one that is on", func(in *Saving) { in.ID, in.ExpectedVersion, in.State = "connection-1", 3, StateOn }},
		{"one to turn off", func(in *Saving) { in.ID, in.ExpectedVersion, in.State = "connection-1", 3, StateOff }},
		{"a client with no secret", func(in *Saving) { in.Secret = "" }},
		{"XML as long as it may be", savingWithSAML(strings.Repeat("x", maxMetadataBytes), "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := checkSaving(savingNew(tc.with))
			require.NoError(t, err)
		})
	}

	for _, tc := range []struct {
		name string
		with func(*Saving)
	}{
		{"no name", func(in *Saving) { in.Name = " " }},
		{"a name of 101 characters", func(in *Saving) { in.Name = strings.Repeat("é", 101) }},
		{"a name with a line break", func(in *Saving) { in.Name = "Acme\nsign-in" }},
		{"both protocols", func(in *Saving) { in.Settings.SAML = &SAMLSettings{MetadataXML: "<xml/>"} }},
		{"neither", func(in *Saving) { in.Settings = Settings{} }},
		{"no protocol", func(in *Saving) { in.Protocol, in.Settings = "", Settings{} }},
		{"the settings of the other protocol", func(in *Saving) { in.Protocol = ProtocolSAML }},
		{"an unknown state", func(in *Saving) { in.State = "paused" }},
		{"an id with no version", func(in *Saving) { in.ID = "connection-1" }},
		{"what OpenID settings are refused for", func(in *Saving) { in.Settings.OIDC.ClientID = "" }},
		{"a secret with SAML", func(in *Saving) {
			savingWithSAML("<xml/>", "")(in)
			in.Secret = savingSecret
		}},
		{"an http address of metadata", savingWithSAML("", "http://signin.acme.example/metadata")},
		{"SAML with neither an address nor XML", savingWithSAML("", "")},
		{"XML one byte too long", savingWithSAML(strings.Repeat("x", maxMetadataBytes+1), "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := checkSaving(savingNew(tc.with))
			savingRefused(t, err, connect.CodeInvalidArgument, refusal.ConnectionInvalid)
			assert.Empty(t, got)
		})
	}
}

func TestCheckOIDC(t *testing.T) {
	t.Parallel()

	t.Run("an issuer of the company's own", func(t *testing.T) {
		t.Parallel()
		sent := map[string]string{" organisation ": " Acme "}
		got, err := checkOIDC(OIDCSettings{
			Issuer: savingIssuer + "/", ClientID: " acme-client", AddressClaim: " upn ", MustMatch: sent,
		})
		require.NoError(t, err)
		assert.Equal(t, OIDCSettings{
			Issuer: savingIssuer + "/", ClientID: "acme-client", AddressClaim: "upn",
			MustMatch: map[string]string{"organisation": "Acme"},
		}, got, "the last slash is part of the issuer, and the case of a value part of the value")
		assert.Equal(t, map[string]string{" organisation ": " Acme "}, sent, "what was sent stays as it was")
	})

	many := func(count int) map[string]string {
		claims := map[string]string{}
		for i := range count {
			claims["claim-"+strconv.Itoa(i)] = "acme"
		}
		return claims
	}
	t.Run("ten to match", func(t *testing.T) {
		t.Parallel()
		got, err := checkOIDC(*savingOIDC(func(o *OIDCSettings) { o.MustMatch = many(10) }).OIDC)
		require.NoError(t, err)
		assert.Equal(t, many(10), got.MustMatch)
	})

	for name, with := range map[string]func(*OIDCSettings){
		"http":                     func(o *OIDCSettings) { o.Issuer = "http://signin.acme.example" },
		"no issuer":                func(o *OIDCSettings) { o.Issuer = "" },
		"with a query":             func(o *OIDCSettings) { o.Issuer = savingIssuer + "?tenant=acme" },
		"with a fragment":          func(o *OIDCSettings) { o.Issuer = savingIssuer + "#acme" },
		"with user info":           func(o *OIDCSettings) { o.Issuer = "https://alice@signin.acme.example" },
		"no client id":             func(o *OIDCSettings) { o.ClientID = " " },
		"a client id on two lines": func(o *OIDCSettings) { o.ClientID = "acme\nclient" },
		"an address claim on two":  func(o *OIDCSettings) { o.AddressClaim = "up\nn" },
		"an empty value to match":  func(o *OIDCSettings) { o.MustMatch = map[string]string{"organisation": " "} },
		"an empty name to match":   func(o *OIDCSettings) { o.MustMatch = map[string]string{"": "acme"} },
		"a name on two lines":      func(o *OIDCSettings) { o.MustMatch = map[string]string{"organi\nsation": "acme"} },
		"a value on two lines":     func(o *OIDCSettings) { o.MustMatch = map[string]string{"organisation": "ac\nme"} },
		"a name that is there twice": func(o *OIDCSettings) {
			o.MustMatch = map[string]string{"organisation": "acme"}
			o.MustMatch["organisation "] = "beta"
		},
		"eleven to match": func(o *OIDCSettings) { o.MustMatch = many(11) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := checkOIDC(*savingOIDC(with).OIDC)
			savingRefused(t, err, connect.CodeInvalidArgument, refusal.ConnectionInvalid)
			assert.Empty(t, got)
		})
	}
	for _, claim := range []string{"iss", "sub", "aud", "exp", "iat", "nonce", "email"} {
		t.Run(claim+" among those to match", func(t *testing.T) {
			t.Parallel()
			_, err := checkOIDC(*savingOIDC(func(o *OIDCSettings) {
				o.MustMatch = map[string]string{"organisation": "acme", claim: "alice"}
			}).OIDC)
			savingRefused(t, err, connect.CodeInvalidArgument, refusal.ConnectionInvalid)
		})
	}
}

func TestSharedIssuerNeedsItsClaim(t *testing.T) {
	t.Parallel()
	const (
		google    = "https://accounts.google.com"
		microsoft = "https://login.microsoftonline.com/"
	)
	for _, tc := range []struct {
		name, issuer string
		must         map[string]string
		reason       refusal.Reason // empty where it is taken
		kept         string         // the value that ties it to one organisation
	}{
		{"Google with hd", google, map[string]string{"hd": "Acme.example"}, "", "acme.example"},
		{"Google without", google, nil, refusal.ConnectionIssuerShared, ""},
		{"common with tid", microsoft + "common/v2.0", map[string]string{"tid": savingDirectory}, "", savingDirectory},
		{"common without", microsoft + "common/v2.0", nil, refusal.ConnectionIssuerShared, ""},
		{"organizations with tid", microsoft + "organizations/v2.0", map[string]string{"tid": savingDirectory}, "", savingDirectory},
		{"organizations without", microsoft + "organizations/v2.0", nil, refusal.ConnectionIssuerShared, ""},
		{"consumers with tid", microsoft + "consumers/v2.0", map[string]string{"tid": savingDirectory}, "", savingDirectory},
		{"consumers without", microsoft + "consumers/v2.0", nil, refusal.ConnectionIssuerShared, ""},
		{"one organisation at Microsoft needs none", microsoft + savingDirectory + "/v2.0", nil, "", ""},
		{"the wrong claim filled", google, map[string]string{"tid": savingDirectory}, refusal.ConnectionIssuerShared, ""},
		{"the right claim in capitals", google, map[string]string{"HD": "acme.example"}, refusal.ConnectionIssuerShared, ""},
		{"a tid that is no UUID", microsoft + "common/v2.0", map[string]string{"tid": "acme.example"}, refusal.ConnectionInvalid, ""},
		{"a tid with a path", microsoft + "common/v2.0", map[string]string{"tid": savingDirectory + "/x"}, refusal.ConnectionInvalid, ""},
		{
			"a tid in capitals", microsoft + "common/v2.0",
			map[string]string{"tid": "ABCDEFAB-2222-3333-4444-555555555555"},
			"", "abcdefab-2222-3333-4444-555555555555",
		},
		{"the private accounts by tid", microsoft + "common/v2.0", map[string]string{"tid": microsoftPrivate}, refusal.ConnectionIssuerShared, ""},
		{"the private accounts by path", microsoft + microsoftPrivate + "/v2.0", map[string]string{"tid": microsoftPrivate}, refusal.ConnectionIssuerShared, ""},
		{"one with no such claim", "https://gitlab.com", map[string]string{"organisation": "acme"}, refusal.ConnectionIssuerShared, ""},
		{"Slack with its team, as it writes it", "https://slack.com", map[string]string{slackOrganisation: "T0AB12CD3"}, "", "T0AB12CD3"},
		{"Slack without", "https://slack.com", nil, refusal.ConnectionIssuerShared, ""},
		{
			"everybody at Salesforce", "https://login.salesforce.com",
			map[string]string{"organization_id": "00D000000000001"},
			refusal.ConnectionIssuerShared, "",
		},
		{"one organisation at Salesforce needs none", "https://acme.my.salesforce.com", nil, "", ""},
		{"Zoho with a claim of ours", "https://accounts.zoho.com", map[string]string{"org": "acme"}, refusal.ConnectionIssuerShared, ""},
		{"JumpCloud", "https://oauth.id.jumpcloud.com/", nil, refusal.ConnectionIssuerShared, ""},
		{"capitals in the host", "https://Accounts.Google.COM", nil, refusal.ConnectionIssuerShared, ""},
		{"a last slash", google + "/", nil, refusal.ConnectionIssuerShared, ""},
		{"a dot after the host", google + ".", nil, refusal.ConnectionIssuerShared, ""},
		{"capitals in Microsoft's path", microsoft + "COMMON/v2.0/", nil, refusal.ConnectionIssuerShared, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := checkOIDC(OIDCSettings{Issuer: tc.issuer, ClientID: "acme-client", MustMatch: maps.Clone(tc.must)})
			if tc.reason != "" {
				savingRefused(t, err, connect.CodeInvalidArgument, tc.reason)
				return
			}
			require.NoError(t, err)
			claim, _ := SharedIssuer(tc.issuer)
			assert.Equal(t, tc.kept, got.MustMatch[claim])
		})
	}

	t.Run("the sentence says where no claim would help", func(t *testing.T) {
		t.Parallel()
		for _, issuer := range []string{"https://gitlab.com", microsoft + microsoftPrivate + "/v2.0"} {
			_, err := checkOIDC(OIDCSettings{Issuer: issuer, ClientID: "acme-client"})
			require.ErrorContains(t, err, "serves everybody")
			require.ErrorContains(t, err, "an address of its own")
			require.ErrorContains(t, err, "the SAML of its directory")
		}
	})

	t.Run("the sentence names the claim to fill", func(t *testing.T) {
		t.Parallel()
		_, err := checkOIDC(OIDCSettings{Issuer: google, ClientID: "acme-client"})
		require.ErrorContains(t, err, "claim hd")
		_, err = checkOIDC(OIDCSettings{Issuer: microsoft + "common/v2.0", ClientID: "acme-client"})
		require.ErrorContains(t, err, "claim tid")
	})
}

func TestSharedIssuer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		issuer string
		claim  string
		shared bool
	}{
		{"https://accounts.google.com", "hd", true},
		{"https://login.microsoftonline.com/common/v2.0", "tid", true},
		{"https://login.microsoftonline.us/organizations/v2.0", "tid", true},
		{"https://login.partner.microsoftonline.cn/consumers/v2.0", "tid", true},
		{"https://login.microsoftonline.com/" + microsoftPrivate + "/v2.0", "", true},
		{"https://slack.com", slackOrganisation, true},
		{"https://login.salesforce.com", "", true},
		{"https://test.salesforce.com", "", true},
		{"https://access.line.me", "", true},
		{"https://accounts.zoho.com", "", true},
		{"https://accounts.zoho.eu", "", true},
		{"https://Accounts.Zoho.com.au./", "", true},
		{"https://accounts.zohocloud.ca", "", true},
		{"https://oauth.id.jumpcloud.com/", "", true},
		{"https://api.login.yahoo.com", "", true},
		{"https://appleid.apple.com", "", true},
		{"https://discord.com", "", true},
		{"https://gitlab.com", "", true},
		{"https://id.twitch.tv/oauth2", "", true},
		{"https://www.facebook.com", "", true},
		{"https://www.linkedin.com/oauth", "", true},
		// One organisation's own at Salesforce.
		{"https://acme.my.salesforce.com", "", false},
		{"https://acme--trial.sandbox.my.salesforce.com", "", false},
		// A host that only ends like one of them.
		{"https://myaccounts.google.com", "", false},
		{"https://accounts.google.com.acme.example", "", false},
		{"https://notgitlab.com", "", false},
		{"https://myaccounts.zoho.com", "", false},
		{"https://jumpcloud.acme.example", "", false},
		{"https://gitlab.acme.example", "", false},
		// An organisation's own path at Microsoft, and none.
		{"https://login.microsoftonline.com/" + savingDirectory + "/v2.0", "", false},
		{"https://login.microsoftonline.com", "", false},
		{"https://login.microsoftonline.com/commons/v2.0", "", false},
		// The same address in other words.
		{"https://accounts.google.com:443", "hd", true},
		{"https://ACCOUNTS.google.com/", "hd", true},
		{"https://accounts.google.com.", "hd", true},
		{"https://login.microsoftonline.com//Common/v2.0", "tid", true},
		{"https://login.microsoftonline.com/%63ommon/v2.0", "tid", true},
		// A company's own, and what is no address.
		{savingIssuer, "", false},
		{"https://signin.acme.example/common", "", false},
		{"https://signin.acme.example:port", "", true},
	} {
		claim, shared := SharedIssuer(tc.issuer)
		assert.Equal(t, tc.shared, shared, tc.issuer)
		assert.Equal(t, tc.claim, claim, tc.issuer)
	}
}

func TestIssuerToRead(t *testing.T) {
	t.Parallel()
	tied := map[string]string{"tid": savingDirectory}
	for _, tc := range []struct {
		name, issuer, want string
	}{
		{"common with a tid", "https://login.microsoftonline.com/common/v2.0", "https://login.microsoftonline.com/" + savingDirectory + "/v2.0"},
		{"capitals", "https://login.microsoftonline.us/Organizations/v2.0", "https://login.microsoftonline.us/" + savingDirectory + "/v2.0"},
		{"nothing after it", "https://login.microsoftonline.com/common", "https://login.microsoftonline.com/" + savingDirectory},
		{
			"an organisation's own path stays",
			"https://login.microsoftonline.com/99999999-2222-3333-4444-555555555555/v2.0",
			"https://login.microsoftonline.com/99999999-2222-3333-4444-555555555555/v2.0",
		},
		{"Google stays", "https://accounts.google.com", "https://accounts.google.com"},
		{"any other stays", "https://signin.acme.example/common/", "https://signin.acme.example/common/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, issuerToRead(OIDCSettings{Issuer: tc.issuer, MustMatch: tied}))
		})
	}
}

func TestSameContents(t *testing.T) {
	t.Parallel()
	claims := func(o *OIDCSettings) { o.MustMatch = map[string]string{"organisation": "acme", "region": "west"} }
	of := func(in Saving) opened {
		return opened{
			SignInConnection: identity.SignInConnection{
				ID: "connection-1", TenantID: in.TenantID, Name: in.Name, Protocol: in.Protocol,
				MakesAccounts: in.MakesAccounts, TrierUserID: in.TrierUserID, Version: 4,
			},
			settings: in.Settings, secret: in.Secret,
		}
	}
	oidc := savingNew(func(in *Saving) {
		in.Settings, in.MakesAccounts, in.TrierUserID = savingOIDC(claims), true, "bob"
	})
	pasted := savingNew(savingWithSAML("<xml/>", ""))
	fetched := savingNew(savingWithSAML("", "https://signin.acme.example/metadata"))

	for _, tc := range []struct {
		name string
		have Saving
		with func(*Saving) // what is sent, made from have
		want bool
	}{
		{"the same", oidc, func(*Saving) {}, true},
		{"an empty secret", oidc, func(in *Saving) { in.Secret = "" }, true},
		{"another secret", oidc, func(in *Saving) { in.Secret = "another" }, false},
		{"another name", oidc, func(in *Saving) { in.Name = "Acme" }, false},
		{"it makes no accounts", oidc, func(in *Saving) { in.MakesAccounts = false }, false},
		{"another to try it", oidc, func(in *Saving) { in.TrierUserID = "carol" }, false},
		{"another issuer", oidc, func(in *Saving) {
			in.Settings = savingOIDC(claims, func(o *OIDCSettings) { o.Issuer += "/" })
		}, false},
		{"another client", oidc, func(in *Saving) {
			in.Settings = savingOIDC(claims, func(o *OIDCSettings) { o.ClientID = "another" })
		}, false},
		{"another claim for the address", oidc, func(in *Saving) {
			in.Settings = savingOIDC(claims, func(o *OIDCSettings) { o.AddressClaim = "upn" })
		}, false},
		{"\"email\" is the claim where none is named", oidc, func(in *Saving) {
			in.Settings = savingOIDC(claims, func(o *OIDCSettings) { o.AddressClaim = "email" })
		}, true},
		{"nothing to match", oidc, func(in *Saving) { in.Settings = savingOIDC() }, false},
		{"another value to match", oidc, func(in *Saving) {
			in.Settings = savingOIDC(func(o *OIDCSettings) {
				o.MustMatch = map[string]string{"organisation": "acme", "region": "east"}
			})
		}, false},
		{"the claims in another order", oidc, func(in *Saving) {
			in.Settings = savingOIDC(func(o *OIDCSettings) {
				o.MustMatch = map[string]string{"region": "west", "organisation": "acme"}
			})
		}, true},
		{"another protocol", oidc, savingWithSAML("<xml/>", ""), false},
		{"the same XML", pasted, func(*Saving) {}, true},
		{"other XML", pasted, savingWithSAML("<other/>", ""), false},
		{"new metadata at the same address", fetched, savingWithSAML("<new/>", "https://signin.acme.example/metadata"), true},
		{"another address", fetched, savingWithSAML("", "https://signin.beta.example/metadata"), false},
		{"an address in place of XML", pasted, savingWithSAML("<xml/>", "https://signin.acme.example/metadata"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := tc.have
			tc.with(&in)
			assert.Equal(t, tc.want, sameContents(of(tc.have), in))
		})
	}

	t.Run("what the server noted is no part of it", func(t *testing.T) {
		t.Parallel()
		have := of(oidc)
		have.settings.Health = Health{Why: whyCredentials, SinceMs: 5}
		assert.True(t, sameContents(have, oidc))
	})
}

func TestSecretStays(t *testing.T) {
	t.Parallel()
	const common = "https://login.microsoftonline.com/common/v2.0"
	at := func(issuer, client string) Settings {
		return savingOIDC(func(o *OIDCSettings) {
			o.Issuer, o.ClientID, o.MustMatch = issuer, client, map[string]string{"tid": savingDirectory}
		})
	}
	for _, tc := range []struct {
		name       string
		have, want Settings
		stays      bool
	}{
		{"only the name changed", savingOIDC(), savingOIDC(), true},
		{"other claims", savingOIDC(), savingOIDC(func(o *OIDCSettings) { o.AddressClaim = "upn" }), true},
		{"another client", savingOIDC(), savingOIDC(func(o *OIDCSettings) { o.ClientID = "another" }), false},
		{"another issuer", savingOIDC(), savingOIDC(func(o *OIDCSettings) { o.Issuer = "https://signin.beta.example" }), false},
		{
			"common and the same organisation's own issuer", at(common, "acme-client"),
			at("https://login.microsoftonline.com/"+savingDirectory+"/v2.0", "acme-client"), true,
		},
		{
			"common, for another organisation", at(common, "acme-client"),
			savingOIDC(func(o *OIDCSettings) {
				o.Issuer, o.MustMatch = common, map[string]string{"tid": "99999999-2222-3333-4444-555555555555"}
			}), false,
		},
		{"from SAML to OIDC", savingSAML("<xml/>", ""), savingOIDC(), false},
		{"from OIDC to SAML", savingOIDC(), savingSAML("<xml/>", ""), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.stays, secretStays(tc.have, tc.want))
		})
	}
}
