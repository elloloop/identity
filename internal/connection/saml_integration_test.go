package connection

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestASAMLCompanySignsIn(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	theirs, other := samlTheirs(t), samlOther(t)
	acme := b.company(ctx, t, "acme.example")
	b.places.set(acme.TenantID, "bob", identity.RoleOwner, identity.PlaceActive)
	b.accounts.set(ctx, "bob", "bob@acme.example")
	bob := provingBy(ctx, "bob")

	// signsIn is somebody who comes back from Acme's page with an answer that one key signed. userID is empty for one
	// who has no session. It returns what their app read in its address too.
	signsIn := func(
		ctx context.Context, by samlKey, conn identity.SignInConnection, userID, name string,
	) (identity.Proven, identity.Answer, error) {
		asked := b.asks(ctx, t, conn, userID)
		form := samlSignsIn(t, by, asked.RedirectURL, name+"@acme.example", func(says *samlSays) {
			says.NameID = "subject-of-" + name
		})
		back := b.comesBackPosting(ctx, t, acme.TenantID, form)
		assert.Equal(t, form.Get("SAMLResponse"), back.Redirect.SAMLResponse)
		assert.Equal(t, form.Get("RelayState"), back.Redirect.State)
		proven, err := b.Check(ctx, asked.Attempt, back)
		return proven, back, err
	}
	// named are the names an answer about somebody proves.
	named := func(source, name string) []identity.Name {
		address := name + "@acme.example"
		return []identity.Name{
			{
				Kind: identity.KindCompany, Source: source, Value: samlProviderID + " subject-of-" + name,
				Address: address, Domain: "acme.example",
			},
			{Kind: identity.KindEmail, Value: address, Address: address, Domain: "acme.example"},
		}
	}

	// Bob pastes what the provider publishes of itself, and types at the provider what he is shown.
	saved, err := b.Save(bob, Saving{
		TenantID: acme.TenantID, Name: "Acme sign-in", Protocol: ProtocolSAML, RequestID: identity.NewID(),
		Settings: Settings{SAML: &SAMLSettings{MetadataXML: samlMetadata(theirs)}},
	})
	require.NoError(t, err)
	assert.Equal(t, StateDraft, saved.State)
	draft := b.row(ctx, t, saved.ID)
	asked := b.asks(bob, t, draft, "bob")
	request := (&provingSAML{entityID: samlProviderID, pair: theirs.pair(t)}).asks(t, asked.RedirectURL)
	assert.Equal(t, provingOrigin+"/company/"+acme.TenantID, request.Issuer)
	assert.Equal(t, saved.EntityID, request.Issuer)
	assert.Equal(t, provingOrigin+"/company/"+acme.TenantID+"/return", request.ACSURL)
	assert.Equal(t, saved.RedirectURI, request.ACSURL)

	proven, _, err := signsIn(bob, theirs, draft, "bob", "bob")
	require.NoError(t, err)
	assert.Equal(t, named(saved.ID, "bob"), proven.Names)
	require.Nil(t, b.pickedFor(ctx, t, "acme.example"), "it is a draft until the proof is finished")
	require.NoError(t, b.db.InTx(bob, proven.Spend))
	on := b.row(ctx, t, saved.ID)
	assert.Equal(t, []any{StateOn, "bob"}, []any{on.State, on.TriedBy})
	assert.Equal(t, &on, b.pickedFor(ctx, t, "acme.example"))

	proven, back, err := signsIn(ctx, theirs, on, "", "alice")
	require.NoError(t, err)
	assert.Equal(t, named(on.ID, "alice"), proven.Names)
	assert.Equal(t, samlAlice.Profile, proven.Profile)
	require.NoError(t, b.db.InTx(ctx, proven.Spend))

	// Whoever kept Alice's answer brings it to an attempt of their own: first as it was, then under their own state.
	refusals := func() []any {
		var checks []any
		for _, line := range b.logs.FilterMessage("connection_answer_refused").All() {
			checks = append(checks, line.ContextMap()["check"])
		}
		return checks
	}
	later := b.asks(ctx, t, on, "")
	_, err = b.Check(ctx, later.Attempt, back)
	provingRefused(t, err, connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked)
	assert.Empty(t, refusals(), "the state says so before the answer is read")
	page, err := url.Parse(later.RedirectURL)
	require.NoError(t, err)
	_, err = b.Check(ctx, later.Attempt, b.comesBackPosting(ctx, t, acme.TenantID, url.Values{
		"SAMLResponse": {back.Redirect.SAMLResponse}, "RelayState": {page.Query().Get("RelayState")},
	}))
	provingRefused(t, err, connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked)
	assert.Equal(t, []any{"request"}, refusals())

	// Bob gives the address of the metadata in place of the text, and tries that as he did the first.
	published := newProvingPage(t, samlMetadata(theirs))
	b.deps.HTTP = published.Client()
	saved, err = b.Save(bob, savingBack(t, b.row(ctx, t, on.ID), func(in *Saving) {
		in.Settings = Settings{SAML: &SAMLSettings{MetadataURL: published.URL + "/metadata"}}
		in.RequestID = identity.NewID()
	}))
	require.NoError(t, err)
	assert.Equal(t, []any{StateDraft, on.ID}, []any{saved.State, saved.ReplacesID})
	proven, _, err = signsIn(bob, theirs, b.row(ctx, t, saved.ID), "bob", "bob")
	require.NoError(t, err)
	assert.Equal(t, named(on.ID, "bob"), proven.Names, "the account at the provider is the one it was")
	require.NoError(t, b.db.InTx(bob, proven.Spend))

	// The provider gets a second key. Until the metadata is read again, nobody knows it.
	reads := b.row(ctx, t, on.ID)
	assert.Equal(t, StateOn, reads.State)
	_, _, err = signsIn(ctx, other, reads, "", "alice")
	provingRefused(t, err, connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid)
	published.publishes(samlMetadata(theirs, other))
	broken, err := b.SweepConnections(ctx)
	require.NoError(t, err)
	assert.Zero(t, broken)
	swept := b.row(ctx, t, on.ID)
	assert.Equal(t, reads.Version, swept.Version, "a sign-in that began before the sweep still finishes")
	set, err := readSettings(swept)
	require.NoError(t, err)
	assert.Equal(t, samlMetadata(theirs, other), set.SAML.MetadataXML)
	for _, key := range []samlKey{other, theirs} {
		proven, _, err = signsIn(ctx, key, swept, "", "alice")
		require.NoError(t, err)
		assert.Equal(t, named(on.ID, "alice"), proven.Names)
		require.NoError(t, b.db.InTx(ctx, proven.Spend))
	}
}

// The answers below say what samlAlice says, each in the form of one provider: which prefixes it has, how it writes the
// names of attributes and in which order its parts stand. Their line breaks are for reading them here. The test takes
// them out, as no provider sends any.

// samlFromOkta declares every prefix again wherever it uses it, and gives attributes a type.
const samlFromOkta = `
<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:xs="http://www.w3.org/2001/XMLSchema"
 Destination="https://id.example.com/company/acme/return" ID="_response-1" InResponseTo="_request-1"
 IssueInstant="2027-01-15T08:00:00.000Z" Version="2.0">
<saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
 Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">https://signin.acme.example/saml</saml2:Issuer>
<saml2p:Status xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol">
<saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
</saml2p:Status>
<saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xs="http://www.w3.org/2001/XMLSchema"
 ID="_assertion-1" IssueInstant="2027-01-15T08:00:00.000Z" Version="2.0">
<saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
 Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">https://signin.acme.example/saml</saml2:Issuer>
<saml2:Subject xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">
<saml2:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">subject-of-alice</saml2:NameID>
<saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
<saml2:SubjectConfirmationData InResponseTo="_request-1" NotOnOrAfter="2027-01-15T08:05:00.000Z"
 Recipient="https://id.example.com/company/acme/return"/>
</saml2:SubjectConfirmation>
</saml2:Subject>
<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
 NotBefore="2027-01-15T07:55:00.000Z" NotOnOrAfter="2027-01-15T08:05:00.000Z">
<saml2:AudienceRestriction><saml2:Audience>https://id.example.com/company/acme</saml2:Audience></saml2:AudienceRestriction>
</saml2:Conditions>
<saml2:AuthnStatement xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
 AuthnInstant="2027-01-15T07:30:00.000Z" SessionIndex="_request-1">
<saml2:AuthnContext>
<saml2:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml2:AuthnContextClassRef>
</saml2:AuthnContext>
</saml2:AuthnStatement>
<saml2:AttributeStatement xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">
<saml2:Attribute Name="email" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified">
<saml2:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">alice@acme.example</saml2:AttributeValue>
</saml2:Attribute>
<saml2:Attribute Name="displayName" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified">
<saml2:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">Alice Example</saml2:AttributeValue>
</saml2:Attribute>
<saml2:Attribute Name="firstName" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified">
<saml2:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">Alice</saml2:AttributeValue>
</saml2:Attribute>
<saml2:Attribute Name="lastName" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified">
<saml2:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">Example</saml2:AttributeValue>
</saml2:Attribute>
</saml2:AttributeStatement>
</saml2:Assertion>
</saml2p:Response>`

// samlFromEntra has no prefix in its assertion, and names attributes by claim addresses. The claim called just "name"
// holds what somebody signs in with there, which is neither their name nor always their address.
const samlFromEntra = `
<samlp:Response ID="_response-1" Version="2.0" IssueInstant="2027-01-15T08:00:00.000Z"
 Destination="https://id.example.com/company/acme/return" InResponseTo="_request-1"
 xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">https://signin.acme.example/saml</Issuer>
<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
<Assertion ID="_assertion-1" IssueInstant="2027-01-15T08:00:00.000Z" Version="2.0"
 xmlns="urn:oasis:names:tc:SAML:2.0:assertion">
<Issuer>https://signin.acme.example/saml</Issuer>
<Subject>
<NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">subject-of-alice</NameID>
<SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
<SubjectConfirmationData InResponseTo="_request-1" NotOnOrAfter="2027-01-15T09:00:00.000Z"
 Recipient="https://id.example.com/company/acme/return"/>
</SubjectConfirmation>
</Subject>
<Conditions NotBefore="2027-01-15T07:55:00.000Z" NotOnOrAfter="2027-01-15T09:00:00.000Z">
<AudienceRestriction><Audience>https://id.example.com/company/acme</Audience></AudienceRestriction>
</Conditions>
<AttributeStatement>
<Attribute Name="http://schemas.microsoft.com/identity/claims/tenantid">
<AttributeValue>00000000-0000-0000-0000-000000000001</AttributeValue>
</Attribute>
<Attribute Name="http://schemas.microsoft.com/identity/claims/objectidentifier">
<AttributeValue>00000000-0000-0000-0000-000000000002</AttributeValue>
</Attribute>
<Attribute Name="http://schemas.microsoft.com/identity/claims/displayname">
<AttributeValue>Alice Example</AttributeValue>
</Attribute>
<Attribute Name="http://schemas.microsoft.com/claims/authnmethodsreferences">
<AttributeValue>http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password</AttributeValue>
</Attribute>
<Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname">
<AttributeValue>Alice</AttributeValue>
</Attribute>
<Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname">
<AttributeValue>Example</AttributeValue>
</Attribute>
<Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress">
<AttributeValue>alice@acme.example</AttributeValue>
</Attribute>
<Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name">
<AttributeValue>a.example@signin.acme.example</AttributeValue>
</Attribute>
</AttributeStatement>
<AuthnStatement AuthnInstant="2027-01-15T07:30:00.000Z" SessionIndex="_assertion-1">
<AuthnContext>
<AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</AuthnContextClassRef>
</AuthnContext>
</AuthnStatement>
</Assertion>
</samlp:Response>`

// samlFromGoogle names the person by their address alone, which may be somebody else's one day.
const samlFromGoogle = `
<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
 Destination="https://id.example.com/company/acme/return" ID="_response-1" InResponseTo="_request-1"
 IssueInstant="2027-01-15T08:00:00.000Z" Version="2.0">
<saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">https://signin.acme.example/saml</saml2:Issuer>
<saml2p:Status><saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></saml2p:Status>
<saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
 ID="_assertion-1" IssueInstant="2027-01-15T08:00:00.000Z" Version="2.0">
<saml2:Issuer>https://signin.acme.example/saml</saml2:Issuer>
<saml2:Subject>
<saml2:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@acme.example</saml2:NameID>
<saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
<saml2:SubjectConfirmationData InResponseTo="_request-1" NotOnOrAfter="2027-01-15T08:05:00.000Z"
 Recipient="https://id.example.com/company/acme/return"/>
</saml2:SubjectConfirmation>
</saml2:Subject>
<saml2:Conditions NotBefore="2027-01-15T07:55:00.000Z" NotOnOrAfter="2027-01-15T08:05:00.000Z">
<saml2:AudienceRestriction><saml2:Audience>https://id.example.com/company/acme</saml2:Audience></saml2:AudienceRestriction>
</saml2:Conditions>
<saml2:AttributeStatement>
<saml2:Attribute Name="name">
<saml2:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:anyType">Alice Example</saml2:AttributeValue>
</saml2:Attribute>
<saml2:Attribute Name="first_name">
<saml2:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:anyType">Alice</saml2:AttributeValue>
</saml2:Attribute>
<saml2:Attribute Name="last_name">
<saml2:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:anyType">Example</saml2:AttributeValue>
</saml2:Attribute>
</saml2:AttributeStatement>
<saml2:AuthnStatement AuthnInstant="2027-01-15T07:30:00.000Z" SessionIndex="_assertion-1">
<saml2:AuthnContext>
<saml2:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified</saml2:AuthnContextClassRef>
</saml2:AuthnContext>
</saml2:AuthnStatement>
</saml2:Assertion>
</saml2p:Response>`

func TestRecordedAnswersAreRead(t *testing.T) {
	t.Parallel()
	theirs := samlTheirs(t)
	inLines := func(doc string) string { return samlLines(samlPosted(doc), 76, "\r\n") }

	for _, tc := range []struct {
		name    string
		doc     string
		signs   []string // the ids of what is signed, the first signed first
		form    func(*samlForm)
		begins  string // what stands before the root
		posted  func(doc string) string
		subject string
	}{
		{
			name: "Okta signs both", doc: samlFromOkta, signs: []string{samlAssertedID, samlResponseID},
			form:   func(f *samlForm) { f.prefixes, f.brokenBy = "xs", "&#13;\n" },
			begins: `<?xml version="1.0" encoding="UTF-8"?>`, posted: samlPosted, subject: samlAlice.Subject,
		},
		{
			name: "Entra signs the assertion", doc: samlFromEntra, signs: []string{samlAssertedID},
			form: func(f *samlForm) { f.plain = true }, posted: samlPosted, subject: samlAlice.Subject,
		},
		{
			name: "Google Workspace signs the response", doc: samlFromGoogle, signs: []string{samlResponseID},
			form:   func(f *samlForm) { f.brokenBy = "\n" },
			begins: `<?xml version="1.0" encoding="UTF-8" standalone="no"?>`, posted: inLines, subject: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := strings.ReplaceAll(tc.doc, "\n", "")
			for _, id := range tc.signs {
				doc = samlSigned(t, doc, id, theirs, tc.form)
			}
			who, err := readSAML(tc.posted(tc.begins+doc), samlProviderOf(theirs), samlWanted())
			require.NoError(t, err)
			want := samlAlice
			want.Subject = tc.subject
			assert.Equal(t, want, who)

			// The same answer is refused once a letter of it is another, so what was read is what was signed.
			changed := samlSwapped(t, doc, ">Alice Example<", ">Alicf Example<")
			_, err = readSAML(tc.posted(tc.begins+changed), samlProviderOf(theirs), samlWanted())
			samlRefusedBy(t, err, refusal.ConnectionAnswerInvalid, "signature")
		})
	}
}
