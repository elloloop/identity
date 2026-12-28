package samlapp

import (
	"crypto"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUnpack(t *testing.T) {
	t.Parallel()
	folded := base64.StdEncoding.EncodeToString([]byte(aRequest))
	folded = folded[:64] + "\r\n" + folded[64:]
	small := packed(t, []byte(aRequest))
	bomb := base64.StdEncoding.EncodeToString(packed(t, make([]byte, 16<<20)))
	require.Less(t, len(bomb), MaxSentBytes, "it is let in, and only unpacking it says how large it is")

	for name, c := range map[string]struct {
		sent Sent
		want string
	}{
		"in an address":             {sent: inAddress(t, aRequest, ""), want: aRequest},
		"in a form":                 {sent: inForm([]byte(aRequest)), want: aRequest},
		"in a form, in lines":       {sent: Sent{Message: folded}, want: aRequest},
		"packed in a form":          {sent: inForm(small), want: string(small)},
		"in an address, in lines":   {sent: Sent{Message: folded, Query: "SAMLRequest=x"}},
		"not packed, in an address": {sent: Sent{Message: base64.StdEncoding.EncodeToString([]byte(aRequest)), Query: "SAMLRequest=x"}},
		"cut off in an address":     {sent: Sent{Message: base64.StdEncoding.EncodeToString(small[:len(small)/2]), Query: "SAMLRequest=x"}},
		"unpacks to far too much":   {sent: Sent{Message: bomb, Query: "SAMLRequest=x"}},
		"too large as it was sent":  {sent: Sent{Message: strings.Repeat("A", MaxSentBytes+4)}},
		"not base64":                {sent: Sent{Message: "<samlp:AuthnRequest/>"}},
		"base64 for addresses":      {sent: Sent{Message: "__-_"}},
		"empty":                     {},
		"empty in an address":       {sent: Sent{Query: "SAMLRequest="}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			doc, err := Unpack(c.sent)
			if c.want == "" {
				require.Error(t, err)
				assert.Empty(t, doc)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, string(doc))
		})
	}
}

func FuzzUnpack(f *testing.F) {
	f.Add(inForm([]byte(aRequest)).Message, false)
	f.Add(inAddress(f, aRequest, "").Message, true)
	f.Add("", true)
	f.Fuzz(func(t *testing.T, message string, asAddress bool) {
		sent := Sent{Message: message}
		if asAddress {
			sent.Query = "SAMLRequest=" + url.QueryEscape(message)
		}
		doc, err := Unpack(sent)
		assert.LessOrEqual(t, len(doc), maxDocBytes)
		if err != nil {
			assert.Empty(t, doc)
		}
	})
}

func TestOneReading(t *testing.T) {
	t.Parallel()
	require.NoError(t, oneReading([]byte(aRequest), "AuthnRequest"))
	require.NoError(t, oneReading([]byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- made by a library -->\n"+aRequest+"\n"), "AuthnRequest"))

	inIssuer := func(more string) string { return with(t, aRequest, theIssuer, more) }
	inTop := func(more string) string { return with(t, aRequest, ` ID="_one"`, ` ID="_one" `+more) }
	deep := strings.Repeat("<saml:a>", maxDepth) + strings.Repeat("</saml:a>", maxDepth)

	for name, doc := range map[string]string{
		"empty":                           "",
		"only white space":                " \n ",
		"not XML":                         "SAMLRequest",
		"not closed":                      strings.TrimSuffix(aRequest, "</samlp:AuthnRequest>"),
		"another message":                 aSignOut,
		"another space of names":          with(t, aRequest, "SAML:2.0:protocol", "SAML:1.1:protocol"),
		"two documents in one":            aRequest + aRequest,
		"text after it":                   aRequest + "more",
		"a document type":                 `<!DOCTYPE AuthnRequest>` + aRequest,
		"an entity of its own":            `<!DOCTYPE a [<!ENTITY who "https://wiki.example.com/saml">]>` + inIssuer("<saml:Issuer>&who;</saml:Issuer>"),
		"an entity nobody declared":       inIssuer("<saml:Issuer>&who;</saml:Issuer>"),
		"a processing instruction":        inIssuer(theIssuer + `<?sort by="name"?>`),
		"an XML declaration in it":        inIssuer(theIssuer + `<?xml version="1.0"?>`),
		"another encoding":                `<?xml version="1.0" encoding="ISO-8859-1"?>` + aRequest,
		"text that is not UTF-8":          inIssuer("<saml:Issuer>https://wiki.example.com/\xff</saml:Issuer>"),
		"too deep":                        inIssuer(theIssuer + deep),
		"too large":                       inIssuer(theIssuer + strings.Repeat(" ", maxDocBytes)),
		"a comment inside a value":        inIssuer("<saml:Issuer>https://wiki.example.com/saml<!-- -->.beta.example</saml:Issuer>"),
		"one id twice":                    inIssuer(theIssuer + `<saml:Advice ID="_one"/>`),
		"one id twice, by another name":   inIssuer(theIssuer + `<saml:Advice id="_one"/>`),
		"one id twice, in XML's own name": inIssuer(theIssuer + `<saml:Advice xml:id="_one"/>`),
		"an attribute twice":              inTop(`Version="2.0"`),
		"an attribute in two spaces":      inTop(`saml:ID="_two"`),
		"a prefix declared twice":         inTop(`xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"`),
		"a prefix nobody declared":        inIssuer("<other:Issuer>https://wiki.example.com/saml</other:Issuer>"),
		"an attribute nobody declared":    inTop(`other:Kind="x"`),
		"a prefix taken back":             inTop(`xmlns:other=""`),
		"xml as a prefix of its own":      inTop(`xmlns:xml="urn:one"`),
		"xmlns as a prefix of its own":    inTop(`xmlns:xmlns="urn:one"`),
		"the space of xml by another":     inTop(`xmlns:other="http://www.w3.org/XML/1998/namespace"`),
		"a space that is not absolute":    inTop(`xmlns:other="one"`),
		"a space of all that is relative": inTop(`xmlns="one"`),
		"an element without a prefix":     inIssuer(theIssuer + "<:Issuer/>"),
		"an element with only a prefix":   inIssuer(theIssuer + "<saml:/>"),
		"an attribute without a prefix":   inTop(`:Kind="x"`),
		"a name in three parts":           inIssuer(theIssuer + "<saml:a:Issuer/>"),
		// The signature would cover the one inside, and what is read is the one around it.
		"a second message inside":                 inIssuer(theIssuer + "<samlp:Extensions>" + with(t, aRequest, "_one", "_two") + "</samlp:Extensions>"),
		"a second message in another space":       inIssuer(theIssuer + `<AuthnRequest xmlns="urn:one" ID="_two"/>`),
		"a directive with a comment closing it":   `<! <<!-- -->!-->` + aRequest,
		"a message inside a quoted document type": `<!DOCTYPE a "` + aRequest + `">` + aRequest,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Error(t, oneReading([]byte(doc), "AuthnRequest"))
			_, err := ReadRequest([]byte(doc))
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "wiki", "it repeats nothing of the message")
		})
	}
}

func TestReadRequest(t *testing.T) {
	t.Parallel()
	good := Asked{
		ID: "_one", EntityID: testApp, ACSURL: testACS, Destination: testSSO, IssuedAtMs: testNow,
	}
	like := func(id string, change func(*Asked)) Asked {
		want := good
		want.ID = id
		change(&want)
		return want
	}
	same := func(*Asked) {}

	for name, want := range map[string]Asked{
		"authn-python3-saml.xml": like("ONELOGIN_5a1f0c1c8c4b7c0f3c6b2c9f4b9d5f7f1d3e2a10", same),
		"authn-node-saml.xml":    like("_8f2a61c5d0b94e7f", func(a *Asked) { a.Force = true }),
		"authn-ruby-saml.xml":    like("_3f0c1f2e-7a55-4c0d-9a51-0d6f1f7f2b61", same),
		"authn-opensaml.xml": like("ARQ7c3d2f0-51de-4a4e-8b64-6c1f0f3f7f55", func(a *Asked) {
			a.ACSURL, a.ACSIndex = "", "0"
		}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadRequest(sample(t, name))
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}

	at := ` ID="_one"`
	for name, c := range map[string]struct {
		doc  string
		want Asked
	}{
		"as it is":                   {doc: aRequest, want: good},
		"wants the answer in a form": {doc: with(t, aRequest, at, at+` ProtocolBinding="`+bindingPost+`"`), want: good},
		"passive":                    {doc: with(t, aRequest, at, at+` IsPassive="1"`), want: like("_one", func(a *Asked) { a.Passive = true })},
		"said to be neither":         {doc: with(t, aRequest, at, at+` IsPassive="false" ForceAuthn="0"`), want: good},
		"no address said":            {doc: with(t, aRequest, ` Destination="`+testSSO+`"`, ""), want: like("_one", func(a *Asked) { a.Destination = "" })},
		"both ways to choose":        {doc: with(t, aRequest, at, at+` AssertionConsumerServiceIndex="1"`), want: like("_one", func(a *Asked) { a.ACSIndex = "1" })},
		"a line around a name":       {doc: with(t, aRequest, testApp, "\n "+testApp+"\n"), want: good},
		"the longest id":             {doc: with(t, aRequest, "_one", strings.Repeat("a", maxIDLength)), want: like(strings.Repeat("a", maxIDLength), same)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadRequest([]byte(c.doc))
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	for name, c := range map[string]struct{ doc, names string }{
		"no issuer":              {with(t, aRequest, theIssuer, ""), "Issuer"},
		"an empty issuer":        {with(t, aRequest, testApp, " "), "Issuer"},
		"two issuers":            {with(t, aRequest, theIssuer, theIssuer+theIssuer), "Issuer"},
		"an issuer with a child": {with(t, aRequest, testApp, testApp+"<saml:a/>"), "Issuer"},
		"an issuer of another":   {with(t, aRequest, theIssuer, "<samlp:Issuer>"+testApp+"</samlp:Issuer>"), "Issuer"},
		"no id":                  {with(t, aRequest, at, ""), "ID"},
		"an id with a space":     {with(t, aRequest, "_one", "_on e"), "ID"},
		"an id that is a number": {with(t, aRequest, "_one", "1one"), "ID"},
		"an id with a tag":       {with(t, aRequest, "_one", "_one&quot;&gt;"), "ID"},
		"an id that is too long": {with(t, aRequest, "_one", strings.Repeat("a", maxIDLength+1)), "ID"},
		"an id of another":       {with(t, aRequest, at, ` saml:ID="_one"`), "ID"},
		"another binding":        {with(t, aRequest, at, at+` ProtocolBinding="`+bindingRedirect+`"`), "ProtocolBinding"},
		"another version":        {with(t, aRequest, `Version="2.0"`, `Version="1.1"`), "Version"},
		"no version":             {with(t, aRequest, ` Version="2.0"`, ""), "Version"},
		"no time":                {with(t, aRequest, ` IssueInstant="2027-01-15T08:00:00Z"`, ""), "IssueInstant"},
		"a time of a place":      {with(t, aRequest, "08:00:00Z", "08:00:00+00:00"), "IssueInstant"},
		"a time without a zone":  {with(t, aRequest, "08:00:00Z", "08:00:00"), "IssueInstant"},
		"neither yes nor no":     {with(t, aRequest, at, at+` ForceAuthn="yes"`), "ForceAuthn"},
		"passive by a word":      {with(t, aRequest, at, at+` IsPassive="TRUE"`), "IsPassive"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadRequest([]byte(c.doc))
			require.ErrorContains(t, err, c.names)
			assert.Zero(t, got)
			assert.NotContains(t, err.Error(), "wiki", "it repeats nothing of the message")
		})
	}
}

func FuzzReadRequest(f *testing.F) {
	f.Add([]byte(aRequest))
	f.Add([]byte(aSignOut))
	f.Add([]byte(strings.Replace(aRequest, "_one", "", 1)))
	f.Add([]byte("<"))
	f.Fuzz(func(t *testing.T, doc []byte) {
		asked, err := ReadRequest(doc)
		if err != nil {
			assert.Zero(t, asked)
			return
		}
		assert.NotEmpty(t, asked.ID)
		assert.NotEmpty(t, asked.EntityID)
	})
}

func TestReadLeaving(t *testing.T) {
	t.Parallel()
	good := Leaving{
		ID: "_out", EntityID: testApp, Destination: testSLO, IssuedAtMs: testNow, NameID: "alice@acme.example", SessionIndex: "session-1",
	}
	python, node, ending := good, good, good
	python.ID = "ONELOGIN_1c6f4d2b9e0a4a7c8e5d3b2a1f0e9d8c7b6a5f4e"
	node.ID, node.EndsAtMs = "_61d0f5a2c7b84e39", testNow+5*60*1000
	ending.EndsAtMs = testNow + 1000

	for name, c := range map[string]struct {
		doc  string
		want Leaving
	}{
		"python3-saml":           {doc: string(sample(t, "logout-python3-saml.xml")), want: python},
		"node-saml":              {doc: string(sample(t, "logout-node-saml.xml")), want: node},
		"as it is":               {doc: aSignOut, want: good},
		"until a moment it says": {doc: with(t, aSignOut, ` ID="_out"`, ` ID="_out" NotOnOrAfter="2027-01-15T08:00:01Z"`), want: ending},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadLeaving([]byte(c.doc))
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	for name, c := range map[string]struct{ doc, names string }{
		"two sessions named":       {with(t, aSignOut, theSession, theSession+with(t, theSession, "-1", "-2")), "SessionIndex"},
		"no session named":         {with(t, aSignOut, theSession, ""), "SessionIndex"},
		"an empty session":         {with(t, aSignOut, "session-1", ""), "SessionIndex"},
		"no name":                  {with(t, aSignOut, theName, ""), "NameID"},
		"two names":                {with(t, aSignOut, theName, theName+theName), "NameID"},
		"no issuer":                {with(t, aSignOut, theIssuer, ""), "Issuer"},
		"an end that is no moment": {with(t, aSignOut, ` ID="_out"`, ` ID="_out" NotOnOrAfter="soon"`), "NotOnOrAfter"},
		"a request to come in":     {aRequest, "LogoutRequest"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadLeaving([]byte(c.doc))
			require.ErrorContains(t, err, c.names)
			assert.Zero(t, got)
		})
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()
	signedOne := signedForm(t, aRequest, appKey(), crypto.SHA256)
	want, err := ReadRequest([]byte(aRequest))
	require.NoError(t, err)

	t.Run("what an app signed is what is read", func(t *testing.T) {
		t.Parallel()
		packedOne := inAddress(t, aRequest, "back")
		for name, c := range map[string]struct {
			sent Sent
			doc  string
			by   signer
		}{
			"in a form":                     {doc: signedOne, by: appKey()},
			"in a form, by SHA-384":         {doc: signedForm(t, aRequest, appKey(), crypto.SHA384), by: appKey()},
			"in a form, by SHA-512":         {doc: signedForm(t, aRequest, appKey(), crypto.SHA512), by: appKey()},
			"in a form, on a curve":         {doc: signedForm(t, aRequest, curveKey(), crypto.SHA256), by: curveKey()},
			"in a form, over several lines": {doc: signedForm(t, string(sample(t, "authn-python3-saml.xml")), appKey(), crypto.SHA256), by: appKey()},
			"in an address":                 {sent: signedAddress(t, packedOne, appKey(), rsaSHA256, crypto.SHA256), doc: aRequest, by: appKey()},
			"in an address, on a curve":     {sent: signedAddress(t, packedOne, curveKey(), curveSHA2, crypto.SHA256), doc: aRequest, by: curveKey()},
		} {
			covered, err := Verify(c.sent, []byte(c.doc), c.by.cert)
			require.NoError(t, err, name)
			got, err := ReadRequest(covered)
			require.NoError(t, err, name)
			assert.Equal(t, want.EntityID, got.EntityID, name)
			assert.Equal(t, want.ACSURL, got.ACSURL, name)
			assert.NotContains(t, string(covered), "Signature", name)
		}
	})

	// An app that says which key it signed with is not believed: here it is one that whoever sent it made themselves.
	brings := signedForm(t, aRequest, otherKey(), crypto.SHA256)
	require.Contains(t, brings, base64.StdEncoding.EncodeToString(otherKey().cert.Raw))

	signature := signatureBy(t, topOf(t, []byte(aRequest)), appKey(), crypto.SHA256)

	moved := topOf(t, []byte(aRequest))
	moved.CreateElement("samlp:Extensions").AddChild(signature.Copy())

	twice := topOf(t, []byte(signedOne))
	twice.AddChild(signature.Copy())

	// The signature is right for the message it came from, and stands in another with another id.
	borrowed := topOf(t, []byte(with(t, aRequest, "_one", "_two")))
	borrowed.InsertChildAt(1, signature.Copy())

	for name, c := range map[string]struct {
		sent Sent
		doc  string
		// by is whose signature it has to be, and the app's where it does not say.
		by func() signer
	}{
		"nobody signed it":            {doc: aRequest},
		"another app's key":           {doc: signedOne, by: otherKey},
		"by the key it brings":        {doc: brings},
		"a signature moved elsewhere": {doc: textOf(t, moved)},
		"two signatures":              {doc: textOf(t, twice)},
		"another message's signature": {doc: textOf(t, borrowed)},
		"one letter changed":          {doc: with(t, signedOne, testACS, "https://wiki.example.com/acz")},
		"SHA-1":                       {doc: signedForm(t, aRequest, appKey(), crypto.SHA1)},
		"no reference to an id":       {doc: with(t, signedOne, `URI="#_one"`, `URI=""`)},
		"another canonical form":      {doc: with(t, signedOne, transformExclusive, "http://www.w3.org/TR/2001/REC-xml-c14n-20010315")},
		"a value that is not base64":  {doc: changedValue(t, signedOne, "?")},
		"no value":                    {doc: changedValue(t, signedOne, "")},
		"nobody signed the address":   {sent: inAddress(t, aRequest, ""), doc: aRequest},
		"another key for the address": {sent: signedAddress(t, inAddress(t, aRequest, ""), otherKey(), rsaSHA256, crypto.SHA256), doc: aRequest},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			by := appKey
			if c.by != nil {
				by = c.by
			}
			covered, err := Verify(c.sent, []byte(c.doc), by().cert)
			require.Error(t, err)
			assert.Empty(t, covered)
		})
	}
}

// changedValue puts another value into the signature of a document.
func changedValue(t *testing.T, doc, value string) string {
	t.Helper()
	top := topOf(t, []byte(doc))
	signature := onlySignature(top)
	require.NotNil(t, signature)
	for _, child := range signature.ChildElements() {
		if child.Tag == "SignatureValue" {
			child.SetText(value)
		}
	}
	return textOf(t, top)
}

func TestVerifyQuery(t *testing.T) {
	t.Parallel()
	const back = "https://wiki.example.com/page?a=1&b=2"
	right := signedAddress(t, inAddress(t, aRequest, back), appKey(), rsaSHA256, crypto.SHA256)
	parts := strings.Split(right.Query, "&")
	require.Len(t, parts, 4)

	query := func(q string) Sent {
		sent := right
		sent.Query = q
		return sent
	}
	// Whoever signs over small escapes is right as well: the characters count, and not what they stand for.
	inSmall := inAddress(t, aRequest, back)
	inSmall.Query = strings.NewReplacer("%2B", "%2b", "%2F", "%2f", "%3D", "%3d", "%3A", "%3a", "%3F", "%3f").Replace(inSmall.Query)
	require.NotEqual(t, inAddress(t, aRequest, back).Query, inSmall.Query)

	added := signedAddress(t, inAddress(t, aRequest, ""), appKey(), rsaSHA256, crypto.SHA256)
	added.RelayState = "later"
	added.Query += "&RelayState=later"

	for name, c := range map[string]struct {
		sent  Sent
		right bool
	}{
		"as it was signed":              {sent: right, right: true},
		"without a relay state":         {sent: signedAddress(t, inAddress(t, aRequest, ""), appKey(), rsaSHA256, crypto.SHA256), right: true},
		"in another order":              {sent: query(strings.Join([]string{parts[3], parts[2], parts[0], parts[1]}, "&")), right: true},
		"with something of another":     {sent: query(right.Query + "&utm=1"), right: true},
		"signed over small escapes":     {sent: signedAddress(t, inSmall, appKey(), rsaSHA256, crypto.SHA256), right: true},
		"escapes made small on the way": {sent: query(strings.ReplaceAll(right.Query, "%2F", "%2f"))},
		"a relay state added later":     {sent: added},
		"the relay state taken out":     {sent: query(strings.Join([]string{parts[0], parts[2], parts[3]}, "&"))},
		"the message twice":             {sent: query(right.Query + "&" + parts[0])},
		"the message twice, escaped":    {sent: query(right.Query + "&SAML%52equest=x")},
		"read as another message":       {sent: func() Sent { s := right; s.Message = "other"; return s }()},
		"read as another relay state":   {sent: func() Sent { s := right; s.RelayState = "other"; return s }()},
		"a query that cannot be read":   {sent: query(right.Query + "&%zz=1")},
		"by SHA-1":                      {sent: signedAddress(t, inAddress(t, aRequest, ""), appKey(), rsaSHA1, crypto.SHA1)},
		"said to be on a curve":         {sent: signedAddress(t, inAddress(t, aRequest, ""), appKey(), curveSHA2, crypto.SHA256)},
		"another app's signature":       {sent: signedAddress(t, inAddress(t, aRequest, ""), otherKey(), rsaSHA256, crypto.SHA256)},
		"no signature":                  {sent: inAddress(t, aRequest, "")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := verifyQuery(c.sent, appKey().cert)
			if c.right {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
		})
	}
}

func TestFresh(t *testing.T) {
	t.Parallel()
	const minute = int64(60_000)
	for name, c := range map[string]struct {
		at          int64
		destination string
		signed      bool
		right       bool
	}{
		"now":                             {at: testNow, destination: testSSO, right: true},
		"now, signed":                     {at: testNow, destination: testSSO, signed: true, right: true},
		"five minutes ago":                {at: testNow - 5*minute, destination: testSSO, right: true},
		"six minutes ago":                 {at: testNow - 6*minute, destination: testSSO},
		"by a clock a little ahead":       {at: testNow + minute, destination: testSSO, right: true},
		"by a clock far ahead":            {at: testNow + minute + 1, destination: testSSO},
		"for another address":             {at: testNow, destination: testSLO},
		"for the address, longer by a /":  {at: testNow, destination: testSSO + "/"},
		"for no address":                  {at: testNow, right: true},
		"for no address, signed":          {at: testNow, signed: true},
		"for another address, and signed": {at: testNow, destination: testSLO, signed: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := Fresh(c.at, testNow, c.destination, testSSO, c.signed)
			if c.right {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
		})
	}
}

// What a signature says of keys is taken out before it is checked, and what it covers is asked before that.
func TestPrepare(t *testing.T) {
	t.Parallel()
	signature := func() *etree.Element {
		return signatureBy(t, topOf(t, []byte(aRequest)), appKey(), crypto.SHA256)
	}
	good := signature()
	require.NoError(t, prepare(good, "_one", appKey().cert))
	assert.Len(t, good.ChildElements(), 2, "the keys it brought are gone")

	require.Error(t, prepare(signature(), "_two", appKey().cert), "it covers another element")

	object := signature()
	object.CreateElement("ds:Object")
	require.Error(t, prepare(object, "_one", appKey().cert), "it carries more than a signature")

	two := signature()
	info := two.ChildElements()[0]
	info.AddChild(info.ChildElements()[2].Copy())
	require.Error(t, prepare(two, "_one", appKey().cert), "it covers two things")
}
