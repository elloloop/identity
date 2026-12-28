package connection

import (
	"testing"

	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
)

// samlStopped takes an answer through the steps of readSAML one by one. It returns which of them refused it, and nothing
// where all took it.
func samlStopped(response string, p samlProvider, want samlWant) (who said, by string, err error) {
	doc, err := decodeAnswer(response)
	if err != nil {
		return said{}, "decodeAnswer", err
	}
	if err = checkAnswerShape(doc); err != nil {
		return said{}, "checkAnswerShape", err
	}
	a, err := verifyAnswer(doc, p, want)
	if err != nil {
		return said{}, "verifyAnswer", err
	}
	if err = checkAssertion(a, want); err != nil {
		return said{}, "checkAssertion", err
	}
	if who, err = readWho(a); err != nil {
		return said{}, "readWho", err
	}
	return who, "", nil
}

// Each row is the right answer with one thing changed, or is asked about at another moment or for somebody else. It
// names the step and the check that must refuse it, so one that stops working is missed even where a later one would
// refuse the same answer.
func TestSAMLAnswerIsTheOneAskedFor(t *testing.T) {
	t.Parallel()
	const beta = provingOrigin + "/company/beta"
	theirs, other := samlTheirs(t), samlOther(t)
	provider := samlProviderOf(theirs)
	const (
		invalid = refusal.ConnectionAnswerInvalid
		unasked = refusal.ConnectionAnswerUnasked
		expired = refusal.ConnectionAnswerExpired
	)

	right := samlAnswer(t, theirs)
	says := func(change func(*samlSays)) string { return samlAnswer(t, theirs, change) }
	// repaired is an answer that said something else when it was signed, and now says what the right one does. Every
	// check but that of the signature takes it.
	repaired := func(change func(*samlSays), wrong, now string) string {
		return samlSwapped(t, says(change), wrong, now)
	}
	formed := func(by samlKey, change ...func(*samlForm)) string {
		return samlSigned(t, samlRight().xml(), samlAssertedID, by, change...)
	}

	type row struct {
		name   string
		doc    string
		want   func(*samlWant)
		by     string
		reason refusal.Reason
		check  string
	}
	rows := []row{
		{
			name: "altered: one letter of the address", by: "verifyAnswer", reason: invalid, check: "signature",
			doc: repaired(samlNaming("alicf@acme.example"), "alicf@", "alice@"),
		},
		{
			name: "altered: one letter of the audience", by: "verifyAnswer", reason: invalid, check: "signature",
			doc: repaired(func(says *samlSays) { says.Audiences = [][]string{{provingOrigin + "/company/acmf"}} }, "/acmf<", "/acme<"),
		},
		{
			name: "altered: one letter of an attribute", by: "verifyAnswer", reason: invalid, check: "signature",
			doc: repaired(func(says *samlSays) { says.Attributes[2].values = []string{"Alicf"} }, ">Alicf<", ">Alice<"),
		},
		{
			name: "altered: one letter of the name", by: "verifyAnswer", reason: invalid, check: "signature",
			doc: repaired(func(says *samlSays) { says.NameID = "subject-of-alicf" }, "subject-of-alicf", samlAlice.Subject),
		},
		{
			name: "altered: the request it confirms", by: "verifyAnswer", reason: invalid, check: "signature",
			doc: repaired(func(says *samlSays) { says.ConfirmsTo = "_request-0" }, "_request-0", samlRequestID),
		},
		{
			name: "altered: the answer has the id of its assertion", by: "checkAnswerShape", reason: invalid, check: "id_twice",
			doc: says(func(says *samlSays) { says.AssertionID = samlResponseID }),
		},
		{
			name: "altered: another provider's name under the right key", by: "verifyAnswer", reason: invalid, check: "issuer",
			doc: says(func(says *samlSays) { says.Issuer = "https://signin.beta.example/saml" }),
		},
		{
			name: "altered: for nobody in particular", by: "verifyAnswer", reason: invalid, check: "audience",
			doc: says(func(says *samlSays) { says.Audiences = nil }),
		},

		{
			name: "unsigned: no signature", by: "checkAnswerShape", reason: invalid, check: "unsigned",
			doc: samlRight().xml(),
		},
		{
			name: "unsigned: the signature is over another element", by: "checkAnswerShape", reason: invalid, check: "reference",
			doc: samlSignatureMoved(t, theirs),
		},
		{
			name: "unsigned: by a key whose certificate is only in the answer", by: "verifyAnswer", reason: invalid, check: "signer",
			doc: formed(other),
		},
		{
			name: "unsigned: by another key under the provider's certificate", by: "verifyAnswer", reason: invalid, check: "signature",
			doc: formed(other, func(f *samlForm) { f.named = provider.Certificates }),
		},
		{
			name: "unsigned: signed with SHA-1", by: "checkAnswerShape", reason: invalid, check: "signature_method",
			doc: formed(theirs, func(f *samlForm) { f.signs = dsig.RSASHA1SignatureMethod }),
		},
		{
			name: "unsigned: digested with SHA-1", by: "checkAnswerShape", reason: invalid, check: "digest_method",
			doc: formed(theirs, func(f *samlForm) { f.digests = samlSHA1 }),
		},

		{
			name: "replayed: in a later attempt", by: "verifyAnswer", reason: unasked, check: "request",
			doc: right, want: func(want *samlWant) { want.RequestID = "_request-2" },
		},
		{
			name: "replayed: at another company of the same provider", by: "verifyAnswer", reason: invalid, check: "destination",
			doc: right, want: func(want *samlWant) { want.EntityID, want.ReturnTo = beta, beta+"/return" },
		},
		{
			// Nobody signed the Destination, so whoever brings the answer there can take it out.
			name: "replayed: there, without its destination", by: "verifyAnswer", reason: invalid, check: "destination",
			doc:  samlSwapped(t, right, samlAttr("Destination", samlReturn), ""),
			want: func(want *samlWant) { want.EntityID, want.ReturnTo = beta, beta+"/return" },
		},
		{
			name: "replayed: at another company with the same address", by: "verifyAnswer", reason: invalid, check: "audience",
			doc: right, want: func(want *samlWant) { want.EntityID = beta },
		},

		{
			name: "expired: the moment it ends", by: "checkAssertion", reason: expired, check: "expired",
			doc: says(func(says *samlSays) { says.BeginsMs, says.EndsMs = samlNow-300_000, samlNow-clockSkewMs }),
		},
		{
			name: "expired: the moment before it begins", by: "checkAssertion", reason: expired, check: "not_yet",
			doc: says(func(says *samlSays) { says.BeginsMs = samlNow + clockSkewMs + 1 }),
		},
		{
			name: "expired: it has no end", by: "checkAssertion", reason: expired, check: "no_end",
			doc: says(func(says *samlSays) { says.EndsMs = 0 }),
		},
		{
			name: "expired: the moment its confirmation ends", by: "checkAssertion", reason: expired, check: "expired",
			doc: says(func(says *samlSays) { says.ConfirmationEndsMs = samlNow - clockSkewMs }),
		},
		{
			name: "expired: its confirmation has no end", by: "verifyAnswer", reason: expired, check: "expired",
			doc: says(func(says *samlSays) { says.ConfirmationEndsMs = 0 }),
		},
		{
			name: "expired: its confirmation has a beginning", by: "checkAssertion", reason: expired, check: "bearer_begins",
			doc: says(func(says *samlSays) { says.ConfirmationBeginsMs = samlNow - 1000 }),
		},

		{
			name: "unasked: it names no request", by: "verifyAnswer", reason: unasked, check: "request",
			doc: says(func(says *samlSays) { says.InResponseTo = "" }),
		},
		{
			name: "unasked: the request it names is empty", by: "verifyAnswer", reason: unasked, check: "request",
			doc: samlSwapped(t, right, samlAttr("InResponseTo", samlRequestID), ` InResponseTo=""`),
		},
		{
			name: "unasked: its confirmation names no request", by: "verifyAnswer", reason: unasked, check: "request",
			doc: says(func(says *samlSays) { says.ConfirmsTo = "" }),
		},
		{
			name: "unasked: the request its confirmation names is empty", by: "verifyAnswer", reason: unasked, check: "request",
			doc: samlSigned(t, samlSwapped(t, samlRight().xml(),
				samlAttr("InResponseTo", samlRequestID)+" Recipient=", ` InResponseTo="" Recipient=`), samlAssertedID, theirs),
		},
		{
			name: "unasked: an attempt that asked nothing, and no request named", by: "verifyAnswer", reason: unasked, check: "request",
			doc:  says(func(says *samlSays) { says.InResponseTo, says.ConfirmsTo = "", "" }),
			want: func(want *samlWant) { want.RequestID = "" },
		},
	}
	for _, wrapping := range samlWrappings {
		rows = append(rows, row{
			name: "altered: wrapping " + wrapping.name, by: "checkAnswerShape", reason: invalid, check: wrapping.check,
			doc: wrapping.made(t, theirs),
		})
	}

	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			want := samlWanted()
			if tc.want != nil {
				tc.want(&want)
			}
			who, by, err := samlStopped(samlPosted(tc.doc), provider, want)
			assert.Equal(t, tc.by, by)
			samlRefusedBy(t, err, tc.reason, tc.check)
			assert.Zero(t, who)

			who, err = readSAML(samlPosted(tc.doc), provider, want)
			samlRefusedBy(t, err, tc.reason, tc.check)
			assert.Zero(t, who)
		})
	}

	for _, tc := range []struct{ name, doc string }{
		{"the right answer", right},
		{"the last moment before its end", says(func(says *samlSays) { says.EndsMs = samlNow - clockSkewMs + 1 })},
		{"the moment it begins", says(func(says *samlSays) { says.BeginsMs = samlNow + clockSkewMs })},
	} {
		t.Run("taken: "+tc.name, func(t *testing.T) {
			t.Parallel()
			who, by, err := samlStopped(samlPosted(tc.doc), provider, samlWanted())
			require.NoError(t, err)
			assert.Empty(t, by)
			assert.Equal(t, samlAlice, who)
		})
	}

	// A signature covers no comment, so anybody can put one into the address. It is read whole all the same, and an
	// address under another domain does not become one of Acme's.
	t.Run("altered: a comment that cuts the address", func(t *testing.T) {
		t.Parallel()
		const whole = "alice@acme.example.mallory.example"
		doc := samlSwapped(t, says(samlNaming(whole)), "acme.example.mallory", "acme.example<!-- -->.mallory")
		who, _, err := samlStopped(samlPosted(doc), provider, samlWanted())
		require.NoError(t, err)
		assert.Equal(t, whole, who.Address)
		name, err := addressName(who.Address)
		require.NoError(t, err)
		assert.Equal(t, "acme.example.mallory.example", name.Domain)
	})
}

// samlSignatureMoved is the right answer with the provider's signature of the whole of it moved into its assertion.
func samlSignatureMoved(t *testing.T, by samlKey) string {
	t.Helper()
	root := samlRead(t, samlSigned(t, samlRight().xml(), samlResponseID, by))
	signature := childOf(root, dsig.Namespace, dsig.SignatureTag)
	require.NotNil(t, signature)
	samlFound(t, root, samlAssertedID).InsertChildAt(1, signature)
	return samlWritten(t, root)
}
