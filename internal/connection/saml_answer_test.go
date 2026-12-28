package connection

import (
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestAnswerSAML(t *testing.T) {
	t.Parallel()
	ctx := identity.WithProject(t.Context(), identity.Project{ID: "project-1"})
	theirs, other := samlTheirs(t), samlOther(t)
	ended := samlCertified(t, other.signer, samlNow-samlYearMs, samlNow-1000)
	asked := challenge{ConnectionID: "connection-1", Version: 1, RequestID: samlRequestID}

	for _, tc := range []struct {
		name string
		conn opened
	}{
		{"a right one", samlConnection(theirs)},
		{"the new one of two certificates signed it", samlConnection(other, theirs)},
		{"the old one of two certificates has ended", samlConnection(ended, theirs)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, logs := samlService()
			who, err := s.answerSAML(ctx, tc.conn, "attempt-1", asked, samlPosted(samlAnswer(t, theirs)))
			require.NoError(t, err)
			assert.Equal(t, samlAlice, who)
			assert.Zero(t, logs.Len())
		})
	}

	toBeta := samlConnection(theirs)
	toBeta.TenantID = "beta"
	for _, tc := range []struct {
		name      string
		conn      opened
		requestID string
		doc       string
		code      connect.Code
		reason    refusal.Reason
		check     string
	}{
		{
			"signed by another provider's key", samlConnection(theirs), samlRequestID, samlAnswer(t, other),
			connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid, "signer",
		},
		{
			"signed by a certificate that has ended", samlConnection(ended, theirs), samlRequestID, samlAnswer(t, ended),
			connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid, "signer",
		},
		{
			"the answer to another company of the same provider", toBeta, samlRequestID, samlAnswer(t, theirs),
			connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid, "destination",
		},
		{
			"the answer to an earlier attempt", samlConnection(theirs), "_request-2", samlAnswer(t, theirs),
			connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked, "request",
		},
		{
			"a person without an address", samlConnection(theirs), samlRequestID,
			samlAnswer(t, theirs, func(says *samlSays) { says.Attributes = nil }),
			connect.CodePermissionDenied, refusal.ConnectionAddressUnusable, "no_address",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, logs := samlService()
			who, err := s.answerSAML(ctx, tc.conn, "attempt-1", challenge{RequestID: tc.requestID}, samlPosted(tc.doc))
			provingRefused(t, err, tc.code, tc.reason)
			assert.Zero(t, who)
			lines := logs.TakeAll()
			require.Len(t, lines, 1)
			assert.Equal(t, "connection_answer_refused", lines[0].Message)
			fields := lines[0].ContextMap()
			assert.Equal(t, string(tc.reason), fields["reason"])
			assert.Equal(t, tc.check, fields["check"])
			assert.Equal(t, "attempt-1", fields["attempt_id"])
			assert.Equal(t, "connection-1", fields["connection_id"])
			assert.Equal(t, tc.conn.TenantID, fields["tenant_id"])
			assert.NotContains(t, fmt.Sprint(fields), "alice")
		})
	}

	t.Run("the only certificate has ended", func(t *testing.T) {
		t.Parallel()
		s, logs := samlService()
		_, err := s.answerSAML(ctx, samlConnection(ended), "attempt-1", asked, samlPosted(samlAnswer(t, ended)))
		provingRefused(t, err, connect.CodeUnavailable, refusal.ConnectionBroken)
		assert.Zero(t, logs.Len(), "who tries a draft sees for themselves that it does not work")
	})

	t.Run("metadata that cannot be read is this server's fault", func(t *testing.T) {
		t.Parallel()
		s, _ := samlService()
		conn := samlConnection(theirs)
		conn.settings.SAML.MetadataXML = "<a/>"
		_, err := s.answerSAML(ctx, conn, "attempt-1", asked, samlPosted(samlAnswer(t, theirs)))
		provingFault(t, err)
	})
}

func TestAnswerSAMLWhereTheCertificateEnded(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example")
	key := samlCertified(t, samlTheirs(t).signer, samlNow-samlYearMs, samlNow+2*dayMs)
	conn := b.connection(ctx, t, acme.TenantID, Settings{SAML: &SAMLSettings{MetadataXML: samlMetadata(key)}})

	b.pass(2 * dayMs)
	for range 2 {
		asked := b.asks(ctx, t, conn, "")
		back := b.comesBackPosting(ctx, t, acme.TenantID, samlSignsIn(t, key, asked.RedirectURL, samlAlice.Address))
		_, err := b.Check(ctx, asked.Attempt, back)
		provingRefused(t, err, connect.CodeUnavailable, refusal.ConnectionBroken)
	}
	assert.Equal(t, whyCertificate, b.health(ctx, t, conn.ID).Why)
	assert.Len(t, b.events.told(acme.TenantID, provingFailing), 1, "the company is told once")
}

func TestDecodeAnswer(t *testing.T) {
	t.Parallel()
	text := base64.StdEncoding.EncodeToString
	longest := []byte(strings.Repeat("x", maxAnswerBytes))
	withBreaks := samlLines(text(longest), 64, "\r\n")
	require.Len(t, withBreaks, maxAnswerText)

	for _, tc := range []struct {
		name string
		text string
		want string
	}{
		{"plain", text([]byte("<a>one</a>")), "<a>one</a>"},
		{"with line breaks", samlLines(text([]byte("<a>one</a>")), 5, "\r\n"), "<a>one</a>"},
		{"as long as it may be", text(longest), string(longest)},
		{"as long as it may be, with line breaks", withBreaks, string(longest)},
	} {
		got, err := decodeAnswer(tc.text)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, string(got), tc.name)
	}

	// These three bytes need both characters that the alphabet for addresses has in place of two others.
	forAddresses := base64.URLEncoding.EncodeToString([]byte{0xfb, 0xff, 0xfe})
	require.Equal(t, "-__-", forAddresses)
	for _, tc := range []struct {
		name  string
		text  string
		check string
	}{
		{"the alphabet for addresses", forAddresses, "base64"},
		{"one byte too long", text(append(longest, 'x')), "too_long"},
		{"a text that is longer than any answer's", withBreaks + "\n", "too_long"},
		{"empty", "", "empty"},
		{"nothing but line breaks", "\r\n\r\n", "empty"},
		{"not base64", "<a>one</a>", "base64"},
		{"a blank in it", "PGEv Pg==", "base64"},
		{"cut short", "PGEvPg=", "base64"},
		{"bits that stand for nothing", "YR==", "base64"},
	} {
		got, err := decodeAnswer(tc.text)
		require.Error(t, err, tc.name)
		samlRefusedBy(t, err, refusal.ConnectionAnswerInvalid, tc.check)
		assert.Nil(t, got, tc.name)
	}
}

func TestCheckAnswerShape(t *testing.T) {
	t.Parallel()
	theirs := samlTheirs(t)
	plain, signed := samlRight().xml(), samlAnswer(t, theirs)
	signedAnswer := samlSigned(t, plain, samlResponseID, theirs)
	refuses := func(says *samlSays) {
		says.Status, says.NoAssertion = saml.StatusResponder, true
	}
	sha1 := func(f *samlForm) { f.signs = dsig.RSASHA1SignatureMethod }
	// moved is the signed assertion after its signature was put somewhere else.
	moved := func(to func(answer, one, signature *etree.Element)) string {
		root := samlRead(t, signed)
		one := samlFound(t, root, samlAssertedID)
		signature := childOf(one, dsig.Namespace, dsig.SignatureTag)
		require.NotNil(t, signature)
		to(root, one, signature)
		return samlWritten(t, root)
	}

	for _, tc := range []struct {
		name  string
		doc   string
		check string
	}{
		{name: "a signed answer", doc: signedAnswer},
		{name: "a signed assertion", doc: signed},
		{name: "both signed", doc: samlSigned(t, signed, samlResponseID, theirs)},
		{name: "an answer that says no, not signed", doc: samlRight(refuses).xml()},
		{name: "an answer that says no, signed", doc: samlSigned(t, samlRight(refuses).xml(), samlResponseID, theirs)},

		{name: "none signed", doc: plain, check: "unsigned"},

		{name: "a document type", doc: "<!DOCTYPE a>" + signed, check: "xml_directive"},
		{name: "a second root", doc: signed + "<a/>", check: "xml_outside"},
		{name: "not XML", doc: "SAMLResponse", check: "xml_outside"},
		{name: "cut short", doc: signed[:len(signed)-1], check: "xml_not_read"},

		{name: "another message", doc: strings.ReplaceAll(signed, "samlp:Response", "samlp:LogoutResponse"), check: "no_response"},
		{name: "an answer in another namespace", doc: samlSwapped(t, signed, protocolSpace, "urn:example"), check: "no_response"},
		{name: "an assertion alone", doc: samlRight().assertion(), check: "no_response"},

		{name: "an id that begins with a digit", doc: samlSwapped(t, signed, ` ID="_response-1"`, ` ID="1"`), check: "id_form"},
		{name: "an empty id", doc: samlSwapped(t, signed, ` ID="_assertion-1"`, ` ID=""`), check: "id_form"},
		{name: "a blank in an id", doc: samlSwapped(t, signed, ` ID="_assertion-1"`, ` ID="_assertion 1"`), check: "id_form"},
		{name: "an id twice", doc: samlSwapped(t, signed, ` ID="_response-1"`, ` ID="_assertion-1"`), check: "id_twice"},
		{
			name: "the same id under another spelling", check: "id_twice",
			doc: samlSwapped(t, signed, "<saml:Subject>", `<saml:Subject id="_assertion-1">`),
		},
		{
			name: "the same id under XML's own name for it", check: "id_twice",
			doc: samlSwapped(t, signed, "<saml:Subject>", `<saml:Subject xml:id="_assertion-1">`),
		},

		{
			name: "an encrypted assertion", check: "encrypted",
			doc: samlSwapped(t, signed, "<saml:Assertion ", "<saml:EncryptedAssertion></saml:EncryptedAssertion><saml:Assertion "),
		},
		{
			name: "an encrypted name", check: "encrypted",
			doc: samlSwapped(t, signed, "<saml:Subject>", "<saml:Subject><saml:EncryptedID></saml:EncryptedID>"),
		},
		{
			name: "an encrypted attribute", check: "encrypted",
			doc: samlSwapped(t, signed, "<saml:AttributeStatement>",
				"<saml:AttributeStatement><saml:EncryptedAttribute></saml:EncryptedAttribute>"),
		},

		{
			name: "an assertion among the extensions", check: "assertion_place",
			doc: samlSwapped(t, samlSwapped(t, signed, "<saml:Assertion ", "<samlp:Extensions><saml:Assertion "),
				"</saml:Assertion>", "</saml:Assertion></samlp:Extensions>"),
		},
		{
			name: "an assertion in another namespace", check: "assertion_place",
			doc: samlSwapped(t, signed, samlAttr("xmlns:saml", assertionSpace)+samlAttr("ID", samlAssertedID),
				samlAttr("xmlns:saml", "urn:example")+samlAttr("ID", samlAssertedID)),
		},

		{
			name: "a signature inside the subject", check: "signature_place",
			doc: moved(func(_, one, signature *etree.Element) { childOf(one, assertionSpace, "Subject").AddChild(signature) }),
		},
		{
			name: "a signature inside the status", check: "signature_place",
			doc: moved(func(answer, _, signature *etree.Element) {
				childOf(answer, protocolSpace, "Status").AddChild(signature)
			}),
		},
		{
			name: "two signatures", check: "signature_place",
			doc: moved(func(_, one, signature *etree.Element) { one.AddChild(signature.Copy()) }),
		},
		{
			name: "a signature in another namespace", check: "signature_place",
			doc: samlSwapped(t, signed, samlAttr("xmlns:ds", dsig.Namespace), samlAttr("xmlns:ds", "urn:example")),
		},

		{name: "SHA-1 for the signature", doc: samlSigned(t, plain, samlAssertedID, theirs, sha1), check: "signature_method"},
		{
			name: "SHA-1 for the digest", check: "digest_method",
			doc: samlSigned(t, plain, samlAssertedID, theirs, func(f *samlForm) { f.digests = samlSHA1 }),
		},
		{
			name: "SHA-1 for the second of two signatures", check: "signature_method",
			doc: samlSigned(t, samlSigned(t, plain, samlAssertedID, theirs, sha1), samlResponseID, theirs),
		},
		{
			name: "two references", check: "reference",
			doc: samlSwapped(t, signed, "</ds:Reference>", "</ds:Reference><ds:Reference></ds:Reference>"),
		},
		{name: "an empty reference", doc: samlSwapped(t, signed, `URI="#_assertion-1"`, `URI=""`), check: "reference"},
		{
			name: "a transform with a path", check: "transform",
			doc: samlSwapped(t, signed, string(dsig.EnvelopedSignatureAltorithmId), "http://www.w3.org/TR/1999/REC-xpath-19991116"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkAnswerShape([]byte(tc.doc))
			if tc.check == "" {
				require.NoError(t, err)
				return
			}
			samlRefusedBy(t, err, refusal.ConnectionAnswerInvalid, tc.check)
		})
	}
}

func TestSignatureWrapping(t *testing.T) {
	t.Parallel()
	theirs := samlTheirs(t)
	for _, wrapping := range samlWrappings {
		t.Run(wrapping.name, func(t *testing.T) {
			t.Parallel()
			doc := []byte(wrapping.made(t, theirs))
			samlRefusedBy(t, checkAnswerShape(doc), refusal.ConnectionAnswerInvalid, wrapping.check)

			// The library alone may take the signed half of it, and never gives back a word of the other.
			a, err := verifyAnswer(doc, samlProviderOf(theirs), samlWanted())
			assert.NotContains(t, fmt.Sprintf("%+v", a), samlForgedAddress)
			if err != nil {
				assert.Zero(t, a)
			}
		})
	}
}

func TestVerifyAnswer(t *testing.T) {
	t.Parallel()
	theirs, other := samlTheirs(t), samlOther(t)
	p256, p384 := samlOnCurve(t, elliptic.P256()), samlOnCurve(t, elliptic.P384())
	plain, signed := samlRight().xml(), samlAnswer(t, theirs)
	naming := func(keys ...samlKey) func(*samlForm) {
		return func(f *samlForm) { f.named = samlProviderOf(keys...).Certificates }
	}

	for _, tc := range []struct {
		name string
		doc  string
		by   samlProvider
	}{
		{"the assertion signed by the certificate", signed, samlProviderOf(theirs)},
		{"the answer signed by the certificate", samlSigned(t, plain, samlResponseID, theirs), samlProviderOf(theirs)},
		{"both signed by the certificate", samlSigned(t, signed, samlResponseID, theirs), samlProviderOf(theirs)},
		{"signed by the second of two", signed, samlProviderOf(other, theirs)},
		{
			"signed by the second of two, and it does not say which",
			samlSigned(t, plain, samlAssertedID, theirs, naming()), samlProviderOf(other, theirs),
		},
		{"signed on P-256", samlAnswer(t, p256), samlProviderOf(p256)},
		{"signed on P-384", samlAnswer(t, p384), samlProviderOf(p384)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, err := verifyAnswer([]byte(tc.doc), tc.by, samlWanted())
			require.NoError(t, err)
			assert.Equal(t, samlAsserted(), a)
		})
	}

	refuses := func(sub string) string {
		return samlRight(func(says *samlSays) {
			says.Status, says.SubStatus, says.NoAssertion = saml.StatusResponder, sub, true
		}).xml()
	}
	named := samlProviderOf(theirs)
	named.EntityID = "https://signin.beta.example/saml"
	const tenMinutesMs = 600_000

	for _, tc := range []struct {
		name   string
		doc    string
		by     samlProvider // that of theirs where it is not set
		want   func(*samlWant)
		reason refusal.Reason
		check  string
	}{
		{name: "by another key, whose certificate is in it", doc: samlAnswer(t, other), check: "signer"},
		{
			name: "by another key, which is not named", check: "signature",
			doc: samlSigned(t, plain, samlAssertedID, other, naming()),
		},
		{
			name: "by another key, under the provider's certificate", check: "signature",
			doc: samlSigned(t, plain, samlAssertedID, other, naming(theirs)),
		},
		{
			name: "another provider's certificate inside", check: "signer",
			doc: samlSigned(t, plain, samlAssertedID, theirs, naming(other)),
		},
		{name: "one letter of the address changed", doc: samlSwapped(t, signed, "alice@", "alicf@"), check: "signature"},
		{name: "one letter of an attribute changed", doc: samlSwapped(t, signed, ">Example<", ">Examplf<"), check: "signature"},
		{name: "one letter of an attribute's name changed", doc: samlSwapped(t, signed, `"lastName"`, `"lastNamf"`), check: "signature"},
		{name: "the signature taken out", doc: plain, check: "unread"},
		{
			name: "signed with SHA-1", check: "signature",
			doc: samlSigned(t, plain, samlAssertedID, theirs, func(f *samlForm) { f.signs = dsig.RSASHA1SignatureMethod }),
		},
		{
			name: "digested with SHA-1", check: "signature",
			doc: samlSigned(t, plain, samlAssertedID, theirs, func(f *samlForm) { f.digests = samlSHA1 }),
		},

		{name: "a status that says no", doc: refuses(""), reason: refusal.ConnectionDeclined, check: "status"},
		{
			name: "a status that says why", reason: refusal.ConnectionDeclined, check: "status_authentication_failed",
			doc: refuses(saml.StatusAuthnFailed),
		},
		{
			name: "a status nobody knows", reason: refusal.ConnectionDeclined, check: "status_other",
			doc: refuses("urn:example:alice@acme.example"),
		},
		{
			name: "a status that says yes, and no assertion", check: "missing",
			doc: samlRight(func(says *samlSays) { says.NoAssertion = true }).xml(),
		},

		{
			name: "for an earlier request", doc: signed, reason: refusal.ConnectionAnswerUnasked, check: "request",
			want: func(want *samlWant) { want.RequestID = "_request-2" },
		},
		{
			name: "for another address", doc: signed, check: "destination",
			want: func(want *samlWant) { want.ReturnTo = provingOrigin + "/company/beta/return" },
		},
		{
			name: "for another company", doc: signed, check: "audience",
			want: func(want *samlWant) { want.EntityID = provingOrigin + "/company/beta" },
		},
		{name: "of another provider", doc: signed, by: named, check: "issuer"},
		{
			name: "ten minutes later", doc: signed, reason: refusal.ConnectionAnswerExpired, check: "expired",
			want: func(want *samlWant) { want.NowMs += tenMinutesMs },
		},
		{
			name: "ten minutes earlier", doc: signed, reason: refusal.ConnectionAnswerExpired, check: "not_yet",
			want: func(want *samlWant) { want.NowMs -= tenMinutesMs },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			by, reason, want := tc.by, tc.reason, samlWanted()
			if by.EntityID == "" {
				by = samlProviderOf(theirs)
			}
			if reason == "" {
				reason = refusal.ConnectionAnswerInvalid
			}
			if tc.want != nil {
				tc.want(&want)
			}
			a, err := verifyAnswer([]byte(tc.doc), by, want)
			samlRefusedBy(t, err, reason, tc.check)
			assert.Zero(t, a)
			assert.NotContains(t, err.Error(), "alice")
		})
	}
}

func TestLibraryFault(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		err    error
		reason refusal.Reason
		check  string
	}{
		{
			"too old and not signed", errors.Join(saml.ErrExpired, saml.ErrInvalidSignature),
			refusal.ConnectionAnswerInvalid, "signature",
		},
		{
			"signed by somebody else", errors.Join(saml.ErrInvalidSignature, errOtherSigner),
			refusal.ConnectionAnswerInvalid, "signer",
		},
		{"too old", fmt.Errorf("an assertion: %w", saml.ErrExpired), refusal.ConnectionAnswerExpired, "expired"},
		{
			"a status, as deep as it lies", fmt.Errorf("an answer: %w", saml.ErrBadStatus{Status: saml.StatusResponder, SubStatus: saml.StatusNoPassive}),
			refusal.ConnectionDeclined, "status_no_passive",
		},
		{"one that is not known", errors.New("alice@acme.example is not welcome"), refusal.ConnectionAnswerInvalid, "unread"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := libraryFault(tc.err)
			samlRefusedBy(t, err, tc.reason, tc.check)
			assert.NotContains(t, err.Error(), "alice")
			assert.NotErrorIs(t, err, tc.err, "the library's own words go nowhere")
		})
	}
}

func TestACommentDoesNotCutAName(t *testing.T) {
	t.Parallel()
	const (
		whole = "alice@acme.example.other.example"
		cut   = "alice@acme.example<!-- -->.other.example"
	)
	inTheName := func(says *samlSays) {
		says.NameID, says.NameIDFormat, says.Attributes = whole, string(saml.EmailAddressNameIDFormat), nil
	}
	theirs := samlTheirs(t)
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example")
	conn := b.connection(ctx, t, acme.TenantID, Settings{SAML: &SAMLSettings{MetadataXML: samlMetadata(theirs)}})

	for _, tc := range []struct {
		name   string
		change func(*samlSays)
	}{
		{"in an attribute", samlNaming(whole)},
		{"in the name", inTheName},
	} {
		// A signature does not cover comments, so one can be put in after the provider signed.
		commented := samlSwapped(t, samlAnswer(t, theirs, tc.change), whole, cut)
		who, err := readSAML(samlPosted(commented), samlProviderOf(theirs), samlWanted())
		require.NoError(t, err, tc.name)
		assert.Equal(t, whole, who.Address, tc.name)

		asked := b.asks(ctx, t, conn, "")
		form := samlSignsIn(t, theirs, asked.RedirectURL, whole, tc.change)
		doc, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
		require.NoError(t, err)
		form.Set("SAMLResponse", samlPosted(samlSwapped(t, string(doc), whole, cut)))
		_, err = b.Check(ctx, asked.Attempt, b.comesBackPosting(ctx, t, acme.TenantID, form))
		provingRefused(t, err, connect.CodePermissionDenied, refusal.ConnectionOtherDomain)
	}
}

// A name of the signed assertion that begins like another is not read as that other one, wherever a comment is put
// into it after it was signed.
func TestACommentMakesNoOtherAssertion(t *testing.T) {
	t.Parallel()
	const more, comment = "-of-beta", "<!-- -->"
	theirs := samlTheirs(t)
	reads := func(doc string) (said, error) {
		return readSAML(samlPosted(doc), samlProviderOf(theirs), samlWanted())
	}

	t.Run("the lasting name", func(t *testing.T) {
		t.Parallel()
		doc := samlAnswer(t, theirs, func(says *samlSays) { says.NameID += more })
		who, err := reads(samlSwapped(t, doc, samlAlice.Subject+more, samlAlice.Subject+comment+more))
		require.NoError(t, err)
		assert.Equal(t, samlAlice.Subject+more, who.Subject)
	})

	t.Run("the audience", func(t *testing.T) {
		t.Parallel()
		doc := samlAnswer(t, theirs, func(says *samlSays) { says.Audiences = [][]string{{samlEntityID + more}} })
		_, err := reads(samlSwapped(t, doc, samlEntityID+more, samlEntityID+comment+more))
		samlRefusedBy(t, err, refusal.ConnectionAnswerInvalid, "audience")
	})

	t.Run("the issuer", func(t *testing.T) {
		t.Parallel()
		doc := samlAnswer(t, theirs, func(says *samlSays) { says.Issuer += more })
		// The first is the one of the answer around the assertion, which nobody signed.
		doc = samlSwapped(t, doc, samlProviderID+more, samlProviderID)
		_, err := reads(samlSwapped(t, doc, samlProviderID+more, samlProviderID+comment+more))
		samlRefusedBy(t, err, refusal.ConnectionAnswerInvalid, "issuer")
	})
}

func TestAssertionOf(t *testing.T) {
	t.Parallel()
	assert.Equal(t, assertion{Issuer: samlProviderID, Attributes: map[string][]string{}},
		assertionOf(&saml.Assertion{Issuer: saml.Issuer{Value: samlProviderID}}), "what is not there is empty")

	class := func(value string) saml.AuthnStatement {
		return saml.AuthnStatement{AuthnContext: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: value}}}
	}
	got := assertionOf(&saml.Assertion{
		Subject:         &saml.Subject{SubjectConfirmations: []saml.SubjectConfirmation{{Method: bearer}}},
		AuthnStatements: []saml.AuthnStatement{{}, class("\n  " + samlPassword + "\n"), class("urn:example")},
		AttributeStatements: []saml.AttributeStatement{
			{Attributes: []saml.Attribute{{Name: "Mail", Values: []saml.AttributeValue{{Value: "one"}, {Nil: true}, {Value: "two"}}}}},
			{Attributes: []saml.Attribute{{Name: "MAIL", Values: []saml.AttributeValue{{Value: "three"}}}}},
		},
	})
	assert.Equal(t, assertion{
		Confirmations: []confirmation{{Method: bearer}},
		ContextClass:  samlPassword,
		Attributes:    map[string][]string{"mail": {"one", "two", "three"}},
	}, got)
}

func TestCheckAssertion(t *testing.T) {
	t.Parallel()
	const beta = provingOrigin + "/company/beta"
	confirms := func(change func(*confirmation)) func(*assertion) {
		return func(a *assertion) { change(&a.Confirmations[0]) }
	}

	for _, tc := range []struct {
		name   string
		change func(*assertion)
		want   func(*samlWant)
		reason refusal.Reason
		check  string
	}{
		{name: "right"},
		{name: "no destination", change: func(a *assertion) { a.Destination = "" }},
		{name: "two companies in one restriction", change: func(a *assertion) { a.Audiences = [][]string{{beta, samlEntityID}} }},
		{name: "two restrictions that both name it", change: func(a *assertion) { a.Audiences = [][]string{{samlEntityID}, {beta, samlEntityID}} }},
		{name: "a second confirmation that holds", change: func(a *assertion) {
			a.Confirmations = append([]confirmation{{Method: bearer, Recipient: beta}}, a.Confirmations...)
		}},

		{
			name: "another issuer", reason: refusal.ConnectionAnswerInvalid, check: "issuer",
			change: func(a *assertion) { a.Issuer = "https://signin.beta.example/saml" },
		},
		{
			name: "the issuer in other capitals", reason: refusal.ConnectionAnswerInvalid, check: "issuer",
			change: func(a *assertion) { a.Issuer = strings.ToUpper(a.Issuer) },
		},
		{
			name: "no issuer", reason: refusal.ConnectionAnswerInvalid, check: "issuer",
			change: func(a *assertion) { a.Issuer = "" },
		},

		{
			name: "another destination", reason: refusal.ConnectionAnswerInvalid, check: "destination",
			change: func(a *assertion) { a.Destination = beta + "/return" },
		},
		{
			name: "the destination with a slash at the end", reason: refusal.ConnectionAnswerInvalid, check: "destination",
			change: func(a *assertion) { a.Destination += "/" },
		},

		{
			name: "no request named", reason: refusal.ConnectionAnswerUnasked, check: "request",
			change: func(a *assertion) { a.InResponseTo = "" },
		},
		{
			name: "an earlier request", reason: refusal.ConnectionAnswerUnasked, check: "request",
			change: func(a *assertion) { a.InResponseTo = "_request-0" },
		},
		{
			name: "an attempt that asked nothing", reason: refusal.ConnectionAnswerUnasked, check: "request",
			change: func(a *assertion) { a.InResponseTo, a.Confirmations[0].InResponseTo = "", "" },
			want:   func(want *samlWant) { want.RequestID = "" },
		},

		{
			name: "no audience", reason: refusal.ConnectionAnswerInvalid, check: "audience",
			change: func(a *assertion) { a.Audiences = nil },
		},
		{
			name: "a restriction to nobody", reason: refusal.ConnectionAnswerInvalid, check: "audience",
			change: func(a *assertion) { a.Audiences = [][]string{{}} },
		},
		{
			name: "another company's audience", reason: refusal.ConnectionAnswerInvalid, check: "audience",
			change: func(a *assertion) { a.Audiences = [][]string{{beta}} },
		},
		{
			name: "two restrictions, one of them another company's", reason: refusal.ConnectionAnswerInvalid, check: "audience",
			change: func(a *assertion) { a.Audiences = [][]string{{samlEntityID}, {beta}} },
		},

		{
			name: "no confirmation", reason: refusal.ConnectionAnswerInvalid, check: "no_bearer",
			change: func(a *assertion) { a.Confirmations = nil },
		},
		{
			name: "a confirmation of another method", reason: refusal.ConnectionAnswerInvalid, check: "no_bearer",
			change: confirms(func(c *confirmation) { c.Method = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key" }),
		},
		{
			name: "another recipient", reason: refusal.ConnectionAnswerInvalid, check: "recipient",
			change: confirms(func(c *confirmation) { c.Recipient = beta + "/return" }),
		},
		{
			name: "no recipient", reason: refusal.ConnectionAnswerInvalid, check: "recipient",
			change: confirms(func(c *confirmation) { c.Recipient = "" }),
		},
		{
			name: "the recipient with a slash at the end", reason: refusal.ConnectionAnswerInvalid, check: "recipient",
			change: confirms(func(c *confirmation) { c.Recipient += "/" }),
		},
		{
			name: "a confirmation that names no request", reason: refusal.ConnectionAnswerUnasked, check: "bearer_request",
			change: confirms(func(c *confirmation) { c.InResponseTo = "" }),
		},
		{
			name: "a confirmation of an earlier request", reason: refusal.ConnectionAnswerUnasked, check: "bearer_request",
			change: confirms(func(c *confirmation) { c.InResponseTo = "_request-0" }),
		},
		{
			name: "two confirmations of which none holds", reason: refusal.ConnectionAnswerInvalid, check: "recipient",
			change: func(a *assertion) {
				a.Confirmations = []confirmation{{Method: bearer}, {Method: bearer, Recipient: samlReturn}}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, want := samlAsserted(), samlWanted()
			if tc.change != nil {
				tc.change(&a)
			}
			if tc.want != nil {
				tc.want(&want)
			}
			err := checkAssertion(a, want)
			if tc.check == "" {
				require.NoError(t, err)
				return
			}
			samlRefusedBy(t, err, tc.reason, tc.check)
		})
	}
}

func TestAssertionClock(t *testing.T) {
	t.Parallel()
	begins := func(ms int64) func(*assertion) { return func(a *assertion) { a.NotBeforeMs = ms } }
	ends := func(ms int64) func(*assertion) { return func(a *assertion) { a.EndsAtMs = ms } }
	confirmationEnds := func(ms int64) func(*assertion) { return func(a *assertion) { a.Confirmations[0].EndsAtMs = ms } }

	for _, tc := range []struct {
		name   string
		change func(*assertion)
		check  string
	}{
		{"it begins now", begins(samlNow), ""},
		{"it has no beginning", begins(0), ""},
		{"the first moment, by a clock that is a minute behind", begins(samlNow + clockSkewMs), ""},
		{"the moment before it", begins(samlNow + clockSkewMs + 1), "not_yet"},

		{"the last moment, by a clock that is a minute ahead", ends(samlNow - clockSkewMs + 1), ""},
		{"the moment after it", ends(samlNow - clockSkewMs), "expired"},
		{"it has no end", ends(0), "no_end"},
		{"it ends in years", ends(samlNow + 10*samlYearMs), ""},

		{"the last moment of the confirmation", confirmationEnds(samlNow - clockSkewMs + 1), ""},
		{"the moment after that", confirmationEnds(samlNow - clockSkewMs), "expired"},
		{"the confirmation has no end", confirmationEnds(0), "no_end"},
		{"the confirmation ends in years", confirmationEnds(samlNow + 10*samlYearMs), ""},
		{"the confirmation has a beginning", func(a *assertion) { a.Confirmations[0].NotBeforeMs = samlNow - 1000 }, "bearer_begins"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkAssertion(samlAsserted(tc.change), samlWanted())
			if tc.check == "" {
				require.NoError(t, err)
				return
			}
			samlRefusedBy(t, err, refusal.ConnectionAnswerExpired, tc.check)
		})
	}
}

// An attempt that asked for nothing is answered by nothing, wherever that is asked.
func TestAnAttemptWithNoRequest(t *testing.T) {
	t.Parallel()
	want := samlWanted()
	want.RequestID = ""
	a := samlAsserted(func(a *assertion) { a.InResponseTo, a.Confirmations[0].InResponseTo = "", "" })
	samlRefusedBy(t, checkAssertion(a, want), refusal.ConnectionAnswerUnasked, "request")
	samlRefusedBy(t, checkBearer(a.Confirmations[0], want), refusal.ConnectionAnswerUnasked, "bearer_request")
}

func TestReadWho(t *testing.T) {
	t.Parallel()
	const claims = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/"
	naming := func(id string, format saml.NameIDFormat) func(*assertion) {
		return func(a *assertion) { a.NameID, a.NameIDFormat = id, string(format) }
	}
	calling := func(name, given, family string) func(*assertion) {
		return func(a *assertion) {
			a.Attributes = map[string][]string{
				"email": {samlAlice.Address}, name: {samlAlice.Profile.Name},
				given: {" ", samlAlice.Profile.GivenName}, family: {samlAlice.Profile.FamilyName + "\n"},
			}
		}
	}
	without := samlAlice
	without.Subject = ""
	unnamed := samlAlice
	unnamed.Profile = identity.Profile{}
	longest := samlAlice
	longest.Subject = strings.Repeat("é", maxNameIDLength)
	twice := samlAlice
	twice.TwoSteps = true

	for _, tc := range []struct {
		name   string
		change func(*assertion)
		want   said
	}{
		{"a persistent name", naming(samlAlice.Subject, saml.PersistentNameIDFormat), samlAlice},
		{"a transient one", naming(samlAlice.Subject, saml.TransientNameIDFormat), without},
		{"an address as the name", naming(samlAlice.Address, saml.EmailAddressNameIDFormat), without},
		{"an unspecified one that is no address", naming(samlAlice.Subject, saml.UnspecifiedNameIDFormat), samlAlice},
		{"an unspecified one that is an address", naming(samlAlice.Address, saml.UnspecifiedNameIDFormat), without},
		{"one with no form that is no address", naming(samlAlice.Subject, ""), samlAlice},
		{"one with no form that is an address", naming(samlAlice.Address, ""), without},
		{"none", naming("", saml.PersistentNameIDFormat), without},
		{"a blank one", naming(" \n", saml.PersistentNameIDFormat), without},
		{"the longest one", naming(longest.Subject, saml.PersistentNameIDFormat), longest},

		{"names under short words", calling("displayname", "givenname", "surname"), samlAlice},
		{"names under other short words", calling("name", "first_name", "last_name"), samlAlice},
		{"names under Google's words", calling("name", "firstname", "sn"), samlAlice},
		{
			"names under claim addresses",
			calling("http://schemas.microsoft.com/identity/claims/displayname", claims+"givenname", claims+"surname"), samlAlice,
		},
		{"names under object ids", calling("urn:oid:2.16.840.1.113730.3.1.241", "urn:oid:2.5.4.42", "urn:oid:2.5.4.4"), samlAlice},
		{"no names at all", func(a *assertion) { a.Attributes = map[string][]string{"email": {samlAlice.Address}} }, unnamed},
		{
			"a sign-in name is no name", func(a *assertion) {
				a.Attributes = map[string][]string{"email": {samlAlice.Address}, claims + "name": {"alice"}}
			}, unnamed,
		},
		{
			"an address in the place of a name", func(a *assertion) {
				a.Attributes = map[string][]string{
					"email": {samlAlice.Address}, "name": {samlAlice.Address}, "givenname": {"Alice"}, "surname": {"Example"},
				}
			}, samlAlice,
		},
		{"two steps", func(a *assertion) { a.ContextClass = "https://refeds.org/profile/mfa" }, twice},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			who, err := readWho(samlAsserted(tc.change))
			require.NoError(t, err)
			assert.Equal(t, tc.want, who)
		})
	}

	_, err := readWho(samlAsserted(naming(strings.Repeat("é", maxNameIDLength+1), saml.PersistentNameIDFormat)))
	samlRefusedBy(t, err, refusal.ConnectionAnswerInvalid, "name_long")
	_, err = readWho(samlAsserted(func(a *assertion) { a.Attributes = nil }))
	samlRefusedBy(t, err, refusal.ConnectionAddressUnusable, "no_address")
}

func TestSAMLAddress(t *testing.T) {
	t.Parallel()
	const alice, bob = "alice@acme.example", "bob@acme.example"
	says := func(id string, format saml.NameIDFormat, attributes map[string][]string) assertion {
		return assertion{NameID: id, NameIDFormat: string(format), Attributes: attributes}
	}
	under := func(name string, values ...string) assertion {
		return says("subject-of-alice", saml.PersistentNameIDFormat, map[string][]string{name: values})
	}

	for _, tc := range []struct {
		name  string
		a     assertion
		want  string
		check string
	}{
		{name: "email", a: under("email", alice), want: alice},
		{name: "mail", a: under("mail", alice), want: alice},
		{name: "emailaddress", a: under("emailaddress", alice), want: alice},
		{name: "the claim address", a: under("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", alice), want: alice},
		{name: "the object id", a: under("urn:oid:0.9.2342.19200300.100.1.3", alice), want: alice},

		{name: "only the name, which is an address", a: says(alice, saml.EmailAddressNameIDFormat, nil), want: alice},
		{name: "only the name, which looks like one", a: says(alice, saml.UnspecifiedNameIDFormat, nil), want: alice},
		{name: "only the name, whose form is not said", a: says(alice, "", nil), want: alice},
		{
			name: "the attribute wins over the name", want: alice,
			a: says("alice@directory.acme.example", saml.EmailAddressNameIDFormat, map[string][]string{"email": {alice}}),
		},

		{name: "the same one twice", a: under("email", alice, alice), want: alice},
		{name: "the same one twice in other capitals", a: under("email", alice, "Alice@Acme.example"), want: "Alice@Acme.example"},
		{name: "a blank beside it", a: under("email", alice, " ", ""), want: alice},

		{name: "two that differ", a: under("email", alice, bob), check: "two_addresses"},
		{
			name: "two that differ under two names", check: "two_addresses",
			a: says("", "", map[string][]string{"email": {alice}, "mail": {bob}}),
		},

		{name: "none", a: says("subject-of-alice", saml.PersistentNameIDFormat, nil), check: "no_address"},
		{name: "a lasting name that looks like one", a: says(alice, saml.PersistentNameIDFormat, nil), check: "no_address"},
		{name: "an empty value", a: under("email", ""), check: "no_address"},
		{name: "an empty name", a: says(" ", saml.EmailAddressNameIDFormat, nil), check: "no_address"},
		{name: "under a name nobody uses for it", a: under("contact", alice), check: "no_address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			address, err := samlAddress(tc.a)
			if tc.check == "" {
				require.NoError(t, err)
				assert.Equal(t, tc.want, address)
				return
			}
			samlRefusedBy(t, err, refusal.ConnectionAddressUnusable, tc.check)
			assert.Empty(t, address)
		})
	}
}

func TestSAMLTwoSteps(t *testing.T) {
	t.Parallel()
	const classes = "urn:oasis:names:tc:SAML:2.0:ac:classes:"
	methods := func(values ...string) map[string][]string {
		return map[string][]string{"http://schemas.microsoft.com/claims/authnmethodsreferences": values}
	}

	for _, tc := range []struct {
		name string
		a    assertion
		want bool
	}{
		{"a phone under contract", assertion{ContextClass: classes + "MobileTwoFactorContract"}, true},
		{"a phone nobody registered", assertion{ContextClass: classes + "MobileTwoFactorUnregistered"}, true},
		{"a smartcard with its code", assertion{ContextClass: classes + "SmartcardPKI"}, true},
		{"the research federations' profile", assertion{ContextClass: "https://refeds.org/profile/mfa"}, true},
		{"Microsoft's word as the class", assertion{ContextClass: "http://schemas.microsoft.com/claims/multipleauthn"}, true},
		{
			"Microsoft's word among the methods",
			assertion{ContextClass: classes + "Password", Attributes: methods(
				"http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password", "http://schemas.microsoft.com/claims/multipleauthn",
			)},
			true,
		},

		{"a password", assertion{ContextClass: classes + "Password"}, false},
		{"a password over https", assertion{ContextClass: classes + "PasswordProtectedTransport"}, false},
		{"a smartcard alone", assertion{ContextClass: classes + "Smartcard"}, false},
		{"a kept session", assertion{ContextClass: classes + "PreviousSession"}, false},
		{"unspecified", assertion{ContextClass: classes + "unspecified"}, false},
		{"another word among Microsoft's methods", assertion{Attributes: methods("http://schemas.microsoft.com/claims/wiaormultiauthn")}, false},
		{"none", assertion{}, false},
	} {
		assert.Equal(t, tc.want, samlTwoSteps(tc.a), tc.name)
	}
}
