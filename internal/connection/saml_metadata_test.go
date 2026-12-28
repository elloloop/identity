package connection

import (
	"context"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/netguard"
)

// samlEntities is a list of these providers, as a federation publishes one.
func samlEntities(entities ...string) string {
	return samlTag("md:EntitiesDescriptor", samlAttr("xmlns:md", metadataSpace), entities...)
}

// samlConsumer is the half of a service that asks a provider, as metadata describes it.
var samlConsumer = samlTag("md:SPSSODescriptor", samlAttr("protocolSupportEnumeration", protocolSpace),
	samlTag("md:AssertionConsumerService", samlAttr("Binding", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST")+
		samlAttr("Location", samlReturn)+samlAttr("index", "1")))

func TestReadMetadata(t *testing.T) {
	t.Parallel()
	theirs, other := samlTheirs(t), samlOther(t)
	one, both := samlMetadata(theirs), samlMetadata(theirs, other)
	swapped := func(old, now string) string { return samlSwapped(t, one, old, now) }
	const (
		signing = ` use="signing"`
		role    = "<md:IDPSSODescriptor"
		page    = "<md:SingleSignOnService"
	)
	written := base64.StdEncoding.EncodeToString(theirs.certificate.Raw)

	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: a key this small is what is refused here.
	require.NoError(t, err)
	small := samlCertified(t, weakRSA, samlNow-samlYearMs, samlNow+samlYearMs)
	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	unread := samlCertified(t, edwards, samlNow-samlYearMs, samlNow+samlYearMs)

	curve := samlOnCurve(t, elliptic.P256())
	many := make([]samlKey, 0, maxCertificates+1)
	for i := range int64(maxCertificates + 1) {
		many = append(many, samlCertified(t, curve.signer, samlNow, samlNow+(i+1)*dayMs))
	}
	// long is metadata that a comment makes exactly so long.
	long := func(size int) string {
		return one + "<!--" + strings.Repeat("x", size-len(one)-len("<!---->")) + "-->"
	}
	named := func(entityID string) samlProvider {
		p := samlProviderOf(theirs)
		p.EntityID = entityID
		return p
	}

	for _, tc := range []struct {
		name string
		xml  string
		want samlProvider
	}{
		{"one provider", one, samlProviderOf(theirs)},
		{"two certificates", both, samlProviderOf(theirs, other)},
		{"the same certificate twice", samlMetadata(theirs, theirs), samlProviderOf(theirs)},
		{"as many certificates as there may be", samlMetadata(many[1:]...), samlProviderOf(many[1:]...)},
		{"a certificate with no use named", swapped(signing, ""), samlProviderOf(theirs)},
		{"one of two for encryption", samlSwapped(t, both, signing, ` use="encryption"`), samlProviderOf(other)},
		{"a small key beside a good one", samlMetadata(small, theirs), samlProviderOf(theirs)},
		{"a certificate broken into lines", swapped(written, "\r\n\t"+samlLines(written, 64, "\r\n\t")), samlProviderOf(theirs)},
		{"a byte order mark", byteOrderMark + one, samlProviderOf(theirs)},
		{"a declaration", `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + one, samlProviderOf(theirs)},
		{"requests need not be signed", swapped(role, role+` WantAuthnRequestsSigned="false"`), samlProviderOf(theirs)},
		{
			"another binding before the one that is used", swapped(page, page+` Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"`+
				` Location="https://signin.acme.example/saml/post"/>`+page), samlProviderOf(theirs),
		},
		{"a provider that is a service too", swapped("</md:EntityDescriptor>", samlConsumer+"</md:EntityDescriptor>"), samlProviderOf(theirs)},
		{"a list with one provider", samlEntities(one), samlProviderOf(theirs)},
		{
			"the longest entity id", swapped(samlProviderID, strings.Repeat("é", maxEntityIDLength)),
			named(strings.Repeat("é", maxEntityIDLength)),
		},
		{"as long as it may be", long(maxMetadataBytes), samlProviderOf(theirs)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := readMetadata(tc.xml)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	const (
		noEntityID = "The metadata gives the provider no entity ID that can be used."
		noHTTPS    = "The provider's sign-in page is no https address."
		weak       = "The provider's certificate has too weak a key. It takes RSA with 2048 bits or more, or ECDSA."
		noneSigns  = "The metadata holds no certificate that the provider signs with."
		noProvider = "The metadata describes no identity provider. Copy the provider's, not this service's."
		several    = "The metadata describes several identity providers. Give the metadata of one."
		notRead    = "A certificate in the metadata cannot be read."
		larger     = "The metadata is larger than one provider's can be. Give the metadata of one."
		says       = "The metadata holds a document type or an instruction for a reader. Take that out."
		notUTF8    = "The metadata is not written in UTF-8."
		notXML     = "The metadata is not XML that can be read."
		notSAML    = "The metadata is not SAML metadata that can be read."
	)
	for _, tc := range []struct {
		name string
		xml  string
		say  string
	}{
		{"several providers", samlEntities(one, samlMetadata(other)), several},
		{"a provider described twice", swapped("</md:EntityDescriptor>", role+"/></md:EntityDescriptor>"), several},
		{"a service's metadata and no provider's", samlTag("md:EntityDescriptor",
			samlAttr("xmlns:md", metadataSpace)+samlAttr("entityID", samlEntityID), samlConsumer), noProvider},
		{"a provider in another namespace", swapped(metadataSpace, "urn:example"), noProvider},
		{"a provider deeper than it may stand", samlTag("md:EntityDescriptor",
			samlAttr("xmlns:md", metadataSpace)+samlAttr("entityID", samlProviderID), "<md:Extensions>"+role+"/></md:Extensions>"), notSAML},
		{"a provider in something else", samlTag("a", samlAttr("xmlns:md", metadataSpace), role+"/>"), notSAML},

		{"no entity id", swapped(` entityID="`+samlProviderID+`"`, ""), noEntityID},
		{"a blank entity id", swapped(samlProviderID, " "), noEntityID},
		{"an entity id of two words", swapped(samlProviderID, samlProviderID+" alice"), noEntityID},
		{"an entity id one letter too long", swapped(samlProviderID, strings.Repeat("é", maxEntityIDLength+1)), noEntityID},

		{
			"requests to be signed", swapped(role, role+` WantAuthnRequestsSigned="true"`),
			"The provider wants sign-in requests to be signed, and ours are not. Turn that off there.",
		},
		{
			"no redirect binding", swapped("bindings:HTTP-Redirect", "bindings:HTTP-POST"),
			"The metadata names no sign-in page with the HTTP-Redirect binding.",
		},
		{"an http page", swapped(`Location="https:`, `Location="http:`), noHTTPS},
		{"a page with no host", swapped("https://signin.acme.example/saml/sso", "/saml/sso"), notSAML},
		{"a page that is a script", swapped("https://signin.acme.example/saml/sso", "javascript:alert(1)"), notSAML},

		{"a small key", samlMetadata(small), weak},
		{"a key of a kind nobody signs with here", samlMetadata(unread), weak},
		{"no certificate", samlMetadata(), noneSigns},
		{"a certificate only for encryption", swapped(signing, ` use="encryption"`), noneSigns},
		{"a certificate that is no base64", swapped(written, "*"), notRead},
		{"a certificate that is none", swapped(written, "AAAA"), notRead},
		{
			"one certificate more than there may be", samlMetadata(many...),
			"The metadata holds more certificates than one provider signs with.",
		},

		{"one byte too long", long(maxMetadataBytes + 1), larger},
		{"too many levels", strings.Repeat("<a>", maxXMLDepth+1) + strings.Repeat("</a>", maxXMLDepth+1), larger},
		{"a document type", "<!DOCTYPE a>" + one, says},
		{"an entity", `<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/hostname">]>` + one, says},
		{"a style sheet", `<?xml-stylesheet href="a.xsl"?>` + one, says},
		{"another encoding", `<?xml version="1.0" encoding="ISO-8859-1"?>` + one, notUTF8},
		{"UTF-16", "\xff\xfe<\x00a\x00/\x00>\x00", notUTF8},
		{"not XML", "https://signin.acme.example/metadata", notXML},
		{"a page for people", "<!doctype html><title>Sign in</title>", says},
		{"cut short", one[:len(one)-10], notXML},
		{"nothing", "", notXML},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := readMetadata(tc.xml)
			refused := provingRefusal(t, err, connect.CodeInvalidArgument, refusal.ConnectionMetadataInvalid)
			assert.Equal(t, tc.say, refused.Say)
			assert.Zero(t, got)
		})
	}
}

func TestFetchMetadata(t *testing.T) {
	t.Parallel()
	const waits = 5 * time.Second
	redirects := func(to string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, http.StatusFound) }
	}

	t.Run("read", func(t *testing.T) {
		t.Parallel()
		site := newSavingSite(t)
		var sent http.Header
		site.answer("/metadata", func(w http.ResponseWriter, r *http.Request) {
			sent = r.Header.Clone()
			savingText("application/samlmetadata+xml", "<a/>")(w, r)
		})
		s, _ := savingReacher(site.client(waits))
		read, err := s.fetchMetadata(t.Context(), site.URL+"/metadata")
		require.NoError(t, err)
		assert.Equal(t, "<a/>", read)
		assert.Contains(t, sent.Get("Accept"), "application/samlmetadata+xml")
		assert.Empty(t, sent.Values("User-Agent"))
	})

	t.Run("as long as it may be", func(t *testing.T) {
		t.Parallel()
		site := newSavingSite(t)
		site.answer("/metadata", savingText("text/xml", strings.Repeat("x", maxMetadataBytes)))
		s, _ := savingReacher(site.client(waits))
		read, err := s.fetchMetadata(t.Context(), site.URL+"/metadata")
		require.NoError(t, err)
		assert.Len(t, read, maxMetadataBytes)
	})

	other := newSavingSite(t)
	other.answer("/metadata", savingText("text/xml", "<a/>"))
	for _, tc := range []struct {
		name   string
		answer http.HandlerFunc
		waits  time.Duration
		is     error
		says   string
	}{
		{name: "404", says: "status 404"},
		{name: "a redirect to another address", answer: redirects(other.URL + "/metadata"), says: "status 302"},
		{name: "a redirect to one inside the network", answer: redirects("https://10.0.0.1/metadata"), says: "status 302"},
		{
			name: "one byte too long", answer: savingText("text/xml", strings.Repeat("x", maxMetadataBytes+1)),
			says: "longer than one provider's can be",
		},
		{
			name: "no answer in time", waits: 50 * time.Millisecond, is: context.DeadlineExceeded, says: "asking for",
			answer: func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
		},
		{
			name: "an answer that is cut short", says: "no whole answer came",
			answer: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "100")
				_, _ = w.Write([]byte("<a>")) // The caller sees that the rest is missing.
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			site := newSavingSite(t)
			if tc.answer != nil {
				site.answer("/metadata", tc.answer)
			}
			client := site.client(waits)
			if tc.waits != 0 {
				client = site.client(tc.waits)
			}
			s, _ := savingReacher(client)
			read, err := s.fetchMetadata(t.Context(), site.URL+"/metadata")
			require.ErrorContains(t, err, tc.says)
			if tc.is != nil {
				require.ErrorIs(t, err, tc.is)
			}
			assert.Empty(t, read)
			assert.NotContains(t, err.Error(), site.URL)
			if tc.waits == 0 {
				assert.Equal(t, int64(1), site.asked.Load())
			} else {
				// The time may be over before the question arrived.
				assert.LessOrEqual(t, site.asked.Load(), int64(1))
			}
			assert.Zero(t, other.asked.Load(), "no redirect is followed")
		})
	}

	t.Run("an address inside the network", func(t *testing.T) {
		t.Parallel()
		site := newSavingSite(t)
		site.answer("/metadata", savingText("text/xml", "<a/>"))
		s, _ := savingReacher(netguard.NewPolicy(nil, nil).NewHTTPClient(waits))
		_, err := s.fetchMetadata(t.Context(), site.URL+"/metadata")
		require.ErrorIs(t, err, netguard.ErrBlocked)
		assert.NotContains(t, err.Error(), site.URL)
		assert.Zero(t, site.asked.Load())
	})

	t.Run("no host there", func(t *testing.T) {
		t.Parallel()
		s, _ := savingReacher(savingNowhere())
		_, err := s.fetchMetadata(t.Context(), "https://signin.acme.example/metadata")
		require.ErrorContains(t, err, "no whole answer came")
		assert.NotContains(t, err.Error(), "acme")
	})

	t.Run("the caller hung up", func(t *testing.T) {
		t.Parallel()
		site := newSavingSite(t)
		s, _ := savingReacher(site.client(waits))
		gone, hangUp := context.WithCancel(t.Context())
		hangUp()
		_, err := s.fetchMetadata(gone, site.URL+"/metadata")
		assert.ErrorIs(t, err, context.Canceled)
	})

	t.Run("an address that cannot be asked", func(t *testing.T) {
		t.Parallel()
		s, _ := savingReacher(savingNowhere())
		for _, address := range []string{
			"", "http://signin.acme.example/metadata", "https://", "https://alice:hunter2@signin.acme.example/metadata", "https://a b/",
		} {
			_, err := s.fetchMetadata(t.Context(), address)
			assert.EqualError(t, err, "the address of the metadata cannot be asked")
		}
	})
}

func TestGoodCertificates(t *testing.T) {
	t.Parallel()
	holds := func(beginsMs, endsMs int64) *x509.Certificate {
		return &x509.Certificate{NotBefore: time.UnixMilli(beginsMs), NotAfter: time.UnixMilli(endsMs)}
	}
	good := holds(samlNow-samlYearMs, samlNow+samlYearMs)
	ended := holds(samlNow-samlYearMs, samlNow-1)
	later := holds(samlNow+1, samlNow+samlYearMs)
	lastMoment := holds(samlNow-samlYearMs, samlNow+1)
	firstMoment := holds(samlNow, samlNow+samlYearMs)
	endsNow := holds(samlNow-samlYearMs, samlNow)

	for _, tc := range []struct {
		name string
		all  []*x509.Certificate
		want []*x509.Certificate
	}{
		{"one good", []*x509.Certificate{good}, []*x509.Certificate{good}},
		{"one that has ended", []*x509.Certificate{ended, good}, []*x509.Certificate{good}},
		{"one that has not begun", []*x509.Certificate{good, later}, []*x509.Certificate{good}},
		{"the first moment", []*x509.Certificate{firstMoment}, []*x509.Certificate{firstMoment}},
		{"the last moment", []*x509.Certificate{lastMoment}, []*x509.Certificate{lastMoment}},
		{"the moment after it", []*x509.Certificate{endsNow}, nil},
		{"two good ones, in their order", []*x509.Certificate{lastMoment, good}, []*x509.Certificate{lastMoment, good}},
		{"no good one", []*x509.Certificate{ended, later}, nil},
		{"none", nil, nil},
	} {
		assert.Equal(t, tc.want, goodCertificates(tc.all, samlNow), tc.name)
	}
}

func TestCertificatesEnd(t *testing.T) {
	t.Parallel()
	old := &x509.Certificate{NotAfter: time.UnixMilli(samlNow + dayMs)}
	successor := &x509.Certificate{NotAfter: time.UnixMilli(samlNow + samlYearMs)}
	assert.Equal(t, samlNow+dayMs, certificatesEndAtMs([]*x509.Certificate{old}))
	assert.Equal(t, samlNow+samlYearMs, certificatesEndAtMs([]*x509.Certificate{old, successor}))
	assert.Equal(t, samlNow+samlYearMs, certificatesEndAtMs([]*x509.Certificate{successor, old}))
	assert.Zero(t, certificatesEndAtMs(nil))
}
