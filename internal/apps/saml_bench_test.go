package apps

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5/pgxpool"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apps/samlapp"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/samlidp"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

const (
	samlUs      = ownersOrigin + SAMLMetaPath
	samlWiki    = "https://wiki.example.com/saml"
	samlACS     = "https://wiki.example.com/acs"
	samlACS2    = "https://wiki.example.com/acs2"
	samlNetwork = "203.0.113.7"
	samlBrowser = "the secret of a browser"
	samlPage    = "page-7"
	samlRSA     = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"

	// samlAsking is a request of the wiki to let somebody in, made at the moment the bench begins.
	samlAsking = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_one" Version="2.0" IssueInstant="2027-01-15T08:00:00Z" Destination="https://auth.example.com/saml/sso" AssertionConsumerServiceURL="https://wiki.example.com/acs"><saml:Issuer>https://wiki.example.com/saml</saml:Issuer></samlp:AuthnRequest>`
	// samlSaying is the wiki's word that somebody signs out in it, made at that moment as well.
	samlSaying = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_out" Version="2.0" IssueInstant="2027-01-15T08:00:00Z" Destination="https://auth.example.com/saml/slo"><saml:Issuer>https://wiki.example.com/saml</saml:Issuer><saml:NameID>who</saml:NameID><samlp:SessionIndex>which</samlp:SessionIndex></samlp:LogoutRequest>`
)

func samlMust[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// samlSigner is a key an app signs with, and its certificate.
type samlSigner struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate
}

func newSAMLSigner() samlSigner {
	key := samlMust(rsa.GenerateKey(rand.Reader, 2048))
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Wiki"},
		NotBefore: time.UnixMilli(ownersNow).AddDate(-1, 0, 0), NotAfter: time.UnixMilli(ownersNow).AddDate(1, 0, 0),
	}
	der := samlMust(x509.CreateCertificate(rand.Reader, template, template, key.Public(), key))
	return samlSigner{key: key, cert: samlMust(x509.ParseCertificate(der))}
}

func newSAMLPair() samlidp.KeyPair {
	return samlMust(samlidp.GenerateKeyPair("Example", time.UnixMilli(ownersNow).AddDate(-1, 0, 0), 3*365*24*time.Hour))
}

// A key takes long to make, so the tests share these.
var (
	samlWikis  = sync.OnceValue(newSAMLSigner)
	samlOthers = sync.OnceValue(newSAMLSigner)
	samlOurs   = sync.OnceValue(newSAMLPair)
	samlBefore = sync.OnceValue(newSAMLPair)
)

// samlKeys keeps the SAML keys of projects as a host does: sealed by a secret of its own, one change after the other. A
// host that lost its secret opens none of them.
type samlKeys struct {
	mu     sync.Mutex
	secret []byte
	sealed map[string]string
}

func newSAMLKeys() *samlKeys {
	return &samlKeys{secret: newSAMLSecret(), sealed: map[string]string{}}
}

func newSAMLSecret() []byte {
	secret := make([]byte, secretcrypto.KeySize)
	_, _ = rand.Read(secret) // never fails
	return secret
}

func (k *samlKeys) Open(ctx context.Context) (*SAMLKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.open(identity.ProjectOf(ctx).ID)
}

func (k *samlKeys) open(projectID string) (*SAMLKey, error) {
	sealed, kept := k.sealed[projectID]
	if !kept {
		return nil, nil
	}
	plain, err := secretcrypto.Decrypt(sealed, k.secret)
	if err != nil {
		return nil, err
	}
	key := new(SAMLKey)
	return key, json.Unmarshal([]byte(plain), key)
}

func (k *samlKeys) Replace(ctx context.Context, next func(current *SAMLKey) (SAMLKey, error)) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	current, err := k.open(identity.ProjectOf(ctx).ID)
	if err != nil {
		current = nil // A key that cannot be opened is replaced as if there were none.
	}
	key, err := next(current)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(key)
	if err != nil {
		return err
	}
	sealed, err := secretcrypto.Encrypt(string(plain), k.secret)
	if err != nil {
		return err
	}
	k.sealed[identity.ProjectOf(ctx).ID] = sealed
	return nil
}

// loses gives the host another secret than the one its keys were sealed by. With nil it has none at all.
func (k *samlKeys) loses(secret []byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.secret = secret
}

// samlBench is the bench of owners with a SAML key for the project.
type samlBench struct {
	*ownersBench
	keys *samlKeys
}

func newSAMLBench(t *testing.T, change ...func(*pgxpool.Config)) *samlBench {
	t.Helper()
	b := &samlBench{ownersBench: newOwnersBench(t, change...), keys: newSAMLKeys()}
	b.d.SAMLKeys = b.keys
	b.signsWith(t, SAMLKey{Pair: samlOurs()})
	return b
}

// signsWith gives the project this key.
func (b *samlBench) signsWith(t *testing.T, key SAMLKey) {
	t.Helper()
	require.NoError(t, b.keys.Replace(b.ctx, func(*SAMLKey) (SAMLKey, error) { return key, nil }))
}

// certOf returns the certificate that a company's apps are signed with now.
func (b *samlBench) certOf(t *testing.T, tenantID string) []byte {
	t.Helper()
	row, err := store.NewTenantSAMLKeys(b.db).Of(b.ctx, tenantID)
	require.NoError(t, err)
	require.NotNil(t, row, "the company has no key")
	return row.Certificate
}

// samlApp makes an app the wiki, which speaks SAML, has two addresses for answers and signs nothing, changed by change.
func samlApp(change ...func(*SAMLSettings)) func(*Registration) {
	return func(r *Registration) {
		ownersSAML(samlWiki)(r)
		r.SAML.ACSURLs = []string{samlACS, samlACS2}
		for _, c := range change {
			c(r.SAML)
		}
	}
}

// samlSigning gives an app the wiki's certificate, so it is held to sign.
func samlSigning(s *SAMLSettings) {
	s.CertificatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: samlWikis().cert.Raw}))
}

func samlByAddress(s *SAMLSettings) { s.NameID = NameIDAddress }

// enters puts somebody into a SAML app, which is to be told of the end by the name it has for them.
func (b *samlBench) enters(t *testing.T, app Registered, p ownersHuman, name string) identity.AppSession {
	t.Helper()
	return b.inside(t, app, p, func(row *store.AppSessionRow) {
		if row.Tell != nil {
			row.Tell.NameID = name
		}
	})
}

// decided has somebody say yes to a request of a SAML app that samlBrowser brought, and returns the code its answer is
// got by for a minute. The request is changed by change.
func (b *samlBench) decided(t *testing.T, session identity.AppSession, change ...func(*store.OIDCRequest)) string {
	t.Helper()
	repeats, err := json.Marshal(samlRequest{ID: "_one", RelayState: samlPage, Browser: digest(samlBrowser)})
	require.NoError(t, err)
	code, now := codePrefix+rand.Text(), b.now()
	row := store.OIDCRequest{
		ProjectID: b.project(), ID: identity.NewID(), ClientID: session.ClientID, ClientRevision: 1, RedirectURI: samlACS,
		MaxAgeSec: -1, CreatedAtMs: now, ExpiresAtMs: now + 10*ownersMinute, Status: store.RequestApproved,
		UserID: session.UserID, SessionID: session.SID, AMR: []string{"otp"}, AuthTimeSec: now/1000 - 60, DecidedAtMs: now,
		CodeHash: digest(code), CodeExpiresAtMs: now + ownersMinute, RetainUntilMs: now + ownersDay, Revision: 2,
		AppSessionID: session.ID, SAML: repeats,
	}
	for _, c := range change {
		c(&row)
	}
	kept, err := b.d.Requests.InsertWithin(b.ctx, row, b.d.Limits.Requests)
	require.NoError(t, err)
	require.True(t, kept)
	return code
}

// waiting returns the request that the page at an address asks somebody about.
func (b *samlBench) waiting(t *testing.T, address string) store.OIDCRequest {
	t.Helper()
	page, err := url.Parse(address)
	require.NoError(t, err)
	assert.Equal(t, ownersOrigin+SignInPath, page.Scheme+"://"+page.Host+page.Path)
	row, err := b.d.Requests.Get(b.ctx, page.Query().Get("request_id"))
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// requests is how many requests of apps the project keeps.
func (b *samlBench) requests(t *testing.T) int {
	t.Helper()
	var n int
	require.NoError(t, b.db.QueryRow(b.ctx, `SELECT count(*) FROM oidc_authorizations WHERE project_id = $1`, b.project()).Scan(&n))
	return n
}

// refusals returns what the messages of an app were refused as, in their order, as the log has it.
func (b *samlBench) refusals(app Registered) []string {
	var codes []string
	for _, line := range b.logs.FilterMessage(refusal.MsgRPC).All() {
		says := line.ContextMap()
		if says["reason"] != string(refusal.AppRequestInvalid) {
			continue
		}
		if code, isText := says["why"].(string); isText && says["client_id"] == app.Client.ID && says["project_id"] == b.project() {
			codes = append(codes, code)
		}
	}
	return codes
}

// samlWith changes parts of a document, each of which has to be in it: what was, what is, and so on.
func samlWith(t *testing.T, doc string, change ...string) string {
	t.Helper()
	for i := 0; i+1 < len(change); i += 2 {
		require.Contains(t, doc, change[i])
		doc = strings.ReplaceAll(doc, change[i], change[i+1])
	}
	return doc
}

// samlSaid is the wiki's word that somebody signs out in it, by the name it has for them.
func samlSaid(t *testing.T, session identity.AppSession, name string) string {
	t.Helper()
	return samlWith(t, samlSaying, ">who<", ">"+name+"<", ">which<", ">"+session.ID+"<")
}

// samlSigned signs a document as an app does that sends it in a form.
func samlSigned(t *testing.T, by samlSigner, doc string) string {
	t.Helper()
	tree := etree.NewDocument()
	require.NoError(t, tree.ReadFromString(doc))
	signing, err := dsig.NewSigningContext(by.key, [][]byte{by.cert.Raw})
	require.NoError(t, err)
	signing.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signature, err := signing.ConstructSignature(tree.Root(), true)
	require.NoError(t, err)
	tree.Root().InsertChildAt(1, signature) // Right after the Issuer.
	text, err := tree.WriteToString()
	require.NoError(t, err)
	return text
}

// samlUsFor is the issuer this service goes by for a company's app.
func samlUsFor(app Registered) string { return samlUs + "/" + app.Client.ID }

// samlTo makes a document of an app one that is for the addresses a company's app has.
func samlTo(app Registered, doc string) string {
	return strings.NewReplacer(
		SAMLSSOPath+`"`, SAMLSSOPath+"/"+app.Client.ID+`"`, SAMLSLOPath+`"`, SAMLSLOPath+"/"+app.Client.ID+`"`,
	).Replace(doc)
}

// samlAt is a message as it reaches the address of an app.
func samlAt(app Registered, sent samlapp.Sent) samlapp.Sent {
	sent.App = app.Client.ID
	return sent
}

// samlInForm is a document as a browser brings it in a form.
func samlInForm(doc string) samlapp.Sent {
	return samlapp.Sent{Message: base64.StdEncoding.EncodeToString([]byte(doc)), RelayState: samlPage}
}

// samlInAddress is a document as a browser brings it in an address. With a signer the query is signed as it stands.
func samlInAddress(t *testing.T, by *samlSigner, doc string) samlapp.Sent {
	t.Helper()
	var small bytes.Buffer
	w, err := flate.NewWriter(&small, flate.DefaultCompression)
	require.NoError(t, err)
	_, err = w.Write([]byte(doc))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	query := "SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString(small.Bytes())) + "&RelayState=" + samlPage
	if by != nil {
		query += "&SigAlg=" + url.QueryEscape(samlRSA)
		sum := sha256.Sum256([]byte(query))
		signature, err := by.key.Sign(rand.Reader, sum[:], crypto.SHA256)
		require.NoError(t, err)
		query += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(signature))
	}
	return samlFrom(t, query)
}

// samlFrom reads a message out of a query, as the page at that address does.
func samlFrom(t *testing.T, query string) samlapp.Sent {
	t.Helper()
	fields, err := url.ParseQuery(query)
	require.NoError(t, err)
	return samlapp.Sent{
		Message: fields.Get("SAMLRequest"), RelayState: fields.Get("RelayState"), Query: query,
		SigAlg: fields.Get("SigAlg"), Signature: fields.Get("Signature"),
	}
}

// samlLibrary is the wiki built on an independent library, which knows this service by the document it publishes.
func samlLibrary(t *testing.T, document []byte) *saml.ServiceProvider {
	t.Helper()
	us := new(saml.EntityDescriptor)
	require.NoError(t, xml.Unmarshal(document, us))
	at := func(address string) url.URL {
		parsed, err := url.Parse(address)
		require.NoError(t, err)
		return *parsed
	}
	return &saml.ServiceProvider{
		Clock:    dsig.NewFakeClockAt(time.UnixMilli(ownersNow).UTC()), // The moment that a bench begins at.
		EntityID: samlWiki, Key: samlWikis().key, Certificate: samlWikis().cert,
		AcsURL: at(samlACS), SloURL: at(ownersEnds), IDPMetadata: us,
	}
}

// library is samlLibrary with the document as it is published now for the project's own apps.
func (b *samlBench) library(t *testing.T) *saml.ServiceProvider {
	t.Helper()
	document, err := b.SAMLMetadata(b.ctx, "")
	require.NoError(t, err)
	return samlLibrary(t, document)
}

// libraryOf is samlLibrary with the document as it is published now for a company's app.
func (b *samlBench) libraryOf(t *testing.T, app Registered) *saml.ServiceProvider {
	t.Helper()
	document, err := b.SAMLMetadata(b.ctx, app.Client.ID)
	require.NoError(t, err)
	return samlLibrary(t, document)
}

// samlTakes has a browser bring the form of an answer to an app, and returns whom the app lets in.
func samlTakes(t *testing.T, app *saml.ServiceProvider, post Post, requestID string) (*saml.Assertion, error) {
	t.Helper()
	form := url.Values{post.Field: {post.Value}, "RelayState": {post.RelayState}}
	r := httptest.NewRequest(http.MethodPost, post.Action, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	require.NoError(t, r.ParseForm())
	return app.ParseResponse(r, []string{requestID})
}

// samlOut has a browser bring an app the answer to its word that somebody signed out in it.
func samlOut(app *saml.ServiceProvider, post Post) error {
	r := httptest.NewRequest(http.MethodPost, post.Action, strings.NewReader(url.Values{post.Field: {post.Value}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, err := app.ParseLogoutResponse(r, []string{"_out"})
	return err
}

// samlTold returns what an app is told of somebody, by the names of it.
func samlTold(a *saml.Assertion) map[string][]string {
	told := map[string][]string{}
	for _, statement := range a.AttributeStatements {
		for _, attribute := range statement.Attributes {
			for _, value := range attribute.Values {
				told[attribute.Name] = append(told[attribute.Name], value.Value)
			}
		}
	}
	return told
}

// samlReads reads a message of ours into the library's own type for it, once its signature was checked with a
// certificate. What the signature does not cover is not read.
func samlReads[T any](t *testing.T, value string, certDER []byte) T {
	t.Helper()
	doc, err := base64.StdEncoding.DecodeString(value)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)
	covered, err := samlapp.Verify(samlapp.Sent{}, doc, cert)
	require.NoError(t, err)
	var message T
	require.NoError(t, xml.Unmarshal(covered, &message))
	return message
}
