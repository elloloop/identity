package apps

import (
	"io"
	"net/http"
	"net/url"
	"testing"

	"connectrpc.com/connect"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apps/samlapp"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// samlHeard is what one address of an app was sent.
type samlHeard struct {
	address string
	form    url.Values
}

// samlEar is an app that takes each word as many do: it keeps the form and sends whoever brought it elsewhere.
type samlEar chan samlHeard

func (e samlEar) RoundTrip(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, err
	}
	e <- samlHeard{address: r.URL.String(), form: form}
	return &http.Response{
		StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://wiki.example.com/out"}},
		Body: http.NoBody, Request: r,
	}, nil
}

func TestAnAppThatKnowsOnlySAML(t *testing.T) {
	t.Parallel()
	b := newSAMLBench(t)
	ear := make(samlEar, 1)
	b.d.HTTP = &http.Client{Transport: ear}
	acme, alice := b.company(t, "Acme"), b.person(t, "alice@example.com")
	place := b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
	makers := b.group(t, acme, "Makers", alice)
	app, _ := b.ofCompany(t, acme, samlApp(samlSigning, samlByAddress), ownersForGroup(makers))

	// The app knows this service by the document alone, and signs what it asks with a key of its own.
	wiki := b.libraryOf(t, app)
	wiki.SignatureMethod = dsig.RSASHA256SignatureMethod

	// comes has Alice go from the app to this service and back, and returns the code that brought the app its answer
	// and whom the app let in.
	comes := func() (string, *saml.Assertion) {
		t.Helper()
		asking, err := wiki.MakeRedirectAuthenticationRequest(samlPage)
		require.NoError(t, err)
		assert.Equal(t, ownersOrigin+SAMLSSOPath+"/"+app.Client.ID, asking.Scheme+"://"+asking.Host+asking.Path)
		sent := samlAt(app, samlFrom(t, asking.RawQuery))
		doc, err := samlapp.Unpack(sent)
		require.NoError(t, err)
		asked, err := samlapp.ReadRequest(doc)
		require.NoError(t, err)

		redirect, refused, browser, err := b.SAMLStart(b.ctx, sent, samlNetwork)
		require.NoError(t, err)
		require.Nil(t, refused)
		row := b.waiting(t, redirect)
		shown, err := b.Authorization(b.as(alice, "GetOIDCAuthorization"), row.ID)
		require.NoError(t, err)
		require.True(t, shown.Opening.MayOpen)
		next, err := b.Decide(b.as(alice, "DecideOIDCAuthorization"), row.ID, shown.Revision, true)
		require.NoError(t, err)
		answers, err := url.Parse(next)
		require.NoError(t, err)
		assert.Equal(t, ownersOrigin+SAMLAnswerPath, answers.Scheme+"://"+answers.Host+answers.Path)
		code := answers.Query().Get("code")

		post, err := b.SAMLAnswer(b.ctx, code, "another browser")
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
		assert.Empty(t, post)
		post, err = b.SAMLAnswer(b.ctx, code, browser)
		require.NoError(t, err)
		assert.Equal(t, samlPage, post.RelayState)
		in, err := samlTakes(t, wiki, post, asked.ID)
		require.NoError(t, err)

		post, err = b.SAMLAnswer(b.ctx, code, browser)
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
		assert.Empty(t, post, "the page read again")
		return code, in
	}
	// session returns the app session that a code led to.
	session := func(code string) identity.AppSession {
		t.Helper()
		row, err := b.d.Requests.ByCode(b.ctx, digest(code))
		require.NoError(t, err)
		require.NotNil(t, row)
		return b.opening(t, identity.AppSession{ID: row.AppSessionID, ClientID: app.Client.ID}).AppSession
	}
	// hears has the app be told of the ends that are due, and wants one word about a session.
	hears := func(of identity.AppSession) {
		t.Helper()
		told, err := b.Tell(b.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, told, "a redirect counts as taken")
		heard := <-ear
		assert.Equal(t, ownersEnds, heard.address)
		word := samlReads[saml.LogoutRequest](t, heard.form.Get("SAMLRequest"), b.certOf(t, acme))
		require.NotNil(t, word.SessionIndex)
		assert.Equal(t, of.ID, word.SessionIndex.Value)
		require.NotNil(t, word.NameID)
		assert.Equal(t, "alice@acme.example", word.NameID.Value)
		again, err := b.Tell(b.ctx)
		require.NoError(t, err)
		assert.Zero(t, again)
	}

	code, in := comes()
	first := session(code)
	assert.Equal(t, "alice@acme.example", in.Subject.NameID.Value)
	assert.Equal(t, map[string][]string{
		"name": {"alice"}, "email": {"alice@acme.example"}, "app_role": {"Editor"}, "groups": {"Makers"},
	}, samlTold(in))
	require.Len(t, in.AuthnStatements, 1)
	assert.Equal(t, first.ID, in.AuthnStatements[0].SessionIndex)
	lasts := in.Conditions.NotOnOrAfter.UnixMilli() - ownersNow
	assert.Positive(t, lasts)
	assert.LessOrEqual(t, lasts, 5*ownersMinute)

	// She signs out in the app: she is out of it, and nowhere else.
	said := samlTo(app, samlSaid(t, first, "alice@acme.example"))
	out, err := b.SAMLSignOut(b.ctx, samlAt(app, samlInForm(samlSigned(t, samlWikis(), said))))
	require.NoError(t, err)
	require.NotNil(t, out)
	require.NoError(t, samlOut(wiki, *out))
	b.putOut(t, EndedSignedOut, ownersEnds, first)
	login, err := store.NewSessions(b.db).Get(b.ctx, alice.sid)
	require.NoError(t, err)
	require.NotNil(t, login)
	assert.Zero(t, login.RevokedAtMs)
	hears(first)

	// She comes again without a new sign-in, and leaves the company.
	code, in = comes()
	second := session(code)
	assert.Equal(t, second.ID, in.AuthnStatements[0].SessionIndex)
	assert.NotEqual(t, first.ID, second.ID)
	b.loses(t, place)
	_, err = b.End(b.ctx, identity.Which{ProjectID: b.project(), TenantID: acme, UserID: alice.id}, EndedLeft)
	require.NoError(t, err)
	b.putOut(t, EndedLeft, ownersEnds, second)
	hears(second)
}
