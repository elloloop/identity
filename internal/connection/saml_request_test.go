package connection

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"io"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSAMLPage(t *testing.T) {
	t.Parallel()
	theirs := samlTheirs(t)
	provider := &provingSAML{entityID: samlProviderID, pair: theirs.pair(t)}
	ask := samlAsk{
		RequestID: samlRequestID, EntityID: samlEntityID, ReturnTo: samlReturn,
		RelayState: "state+of/this=attempt", Hint: "alice+work@acme.example", NowMs: samlNow + 123,
	}

	t.Run("every field", func(t *testing.T) {
		t.Parallel()
		page, err := samlPage(samlProviderOf(theirs), ask)
		require.NoError(t, err)
		request := provider.asks(t, page)
		assert.Equal(t, ask.RequestID, request.ID)
		assert.Equal(t, ask.EntityID, request.Issuer)
		assert.Equal(t, ask.ReturnTo, request.ACSURL)
		assert.Equal(t, ask.RelayState, request.RelayState)

		at, err := url.Parse(page)
		require.NoError(t, err)
		assert.Equal(t, "https://signin.acme.example/saml/sso", at.Scheme+"://"+at.Host+at.Path)
		sent := at.Query()
		assert.Equal(t, ask.Hint, sent.Get("login_hint"))
		assert.Len(t, sent, 3, "a request, a relay state and a hint, and no signature")

		packed, err := base64.StdEncoding.DecodeString(sent.Get("SAMLRequest"))
		require.NoError(t, err)
		raw, err := io.ReadAll(flate.NewReader(bytes.NewReader(packed)))
		require.NoError(t, err)
		root := samlRead(t, string(raw))
		assert.True(t, isNamed(root, protocolSpace, "AuthnRequest"))
		assert.Equal(t, "2.0", attributeOf(root, "Version"))
		assert.Equal(t, "https://signin.acme.example/saml/sso", attributeOf(root, "Destination"))
		assert.Equal(t, saml.HTTPPostBinding, attributeOf(root, "ProtocolBinding"))
		assert.Empty(t, attributeOf(root, "ForceAuthn"), "nobody has to type a password once more")
		assert.True(t, holds(root, assertionSpace, "Issuer"), "it asks for no form of name, and is not signed")
		issued, err := time.Parse(time.RFC3339, attributeOf(root, "IssueInstant"))
		require.NoError(t, err)
		assert.Equal(t, ask.NowMs, issued.UnixMilli())
	})

	t.Run("a page that has a query", func(t *testing.T) {
		t.Parallel()
		p := samlProviderOf(theirs)
		p.PageURL += "?idpid=C01%2B&x=1"
		page, err := samlPage(p, ask)
		require.NoError(t, err)
		at, err := url.Parse(page)
		require.NoError(t, err)
		assert.Equal(t, "C01+", at.Query().Get("idpid"))
		assert.Equal(t, "1", at.Query().Get("x"))
		assert.Equal(t, ask.Hint, at.Query().Get("login_hint"))
		request := provider.asks(t, page)
		assert.Equal(t, ask.RequestID, request.ID)
		assert.Equal(t, ask.RelayState, request.RelayState)
	})

	t.Run("no hint", func(t *testing.T) {
		t.Parallel()
		without := ask
		without.Hint = ""
		page, err := samlPage(samlProviderOf(theirs), without)
		require.NoError(t, err)
		assert.NotContains(t, page, "login_hint")
		request := provider.asks(t, page)
		assert.Equal(t, ask.RequestID, request.ID)
	})

	t.Run("the relay state is at most 80 bytes", func(t *testing.T) {
		t.Parallel()
		long := ask
		long.RelayState = strings.Repeat("s", 80)
		page, err := samlPage(samlProviderOf(theirs), long)
		require.NoError(t, err)
		request := provider.asks(t, page)
		assert.Equal(t, long.RelayState, request.RelayState)

		long.RelayState += "s"
		page, err = samlPage(samlProviderOf(theirs), long)
		require.Error(t, err)
		assert.Empty(t, page)
		assert.NotContains(t, err.Error(), long.RelayState)
	})
}

func TestNewRequestID(t *testing.T) {
	t.Parallel()
	one, other := newRequestID(), newRequestID()
	assert.Regexp(t, regexp.MustCompile(`^_[0-9a-f]{32}$`), one)
	assert.NotEqual(t, one, other)
}
