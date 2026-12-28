package grant

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// clientKey is what a program signs its word with.
type clientKey struct {
	id      string
	private ed25519.PrivateKey
}

func newClientKey(t *testing.T, id string) clientKey {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return clientKey{id: id, private: private}
}

// set is the public half as a document has it, once it was read.
func (k clientKey) set(t *testing.T) json.RawMessage {
	t.Helper()
	public, ok := k.private.Public().(ed25519.PublicKey)
	require.True(t, ok)
	raw, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "OKP", "crv": "Ed25519", "kid": k.id, "use": "sig", "alg": "EdDSA", "x": base64.RawURLEncoding.EncodeToString(public),
	}}})
	require.NoError(t, err)
	keys, err := document.ReadKeys(raw)
	require.NoError(t, err)
	return keys
}

// signs is the word of a program that proves who it is, for a minute from now. change may make it a wrong one.
func (k clientKey) signs(t *testing.T, clientID string, nowMs int64, change ...func(claims jwt.MapClaims)) string {
	t.Helper()
	claims := jwt.MapClaims{
		"iss": clientID, "sub": clientID, "aud": benchOrigin + TokenPath, "jti": identity.NewID(),
		"iat": nowMs / 1000, "exp": nowMs/1000 + 60,
	}
	for _, apply := range change {
		apply(claims)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = k.id
	word, err := token.SignedString(k.private)
	require.NoError(t, err)
	return word
}

// clientWithKeys adds a program that signs, and returns its client id and its key. keysURL is where the keys are, and
// empty has them in the document.
func clientWithKeys(ctx context.Context, t *testing.T, b *bench, name, keysURL string) (string, clientKey) {
	t.Helper()
	clientID, key := b.known(ctx, t, name, identity.ProgramByAddress), newClientKey(t, "key-1")
	says := b.hosts.documents[clientID]
	says.AuthMethod, says.Keys, says.KeysURL = AuthKeys, key.set(t), keysURL
	b.hosts.documents[clientID] = says
	var kept any = []byte(says.Keys)
	if keysURL != "" {
		kept = nil
	}
	b.exec(ctx, t, `UPDATE programs SET auth_method = $3, keys = $4, keys_url = $5 WHERE project_id = $1 AND client_id = $2`,
		identity.ProjectOf(ctx).ID, clientID, AuthKeys, kept, keysURL)
	return clientID, key
}

// clientDigest is a secret as an app's row has it.
func clientDigest(secret string) string { return hex.EncodeToString(benchDigest(secret)) }

// clientWithSecret adds an app that keeps a secret, and returns its client id.
func clientWithSecret(ctx context.Context, t *testing.T, b *bench, name, secret string, change ...func(client *store.OIDCClient, app *identity.App)) string {
	t.Helper()
	return knownApp(ctx, t, b, name, func(client *store.OIDCClient, app *identity.App) {
		client.Type, client.SecretHash = store.ClientConfidential, clientDigest(secret)
		for _, apply := range change {
			apply(client, app)
		}
	})
}

func TestCalling(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	b.serves(ctx, t, "tasks", "tasks:read")
	const secret, wrong = "the secret of the app", "another secret"
	app := clientWithSecret(ctx, t, b, "reports", secret)
	public := b.known(ctx, t, "code", identity.ProgramByAddress)
	signer, key := clientWithKeys(ctx, t, b, "robot", "")
	_, other := clientWithKeys(ctx, t, b, "other", "")

	t.Run("the right thing", func(t *testing.T) {
		for clientID, c := range map[string]Credentials{
			public: {ClientID: public},
			app:    {ClientID: app, Secret: secret},
			signer: {ClientID: signer, Assertion: key.signs(t, signer, b.now())},
		} {
			c.Network = benchNetwork
			p, err := b.calling(ctx, c)
			require.NoError(t, err)
			require.NotNil(t, p)
			assert.Equal(t, clientID, p.ClientID)
		}
	})
	t.Run("one that signs may leave its id out", func(t *testing.T) {
		p, err := b.calling(ctx, Credentials{Assertion: key.signs(t, signer, b.now()), Network: benchNetwork})
		require.NoError(t, err)
		assert.Equal(t, signer, p.ClientID)
	})

	var first *identity.Refusal
	for name, c := range map[string]struct {
		sent Credentials
		why  string
	}{
		"an app with nothing":               {Credentials{ClientID: app}, whyNoProof},
		"an app with a wrong secret":        {Credentials{ClientID: app, Secret: wrong}, whySecretWrong},
		"an app with a signed word":         {Credentials{ClientID: app, Assertion: key.signs(t, app, b.now())}, whyOtherProof},
		"a public one with a secret":        {Credentials{ClientID: public, Secret: secret}, whyNothingAsked},
		"a public one with a signed word":   {Credentials{ClientID: public, Assertion: key.signs(t, public, b.now())}, whyNothingAsked},
		"one that signs with nothing":       {Credentials{ClientID: signer}, whyNoProof},
		"one that signs with a secret":      {Credentials{ClientID: signer, Secret: secret}, whyOtherProof},
		"one that signs with another's key": {Credentials{ClientID: signer, Assertion: other.signs(t, signer, b.now())}, whyWordWrong},
		"one that signs with no word":       {Credentials{ClientID: signer, Assertion: "a.b.c"}, whyWordWrong},
		"a word of another program":         {Credentials{ClientID: app, Assertion: key.signs(t, signer, b.now())}, whyTwoIDs},
		"no such program":                   {Credentials{ClientID: identity.NewID(), Secret: secret}, whyNoProgram},
		"no program is named":               {Credentials{Secret: secret}, whyNoProgram},
		"nothing at all":                    {Credentials{}, whyNoProgram},
		"an id that is no text":             {Credentials{ClientID: "app\xff"}, whyNoProgram},
		"an app that is turned off": {Credentials{ClientID: clientWithSecret(ctx, t, b, "off", secret,
			func(client *store.OIDCClient, _ *identity.App) { client.Disabled = true }), Secret: secret}, whyAppOff},
		"an app that acts nowhere": {Credentials{ClientID: clientWithSecret(ctx, t, b, "nowhere", secret,
			func(_ *store.OIDCClient, app *identity.App) { app.ActsAt = json.RawMessage(`[]`) }), Secret: secret}, whyActsNowhere},
	} {
		t.Run(name, func(t *testing.T) {
			b.logs.TakeAll()
			c.sent.Network = benchNetwork
			p, err := b.calling(ctx, c.sent)
			assert.Nil(t, p)
			refused := benchRefused(t, err, connect.CodeUnauthenticated, refusal.ProgramProofWrong)
			if first == nil {
				first = &refused
			}
			assert.Equal(t, first.Say, refused.Say, "the answer is one for all")
			assert.Nil(t, refused.Detail)

			lines := b.logs.TakeAll()
			require.Len(t, lines, 1)
			assert.Equal(t, c.why, lines[0].ContextMap()["why"])
			for _, value := range lines[0].ContextMap() {
				for _, sent := range []string{c.sent.Secret, c.sent.Assertion} {
					if text, ok := value.(string); ok && sent != "" {
						assert.NotContains(t, text, sent)
					}
				}
			}
		})
	}

	t.Run("many wrong ones shut nobody out", func(t *testing.T) {
		b.d.Asked = newKnownLimit(3)
		for range 3 {
			_, err := b.calling(ctx, Credentials{ClientID: app, Secret: wrong, Network: benchNetwork})
			benchRefused(t, err, connect.CodeUnauthenticated, refusal.ProgramProofWrong)
		}
		_, err := b.calling(ctx, Credentials{ClientID: app, Secret: wrong, Network: benchNetwork})
		benchRefused(t, err, connect.CodeResourceExhausted, refusal.ProgramsAskTooOften)
		_, err = b.calling(ctx, Credentials{ClientID: app, Secret: secret, Network: benchNetwork})
		require.NoError(t, err)
		_, err = b.calling(ctx, Credentials{ClientID: signer, Network: benchNetwork})
		benchRefused(t, err, connect.CodeUnauthenticated, refusal.ProgramProofWrong)
	})
}

func TestIssuerOf(t *testing.T) {
	t.Parallel()
	word := func(claims string) string {
		return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".c2lnbmF0dXJl"
	}
	for name, c := range map[string]struct{ word, want string }{
		"both are the program": {word(`{"iss": "app", "sub": "app"}`), "app"},
		"they differ":          {word(`{"iss": "app", "sub": "other"}`), ""},
		"one alone":            {word(`{"iss": "app"}`), ""},
		"neither":              {word(`{}`), ""},
		"a number":             {word(`{"iss": 1, "sub": 1}`), ""},
		"no object":            {word(`[]`), ""},
		"two parts":            {"e30.e30", ""},
		"five parts":           {"e30.e30.e30.e30.e30", ""},
		"not in base64":        {"e30.{}.e30", ""},
		"nothing":              {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, issuerOf(c.word))
		})
	}
	t.Run("the id that is sent comes first", func(t *testing.T) {
		t.Parallel()
		signed := word(`{"iss": "app", "sub": "app"}`)
		assert.Equal(t, "other", claimed(Credentials{ClientID: "other", Assertion: signed}))
		assert.Equal(t, "app", claimed(Credentials{Assertion: signed}))
		assert.Empty(t, claimed(Credentials{Secret: "a secret"}))
	})
}

func TestProved(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	const keysURL = "https://remote.example.com/keys.json"
	signer, key := clientWithKeys(ctx, t, b, "robot", "")
	remote, remoteKey := clientWithKeys(ctx, t, b, "remote", keysURL)
	of := func(t *testing.T, clientID string) known {
		t.Helper()
		p, err := b.program(ctx, clientID)
		require.NoError(t, err)
		require.NotNil(t, p)
		return *p
	}
	kept := func(t *testing.T) string {
		t.Helper()
		return b.text(ctx, t, `SELECT count(*)::text FROM program_assertions WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
	}
	isWrong := func(t *testing.T, err error, why string) {
		t.Helper()
		assert.Equal(t, why, benchRefused(t, err, connect.CodeUnauthenticated, refusal.ProgramProofWrong).Whom.Why)
	}

	t.Run("a word that is wrong keeps nothing", func(t *testing.T) {
		for name, change := range map[string]func(claims jwt.MapClaims){
			"for another server": func(claims jwt.MapClaims) { claims["aud"] = "https://login.example.org" },
			"of yesterday":       func(claims jwt.MapClaims) { claims["exp"] = b.now()/1000 - 24*3600 },
			"of another program": func(claims jwt.MapClaims) { claims["iss"], claims["sub"] = remote, remote },
			"with no id":         func(claims jwt.MapClaims) { delete(claims, "jti") },
		} {
			err := b.proved(ctx, of(t, signer), key.signs(t, signer, b.now(), change))
			require.Error(t, err, name)
			isWrong(t, err, whyWordWrong)
		}
		assert.Equal(t, "0", kept(t))
	})
	t.Run("good once and not twice", func(t *testing.T) {
		word := key.signs(t, signer, b.now())
		require.NoError(t, b.proved(ctx, of(t, signer), word))
		isWrong(t, b.proved(ctx, of(t, signer), word), whyWordUsed)
		isWrong(t, b.second().proved(ctx, of(t, signer), word), whyWordUsed)
		require.NoError(t, b.proved(ctx, of(t, signer),
			key.signs(t, signer, b.now(), func(claims jwt.MapClaims) { claims["aud"] = benchOrigin })), "it may be made for the issuer")
	})
	t.Run("the same at the same moment", func(t *testing.T) {
		word, p, second := key.signs(t, signer, b.now()), of(t, signer), b.second()
		good := 0
		for _, err := range together(t, 2, func(i int) error {
			if i == 0 {
				return b.proved(ctx, p, word)
			}
			return second.proved(ctx, p, word)
		}) {
			if err == nil {
				good++
				continue
			}
			isWrong(t, err, whyWordUsed)
		}
		assert.Equal(t, 1, good)
	})
	t.Run("keys at an address", func(t *testing.T) {
		require.NoError(t, b.proved(ctx, of(t, remote), remoteKey.signs(t, remote, b.now())))
		isWrong(t, b.proved(ctx, of(t, remote), key.signs(t, remote, b.now())), whyWordWrong)
	})
	t.Run("a key the host took back is gone at once", func(t *testing.T) {
		next := newClientKey(t, "key-2")
		says := b.hosts.documents[remote]
		says.Keys = next.set(t)
		b.hosts.documents[remote] = says
		isWrong(t, b.proved(ctx, of(t, remote), remoteKey.signs(t, remote, b.now())), whyWordWrong)
		require.NoError(t, b.proved(ctx, of(t, remote), next.signs(t, remote, b.now())))
	})
	t.Run("the host is silent", func(t *testing.T) {
		b.hosts.silent.Store(true)
		defer b.hosts.silent.Store(false)
		err := b.proved(ctx, of(t, remote), remoteKey.signs(t, remote, b.now()))
		benchRefused(t, err, connect.CodeUnavailable, refusal.ProgramSilent)
		require.NoError(t, b.proved(ctx, of(t, signer), key.signs(t, signer, b.now())), "one whose keys are in its document needs no host")
	})
	t.Run("the host has no keys any more", func(t *testing.T) {
		b.d.Documents = clientNoKeys{b.d.Documents}
		isWrong(t, b.proved(ctx, of(t, remote), remoteKey.signs(t, remote, b.now())), whyNoKeys)
	})
	t.Run("a caller who goes away proved nothing wrong", func(t *testing.T) {
		gone, leave := context.WithCancel(ctx)
		p := of(t, remote)
		leave()
		b.d.Documents = clientNoKeys{b.d.Documents}
		err := b.proved(gone, p, remoteKey.signs(t, remote, b.now()))
		require.Error(t, err)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused)
	})
}

// clientNoKeys are hosts that answer with something that is no keys.
type clientNoKeys struct{ Documents }

func (clientNoKeys) Keys(context.Context, document.Address, string) (json.RawMessage, error) {
	return nil, document.ErrDocument
}

func TestRightSecret(t *testing.T) {
	t.Parallel()
	app := known{SecretHash: clientDigest("the secret")}
	for name, c := range map[string]struct {
		p      known
		secret string
		right  bool
	}{
		"right":                             {app, "the secret", true},
		"wrong":                             {app, "the secret ", false},
		"empty":                             {app, "", false},
		"the digest itself":                 {app, app.SecretHash, false},
		"an app with no digest":             {known{}, "the secret", false},
		"an app with no digest, and none":   {known{}, "", false},
		"an app with the digest of nothing": {known{SecretHash: clientDigest("")}, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.right, rightSecret(c.p, c.secret))
		})
	}
}
