package document

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// documentAt is the address of the program that most of these tests are about.
var documentAt = Address{URL: "https://notes.example.com/client.json", Host: "notes.example.com"}

// documentSaying is the small good document of that program with some fields changed. A field that is nil is left out.
func documentSaying(t *testing.T, changes map[string]any) []byte {
	t.Helper()
	fields := map[string]any{
		"client_id":     documentAt.URL,
		"client_name":   "Notes Helper",
		"redirect_uris": []string{"https://notes.example.com/callback"},
	}
	for name, value := range changes {
		if value == nil {
			delete(fields, name)
			continue
		}
		fields[name] = value
	}
	body, err := json.Marshal(fields)
	require.NoError(t, err)
	return body
}

func TestRead(t *testing.T) {
	t.Parallel()

	keys := json.RawMessage(documentSet(t, documentPublic(t, "p256", "a")))
	small := Document{
		Name: "Notes Helper", Host: "notes.example.com", RedirectURIs: []string{"https://notes.example.com/callback"},
		AuthMethod: "none",
	}
	for says, tc := range map[string]struct {
		changes map[string]any
		but     func(d *Document)
	}{
		"a small one": {},
		"a whole one": {
			changes: map[string]any{
				"redirect_uris": []string{
					"https://app.notes.example.com/callback", "http://127.0.0.1/callback", "com.example.notes:/callback",
				},
				"grant_types":    []string{"authorization_code", "refresh_token", deviceGrant},
				"response_types": []string{"code"}, "token_endpoint_auth_method": "private_key_jwt",
				"jwks_uri": "https://notes.example.com/keys.json", "client_uri": "https://notes.example.com",
				"logo_uri": "https://notes.example.com/mark.png", "scope": "notes:read", "contacts": []string{"alice@acme.example"},
				"software_id": "notes",
			},
			but: func(d *Document) {
				d.RedirectURIs = []string{
					"https://app.notes.example.com/callback", "http://127.0.0.1/callback", "com.example.notes:/callback",
				}
				d.AuthMethod, d.KeysURL, d.ShowsCodes = "private_key_jwt", "https://notes.example.com/keys.json", true
			},
		},
		"no name":            {map[string]any{"client_name": nil}, func(d *Document) { d.Name = "notes.example.com" }},
		"an empty name":      {map[string]any{"client_name": ""}, func(d *Document) { d.Name = "notes.example.com" }},
		"none for a method":  {map[string]any{"token_endpoint_auth_method": "none"}, nil},
		"a method of null":   {map[string]any{"token_endpoint_auth_method": json.RawMessage("null")}, nil},
		"no grants":          {map[string]any{"grant_types": []string{}, "response_types": []string{}}, nil},
		"the code alone":     {map[string]any{"grant_types": []string{"authorization_code"}}, nil},
		"a secret of null":   {map[string]any{"client_secret": json.RawMessage("null")}, nil},
		"keys not asked for": {map[string]any{"jwks_uri": "https://beta.example/keys.json"}, nil},
		"fields nobody asked for": {
			map[string]any{"Client_ID": "https://beta.example/a", "x": map[string]any{"client_id": 5}, "y": nil}, nil,
		},
		"keys inside": {
			map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks": keys},
			func(d *Document) { d.AuthMethod = "private_key_jwt" },
		},
		"no redirect and the device grant": {
			map[string]any{"redirect_uris": nil, "grant_types": []string{deviceGrant}},
			func(d *Document) { d.RedirectURIs, d.ShowsCodes = nil, true },
		},
		"a redirect and the device grant": {
			map[string]any{"grant_types": []string{deviceGrant}}, func(d *Document) { d.ShowsCodes = true },
		},
	} {
		t.Run("good: "+says, func(t *testing.T) {
			t.Parallel()
			want := small
			if tc.but != nil {
				tc.but(&want)
			}
			d, err := Read(documentSaying(t, tc.changes), documentAt)
			require.NoError(t, err)
			if says == "keys inside" {
				assert.JSONEq(t, string(keys), string(d.Keys))
				d.Keys = nil
			}
			assert.Equal(t, want, d)
		})
	}

	const asked = "private_key_jwt"
	for says, tc := range map[string]struct {
		changes map[string]any
		wrong   string
	}{
		"no client id":                 {map[string]any{"client_id": nil}, "its client_id is not"},
		"another client id":            {map[string]any{"client_id": "https://beta.example/client.json"}, "its client_id is not"},
		"one with a slash more":        {map[string]any{"client_id": documentAt.URL + "/"}, "its client_id is not"},
		"one in capitals":              {map[string]any{"client_id": "https://Notes.example.com/client.json"}, "its client_id is not"},
		"one with the port":            {map[string]any{"client_id": "https://notes.example.com:443/client.json"}, "its client_id is not"},
		"a client id that is a number": {map[string]any{"client_id": 5}, "another type"},
		"redirects that are one text":  {map[string]any{"redirect_uris": "https://notes.example.com/callback"}, "another type"},
		"a name that hides something":  {map[string]any{"client_name": "Notes\u202eHelper"}, "its client_name has"},
		"no redirect":                  {map[string]any{"redirect_uris": nil}, "there is none"},
		"no redirect, and the code": {
			map[string]any{"redirect_uris": []string{}, "grant_types": []string{"authorization_code"}}, "there is none",
		},
		"a redirect elsewhere": {
			map[string]any{"redirect_uris": []string{"https://beta.example/callback"}}, "number 1 is on another host",
		},
		"a redirect above the host": {
			map[string]any{"redirect_uris": []string{"https://example.com/callback"}}, "number 1 is on another host",
		},
		"a redirect a browser runs": {
			map[string]any{"redirect_uris": []string{"javascript:alert(1)"}, "grant_types": []string{deviceGrant}}, "number 1 is no address",
		},
		"grants there are not":      {map[string]any{"grant_types": []string{"client_credentials"}}, "its grant_types have neither"},
		"answers there are not":     {map[string]any{"response_types": []string{"token"}}, "its response_types do not"},
		"a secret in the head":      {map[string]any{"token_endpoint_auth_method": "client_secret_basic"}, "its token_endpoint_auth_method is neither"},
		"a secret in the body":      {map[string]any{"token_endpoint_auth_method": "client_secret_post"}, "its token_endpoint_auth_method is neither"},
		"a word made with a secret": {map[string]any{"token_endpoint_auth_method": "client_secret_jwt"}, "its token_endpoint_auth_method is neither"},
		"a method in capitals":      {map[string]any{"token_endpoint_auth_method": "None"}, "its token_endpoint_auth_method is neither"},
		"a secret":                  {map[string]any{"client_secret": "a-word"}, "it has a client_secret"},
		"an empty secret":           {map[string]any{"client_secret": ""}, "it has a client_secret"},
		"a secret beside keys": {
			map[string]any{"token_endpoint_auth_method": asked, "jwks": keys, "client_secret": "a-word"}, "it has a client_secret",
		},
		"keys in no place": {map[string]any{"token_endpoint_auth_method": asked}, "one of jwks and jwks_uri"},
		"keys in both places": {
			map[string]any{"token_endpoint_auth_method": asked, "jwks": keys, "jwks_uri": "https://notes.example.com/keys.json"},
			"one of jwks and jwks_uri",
		},
		"keys that are none": {
			map[string]any{"token_endpoint_auth_method": asked, "jwks": map[string]any{"keys": []any{}}}, "its keys are not a list",
		},
		"keys below the host": {
			map[string]any{"token_endpoint_auth_method": asked, "jwks_uri": "https://app.notes.example.com/keys.json"}, "its jwks_uri is no good",
		},
		"keys above the host": {
			map[string]any{"token_endpoint_auth_method": asked, "jwks_uri": "https://example.com/keys.json"}, "its jwks_uri is no good",
		},
		"keys over http": {
			map[string]any{"token_endpoint_auth_method": asked, "jwks_uri": "http://notes.example.com/keys.json"}, "its jwks_uri is no good",
		},
	} {
		t.Run("wrong: "+says, func(t *testing.T) {
			t.Parallel()
			d, err := Read(documentSaying(t, tc.changes), documentAt)
			documentRefuses(t, d, err, tc.wrong)
		})
	}

	good := string(documentSaying(t, nil))
	inside := strings.TrimSuffix(strings.TrimPrefix(good, "{"), "}")
	for says, tc := range map[string]struct{ body, wrong string }{
		"nothing":                      {"", "not one JSON object"},
		"two objects":                  {good + good, "not one JSON object"},
		"an object and a word":         {good + " beta", "not one JSON object"},
		"an object and a bracket":      {good + "}", "not one JSON object"},
		"a list":                       {"[" + good + "]", "not one JSON object"},
		"a text":                       {`"beta"`, "not one JSON object"},
		"null":                         {"null", "not one JSON object"},
		"half an object":               {good[:len(good)/2], "not one JSON object"},
		"no end":                       {"{" + inside, "not one JSON object"},
		"a comma too many":             {"{" + inside + ",}", "not one JSON object"},
		"no comma":                     {"{" + inside + ` "x":1}`, "not one JSON object"},
		"a comment":                    {"{/* beta */" + inside + "}", "not one JSON object"},
		"letters that are no UTF-8":    {"{" + inside + ",\"x\":\"\xff\"}", "not one JSON object"},
		"the client id twice":          {"{" + inside + `,"client_id":"https://beta.example/a"}`, "the same name twice"},
		"the client id twice the same": {"{" + inside + `,"client_id":"` + documentAt.URL + `"}`, "the same name twice"},
		"the client id twice, escaped": {`{"client\u005fid":"https://beta.example/a",` + inside + "}", "the same name twice"},
		"a field nobody reads twice":   {"{" + inside + `,"x":1,"x":2}`, "the same name twice"},
		"the client id in capitals":    {strings.Replace(good, "client_id", "CLIENT_ID", 1), "its client_id is not"},
		"64 KiB and a byte more":       {good + strings.Repeat(" ", mostBytes+1-len(good)), "longer than 64 KiB"},
	} {
		t.Run("wrong: "+says, func(t *testing.T) {
			t.Parallel()
			d, err := Read([]byte(tc.body), documentAt)
			documentRefuses(t, d, err, tc.wrong)
		})
	}

	t.Run("64 KiB are not too many", func(t *testing.T) {
		t.Parallel()
		d, err := Read([]byte(good+strings.Repeat(" ", mostBytes-len(good))), documentAt)
		require.NoError(t, err)
		assert.Equal(t, small, d)
	})
}

// documentRefuses holds an answer of Read to be ErrDocument with a rule, and to have nothing of what was served.
func documentRefuses(t *testing.T, d Document, err error, wrong string) {
	t.Helper()
	require.ErrorIs(t, err, ErrDocument)
	assert.Zero(t, d)
	assert.ErrorContains(t, err, wrong)
	assert.Equal(t, 1, strings.Count(err.Error(), ErrDocument.Error()), "said once")
	for _, served := range []string{"beta", "Notes", "alert", "example", "a-word", "client_credentials"} {
		assert.NotContains(t, err.Error(), served)
	}
}

func FuzzRead(f *testing.F) {
	for _, seed := range []string{
		`{"client_id":"https://notes.example.com/client.json","redirect_uris":["https://notes.example.com/a"]}`,
		`{"client_id":"https://notes.example.com/client.json","client_name":"a\u202eb","redirect_uris":["a:/b"]}`,
		`{"client_id":"https://notes.example.com/client.json","grant_types":["` + deviceGrant + `"]}`,
		`{"client_id":"https://notes.example.com/client.json","token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[]}}`,
		`{"client_id":"a","client_id":"https://notes.example.com/client.json"}`, `[]`, `{`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		d, err := Read(body, documentAt)
		if err != nil {
			require.ErrorIs(t, err, ErrDocument)
			require.Zero(t, d)
			return
		}
		require.Equal(t, documentAt.Host, d.Host)
		documentIsGood(t, d)
		for _, address := range d.RedirectURIs {
			if LeadOf(address) == Web {
				require.True(t, isOn(address, d.Host))
			}
		}
		require.Equal(t, d.AuthMethod == authKeys, (d.Keys != nil) != (d.KeysURL != ""))
	})
}

// documentIsGood holds what any document that was taken has: a name that can be shown, and somewhere to answer.
func documentIsGood(t *testing.T, d Document) {
	t.Helper()
	require.NotEmpty(t, d.Name)
	require.True(t, isShownText(d.Name))
	require.True(t, d.ShowsCodes || len(d.RedirectURIs) > 0)
	require.LessOrEqual(t, len(d.RedirectURIs), mostRedirects)
	for _, address := range d.RedirectURIs {
		require.NotEqual(t, Nowhere, LeadOf(address))
	}
}

func TestReadRegistration(t *testing.T) {
	t.Parallel()

	for says, tc := range map[string]struct {
		body string
		read Document
	}{
		"three redirects of three kinds": {
			`{"client_name":"Notes Helper","redirect_uris":["https://beta.example/a","http://localhost:3000/a","notes://a"]}`,
			Document{Name: "Notes Helper", RedirectURIs: []string{"https://beta.example/a", "http://localhost:3000/a", "notes://a"}},
		},
		"a method that keeps a secret, and grants there are not": {
			`{"client_name":"Notes Helper","redirect_uris":["http://127.0.0.1/a"],"token_endpoint_auth_method":"client_secret_post",` +
				`"grant_types":["authorization_code","refresh_token","client_credentials"],"response_types":["code","token"]}`,
			Document{Name: "Notes Helper", RedirectURIs: []string{"http://127.0.0.1/a"}},
		},
		"no name": {
			`{"redirect_uris":["http://127.0.0.1/a"]}`,
			Document{Name: "A program", RedirectURIs: []string{"http://127.0.0.1/a"}},
		},
		"no redirect and the device grant": {
			`{"client_name":"Notes Helper","grant_types":["` + deviceGrant + `"]}`, Document{Name: "Notes Helper", ShowsCodes: true},
		},
		"an id it chose itself, keys and a secret": {
			`{"client_id":"https://beta.example/a","client_name":"Notes Helper","redirect_uris":["http://127.0.0.1/a"],` +
				`"jwks":5,"client_secret":"a-word","software_statement":"a.b.c","token_endpoint_auth_method":7}`,
			Document{Name: "Notes Helper", RedirectURIs: []string{"http://127.0.0.1/a"}},
		},
	} {
		t.Run("good: "+says, func(t *testing.T) {
			t.Parallel()
			tc.read.AuthMethod = "none"
			d, err := ReadRegistration([]byte(tc.body))
			require.NoError(t, err)
			assert.Equal(t, tc.read, d)
		})
	}

	const good = `{"client_name":"Notes Helper","redirect_uris":["http://127.0.0.1/a"]}`
	t.Run("16 KiB", func(t *testing.T) {
		t.Parallel()
		_, err := ReadRegistration([]byte(good + strings.Repeat(" ", mostRegistration-len(good))))
		require.NoError(t, err)
	})

	for says, tc := range map[string]struct {
		body  string
		is    error
		wrong string
	}{
		"a byte more than 16 KiB": {good + strings.Repeat(" ", mostRegistration+1-len(good)), ErrRegistration, "longer than 16 KiB"},
		"nothing":                 {"", ErrRegistration, "not one JSON object"},
		"a list":                  {"[" + good + "]", ErrRegistration, "not one JSON object"},
		"two":                     {good + good, ErrRegistration, "not one JSON object"},
		"a name twice":            {`{"redirect_uris":["http://127.0.0.1/a"],"redirect_uris":["notes://beta"]}`, ErrRegistration, "the same name twice"},
		"redirects as one text":   {`{"redirect_uris":"notes://beta"}`, ErrRegistration, "another type"},
		"a name with a new line":  {`{"client_name":"beta\nNotes","redirect_uris":["http://127.0.0.1/a"]}`, ErrRegistration, "its client_name has"},
		"no redirect":             {`{"client_name":"Notes Helper"}`, ErrRedirects, "there is none"},
		"a fragment":              {`{"redirect_uris":["http://127.0.0.1/a","https://beta.example/a#b"]}`, ErrRedirects, "number 2 is no address"},
		"one a browser runs":      {`{"redirect_uris":["javascript:alert(1)"],"grant_types":["` + deviceGrant + `"]}`, ErrRedirects, "number 1 is no address"},
	} {
		t.Run("wrong: "+says, func(t *testing.T) {
			t.Parallel()
			d, err := ReadRegistration([]byte(tc.body))
			require.ErrorIs(t, err, tc.is)
			assert.Zero(t, d)
			assert.ErrorContains(t, err, tc.wrong)
			assert.Equal(t, errors.Is(tc.is, ErrRedirects), strings.Contains(err.Error(), ErrRedirects.Error()), "one of the two")
			for _, sent := range []string{"beta", "Notes", "alert", "127.0.0.1"} {
				assert.NotContains(t, err.Error(), sent)
			}
		})
	}
}

func FuzzReadRegistration(f *testing.F) {
	for _, seed := range []string{
		`{"client_name":"Notes Helper","redirect_uris":["http://127.0.0.1/a"]}`, `{"redirect_uris":["javascript:alert(1)"]}`,
		`{"client_name":" a","redirect_uris":["notes://a"]}`, `{"grant_types":["` + deviceGrant + `"]}`, `{}`, `[{}]`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		d, err := ReadRegistration(body)
		if err != nil {
			require.Zero(t, d)
			return
		}
		require.Equal(t, authNone, d.AuthMethod)
		require.Empty(t, d.Host+d.KeysURL+string(d.Keys))
		documentIsGood(t, d)
	})
}

func TestNameOf(t *testing.T) {
	t.Parallel()

	for says, name := range map[string]string{
		"letters":                   "Notes Helper",
		"another alphabet":          "\u0417\u0430\u043c\u0435\u0442\u043a\u0438",
		"letters with marks":        "\u0928\u094b\u091f\u094d\u0938",
		"letters from the right":    "\u05e4\u05ea\u05e7\u05d9\u05dd",
		"signs for words":           "\u7b14\u8bb0\u52a9\u624b",
		"a picture":                 "Notes \U0001f4dd",
		"a wide space inside":       "\u7b14\u8bb0\u3000\u52a9\u624b",
		"markup":                    "<b>Notes</b> & \"more\"",
		"an address":                "https://acme.example",
		"a sign before":             "@notes",
		"one letter":                "N",
		"100 characters":            strings.Repeat("a", 100),
		"100 characters of 3 bytes": strings.Repeat("\u7b14", 100),
	} {
		t.Run("good: "+says, func(t *testing.T) {
			t.Parallel()
			shown, err := nameOf(name, "instead")
			require.NoError(t, err)
			assert.Equal(t, name, shown)
		})
	}

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		shown, err := nameOf("", "instead")
		require.NoError(t, err)
		assert.Equal(t, "instead", shown)
	})

	for says, name := range map[string]string{
		"spaces alone":               "  ",
		"a space before":             " Notes",
		"a space after":              "Notes ",
		"a wide space after":         "Notes\u3000",
		"a new line":                 "Notes\nHelper",
		"a tab":                      "Notes\tHelper",
		"a nought":                   "Notes\x00",
		"a right-to-left override":   "Notes\u202eHelper",
		"an isolate":                 "Notes\u2066Helper",
		"a mark of direction":        "Notes\u200fHelper",
		"a joiner between letters":   "No\u200dtes",
		"a space of no width":        "No\u200btes",
		"a byte order mark":          "\ufeffNotes",
		"a tag character":            "Notes\U000e0041",
		"a private character":        "Notes\ue000",
		"a separator of lines":       "Notes\u2028Helper",
		"a separator of paragraphs":  "Notes\u2029Helper",
		"one that is not given yet":  "Notes\u0378",
		"a letter drawn as nothing":  "Notes\u3164Helper",
		"bytes that are no text":     "Notes\xff",
		"101 characters":             strings.Repeat("a", 101),
		"101 characters of 3 bytes":  strings.Repeat("\u7b14", 101),
		"a soft hyphen":              "No\u00adtes",
		"a picture made of a joiner": "\U0001f469\u200d\U0001f4bb",
		"a mailbox":                  "Notes@acme.example",
		"a mailbox, wide sign":       "Notes\uff20acme.example",
		"a mailbox with spaces":      "Notes @ acme.example",
	} {
		t.Run("wrong: "+says, func(t *testing.T) {
			t.Parallel()
			shown, err := nameOf(name, "instead")
			require.Error(t, err)
			assert.Empty(t, shown)
			assert.NotContains(t, err.Error(), "Notes")
		})
	}
}
