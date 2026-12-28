package document

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/elloloop/identity/internal/identity"
)

// Document is what a program says of itself, read and found good.
//
// Host is empty for one that registered itself, and so are Keys and KeysURL. ShowsCodes says that it asks with a code
// typed on another screen.
type Document struct {
	Name         string
	Host         string
	RedirectURIs []string
	AuthMethod   string
	Keys         json.RawMessage
	KeysURL      string
	ShowsCodes   bool
}

// How a program shows who it is, as Document.AuthMethod says it.
const (
	authNone = "none"
	authKeys = "private_key_jwt"
)

// The grants a program may ask with: a code that the browser brings back, and one typed on another screen.
const (
	codeGrant   = "authorization_code"
	deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"
)

// The most a registration may be, and a name.
const (
	mostRegistration = 16 << 10
	mostName         = 100
)

// client is a program's own word of itself, as the standards write it (RFC 7591, and the document at its address). What
// is not named here is left unread, as a program may say more than this service asks.
type client struct {
	ClientID      string          `json:"client_id"`
	ClientName    string          `json:"client_name"`
	RedirectURIs  []string        `json:"redirect_uris"`
	GrantTypes    []string        `json:"grant_types"`
	ResponseTypes []string        `json:"response_types"`
	AuthMethod    string          `json:"token_endpoint_auth_method"`
	Keys          json.RawMessage `json:"jwks"`
	KeysURL       string          `json:"jwks_uri"`
	Secret        json.RawMessage `json:"client_secret"`
}

// showsCodes says whether the program asks with a code typed on another screen.
func (c client) showsCodes() bool { return slices.Contains(c.GrantTypes, deviceGrant) }

// redirectsAre refuses the addresses of a program that are not good, and none unless it shows codes, which need no
// address to come back to.
func (c client) redirectsAre(host string) error {
	if len(c.RedirectURIs) == 0 && c.showsCodes() {
		return nil
	}
	return GoodRedirects(c.RedirectURIs, host)
}

// Read reads the document that an address served. Whatever is wrong with it is ErrDocument, with the rule it breaks and
// none of its text.
//
// Its client_id is the address, byte for byte, so that no host speaks for another program.
func Read(body []byte, address Address) (Document, error) {
	var c client
	err := pick(body, mostBytes, &c, "client_id", "client_name", "redirect_uris", "grant_types", "response_types",
		"token_endpoint_auth_method", "jwks", "jwks_uri", "client_secret")
	if err != nil {
		return Document{}, noDocument(err)
	}
	if c.ClientID != address.URL {
		return Document{}, noDocument(errors.New("its client_id is not the address it is at"))
	}
	name, err := nameOf(c.ClientName, address.Host)
	if err != nil {
		return Document{}, noDocument(err)
	}
	if err := c.redirectsAre(address.Host); err != nil {
		return Document{}, noDocument(err)
	}
	if len(c.GrantTypes) > 0 && !c.showsCodes() && !slices.Contains(c.GrantTypes, codeGrant) {
		return Document{}, noDocument(errors.New("its grant_types have neither authorization_code nor the device grant"))
	}
	if len(c.ResponseTypes) > 0 && !slices.Contains(c.ResponseTypes, "code") {
		return Document{}, noDocument(errors.New("its response_types do not have code"))
	}
	d := Document{
		Name: name, Host: address.Host, RedirectURIs: c.RedirectURIs, AuthMethod: authNone, ShowsCodes: c.showsCodes(),
	}
	if isThere(c.Secret) {
		return Document{}, noDocument(errors.New("it has a client_secret, which everybody can read there"))
	}
	switch c.AuthMethod {
	case "", authNone:
		return d, nil
	case authKeys:
		d.AuthMethod = authKeys
		if d.Keys, d.KeysURL, err = c.keysAt(address); err != nil {
			return Document{}, noDocument(err)
		}
		return d, nil
	}
	return Document{}, noDocument(errors.New("its token_endpoint_auth_method is neither none nor private_key_jwt"))
}

// keysAt are the keys that a document names, or the address they are at, which is on the document's own host. A document
// that has both leaves open which of them count.
func (c client) keysAt(address Address) (json.RawMessage, string, error) {
	if isThere(c.Keys) == (c.KeysURL != "") {
		return nil, "", errors.New("private_key_jwt asks for one of jwks and jwks_uri")
	}
	if c.KeysURL == "" {
		keys, err := publicKeys(c.Keys)
		return keys, "", err
	}
	if at, err := ReadAddress(c.KeysURL); err != nil || at.Host != address.Host {
		return nil, "", errors.New("its jwks_uri is no good address on the host of the document")
	}
	return nil, c.KeysURL, nil
}

// ReadRegistration reads what a program sends to register itself (RFC 7591). An error is a sentence for whoever writes
// that program, and none of what was sent stands in it. It is ErrRedirects where it is about the addresses, and
// ErrRegistration for the rest, as the standard has a code for each.
//
// It gets no secret and proves nothing with keys, so AuthMethod is authNone whatever it asks for: a program that nobody
// knows keeps no secret worth asking for. An id it chose, keys and a secret are left unread.
func ReadRegistration(body []byte) (Document, error) {
	var c client
	if err := pick(body, mostRegistration, &c, "client_name", "redirect_uris", "grant_types"); err != nil {
		return Document{}, fmt.Errorf("%w: %w", ErrRegistration, err)
	}
	name, err := nameOf(c.ClientName, "A program")
	if err != nil {
		return Document{}, fmt.Errorf("%w: %w", ErrRegistration, err)
	}
	if err := c.redirectsAre(""); err != nil {
		return Document{}, err
	}
	return Document{Name: name, RedirectURIs: c.RedirectURIs, AuthMethod: authNone, ShowsCodes: c.showsCodes()}, nil
}

// noDocument is ErrDocument with the rule that was broken.
func noDocument(why error) error { return fmt.Errorf("%w: %w", ErrDocument, why) }

// isThere says whether a field was sent with a value.
func isThere(field json.RawMessage) bool { return len(field) > 0 && string(field) != "null" }

// errNoObject says that a text is no JSON object. What the decoder found is left out, as it may quote the text.
var errNoObject = errors.New("it is not one JSON object")

// pick reads some fields of one JSON object into a struct, by their exact names. encoding/json alone would take
// "Client_ID" for "client_id" too.
func pick(body []byte, most int, into any, names ...string) error {
	fields, err := fieldsOf(body, most)
	if err != nil {
		return err
	}
	maps.DeleteFunc(fields, func(name string, _ json.RawMessage) bool { return !slices.Contains(names, name) })
	wanted, err := json.Marshal(fields)
	if err != nil {
		return errNoObject
	}
	if json.Unmarshal(wanted, into) != nil {
		return errors.New("one of its fields is of another type than the standard says")
	}
	return nil
}

// fieldsOf reads one JSON object of at most so many bytes, with nothing after it. A name that is there twice is refused,
// as one reader would take the first and another the last.
func fieldsOf(body []byte, most int) (map[string]json.RawMessage, error) {
	if len(body) > most {
		return nil, errors.New("it is longer than " + strconv.Itoa(most>>10) + " KiB")
	}
	if !utf8.Valid(body) {
		return nil, errNoObject
	}
	in := json.NewDecoder(bytes.NewReader(body))
	if begin, err := in.Token(); err != nil || begin != json.Delim('{') {
		return nil, errNoObject
	}
	fields := map[string]json.RawMessage{}
	for in.More() {
		token, err := in.Token()
		name, isName := token.(string)
		if err != nil || !isName {
			return nil, errNoObject
		}
		var value json.RawMessage
		if err := in.Decode(&value); err != nil {
			return nil, errNoObject
		}
		if _, twice := fields[name]; twice {
			return nil, errors.New("it has the same name twice")
		}
		fields[name] = value
	}
	if _, err := in.Token(); err != nil {
		return nil, errNoObject
	}
	if _, err := in.Token(); !errors.Is(err, io.EOF) {
		return nil, errNoObject
	}
	return fields, nil
}

// nameOf is what a program calls itself, for a page to show as text beside how it is known. No name is instead.
//
// A name that could pass for something else is not mended: a document with one is refused, as its writer can put it
// right, and nobody is shown half a name.
func nameOf(name, instead string) (string, error) {
	switch {
	case name == "":
		return instead, nil
	case utf8.RuneCountInString(name) > mostName:
		return "", fmt.Errorf("its client_name is longer than %d characters", mostName)
	case strings.TrimSpace(name) != name || !isShownText(name):
		return "", errors.New("its client_name has a space at an end, or a character that no page shows")
	case identity.ReadsAsMailbox(name):
		return "", errors.New("its client_name reads as an email address")
	}
	return name, nil
}

// isShownText says whether a page shows every character of a text: letters, marks, numbers, signs and spaces. That leaves
// out every control, all that only changes how others are shown, the private ones, the separators of lines, what Unicode
// has not given a meaning yet, and the few letters that are drawn as nothing at all.
func isShownText(text string) bool {
	return utf8.ValidString(text) && !strings.ContainsFunc(text, func(r rune) bool {
		return !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Zs) ||
			unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
	})
}
