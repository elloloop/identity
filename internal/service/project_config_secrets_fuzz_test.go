package service

import (
	"encoding/json"
	"strings"
	"testing"
)

// The stored config these fuzz targets write over holds a project secret. No
// input may change what the parser reads for it through a config write, and a
// write that is accepted must leave the stored ciphertext as the only one.
const (
	fuzzStoredSecret = "ciphertext-the-stored-one"
	fuzzStoredConfig = `{"phone":{"channels":["message"],"message_template":"code","whatsapp":{"source":"project","phone_number_id":"123","access_token_enc":"` + fuzzStoredSecret + `"}}}`
)

func fuzzSeeds(f *testing.F) {
	f.Helper()
	for _, seed := range []string{
		`{}`,
		`{"phone":{"whatsapp":{"source":"none"}}}`,
		`{"phone":{"whatsapp":{"access_token_enc":"x"}}}`,
		`{"phone":{"whatsapp":{"source":"none"}},"PHONE":{"whatsapp":{"access_token_enc":"x"}}}`,
		`{"phone":{"whatsapp":{"source":"none"},"WhatsApp":{"Access_Token_Enc":"x"}}}`,
		`{"phone":{"whatsapp":{"access_token_enc":null}}}`,
		`{"phone":null}`,
		`{"phone":{"whatsapp":null}}`,
		`{"phone":[],"Phone":{"whatsapp":{"ACCESS_TOKEN_ENC":""}}}`,
		`{"phone":{"whatsapp":{"access_token_enc":"x","access_token_enc":"y"}}}`,
		`{"phone":{"channels":["message"],"message_template":"code"}}`,
		`{"access":{"mode":"open"}}`,
		`{"phone":{"whatsapp":{"\u0061ccess_token_enc":"x"}}}`,
		`{"x":1e999,"phone":{"whatsapp":{"source":"none"}},"PHONE":{"whatsapp":{"access_token_enc":"x"}}}`,
		`{"x":-1e999,"phone":{"whatsapp":{"source":"none"},"WhatsApp":{"access_token_enc":"x"}}}`,
		`{"phone":{"whatsapp":{"access_token_enc":1e999}},"Phone":{}}`,
		`{"phone":{"whatsapp":{"access_token_enc":"x"}}} {"a":1}`,
	} {
		f.Add(seed)
	}
}

// secretAfter reports what the parser reads for the stored secret in config.
func secretAfter(t *testing.T, config string) string {
	t.Helper()
	parsed, err := ParseProjectConfig(config)
	if err != nil {
		t.Fatalf("an accepted write produced a config that does not parse: %v\n%s", err, config)
	}
	return parsed.Phone.WhatsApp.AccessTokenEnc
}

// FuzzReplacementConfig fuzzes the operator's whole-config write.
func FuzzReplacementConfig(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, written string) {
		next, err := replacementConfig(nil, fuzzStoredConfig, written)
		if err != nil {
			return
		}
		if got := secretAfter(t, next); got != fuzzStoredSecret {
			t.Fatalf("the write changed the secret to %q\ninput: %s\nstored: %s", got, written, next)
		}
	})
}

// FuzzApplyMemberSettings fuzzes a project owner's settings write, with every
// section editable.
func FuzzApplyMemberSettings(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, written string) {
		next, _, err := ApplyMemberSettings(fuzzStoredConfig, written, ownerEditableChoices())
		if err != nil {
			return
		}
		if validateProjectConfigJSON(nil, next) != nil {
			return
		}
		if got := secretAfter(t, next); got != fuzzStoredSecret {
			t.Fatalf("the write changed the secret to %q\ninput: %s\nstored: %s", got, written, next)
		}
	})
}

// FuzzRefuseAmbiguousKeys fuzzes the check every config write is held to: it
// never accepts text that is not one valid JSON value, since what it did not
// read to the end it did not check, and never accepts an object that repeats
// a key under the case folding the parser matches keys with.
func FuzzRefuseAmbiguousKeys(f *testing.F) {
	fuzzSeeds(f)
	for _, seed := range []string{`{"a":1,"A":2}`, `[1e999,{"k":1,"K":2}]`, `{"a":`, ``, `1e999`, `{"\u212a":1,"k":2}`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if refuseAmbiguousKeys(text) != nil {
			return
		}
		if strings.TrimSpace(text) != "" && !json.Valid([]byte(text)) {
			t.Fatalf("accepted text that is not one valid JSON value: %q", text)
		}
		var decoded any
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		if dec.Decode(&decoded) != nil {
			return
		}
		if path := repeatedKey(decoded); path != "" {
			t.Fatalf("accepted an object that spells %q twice: %q", path, text)
		}
	})
}

// repeatedKey finds, in a decoded JSON value, an object with two keys that
// fold to the same key, or "".
func repeatedKey(value any) string {
	switch v := value.(type) {
	case map[string]any:
		seen := map[string]struct{}{}
		for key, child := range v {
			folded := strings.ToLower(key)
			if _, dup := seen[folded]; dup {
				return key
			}
			seen[folded] = struct{}{}
			if path := repeatedKey(child); path != "" {
				return path
			}
		}
	case []any:
		for _, child := range v {
			if path := repeatedKey(child); path != "" {
				return path
			}
		}
	}
	return ""
}
