package service

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/elloloop/identity/internal/settings"
)

// The settings the catalog marks secret (ciphertexts of OAuth client secrets,
// private keys, service-account keys) are write-only through the whole-config
// RPCs: GetProjectConfig never returns them, and UpsertProjectConfig keeps
// the stored one when the config it is given leaves it out. A host's admin
// screen can then read a config, change it and write it back without ever
// holding a secret, and a token that can read configs, a platform admin's in
// a browser, never carries one. The dedicated RPCs (AdminSetProjectOAuthProvider
// and the others the catalog names) remain the way to set or replace one.

// settingWildcard is the catalog's path segment for any key of a free-keyed
// object.
const settingWildcard = "*"

// secretSettingPaths returns the path, split into segments, of every setting
// the catalog marks secret.
func secretSettingPaths() ([][]string, error) {
	catalog, err := projectSettingsCatalog()
	if err != nil {
		return nil, err
	}
	var paths [][]string
	for _, setting := range catalog.Settings {
		if setting.Secret {
			paths = append(paths, strings.Split(setting.Path, "."))
		}
	}
	return paths, nil
}

// redactConfigSecrets returns configJSON without the value of any secret
// setting. A key is matched without regard to case, as the config parser
// matches it, so no spelling of a secret is returned.
func redactConfigSecrets(configJSON string) (string, error) {
	paths, err := secretSettingPaths()
	if err != nil {
		return "", err
	}
	root, err := decodeJSONObject(configJSON)
	if err != nil {
		return "", fmt.Errorf("stored project config: %w", err)
	}
	for _, path := range paths {
		if err := removeAtPath(root, path); err != nil {
			return "", err
		}
	}
	return encodeJSONObject(root)
}

// keepConfigSecrets returns next with every secret value current holds that
// next leaves out, wherever next still has the object that value sits in. A
// secret next gives, in any spelling, is next's own; a secret whose object
// next removed goes with it.
func keepConfigSecrets(current, next string) (string, error) {
	paths, err := secretSettingPaths()
	if err != nil {
		return "", err
	}
	stored, err := decodeJSONObject(current)
	if err != nil {
		return "", fmt.Errorf("stored project config: %w", err)
	}
	written, err := decodeJSONObject(next)
	if err != nil {
		return "", fmt.Errorf("%w: config_json: %s", ErrInvalidArgument, err.Error())
	}
	for _, path := range paths {
		if err := keepAtPath(stored, written, path); err != nil {
			return "", err
		}
	}
	return encodeJSONObject(written)
}

// addressKeysSection is the section that holds the keys a project makes the
// digests of its people's addresses with.
const addressKeysSection = "address_keys"

// addressKeyFields are the fields of the section that hold a key, encrypted.
var addressKeyFields = []string{"key_enc", "before_key_enc"}

// refuseAddressKeysIn refuses a config that carries an address key. The server
// makes a key itself, and one of anybody's choosing would let them look for
// people by the digests of their addresses.
func refuseAddressKeysIn(config map[string]json.RawMessage) error {
	for _, field := range addressKeyFields {
		path := addressKeysSection + settingPathSeparator + field
		_, found, err := lookupConfigPath(config, path)
		if err != nil {
			return fmt.Errorf("%w: config_json: %s", ErrInvalidArgument, err.Error())
		}
		if found {
			return fmt.Errorf("%w: %s is write-only and is made by the server: ask for a new one with %s as %q",
				ErrInvalidArgument, path, rpcSetProjectSecret, settings.SecretAddressKey)
		}
	}
	return nil
}

// keepAddressKeys returns next with the address keys current holds, whatever
// next says about them, and with none where current has none. The version and
// the time beside a key are the server's own, like the key: with another
// version the key in use could not be opened.
func keepAddressKeys(current, next string) (string, error) {
	stored, err := decodeJSONObject(current)
	if err != nil {
		return "", fmt.Errorf("stored project config: %w", err)
	}
	root, err := decodeJSONObject(next)
	if err != nil {
		return "", err
	}
	deleteFold(root, addressKeysSection)
	if spellings := foldedKeys(stored, addressKeysSection); len(spellings) > 0 {
		root[addressKeysSection] = stored[spellings[len(spellings)-1]]
	}
	return encodeJSONObject(root)
}

// removeAtPath deletes, from object, every value at path.
func removeAtPath(object map[string]json.RawMessage, path []string) error {
	if len(path) == 1 {
		deleteFold(object, path[0])
		return nil
	}
	for _, key := range matchingKeys(object, path[0]) {
		child, ok, err := childObject(object[key])
		if err != nil || !ok {
			continue
		}
		if err := removeAtPath(child, path[1:]); err != nil {
			return err
		}
		encoded, err := json.Marshal(child)
		if err != nil {
			return err
		}
		object[key] = encoded
	}
	return nil
}

// keepAtPath copies each value at path in stored into written where written
// has the containing object but no value of its own.
func keepAtPath(stored, written map[string]json.RawMessage, path []string) error {
	if len(path) == 1 {
		if len(foldedKeys(written, path[0])) > 0 {
			return nil
		}
		spellings := foldedKeys(stored, path[0])
		if len(spellings) == 0 {
			return nil
		}
		written[path[0]] = stored[spellings[0]]
		return nil
	}
	for _, key := range matchingKeys(stored, path[0]) {
		storedChild, ok, err := childObject(stored[key])
		if err != nil || !ok {
			continue
		}
		// The object the secret sits in must still be there, under the
		// same key, for the secret to be kept.
		target := key
		if path[0] != settingWildcard {
			spellings := foldedKeys(written, path[0])
			if len(spellings) == 0 {
				continue
			}
			target = spellings[0]
		}
		raw, present := written[target]
		if !present {
			continue
		}
		writtenChild, ok, err := childObject(raw)
		if err != nil || !ok {
			continue
		}
		if err := keepAtPath(storedChild, writtenChild, path[1:]); err != nil {
			return err
		}
		encoded, err := json.Marshal(writtenChild)
		if err != nil {
			return err
		}
		written[target] = encoded
	}
	return nil
}

// matchingKeys lists object's keys a path segment names: every key for the
// wildcard, else every spelling of the segment.
func matchingKeys(object map[string]json.RawMessage, segment string) []string {
	if segment != settingWildcard {
		return foldedKeys(object, segment)
	}
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	return keys
}

// childObject decodes raw as a JSON object; ok is false for anything else.
func childObject(raw json.RawMessage) (map[string]json.RawMessage, bool, error) {
	if len(raw) == 0 || isJSONNull(raw) {
		return nil, false, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(trimmed, "{") {
		return nil, false, nil
	}
	object, err := decodeJSONObject(trimmed)
	if err != nil {
		return nil, false, err
	}
	return object, true, nil
}

// encodeJSONObject encodes object as JSON.
func encodeJSONObject(object map[string]json.RawMessage) (string, error) {
	encoded, err := json.Marshal(object)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}
