package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// encoding/json matches an object's keys to a struct's fields without regard
// to case, and when an object spells one key two ways it applies both, the
// later over the earlier. A config that does so says two things at once, and
// any check that reads the first spelling while the parser reads the last can
// be walked around: it is how a write could replace a write-only secret
// without the checks that guard it seeing it. A project config therefore
// never spells a key more than one way, at any depth, and every config write
// is held to it.

// refuseAmbiguousKeys refuses a JSON document in which an object has two keys
// that are the same key, with the same spelling or not, ignoring case, at any
// depth. The error names the key and never a value. It fails closed: a
// document it cannot read to its end, or that has anything after its one
// value, is refused too, since what it did not read it did not check. Blank
// text is an empty config.
func refuseAmbiguousKeys(text string) error {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(text))
	// Numbers are read as text: a value too large for a float is no reason to
	// stop reading, and the walk never needs one.
	dec.UseNumber()
	err := walkKeys(dec, "")
	if err == nil {
		if _, trailing := dec.Token(); !errors.Is(trailing, io.EOF) {
			err = errors.New("data after the config value")
		}
	}
	if err == nil {
		return nil
	}
	var ambiguous ambiguousKeyError
	if errors.As(err, &ambiguous) {
		return fmt.Errorf("%w: the config spells %q more than one way (keys are not case-sensitive, so each is written once)", ErrInvalidArgument, strings.ToLower(ambiguous.path))
	}
	return fmt.Errorf("%w: the config is not one valid JSON value", ErrInvalidArgument)
}

// ambiguousKeyError carries the path of the key spelled twice.
type ambiguousKeyError struct{ path string }

func (e ambiguousKeyError) Error() string { return "ambiguous key " + e.path }

// walkKeys reads one JSON value from dec, failing with an ambiguousKeyError at
// the first object that repeats a key. Any other error is a malformed document,
// which it reports as it finds it, the end of the input included: the value it
// was asked for is not there.
func walkKeys(dec *json.Decoder, path string) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '[':
		for dec.More() {
			if err := walkKeys(dec, path); err != nil {
				return err
			}
		}
	case '{':
		seen := map[string]struct{}{}
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := keyToken.(string)
			folded := foldKey(key)
			child := path + "." + folded
			if _, repeated := seen[folded]; repeated {
				return ambiguousKeyError{path: strings.TrimPrefix(child, ".")}
			}
			seen[folded] = struct{}{}
			if err := walkKeys(dec, child); err != nil {
				return err
			}
		}
	}
	// The closing delimiter.
	_, err = dec.Token()
	return err
}

// foldKey is the one form every spelling of a key folds to under the case
// folding encoding/json matches keys with (strings.EqualFold): each rune is
// replaced by the smallest rune of its fold orbit.
func foldKey(key string) string {
	var folded strings.Builder
	for _, r := range key {
		smallest := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			smallest = min(smallest, next)
		}
		folded.WriteRune(smallest)
	}
	return folded.String()
}
