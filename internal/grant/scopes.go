package grant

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

	"connectrpc.com/connect"
	"golang.org/x/text/language"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Two scopes that belong to the standards. offlineAccess is taken from a program and means nothing more here, as every
// program that can renew gets a refresh token. openID is of the area that signs people in to apps, and no service may
// have one of that name.
const (
	offlineAccess = "offline_access"
	openID        = "openid"
)

// The most of each that a service may have.
const (
	mostScopes     = 200
	mostScopeRunes = 128
	mostLabelRunes = 200
	mostNameRunes  = 100
)

// mostAsked is the longest text of scopes that is read. A longer one asks for nothing that a service has.
const mostAsked = 8192

// mostTag is the most characters a language tag may have, as RFC 5646 advises whoever keeps one.
const mostTag = 35

// wanted reads the scopes a program asks for out of the one text it sends, and keeps those that the service has, each
// once and in the service's order. One that the service does not have is left out, and the answer names those given.
//
// Where it asks for none, or only for offlineAccess, it is those the service marks for that. One that asks only for what
// the service does not have asked for something, and gets nothing.
func wanted(has []identity.ServiceScope, asked string) []string {
	if len(asked) > mostAsked {
		return nil
	}
	named := map[string]bool{}
	for scope := range strings.SplitSeq(asked, " ") {
		if scope != "" && scope != offlineAccess {
			named[scope] = true
		}
	}
	var given []string
	for _, s := range has {
		if named[s.Scope] || (len(named) == 0 && s.ByDefault) {
			given = append(given, s.Scope)
		}
	}
	return given
}

// scopesLeft is what is left of the scopes a program asks for in one place: those the service has now, that an app may
// ask for where the program is one, that the company's word leaves it, and only those that change nothing where the
// company's rule says so. A scope that the service took away since is gone from every grant at once, by this.
//
// They are in the service's order. What a company leaves a program is read only from a word that allows it, and one that
// cannot be read leaves nothing.
func scopesLeft(q query, rule identity.ProgramRule) []string {
	var left []string
	for _, s := range q.Service.Scopes {
		if slices.Contains(q.Scopes, s.Scope) && (rule.ChangesAllowed || !s.Changes) {
			left = append(left, s.Scope)
		}
	}
	if q.Program.KnownBy == identity.ProgramByApp {
		left = within(q.Program.ActsAt, q.Service.Resource, left)
	}
	if q.ByCompany.Word != identity.ProgramAllowed {
		return left
	}
	reach, err := readReach(q.ByCompany.Reach)
	switch {
	case err != nil:
		return nil
	case len(reach) == 0:
		return left
	default:
		return within(reach, q.Service.Resource, left)
	}
}

// within keeps those of the scopes that a list of reaches lets a program have at one service. A service the list does
// not name has none, and one it names with no scopes has all. Several lines for one service add up.
func within(reach []identity.ProgramReach, resource string, scopes []string) []string {
	var let []string
	for _, r := range reach {
		if r.Resource != resource {
			continue
		}
		if len(r.Scopes) == 0 {
			return scopes
		}
		let = append(let, r.Scopes...)
	}
	var kept []string
	for _, scope := range scopes {
		if slices.Contains(let, scope) {
			kept = append(kept, scope)
		}
	}
	return kept
}

// readScopes reads ResourceServer.Scopes. A list that cannot be read is an error and no empty one, as an empty list says
// that the service takes no program.
func readScopes(raw json.RawMessage) ([]identity.ServiceScope, error) {
	scopes, err := listIn[identity.ServiceScope](raw)
	if err != nil {
		return nil, fmt.Errorf("reading the scopes of a service: %w", err)
	}
	return scopes, nil
}

// readReach reads App.ActsAt and ProgramWord.Reach.
func readReach(raw json.RawMessage) ([]identity.ProgramReach, error) {
	reach, err := listIn[identity.ProgramReach](raw)
	if err != nil {
		return nil, fmt.Errorf("reading what a program may ask for: %w", err)
	}
	return reach, nil
}

// listIn reads a column that holds a list. Nothing, null and an empty list have no lines. A field that a line does not
// have, and anything after the list, are refused, so that no limit is ever half understood.
func listIn[T any](raw json.RawMessage) ([]T, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var list []T
	if err := decoder.Decode(&list); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("something follows the list")
	}
	if len(list) == 0 {
		return nil, nil
	}
	return list, nil
}

// goodScopes refuses the scopes of a service that a page could not show, or that a program could not ask for. It says
// which one by its place in the list, from 0, as the word itself may be what is wrong.
func goodScopes(scopes []identity.ServiceScope, firstLanguage string) error {
	if len(scopes) > mostScopes {
		return scopesRefused("scopes may be at most " + strconv.Itoa(mostScopes))
	}
	named := map[string]bool{}
	for n, s := range scopes {
		which := "scopes[" + strconv.Itoa(n) + "]"
		switch {
		case !isScope(s.Scope):
			return scopesRefused(which + ".scope must be 1-" + strconv.Itoa(mostScopeRunes) +
				" printable ASCII characters, with no space, quote or backslash")
		case s.Scope == offlineAccess || s.Scope == openID:
			return scopesRefused(which + ".scope is a word of the standards that no service may have")
		case named[s.Scope]:
			return scopesRefused(which + ".scope is there twice")
		case s.Labels[firstLanguage] == "":
			return scopesRefused(which + ".labels must have one in the project's first language")
		}
		named[s.Scope] = true
		if what := badLabel(s.Labels); what != "" {
			return scopesRefused(which + what)
		}
	}
	return nil
}

func scopesRefused(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ServiceInvalid, say)
}

// isScope says whether a text is one scope-token of RFC 6749: ASCII that is printed, with no space, no quote and no
// backslash.
func isScope(text string) bool {
	if text == "" || len(text) > mostScopeRunes {
		return false
	}
	for _, c := range []byte(text) {
		if c <= ' ' || c > '~' || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// badLabel says what is wrong with the labels of a scope, or "". The first in the order of the tags is what it names.
func badLabel(labels map[string]string) string {
	for _, tag := range slices.Sorted(maps.Keys(labels)) {
		if usual, _ := usualTag(tag); usual != tag {
			return ".labels has one under what is no language tag, such as en or pt-BR"
		}
		if !plainText(labels[tag], mostLabelRunes, false) {
			return ".labels." + tag + " must be 1-" + strconv.Itoa(mostLabelRunes) + " characters of plain text"
		}
	}
	return ""
}

// usualTag returns a language tag in the one form that a project's languages have, such as "pt-BR", and the same tag
// without its region. Both are empty for what names no language.
//
// The script stays where only the region tells it, as in "zh-Hant" for "zh-TW": words in one script are no help to who
// reads the other.
func usualTag(text string) (tag, noRegion string) {
	if len(text) > mostTag {
		return "", "" // Before it is parsed, as it may come from anybody.
	}
	parsed, err := language.Parse(text)
	if err != nil {
		return "", ""
	}
	base, script, region := parsed.Raw()
	if base == (language.Base{}) {
		return "", ""
	}
	whole, err := language.Compose(base, script, region)
	if err != nil {
		return "", ""
	}
	alone, err := language.Compose(base)
	if err != nil {
		return "", ""
	}
	usual, _ := alone.Script()
	if written, _ := whole.Script(); written != usual {
		if alone, err = language.Compose(base, written); err != nil {
			return "", ""
		}
	}
	return whole.String(), alone.String()
}

// plainText says whether a text can stand on a page as somebody's own word: 1 to most characters, no spaces around it,
// and none that is a control, invisible, or turns the direction of writing, as those make one name look like another.
//
// lines lets a new line stand, for a note.
func plainText(text string, most int, lines bool) bool {
	if text == "" || !utf8.ValidString(text) || strings.TrimSpace(text) != text || utf8.RuneCountInString(text) > most {
		return false
	}
	for _, r := range text {
		if lines && r == '\n' {
			continue
		}
		if !isShown(r) {
			return false
		}
	}
	return true
}

// isShown says whether a rune is one that a page shows: a letter, a mark, a number, a sign or a space. That leaves out
// every control, all that only changes how others are shown, the private ones, the separators of lines, and what
// Unicode has not given a meaning yet. A few letters are left out beside them, as they are drawn as nothing at all.
func isShown(r rune) bool {
	return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Zs) &&
		!unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}

// inWords returns a service with some of its scopes said in plain words, in the first of the languages that each has a
// label in. The last of the languages is the project's first one, which every scope has.
//
// They are in the service's order, and one that the service no longer has is left out.
func inWords(s service, scopes []string, languages ...string) ShownService {
	shown := ShownService{Resource: s.Resource, Name: s.Name}
	for _, has := range s.Scopes {
		if slices.Contains(scopes, has.Scope) {
			shown.Scopes = append(shown.Scopes, ShownScope{
				Scope: has.Scope, Label: labelOf(has, languages), Changes: has.Changes,
			})
		}
	}
	return shown
}

// labelOf is what a scope is called in the first of these languages that it has words in. A tag with a region falls back
// to its language alone.
//
// A project may have changed its first language since the service said its words. A scope with no words in any of them
// is shown by its own name, so that nobody says yes to a line with nothing in it.
func labelOf(s identity.ServiceScope, languages []string) string {
	for _, asked := range languages {
		tag, noRegion := usualTag(asked)
		for _, one := range []string{tag, noRegion} {
			if label := s.Labels[one]; label != "" {
				return label
			}
		}
	}
	return s.Scope
}
