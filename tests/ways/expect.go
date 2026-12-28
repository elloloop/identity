//go:build e2e || load

package ways

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
)

// Equal compares what a journey got with what it wants, and says what it is about. Messages of the contract, and lists
// of them, are compared as messages. The journey goes on after a difference.
func Equal(t testing.TB, what string, got, want any) {
	t.Helper()
	if equal(got, want) {
		return
	}
	of := ""
	if reflect.TypeOf(got) != reflect.TypeOf(want) {
		of = fmt.Sprintf(" (a %T, where a %T is wanted)", got, want)
	}
	t.Errorf("%s is not as it must be%s.\ngot:  %s\nwant: %s", what, of, inWords(got), inWords(want))
}

func equal(got, want any) bool {
	one, isMessage := got.(proto.Message)
	other, isToo := want.(proto.Message)
	if isMessage && isToo {
		return proto.Equal(one, other)
	}
	ones, areMessages := messages(got)
	others, areToo := messages(want)
	if areMessages && areToo {
		return slices.EqualFunc(ones, others, proto.Equal)
	}
	return reflect.DeepEqual(got, want)
}

// messages returns the elements of a list of messages, and whether it is one.
func messages(list any) ([]proto.Message, bool) {
	v := reflect.ValueOf(list)
	if v.Kind() != reflect.Slice || !v.Type().Elem().Implements(reflect.TypeFor[proto.Message]()) {
		return nil, false
	}
	all := make([]proto.Message, v.Len())
	for i := range all {
		all[i] = v.Index(i).Interface().(proto.Message)
	}
	return all, true
}

// inWords is a value as a failure prints it: a message as its text form, and JSON as it is.
func inWords(value any) string {
	switch v := value.(type) {
	case proto.Message:
		return prototext.Format(v)
	case json.RawMessage:
		return string(v)
	case fmt.Stringer:
		return fmt.Sprint(v)
	}
	if all, are := messages(value); are {
		return fmt.Sprint(all)
	}
	return fmt.Sprintf("%#v", value)
}

// Asks checks that the steps somebody still has to prove are these, one way each, in this order. No step may show more
// of an address or a number than what its owner knows it by.
func Asks(t testing.TB, steps []*pb.ProofStep, ways ...pb.Way) {
	t.Helper()
	for _, step := range steps {
		for _, option := range step.GetAnyOf() {
			if showsTooMuch(option.GetShown()) {
				t.Errorf("a step shows %q, which is more than its owner knows it by", option.GetShown())
			}
		}
	}
	if len(steps) != len(ways) {
		t.Errorf("%d steps are asked for, and %d must be, %v: %v", len(steps), len(ways), ways, steps)
		return
	}
	for i, step := range steps {
		if !slices.ContainsFunc(step.GetAnyOf(), func(o *pb.WayOption) bool { return o.GetWay() == ways[i] }) {
			t.Errorf("step %d must take %v, and takes %v", i+1, ways[i], step.GetAnyOf())
		}
	}
}

const (
	// hidden stands for what is left out of an address or a number that is shown.
	hidden = "•"
	// digitsShown is how much of a number may be shown.
	digitsShown = 4
)

// showsTooMuch says whether a name is shown with more than its first letter and its domain, or a number with more than
// its last digits. A domain alone is no more than that.
func showsTooMuch(shown string) bool {
	if name, _, isAddress := strings.Cut(shown, "@"); isAddress {
		return !strings.Contains(name, hidden) || utf8.RuneCountInString(strings.ReplaceAll(name, hidden, "")) > 1
	}
	if shown == "" {
		return false
	}
	digits := 0
	for _, r := range shown {
		if unicode.IsDigit(r) {
			digits++
		}
	}
	isDomain := strings.Contains(shown, ".")
	return digits > digitsShown || !isDomain && !strings.Contains(shown, hidden)
}

// Same checks that two callers were told the same thing, and prints where they differ. It is how a journey finds that
// an answer gives nothing away. What is another in every answer, which is an id, a time or a challenge, need only be of
// the same form. A name the callers typed is compared as it is, so they type the same or it is taken out first.
func Same(t testing.TB, what string, one, other proto.Message) {
	t.Helper()
	assert.Equal(t, inWords(inForm(one)), inWords(inForm(other)), "%s: two callers were told different things", what)
}

// byChance are the random parts of the options of a passkey and of the address of a provider's page.
var byChance = []string{"challenge", "state", "nonce", "code_challenge"}

// claimsByChance and claimsOfTime are what is another in every token.
var (
	claimsByChance = []string{"sub", "sid", "jti"}
	claimsOfTime   = []string{"iat", "nbf", "exp", "auth_time"}
)

// inForm is a copy of a message in which every id and random text is only its form, and every time is the same.
func inForm(m proto.Message) proto.Message {
	c := proto.Clone(m)
	leaveForms(c.ProtoReflect())
	return c
}

func leaveForms(m protoreflect.Message) {
	m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case f.IsMap():
			// What a map of the contract holds is compared as it is.
		case f.IsList() && f.Message() != nil:
			for i := range v.List().Len() {
				leaveForms(v.List().Get(i).Message())
			}
		case f.IsList():
			// So is a list of plain values.
		case f.Message() != nil && f.Message().FullName() == "google.protobuf.Timestamp":
			m.Set(f, protoreflect.ValueOfMessage((&timestamppb.Timestamp{}).ProtoReflect()))
		case f.Message() != nil:
			leaveForms(v.Message())
		case f.Kind() == protoreflect.StringKind:
			m.Set(f, protoreflect.ValueOfString(formOf(string(f.Name()), v.String())))
		}
		return true
	})
}

// formOf returns the value of one field with every random part of it as its form.
func formOf(field, value string) string {
	switch {
	case field == "id", strings.HasSuffix(field, "_id"), field == "native_nonce":
		return form(value)
	case strings.HasSuffix(field, "_json"):
		return formOfJSON(value)
	case strings.HasSuffix(field, "_url"):
		return formOfURL(value)
	case field == "access_token":
		return formOfToken(value)
	case field == "refresh_token":
		return form(value)
	default:
		return value
	}
}

// formOfToken is what whoever holds a signed token reads in it. A token that says nothing to whoever holds it is only
// its form.
func formOfToken(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return form(token)
	}
	for i, part := range parts[:2] {
		text, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			return form(token)
		}
		var says map[string]any
		if json.Unmarshal(text, &says) != nil {
			return form(token)
		}
		for claim, value := range says {
			if of, isText := value.(string); isText && slices.Contains(claimsByChance, claim) {
				says[claim] = form(of)
			} else if slices.Contains(claimsOfTime, claim) {
				says[claim] = "(a time)"
			}
		}
		left, err := json.Marshal(says)
		if err != nil {
			return form(token)
		}
		parts[i] = string(left)
	}
	parts[2] = form(parts[2])
	return strings.Join(parts, ".")
}

func formOfJSON(text string) string {
	var value any
	if json.Unmarshal([]byte(text), &value) != nil {
		return text // What is no JSON is compared as it is.
	}
	left, err := json.Marshal(formsIn(value))
	if err != nil {
		return text
	}
	return string(left)
}

func formsIn(value any) any {
	switch v := value.(type) {
	case map[string]any:
		for key, inner := range v {
			if text, ok := inner.(string); ok && slices.Contains(byChance, key) {
				v[key] = form(text)
			} else {
				v[key] = formsIn(inner)
			}
		}
	case []any:
		for i, inner := range v {
			v[i] = formsIn(inner)
		}
	}
	return value
}

func formOfURL(text string) string {
	address, err := url.Parse(text)
	if err != nil {
		return text // What is no address is compared as it is.
	}
	query := address.Query()
	for name, values := range query {
		for i, value := range values {
			if slices.Contains(byChance, name) {
				values[i] = form(value)
			}
		}
	}
	address.RawQuery = query.Encode()
	return address.String()
}

// forms are the shapes a random text may have, the narrowest first.
var forms = []struct {
	name string
	fits *regexp.Regexp
}{
	{"an id", regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)},
	{"hex", regexp.MustCompile(`^[0-9a-f]*$`)},
	{"base64", regexp.MustCompile(`^[0-9A-Za-z_-]*$`)},
}

// form says what a random text looks like: its length and what it is written in.
func form(text string) string {
	kind := "text"
	for _, f := range forms {
		if f.fits.MatchString(text) {
			kind = f.name
			break
		}
	}
	return fmt.Sprintf("(%d characters of %s)", len(text), kind)
}

// secretOf is a text that must be written nowhere, and where it came from.
type secretOf struct{ from, text string }

// secret registers a text the service was given or gave out that must be written nowhere: a password, a code, a token,
// a key. Every way of making one in this package calls it. It may be used on any goroutine.
func (w *World) secret(from, text string) {
	if utf8.RuneCountInString(text) < leastSought {
		w.T.Errorf("%s is too short to be a secret: it has %d characters", from, utf8.RuneCountInString(text))
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.isSecret[text] {
		return
	}
	if w.isSecret == nil {
		w.isSecret = map[string]bool{}
	}
	w.isSecret[text] = true
	w.secrets = append(w.secrets, secretOf{from, text})
	if w.setup.working && len(w.secrets) == 2*newestSecrets {
		for _, old := range w.secrets[:newestSecrets] {
			delete(w.isSecret, old.text)
		}
		w.secrets = slices.Clone(w.secrets[newestSecrets:])
	}
}

// known are the secrets of the World, and what to look for to find each.
func (w *World) known() ([]secretOf, []traces) {
	w.mu.Lock()
	defer w.mu.Unlock()
	sought := make([]traces, len(w.secrets))
	for i, s := range w.secrets {
		sought[i] = tracesOf(w.T, s.text)
	}
	return slices.Clone(w.secrets), sought
}

// timesOfALine are the numbers the logger writes itself: when a line was, and how long its request took. Six digits of
// one may be those of a code by chance, and neither is ever a secret.
var timesOfALine = regexp.MustCompile(`"(?:ts|duration)":[0-9.e+-]+`)

func withoutTimes(line string) string { return timesOfALine.ReplaceAllString(line, "") }

// lookForSecrets looks for each secret in every table and every line, once everything has ended. One that was written
// fails the test, which says where and never what. A World that failed already is not searched, as its journey ended
// half way.
func (w *World) lookForSecrets() {
	w.T.Helper()
	if w.T.Failed() {
		return
	}
	secrets, sought := w.known()
	if len(secrets) == 0 {
		return
	}
	for i, columns := range w.Database.find(sought...) {
		if len(columns) > 0 {
			w.T.Errorf("%s was written to %s", secrets[i].from, strings.Join(columns, ", "))
		}
	}
	told := map[int]bool{}
	search := searchFor(sought...)
	for n, line := range w.Log.asWritten() {
		for _, i := range search.in(strings.ToLower(withoutTimes(line))) {
			if !told[i] {
				w.T.Errorf("%s is in line %d of the log", secrets[i].from, n+1)
			}
			told[i] = true
		}
	}
}

// printLog shows what the services wrote when the test failed, without the lines that hold a secret.
func (w *World) printLog() {
	w.T.Helper()
	if !w.T.Failed() {
		return
	}
	secrets, sought := w.known()
	search := searchFor(sought...)
	for n, line := range w.Log.asWritten() {
		if holds := search.in(strings.ToLower(withoutTimes(line))); len(holds) > 0 {
			line = "(not shown, as it holds " + secrets[holds[0]].from + ")"
		}
		w.T.Logf("%d %s", n+1, line)
	}
}
