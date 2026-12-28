package words

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// ListedKind is one kind of message as a project's admin reads it: what sends it, who gets it, what its words may
// name, and the words this service ships.
type ListedKind struct {
	ID      string
	Kind    identity.MessageKind
	Values  []Value
	BuiltIn []identity.Words
}

// Listed is every message a person can get from a project, with the words the project wrote and the kinds it stopped.
type Listed struct {
	Kinds   []ListedKind
	Own     []identity.Words
	Stopped []string
}

// ListKinds returns every message this service can send a person for a project. Nothing is sent that is not on it.
//
// Words the project wrote are listed also where they break a rule that came later: no message is drawn from them, and
// here an admin sees why the built-in ones serve.
func (s *Service) ListKinds(ctx context.Context, projectID string) (Listed, error) {
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return Listed{}, err
	}
	project := identity.ProjectOf(ctx)
	own, err := s.words.All(ctx, project.ID)
	if err != nil {
		return Listed{}, fmt.Errorf("reading the words of a project: %w", err)
	}
	kinds := make([]ListedKind, 0, len(identity.Kinds))
	for _, group := range Groups {
		for _, id := range group.Kinds {
			kind := ListedKind{ID: id, Kind: identity.Kinds[id]}
			if kind.Values, err = s.valuesShown(id, project.Look); err != nil {
				return Listed{}, err
			}
			for _, language := range s.library.Languages() {
				if w, ok := s.library.builtIn(id, language); ok {
					kind.BuiltIn = append(kind.BuiltIn, w)
				}
			}
			kinds = append(kinds, kind)
		}
	}
	return Listed{Kinds: kinds, Own: own, Stopped: project.Look.Stopped}, nil
}

// valuesShown returns what the words of a kind may name, each with its example as it reads in a message: "10 minutes",
// and not the 600 a caller hands over. Each is drawn by itself, as some are left out of a message beside others.
func (s *Service) valuesShown(kind string, look identity.ProjectLook) ([]Value, error) {
	fields, secret := exampleOf(kind, "", s.now())
	values := ValuesOf(kind)
	for i, v := range values {
		drawn, err := s.library.valuesFor(kind, map[string]string{v.Name: fields[v.Name]}, secret, look, English)
		if err != nil {
			return nil, fmt.Errorf("drawing the examples of %s: %w", kind, err)
		}
		if example, ok := drawn[v.Name]; ok {
			values[i].Example = example
		}
	}
	return values, nil
}

// SetWords saves a project's own words for one kind in one language, over the version read. Words with no subject and
// no body take them away, and the built-in ones serve again. It returns what is kept now, at version 0 where nothing
// is.
//
// Messages that wait to be sent take the new words too, as words are looked up when a message is drawn.
func (s *Service) SetWords(ctx context.Context, projectID string, w identity.Words) (identity.Words, error) {
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return identity.Words{}, err
	}
	// Both are checked also where words are taken away: an unknown one is a mistake, and not nothing to take away.
	if _, ok := identity.Kinds[w.Kind]; !ok {
		return identity.Words{}, kindUnknown()
	}
	if w.Language, err = tagOf(w.Language); err != nil {
		return identity.Words{}, err
	}
	w = tidied(w)
	if !isEmpty(w) {
		if err := Check(w.Kind, w); err != nil {
			return identity.Words{}, err
		}
	}
	w.ProjectID, w.UpdatedBy, w.UpdatedAtMs = identity.ProjectOf(ctx).ID, identity.CallerOf(ctx).By(), s.now()

	var kept identity.Words
	err = s.db.InTx(ctx, func(ctx context.Context) error {
		now, changed, err := s.keepWords(ctx, w)
		if err != nil {
			return err
		}
		kept = now
		if !changed {
			return nil
		}
		// The words are not in the line: whoever reads the list can read them where they are kept.
		if err := s.events.Audit(ctx, identity.AuditEvent{
			EventType: "words_changed", Success: true,
			Details: fmt.Appendf(nil, `{"kind":%q,"language":%q,"version":%d,"taken_away":%t}`,
				w.Kind, w.Language, kept.Version, isEmpty(w)),
		}); err != nil {
			return fmt.Errorf("writing that the words of a message changed: %w", err)
		}
		return nil
	})
	if err != nil {
		return identity.Words{}, err
	}
	return kept, nil
}

// isEmpty says whether words are the ones that take a project's own away.
func isEmpty(w identity.Words) bool { return w.Subject == "" && w.Body == "" }

// keepWords writes words over the version they name, or takes the kept ones away where these are empty. It returns
// what is kept after it, and whether that is something new. To take away none at version 0 is no mistake.
func (s *Service) keepWords(ctx context.Context, w identity.Words) (kept identity.Words, changed bool, err error) {
	if !isEmpty(w) {
		saved, err := s.words.Save(ctx, w)
		if err != nil {
			return identity.Words{}, false, fmt.Errorf("saving the words of a message: %w", err)
		}
		if saved == nil {
			return identity.Words{}, false, changedSince()
		}
		return *saved, true, nil
	}
	none := identity.Words{ProjectID: w.ProjectID, Kind: w.Kind, Language: w.Language}
	if w.Version == 0 {
		own, err := s.words.OfKind(ctx, w.ProjectID, w.Kind)
		if err != nil {
			return identity.Words{}, false, fmt.Errorf("reading the words of a message: %w", err)
		}
		if slices.ContainsFunc(own, func(o identity.Words) bool { return o.Language == w.Language }) {
			return identity.Words{}, false, changedSince()
		}
		return none, false, nil
	}
	gone, err := s.words.Delete(ctx, w.ProjectID, w.Kind, w.Language, w.Version)
	if err != nil {
		return identity.Words{}, false, fmt.Errorf("taking the words of a message away: %w", err)
	}
	if !gone {
		return identity.Words{}, false, changedSince()
	}
	return none, true, nil
}

// tidied returns words without what the box of a page adds to them: spaces around each text, and a carriage return
// before each line break.
func tidied(w identity.Words) identity.Words {
	for _, text := range []*string{&w.Subject, &w.Body, &w.Button} {
		*text = strings.TrimSpace(strings.ReplaceAll(*text, "\r\n", "\n"))
	}
	return w
}

func kindUnknown() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.MessageKindUnknown,
		"This service sends no message of that kind. ListMessageKinds has them all.")
}

func changedSince() error {
	return identity.Refuse(connect.CodeAborted, refusal.WordsChangedSince,
		"Somebody changed these words after you read them. Read them again, and then save yours.")
}

// PreviewOf is what to draw: one kind, in one language, for one company or none, and words not yet saved or nil.
type PreviewOf struct {
	ProjectID string
	Kind      string
	Language  string
	TenantID  string
	Words     *identity.Words
}

// Preview draws a message as a person would get it, with an example in place of each value. It sends nothing and
// keeps nothing.
func (s *Service) Preview(ctx context.Context, p PreviewOf) (identity.Drawn, error) {
	ctx, err := s.in(ctx, p.ProjectID)
	if err != nil {
		return identity.Drawn{}, err
	}
	drawn, err := s.example(ctx, p, false)
	if err != nil || identity.Kinds[p.Kind].Channel != "mail" {
		return drawn, err
	}
	// As a person reads it, and not as it travels.
	if drawn.From, err = s.From(ctx, "mail"); err != nil {
		return identity.Drawn{}, err
	}
	return drawn, nil
}

// example draws a kind with its examples, for a preview or for a test. It goes the way a real message goes, so what
// an admin sees is what people get, and what would not be sent is refused here for the same reason.
func (s *Service) example(ctx context.Context, p PreviewOf, test bool) (identity.Drawn, error) {
	if _, ok := identity.Kinds[p.Kind]; !ok {
		return identity.Drawn{}, kindUnknown()
	}
	w, err := s.exampleWords(ctx, p)
	if err != nil {
		return identity.Drawn{}, err
	}
	tenant, err := s.shown(ctx, p.TenantID)
	if err != nil {
		return identity.Drawn{}, fmt.Errorf("reading the company of a preview: %w", err)
	}
	var tenantName string
	switch {
	case tenant != nil:
		tenantName = tenant.Name
	case p.TenantID != "":
		return identity.Drawn{}, identity.Refuse(connect.CodeNotFound, refusal.TenantNotShown,
			"The project has no company with that id.")
	}
	fields, secret := exampleOf(p.Kind, tenantName, s.now())
	sh, err := s.library.sheetOf(p.Kind, w, fields, secret, identity.ProjectOf(ctx).Look, tenant, test)
	if err != nil {
		return identity.Drawn{}, fmt.Errorf("drawing an example of %s: %w", p.Kind, err)
	}
	return s.drawn(ctx, p.Kind, sh, secret["code"])
}

// exampleWords returns the words to draw an example from: those not saved yet, held to the same rules as saved ones,
// or those in use. The language an admin's own account is written to in does not count, as they asked for one.
func (s *Service) exampleWords(ctx context.Context, p PreviewOf) (identity.Words, error) {
	language := p.Language
	if language != "" {
		var err error
		if language, err = tagOf(language); err != nil {
			return identity.Words{}, err
		}
	}
	if p.Words == nil {
		return s.wordsFor(ctx, p.Kind, "", language, "")
	}
	w := tidied(*p.Words)
	w.Kind, w.Language = p.Kind, cmp.Or(language, identity.ProjectOf(ctx).Look.FirstLanguage())
	return w, Check(p.Kind, w)
}

// testsAnHour is how many test messages one project may send in an hour. Each costs what a real one costs.
const testsAnHour = 20

// SendTest sends an admin one message as a person would get it, marked as a test, at an address or number of their
// own that they proved. It returns that address with its middle hidden. The code in it opens nothing.
//
// It waits for the relay, so it is never called inside a transaction, and a refusal of the relay goes to the caller:
// the test is there to show it.
func (s *Service) SendTest(ctx context.Context, p PreviewOf, identifierID string) (string, error) {
	kind, ok := identity.Kinds[p.Kind]
	if !ok {
		return "", kindUnknown()
	}
	// The address is the caller's own where they are signed in, whichever project they name and the call already runs in.
	theirs, err := s.in(ctx, identity.CallerOf(ctx).ProjectID)
	if err != nil {
		return "", err
	}
	to, err := s.addresses.Mine(theirs, identifierID)
	if err != nil {
		return "", fmt.Errorf("reading the address a test goes to: %w", err)
	}
	if err := takesTest(kind, to); err != nil {
		return "", err
	}
	if ctx, err = s.in(ctx, p.ProjectID); err != nil {
		return "", err
	}
	project := identity.ProjectOf(ctx).ID
	if !s.tests.AllowWithin("words.test:"+project, testsAnHour, time.UnixMilli(s.now())) {
		return "", identity.Refuse(connect.CodeResourceExhausted, refusal.TestsTooMany,
			"The project sent as many test messages as an hour allows. Try again in an hour.")
	}
	drawn, err := s.example(ctx, p, true)
	if err != nil {
		return "", err
	}
	message := identity.Outgoing{
		ID: identity.NewID(), ProjectID: project, Kind: p.Kind, Channel: kind.Channel,
		ToAddress: reaches(to), Language: drawn.Language,
	}
	if project == to.ProjectID {
		message.UserID = to.UserID // A bounce is told of under this id, and no project learns of another one's accounts.
	}
	if err := s.mail.Post(ctx, message, drawn); err != nil {
		return "", err
	}
	observability.LoggerFor(ctx, s.log).Info("test_message_sent", zap.String("project_id", project),
		zap.String("kind", p.Kind), zap.String("message_id", message.ID))
	return identity.Hidden(to.Kind, reaches(to)), nil
}

// reaches is the address or number a message to an identifier goes to. It is empty where the project keeps only a digest.
// Only an address is kept as it was typed: a number is its value.
func reaches(to *identity.Identifier) string {
	if to.Kind == identity.KindPhone {
		return to.Value
	}
	return to.Address
}

// takesTest refuses an address or number that a test of a kind may not go to. One that is not there, is not proved or
// was taken back reads the same, so nobody learns what somebody else's id stands for.
func takesTest(kind identity.MessageKind, to *identity.Identifier) error {
	if to == nil || to.ProvedAtMs == 0 || to.State != identity.IdentifierActive {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.TestAddressNotOwn,
			"A test goes only to an address or number of your own that you proved.")
	}
	fits, say := identity.KindEmail, "This message is a mail, so a test of it goes to an address."
	if kind.Channel == "text" {
		fits, say = identity.KindPhone, "This message is a text, so a test of it goes to a phone number."
	}
	if to.Kind != fits {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.TestAddressChannel, say)
	}
	if reaches(to) == "" {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.TestAddressNotKept,
			"The product keeps no address of yours that a test could go to.")
	}
	return nil
}
