package words

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"golang.org/x/text/language"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// languageMost is the most characters a language tag may have, as RFC 5646 advises whoever keeps one.
const languageMost = 35

// tagOf returns a language tag in the one form it is kept and compared in, such as "pt-BR" for "PT_br". It refuses
// what names no language. Only language, script and region are kept: the rest of a tag says nothing about words.
func tagOf(text string) (string, error) {
	refused := identity.Refuse(connect.CodeInvalidArgument, refusal.LanguageUnknown,
		"The language is not a language tag, such as en or pt-BR.")
	if len(text) > languageMost {
		return "", refused // Before it is parsed, as apps send this without being signed in.
	}
	parsed, err := language.Parse(text)
	if err != nil {
		return "", refused
	}
	base, script, region := parsed.Raw()
	if base == (language.Base{}) {
		return "", refused
	}
	kept, err := language.Compose(base, script, region)
	if err != nil {
		return "", refused
	}
	return kept.String(), nil
}

// baseOf returns the language of a tag without its region, "pt" for "pt-BR", and the tag itself where it has none. The
// script stays, also where only the region tells it, as in "zh-Hant" for "zh-TW": words in one script are no help to
// who reads the other. A tag that does not parse comes back as it is.
func baseOf(tag string) string {
	parsed, err := language.Parse(tag)
	if err != nil {
		return tag
	}
	base, script, _ := parsed.Raw()
	alone, err := language.Compose(base)
	if err != nil {
		return tag
	}
	usual, _ := alone.Script()
	if written, _ := parsed.Script(); written != usual {
		script = written
	}
	kept, err := language.Compose(base, script)
	if err != nil {
		return tag
	}
	return kept.String()
}

// rightToLeft says whether a language is written from right to left, so that a mail in it is laid out that way. It
// goes by the script the tag names, or else the one the language is most often written in.
func rightToLeft(tag string) bool {
	parsed, err := language.Parse(tag)
	if err != nil {
		return false
	}
	script, _ := parsed.Script()
	switch script.String() {
	case "Adlm", "Arab", "Hebr", "Nkoo", "Rohg", "Syrc", "Thaa":
		return true
	}
	return false
}

// inOrder returns the languages to try for one message, best first: the one the person chose, the one the app that
// asks is in, the one their app last used, the company's, the project's default, and English. After each with a
// region comes its language alone. Each stands once, and what is no language is left out. kept may be nil.
func inOrder(kept *identity.AccountLanguage, asked, tenant, def string) []string {
	var chosen, heard string
	if kept != nil && kept.Chosen {
		chosen = kept.Language
	} else if kept != nil {
		heard = kept.Language
	}
	var order []string
	for _, text := range []string{chosen, asked, heard, tenant, def, English} {
		tag, err := tagOf(text)
		if err != nil {
			continue
		}
		for _, each := range []string{tag, baseOf(tag)} {
			if !slices.Contains(order, each) {
				order = append(order, each)
			}
		}
	}
	return order
}

// pick returns the words to use: in each language in turn the project's own, then the built-in ones. The whole of a
// message is in one language, so a language without the kind is passed over, and never mixed in.
func pick(kind string, order []string, own []identity.Words, l *Library) (identity.Words, error) {
	for _, tag := range order {
		if i := slices.IndexFunc(own, func(w identity.Words) bool { return w.Language == tag }); i >= 0 {
			return own[i], nil
		}
		if w, ok := l.builtIn(kind, tag); ok {
			return w, nil
		}
	}
	return identity.Words{}, errors.New("no language to try has words of the kind " + kind)
}

// Heard keeps the language an app was in when a proof of a person's finished. It never replaces one they chose. It
// joins the transaction that finishes the proof.
//
// It writes no event and no audit line: it changes nothing but what a mail is written in.
func (s *Service) Heard(ctx context.Context, userID, language string) error {
	if language == "" {
		return nil
	}
	tag, err := tagOf(language)
	if err != nil {
		observability.LoggerFor(ctx, s.log).Info("language_not_kept", zap.String("user_id", userID))
		return nil //nolint:nilerr // Nobody is kept from signing in by what their browser is set to.
	}
	if err := s.languages.Heard(ctx, identity.ProjectOf(ctx).ID, userID, tag, s.now()); err != nil {
		return fmt.Errorf("keeping the language of an app: %w", err)
	}
	return nil
}

// Choose keeps the language a person chose for themselves. From then on no app changes it. An empty language takes
// the choice back, and the next app they use is heard again.
//
// It joins the transaction of the change of a profile, which writes the event.
func (s *Service) Choose(ctx context.Context, userID, language string) error {
	if language == "" {
		return s.Forget(ctx, userID)
	}
	tag, err := tagOf(language)
	if err != nil {
		return err
	}
	if err := s.languages.Choose(ctx, identity.ProjectOf(ctx).ID, userID, tag, s.now()); err != nil {
		return fmt.Errorf("keeping the language a person chose: %w", err)
	}
	return nil
}

// Of returns the language an account's messages go out in where the person or an app of theirs set one, and "" where
// nobody did.
func (s *Service) Of(ctx context.Context, userID string) (string, error) {
	kept, err := s.languages.Of(ctx, identity.ProjectOf(ctx).ID, userID)
	if err != nil {
		return "", fmt.Errorf("reading the language of an account: %w", err)
	}
	if kept == nil {
		return "", nil
	}
	return kept.Language, nil
}

// Forget deletes what is kept of an account's language, when the account is closed or merged into another. The one it
// was merged into keeps its own.
func (s *Service) Forget(ctx context.Context, userID string) error {
	if err := s.languages.Forget(ctx, identity.ProjectOf(ctx).ID, userID); err != nil {
		return fmt.Errorf("forgetting the language of an account: %w", err)
	}
	return nil
}

// wordsFor finds the words of one message: what the reader's languages are, and the best words there are in them.
// userID may be empty.
//
// Words of the project's that no longer pass Check, because their kind came to require more, are passed over: a mail
// in the built-in words is right, and one without its code is useless.
func (s *Service) wordsFor(ctx context.Context, kind, userID, asked, tenant string) (identity.Words, error) {
	project := identity.ProjectOf(ctx)
	var kept *identity.AccountLanguage
	if userID != "" {
		var err error
		if kept, err = s.languages.Of(ctx, project.ID, userID); err != nil {
			return identity.Words{}, fmt.Errorf("reading the language of an account: %w", err)
		}
	}
	own, err := s.words.OfKind(ctx, project.ID, kind)
	if err != nil {
		return identity.Words{}, fmt.Errorf("reading the project's own words: %w", err)
	}
	own = slices.DeleteFunc(own, func(w identity.Words) bool {
		if Check(kind, w) == nil {
			return false
		}
		observability.LoggerFor(ctx, s.log).Warn("own_words_passed_over",
			zap.String("project_id", project.ID), zap.String("kind", kind), zap.String("language", w.Language))
		return true
	})
	return pick(kind, inOrder(kept, asked, tenant, project.Look.DefaultLanguage), own, s.library)
}
