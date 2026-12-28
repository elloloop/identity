package message

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/pkg/email"
)

// The channels a text goes by.
const (
	bySMS = "sms"     // words, to any phone
	byApp = "message" // a code, through a message app
)

// scrubbedLength is the most characters of a relay's words that are logged and kept.
const scrubbedLength = 500

// errNoChannel says that a project has no channel a text can go by.
var errNoChannel = errors.New("no channel takes this text")

// sendText hands a text to the project's channels in the order it set, and stops at the first that takes it. The
// message app is passed over where there is no code, as it takes nothing else.
//
// It also stops at one that did not answer in time: that one may have sent it already, and a second text would only
// confuse.
func (s *Service) sendText(ctx context.Context, m identity.Outgoing, d identity.Drawn, code string) error {
	channels, err := s.Phones.Channels(ctx)
	if err != nil {
		return fmt.Errorf("reading the channels of a project's texts: %w", err)
	}
	last := errNoChannel
	for _, channel := range channels {
		switch channel {
		case bySMS:
			err = s.Phones.Text(ctx, m.ToAddress, d.From, d.Text)
		case byApp:
			if code == "" {
				continue
			}
			err = s.Phones.App(ctx, m.ToAddress, d.Language, code)
		default:
			err = fmt.Errorf("a text cannot go by %q", channel)
		}
		if err == nil {
			return nil
		}
		last = err
		observability.LoggerFor(ctx, s.Log).Warn("text_refused_by_channel", zap.String("project_id", m.ProjectID),
			zap.String("message_id", m.ID), zap.String("kind", m.Kind), zap.String("channel", channel),
			zap.String("said", said(err, map[string]string{"code": code})))
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
			break
		}
	}
	return fmt.Errorf("sending a text: %w", last)
}

// TextsFrom says whose account the project's texts go out by: FromProject, FromHost or FromNone. A phone shows that
// account's number or name.
func (s *Service) TextsFrom(ctx context.Context) (string, error) {
	channels, err := s.Phones.Channels(ctx)
	if err != nil {
		return "", fmt.Errorf("reading the channels of a project's texts: %w", err)
	}
	if len(channels) == 0 {
		return FromNone, nil
	}
	whose, err := s.Phones.Whose(ctx)
	if err != nil {
		return "", fmt.Errorf("reading whose account sends a project's texts: %w", err)
	}
	return whose, nil
}

// said is what an error of a relay may leave in a log line: a relay may repeat what it was given, so the code and the
// tokens of the message are taken out, and then whatever scrub takes out.
func said(err error, secret map[string]string) string {
	words := err.Error()
	for _, value := range secret {
		if value != "" {
			words = strings.ReplaceAll(words, value, "<secret>")
		}
	}
	return scrub(words)
}

// numberInWords is a phone number in a relay's words: with its plus, however it is spaced, or as nine digits or more in a
// row.
var numberInWords = regexp.MustCompile(`\+\d(?:[ ().-]*\d){6,}|\d{9,}`)

// scrub takes out of a relay's words whatever reads as an address or a number, so they may be logged and kept. Codes
// of replies such as "550 5.1.1" stay. What is left is one line of at most scrubbedLength characters.
func scrub(words string) string {
	words = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(words, ""))
	words = numberInWords.ReplaceAllString(email.RedactText(words), "<number>")
	if letters := []rune(words); len(letters) > scrubbedLength {
		return string(letters[:scrubbedLength])
	}
	return words
}
