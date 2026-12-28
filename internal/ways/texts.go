package ways

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// Texts carries texts over the channels a project set up. It knows nothing of what a text says, and nobody but the
// part that sends messages calls it.
type Texts struct{ Senders Senders }

// Channels are the names of the project's channels, in the order it wants them tried.
func (t Texts) Channels(ctx context.Context) ([]string, error) {
	channels, err := t.Senders.Channels(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the channels of the project's texts: %w", err)
	}
	names := make([]string, 0, len(channels))
	for _, c := range channels {
		names = append(names, c.Name)
	}
	return names, nil
}

// numbersOnly are the calling codes of countries where a text cannot come from a name, or only from one registered
// there before: the rows with "No" or "Registration required" under "Supports Sender IDs" in "Supported countries and
// regions for SMS messaging" of the AWS End User Messaging SMS guide, read in December 2026. Countries that share a
// calling code are taken as one. A country that is missing here costs somebody a code, one too many only the name.
var numbersOnly = []string{
	"+1",   // the North American plan, with the United States and Canada
	"+20",  // Egypt
	"+231", // Liberia
	"+242", // Republic of the Congo
	"+254", // Kenya
	"+258", // Mozambique
	"+260", // Zambia
	"+27",  // South Africa
	"+32",  // Belgium
	"+34",  // Spain
	"+353", // Ireland
	"+36",  // Hungary
	"+375", // Belarus
	"+377", // Monaco
	"+44",  // United Kingdom
	"+502", // Guatemala
	"+503", // El Salvador
	"+505", // Nicaragua
	"+506", // Costa Rica
	"+51",  // Peru
	"+54",  // Argentina
	"+55",  // Brazil
	"+56",  // Chile
	"+57",  // Colombia
	"+58",  // Venezuela
	"+593", // Ecuador
	"+595", // Paraguay
	"+598", // Uruguay
	"+60",  // Malaysia
	"+61",  // Australia
	"+62",  // Indonesia
	"+63",  // Philippines
	"+64",  // New Zealand
	"+65",  // Singapore, where an unregistered name is shown as a likely scam
	"+66",  // Thailand
	"+691", // Micronesia
	"+692", // Marshall Islands
	"+7",   // Russia and Kazakhstan
	"+82",  // South Korea
	"+84",  // Vietnam
	"+86",  // China
	"+886", // Taiwan
	"+90",  // Türkiye
	"+91",  // India
	"+94",  // Sri Lanka
	"+962", // Jordan
	"+965", // Kuwait
	"+966", // Saudi Arabia
	"+968", // Oman
	"+971", // United Arab Emirates
	"+974", // Qatar
	"+993", // Turkmenistan
}

// Text sends words as an SMS. An empty from uses the number or the name the account sends under, and so does a name in
// a country that takes none.
func (t Texts) Text(ctx context.Context, to, from, body string) error {
	sender, err := t.Senders.SMS(ctx)
	if err != nil {
		return fmt.Errorf("reading the sender of the project's texts: %w", err)
	}
	if !takesName(to) {
		from = ""
	}
	if err := sender.Send(ctx, sms.Message{To: to, From: from, Body: body}); err != nil {
		return fmt.Errorf("sending the text by SMS: %w", without(err, to, body))
	}
	return nil
}

// takesName says whether a country lets a text come from a name. Where it does not, the carrier drops such a text or
// puts any number in its place, and a code that never comes is worse than one from a number.
func takesName(number string) bool {
	return !slices.ContainsFunc(numbersOnly, func(code string) bool { return strings.HasPrefix(number, code) })
}

// App sends a code in a messaging app, by the template the app approved. The words are the template's, so the product's
// own do not go with it.
func (t Texts) App(ctx context.Context, to, language, code string) error {
	sender, template, approved, err := t.Senders.App(ctx)
	if err != nil {
		return fmt.Errorf("reading the sender of the project's messaging app: %w", err)
	}
	if approved != "" {
		language = approved
	}
	m := templatemsg.Message{To: to, Template: template, Language: language, Params: []string{code}}
	if err := sender.Send(ctx, m); err != nil {
		return fmt.Errorf("sending the code by the messaging app: %w", without(err, to, code))
	}
	return nil
}

// unsaidError is an error whose words were changed.
type unsaidError struct {
	error
	words string
}

func (e unsaidError) Error() string { return e.words }

func (e unsaidError) Unwrap() error { return e.error }

// without takes a number and what was sent to it out of the words of an error. A carrier often quotes the request it
// refused, and its answer ends in the log.
func without(err error, number, body string) error {
	words := err.Error()
	for _, unsaid := range []string{body, number, strings.TrimPrefix(number, "+")} {
		if unsaid != "" {
			words = strings.ReplaceAll(words, unsaid, "•••")
		}
	}
	return unsaidError{error: err, words: words}
}

// Whose says whose account pays for the project's texts.
func (t Texts) Whose(ctx context.Context) (string, error) {
	channels, err := t.Senders.Channels(ctx)
	if err != nil {
		return "", fmt.Errorf("reading the channels of the project's texts: %w", err)
	}
	if len(channels) == 0 {
		return FromNone, nil
	}
	return channels[0].Whose, nil
}

// caughtAt is the domain that texts of a local server are mailed to. No mail is ever delivered to it: ".localhost" is
// reserved for the machine itself.
const caughtAt = "@text.localhost"

// Caught is a sender for a server on a developer's own machine: it mails each text to the mail catcher there, under an
// address made of the number, so a sign-in by phone can be tried without a carrier. The server's configuration refuses
// it wherever one of its public addresses is not this machine, as a code that is mailed proves no phone.
type Caught struct {
	Mail email.Transport
	From string
}

// Send mails one text.
func (c Caught) Send(ctx context.Context, m sms.Message) error {
	if err := m.Validate(); err != nil {
		return without(err, m.To, m.Body)
	}
	return c.mail(ctx, m.To, m.Body)
}

// mail puts what was for a phone into the mailbox its number makes. Nothing is logged, as a line would hold the number.
func (c Caught) mail(ctx context.Context, number, text string) error {
	number = strings.TrimSpace(number)
	m := email.Message{
		To:      strings.TrimPrefix(number, "+") + caughtAt,
		From:    c.From,
		Subject: "Text to " + number,
		Text:    text,
	}
	if err := c.Mail.Send(ctx, m); err != nil {
		return fmt.Errorf("mailing a text to the mail catcher: %w", without(err, number, text))
	}
	return nil
}

// CaughtApp is Caught for the messaging app.
type CaughtApp struct{ Caught }

// Send mails the values one template message would have carried.
func (c CaughtApp) Send(ctx context.Context, m templatemsg.Message) error {
	if err := m.Validate(); err != nil {
		return err
	}
	return c.mail(ctx, m.To, strings.Join(append([]string{m.Template}, m.Params...), "\n"))
}

var (
	_ sms.Sender         = Caught{}
	_ templatemsg.Sender = CaughtApp{}
)
