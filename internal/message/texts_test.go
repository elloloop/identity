package message

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
)

// tellingPhones is a project's channels to a phone. Each channel answers what the test says, and what it took is kept
// as one line of text.
type tellingPhones struct {
	channels []string
	whose    string
	broken   error            // what asking for the settings answers
	refuse   map[string]error // by channel
	hang     bool             // a channel answers only when the caller has gone
	asked    []string
}

func (p *tellingPhones) Channels(context.Context) ([]string, error) { return p.channels, p.broken }

func (p *tellingPhones) Whose(context.Context) (string, error) { return p.whose, p.broken }

func (p *tellingPhones) Text(ctx context.Context, to, from, body string) error {
	return p.take(ctx, bySMS, strings.Join([]string{to, from, body}, "|"))
}

func (p *tellingPhones) App(ctx context.Context, to, language, code string) error {
	return p.take(ctx, byApp, strings.Join([]string{to, language, code}, "|"))
}

func (p *tellingPhones) take(ctx context.Context, channel, what string) error {
	p.asked = append(p.asked, channel+": "+what)
	if p.hang {
		<-ctx.Done()
		return ctx.Err()
	}
	return p.refuse[channel]
}

// tellingLog returns a logger and what was written with it, at every level.
func tellingLog() (*zap.Logger, *observer.ObservedLogs) {
	core, lines := observer.New(zap.DebugLevel)
	return zap.New(core), lines
}

// tellingLines is everything a log holds, as one text.
func tellingLines(lines *observer.ObservedLogs) string {
	var all strings.Builder
	for _, line := range lines.All() {
		fmt.Fprintf(&all, "%s %s %v\n", line.Level, line.Message, line.ContextMap())
	}
	return all.String()
}

func TestSendText(t *testing.T) {
	t.Parallel()
	const number, code = "+15555550123", "482913"
	m := identity.Outgoing{ID: "m1", ProjectID: "one", Kind: "sign_in_code_text", ToAddress: number}
	d := identity.Drawn{From: "Acme", Text: "Your code is " + code, Language: "de"}
	bySMSFirst := "sms: " + number + "|Acme|Your code is " + code
	byAppNext := "message: " + number + "|de|" + code
	down := errors.New("the number " + number + " does not take " + code)

	for name, c := range map[string]struct {
		phones *tellingPhones
		code   string
		asked  []string
		err    error
		lines  int
	}{
		"the first takes it and the second is not asked": {
			phones: &tellingPhones{channels: []string{bySMS, byApp}}, code: code, asked: []string{bySMSFirst},
		},
		"the first refuses and the second takes it": {
			phones: &tellingPhones{channels: []string{bySMS, byApp}, refuse: map[string]error{bySMS: down}}, code: code,
			asked: []string{bySMSFirst, byAppNext}, lines: 1,
		},
		"the app first, where the project set it so": {
			phones: &tellingPhones{channels: []string{byApp, bySMS}}, code: code, asked: []string{byAppNext},
		},
		"both refuse": {
			phones: &tellingPhones{channels: []string{byApp, bySMS}, refuse: map[string]error{bySMS: down, byApp: errors.New("no")}}, code: code,
			asked: []string{byAppNext, bySMSFirst}, err: down, lines: 2,
		},
		"none is set": {phones: &tellingPhones{}, code: code, err: errNoChannel},
		"no code passes over the message app": {
			phones: &tellingPhones{channels: []string{byApp, bySMS}}, asked: []string{bySMSFirst},
		},
		"no code and nothing but the message app": {
			phones: &tellingPhones{channels: []string{byApp}}, err: errNoChannel,
		},
		"the first does not answer in time, and the second is not asked": {
			phones: &tellingPhones{channels: []string{bySMS, byApp}, refuse: map[string]error{bySMS: context.DeadlineExceeded}}, code: code,
			asked: []string{bySMSFirst}, err: context.DeadlineExceeded, lines: 1,
		},
		"the settings cannot be read": {phones: &tellingPhones{channels: []string{bySMS}, broken: down}, code: code, err: down},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			log, lines := tellingLog()
			s := New(Deps{Phones: c.phones, Log: log})
			err := s.sendText(t.Context(), m, d, c.code)
			if c.err == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, c.err)
			}
			assert.Equal(t, c.asked, c.phones.asked)
			assert.Equal(t, c.lines, lines.Len())
			assert.NotContains(t, tellingLines(lines), "5555550123", "no line has the number")
			assert.NotContains(t, tellingLines(lines), code, "no line has the code")
		})
	}

	t.Run("a channel there is none of", func(t *testing.T) {
		t.Parallel()
		s := New(Deps{Phones: &tellingPhones{channels: []string{"pigeon"}}, Log: zap.NewNop()})
		assert.ErrorContains(t, s.sendText(t.Context(), m, d, code), "pigeon")
	})
	t.Run("the caller has gone while the first thinks", func(t *testing.T) {
		t.Parallel()
		phones := &tellingPhones{channels: []string{bySMS, byApp}, hang: true}
		s := New(Deps{Phones: phones, Log: zap.NewNop()})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		require.ErrorIs(t, s.sendText(ctx, m, d, code), context.Canceled)
		assert.Equal(t, []string{bySMSFirst}, phones.asked)
	})
}

func TestTextsFrom(t *testing.T) {
	t.Parallel()
	broken := errors.New("the database is away")
	for name, c := range map[string]struct {
		phones *tellingPhones
		want   string
		err    error
	}{
		"the project's own": {phones: &tellingPhones{channels: []string{bySMS}, whose: FromProject}, want: FromProject},
		"the host's":        {phones: &tellingPhones{channels: []string{byApp}, whose: FromHost}, want: FromHost},
		"none":              {phones: &tellingPhones{whose: FromHost}, want: FromNone},
		"cannot be read":    {phones: &tellingPhones{whose: FromHost, broken: broken}, err: broken},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := New(Deps{Phones: c.phones}).TextsFrom(t.Context())
			require.ErrorIs(t, err, c.err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestScrub(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ words, want string }{
		"a reply that repeats the address": {words: "550 5.1.1 <alice@acme.example>: no such user", want: "550 5.1.1 <address>: no such user"},
		"two addresses":                    {words: "alice@acme.example, bob+x@beta.example refused", want: "<address>, <address> refused"},
		"in brackets and quotes":           {words: `(alice@acme.example) "bob@beta.example"`, want: `(<address>) "<address>"`},
		"a name in quotes":                 {words: `no "alice smith"@acme.example here`, want: "no <address> here"},
		"an apostrophe":                    {words: "no o'neill@acme.example", want: "no <address>"},
		"after a colon":                    {words: "rfc822;alice@acme.example", want: "rfc822;<address>"},
		"as in the address of a page":      {words: "GET /check?to=alice%40acme.example", want: "GET <address>"},
		"a number":                         {words: "to +1 (555) 555-0123: blocked", want: "to <number>: blocked"},
		"a number in one piece":            {words: "+15555550123 is no phone", want: "<number> is no phone"},
		"a number without its plus":        {words: "15555550123 is no phone", want: "<number> is no phone"},
		"codes stay":                       {words: "550 5.1.1 +12 3000", want: "550 5.1.1 +12 3000"},
		"a line break":                     {words: "550 no\r\n250 yes\x00", want: "550 no  250 yes "},
		"bytes that are no text":           {words: "no\xff such", want: "no such"},
		"longer than is kept":              {words: strings.Repeat("é", 600), want: strings.Repeat("é", scrubbedLength)},
		"empty":                            {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, scrub(c.words))
		})
	}
}

func TestSaidHoldsNoSecret(t *testing.T) {
	t.Parallel()
	got := said(errors.New("refused: code 482913 at https://acme.example/in?token=tok-1 for alice@acme.example"),
		map[string]string{"code": "482913", "link": "tok-1", "report_link": ""})
	assert.Equal(t, "refused: code <secret> at https://acme.example/in?token=<secret> for <address>", got)
}
