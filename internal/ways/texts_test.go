package ways

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

const codesBody = "123456 is your code for Acme."

func TestTextsChannels(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		channels []Channel
		want     []string
	}{
		"two in order":  {[]Channel{{Name: "message"}, {Name: "sms"}}, []string{"message", "sms"}},
		"one is set up": {[]Channel{{Name: "sms"}}, []string{"sms"}},
		"none":          {nil, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := Texts{&codesSenders{channels: c.channels}}.Channels(t.Context())
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("the settings cannot be read", func(t *testing.T) {
		t.Parallel()
		_, err := Texts{&codesSenders{err: errCodesDown}}.Channels(t.Context())
		require.ErrorIs(t, err, errCodesDown)
	})
}

func TestTextsText(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ to, from, want string }{
		"a name":                              {"+33639980012", "Acme", "Acme"},
		"none":                                {"+33639980012", "", ""},
		"a name to a country that takes none": {codesNumber, "Acme", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			senders := &codesSenders{}
			require.NoError(t, Texts{senders}.Text(t.Context(), c.to, c.from, codesBody))
			assert.Equal(t, []sms.Message{{To: c.to, From: c.want, Body: codesBody}}, senders.carrier.texts)
		})
	}

	t.Run("the sender refuses", func(t *testing.T) {
		t.Parallel()
		senders := &codesSenders{}
		senders.carrier.err = fmt.Errorf("%w: status 400: no route to %s for %q", sms.ErrTransport, codesNumber, codesBody)

		err := Texts{senders}.Text(t.Context(), codesNumber, "", codesBody)

		require.ErrorIs(t, err, sms.ErrTransport)
		assert.Contains(t, err.Error(), "sending the text by SMS")
		assert.Contains(t, err.Error(), "status 400")
		assert.NotContains(t, err.Error(), "15550100")
		assert.NotContains(t, err.Error(), "123456")
	})

	t.Run("the project's own secret cannot be opened", func(t *testing.T) {
		t.Parallel()
		senders := &codesSenders{err: errCodesDown}

		err := Texts{senders}.Text(t.Context(), codesNumber, "", codesBody)

		require.ErrorIs(t, err, errCodesDown)
		assert.NotContains(t, err.Error(), "15550100")
		assert.Empty(t, senders.carrier.texts)
	})
}

func TestTakesName(t *testing.T) {
	t.Parallel()

	for number, want := range map[string]bool{
		"+33639980012":  true,
		"+880171234567": true,
		codesNumber:     false,
		"+447700900123": false,
		"+61491570006":  false,
		"+919999900000": false,
		"+886912345678": false,
		"":              true,
	} {
		assert.Equal(t, want, takesName(number), number)
	}
}

func TestTextsApp(t *testing.T) {
	t.Parallel()

	t.Run("the language the settings name", func(t *testing.T) {
		t.Parallel()
		senders := &codesSenders{template: "sign_in", language: "en_GB"}
		require.NoError(t, Texts{senders}.App(t.Context(), codesNumber, "de", "123456"))
		assert.Equal(t, []templatemsg.Message{
			{To: codesNumber, Template: "sign_in", Language: "en_GB", Params: []string{"123456"}},
		}, senders.app.texts)
	})

	t.Run("the reader's where they name none", func(t *testing.T) {
		t.Parallel()
		senders := &codesSenders{template: "sign_in"}
		require.NoError(t, Texts{senders}.App(t.Context(), codesNumber, "de", "123456"))
		assert.Equal(t, "de", senders.app.texts[0].Language)
	})

	t.Run("the sender refuses", func(t *testing.T) {
		t.Parallel()
		senders := &codesSenders{template: "sign_in"}
		senders.app.err = fmt.Errorf("%w: status 400: %s cannot get 123456", templatemsg.ErrTransport, codesNumber)

		err := Texts{senders}.App(t.Context(), codesNumber, "de", "123456")

		require.ErrorIs(t, err, templatemsg.ErrTransport)
		assert.Contains(t, err.Error(), "sending the code by the messaging app")
		assert.NotContains(t, err.Error(), "15550100")
		assert.NotContains(t, err.Error(), "123456")
	})

	t.Run("the project's own secret cannot be opened", func(t *testing.T) {
		t.Parallel()
		senders := &codesSenders{err: errCodesDown}
		require.ErrorIs(t, Texts{senders}.App(t.Context(), codesNumber, "de", "123456"), errCodesDown)
		assert.Empty(t, senders.app.texts)
	})
}

func TestWithout(t *testing.T) {
	t.Parallel()

	said := errors.New("15550100 and +15550100 did not get 123456")

	err := without(said, "+15550100", "123456")
	require.ErrorIs(t, err, said)
	assert.Equal(t, "••• and ••• did not get •••", err.Error())
	assert.Equal(t, said.Error(), without(said, "", "").Error(), "nothing to take out")
}

func TestTextsWhose(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		channels []Channel
		want     string
	}{
		"the project's":                    {[]Channel{{Name: "sms", Whose: FromProject}}, FromProject},
		"the server's":                     {[]Channel{{Name: "sms", Whose: FromHost}}, FromHost},
		"its own, and the server's second": {[]Channel{{Name: "message", Whose: FromProject}, {Name: "sms", Whose: FromHost}}, FromProject},
		"none":                             {nil, FromNone},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := Texts{&codesSenders{channels: c.channels}}.Whose(t.Context())
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("the settings cannot be read", func(t *testing.T) {
		t.Parallel()
		_, err := Texts{&codesSenders{err: errCodesDown}}.Whose(t.Context())
		require.ErrorIs(t, err, errCodesDown)
	})
}

func TestCaughtSend(t *testing.T) {
	t.Parallel()

	t.Run("a number becomes its address", func(t *testing.T) {
		t.Parallel()
		catcher := &codesCatcher{}
		require.NoError(t, Caught{Mail: catcher, From: codesFrom}.Send(t.Context(), sms.Message{To: codesNumber, Body: codesBody}))
		require.Len(t, catcher.mails, 1)
		assert.Equal(t, email.Message{
			To: "15550100@text.localhost", From: codesFrom, Subject: "Text to " + codesNumber, Text: codesBody,
		}, catcher.mails[0])
		assert.NoError(t, catcher.mails[0].Validate(), "a transport takes it")
	})

	t.Run("what is no text is refused", func(t *testing.T) {
		t.Parallel()
		for name, m := range map[string]sms.Message{
			"no words":              {To: codesNumber},
			"no number":             {Body: codesBody},
			"no country in front":   {To: "15550100", Body: codesBody},
			"an address, no number": {To: "15550100@acme.example", Body: codesBody},
		} {
			catcher := &codesCatcher{}
			err := Caught{Mail: catcher, From: codesFrom}.Send(t.Context(), m)
			require.ErrorIs(t, err, sms.ErrInvalidMessage, name)
			assert.NotContains(t, err.Error(), "15550100", name)
			assert.Empty(t, catcher.mails, name)
		}
	})

	t.Run("the transport fails", func(t *testing.T) {
		t.Parallel()
		catcher := &codesCatcher{err: fmt.Errorf("no mailbox 15550100%s: %w", caughtAt, errCodesDown)}
		err := Caught{Mail: catcher, From: codesFrom}.Send(t.Context(), sms.Message{To: codesNumber, Body: codesBody})
		require.ErrorIs(t, err, errCodesDown)
		assert.NotContains(t, err.Error(), "15550100")
	})
}

func TestCaughtAppSend(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		params []string
		want   string
	}{
		"one value": {[]string{"123456"}, "sign_in\n123456"},
		"two":       {[]string{"Acme", "123456"}, "sign_in\nAcme\n123456"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			catcher := &codesCatcher{}
			err := CaughtApp{Caught{Mail: catcher, From: codesFrom}}.Send(t.Context(), templatemsg.Message{
				To: codesNumber, Template: "sign_in", Language: "en", Params: c.params,
			})
			require.NoError(t, err)
			require.Len(t, catcher.mails, 1)
			assert.Equal(t, "15550100@text.localhost", catcher.mails[0].To)
			assert.Equal(t, c.want, catcher.mails[0].Text)
		})
	}

	t.Run("no template", func(t *testing.T) {
		t.Parallel()
		catcher := &codesCatcher{}
		err := CaughtApp{Caught{Mail: catcher, From: codesFrom}}.Send(t.Context(), templatemsg.Message{To: codesNumber, Params: []string{"123456"}})
		require.ErrorIs(t, err, templatemsg.ErrInvalidMessage)
		assert.Empty(t, catcher.mails)
	})
}
