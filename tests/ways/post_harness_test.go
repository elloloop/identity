//go:build e2e || load

package ways

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

const (
	postReader = "alice@acme.example"
	postNumber = "+15550101"
)

// postWorld is a World with a product that shows itself, a relay and phones, and no service.
func postWorld(t testing.TB) *World {
	w := &World{T: t, Clock: newClock(), Log: newLog(t)}
	h := &hosting{w: w}
	w.Product = &Product{w: w, host: h, ID: "p-1", Name: "Harbour", seen: looks{
		name: "Harbour", sender: "login@auth.harbour.example", linkHost: "app.harbour.example", textDomain: "app.harbour.example",
	}}
	h.takes(w.Product)
	w.Post, w.Texts = newPost(w), newTexts(w)
	return w
}

// postMail is a mail as the service sends it, but for one change.
func postMail(change func(*email.Message)) email.Message {
	m := email.Message{
		ID: "m-1", Kind: "sign_in_code", To: postReader, From: `"Harbour" <login@auth.harbour.example>`, Subject: "Your code",
		Text: "Your code is 418302.", HTML: "<p>Your code is <b>418302</b>.</p>", Language: "en",
	}
	if change != nil {
		change(&m)
	}
	return m
}

// postOver is a context whose time is over.
func postOver(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	return ctx
}

func TestTheRelayTakesOrRefuses(t *testing.T) {
	t.Parallel()
	t.Run("a mail is taken as it is", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		m := postMail(func(m *email.Message) { m.ReplyTo = "help@harbour.example" })
		require.NoError(t, w.Post.Send(t.Context(), m))
		assert.Equal(t, []Letter{{
			ID: m.ID, Kind: m.Kind, To: m.To, From: m.From, ReplyTo: m.ReplyTo, Subject: m.Subject, Text: m.Text, HTML: m.HTML,
			Language: m.Language, Sent: w.Clock.Now().UnixMilli(),
		}}, w.Post.To(postReader))
		assert.Equal(t, 1, w.Post.Tries())
	})
	for name, mood := range map[string]Mood{"one that is failing": Failing, "one that is gone": Gone} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := postWorld(t)
			w.Post.Is(mood)
			err := w.Post.Send(t.Context(), postMail(nil))
			require.ErrorIs(t, err, email.ErrTransport)
			require.NotErrorIs(t, err, email.ErrNoMailbox)
			assert.Empty(t, w.Post.To(""))
			assert.Equal(t, 1, w.Post.Tries())

			w.Post.Is(Well)
			require.NoError(t, w.Post.Send(t.Context(), postMail(nil)))
			assert.Len(t, w.Post.To(""), 1)
		})
	}
	t.Run("one that hangs keeps the mail until its sender gives up", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		w.Post.Is(Hanging)
		err := w.Post.Send(postOver(t), postMail(nil))
		require.ErrorIs(t, err, email.ErrTransport)
		require.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, w.Post.To(""))
	})
	t.Run("one that hangs takes the mail once it is well", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		w.Post.Is(Hanging)
		sent := make(chan error, 1)
		go func() { sent <- w.Post.Send(t.Context(), postMail(nil)) }()
		w.Post.Is(Well)
		require.NoError(t, <-sent)
		assert.Len(t, w.Post.To(""), 1)
	})
	t.Run("one address is turned down for good", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		w.Post.Refuses("Alice@acme.example")
		err := w.Post.Send(t.Context(), postMail(nil))
		require.ErrorIs(t, err, email.ErrNoMailbox)
		require.ErrorIs(t, err, email.ErrTransport)
		assert.NotContains(t, err.Error(), postReader)
		require.NoError(t, w.Post.Send(t.Context(), postMail(func(m *email.Message) { m.To = "bob@acme.example" })))
		assert.Len(t, w.Post.To(""), 1)
	})
	t.Run("a slow one takes its time", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		w.Post.Slow(time.Millisecond)
		before := time.Now()
		require.NoError(t, w.Post.Send(t.Context(), postMail(nil)))
		assert.GreaterOrEqual(t, time.Since(before), time.Millisecond)

		w.Post.Slow(time.Hour)
		require.ErrorIs(t, w.Post.Send(postOver(t), postMail(nil)), context.Canceled)
		assert.Len(t, w.Post.To(""), 1)
	})
	t.Run("what came after a moment can be forgotten", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		send := func(id string) {
			require.NoError(t, w.Post.Send(t.Context(), postMail(func(m *email.Message) { m.ID = id })))
		}
		send("m-1")
		then := w.Post.soFar()
		send("m-2")
		w.Post.backTo(then)
		send("m-3")
		letters := w.Post.To("")
		require.Len(t, letters, 2)
		assert.Equal(t, "m-1", letters[0].ID)
		assert.Equal(t, "m-3", letters[1].ID)
		assert.Equal(t, 2, w.Post.Tries())
	})

	for name, c := range map[string]struct {
		change func(*email.Message)
		says   string
	}{
		"an empty sender":          {func(m *email.Message) { m.From = "" }, "with an empty sender"},
		"an empty subject":         {func(m *email.Message) { m.Subject = " " }, "with an empty subject"},
		"no HTML part":             {func(m *email.Message) { m.HTML = "" }, "with an empty HTML"},
		"a placeholder left":       {func(m *email.Message) { m.Text = "Join {tenant}." }, "with {tenant} left in its text"},
		"no address":               {func(m *email.Message) { m.To = "alice" }, "and is no mail"},
		"a kind that is not sent":  {func(m *email.Message) { m.Kind = "greeting" }, "no kind of mail it sends"},
		"a kind that is of a text": {func(m *email.Message) { m.Kind = "sign_in_code_text" }, "no kind of mail it sends"},
	} {
		t.Run("a mail with "+name+" fails the test", func(t *testing.T) {
			t.Parallel()
			own := failing(t, func(own *worldT) {
				assert.NoError(own, postWorld(own).Post.Send(own.Context(), postMail(c.change)))
			})
			assert.Contains(t, own.told(), c.says)
			assert.NotContains(t, own.told(), postReader)
		})
	}
}

func TestToReturnsWhatAnAddressGot(t *testing.T) {
	t.Parallel()
	w := postWorld(t)
	for _, one := range []struct{ id, to string }{{"m-1", postReader}, {"m-2", "bob@acme.example"}, {"m-3", "Alice@ACME.example"}} {
		require.NoError(t, w.Post.Send(t.Context(), postMail(func(m *email.Message) { m.ID, m.To = one.id, one.to })))
	}
	for name, c := range map[string]struct {
		address string
		want    []string
	}{
		"nothing came":          {"carol@acme.example", nil},
		"two, in order":         {postReader, []string{"m-1", "m-3"}},
		"written with capitals": {"BOB@acme.example", []string{"m-2"}},
		"everything":            {"", []string{"m-1", "m-2", "m-3"}},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, l := range w.Post.To(c.address) {
				got = append(got, l.ID)
			}
			assert.Equal(t, c.want, got)
		})
	}
}

func TestBouncedReportsALetter(t *testing.T) {
	t.Parallel()
	w := New(t)
	w.Person(postReader).SignUp()
	letters := w.Post.To(postReader)
	require.NotEmpty(t, letters)
	sent := letters[0]
	reported := func(id string) int { return w.Log.Count("message_reported", "message_id", id) }

	w.Post.Bounced(sent)
	assert.Equal(t, 1, reported(sent.ID))

	w.Post.Bounced(sent) // Relays repeat their reports, and one counts.
	assert.Equal(t, 1, reported(sent.ID))

	nobodys := sent
	nobodys.ID = "nobody-sent-this"
	w.Post.Bounced(nobodys)
	assert.Zero(t, reported(nobodys.ID))
}

func TestATextFitsAndEndsWithItsCode(t *testing.T) {
	t.Parallel()
	const bound = "Harbour code: 418302\n\n@app.harbour.example #418302"
	for name, c := range map[string]struct {
		body string
		mood Mood
		says string
		kept int
	}{
		"a text with a code":                 {body: bound, kept: 1},
		"a text without one":                 {body: "Harbour: a passkey was added.", kept: 1},
		"a text of 160 characters":           {body: strings.Repeat("ä", 160), kept: 1},
		"a text of 161 characters":           {body: strings.Repeat("ä", 161), says: "161 characters", kept: 1},
		"a code without its last line":       {body: "Harbour code: 418302", says: "@app.harbour.example #", kept: 1},
		"a last line with another code":      {body: strings.Replace(bound, "#418302", "#418303", 1), says: "@app.harbour.example #", kept: 1},
		"a last line for another address":    {body: strings.Replace(bound, "@app.", "@www.", 1), says: "@app.harbour.example #", kept: 1},
		"a placeholder left":                 {body: "Harbour code: {code}", says: "{code}", kept: 1},
		"a text while no message goes":       {body: bound, mood: Failing},
		"a text while nobody is there":       {body: bound, mood: Gone},
		"a wrong text while no message goes": {body: "Harbour code: 418302", mood: Failing},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var err error
			var kept []Letter
			own := failing(t, func(own *worldT) {
				w := postWorld(own)
				w.Texts.Is(c.mood)
				err = shortMessages{w.Texts}.Send(own.Context(), sms.Message{To: postNumber, From: "Harbour", Body: c.body})
				kept = w.Texts.To(postNumber)
			})
			if c.mood == Well {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, sms.ErrTransport)
			}
			assert.Len(t, kept, c.kept)
			if c.says == "" {
				assert.Empty(t, own.told())
			} else {
				assert.Contains(t, own.told(), c.says)
			}
		})
	}
	t.Run("one that is no message is refused", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		require.ErrorIs(t, shortMessages{w.Texts}.Send(t.Context(), sms.Message{To: "alice", Body: bound}), sms.ErrInvalidMessage)
		assert.Empty(t, w.Texts.To(""))
	})
}

func TestATemplateCarriesItsCode(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		language string
		params   []string
		mood     Mood
		says     string
		kept     int
	}{
		"with a language":                    {language: "de", params: []string{"418302"}, kept: 1},
		"without a language":                 {params: []string{"418302"}, says: "no language", kept: 1},
		"without a language and without one": {params: []string{"Harbour"}, kept: 1},
		"while no message goes":              {language: "de", params: []string{"418302"}, mood: Failing},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var err error
			var kept []Letter
			own := failing(t, func(own *worldT) {
				w := postWorld(own)
				w.Texts.Is(c.mood)
				err = templates{w.Texts}.Send(own.Context(), templatemsg.Message{
					To: postNumber, Template: "sign_in", Language: c.language, Params: c.params,
				})
				kept = w.Texts.To(postNumber)
			})
			if c.mood == Well {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, templatemsg.ErrTransport)
			}
			require.Len(t, kept, c.kept)
			for _, l := range kept {
				assert.Equal(t, "sign_in", l.Subject)
				assert.Equal(t, c.language, l.Language)
				assert.Equal(t, c.params, strings.Split(l.Text, "\n"))
			}
			if c.says == "" {
				assert.Empty(t, own.told())
			} else {
				assert.Contains(t, own.told(), c.says)
			}
		})
	}
	t.Run("one that is no message is refused", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		require.ErrorIs(t, templates{w.Texts}.Send(t.Context(), templatemsg.Message{To: postNumber}), templatemsg.ErrInvalidMessage)
		assert.Empty(t, w.Texts.To(""))
	})
}

func TestToReturnsWhatANumberGot(t *testing.T) {
	t.Parallel()
	w := postWorld(t)
	send := func(to, body string) {
		require.NoError(t, shortMessages{w.Texts}.Send(t.Context(), sms.Message{To: to, Body: body}))
	}
	send(postNumber, "first")
	send("+15550102", "second")
	send(postNumber, "third")
	for name, c := range map[string]struct {
		number string
		want   []string
	}{
		"nothing came":  {"+15550103", nil},
		"two, in order": {postNumber, []string{"first", "third"}},
		"everything":    {"", []string{"first", "second", "third"}},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, l := range w.Texts.To(c.number) {
				got = append(got, l.Text)
			}
			assert.Equal(t, c.want, got)
		})
	}
}

func TestCodeIsReadFromWhatIsShown(t *testing.T) {
	t.Parallel()
	const styled = `<style>p { color: #418309 }</style><p>Your code is <b>418302</b>. It is good for 10 minutes.</p>`
	for name, c := range map[string]struct {
		text, html string
		says       string
	}{
		"in a mail":                       {text: "Your code is 418302. It is good for 10 minutes.", html: styled},
		"in a text":                       {text: "Harbour code: 418302\n\n@app.harbour.example #418302"},
		"beside a link with a number":     {text: "Your code is 418302.\nhttps://app.harbour.example/in/999999"},
		"none":                            {text: "Your account was closed.", says: "shows 0 different ones"},
		"two that differ":                 {text: "Your code is 418302 or 418303.", says: "shows 2 different ones"},
		"the parts disagree":              {text: "Your code is 418302.", html: "<p>Your code is 418303.</p>", says: "does not show the code"},
		"the HTML part shows another too": {text: "Your code is 418302.", html: "<p>418302 418303</p>", says: "does not show the code"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var read string
			var secrets []secretOf
			own := failing(t, func(own *worldT) {
				w := postWorld(own)
				read = Letter{Kind: "sign_in_code", Text: c.text, HTML: c.html}.Code(w)
				secrets = w.secrets
			})
			if c.says != "" {
				assert.Contains(t, own.told(), c.says)
				assert.NotContains(t, own.told(), "418302")
				return
			}
			assert.Empty(t, own.told())
			assert.Equal(t, "418302", read)
			assert.Equal(t, []secretOf{{"a code that was sent", "418302"}}, secrets)
		})
	}
}

// postInvitation is an invitation as it arrives, whose link to follow is offered by these words.
func postInvitation(words, link string) Letter {
	const report = "https://app.harbour.example/report?token=report-token"
	return Letter{
		Kind: "invitation", From: `"Harbour" <login@auth.harbour.example>`,
		Text: "Bob invited you to Acme.\n\n" + words + ":\n" + link + "\n\n" + reportWords + ":\n" + report +
			footLine + "Harbour\nhttps://www.harbour.example/privacy",
		HTML: `<p>Bob invited you to Acme.</p><p><a href="` + link + `">` + words + `</a></p>` +
			`<p><a href="` + report + `">` + reportWords + `</a></p>` +
			`<p>Harbour <a href="https://www.harbour.example/privacy">Harbour</a> <a href="mailto:help@harbour.example">Help</a></p>`,
	}
}

func TestLinkIsTheOneToFollow(t *testing.T) {
	t.Parallel()
	const link = "https://app.harbour.example/join?token=join-token"
	one := Letter{Text: "Set a password: " + link, HTML: `<a href="` + link + `">Set a password</a>`}
	for name, c := range map[string]struct {
		letter Letter
		says   string
	}{
		"the only link":                       {letter: one},
		"a letter without an HTML part":       {letter: Letter{Text: one.Text}},
		"an invitation, which has two":        {letter: postInvitation("Join Acme", link)},
		"words that name where it goes":       {letter: postInvitation("Join at app.harbour.example", link)},
		"a link to another host":              {letter: postInvitation("Join Acme", "https://harbour.test.example/join"), says: "has a link to harbour.test.example"},
		"a link that is not over TLS":         {letter: Letter{Text: "Join: http://app.harbour.example/join"}, says: "a link over http"},
		"words that name another place":       {letter: postInvitation("Join at www.acme.example", link), says: "whose words name www.acme.example"},
		"none":                                {letter: Letter{Text: "Your account was closed."}, says: "must have one link to follow, and has 0"},
		"two that differ":                     {letter: Letter{Text: link + "\n" + link + "2"}, says: "must have one link to follow, and has 2"},
		"an HTML part that goes to elsewhere": {letter: Letter{Text: one.Text, HTML: strings.ReplaceAll(one.HTML, "join?", "leave?")}, says: "does not have the link to follow of its text part"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var read string
			own := failing(t, func(own *worldT) { read = c.letter.Link(postWorld(own)) })
			if c.says != "" {
				assert.Contains(t, own.told(), c.says)
				assert.NotContains(t, own.told(), "join-token")
				return
			}
			assert.Empty(t, own.told())
			assert.Equal(t, link, read)
		})
	}
}

func TestReportFindsTheOtherLink(t *testing.T) {
	t.Parallel()
	t.Run("an invitation", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		l := postInvitation("Join Acme", "https://app.harbour.example/join?token=join-token")
		assert.Equal(t, "https://app.harbour.example/report?token=report-token", l.Report(w))
		assert.Equal(t, []secretOf{{"the link of a mail", "report-token"}}, w.secrets)
	})
	t.Run("another kind has none", func(t *testing.T) {
		t.Parallel()
		own := failing(t, func(own *worldT) {
			Letter{Kind: "reset_password", Text: "Set a password: https://app.harbour.example/reset?token=reset-token"}.Report(postWorld(own))
		})
		assert.Contains(t, own.told(), "must have one link to report the invitation, and has 0")
	})
}
