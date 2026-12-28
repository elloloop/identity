//go:build e2e || load

package ways

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// Letter is one mail or text as it arrived.
type Letter struct {
	// ID is what the relay reports by when it cannot deliver, and Kind which of the service's messages it is. A text has
	// neither, as a phone shows none.
	ID      string
	Kind    string
	To      string
	From    string
	ReplyTo string
	// Subject is the name of the template for a WhatsApp message.
	Subject  string
	Text     string
	HTML     string
	Language string
	Sent     int64
}

// Post is the mail relay of a product. It takes every mail and keeps it, unless a journey says otherwise.
type Post struct {
	w      *World
	manner *manner

	mu        sync.Mutex
	taken     []Letter
	slow      Span
	refuse    map[string]bool
	tries     int
	reporters map[string]Client
}

// Texts is what goes to phones: SMS, and WhatsApp where a template is used.
type Texts struct {
	w      *World
	manner *manner

	mu    sync.Mutex
	taken []Letter
}

func newPost(w *World) *Post {
	return &Post{w: w, manner: newManner(), refuse: map[string]bool{}, reporters: map[string]Client{}}
}

func newTexts(w *World) *Texts { return &Texts{w: w, manner: newManner()} }

// shortMessages and templates are Texts as the two senders the service knows.
type (
	shortMessages struct{ *Texts }
	templates     struct{ *Texts }
)

// Send takes one SMS.
func (s shortMessages) Send(ctx context.Context, m sms.Message) error { return s.takeShort(ctx, m) }

// Send takes one WhatsApp message.
func (s templates) Send(ctx context.Context, m templatemsg.Message) error {
	return s.takeTemplate(ctx, m)
}

// manner is how something that takes messages behaves. A journey may change it while a message waits.
type manner struct {
	changed *bell
	mu      sync.Mutex
	mood    Mood
}

func newManner() *manner { return &manner{changed: newBell()} }

func (m *manner) is(mood Mood) {
	m.mu.Lock()
	m.mood = mood
	m.mu.Unlock()
	m.changed.ring()
}

func (m *manner) now() Mood {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mood
}

// errBusy is what a relay says that may take the message later.
var errBusy = errors.New("451 4.3.0 try again later")

// meet does as the mood says, and returns nil for a message that is taken. One that hangs waits until the mood changes
// or whoever sends it gives up.
func (m *manner) meet(ctx context.Context) error {
	for {
		changed := m.changed.next()
		switch m.now() {
		case Failing:
			return errBusy
		case Gone:
			return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		case Hanging:
			select {
			case <-changed:
			case <-ctx.Done():
				return ctx.Err()
			}
		default:
			return nil
		}
	}
}

// Send takes one mail from the service. A mail that may never leave, whoever it is for, fails the test.
func (p *Post) Send(ctx context.Context, m email.Message) error {
	p.mu.Lock()
	p.tries++
	slow := p.slow
	p.mu.Unlock()
	if err := takeTime(ctx, slow); err != nil {
		return fmt.Errorf("%w: %w", email.ErrTransport, err)
	}
	if err := p.manner.meet(ctx); err != nil {
		return fmt.Errorf("%w: %w", email.ErrTransport, err)
	}
	if p.turnsDown(m.To) {
		refused := &textproto.Error{Code: 550, Msg: "5.1.1 no such mailbox"}
		return fmt.Errorf("%w: %w: RCPT TO: %w", email.ErrTransport, email.ErrNoMailbox, refused)
	}
	for _, fault := range faultsOf(m) {
		p.w.T.Errorf("a mail of the kind %q left the service %s", m.Kind, fault)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.taken = append(p.taken, Letter{
		ID: m.ID, Kind: m.Kind, To: m.To, From: m.From, ReplyTo: m.ReplyTo, Subject: m.Subject, Text: m.Text, HTML: m.HTML,
		Language: m.Language, Sent: p.w.Clock.Now().UnixMilli(),
	})
	if old := len(p.taken) - 1 - newestLetters; p.w.setup.working && old >= 0 {
		p.taken[old].Text, p.taken[old].HTML = "", ""
	}
	return nil
}

// takeTime lets real time go by, unless ctx ends first.
func takeTime(ctx context.Context, d Span) error {
	if d <= 0 {
		return nil
	}
	over := time.NewTimer(d)
	defer over.Stop()
	select {
	case <-over.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// placeholder is a value's name that was left in the words of a message.
var placeholder = regexp.MustCompile(`\{[a-z][a-z_]*\}`)

// faultsOf says what is wrong with a mail that must never leave as it is. It quotes no address and no word of it.
func faultsOf(m email.Message) []string {
	var faults []string
	for _, part := range []struct{ name, text string }{
		{"sender", m.From}, {"subject", m.Subject}, {"text", m.Text}, {"HTML", m.HTML},
	} {
		if strings.TrimSpace(part.text) == "" {
			faults = append(faults, "with an empty "+part.name)
		}
		if left := placeholder.FindString(part.text); left != "" {
			faults = append(faults, "with "+left+" left in its "+part.name)
		}
	}
	if err := m.Validate(); err != nil {
		faults = append(faults, "and is no mail: "+err.Error())
	}
	if identity.Kinds[m.Kind].Channel != "mail" {
		faults = append(faults, "and that is no kind of mail it sends")
	}
	return faults
}

// Is changes how the relay behaves from now on. Mail that hangs goes on as the new mood says.
func (p *Post) Is(m Mood) { p.manner.is(m) }

// Slow makes the relay take this long for every mail.
func (p *Post) Slow(d Span) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.slow = d
}

// Refuses makes the relay turn down every mail to one address for good.
func (p *Post) Refuses(address string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refuse[strings.ToLower(address)] = true
}

func (p *Post) turnsDown(address string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refuse[strings.ToLower(address)]
}

// To settles, and returns what an address got, oldest first. An empty address returns everything.
func (p *Post) To(address string) []Letter {
	p.w.T.Helper()
	p.w.Settle()
	return p.got(address)
}

// got is To as things are now: nobody settles for it.
func (p *Post) got(address string) []Letter {
	p.mu.Lock()
	defer p.mu.Unlock()
	return lettersTo(p.taken, address)
}

// lettersTo picks the letters to one address or number, whatever its case, or all of them for an empty one.
func lettersTo(taken []Letter, name string) []Letter {
	var letters []Letter
	for _, l := range taken {
		if name == "" || strings.EqualFold(l.To, name) {
			letters = append(letters, l)
		}
	}
	return letters
}

// Tries is how often the service asked the relay to send, whether it took the mail or not.
func (p *Post) Tries() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tries
}

// inbox is how much the relay had been given at one moment.
type inbox struct{ taken, tries int }

func (p *Post) soFar() inbox {
	p.mu.Lock()
	defer p.mu.Unlock()
	return inbox{len(p.taken), p.tries}
}

// backTo empties the mailboxes of what came after that moment, and does not count it as tried.
func (p *Post) backTo(then inbox) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.taken, p.tries = p.taken[:then.taken], then.tries
}

// Bounced reports, as the product's mail service does, that a letter did not arrive for good.
func (p *Post) Bounced(l Letter) {
	p.w.T.Helper()
	product := p.w.productOf(l)
	Do(p.w, p.reporter(product).ReportDelivery, &pb.ReportDeliveryRequest{
		ProjectId: product.ID, MessageId: l.ID, Outcome: pb.DeliveryOutcome_DELIVERY_OUTCOME_BOUNCED,
		Detail: "550 5.1.1 no such mailbox",
	})
}

// reporter is the mail service of a product, as it calls with its one credential.
func (p *Post) reporter(product *Product) Client {
	p.w.T.Helper()
	p.mu.Lock()
	known := p.reporters[product.ID]
	p.mu.Unlock()
	if known != nil {
		return known
	}
	made := product.Service("delivery_reporter")
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reporters[product.ID] = made
	return made
}

// longestText is how many characters one SMS holds.
const longestText = 160

// takeShort takes one SMS from the service. A text that needs two, or a code a phone would offer on any page though the
// product named its own, fails the test.
func (t *Texts) takeShort(ctx context.Context, m sms.Message) error {
	if err := t.manner.meet(ctx); err != nil {
		return fmt.Errorf("%w: %w", sms.ErrTransport, err)
	}
	if err := m.Validate(); err != nil {
		return err
	}
	// A text that names no sender comes from the number of the host's account.
	l := Letter{To: m.To, From: cmp.Or(m.From, hostNumber), Text: m.Body}
	if n := utf8.RuneCountInString(m.Body); n > longestText {
		t.w.T.Errorf("a text of %d characters left the service: one SMS holds %d", n, longestText)
	}
	if left := placeholder.FindString(m.Body); left != "" {
		t.w.T.Errorf("a text left the service with %s left in it", left)
	}
	if domain := t.w.productOf(l).shows().textDomain; domain != "" && !endsWithItsCode(m.Body, domain) {
		t.w.T.Errorf("a text with a code left the service without %q as the start of its last line", "@"+domain+" #")
	}
	t.keep(l)
	return nil
}

// endsWithItsCode says whether the last line of a text binds its code to a web address, as phones read it. A text
// without a code has nothing to bind.
func endsWithItsCode(text, domain string) bool {
	if len(codesIn(text)) == 0 {
		return true
	}
	last := strings.LastIndexByte(text, '\n') + 1
	return slices.ContainsFunc(codesIn(text[:last]), func(code string) bool { return text[last:] == "@"+domain+" #"+code })
}

// takeTemplate takes one WhatsApp message from the service. A template has its words in many languages, so one with a
// code that names none fails the test.
func (t *Texts) takeTemplate(ctx context.Context, m templatemsg.Message) error {
	if err := t.manner.meet(ctx); err != nil {
		return fmt.Errorf("%w: %w", templatemsg.ErrTransport, err)
	}
	if err := m.Validate(); err != nil {
		return err
	}
	text := strings.Join(m.Params, "\n")
	if m.Language == "" && len(codesIn(text)) > 0 {
		t.w.T.Errorf("the template %q left the service with a code and no language", m.Template)
	}
	t.keep(Letter{To: m.To, Subject: m.Template, Text: text, Language: m.Language})
	return nil
}

func (t *Texts) keep(l Letter) {
	l.Sent = t.w.Clock.Now().UnixMilli()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.taken = append(t.taken, l)
}

// Is changes how texts go from now on. A text that hangs goes on as the new mood says.
func (t *Texts) Is(m Mood) { t.manner.is(m) }

// To settles, and returns what a number got, oldest first. An empty number returns everything.
func (t *Texts) To(number string) []Letter {
	t.w.T.Helper()
	t.w.Settle()
	return t.got(number)
}

// got is To as things are now: nobody settles for it.
func (t *Texts) got(number string) []Letter {
	t.mu.Lock()
	defer t.mu.Unlock()
	return lettersTo(t.taken, number)
}

// codeDigits is how long every code is that the service sends.
const codeDigits = 6

var (
	runOfDigits = regexp.MustCompile(`[0-9]+`)
	webAddress  = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"]+`)
	hostInWords = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b`)
)

// codesIn are the different codes a person finds in a text. What stands in a web address is not read as one.
func codesIn(text string) []string {
	var codes []string
	for _, run := range runOfDigits.FindAllString(webAddress.ReplaceAllString(text, " "), -1) {
		if len(run) == codeDigits && !slices.Contains(codes, run) {
			codes = append(codes, run)
		}
	}
	return codes
}

// Code reads the code out of a letter as a person does: from what is shown, not from a field. Both parts of a mail must
// show the same one.
func (l Letter) Code(w *World) string {
	w.T.Helper()
	codes := codesIn(l.Text)
	if len(codes) != 1 {
		w.T.Fatalf("a letter of the kind %q must show one code, and shows %d different ones", l.Kind, len(codes))
	}
	if l.HTML != "" && !slices.Equal(codes, codesIn(l.shown(w).words)) {
		w.T.Fatalf("the HTML part of a letter of the kind %q does not show the code of its text part, and that alone", l.Kind)
	}
	w.secret("a code that was sent", codes[0])
	return codes[0]
}

// shownMail is what a person sees of the HTML part of a mail.
type shownMail struct {
	words string
	links []offered
}

// offered is a link as a person sees it: the words that offer it, and where it goes.
type offered struct{ words, href string }

// shown reads the HTML part of the letter.
func (l Letter) shown(w *World) shownMail {
	w.T.Helper()
	top, err := html.Parse(strings.NewReader(l.HTML))
	if err != nil {
		w.T.Fatalf("reading the HTML part of a letter of the kind %q: %v", l.Kind, err)
	}
	seen := shownMail{words: wordsIn(top)}
	for n := range top.Descendants() {
		if n.DataAtom != atom.A {
			continue
		}
		for _, a := range n.Attr {
			if a.Key == "href" && webAddress.MatchString(a.Val) {
				seen.links = append(seen.links, offered{words: strings.TrimSpace(wordsIn(n)), href: a.Val})
			}
		}
	}
	return seen
}

// wordsIn is the text inside a part of a page, each piece of it on a line of its own.
func wordsIn(part *html.Node) string {
	var words []string
	for n := range part.Descendants() {
		if n.Type == html.TextNode && n.Parent.DataAtom != atom.Style {
			words = append(words, n.Data)
		}
	}
	return strings.Join(words, "\n")
}

const (
	// footLine is the line before the foot of a mail's text part.
	footLine = "\n-- \n"
	// reportWords are what offers the link that says an invitation was not wanted.
	reportWords = "I did not expect this invitation"
)

// linksIn are the links of a text, each with the words before it on its line, or on the line above when it stands by
// itself.
func linksIn(text string) []offered {
	var links []offered
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		for _, at := range webAddress.FindAllStringIndex(line, -1) {
			words := strings.TrimSpace(line[:at[0]])
			if words == "" && i > 0 {
				words = strings.TrimSpace(lines[i-1])
			}
			links = append(links, offered{words: strings.TrimSuffix(words, ":"), href: line[at[0]:at[1]]})
		}
	}
	return links
}

// links returns the links of the text part and of the HTML part, without those that stand in the foot of both.
func (l Letter) links(w *World) (inText, inHTML []offered) {
	w.T.Helper()
	body, foot, _ := strings.Cut(l.Text, footLine)
	inText = linksIn(body)
	if l.HTML == "" {
		return inText, inText
	}
	below := linksIn(foot)
	inHTML = slices.DeleteFunc(l.shown(w).links, func(o offered) bool { return slices.Contains(below, o) })
	return inText, inHTML
}

// Link returns the one link a letter asks its reader to follow. It must go to the product's own address over TLS, and
// whatever offers it must name no other place.
func (l Letter) Link(w *World) string {
	w.T.Helper()
	return l.only(w, "to follow", func(o offered) bool { return o.words != reportWords })
}

// Report returns the link that says an invitation was not wanted.
func (l Letter) Report(w *World) string {
	w.T.Helper()
	return l.only(w, "to report the invitation", func(o offered) bool { return o.words == reportWords })
}

// only returns the one link of the letter that is meant, which both parts must have.
func (l Letter) only(w *World, use string, meant func(offered) bool) string {
	w.T.Helper()
	inText, inHTML := l.links(w)
	hrefs := func(links []offered) []string {
		var to []string
		for _, o := range links {
			if meant(o) && !slices.Contains(to, o.href) {
				to = append(to, o.href)
			}
		}
		return to
	}
	links := hrefs(inText)
	if len(links) != 1 {
		w.T.Fatalf("a letter of the kind %q must have one link %s, and has %d", l.Kind, use, len(links))
	}
	if !slices.Equal(links, hrefs(inHTML)) {
		w.T.Fatalf("the HTML part of a letter of the kind %q does not have the link %s of its text part, and that alone", l.Kind, use)
	}
	link, err := url.Parse(links[0])
	if err != nil {
		w.T.Fatalf("a letter of the kind %q has a link that is no address", l.Kind)
	}
	// The link in a test of a message is the example of the page that lists the messages, and opens nothing.
	if token := link.Query().Get("token"); token != "" && token != "example" {
		w.secret("the link of a mail", token)
	}
	if link.Scheme != "https" {
		w.T.Fatalf("a letter of the kind %q has a link over %s", l.Kind, link.Scheme)
	}
	if own := w.productOf(l).shows().linkHost; link.Host != own {
		w.T.Fatalf("a letter of the kind %q has a link to %s, and the product's links go to %q", l.Kind, link.Host, own)
	}
	for _, o := range slices.Concat(inText, inHTML) {
		if o.href != links[0] {
			continue
		}
		for _, named := range hostInWords.FindAllString(o.words, -1) {
			if !strings.EqualFold(named, link.Hostname()) {
				w.T.Fatalf("a letter of the kind %q has a link to %s whose words name %s", l.Kind, link.Host, named)
			}
		}
	}
	return links[0]
}
