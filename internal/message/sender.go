package message

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"golang.org/x/net/publicsuffix"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// The records a sender's domain is checked for.
const (
	recordOwnership = "ownership"
	recordSPF       = "spf"
	recordDKIM      = "dkim"
	recordDMARC     = "dmarc"
)

const (
	// hostLook is the source of a look that shows the server's values for whatever the project leaves empty.
	hostLook = "host_default"
	// lookupsHave is the time all lookups of one check have together.
	lookupsHave = 10 * time.Second
	// recordBytes is the longest record that counts. No record of these four needs more.
	recordBytes = 4096
)

// errNoAnswer is a name server that gave no answer. It says nothing of the domain, so what was known of it stays.
var errNoAnswer = errors.New("a name server gave no answer")

// Finding is what one record of a sender's domain says. Wanted is what to publish, ready to copy: the name, a space
// and the value. Found is what is there now, and empty where nothing is.
type Finding struct {
	Record string `json:"record"`
	OK     bool   `json:"ok"`
	Found  string `json:"found"`
	Wanted string `json:"wanted"`
}

// Sender is the address a project wants its mail to leave under, and what mailboxes would say to it.
type Sender struct {
	Address     string
	Name        string
	ReplyTo     string
	State       string // SenderReady, SenderNotReady or SenderNone
	UsedNow     string // whose address mail leaves under today: FromProject, FromHost or FromNone
	Findings    []Finding
	CheckedAtMs int64
}

// senderNow says which address mail leaves under and whose it is. A project's own is used only from the moment
// mailboxes will take it. Until then the server's own carries its mail, as one project's setting that is not ready must
// not stop its people from signing in. The server's is also that of a project in the host's look that names none. A
// project in a look of its own that names none has no address, and nothing is sent.
//
// hostFrom is the server's address, and empty where the server has no relay of its own: no other may send under it.
func senderNow(look identity.ProjectLook, state, route, hostFrom string) (address, whose string) {
	switch {
	case route == FromNone:
		return "", FromNone
	case look.SenderAddress != "" && state == SenderReady:
		return look.SenderAddress, FromProject
	case hostFrom != "" && (look.SenderAddress != "" || look.Source == hostLook && route == FromHost):
		return hostFrom, FromHost
	default:
		return "", FromNone
	}
}

// oneMailbox says whether a text is the address of one mailbox and nothing else. A list of addresses would pass for the
// domain of its last one and go out under all of them.
func oneMailbox(address string) bool {
	parsed, err := mail.ParseAddress(address)
	_, is := emailaddr.Mailbox(address)
	return err == nil && parsed.Address == address && is
}

// InUse says which address the project's mail leaves under now, and whose it is. It is asked for each message and not
// kept in memory, as a domain that no longer passes must stop at once.
func (s *Service) InUse(ctx context.Context) (address, whose string, err error) {
	route, err := s.Mail.Route(ctx)
	if err != nil {
		return "", "", fmt.Errorf("asking whose relay carries the mail: %w", err)
	}
	project := identity.ProjectOf(ctx)
	state := SenderNone
	if named := s.namedSender(project.Look); oneMailbox(named) {
		d, err := s.Senders.Of(ctx, project.ID, domainOf(named))
		if err != nil {
			return "", "", fmt.Errorf("reading whether a sender is ready: %w", err)
		}
		if d != nil {
			passed, err := lookedUpFor(*d, route)
			if err != nil {
				return "", "", err
			}
			if passed {
				state = d.State
			}
		}
	}
	hostFrom := ""
	if s.Relay.Delivers {
		hostFrom = s.Relay.From
	}
	address, whose = senderNow(project.Look, state, route, hostFrom)
	return address, whose, nil
}

// lookedUpFor says whether the last check of a domain asked for everything the relay in use needs. A project's own
// relay needs less than the host's, so one that moves to the host's is looked up again before its mail leaves there
// under its own address: mailboxes would send that mail back, and its readers would count as gone.
func lookedUpFor(d identity.SenderDomain, route string) (bool, error) {
	if route != FromHost {
		return true, nil
	}
	findings, err := findingsOf(d)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(findings, func(f Finding) bool { return f.Record == recordSPF }), nil
}

// findingsOf reads what the last check of a domain found.
func findingsOf(d identity.SenderDomain) ([]Finding, error) {
	var findings []Finding
	if err := json.Unmarshal(d.Findings, &findings); err != nil {
		return nil, fmt.Errorf("reading what a check of a sender found: %w", err)
	}
	return findings, nil
}

// isOld says whether a domain is to be looked up again: it never was, not for the relay in use, or that long ago.
func (s *Service) isOld(ctx context.Context, d *identity.SenderDomain, after time.Duration) (bool, error) {
	if d == nil || s.now()-d.CheckedAtMs >= after.Milliseconds() {
		return true, nil
	}
	route, err := s.Mail.Route(ctx)
	if err != nil {
		return false, fmt.Errorf("asking whose relay carries the mail: %w", err)
	}
	passed, err := lookedUpFor(*d, route)
	return !passed, err
}

// namedSender is the address the project named for itself, or empty. In the host's look the server's own address is
// shown where the project named none, and that one is nothing for the project to look after.
func (s *Service) namedSender(look identity.ProjectLook) string {
	if look.Source == hostLook && strings.EqualFold(look.SenderAddress, s.Relay.From) {
		return ""
	}
	return look.SenderAddress
}

// CheckSender looks up the records of the project's own sender and says which are missing, with what to publish. It
// asks at most once a minute, and in between answers what it found last.
func (s *Service) CheckSender(ctx context.Context, projectID string) (Sender, error) {
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return Sender{}, err
	}
	project := identity.ProjectOf(ctx)
	named := s.namedSender(project.Look)
	if named == "" {
		_, whose, err := s.InUse(ctx)
		return Sender{State: SenderNone, UsedNow: whose}, err
	}

	d, err := s.Senders.Of(ctx, project.ID, domainOf(named))
	if err != nil {
		return Sender{}, fmt.Errorf("reading what is known of a sender: %w", err)
	}
	old, err := s.isOld(ctx, d, lookAgain)
	if err != nil {
		return Sender{}, err
	}
	if old {
		found, err := s.check(ctx, domainOf(named))
		if errors.Is(err, errNoAnswer) {
			return Sender{}, identity.Refuse(connect.CodeUnavailable, refusal.SenderLookupFailed,
				"The records of the sender's domain could not be looked up just now. Try again in a minute.")
		}
		if err != nil {
			return Sender{}, err
		}
		d = &found
	}

	sender := Sender{
		Address: named, Name: project.Look.SenderName, ReplyTo: project.Look.ReplyTo, State: d.State, CheckedAtMs: d.CheckedAtMs,
	}
	if sender.Findings, err = findingsOf(*d); err != nil {
		return Sender{}, err
	}
	_, sender.UsedNow, err = s.InUse(ctx)
	return sender, err
}

// check looks the domain up, keeps what it found, and tells the product once when a domain that passed no longer does.
// It waits for name servers, so it is never called in a transaction. Where one gives no answer the error is
// errNoAnswer, and nothing is kept.
func (s *Service) check(ctx context.Context, domain string) (identity.SenderDomain, error) {
	route, err := s.Mail.Route(ctx)
	if err != nil {
		return identity.SenderDomain{}, fmt.Errorf("asking whose relay carries the mail: %w", err)
	}
	// The time of a check is when it began: of two at once, the one that asked later knows better.
	d := identity.SenderDomain{ProjectID: identity.ProjectOf(ctx).ID, Domain: domain, State: SenderReady, CheckedAtMs: s.now()}
	findings, err := s.records(ctx, domain, route)
	if err != nil {
		return identity.SenderDomain{}, err
	}
	var failed []string
	for _, f := range findings {
		if !f.OK {
			failed = append(failed, f.Record)
			d.State = SenderNotReady
		}
	}
	if d.Findings, err = json.Marshal(findings); err != nil {
		return identity.SenderDomain{}, fmt.Errorf("writing what a check of a sender found: %w", err)
	}

	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		before, err := s.Senders.Save(ctx, d)
		if err != nil {
			return fmt.Errorf("keeping what a check of a sender found: %w", err)
		}
		if before == d.State {
			return nil
		}
		if d.State == SenderReady {
			store.After(ctx, func(ctx context.Context) {
				observability.LoggerFor(ctx, s.Log).Info("sender_ready", zap.String("project_id", d.ProjectID))
			})
			return nil
		}
		if before != SenderReady {
			return nil
		}
		// Whoever listens asks CheckSender for the rest, so the event names neither the address nor its domain.
		if err := s.Events.Write(ctx, identity.Event{Type: "sender.not_ready"}); err != nil {
			return fmt.Errorf("writing the event of a sender that is not ready: %w", err)
		}
		store.After(ctx, func(ctx context.Context) {
			observability.LoggerFor(ctx, s.Log).Warn("sender_not_ready",
				zap.String("project_id", d.ProjectID), zap.Strings("failed", failed))
		})
		return nil
	})
	if err != nil {
		return identity.SenderDomain{}, err
	}
	return d, nil
}

// records looks up what makes mailboxes take mail from a domain. For the host's relay all four records are asked for,
// as the server knows what that relay signs with. For a relay of the project's own only the ownership and DMARC are:
// how it signs is between the project and it.
func (s *Service) records(ctx context.Context, domain, route string) ([]Finding, error) {
	owns, record, err := s.Domains.Proves(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("asking whether a domain is the project's: %w", err)
	}
	findings := []Finding{{Record: recordOwnership, OK: owns, Wanted: record}}
	if owns {
		findings[0].Found = record
	}

	ctx, cancel := context.WithTimeout(ctx, lookupsHave)
	defer cancel()
	if route == FromHost {
		relay, err := s.relayRecords(ctx, domain)
		if err != nil {
			return nil, err
		}
		findings = append(findings, relay...)
	}
	policy, err := s.policyRecord(ctx, domain)
	if err != nil {
		return nil, err
	}
	findings = append(findings, policy)
	for i, f := range findings {
		findings[i].OK = f.OK && len(f.Found) <= recordBytes
	}
	return findings, nil
}

// relayRecords looks up what lets the host's relay send for a domain: SPF, and DKIM for each of its keys. Where the
// server's settings do not say what to publish, nothing can pass, and there is nothing to copy.
func (s *Service) relayRecords(ctx context.Context, domain string) ([]Finding, error) {
	findings := []Finding{{Record: recordSPF}}
	if s.Relay.Include != "" {
		found, err := s.textsOf(ctx, domain)
		if err != nil {
			return nil, err
		}
		findings[0] = spfFinding(domain, found, s.Relay.Include)
	}
	if len(s.Relay.Keys) == 0 {
		return append(findings, Finding{Record: recordDKIM}), nil
	}
	for _, key := range s.Relay.Keys {
		name := key.Name + "." + domain
		found, err := s.textsOf(ctx, name)
		if err != nil {
			return nil, err
		}
		relays, err := s.textsOf(ctx, key.Target)
		if err != nil {
			return nil, err
		}
		findings = append(findings, dkimFinding(name, found, key.Target, relays))
	}
	return findings, nil
}

// policyRecord looks up DMARC. A domain without a policy of its own has that of its organisational domain, as
// mailboxes read it.
func (s *Service) policyRecord(ctx context.Context, domain string) (Finding, error) {
	found, err := s.textsOf(ctx, "_dmarc."+domain)
	if err != nil {
		return Finding{}, err
	}
	above := organisationOf(domain)
	if above == domain || len(policiesIn(found)) > 0 {
		return dmarcFinding(domain, found), nil
	}
	inherited, err := s.textsOf(ctx, "_dmarc."+above)
	if err != nil {
		return Finding{}, err
	}
	if len(policiesIn(inherited)) > 0 {
		return dmarcFinding(above, inherited), nil
	}
	return dmarcFinding(domain, found), nil
}

// organisationOf is the domain somebody registered: acme.example for mail.acme.example. A name that nobody can register
// is its own.
func organisationOf(domain string) string {
	registered, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return domain
	}
	return registered
}

// textsOf returns the text records of a name, and none where there is no such name or it has none. Each is cut a
// little above recordBytes, so that one that is too long still shows as such.
func (s *Service) textsOf(ctx context.Context, name string) ([]string, error) {
	found, err := s.Zone.LookupTXT(ctx, name)
	var dns *net.DNSError
	switch {
	case errors.As(err, &dns) && dns.IsNotFound:
		return nil, nil
	case dns != nil:
		// The whole error names the domain and the server that was asked.
		return nil, fmt.Errorf("%w: %s", errNoAnswer, dns.Err)
	case err != nil:
		return nil, fmt.Errorf("%w: %w", errNoAnswer, err)
	}
	texts := make([]string, len(found))
	for i, text := range found {
		texts[i] = cut(text, recordBytes+utf8.UTFMax)
	}
	return texts, nil
}

// spfFinding says whether a domain lets the relay send for it. Of two SPF records mailboxes take neither, and one that
// lets everybody send protects nothing. An include behind another include is not followed.
func spfFinding(domain string, found []string, include string) Finding {
	const version = "v=spf1"
	var published []string
	for _, text := range found {
		if first, _, _ := strings.Cut(text, " "); strings.EqualFold(first, version) {
			published = append(published, text)
		}
	}
	f := Finding{Record: recordSPF, Found: strings.Join(published, "\n")}
	if len(published) != 1 {
		f.Wanted = domain + " " + version + " include:" + include + " ~all"
		return f
	}
	terms := strings.Fields(published[0])[1:]
	if letsSend(terms, include) {
		f.OK, f.Wanted = true, domain+" "+published[0]
		return f
	}
	f.Wanted = strings.Join(append([]string{domain, version}, withInclude(terms, include)...), " ")
	return f
}

// letsSend reads the terms of an SPF record in their order, as a mailbox does. What is behind "all" is never reached.
func letsSend(terms []string, include string) bool {
	included := false
	for _, term := range terms {
		qualifier, mechanism := spfTerm(term)
		switch {
		case mechanism == "all":
			return included && qualifier != "+"
		case strings.EqualFold(mechanism, "include:"+include):
			if qualifier != "+" {
				return false
			}
			included = true
		}
	}
	return included
}

// spfTerm splits a term of an SPF record into its qualifier, which is "+" where none is written, and the rest in lower
// case.
func spfTerm(term string) (qualifier, mechanism string) {
	if term != "" && strings.ContainsRune("+-~?", rune(term[0])) {
		return term[:1], strings.ToLower(term[1:])
	}
	return "+", strings.ToLower(term)
}

// withInclude is what to publish in place of terms: the same ones, with the relay before "all", or before the last
// where there is none, and without what lets everybody send.
func withInclude(terms []string, include string) []string {
	var wanted []string
	place := -1
	for _, term := range terms {
		qualifier, mechanism := spfTerm(term)
		if strings.EqualFold(mechanism, "include:"+include) {
			continue
		}
		if mechanism == "all" {
			if qualifier == "+" {
				term = "~all"
			}
			if place < 0 {
				place = len(wanted)
			}
		}
		wanted = append(wanted, term)
	}
	if place < 0 {
		place = max(0, len(wanted)-1)
	}
	return slices.Insert(wanted, place, "include:"+include)
}

// dkimFinding says whether the relay's key is published under a domain. relays is what the relay's own name says: the
// two must have the same key, and an empty one was taken back.
func dkimFinding(name string, found []string, target string, relays []string) Finding {
	signs := keysIn(relays)
	return Finding{
		Record: recordDKIM,
		OK:     slices.ContainsFunc(keysIn(found), func(key string) bool { return slices.Contains(signs, key) }),
		Found:  strings.Join(found, "\n"),
		Wanted: name + " CNAME " + target,
	}
}

// keysIn are the public keys of DKIM records, without the empty ones.
func keysIn(texts []string) []string {
	var keys []string
	for _, text := range texts {
		if key := tagsOf(text)["p"]; key != "" {
			keys = append(keys, key)
		}
	}
	return keys
}

// dmarcFinding says whether a domain tells mailboxes what to do with mail that is not from it. Of two policies
// mailboxes take neither.
func dmarcFinding(domain string, found []string) Finding {
	name := "_dmarc." + domain
	f := Finding{Record: recordDMARC, Found: strings.Join(found, "\n"), Wanted: name + " v=DMARC1; p=quarantine"}
	policies := policiesIn(found)
	if len(policies) != 1 {
		return f
	}
	switch strings.ToLower(tagsOf(policies[0])["p"]) {
	case "none", "quarantine", "reject":
		f.OK, f.Wanted = true, name+" "+policies[0]
	}
	return f
}

// policiesIn are those of texts that are a DMARC record: its version is the first tag, and in capitals.
func policiesIn(texts []string) []string {
	var policies []string
	for _, text := range texts {
		first, _, _ := strings.Cut(text, ";")
		if tagsOf(first)["v"] == "DMARC1" {
			policies = append(policies, text)
		}
	}
	return policies
}

// tagsOf reads a record of the form "name=value; name=value". Spaces mean nothing in it.
func tagsOf(record string) map[string]string {
	tags := map[string]string{}
	for tag := range strings.SplitSeq(record, ";") {
		name, value, _ := strings.Cut(tag, "=")
		tags[strings.TrimSpace(name)] = strings.Join(strings.Fields(value), "")
	}
	return tags
}

// SweepSenders looks the project's sender up again once a day, and at once after its mail moved to the host's relay, so
// that a domain that stopped passing is found before its mail lands among the unwanted. A name server that gives no
// answer is asked again at the next run.
func (s *Service) SweepSenders(ctx context.Context) (int, error) {
	project := identity.ProjectOf(ctx)
	named := s.namedSender(project.Look)
	if named == "" {
		return 0, nil
	}
	d, err := s.Senders.Of(ctx, project.ID, domainOf(named))
	if err != nil {
		return 0, fmt.Errorf("reading when a sender was looked up: %w", err)
	}
	if old, err := s.isOld(ctx, d, lookEach); err != nil || !old {
		return 0, err
	}
	_, err = s.check(ctx, domainOf(named))
	if errors.Is(err, errNoAnswer) {
		observability.LoggerFor(ctx, s.Log).Warn("sender_not_looked_up", zap.String("project_id", project.ID), zap.Error(err))
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return 1, nil
}
