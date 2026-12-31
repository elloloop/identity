package settings

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/origin"
	"github.com/elloloop/identity/internal/store"
)

// ReadHost reads the server's own settings for projects, the texts of GATEWAY_PROJECT_WAYS and GATEWAY_PROJECT_LOOK:
// the ways a new project starts with, and the look a project shows for what it leaves empty where the server's staff
// let it. Each is one object in the shape of the section ways or look, and an empty one is the default. The server
// does not start with an error of it, which names the variable and the setting and holds no value.
func ReadHost(waysJSON, lookJSON string, lookFits func(identity.ProjectLook) error) (Sections, error) {
	ways, err := hostWays(waysJSON)
	if err != nil {
		return Sections{}, fmt.Errorf("GATEWAY_PROJECT_WAYS: %w", err)
	}
	look, err := hostLook(lookJSON, lookFits)
	if err != nil {
		return Sections{}, fmt.Errorf("GATEWAY_PROJECT_LOOK: %w", err)
	}
	return Sections{Ways: ways, Look: look}, nil
}

func hostWays(text string) (identity.ProjectWays, error) {
	sections, _, err := hostSection(sectionWays, text)
	if err != nil {
		return identity.ProjectWays{}, err
	}
	if len(sections.Ways.MailDomains) > 0 {
		return identity.ProjectWays{}, errors.New("ways.mail_domains is for a project: a domain is one product's own")
	}
	return sections.Ways, CheckWays(sections.Ways)
}

func hostLook(text string, lookFits func(identity.ProjectLook) error) (identity.ProjectLook, error) {
	sections, keys, err := hostSection(sectionLook, text)
	if err != nil {
		return identity.ProjectLook{}, err
	}
	if says(keys, "source") {
		return identity.ProjectLook{}, errors.New("look.source is for a project: the server's own look has none to fall back to")
	}
	raw, err := json.Marshal(sections.Look)
	if err != nil {
		return identity.ProjectLook{}, err
	}
	if err := checkValues(sectionLook, raw); err != nil {
		return identity.ProjectLook{}, err
	}
	if sender := sections.Look.SenderAddress; sender != "" {
		if err := checkOneSender(sender); err != nil {
			return identity.ProjectLook{}, err
		}
	}
	return sections.Look, lookFits(sections.Look)
}

// hostSection reads one section from a text of its own, as strictly as one a project saves, and returns its keys too.
func hostSection(name, text string) (Sections, map[string]json.RawMessage, error) {
	if strings.TrimSpace(text) == "" {
		text = "{}"
	}
	keys, err := topLevel(text)
	if err != nil {
		return Sections{}, nil, err
	}
	// The text goes in as it is and not from keys, so that Parse still sees a setting that is there twice.
	sections, err := Parse(`{"` + name + `":` + text + `}`)
	return sections, keys, err
}

// topLevel decodes the outermost keys of an object. Its error repeats nothing of the text.
func topLevel(text string) (map[string]json.RawMessage, error) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &keys); err != nil || keys == nil {
		return nil, errors.New("must be one JSON object")
	}
	return keys, nil
}

// says tells whether an object has a value for a key, in whatever capitals, as the decoder takes them all.
func says(keys map[string]json.RawMessage, name string) bool {
	for key, value := range keys {
		if strings.EqualFold(key, name) && string(value) != "null" {
			return true
		}
	}
	return false
}

// RelayKey is one DKIM key of the host's relay: the name before a domain, and the relay's own name that holds the key.
type RelayKey struct{ Name, Target string }

const (
	relayKeySuffix = "._domainkey"
	dnsLabelMost   = 63
)

// ReadRelayKeys reads which DKIM names a project's domain must have for its mail to go through the host's relay. The
// text is the one of GATEWAY_EMAIL_RELAY_DKIM: name=target, and a comma between two. With an empty one there are none,
// and then no project's own address goes through the host's relay. The server does not start with an error of it, which
// says the entry and does not repeat it.
func ReadRelayKeys(text string) ([]RelayKey, error) {
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}
	var keys []RelayKey
	for i, entry := range strings.Split(text, ",") {
		key, err := readRelayKey(entry)
		if err == nil && slices.ContainsFunc(keys, func(k RelayKey) bool { return k.Name == key.Name }) {
			err = errors.New("the name is there twice")
		}
		if err != nil {
			return nil, fmt.Errorf("GATEWAY_EMAIL_RELAY_DKIM: entry %d: %w", i+1, err)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func readRelayKey(entry string) (RelayKey, error) {
	name, target, _ := strings.Cut(entry, "=")
	key := RelayKey{Name: plainName(name), Target: plainName(target)}
	if !strings.HasSuffix(key.Name, relayKeySuffix) || !isRecordName(key.Name) {
		return RelayKey{}, errors.New("the name must be DNS labels that end in " + relayKeySuffix)
	}
	if !strings.Contains(key.Target, ".") || !isRecordName(key.Target) {
		return RelayKey{}, errors.New("after the name must come = and the DNS name that holds the key")
	}
	return key, nil
}

// plainName is a DNS name in the one form it is compared in: lower case, and no dot at the end.
func plainName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// isRecordName says whether name is one a DNS record may have: unlike a host's, its labels may begin with an
// underscore.
func isRecordName(name string) bool {
	if len(name) > origin.MaxDNSNameLen {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) > dnsLabelMost || !origin.IsDNSName(strings.TrimPrefix(label, "_")) {
			return false
		}
	}
	return true
}

// starting is what a new project begins with: the server's ways, and of its look only how messages are sent. The
// server's name, mark, pages and sender are never copied, as they are not the project's. Nothing in it is shared with
// host.
func starting(host Sections) Sections {
	ways := host.Ways
	ways.Allowed = slices.Clone(ways.Allowed)
	ways.AdminsMayChange = slices.Clone(ways.AdminsMayChange)
	ways.DefaultRule = slices.Clone(ways.DefaultRule)
	ways.Programs.KnownBy = slices.Clone(ways.Programs.KnownBy)

	look := DefaultLook()
	look.Stopped = slices.Clone(host.Look.Stopped)
	look.CodeInSubject = host.Look.CodeInSubject
	look.DefaultLanguage = host.Look.DefaultLanguage
	look.ReportsBeforeHold = host.Look.ReportsBeforeHold
	look.ReportsPerHundred = host.Look.ReportsPerHundred
	look.ReportDays = host.Look.ReportDays
	return Sections{Ways: ways, Look: look}
}

// Shown is the look people see: the project's own, and where its source says so the server's for whatever the project
// leaves empty. What has no empty value, such as the kinds of message that are stopped, is always the project's own.
func Shown(own, host identity.ProjectLook) identity.ProjectLook {
	if own.Source != SourceHost {
		return own
	}
	shown := own
	shown.Name = cmp.Or(own.Name, host.Name)
	shown.LogoURL = cmp.Or(own.LogoURL, host.LogoURL)
	shown.Color = cmp.Or(own.Color, host.Color)
	shown.Support = cmp.Or(own.Support, host.Support)
	shown.TermsURL = cmp.Or(own.TermsURL, host.TermsURL)
	shown.PrivacyURL = cmp.Or(own.PrivacyURL, host.PrivacyURL)
	shown.SenderAddress = cmp.Or(own.SenderAddress, host.SenderAddress)
	shown.TextName = cmp.Or(own.TextName, host.TextName)
	shown.TextDomain = cmp.Or(own.TextDomain, host.TextDomain)
	shown.LinkBase = cmp.Or(own.LinkBase, host.LinkBase)
	shown.AuthenticatorName = cmp.Or(own.AuthenticatorName, host.AuthenticatorName)
	shown.DefaultLanguage = cmp.Or(own.DefaultLanguage, host.DefaultLanguage)
	if own.SenderAddress == "" { // Mail from the project's own address never carries the server's name.
		shown.SenderName = cmp.Or(own.SenderName, host.SenderName)
		shown.ReplyTo = cmp.Or(own.ReplyTo, host.ReplyTo)
	}
	// A company's mark may be on a host of either.
	shown.LogoHosts = slices.Clone(own.LogoHosts)
	for _, name := range host.LogoHosts {
		if !slices.Contains(shown.LogoHosts, name) {
			shown.LogoHosts = append(shown.LogoHosts, name)
		}
	}
	return shown
}

// NewConfig returns the configuration a new project is stored with: what the server's settings give, written out, so
// a later change of the server changes nothing about the project. A key in it is encrypted for that id, so whoever
// makes a project chooses its id before this and stores the row with it.
//
// Nothing is checked here: ReadHost did, and a new project has no company, no address and no sender.
func (s *Service) NewConfig(projectID string) (string, error) {
	sections := starting(s.host)
	config, err := Write("{}", sections)
	if err != nil || sections.Ways.AddressesKept != keptDigestOfWork {
		return config, err
	}
	keys, err := s.firstKey(projectID)
	if err != nil {
		return "", err
	}
	return writeKeys(config, keys)
}

// Fill gives projects the two sections where their stored configuration has none, such as the ones the server makes
// for itself when it first starts, and says how many it changed. It changes nothing for a project that has them.
func (s *Service) Fill(ctx context.Context, projectIDs ...string) (int, error) {
	filled := 0
	for _, id := range projectIDs {
		did, err := onceMore(ctx, id, s.fill)
		if err != nil {
			return filled, err
		}
		if did {
			filled++
		}
	}
	return filled, nil
}

// Name gives a project a name to show where it shows none, its own or the server's, and says whether it did.
//
// It is for the project of the host's staff. Nobody adds an authenticator app to a project without a name, and the
// first of the staff needs a second step for every change, so also for the one that would give it a name.
func (s *Service) Name(ctx context.Context, projectID, name string) (bool, error) {
	return onceMore(ctx, projectID, func(ctx context.Context, projectID string) (bool, error) {
		row, err := s.projectRow(identity.WithProject(ctx, identity.Project{ID: projectID}))
		if err != nil {
			return false, err
		}
		sections, err := readCarried(row.ConfigJSON)
		if unreadable, is := errors.AsType[*identity.UnreadableSettingsError](err); is {
			unreadable.ProjectID = projectID
		}
		if err != nil {
			return false, err
		}
		if Shown(sections.Look, s.host.Look).Name != "" {
			return false, nil
		}
		sections.Look.Name = name
		return s.put(ctx, row, sections)
	})
}

// onceMore has the server change a project's settings, and again where another server of this host was at it in the
// same moment.
func onceMore(ctx context.Context, projectID string, change func(context.Context, string) (bool, error)) (bool, error) {
	did, err := change(ctx, projectID)
	if errors.Is(err, ErrConflict) {
		did, err = change(ctx, projectID)
	}
	if err != nil {
		return false, fmt.Errorf("project %s: %w", projectID, err)
	}
	return did, nil
}

// fill is Fill for one project, and says whether it changed it.
func (s *Service) fill(ctx context.Context, projectID string) (bool, error) {
	row, err := s.projectRow(identity.WithProject(ctx, identity.Project{ID: projectID}))
	if err != nil {
		return false, err
	}
	keys, err := topLevel(row.ConfigJSON)
	if err != nil {
		return false, &identity.UnreadableSettingsError{ProjectID: projectID, Err: fmt.Errorf("the settings stored: %w", err)}
	}
	hasWays, hasLook := says(keys, sectionWays), says(keys, sectionLook)
	if hasWays && hasLook {
		return false, nil
	}
	sections, err := readCarried(row.ConfigJSON)
	if unreadable, is := errors.AsType[*identity.UnreadableSettingsError](err); is {
		unreadable.ProjectID = projectID
	}
	if err != nil {
		return false, err
	}
	first := starting(s.host)
	if !hasWays {
		sections.Ways = first.Ways
	}
	if !hasLook {
		sections.Look = first.Look
		sections.Look.Source = SourceHost // It is this project the server's look is of.
	}
	return s.put(ctx, row, sections)
}

// put saves the two sections of a project like any write, so they are judged and in the audit list.
//
// It writes nothing while another section of the project cannot be read. With the two sections the project would count
// as carried from the release before, and what it set there would be lost when somebody corrects it.
func (s *Service) put(ctx context.Context, row *store.ProjectRow, sections Sections) (bool, error) {
	// The server's own work goes on in a suspended project, as the operator's does.
	if _, err := s.scopes.Into(identity.WithCaller(ctx, identity.Caller{Operator: true}), row.ID); err != nil {
		return false, err
	}
	next, err := Write(row.ConfigJSON, sections)
	if err != nil {
		return false, err
	}
	_, err = s.Save(ctx, row.ID, row.ConfigVersion, next)
	return err == nil, err
}
