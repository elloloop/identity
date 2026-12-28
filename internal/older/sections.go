package older

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// stepSections is the name of the upgrade's step that fills the sections ways and look of every project.
const stepSections = "project_ways_and_look"

// Where a project's look or links come from, by the words both the older sections and look use.
const (
	sourceHost    = "host_default"
	sourceProject = "project"
)

// Who may make a company, by the words of ways.companies.
const (
	companiesPeople = "people"
	companiesStaff  = "staff"
)

const (
	daySeconds = 24 * 60 * 60

	// recoveryMost is how many addresses could get an account back in a project that set no number.
	recoveryMost = 5
	// addressesToChange is how many addresses an account needs to change its only one: the new one is added before the
	// old one goes.
	addressesToChange = 2
)

// olderMethods are the ways that had another name in login.allowed_methods.
var olderMethods = map[string]string{
	"email_otp": identity.WayEmailCode,
	"oauth":     identity.WayProvider,
	"sso":       identity.WayCompany,
}

// Host is what the server's own settings say for a project that says nothing itself. OwnProjects are the projects the
// server's environment names: where they say nothing, the server's values are theirs. DefaultProject is the one of them
// that a request which names none is for: who makes a company there is the server's to say, unless the project lets
// everybody. ConsoleProject is the one whose people sign in to the console at ConsolePath, and empty where the server
// has none. Phones is whether this server sends to phones at all, and LockoutSeconds how long too many wrong answers
// lock an account.
type Host struct {
	OwnProjects    []string
	DefaultProject string
	ConsoleProject string
	ConsolePath    string
	Phones         bool
	LockoutSeconds int64
}

// Kept is how the package that owns a project's settings starts, judges and writes them.
type Kept interface {
	// Start returns what a project begins with that sets nothing: its ways are the server's own.
	Start() (identity.ProjectWays, identity.ProjectLook)
	// Shared returns what a project shows that chose the server's look.
	Shared() identity.ProjectLook
	// Fits refuses values no project may have, and names the setting.
	Fits(ways identity.ProjectWays, look identity.ProjectLook) error
	// Sends refuses a look whose mail would leave from a domain the project has not shown to be its own.
	Sends(ctx context.Context, projectID string, look identity.ProjectLook) error
	// Put writes both, whole, into a stored configuration and leaves everything else in it as it is.
	Put(configJSON string, ways identity.ProjectWays, look identity.ProjectLook) (string, error)
	// Save stores a configuration in place of the one at version was. It refuses one that leaves a company with a door
	// nobody can come in by.
	Save(ctx context.Context, projectID string, was int64, configJSON string) error
}

// olderSections are the parts of a project's configuration that said, before there were ways and look, what those two
// say now. They are read here and nowhere else.
type olderSections struct {
	Login struct {
		AllowedMethods string `json:"allowed_methods"`
		Require2FA     bool   `json:"require_2fa"`
		LockoutSeconds int64  `json:"lockout_seconds"`
	} `json:"login"`
	Tenants struct {
		SelfService bool `json:"self_service"`
	} `json:"tenants"`
	RecoveryEmails struct {
		Enabled             bool  `json:"enabled"`
		Max                 int   `json:"max"`
		HoldSeconds         int64 `json:"hold_seconds"`
		ReauthMaxAgeSeconds int64 `json:"reauth_max_age_seconds"`
	} `json:"recovery_emails"`
	Sessions struct {
		ManagedAccessTokenSeconds int64 `json:"managed_access_token_seconds"`
	} `json:"sessions"`
	// Lifetimes are how long each kind of code and link could be answered. 0 is one the project did not set.
	Lifetimes struct {
		EmailCodeSeconds  int64 `json:"email_code_seconds"`
		PhoneCodeSeconds  int64 `json:"phone_code_seconds"`
		EmailTokenSeconds int64 `json:"email_token_seconds"`
		MagicLinkSeconds  int64 `json:"magic_link_seconds"`
	} `json:"lifetimes"`
	NonHumanIdentities struct {
		KeyMaxLifetimeDays int64 `json:"key_max_lifetime_days"`
	} `json:"non_human_identities"`
	Phone struct {
		// Enabled is off only where it says false.
		Enabled *bool `json:"enabled"`
		// Unique is nil where nobody chose whether a number may be on several accounts.
		Unique               *bool `json:"unique"`
		ReassignAfterSeconds int64 `json:"reassign_after_seconds"`
	} `json:"phone"`
	Branding olderBranding `json:"branding"`
	Links    struct {
		Source                  string `json:"source"`
		AppBaseURL              string `json:"app_base_url"`
		TenantInvitationPageURL string `json:"tenant_invitation_page_url"`
		TenantMembersPageURL    string `json:"tenant_members_page_url"`
	} `json:"links"`
	EmailDelivery struct {
		SMTP struct {
			From string `json:"from"`
		} `json:"smtp"`
	} `json:"email_delivery"`
	Console struct {
		OwnerEditableSettings []string `json:"owner_editable_settings"`
	} `json:"console"`
	Products map[string]struct {
		Branding olderBranding `json:"branding"`
	} `json:"products"`
}

// olderBranding is what a project or one of its products showed of itself.
type olderBranding struct {
	Source           string `json:"source"`
	ProductName      string `json:"product_name"`
	EmailFrom        string `json:"email_from"`
	EmailFromName    string `json:"email_from_name"`
	LogoURL          string `json:"logo_url"`
	PrimaryColor     string `json:"primary_color"`
	SupportEmail     string `json:"support_email"`
	ListUnsubscribe  string `json:"list_unsubscribe"`
	TermsURL         string `json:"terms_url"`
	PrivacyURL       string `json:"privacy_url"`
	EmailLinkBaseURL string `json:"email_link_base_url"`
	TOTPIssuer       string `json:"totp_issuer"`
}

// carriedPaths are the settings that waysOf and lookOf read, or that say nothing beside the two. A * is every key.
var carriedPaths = []string{
	"login.allowed_methods",
	"login.require_2fa",
	"tenants.self_service",
	"recovery_emails",
	"sessions.managed_access_token_seconds",
	"lifetimes.email_code_seconds",
	"lifetimes.phone_code_seconds",
	"lifetimes.email_token_seconds",
	"lifetimes.magic_link_seconds",
	"non_human_identities.key_max_lifetime_days",
	"phone.enabled",
	"phone.unique",
	"phone.reassign_after_seconds",
	"branding",
	"links",
	"email_delivery.smtp.from",
	"products.*.branding",
	"console.reauthentication_max_age_seconds",
}

// toWays are the older sections that hold less now, as a part of what they held is in ways.
var toWays = []string{"lifetimes", "login", "non_human_identities", "phone", "recovery_emails", "sessions", "tenants"}

var errNoObject = errors.New("its settings are not one JSON object")

// readOlder reads the older sections of a stored configuration. There are none to carry where it has ways or look
// already. An error says which setting is at fault, and repeats nothing of the text.
func readOlder(configJSON string) (old olderSections, toCarry bool, err error) {
	var keys map[string]json.RawMessage
	if json.Unmarshal([]byte(configJSON), &keys) != nil || keys == nil {
		return olderSections{}, false, errNoObject
	}
	for key := range keys {
		if strings.EqualFold(key, "ways") || strings.EqualFold(key, "look") {
			return olderSections{}, false, nil
		}
	}
	err = json.Unmarshal([]byte(configJSON), &old)
	if wrong, is := errors.AsType[*json.UnmarshalTypeError](err); is {
		return olderSections{}, false, errors.New("its setting " + wrong.Field + " is of another kind than it must be")
	}
	if err != nil {
		return olderSections{}, false, errNoObject
	}
	return old, true, nil
}

// waysOf says which ways a project offered, and how long things lasted there, in the words of its ways. It changes
// only what the project or the server had said otherwise, and nothing of start itself.
//
// A value that comes out of bounds stays as it is: who asked for it is told, and nothing is cut in silence.
func waysOf(projectID string, old olderSections, host Host, start identity.ProjectWays) identity.ProjectWays {
	ways := start
	ways.AdminsMayChange = slices.Clone(start.AdminsMayChange)
	ways.DefaultRule = slices.Clone(start.DefaultRule)

	phones := host.Phones && old.hasPhones()
	ways.Allowed = allowedOf(old.Login.AllowedMethods, phones, slices.Contains(start.Allowed, identity.WayCompany))
	ways.CompanySignIn = slices.Contains(ways.Allowed, identity.WayCompany)
	ways.TwoSteps = old.Login.Require2FA

	switch {
	case old.Tenants.SelfService:
		ways.Companies = companiesPeople
	case projectID == host.DefaultProject:
		ways.Companies = start.Companies
	default:
		ways.Companies = companiesStaff
	}
	ways.MaxEmails = addressesToChange
	if old.RecoveryEmails.Enabled {
		ways.MaxEmails = cmp.Or(old.RecoveryEmails.Max, recoveryMost) + 1 // The one to sign in with was never counted.
	}
	if hold := old.RecoveryEmails.HoldSeconds; hold != 0 {
		ways.Times.RecoveryHoldDays = int((hold + daySeconds - 1) / daySeconds)
	}
	if days := old.NonHumanIdentities.KeyMaxLifetimeDays; days != 0 {
		ways.NonHumanKeyMaxAgeSeconds = days * daySeconds
	}
	ways.Times.TenantAccountTokenSeconds = cmp.Or(old.Sessions.ManagedAccessTokenSeconds, start.Times.TenantAccountTokenSeconds)
	ways.Times.ProofSeconds = old.proofSeconds(start.Times.ProofSeconds)
	// Both follow from the time of a proof: a repeat is of one that can still be answered, and one is kept until it has
	// served. A lock is counted from the proofs that are kept, so they are kept as long as it lasts.
	ways.Times.ReplaySeconds = min(start.Times.ReplaySeconds, ways.Times.ProofSeconds-1)
	lock := cmp.Or(old.Login.LockoutSeconds, host.LockoutSeconds)
	ways.Times.ProofKeptSeconds = max(start.Times.ProofKeptSeconds, ways.Times.ProofSeconds+start.Times.OneCallSeconds, lock)
	return ways
}

// proofSeconds is how long a code or a link may be answered, which is one time for all of them. A project that had set
// some keeps the shortest it set, so that nothing it had made short lasts longer. A link could last for days, and a code
// never does: the time of a link counts only where it is the shorter one.
func (o olderSections) proofSeconds(start int64) int64 {
	set := func(seconds ...int64) []int64 {
		return slices.DeleteFunc(seconds, func(s int64) bool { return s == 0 })
	}
	seconds := start
	if codes := set(o.Lifetimes.EmailCodeSeconds, o.Lifetimes.PhoneCodeSeconds); len(codes) > 0 {
		seconds = slices.Min(codes)
	}
	return slices.Min(append(set(o.Lifetimes.EmailTokenSeconds, o.Lifetimes.MagicLinkSeconds), seconds))
}

// allowedOf returns the ways a project offers, from the older list of its methods. No list is every method. company
// says whether a company's own sign-in is on where the project has no word on it, as nobody came in by it before.
//
// A code to a phone and the second step were never among the methods, so no list turned them off. A word nobody knows
// stays in, so it is refused and not passed over.
func allowedOf(methods string, phones, company bool) []string {
	var allowed []string
	for word := range strings.SplitSeq(strings.ToLower(methods), ",") {
		word = strings.TrimSpace(word)
		way := cmp.Or(olderMethods[word], word)
		if way != "" && !slices.Contains(allowed, way) {
			allowed = append(allowed, way)
		}
	}
	if len(allowed) == 0 {
		allowed = []string{identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider}
		if company {
			allowed = append(allowed, identity.WayCompany)
		}
	}
	if phones && !slices.Contains(allowed, identity.WayPhoneCode) {
		allowed = append(allowed, identity.WayPhoneCode)
	}
	for _, way := range []string{identity.WayAuthenticator, identity.WayRecoveryCode} {
		if !slices.Contains(allowed, way) {
			allowed = append(allowed, way)
		}
	}
	return allowed
}

// hasPhones says whether the project had not turned phones off.
func (o olderSections) hasPhones() bool { return o.Phone.Enabled == nil || *o.Phone.Enabled }

// lookOf says what a project showed of itself, in the words of its look. domain is the first name it showed to be its
// own, or none, and shared what the server itself shows.
//
// Only a project that chose the server's look, or one the server's environment names, gets the server's name, mark
// and sender, and it gets them by its source: none of them is written down as the project's own. A value that no
// longer fits stays as it is, as people read it.
func lookOf(projectID, domain string, old olderSections, host Host, start, shared identity.ProjectLook) identity.ProjectLook {
	was := old.Branding
	own := slices.Contains(host.OwnProjects, projectID)

	look := start
	look.Stopped = slices.Clone(start.Stopped)
	look.Source = sourceProject
	if ofServer(was.Source, own) {
		look.Source = sourceHost
	}
	look.Name = was.ProductName
	look.LogoURL = was.LogoURL
	look.LogoHosts = hostsOf(was.LogoURL)
	look.Color = was.PrimaryColor
	look.Support = was.SupportEmail
	look.TermsURL = was.TermsURL
	look.PrivacyURL = was.PrivacyURL
	look.SenderAddress = cmp.Or(was.EmailFrom, old.EmailDelivery.SMTP.From)
	look.SenderName = was.EmailFromName
	look.AuthenticatorName = was.TOTPIssuer

	look.LinkBase = cmp.Or(was.EmailLinkBaseURL, old.Links.AppBaseURL)
	if look.LinkBase == "" && domain != "" {
		look.LinkBase = "https://" + domain
	}
	// The links had a source of their own, and look has one for everything. So the server's address is written down
	// here: every mailed link of the project hangs on it.
	if look.LinkBase == "" && ofServer(old.Links.Source, own) {
		look.LinkBase = shared.LinkBase
	}
	// The older links to the console said its path and its project by themselves. Now the path is part of the base, and
	// the console knows its project by the name it is asked at.
	if host.ConsoleProject != "" && projectID == host.ConsoleProject && look.LinkBase != "" {
		if domain != "" {
			look.LinkBase = "https://" + domain
		}
		look.LinkBase = strings.TrimRight(look.LinkBase, "/") + strings.TrimRight(host.ConsolePath, "/")
	}
	return look
}

// ofServer says whether a section's source gives a project the server's values. own is whether it is one of the
// server's own projects, which have them until they say otherwise.
func ofServer(source string, own bool) bool {
	return source == sourceHost || source == "" && own
}

// hostsOf returns the host an address is on, as a list. It is empty for no address, and for one that has no host.
func hostsOf(address string) []string {
	page, err := url.Parse(address)
	if err != nil || page.Hostname() == "" {
		return []string{}
	}
	return []string{strings.ToLower(page.Hostname())}
}

// lostSettings names what a project had set that has no place in ways and look, by its path, and never a value. ways and
// look are what waysOf and lookOf made of the project.
func lostSettings(old olderSections, ways identity.ProjectWays, look identity.ProjectLook) []string {
	other := func(seconds int64) bool { return seconds != 0 && seconds != ways.Times.ProofSeconds }
	lost := map[string]bool{
		"console.owner_editable_settings": slices.ContainsFunc(old.Console.OwnerEditableSettings, func(section string) bool {
			return slices.Contains(toWays, section)
		}),
		"lifetimes.email_code_seconds":           other(old.Lifetimes.EmailCodeSeconds),
		"lifetimes.phone_code_seconds":           other(old.Lifetimes.PhoneCodeSeconds),
		"lifetimes.email_token_seconds":          other(old.Lifetimes.EmailTokenSeconds),
		"lifetimes.magic_link_seconds":           other(old.Lifetimes.MagicLinkSeconds),
		"branding.list_unsubscribe":              old.Branding.ListUnsubscribe != "",
		"links.tenant_invitation_page_url":       !under(look.LinkBase, old.Links.TenantInvitationPageURL),
		"links.tenant_members_page_url":          !under(look.LinkBase, old.Links.TenantMembersPageURL),
		"phone.reassign_after_seconds":           old.Phone.ReassignAfterSeconds != 0,
		"phone.unique":                           old.hasPhones() && old.Phone.Unique != nil && !*old.Phone.Unique,
		"recovery_emails.reauth_max_age_seconds": old.RecoveryEmails.ReauthMaxAgeSeconds != 0,
	}
	for name, product := range old.Products {
		lost["products."+name+".branding"] = product.Branding.differs(old.Branding)
	}
	maps.DeleteFunc(lost, func(_ string, is bool) bool { return !is })
	return slices.Sorted(maps.Keys(lost))
}

// under says whether a page is at the base of the project's links or below it. Where no page is set, none is elsewhere.
func under(base, page string) bool {
	return page == "" || base != "" && strings.HasPrefix(page+"/", strings.TrimSuffix(base, "/")+"/")
}

// differs says whether a product showed anything its project did not. What a product left empty was the project's.
func (b olderBranding) differs(project olderBranding) bool {
	for _, of := range [][2]string{
		{b.ProductName, project.ProductName},
		{b.EmailFrom, project.EmailFrom},
		{b.EmailFromName, project.EmailFromName},
		{b.LogoURL, project.LogoURL},
		{b.PrimaryColor, project.PrimaryColor},
		{b.SupportEmail, project.SupportEmail},
		{b.ListUnsubscribe, project.ListUnsubscribe},
		{b.TermsURL, project.TermsURL},
		{b.PrivacyURL, project.PrivacyURL},
		{b.EmailLinkBaseURL, project.EmailLinkBaseURL},
		{b.TOTPIssuer, project.TOTPIssuer},
	} {
		if of[0] != "" && of[0] != of[1] {
			return true
		}
	}
	return false
}

// without takes out of a configuration what waysOf and lookOf have carried, so that nobody finds a setting there that
// changes nothing. What is left of it stays to the byte.
func without(configJSON string) (string, error) {
	config := json.RawMessage(configJSON)
	var keys map[string]json.RawMessage
	if json.Unmarshal(config, &keys) != nil || keys == nil {
		return "", errNoObject
	}
	for _, path := range carriedPaths {
		var err error
		if config, err = cut(config, strings.Split(path, ".")); err != nil {
			return "", err
		}
	}
	config, err := within(config, "console", func(console json.RawMessage) (json.RawMessage, error) {
		return within(console, "owner_editable_settings", sectionsNow)
	})
	return string(config), err
}

// sectionsNow returns the names of sections as they are called now, to the byte where none of them changed. What
// branding and links held is look. What recovery_emails held is a part of ways, beside who may sign in and how. Owners
// who could change the one were not let at the other, so the name goes, and lostSettings tells.
func sectionsNow(raw json.RawMessage) (json.RawMessage, error) {
	var names []string
	if json.Unmarshal(raw, &names) != nil {
		return raw, nil //nolint:nilerr // What has another shape than settings have stays as it is, and whoever reads it says so.
	}
	now := make([]string, 0, len(names)) // An empty list lets owners change nothing, and none lets them change the usual.
	for _, name := range names {
		switch name {
		case "branding", "links":
			name = "look"
		case "recovery_emails":
			continue
		}
		if !slices.Contains(now, name) {
			now = append(now, name)
		}
	}
	if slices.Equal(now, names) {
		return raw, nil
	}
	return json.Marshal(now)
}

// within returns an object with what change makes of the value under one key, and to the byte where that stays the same.
func within(raw json.RawMessage, name string, change func(json.RawMessage) (json.RawMessage, error)) (json.RawMessage, error) {
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil {
		return raw, nil //nolint:nilerr // What has another shape than settings have stays as it is, and whoever reads it says so.
	}
	changed := false
	for key, value := range keys {
		if !strings.EqualFold(key, name) { // As the decoder takes a name, in any capitals.
			continue
		}
		next, err := change(value)
		if err != nil {
			return nil, err
		}
		if string(next) != string(value) {
			keys[key], changed = next, true
		}
	}
	if !changed {
		return raw, nil
	}
	return joined(keys)
}

// cut returns an object without the value a path leads to, and without a section that is empty once it is gone. What a *
// stands for stays there, empty: a product that is no longer named is a change of what delegated grants hang on, and
// would end them all. Where the path leads nowhere the object comes back to the byte, and so does what is no object.
func cut(raw json.RawMessage, path []string) (json.RawMessage, error) {
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil {
		return raw, nil //nolint:nilerr // What has another shape than settings have stays as it is, and whoever reads it says so.
	}
	changed := false
	for key, value := range keys {
		if path[0] != "*" && !strings.EqualFold(key, path[0]) { // As the decoder takes a name, in any capitals.
			continue
		}
		if len(path) == 1 {
			delete(keys, key)
			changed = true
			continue
		}
		left, err := cut(value, path[1:])
		if err != nil {
			return nil, err
		}
		switch {
		case string(left) == string(value):
			continue
		case string(left) == "{}" && path[0] != "*":
			delete(keys, key)
		default:
			keys[key] = left
		}
		changed = true
	}
	if !changed {
		return raw, nil
	}
	return joined(keys)
}

// joined writes an object with its keys in order and each value as it is, to the byte.
func joined(keys map[string]json.RawMessage) (json.RawMessage, error) {
	text := []byte{'{'}
	for i, key := range slices.Sorted(maps.Keys(keys)) {
		if i > 0 {
			text = append(text, ',')
		}
		name, err := json.Marshal(key)
		if err != nil {
			return nil, fmt.Errorf("writing the name of a setting: %w", err)
		}
		text = append(append(text, name...), ':')
		text = append(text, keys[key]...)
	}
	return append(text, '}'), nil
}

// carried is what a project's older settings come to.
type carried struct {
	ways identity.ProjectWays
	look identity.ProjectLook
	lost []string
}

// carry reads a project's older settings and says what they come to. There is nothing to carry for a project that has
// ways or look already.
func (s *Service) carry(project store.MoveProject) (next carried, toCarry bool, err error) {
	old, toCarry, err := readOlder(project.ConfigJSON)
	if err != nil || !toCarry {
		return carried{}, false, err
	}
	ways, look := s.Kept.Start()
	next.ways = waysOf(project.ID, old, s.Host, ways)
	next.look = lookOf(project.ID, project.Domain, old, s.Host, look, s.Kept.Shared())
	next.lost = lostSettings(old, next.ways, next.look)
	return next, true, nil
}

// settingFindings says what of one project's settings stops the move, or gets lost in it. A finding has the path of the
// setting and never its value, as a sender's address or that of a page may name a person. It has no path where the
// settings cannot be read at all.
func (s *Service) settingFindings(ctx context.Context, project store.MoveProject) ([]Finding, error) {
	next, toCarry, err := s.carry(project)
	if err != nil {
		return []Finding{{ProjectID: project.ID, Kind: FoundSetting}}, nil //nolint:nilerr // That they cannot be read is what is found.
	}
	if !toCarry {
		return nil, nil
	}
	var found []Finding
	err = s.Kept.Fits(next.ways, next.look)
	if err == nil {
		err = s.Kept.Sends(ctx, project.ID, next.look)
	}
	if err != nil {
		refused, is := errors.AsType[*identity.Refusal](err)
		if !is {
			return nil, fmt.Errorf("checking the settings of project %s: %w", project.ID, err)
		}
		found = append(found, Finding{ProjectID: project.ID, Kind: FoundSetting, ID: settingIn(refused.Say)})
	}
	for _, path := range next.lost {
		found = append(found, Finding{ProjectID: project.ID, Kind: FoundSettingLost, ID: path})
	}
	if next.look.Name == "" && (next.look.Source != sourceHost || s.Kept.Shared().Name == "") {
		found = append(found, Finding{ProjectID: project.ID, Kind: FoundNameless, ID: "branding.product_name"})
	}
	return found, nil
}

// settingIn returns the first setting a sentence names by its path, or "".
func settingIn(sentence string) string {
	for word := range strings.FieldsSeq(sentence) {
		if strings.HasPrefix(word, "ways.") || strings.HasPrefix(word, "look.") {
			return strings.TrimRight(word, ".,:;")
		}
	}
	return ""
}

// CarrySettings writes the sections ways and look of every project out, once, from what the project and the server
// had set in other words. It returns how many projects it changed. It runs when the server starts, after the database
// was migrated and before anything else reads a project: part of what it needs is in the server's own settings, which
// a migration cannot see.
//
// A project without the two would have the defaults, and an owner who had turned a way off would find it on. So a
// project whose settings no longer fit ends it with an error that names the project and the setting, nothing is
// written for any project, and the server does not start. Look names the same ones before.
func (s *Service) CarrySettings(ctx context.Context) (int, error) {
	changed := 0
	_, err := s.Steps.Once(ctx, stepSections, func(ctx context.Context) error {
		changed = 0
		projects, err := s.Move.Projects(ctx) // A suspended one may be opened again, so it is among them.
		if err != nil {
			return fmt.Errorf("reading the settings of every project: %w", err)
		}
		for _, project := range projects {
			is, err := s.carrySettingsOf(ctx, project)
			if err != nil {
				return fmt.Errorf("carrying the settings of project %s: %w", project.ID, err)
			}
			if is {
				changed++
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return changed, nil
}

// carrySettingsOf writes the two sections of one project in place of the older ones, and says whether it had any to
// write.
func (s *Service) carrySettingsOf(ctx context.Context, project store.MoveProject) (bool, error) {
	next, toCarry, err := s.carry(project)
	if err != nil || !toCarry {
		return false, err
	}
	config, err := without(project.ConfigJSON)
	if err != nil {
		return false, err
	}
	if config, err = s.Kept.Put(config, next.ways, next.look); err != nil {
		return false, err
	}
	err = s.Kept.Save(ctx, project.ID, project.ConfigVersion, config)
	if refusedFor(err, refusal.SettingShutsOut) {
		return false, s.whoIsShut(ctx, project.ID, err)
	}
	return err == nil, err
}

// whoIsShut adds to the refusal of settings that leave a company nobody could enter which companies those are, so that
// whoever starts the server can write to them.
func (s *Service) whoIsShut(ctx context.Context, projectID string, refused error) error {
	shut, err := s.Move.LockedOut(identity.WithProject(ctx, identity.Project{ID: projectID}), projectID)
	if err != nil {
		return fmt.Errorf("%w Reading which companies those are: %w", refused, err)
	}
	if len(shut) == 0 {
		return refused
	}
	ids := make([]string, 0, len(shut))
	for _, company := range shut {
		ids = append(ids, company.ID)
	}
	return fmt.Errorf("%w Companies nobody could enter: %s", refused, strings.Join(ids, ", "))
}
